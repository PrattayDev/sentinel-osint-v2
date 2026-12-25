# Sentinel OSINT — Application Security & Privacy Model

## 1. Security Posture & Threat Model

Sentinel OSINT processes untrusted external network responses, public registration records, threat indicators, and user-uploaded media files. Consequently, every external payload—whether fetched from an HTTP endpoint, DNS TXT record, RDAP registry, Certificate Transparency log, or uploaded file—is treated as **hostile untrusted input**.

### Assets Protected
- Private investigation records, analyst notes, cases, and generated intelligence reports.
- Analyst authentication credentials, session tokens, MFA secrets, and workspace membership boundaries.
- Server-side third-party OSINT API keys (never transmitted to client browsers or stored in client-readable tables).
- Host/cloud runtime network boundaries (preventing the platform from being abused as an SSRF proxy or unauthorized port scanner).
- Third-party privacy and legal boundaries (preventing credential harvesting, private subscriber lookups, or automatic personal attribution).

---

## 2. Defense-in-Depth Controls

### 2.1 Server-Side Request Forgery (SSRF) & DNS Rebinding Protection
Implemented in `src/lib/security/ssrf-guard.ts` and enforced on **all** URL, HTTP header, HTML metadata, `security.txt`, redirect-chain, and TLS handshake inspections:

1. **Protocol Allowlist**: Strictly permits `http:` and `https:`. Rejects `file:`, `ftp:`, `gopher:`, `data:`, `javascript:`, `dict:`, `ws:`, `wss:`, etc.
2. **Credential & Port Filtering**: Rejects embedded URL credentials (`user:pass@host`) and restricts outbound connections to standard web ports (`80`, `443`, `8080`, `8443`), blocking internal infrastructure ports (`22`, `25`, `3306`, `5432`, `6379`, `9200`, `27017`, `2375`).
3. **Hostname Denylist**: Blocks `localhost`, `*.localhost`, `*.local`, `*.internal`, `metadata`, `metadata.google.internal`, `instance-data`, Kubernetes `.svc.cluster.local`, and IPv6 zone identifiers (`%`).
4. **Comprehensive IPv4 & IPv6 Address-Range Blocking**:
   - **IPv4 Blocked Ranges**: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (CGNAT), `127.0.0.0/8` (Loopback), `169.254.0.0/16` (Link-local & Cloud IMDS `169.254.169.254`), `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4` (Multicast), `240.0.0.0/4` (Reserved/Broadcast).
   - **IPv6 Blocked Ranges & Address-Family Unwrapping**: `::/128`, `::1/128`, `fc00::/7` (Unique Local, including AWS IMDSv2 `fd00:ec2::254`), `fe80::/10` (Link-local), `ff00::/8` (Multicast), `2001:db8::/32`, `100::/64`. Crucially, IPv4-mapped IPv6 (`::ffff:0:0/96`), IPv4-compatible IPv6, NAT64 (`64:ff9b::/96`), and 6to4 (`2002::/16`) addresses are **unwrapped to their embedded IPv4 address** and validated against the IPv4 blocklist to defeat address-family bypass attacks.
5. **Socket IP Pinning (DNS Rebinding Mitigation)**:
   - Prior to initiating any socket connection, DNS `A` and `AAAA` records are resolved and **every** resolved IP must pass validation.
   - The HTTP/HTTPS client uses a pinned `lookup` function that hands the exact pre-validated IP address directly to the TCP/TLS socket while preserving TLS SNI (`servername`), eliminating the TOCTOU window exploited by DNS rebinding.
6. **Manual Redirect Validation**: Automatic HTTP redirect following is disabled (`redirect: 'manual'`). Each `3xx` `Location` header (up to max 5 hops) is parsed and re-validated through steps 1–5 before issuing the next request.
7. **Timeouts & Stream Size Caps**: Strict per-hop connect/read timeout (8 seconds) and streaming response body cap (1 MB max for HTML metadata) immediately abort oversized streams.

### 2.2 Authentication, Session Security & Authorization
- **Server-Side Identity Resolution**: User identity is resolved exclusively on the server via verified session cookies (Supabase SSR JWT verification or HMAC-SHA256 + database-backed revocable session tokens in local PostgreSQL mode). Client-supplied `userId` or `role` fields are ignored/rejected.
- **Cookie Hardening**: `HttpOnly`, `SameSite=Lax`, `Secure` (in production HTTPS), scoped `Path=/`.
- **Privilege Separation**: System `admin` status resides in a server-controlled column protected by database triggers/policies preventing self-promotion.
- **Multi-Layer Access Control**:
  1. Application service checks workspace membership (`workspace_members`) and case ownership before executing queries.
  2. PostgreSQL Row Level Security (`FORCE ROW LEVEL SECURITY`) enforces tenant isolation at the database engine layer using `current_setting('request.jwt.claim.sub', true)` / `auth.uid()`.
- **Optional TOTP MFA**: RFC 6238 Time-Based One-Time Password enrollment and verification supported for analyst accounts. Enrolling requires the password. Replacing an authenticator, turning MFA off, or generating recovery codes also requires an authenticator or recovery code. Enrolling issues 10 single-use recovery codes, stored only as hashes. Codes are single-use, and wrong codes count toward the same 5-attempt lockout as wrong passwords.

### 2.3 Input Validation, Output Sanitization & Injection Prevention
- **Database Queries**: 100% parameterized SQL queries (`$1, $2, ...`) or typed Supabase query builders; zero string-concatenated SQL.
- **Schema Validation**: Every API route validates request bodies, query parameters, and route UUIDs with strict `zod` schemas.
- **Untrusted Provider Content Sanitization**: HTML tags, `<script>` blocks, `javascript:` URIs, event handlers, and ASCII control characters are stripped/encoded before storage and rendering. React's JSX escaping is used everywhere; `dangerouslySetInnerHTML` is prohibited for investigation data.
- **CSV Formula Injection Prevention**: All CSV cells beginning with `=`, `+`, `-`, `@`, `\t`, `\r`, or `\n` (including after leading whitespace) are prefixed with a literal single quote (`'`) and wrapped in escaped double quotes.
- **Subprocess Safety**: Any optional local binary invocation (`exiftool`, `tesseract`) uses `child_process.execFile` with `shell: false`, explicit argument arrays, working-directory isolation, strict timeouts, and `maxBuffer` caps—never passing user filenames or options through a shell.

### 2.4 File Upload Security & Media Privacy
- **Upload Size Limit**: Hard cap of 10 MB per uploaded file enforced prior to full buffering.
- **Magic-Byte Signature Verification**: Files are validated by inspecting binary magic headers (`JPEG`, `PNG`, `WebP`, `GIF`, `TIFF`, `PDF`, `ZIP/OOXML`), rejecting executable binaries (`MZ`, `ELF`), scripts, HTML, and SVG files regardless of client-declared `Content-Type` or filename extension.
- **No Macro or Embedded Script Execution**: PDF and OOXML metadata inspection parses static header/dictionary properties only; embedded JavaScript, OpenAction, XFA, or VBA macros are flagged as structural indicators and never executed.
- **Sensitive Geolocation Redaction by Default**: EXIF GPS latitude/longitude coordinates are stripped from default views and marked `locationRedacted: true`. Viewing raw coordinates requires explicit authorized-analyst action and generates an `audit_events` entry.
- **No Biometric / Facial Identification**: Facial recognition and private-person image identification are strictly prohibited by architecture and policy.
- **Ephemeral Processing**: Uploaded bytes are processed in memory or isolated temporary storage and deleted immediately after metadata/hash extraction unless explicitly saved under workspace retention rules.

### 2.5 Rate Limiting, Quotas & Abuse Prevention
- **Per-User Rate Limits**: Sliding-window enforcement on authentication endpoints (brute-force protection), investigation creation, file uploads, and exports. Counts are stored in PostgreSQL under hashed keys, so all server instances share one limit. If the database is unreachable, each instance limits on its own.
- **Per-Provider Rate Limits & Concurrency**: Individual provider adapters enforce bounded concurrency and provider-specific rate limits, surfacing `rate_limited` with `Retry-After` telemetry instead of hammering upstream services.
- **Audit Logging**: Privileged and privacy-sensitive operations (login failures, account deletion, case creation/deletion, sensitive coordinate reveal, retention purge, admin actions) emit structured `audit_events`.

### 2.6 Privacy, Ethics & Lawful-Use Safeguards
- **Responsible-Use Gate**: Account registration requires explicit acceptance of lawful, ethical OSINT terms and monitored-access notice.
- **Third-Party Provider Disclosure & Consent**: Universal Search displays which external providers will receive the target identifier and requires user confirmation before dispatching external API queries for sensitive identifier types (e.g., email addresses).
- **No Unauthorized Enumeration or Active Scanning**: Active port scanning, credential dump retrieval, login/account-recovery enumeration, CAPTCHA bypassing, and private carrier/subscriber lookups are excluded by design.
- **Data Retention & Hard Deletion**: Users and workspace admins can configure retention windows and trigger immediate cryptographic/database hard deletion of investigations, cases, and user accounts (`ON DELETE CASCADE` + audit confirmation).
