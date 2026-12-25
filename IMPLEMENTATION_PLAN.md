# Sentinel OSINT — Phased Implementation Plan

> **Historical document.** This is the original build plan, not a description of the app today, and some items were never built. For current status, see [`FEATURE_MATRIX.md`](./FEATURE_MATRIX.md) and [`LIMITATIONS.md`](./LIMITATIONS.md).

## Execution Mandate & Engineering Strategy

Sentinel OSINT is implemented across six incremental, continuously runnable, test-verified phases. Every phase leaves the application buildable, secure, and synchronized with `FEATURE_MATRIX.md` and `IMPLEMENTATION_TRACKER.json`.

---

## Phase 0 — Discovery, Architecture & Governance (Complete)
- Inspected workspace (`d:\Sentinel OSINT`) and verified runtime (`Node.js v22.23.4 LTS`).
- Inspected publicly accessible reference URL (`https://osint.hackunderway.io/panel` -> `index.php`) via permitted HTTP GET without attempting any access-control bypass.
- Verified official API endpoints, headers, rate limits, and free/paid licensing across Cloudflare DoH, IETF RDAP, Sectigo `crt.sh`, RIPEstat, Internet Archive Wayback/CDX, VirusTotal v3, AbuseIPDB v2, Google Safe Browsing v4, Have I Been Pwned v3, IPinfo, Shodan, Censys v2, Brave Search, GLEIF LEI, and public developer profile APIs.
- Authored `ARCHITECTURE.md`, `SECURITY_MODEL.md`, `INTEGRATIONS.md`, `FEATURE_MATRIX.md`, `IMPLEMENTATION_PLAN.md`, and `IMPLEMENTATION_TRACKER.json`.

---

## Phase 1 — Application Foundation & Database Security
1. **Next.js 15 + TypeScript + Tailwind CSS Setup**:
   - Configure Next.js App Router, strict TypeScript (`strict: true`), Tailwind design tokens (dark navy/graphite/cyan cybersecurity palette + light theme), shadcn/ui accessible primitives, Lucide icons, Zod environment validator (`src/lib/config/env.ts`), and structured server logger.
2. **PostgreSQL Schema, Migrations & RLS**:
   - Author `supabase/migrations/0001_initial_schema.sql` (all 19 required normalized tables, UUIDv4 PKs, foreign keys, B-tree/GIN indexes) and `0002_rls_policies.sql` (strict `FORCE ROW LEVEL SECURITY` policies isolating workspaces, cases, investigations, findings, reports, and preventing client privilege escalation).
   - Build dual-mode PostgreSQL driver (`src/lib/db/`) supporting Supabase SSR (`@supabase/ssr`) when cloud credentials exist and persistent local PostgreSQL 16 (`@electric-sql/pglite`) for out-of-the-box local execution and deterministic automated RLS testing.
3. **Authentication, Session Security & Navigation Shell**:
   - Signup with mandatory ethical/responsible-use acknowledgement and password generator, login, logout, password reset workflow, optional TOTP MFA, profile & hard account deletion, workspace RBAC, and protected route middleware/guards.
   - Build responsive 16-item primary sidebar + nested navigation, command-palette universal search bar, and real database-backed Overview Dashboard telemetry widgets.
4. **Phase 1 Verification**:
   - Vitest unit & PostgreSQL RLS isolation tests pass; Next.js compiles and runs locally.

---

## Phase 2 — Core OSINT MVP & Security Guardrails
1. **SSRF & DNS-Rebinding Guard (`src/lib/security/ssrf-guard.ts`)**:
   - Protocol allowlist, private/loopback/link-local/CGNAT/IMDS/IPv6-mapped/NAT64 blocklist, pre-flight DNS validation + IP-pinned HTTP/TLS sockets, manual redirect hop inspection (max 5), response size cap (1 MB), and timeouts.
2. **Core P0 Providers & Universal Investigation Engine**:
   - Implement `OsintProvider` adapter contract, provider registry, per-user/per-provider rate limiters, bounded concurrent executor (`p-limit`), cancellation registry, deduplicator, and provenance persistence.
   - Live zero-key P0 adapters: `local-identity` (domain/IP/URL/email/phone/hash validation), `cloudflare-doh` (A/AAAA/MX/NS/TXT/CNAME/SOA/PTR/SPF/DMARC), `rdap-registry` (Domain/IP/ASN RDAP), `ripestat-asn` (ASN/BGP prefix/holder), `tls-inspector` (X.509 handshake), and `safe-http` (redirect chain, HTTP metadata, security headers, HTML title/description, `security.txt`).
3. **History, Bookmarking, Citations & Safe Exports**:
   - Persist investigations, findings, `evidence_sources` citations, search history (`SRCH-06`–`SRCH-08`), JSON export, and formula-injection-safe CSV export (`src/lib/security/csv-safe.ts`).
4. **Phase 2 Verification**:
   - Live network tests + fixture-backed unit/security tests for SSRF, DNS rebinding, CSV injection, domain/IP/URL validation, and partial-failure resilience.

---

## Phase 3 — Major Intelligence Integrations
1. **Expanded Zero-Key Live OSINT Adapters**:
   - `crtsh-ct`: Certificate Transparency logs & passive subdomain discovery (`DOM-06`, `DOM-07`, `DOM-14`).
   - `wayback-archive`: Internet Archive Availability & CDX historical captures (`WEB-08`, `WEB-09`, `SRCH-04`, `SRCH-05`).
   - `public-profiles`: Official GitHub, GitLab, Keybase, HackerNews, npm, and PyPI public profile/org discovery (`ID-05`, `SOC-01`–`SOC-04`, `SOC-07`, `SOC-08`, `ORG-04`).
   - `gleif-lei`: Official GLEIF corporate legal entity & subsidiary registry (`ORG-03`, `ORG-06`).
2. **Official Authenticated API Adapters (Honest `not_configured` + Live Execution When Key Set)**:
   - `virustotal` (`THR-01`–`THR-03`, `DOM-09`, `WEB-06`), `abuseipdb` (`NET-07`, `THR-04`), `google-safe-browsing` (`WEB-07`, `THR-02`), `hibp` (`ID-04`), `ipinfo` (`NET-06`), `shodan` (`NET-09`), `censys` (`NET-09`, `NET-10`), `brave-search` (`SRCH-01`, `SRCH-03`, `WEB-12`, `ORG-01`), and `threatfox-opencti` (`THR-05`, `THR-06`).
3. **Specialized Intelligence Views**:
   - Build dedicated interactive interfaces for Identity, Domain, Network, Web, Social, Threat (with IOC tagging & STIX 2.1 export), and Organization Intelligence.
4. **Phase 3 Verification**:
   - Integration tests covering every adapter's parsing, missing-credential `not_configured` behavior, `429` `rate_limited` handling, and verdict normalization.

---

## Phase 4 — Advanced Investigation Workspace & Forensics
1. **Case Management & Evidence Library**:
   - Full Case Workspace (`draft`, `active`, `completed`, `archived`), scope/authorization notes, linked investigations, bookmarked evidence library, analyst notes, tags, and chronological source timeline.
2. **Interactive Investigation Graph (`@xyflow/react`)**:
   - Typed entity nodes & provenance-backed edges with confidence badges, search/filter, entity expansion, evidence side-drawer, layout persistence, JSON graph export, and SVG/PNG graph image export.
3. **Sandboxed Image & Document Forensics (`src/lib/media/`)**:
   - Magic-byte verification, 10 MB upload cap, MD5/SHA-1/SHA-256 digests, 64-bit perceptual `dHash` & workspace duplicate detection, EXIF/XMP extraction with **default GPS coordinate redaction** + audited reveal, safe PDF (`pdf-lib`) & OOXML metadata inspection, local OCR (`tesseract.js`), and safe reverse-image analyst workflow.
4. **Professional Reporting Engine & Optional AI Analyst**:
   - Multi-section PDF report generator (`pdf-lib`), JSON/CSV/STIX 2.1 exports, and strictly opt-in prompt-injection-hardened AI interpretation layer.

---

## Phase 5 — Comprehensive Security Hardening & QA Matrix
- Execute full acceptance test matrix (`Vitest` unit/integration/security suites + `Playwright` E2E browser tests):
  - Auth & cross-user case/investigation isolation (server + PostgreSQL RLS).
  - SSRF, localhost, RFC1918, cloud IMDS (`169.254.169.254`), IPv6 mapped/NAT64, redirect-to-internal, DNS rebinding, oversized body, and timeout tests.
  - Malicious file upload rejection, XSS payload escaping, CSV formula neutralization, rate limiting, and audit trail verification.
- Run `npm audit` and production `next build` verification.

---

## Phase 6 — Operational Readiness, Worker & Deployment Configuration
- Implement standalone background worker (`worker/index.ts`), `/api/health` readiness endpoint, `vercel.json`, `.env.example`, and complete documentation suite (`README.md`, `API_KEYS_SETUP.md`, `TESTING.md`, `DEPLOYMENT.md`, `LIMITATIONS.md`).
