# Testing & Quality Assurance Guide (`TESTING.md`)

Sentinel OSINT enforces automated verification across unit validation, security boundaries, PostgreSQL Row-Level Security (RLS), live/contract OSINT provider execution, multi-format report exports, UI components, and Playwright browser end-to-end journeys.

---

## 1. Test Commands

| Command | Scope |
|---|---|
| `npm run typecheck` | Strict TypeScript (`tsc --noEmit`) verification across all frontend, API, provider, security, and worker files. |
| `npm test` | Runs `tests/unit`, `tests/security` and `tests/integration`. Needs no internet access. This is what runs on every pull request. |
| `npm run test:unit` | Target validators, IDN/E.164 normalization, CSV formula-injection defense, untrusted HTML sanitizer, and React UI components. |
| `npm run test:security` | SSRF/IMDS/IPv6/DNS-rebinding guards, sandboxed file forensics, EXIF GPS default redaction, auth lockouts, TOTP MFA and recovery codes, shared rate limits, and real PostgreSQL `FORCE ROW LEVEL SECURITY` cross-tenant isolation. |
| `npm run test:integration` | Provider contracts with simulated responses (`not_configured`, `429`, VT `404` unseen hashes), partial job failures, workspace IOC matching, PDF/JSON/CSV/STIX exports, graph data shared between investigations, and startup migrations. |
| `npm run test:live` | Real lookups against Cloudflare DoH, IANA/RIR RDAP, RIPEstat, and `example.com` over HTTP and TLS. Can fail when a service is slow or down, so each test is retried twice. |
| `npm run test:e2e` | Playwright Chromium E2E test. Run `npm run build` first; it starts the server itself and needs internet access (`/api/health`, unauthenticated redirect, registration with ethical-use gate, live domain investigation, cross-tenant `404` API isolation). |

### What runs on GitHub

| Workflow | When | What |
|---|---|---|
| [`ci.yml`](./.github/workflows/ci.yml) | Every pull request and push to `main` | Type check, lint, `npm test`, and production build. Also reports known vulnerabilities in packages, without failing |
| [`live-services.yml`](./.github/workflows/live-services.yml) | Weekly, or started by hand | `npm run test:live` and `npm run test:e2e` |

### What is not tested

Most provider adapters have no automated test beyond the ones above, and optional API-key providers are only tested for the "no key" response (VirusTotal also for unknown hashes and rate limits). [`FEATURE_MATRIX.md`](./FEATURE_MATRIX.md) lists the status of each feature.

---

## 2. Test Suite Architecture

### A. Unit & UI Tests
- **`tests/unit/validators-and-sanitizers.test.ts`**:
  - Domain syntax & UTS#46 IDN Punycode (`münchen.de` -> `xn--mnchen-3ya.de`), rejection of IP literals and `.internal`/`.localhost` TLDs.
  - IPv4/IPv6 canonicalization and rejection of private/loopback/CGNAT/IMDS addresses from external OSINT lookups.
  - RFC 5322 email validation & local `disposable-email-domains` lookup (`mailinator.com`).
  - ITU-T E.164 phone parsing & numbering plan region metadata (`libphonenumber-js`).
  - MD5, SHA-1, SHA-256, and SHA-512 hex digest validation.
  - Spreadsheet formula-injection neutralization (`=CMD|...`, `+SUM`, `-2+3`, `@SUM`, leading spaces + `=`) and HTML/script/prototype-pollution stripping.
- **`tests/unit/ui-components.test.tsx`** (`jsdom`):
  - Verifies `ConfidenceBadge`, `SeverityBadge`, `ProviderStatusBadge` (`not_configured`), `FindingsTable` search filtering, attribute inspection, `Authorized Reveal` gate on redacted EXIF GPS findings, and `InvestigationWorkbench` rendering.

### B. Security & PostgreSQL RLS Regression Tests
- **`tests/security/ssrf-and-upload.test.ts`**:
  - Asserts `SsrfBlockedError` on `localhost`, `127.0.0.1`, `10.0.0.1`, `172.16.0.1`, `192.168.1.1`, `100.64.0.1`, `169.254.169.254` (AWS/GCP/Azure IMDS), `100.100.100.200`, `::1`, `::ffff:127.0.0.1`, `::ffff:169.254.169.254`, `64:ff9b::a9fe:a9fe` (NAT64), `2002:7f00:0001::1` (6to4), `fd00:ec2::254`, `metadata.google.internal`, `.corp`, integer-encoded IPs, non-HTTP schemes (`file:`, `ftp:`), embedded URL credentials, restricted ports (`22`, `6379`), and DNS-rebinding responses. Oversized HTTP bodies and socket timeouts are checked in `tests/live`.
  - Asserts `FileSecurityError` on `> 10 MiB` files, Windows PE/MZ executables, ELF binaries, active SVG/HTML files, and arbitrary ZIP/macro archives.
  - Verifies JPEG EXIF XSS stripping, default EXIF GPS coordinate redaction (`IMG-09`), mandatory justification + `audit_events` logging on GPS reveal, workspace duplicate image detection (`IMG-10`), and safe PDF/DOCX metadata parsing.
- **`tests/security/auth-and-rls.test.ts`**:
  - Spins up an isolated real PostgreSQL 16 engine via `@electric-sql/pglite` applying every migration.
  - Verifies `anon` PostgreSQL role cannot read `investigations` or `local_auth_credentials`.
  - Verifies ethical-use gate on signup, session revocation on logout, TOTP MFA enrollment/login, password reset session invalidation, and 5-attempt brute-force lockout.
  - Verifies User B returns `0` rows when querying User A's `investigations`, `cases`, and `findings` under `SET LOCAL ROLE authenticated`, cannot delete User A's records, cannot export User A's reports, and cannot escalate `system_role` to `'admin'`.

### C. Provider & Engine Integration Tests
- **`tests/integration/providers-and-engine.test.ts`**:
  - Verifies `public-profiles` distinguishes `found` vs `404` unregistered vs `429` rate-limited and attaches `confidence: "low"` + unverified-identity disclaimer.
  - Verifies all 9 API-key providers return `not_configured` when keys are unset, handle `429` rate limits cleanly, and classify HTTP `404` unknown hashes in VirusTotal as `unverified` (never `safe` or `clean`).
  - Verifies Universal Investigation Engine preserves partial findings when one provider fails, matches workspace IOCs (`THR-05`), and generates valid PDF (`%PDF-`), JSON, formula-safe CSV, and STIX 2.1 exports.

### D. Browser End-to-End Tests
- **`tests/e2e/sentinel.spec.ts`**:
  - Validates browser signup, workspace provisioning, live domain investigation execution, and cross-tenant HTTP `404` isolation.
