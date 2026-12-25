# Sentinel OSINT — Advanced All-in-One Intelligence Platform

[![CI](https://github.com/PrattayDev/sentinel-osint-v2/actions/workflows/ci.yml/badge.svg)](https://github.com/PrattayDev/sentinel-osint-v2/actions/workflows/ci.yml)

Sentinel OSINT is a security-hardened, centralized Open-Source Intelligence (OSINT) and defensive threat-investigation workspace built for lawful public-source reconnaissance, cybersecurity defense, fraud research, infrastructure verification, and provenance-backed reporting.

> **Responsible & Lawful Use Notice**: Sentinel OSINT operates strictly on publicly available registries, authorized APIs, and analyst-supplied evidence. It does **not** perform unauthorized active port scanning, credential stuffing, account-recovery enumeration, plaintext password retrieval, CAPTCHA/access-control circumvention, or biometric facial recognition.

---

## Core Capabilities

- **16 Specialized Investigative Workbenches**:
  1. **Overview** — Live operational telemetry, active/completed/partial job metrics, findings distribution, provider readiness, quota usage, and recent audit activity.
  2. **Universal Search** — Auto-detecting multi-source indicator engine across domains, public IPs, URLs, emails, handles, E.164 phone numbers, cryptographic hashes, and legal entities.
  3. **Investigations** — Saved runs, partial/failed job inspection, re-runs, and case linking.
  4. **Identity Intelligence** — RFC 5322 email validation, disposable provider detection (`disposable-email-domains`), SPF/DMARC posture, ITU-T E.164 phone numbering plan metadata (`libphonenumber-js`), and optional HIBP breach exposure checks.
  5. **Domain & Authoritative DNS Intelligence** — IDN/Punycode canonicalization, Cloudflare DoH (`A`, `AAAA`, `MX`, `NS`, `TXT`, `CNAME`, `SOA`, `CAA`, `DNSSEC`), IANA RFC 9224 RDAP registration, X.509 TLS inspection, `crt.sh` Certificate Transparency & passive subdomain discovery, and HTTP security header analysis.
  6. **IP & Network Intelligence** — IPv4/IPv6 validation, RIR RDAP allocation & network holder lookup, RIPEstat BGP ASN & prefix metadata, reverse DNS (`PTR`), coarse network GeoIP (with non-precision safeguards), and optional AbuseIPDB / IPinfo / Shodan / Censys enrichment.
  7. **Website & URL Intelligence** — SSRF-guarded & DNS-rebinding-pinned HTTP redirect-chain inspector, security headers, `/.well-known/security.txt` (RFC 9116), passive technology fingerprinting, Internet Archive Wayback snapshots, and optional VirusTotal / Google Safe Browsing checks.
  8. **Social & Public Handle Intelligence** — Official public API verification across GitHub, GitLab, Keybase, and HackerNews with strict separation between confirmed profiles, unregistered (`404`) handles, and rate-limited (`429`) checks—never conflating handle strings with verified personal identity.
  9. **Threat Intelligence** — Workspace IOC Watchlist (`THR-05`), multi-provider verdict comparison (`THR-09`), deterministic defensive posture summary (`THR-10`), and optional VirusTotal v3, AbuseIPDB v2, Safe Browsing v4, and abuse.ch ThreatFox enrichment. Unseen file hashes (`404`) are classified as `unverified`, never `safe`.
  10. **Image & Document Forensics** — Sandboxed 10 MiB local inspection computing MD5/SHA-1/SHA-256, 64-bit perceptual `dHash`, EXIF/XMP/IPTC extraction (**EXIF GPS coordinates redacted by default** behind audited reveal), safe PDF & OOXML metadata inspection without macro/JS execution, optional local Tesseract OCR, and workspace duplicate media detection.
  11. **Organization Intelligence** — Zero-key GLEIF Global LEI Registry corporate entity & direct subsidiary lookup, plus official GitHub organization verification.
  12. **Investigation Graph** — Interactive `@xyflow/react` relationship graph with entity-type filtering, confidence inspection, analyst verification status on relationships, and JSON/SVG export.
  13. **Cases** — Multi-investigation case management, analyst notes, status lifecycle (`draft`, `active`, `completed`, `archived`), and chronological event timelines.
  14. **Evidence Library** — Centralized source citations, SHA-256 response hashes, bookmarking, and provenance tracking.
  15. **Reports & Exports** — Structured PDF (`pdf-lib`), JSON, spreadsheet-formula-safe CSV, and STIX 2.1 indicator bundle exports.
  16. **Integrations & Settings** — Live provider configuration matrix, TOTP MFA with recovery codes, workspace retention policies, and hard account deletion. (Authorized assets are listed under Network Intelligence; ownership is not verified.)

---

## Technology Stack

| Layer | Technologies |
|---|---|
| **Frontend** | Next.js 15 (App Router), React 19, TypeScript 5.8, Tailwind CSS, Lucide Icons, TanStack Table v8, React Hook Form + Zod, Recharts, React Flow (`@xyflow/react`) |
| **Backend & Security** | Next.js Server Route Handlers, TypeScript Service Layer, SSRF & DNS-Rebinding Guard (`node:dns` + IP-pinned sockets), `scrypt` + AES-256-GCM + RFC 6238 TOTP, Formula-Safe CSV Serializer |
| **Database & Auth** | PostgreSQL 16 with `FORCE ROW LEVEL SECURITY` (`supabase/migrations/*.sql`) running seamlessly on **Supabase PostgreSQL + Supabase Auth** or embedded local **PGlite PostgreSQL 16** (`.data/pg`) |
| **Queue & Worker** | Investigations run inline with bounded concurrency (`p-limit`). An optional Node.js worker (`worker/index.ts`) runs retention clean-up; the app does not send it investigations yet |
| **Testing** | Vitest, React Testing Library, Playwright E2E |

---

## Quick Start (Local Development)

### 1. Prerequisites
- **Node.js** `22.22` or later (also `24.15+` or `26+`), which the test tools need
- **npm** `>= 10`

### 2. Install & Migrate
```bash
cp .env.example .env.local
npm install
npm run db:migrate
```
> By default, if `DATABASE_URL` is unset, Sentinel OSINT automatically initializes a real persistent PostgreSQL 16 database in `.data/pg` via `@electric-sql/pglite` and applies every file in `supabase/migrations/` with full Row-Level Security (`FORCE ROW LEVEL SECURITY`).

### 3. Start Application (and Optional Worker)
```bash
npm run dev
# Optional: retention clean-up. Stop the app first unless DATABASE_URL is set:
npm run worker
```
Open `http://localhost:3000`, switch to **Create Account**, accept the Lawful & Responsible-Use Attestation, and launch an investigation—10 core OSINT adapters work immediately with **zero external API keys**.

### 4. Run Verification & Acceptance Tests
```bash
npm run typecheck
npm test
npm run build
# Need internet access, because they call real outside services:
npm run test:live
npm run test:e2e
```

---

## Documentation Index

- [`ARCHITECTURE.md`](./ARCHITECTURE.md) — System architecture, data flow, dual PostgreSQL/RLS engine, and worker topology.
- [`SECURITY_MODEL.md`](./SECURITY_MODEL.md) — Threat model, SSRF/DNS-rebinding defenses, RLS policies, upload sandboxing, and privacy safeguards.
- [`FEATURE_MATRIX.md`](./FEATURE_MATRIX.md) — Honest status of every OSINT feature (tested, built, or planned) and reference-portal inspiration matrix.
- [`INTEGRATIONS.md`](./INTEGRATIONS.md) — Technical adapter specifications, rate limits, licensing, and data-sent disclosures across all 19 providers.
- [`API_KEYS_SETUP.md`](./API_KEYS_SETUP.md) — Step-by-step instructions to configure optional external threat-intelligence API keys.
- [`TESTING.md`](./TESTING.md) — Unit, security, RLS, integration, and Playwright E2E test suites.
- [`DEPLOYMENT.md`](./DEPLOYMENT.md) — Production deployment guide for Vercel and hosted PostgreSQL.
- [`LIMITATIONS.md`](./LIMITATIONS.md) — Known gaps, OSINT constraints, unconfigured-key boundaries, and ethical non-features.
