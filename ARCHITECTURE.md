# Sentinel OSINT — System Architecture

## 1. Architectural Overview

**Sentinel OSINT** is a production-oriented, security-hardened Open Source Intelligence (OSINT) investigation platform built for lawful public-source research, defensive cybersecurity, authorized infrastructure reconnaissance, fraud analysis, and threat-intelligence correlation.

The platform follows a modular, layered architecture designed around four non-negotiable engineering principles:

1. **Verifiable Provenance & Epistemic Honesty**: Every finding records its exact provider adapter, query timestamp, observation timestamp, raw/normalized source reference, confidence classification (`confirmed`, `high`, `medium`, `low`, `unverified`), and sensitivity level. Unconfigured or failing providers are surfaced transparently (`not_configured`, `rate_limited`, `failed`, `partial`)—never masked with synthetic data.
2. **Defense-in-Depth Security**: All outbound network inspection passes through a centralized SSRF & DNS-rebinding guard with IP-pinned sockets. All database operations enforce both server-side authorization and PostgreSQL Row Level Security (RLS). All untrusted provider outputs, uploaded files, and exported reports undergo strict validation and sanitization.
3. **Provider Adapter Isolation**: Intelligence sources implement a uniform `OsintProvider<TInput, TResult>` contract with independent timeouts, sliding-window rate limits, bounded concurrency, and explicit user disclosure before sending identifiers to external third-party APIs.
4. **Dual-Runtime PostgreSQL Portability**: The persistence layer runs identical PostgreSQL DDL and RLS policies across **Supabase PostgreSQL** (production/cloud via `@supabase/ssr`) and **Embedded PostgreSQL 16** (`@electric-sql/pglite` persisted locally for zero-credential local execution and deterministic RLS integration testing). The active database/auth backend is explicitly reported via `/api/health` and the Settings/Integrations UI.

---

## 2. High-Level Component Diagram

```mermaid
flowchart TB
    subgraph Client["Next.js App Router UI (React 19 + TypeScript)"]
        Dash["Overview & Telemetry Dashboard"]
        Search["Universal Investigation Engine UI"]
        DomainMods["Specialized Intelligence Modules (Identity, Domain, Network, Web, Social, Threat, Media, Org)"]
        GraphUI["Interactive Entity Relationship Graph (@xyflow/react)"]
        CasesUI["Case Management, Evidence Library & Timeline"]
        ReportsUI["Report Builder (PDF, JSON, CSV, STIX 2.1)"]
    end

    subgraph Server["Next.js Route Handlers & Server Actions"]
        AuthGuard["Session, Workspace RBAC & Responsible-Use Guard"]
        InputVal["Zod Validation & Target Canonicalization"]
        RateLimit["Per-User & Per-Provider Rate Limiter (shared via PostgreSQL)"]
        Orchestrator["Investigation Orchestrator & Job Dispatcher"]
        ReportGen["Reporting & Export Engine (CSV-Safe, PDF, STIX 2.1)"]
    end

    subgraph Worker["Background Execution & Provider Framework"]
        Queue["Job Runner (Redis Queue / Bounded Async Worker)"]
        Registry["OsintProvider Adapter Registry"]
        SSRF["SSRF & DNS-Pinning Safe HTTP/TLS Client"]
        MediaBox["Sandboxed File Forensics (Magic Bytes, EXIF, Hash, PDF, OCR)"]
        GraphCorrelator["Evidence Deduplicator & Entity-Relationship Builder"]
    end

    subgraph Storage["Persistence & Security Boundary"]
        PG[("PostgreSQL (Supabase Cloud / Local PGlite PG16)\nRow Level Security Enabled")]
        Audit["Immutable Audit & Usage Event Log"]
    end

    Client --> AuthGuard
    AuthGuard --> InputVal
    InputVal --> RateLimit
    RateLimit --> Orchestrator
    Orchestrator --> Queue
    Queue --> Registry
    Registry --> SSRF
    Registry --> MediaBox
    Registry --> GraphCorrelator
    GraphCorrelator --> PG
    Orchestrator --> Audit
    ReportGen --> PG
```

---

## 3. Directory Structure

```text
d:\Sentinel OSINT\
├── supabase/
│   └── migrations/
│       ├── 0001_initial_schema.sql      # Full normalized PostgreSQL schema & indexes
│       └── 0002_rls_policies.sql        # Row Level Security policies & helper functions
├── src/
│   ├── app/                             # Next.js App Router pages & API route handlers
│   │   ├── (auth)/                      # Login, Signup (with ethical-use notice), Reset Password
│   │   ├── (dashboard)/                 # Protected workspace shell & 16 primary modules
│   │   │   ├── page.tsx                 # 1. Overview Dashboard
│   │   │   ├── search/                  # 2. Universal Search & Consent Disclosure
│   │   │   ├── investigations/          # 3. Investigations & Job Detail View
│   │   │   ├── identity/                # 4. Identity Intelligence
│   │   │   ├── domain/                  # 5. Domain & DNS Intelligence
│   │   │   ├── network/                 # 6. IP & Network Intelligence
│   │   │   ├── web/                     # 7. Website & URL Intelligence
│   │   │   ├── social/                  # 8. Social & Username OSINT
│   │   │   ├── threat/                  # 9. Threat Intelligence & IOC Tagging
│   │   │   ├── media/                   # 10. Image & Document Intelligence
│   │   │   ├── organization/            # 11. Organization & Business Intelligence
│   │   │   ├── graph/                   # 12. Investigation Graph (React Flow)
│   │   │   ├── evidence/                # 13. Evidence Library & Bookmarks
│   │   │   ├── cases/                   # Case Workspace (linked from navigation & cards)
│   │   │   ├── reports/                 # 14. Reports & Exports (PDF/JSON/CSV/STIX)
│   │   │   ├── integrations/            # 15. Integrations & Live Provider Readiness
│   │   │   └── settings/                # 16. Settings, Retention, MFA, Account Deletion
│   │   └── api/                         # Validated JSON REST route handlers
│   │       ├── auth/                    # Login, register, logout, password-reset, MFA, account delete
│   │       ├── health/                  # Operational readiness & DB/worker/provider check
│   │       ├── investigations/          # Create, list, inspect, cancel, rerun, delete
│   │       ├── cases/                   # Case CRUD, notes, timeline, linked investigations
│   │       ├── evidence/                # Bookmarking, citations, redaction toggle, tags
│   │       ├── graph/                   # Entity & relationship query, layout persistence, export
│   │       ├── media/                   # Safe multipart file inspection (EXIF, PDF, hashes, OCR)
│   │       ├── reports/                 # Generate & export PDF, JSON, CSV, STIX 2.1
│   │       ├── providers/               # Provider registry status, disclosures, quota telemetry
│   │       ├── ai/                      # Opt-in AI summary endpoint with prompt-injection guard
│   │       └── settings/                # Workspace, retention policy, audit log, profile
│   ├── components/
│   │   ├── layout/                      # Sidebar, Topbar, ThemeToggle, CommandSearch
│   │   ├── ui/                          # Accessible shadcn/ui primitives
│   │   ├── osint/                       # ConfidenceBadge, ProvenanceCard, ProviderConsentPanel
│   │   ├── graph/                       # React Flow custom entity nodes & edge inspectors
│   │   └── charts/                      # Recharts telemetry visualizations
│   └── lib/
│       ├── config/                      # Zod environment validation & runtime feature flags
│       ├── db/                          # Dual Supabase / PGlite PostgreSQL client & migrations runner
│       ├── auth/                        # Server-side session verification, RBAC, password/TOTP crypto
│       ├── security/                    # SSRF guard, DNS-pinning agent, CSV-safe, sanitizer, rate-limit, audit
│       ├── providers/                   # OsintProvider contract + 19 modular provider adapters
│       ├── engine/                      # Universal Investigation Engine, normalizer, graph extractor
│       ├── media/                       # Magic-byte validator, EXIF, dHash, PDF/OOXML metadata, OCR
│       ├── reports/                     # PDF generator, CSV formula-safe serializer, STIX 2.1 builder
│       └── ai/                          # Optional AI interpretation service with strict untrusted-data fencing
├── worker/
│   └── index.ts                         # Standalone Node.js worker for long-running queued jobs
├── tests/
│   ├── unit/                            # Input validators, normalizers, CSV-safe, sanitizers
│   ├── security/                        # SSRF, DNS rebinding, RLS isolation, authz, upload abuse
│   ├── integration/                     # Provider adapters, investigation engine, exports, API routes
│   └── e2e/                             # Playwright browser workflow & responsive navigation tests
└── IMPLEMENTATION_TRACKER.json          # Machine-readable milestone and task verification ledger
```

---

## 4. Database Schema & Multi-Tenant Isolation

All tables reside in PostgreSQL with UUID primary keys (`gen_random_uuid()`), strict foreign-key constraints, `created_at` / `updated_at` timestamps, strategic B-tree and GIN (`JSONB`) indexes, and PostgreSQL Row Level Security (`ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY`).

Core relational entities:
- `profiles`: Linked 1:1 with authenticated users; stores display name, system role (`analyst` | `admin` — immutable from client inputs), MFA enrollment state, ethical-use acceptance timestamp.
- `workspaces` & `workspace_members`: Multi-tenant isolation boundary supporting personal analyst workspaces and role-based team collaboration (`owner`, `admin`, `analyst`, `viewer`).
- `investigations`, `investigation_targets`, `investigation_jobs`: Tracks target type, normalized value, explicit scope/authorization statement, consented providers, job lifecycle (`queued`, `running`, `completed`, `partial`, `cancelled`, `failed`), and cancellation tokens.
- `provider_executions`: Granular per-provider telemetry (`available`, `not_configured`, `running`, `completed`, `partial`, `rate_limited`, `failed`, `unsupported`), latency, HTTP status, rate-limit headers, and error details.
- `findings` & `evidence_sources`: Normalized intelligence records with category, severity/posture, confidence level, sensitivity flag (`public`, `sensitive_redacted`, `restricted`), timestamps, bookmark flag, tags, and cryptographic source citation hashes.
- `entities` & `entity_relationships`: Typed graph vertices (`domain`, `ip`, `asn`, `url`, `public_profile`, `organization`, `email`, `file_hash`, `certificate`, `evidence_source`) and directed edges with confidence, verification status, and foreign key to backing `evidence_sources`.
- `investigation_entities` & `investigation_relationships`: Links recording which investigations observed each shared vertex and edge. A trigger removes a vertex or edge when its last link is deleted.
- `cases`, `case_investigations`, `case_notes`: Isolated case workspaces (`draft`, `active`, `completed`, `archived`) with non-predictable UUIDv4 identifiers, timeline events, investigator ownership, and authorization notes.
- `reports` & `report_exports`: Immutable snapshots of generated reports and export artifacts (`pdf`, `json`, `csv`, `stix`).
- `provider_configuration`: Workspace-scoped metadata (never exposing secret keys to browsers).
- `usage_events`, `audit_events`, `retention_policies`: Tamper-evident operational telemetry, security audit trails for privileged/destructive operations, and automated hard-deletion retention rules.

---

## 5. Execution Lifecycle of an Investigation

1. **Target Classification & Canonicalization**: Analyst enters an indicator (or uploads a file) in Universal Search or a specialized module, specifies **Investigation Scope & Purpose**, and reviews the **Third-Party Provider Disclosure** listing exactly which external APIs will receive the indicator.
2. **Server-Side Authorization & Rate Check**: Route handler validates session, workspace membership, per-user quota, and target safety (e.g., blocking private/internal IPs or localhost URLs before external submission).
3. **Concurrent Bounded Execution**: Eligible consented adapters execute concurrently via `p-limit` (default max 4 concurrent adapters per job) with per-adapter `AbortSignal.timeout(...)` and user-initiated cancellation support.
4. **Normalization, Deduplication & Graph Extraction**: Adapter outputs map into canonical `NormalizedFinding`, `ExtractedEntity`, and `ExtractedRelationship` structures. Duplicate records are merged while preserving all distinct `evidence_sources` citations.
5. **Partial-Failure Resilience**: If one provider times out or returns `429 Too Many Requests`, its `provider_executions` row records `failed` or `rate_limited` while all succeeded providers persist normally (`investigation.status = 'partial'`).

---

## 6. Risk Register

| Risk ID | Risk Description | Likelihood | Impact | Architectural Mitigation |
|---|---|---|---|---|
| R-01 | SSRF or DNS rebinding via URL/redirect/TLS inspection targeting internal networks or cloud IMDS (`169.254.169.254`) | High | Critical | Pre-flight DNS resolution, full IPv4/IPv6/NAT64/mapped-IPv6 CIDR blocklist, IP-pinned custom `http.Agent`/`https.Agent`, manual hop-by-hop redirect validation, port allowlist, response byte cap. |
| R-02 | Cross-tenant data leakage via predictable IDs or missing server filters | Medium | Critical | Non-sequential UUIDv4 keys, mandatory server-side workspace membership checks on every query/mutation, plus enforced PostgreSQL RLS policies verified by automated tests. |
| R-03 | False identity attribution from coincidental username or email matches | High | High | Explicit `unverified` / `low` confidence classification on handle matches; UI safeguards prohibiting automatic person-level merging; mandatory analyst verification status on graph edges. |
| R-04 | Malicious file upload (polyglot, zip bomb, macro-bearing doc, SVG XSS, huge EXIF) | Medium | High | Strict 10 MB byte cap, magic-byte header verification, safe pure-JS/sandboxed binary parsing (`execFile` with `shell: false`), zero macro/JS execution, immediate temp cleanup, default GPS coordinate redaction. |
| R-05 | Spreadsheet formula injection in CSV exports | Medium | High | Dedicated CSV cell neutralizer prefixing `'` on leading `=`, `+`, `-`, `@`, `\t`, `\r`, `\n` characters before RFC 4180 quoting. |
| R-06 | Prompt injection from untrusted webpage titles/WHOIS strings into optional AI summary | Medium | Medium | AI layer disabled by default, requires explicit opt-in consent, wraps evidence as structured untrusted JSON data blocks with strict system instructions prohibiting instruction-following or source fabrication. |
| R-07 | Upstream free-tier rate limiting (`crt.sh`, RDAP, VirusTotal, RIPEstat) | High | Low | Per-provider token buckets, short timeouts, graceful `rate_limited` status reporting, partial-result preservation. |
