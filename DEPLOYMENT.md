# Production Deployment Guide (`DEPLOYMENT.md`)

Sentinel OSINT is architected for hybrid cloud deployment using **Vercel** (Next.js App Router frontend & serverless API routes), **Supabase** (managed PostgreSQL 16 + Auth + Row-Level Security), and an optional standalone **Node.js Worker** + **Redis** queue for long-running background jobs.

---

## 1. Architecture Overview in Production

1. **Web & API Tier (Vercel)**:
   - Serves the Next.js 15 App Router dashboard and `/api/*` endpoints.
   - Configured via [`vercel.json`](./vercel.json) with strict `Cache-Control: no-store` on `/api/*`, security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`) in [`next.config.ts`](./next.config.ts), and 30–60s function timeouts for synchronous lookups and PDF report rendering.
2. **Database & Tenant Isolation Tier (Supabase PostgreSQL)**:
   - Hosts all 21 application tables with `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`.
   - Apply migrations in strict order:
     1. [`supabase/migrations/0001_initial_schema.sql`](./supabase/migrations/0001_initial_schema.sql)
     2. [`supabase/migrations/0002_rls_policies.sql`](./supabase/migrations/0002_rls_policies.sql)
3. **Background Worker Tier (Railway / Render / Fly.io / Cloud Run Worker)**:
   - Runs `npm run worker` ([`worker/index.ts`](./worker/index.ts)) connected to `REDIS_URL` (e.g., Upstash Redis or managed Redis) to process queued multi-provider investigations outside serverless execution limits.

> **Important Serverless Note**: Do **not** rely on local embedded PGlite (`.data/pg`) on ephemeral serverless filesystems (such as Vercel Functions). Always configure `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_ANON_KEY`, and `SUPABASE_SERVICE_ROLE_KEY` for cloud deployments, or deploy on a persistent container/VM with a mounted volume (`PGLITE_DATA_DIR`).

---

## 2. Step-by-Step Cloud Deployment

### Step 1: Provision Supabase PostgreSQL
1. Create a new Supabase project (`https://supabase.com/dashboard`).
2. Open the Supabase SQL Editor (or use `supabase db push`) and execute:
   - `supabase/migrations/0001_initial_schema.sql`
   - `supabase/migrations/0002_rls_policies.sql`
3. Copy `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_ANON_KEY`, and `SUPABASE_SERVICE_ROLE_KEY`.

### Step 2: Deploy Next.js App to Vercel
1. Import the repository into Vercel (`https://vercel.com/new`).
2. Configure **Encrypted Environment Variables** (Production & Preview):
   - `NODE_ENV=production`
   - `SESSION_SECRET=<at least 32 cryptographically random hex bytes>`
   - `NEXT_PUBLIC_APP_URL=https://your-production-domain.com`
   - `NEXT_PUBLIC_SUPABASE_URL=...`
   - `NEXT_PUBLIC_SUPABASE_ANON_KEY=...`
   - `SUPABASE_SERVICE_ROLE_KEY=...`
   - Optional `REDIS_URL=...`
   - Any optional OSINT API keys from [`API_KEYS_SETUP.md`](./API_KEYS_SETUP.md) (`VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `HIBP_API_KEY`, etc.).
3. Deploy and verify `GET https://your-production-domain.com/api/health` returns `{"status":"ok"}`.

### Step 3: Deploy Optional Background Worker (When `REDIS_URL` Is Configured)
1. Provision a small Node.js 22 container/service on Railway, Render, Fly.io, or Google Cloud Run Jobs/Services using the same repository.
2. Set start command:
   ```bash
   npm run worker
   ```
3. Provide the identical `SESSION_SECRET`, Supabase credentials, `REDIS_URL`, and OSINT provider API keys.

---

## 3. Pre-Launch Security Checklist
- [ ] `SESSION_SECRET` is unique and `>= 32` random bytes (enforced automatically by `getEnv()` in `NODE_ENV=production`).
- [ ] Zero secret provider keys use the `NEXT_PUBLIC_` prefix.
- [ ] `0002_rls_policies.sql` is applied and `FORCE ROW LEVEL SECURITY` is active on all workspace tables.
- [ ] `NEXT_PUBLIC_APP_URL` matches the exact HTTPS domain so CSRF `Origin` checks pass for legitimate browser requests and reject cross-origin POST/PATCH/DELETE calls.
