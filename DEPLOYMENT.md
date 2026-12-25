# Production Deployment Guide (`DEPLOYMENT.md`)

Sentinel OSINT runs on **Vercel** with a **hosted PostgreSQL** database such as Neon or Supabase. Both are required. Nothing else needs to run.

---

## 1. How It Runs in Production

- **Web and API (Vercel)**: serves the dashboard and `/api/*`. Security headers are set in [`next.config.ts`](./next.config.ts), and function time limits and `Cache-Control: no-store` for the API in [`vercel.json`](./vercel.json).
- **Database (PostgreSQL)**: holds all data. Every application table has `FORCE ROW LEVEL SECURITY`.
- **Migrations**: the app applies new files in [`supabase/migrations`](./supabase/migrations) by itself, the first time a new version connects to the database. Do **not** run them by hand as well: the app would try to apply them again and fail.

> **Without `DATABASE_URL`, data does not survive on Vercel.** The built-in PGlite database is only for local use, or for a single server with a persistent disk (`PGLITE_DATA_DIR`).

---

## 2. Deploy to Vercel

1. Create a PostgreSQL database and copy its connection string. The database user must be able to create tables and roles.
2. Import the repository into Vercel (`https://vercel.com/new`).
3. Set these environment variables for **Production**:
   - `DATABASE_URL=postgresql://...`
   - `SESSION_SECRET=<at least 32 random bytes in hex>`
   - `NEXT_PUBLIC_APP_URL=https://your-production-domain.com`
   - `RESEND_API_KEY` and `EMAIL_FROM`, for password reset emails. The default sender only delivers to your own Resend account address, so verify a domain first.
   - Optional provider keys from [`API_KEYS_SETUP.md`](./API_KEYS_SETUP.md).
4. For **Preview**, use a different `DATABASE_URL`, such as a separate Neon branch. A preview that shares the production database reads, changes and migrates production data.
5. Deploy, then check that `https://your-production-domain.com/api/health` returns `"status":"ok"` and `"persistentDatabase":true`.

### Optional: Supabase Auth
Built-in accounts work with any PostgreSQL database. To use Supabase Auth instead, also set `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_ANON_KEY`, and keep `DATABASE_URL` pointed at the Supabase database. MFA is not available in this mode.

### Optional: Background Worker
`npm run worker` deletes expired investigations and audit entries according to each workspace's retention settings. Without it, automatic deletion does not happen. It does not process investigations yet. Give it the same `DATABASE_URL` and `SESSION_SECRET` as the app.

---

## 3. Updating

1. Open a pull request. [CI](./.github/workflows/ci.yml) runs the type check, lint, tests and production build.
2. If the change adds a migration, back up the database before merging.
3. Merge into `main`. Vercel deploys it to production.

---

## 4. Pre-Launch Checklist
- [ ] `/api/health` reports `"persistentDatabase":true`.
- [ ] `SESSION_SECRET` is unique and at least 32 random bytes (the app refuses to start in production otherwise).
- [ ] `NEXT_PUBLIC_APP_URL` is the exact HTTPS address, so reset links work and session cookies are marked `Secure`.
- [ ] Previews use a different database from production.
- [ ] No provider key uses the `NEXT_PUBLIC_` prefix.
- [ ] You have read the known gaps in [`LIMITATIONS.md`](./LIMITATIONS.md).
