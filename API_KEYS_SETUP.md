# External Provider & API Keys Setup Guide (`API_KEYS_SETUP.md`)

Sentinel OSINT is designed for **zero-mock transparency**:
- **10 core OSINT adapters work immediately out of the box** without any external API keys (Cloudflare DoH, IANA/RIR RDAP, RIPEstat BGP ASN, SSRF-pinned Safe HTTP, TLS X.509 Inspector, `crt.sh` Certificate Transparency, Wayback Machine, GitHub/GitLab/Keybase/HackerNews public APIs, GLEIF Corporate LEI Registry, Local Identity/Phone Validator, and Local Sandboxed Media Forensics).
- **9 optional enrichment adapters** require server-side API credentials. When an API key is absent, Sentinel OSINT marks the provider as `not_configured` in `/integrations` and investigation runs—never fabricating fake threat scores.

> **Security Rule**: Never prefix secret provider keys with `NEXT_PUBLIC_`. All external OSINT API keys are read exclusively on the server via `src/lib/config/env.ts` and never sent to the browser.

---

## 1. Core Security & Infrastructure Variables

| Variable | Required in Prod | Purpose |
|---|---|---|
| `SESSION_SECRET` | **Yes** (`>= 32` chars) | Encrypts TOTP secrets via AES-256-GCM and hashes rate limit keys. Changing it breaks existing MFA enrollments. Generate with `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`. |
| `NEXT_PUBLIC_APP_URL` | Yes | Canonical public origin (e.g., `https://sentinel.yourdomain.com`) used for password reset links and secure cookies. |
| `DATABASE_URL` | **Yes** on Vercel | PostgreSQL connection string (Neon, Supabase or other). Without it, data does not survive on serverless hosts. |
| `RESEND_API_KEY`, `EMAIL_FROM` | For password resets | Sends password reset emails through Resend. |
| `NEXT_PUBLIC_SUPABASE_URL` | Optional | Set with the anon key to use Supabase Auth instead of built-in accounts. `DATABASE_URL` is still required. |
| `NEXT_PUBLIC_SUPABASE_ANON_KEY` | Optional | Supabase anonymous public JWT key (enforced by PostgreSQL RLS). |
| `REDIS_URL` | Optional | Redis connection URI (`redis://` or `rediss://`) read only by `worker/index.ts`. The app does not queue work to it yet, so setting it has no benefit today. |

---

## 2. Optional Threat Intelligence & Enrichment API Keys

Add any subset of the following variables to `.env.local` (local) or Vercel Encrypted Environment Variables (production):

### VirusTotal API v3 (`VIRUSTOTAL_API_KEY`)
- **Modules Enabled**: `THR-01` (File Hash Reputation), `THR-02` / `WEB-06` (URL Reputation), `DOM-09` (Domain Reputation), `THR-03` (IP Reputation).
- **Obtain Key**: Sign up at `https://www.virustotal.com/` -> Profile -> API Key.
- **Quota & Licensing**: Free public key allows 500 requests/day (4 req/min) for **non-commercial** research only. Commercial deployments require VirusTotal Enterprise.

### AbuseIPDB API v2 (`ABUSEIPDB_API_KEY`)
- **Modules Enabled**: `NET-07` / `THR-03` (Crowd-sourced IP Abuse Confidence & Report Count).
- **Obtain Key**: Register at `https://www.abuseipdb.com/account/api`.
- **Quota**: Free tier includes 1,000 checks/day.

### Google Safe Browsing Lookup API v4 (`GOOGLE_SAFE_BROWSING_API_KEY`)
- **Modules Enabled**: `WEB-07` (Phishing, Social Engineering & Malware URL Lists).
- **Obtain Key**: Enable *Safe Browsing API* in Google Cloud Console (`https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com`) and create a restricted API key.

### Have I Been Pwned API v3 (`HIBP_API_KEY`)
- **Modules Enabled**: `ID-04` (Authorized Email Breach Exposure Metadata — breach names, dates, and exposed data classes; **never** passwords).
- **Obtain Key**: Subscribe at `https://haveibeenpwned.com/API/Key`.

### IPinfo (`IPINFO_TOKEN`)
- **Modules Enabled**: `NET-06` (Coarse Network GeoIP, ASN, Privacy/VPN/Hosting Flags).
- **Obtain Key**: Create an account at `https://ipinfo.io/signup` (50,000 requests/month free tier).

### Shodan REST API (`SHODAN_API_KEY`)
- **Modules Enabled**: `NET-09` (Passive Indexed Service Observations & CPEs — zero active scanning by Sentinel).
- **Obtain Key**: `https://account.shodan.io/`.

### Censys Platform / Search v2 (`CENSYS_PAT` or `CENSYS_API_ID` + `CENSYS_API_SECRET`)
- **Modules Enabled**: `NET-09`, `NET-10` (Passive Host Certificate & Service Observations).
- **Obtain Key**: `https://search.censys.io/account/api`.

### abuse.ch ThreatFox (`THREATFOX_AUTH_KEY`)
- **Modules Enabled**: `THR-06` (Curated Malware & Botnet C2 IOC Feed Matching).
- **Obtain Key**: Obtain a free abuse.ch Auth-Key at `https://auth.abuse.ch/`.

### Brave Web Search API (`BRAVE_SEARCH_API_KEY`)
- **Modules Enabled**: `WEB-12`, `SOC-05`, `ORG-02` (Authorized Public Mention & Subdomain Discovery without HTML scraping).
- **Obtain Key**: `https://brave.com/search/api/`.

### GitHub Personal Access Token (`GITHUB_TOKEN`)
- **Modules Enabled**: Increases `public-profiles` GitHub API quota from 60 req/hr (unauthenticated) to 5,000 req/hr.
- **Obtain Key**: Fine-grained read-only public token at `https://github.com/settings/tokens` (no private scopes needed).

### Optional AI Summarization (`AI_API_KEY`, `AI_BASE_URL`, `AI_MODEL`)
- **Modules Enabled**: Citation-locked executive summary assistant on investigation pages (strictly optional; platform is 100% operational without AI).
- **Supported Endpoints**: Google Gemini (`AI_MODEL=gemini-2.5-flash`, default) or any OpenAI-compatible `/chat/completions` endpoint when `AI_BASE_URL` is set.

---

## 3. Verifying Provider Readiness
1. Start Sentinel OSINT (`npm run dev`).
2. Sign in and open **Integrations** (`/integrations`) or query `GET /api/providers`.
3. Each configured adapter transitions automatically from `not_configured` to `available`.
