# Operational, Epistemic & Legal Limitations (`LIMITATIONS.md`)

Sentinel OSINT is built around **epistemic honesty** and **strict defensive/lawful boundaries**. Analysts and stakeholders relying on Sentinel OSINT reports must understand the following technical, legal, and evidentiary constraints.

---

## 1. Epistemic & Analytical Limitations

1. **Handle Coincidence Is Not Personal Attribution (`ID-05`, `ID-09`, `SOC-01`–`SOC-08`)**:
   - Finding the same username string (e.g., `@alex`) on GitHub, GitLab, Keybase, and HackerNews does **not** prove those accounts belong to the same human being. Handle matches default to `low` confidence (`coincidental_match`) unless corroborated by explicit bidirectional links or cryptographic proofs.
2. **Unseen Indicators Are `Unverified`, Never `Safe` (`THR-01`–`THR-09`)**:
   - When a file hash, domain, IP, or URL returns `404 Not Found` or `0` detections in VirusTotal or ThreatFox, Sentinel OSINT classifies the result as `unverified` or `no_detections_observed`—never conclusive proof that an artifact is benign. Novel or targeted malware regularly has zero prior public telemetry.
3. **Unconfigured or Rate-Limited Providers Are Coverage Gaps, Not Negative Results**:
   - Optional API-key providers (`virustotal`, `abuseipdb`, `hibp`, `shodan`, `censys`, `ipinfo`, `google-safe-browsing`, `brave-search`, `threatfox`) require user-supplied credentials. When `not_configured` or `rate_limited` (`HTTP 429`), exported PDF and JSON reports explicitly list those providers and their status so readers do not mistake unqueried sources for clean results.
4. **IP Geolocation Is Coarse Network Allocation Only (`NET-06`)**:
   - GeoIP coordinates and country codes reflect ISP/RIR routing registry blocks, anycast POPs, VPNs, or CDN edges—**never** the physical street address or real-time location of an individual.
5. **Point-in-Time DNS, TLS & RDAP Volatility**:
   - Fast-flux DNS, CDN IP rotation, and WHOIS/RDAP privacy redaction (GDPR/ICANN policy) mean point-in-time observations only reflect public state at `queried_at`.

---

## 2. Intentional Security & Privacy Non-Features

By architectural design and ethical mandate, Sentinel OSINT **refuses** to implement:
- **No Unauthorized Active Port/Vulnerability Scanning**: Sentinel never runs `nmap`, `masscan`, directory brute-forcing, or exploit payloads against arbitrary targets. Passive service observations (`NET-09`) come strictly from licensed passive indexes (Shodan/Censys) when configured. The asset inventory (`NET-12`) is a list only: ownership is not verified.
- **No Login / Account-Recovery / Carrier Enumeration**: Sentinel never probes `"Forgot Password"` forms, login endpoints, private HLR/SS7 telecom subscriber databases, or private social graphs.
- **No Plaintext Password or Breach Dump Retrieval**: Authorized breach exposure checks (`ID-04` via HIBP v3) retrieve breach metadata only—never credential dumps or plaintext passwords.
- **No CAPTCHA, Turnstile, Paywall, or Auth Circumvention**: Sentinel respects access controls, rate limits, and anti-bot protections on all third-party services (including the inspiration reference site `https://osint.hackunderway.io/panel`, whose private authenticated pages were never bypassed or accessed).
- **No Facial Recognition or Biometric Surveillance (`IMG-01`–`IMG-10`)**: Image forensics is strictly bounded to cryptographic digests, perceptual `dHash` duplicate correlation, local OCR, and EXIF/XMP metadata with **GPS coordinates redacted by default**.

---

## 3. Infrastructure & Runtime Constraints

- **Local Embedded PostgreSQL (`PGlite`) vs Hosted PostgreSQL**:
  - Out of the box without cloud credentials, Sentinel runs real PostgreSQL 16 + RLS locally via `@electric-sql/pglite` in `.data/pg` (single-node process lock). Multi-instance horizontal scaling on Vercel requires a hosted PostgreSQL database (`DATABASE_URL`).
- **Inline Bounded Execution**:
  - Investigations always run inside the web request, with bounded concurrency (`p-limit(4)`) and per-provider timeouts (`7–12s`). Setting `REDIS_URL` does not change this.
- **Local OCR Language Pack**:
  - Optional local OCR (`tesseract.js`) fetches/caches standard trained language data on first invocation if not pre-cached locally and enforces a 15-second timeout so stalled OCR never blocks forensic hashing or EXIF inspection.

---

## 4. Known Gaps

Parts of the app that do not work fully yet:

- **Background worker**: `npm run worker` can read investigations from a Redis queue, but the app never adds any. It also opens the local PGlite data folder even when `DATABASE_URL` is set, so do not run it at the same time as a local app that uses that folder.
- **Automatic retention**: "Automatically hard-delete expired investigations" only runs in that worker. On a Vercel-only deployment nothing is deleted automatically. "Run Retention Purge Now" in Settings does work.
- **GPS redaction setting**: "Redact EXIF GPS coordinates by default" has no effect. Coordinates are always redacted.
- **Upload size on Vercel**: the app accepts files up to 10 MiB, but Vercel Functions reject request bodies above about 4.5 MB.
- **Interrupted investigations**: if the server stops or saving fails partway, an investigation can stay marked as running.
- **Interrupted sign-up**: if the server fails between creating the profile and saving the password, that email address can neither sign in nor register again.
- **PDF reports**: characters outside Latin-1, such as Bangla, print as `?`, and very long words such as URLs are cut off. JSON and CSV exports are complete.
- **Large pages**: web pages over 1 MiB fail instead of being inspected in part.
- **Supabase Auth mode**: MFA is only available with the built-in accounts.
- **Vercel previews**: a preview that shares the production `DATABASE_URL` reads, changes and migrates production data. Use a separate database for previews.
