# Operational, Epistemic & Legal Limitations (`LIMITATIONS.md`)

Sentinel OSINT is built around **epistemic honesty** and **strict defensive/lawful boundaries**. Analysts and stakeholders relying on Sentinel OSINT reports must understand the following technical, legal, and evidentiary constraints.

---

## 1. Epistemic & Analytical Limitations

1. **Handle Coincidence Is Not Personal Attribution (`ID-05`, `ID-09`, `SOC-01`–`SOC-10`)**:
   - Finding the same username string (e.g., `@alex`) on GitHub, GitLab, Keybase, and HackerNews does **not** prove those accounts belong to the same human being. Handle matches default to `low` confidence (`coincidental_match`) unless corroborated by explicit bidirectional links or cryptographic proofs.
2. **Unseen Indicators Are `Unverified`, Never `Safe` (`THR-01`–`THR-09`)**:
   - When a file hash, domain, IP, or URL returns `404 Not Found` or `0` detections in VirusTotal or ThreatFox, Sentinel OSINT classifies the result as `unverified` or `no_detections_observed`—never conclusive proof that an artifact is benign. Novel or targeted malware regularly has zero prior public telemetry.
3. **Unconfigured or Rate-Limited Providers Are Coverage Gaps, Not Negative Results**:
   - Optional API-key providers (`virustotal`, `abuseipdb`, `hibp`, `shodan`, `censys`, `ipinfo`, `google-safe-browsing`, `brave-search`, `threatfox`) require user-supplied credentials. When `not_configured` or `rate_limited` (`HTTP 429`), exported PDF and JSON reports explicitly list those providers under *Incomplete Coverage* so readers do not mistake unqueried sources for clean results.
4. **IP Geolocation Is Coarse Network Allocation Only (`NET-06`)**:
   - GeoIP coordinates and country codes reflect ISP/RIR routing registry blocks, anycast POPs, VPNs, or CDN edges—**never** the physical street address or real-time location of an individual.
5. **Point-in-Time DNS, TLS & RDAP Volatility**:
   - Fast-flux DNS, CDN IP rotation, and WHOIS/RDAP privacy redaction (GDPR/ICANN policy) mean point-in-time observations only reflect public state at `queried_at`.

---

## 2. Intentional Security & Privacy Non-Features

By architectural design and ethical mandate, Sentinel OSINT **refuses** to implement:
- **No Unauthorized Active Port/Vulnerability Scanning**: Sentinel never runs `nmap`, `masscan`, directory brute-forcing, or exploit payloads against arbitrary targets. Passive service observations (`NET-09`) come strictly from licensed passive indexes (Shodan/Censys) when configured, and asset inventory (`NET-12`) requires DNS `TXT` ownership verification.
- **No Login / Account-Recovery / Carrier Enumeration**: Sentinel never probes `"Forgot Password"` forms, login endpoints, private HLR/SS7 telecom subscriber databases, or private social graphs.
- **No Plaintext Password or Breach Dump Retrieval**: Authorized breach exposure checks (`ID-04` via HIBP v3) retrieve breach metadata only—never credential dumps or plaintext passwords.
- **No CAPTCHA, Turnstile, Paywall, or Auth Circumvention**: Sentinel respects access controls, rate limits, and anti-bot protections on all third-party services (including the inspiration reference site `https://osint.hackunderway.io/panel`, whose private authenticated pages were never bypassed or accessed).
- **No Facial Recognition or Biometric Surveillance (`IMG-01`–`IMG-10`)**: Image forensics is strictly bounded to cryptographic digests, perceptual `dHash` duplicate correlation, local OCR, and EXIF/XMP metadata with **GPS coordinates redacted by default**.

---

## 3. Infrastructure & Runtime Constraints

- **Local Embedded PostgreSQL (`PGlite`) vs Cloud Supabase**:
  - Out of the box without cloud credentials, Sentinel runs real PostgreSQL 16 + RLS locally via `@electric-sql/pglite` in `.data/pg` (single-node process lock). Multi-instance horizontal scaling on Vercel requires configuring external Supabase PostgreSQL (`NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`).
- **Inline Bounded Execution vs Redis Worker**:
  - Without `REDIS_URL`, investigations execute inline with bounded concurrency (`p-limit(4)`) and strict per-provider timeouts (`7–12s`). High-volume batch workloads or slow upstream CT log queries (`crt.sh`) benefit from configuring `REDIS_URL` and running the dedicated `npm run worker` process.
- **Local OCR Language Pack**:
  - Optional local OCR (`tesseract.js`) fetches/caches standard trained language data on first invocation if not pre-cached locally and enforces a 15-second timeout so stalled OCR never blocks forensic hashing or EXIF inspection.
