# Sentinel OSINT — Reference Verification & Complete OSINT Feature Matrix

## Part 1: Reference Website Inspection Matrix (`https://osint.hackunderway.io/panel`)

Inspected via normal permitted HTTP GET on `2026-10-29` (`https://osint.hackunderway.io/panel` -> HTTP redirect to `https://osint.hackunderway.io/index.php`). No authentication bypass, Turnstile circumvention, or private page access was attempted.

| Reference Capability / Element | Reference Verification Status | Sentinel OSINT Status | Notes |
|---|---|---|---|
| Combined Login & Registration authentication gate | **Publicly verified** | **Built** | Visible on `index.php`; implemented in Sentinel at `/login` with scrypt + PostgreSQL RLS / Supabase Auth. |
| Monitored system notice & ethical/responsible-use acceptance checkbox | **Publicly verified** | **Built** | Enforced server-side via Zod (`acceptEthicalUse: z.literal(true)`) and persisted in `profiles.ethical_use_accepted_at`. |
| Password generator & show/hide toggle on registration | **Publicly verified** | **Built** | Implemented using CSPRNG `crypto.getRandomValues` + visibility toggle in `/login`. |
| Forgot-password workflow link | **Publicly verified** | **Built** | Implemented via `/api/auth/reset-password` with SHA-256 hashed tokens and automatic prior-session revocation. |
| Authenticated internal dashboard layout & exact private tools | **Not publicly verifiable** | **Built** (Original Sentinel feature) | Private reference pages were not accessed; Sentinel implements an original 16-section defensive OSINT workspace. |
| Visual entity-relationship graph investigation workflow | **Not publicly verifiable** | **Built** (Original Sentinel feature) | Implemented originally in Sentinel (`/graph`) via `@xyflow/react` with confidence & provenance tracking. |
| Email, Username, Phone, IP, Domain, Web, Threat, Media, and Org OSINT | **Not publicly verifiable** | **Built** (Original Sentinel feature) | Implemented originally across 19 adapters. Missing or failed lookups are reported as such, never filled in. |

---

## Part 2: Complete Sentinel OSINT Feature Matrix

> **Status**
> - `tested`: an automated test checks this feature
> - `tested (live)`: a test checks it against the real outside service (run weekly, not on every change)
> - `built`: the code exists, but no automated test checks it
> - `needs key`: returns `not_configured` until you add an API key. Tests confirm that response, but not real lookups
> - `planned`: not built
>
> For current results, see the [test runs on GitHub](https://github.com/PrattayDev/sentinel-osint-v2/actions).

### 5.1 Identity Intelligence
| ID | Feature Name | Priority | Status | Provider Adapter | API Key Required | Free/Paid Dependency | Known Limitation |
|---|---|---|---|---|---|---|---|
| ID-01 | Email syntax and domain validation | P0 | `tested` | `local-identity` | No | Free (Local) | Validates RFC 5322 syntax & IDN punycode; never probes SMTP mailboxes. |
| ID-02 | MX/SPF/DMARC analysis | P0 | `built` | `cloudflare-doh` | No | Free (Public DoH) | Requires outbound HTTPS to `cloudflare-dns.com`. |
| ID-03 | Disposable email detection | P1 | `tested` | `local-identity` | No | Free (Maintained dataset) | Custom domains outside dataset are reported as unlisted, not guaranteed permanent. |
| ID-04 | Authorized breach exposure checks | P1 | `built`, needs key | `hibp` | Yes (`HIBP_API_KEY`) | Paid (HIBP v3 subscription) | Requires paid HIBP v3 key; never retrieves plaintext passwords or raw dumps. |
| ID-05 | Username discovery | P1 | `built` | `public-profiles` | Optional (`GITHUB_TOKEN`) | Free (Official public APIs) | Queries official public APIs (GitHub, GitLab, Keybase, HackerNews); handle match never asserts human identity. |
| ID-06 | Public profile URL verification | P1 | `built` | `safe-http` | No | Free | Login-walled URLs are reported honestly without auth bypass. |
| ID-07 | Phone format validation | P1 | `tested` | `local-identity` | No | Free (`libphonenumber-js`) | Format/length validation only; no active line or HLR check. |
| ID-08 | Phone country/numbering metadata | P1 | `tested` | `local-identity` | No | Free (ITU numbering plan) | Reflects ITU numbering plan allocation, never subscriber identity or carrier porting. |
| ID-09 | Public identity correlation | P2 | `built` | `orchestrator` + `/graph` | No | Free (Local DB) | Uncertainty-aware (`coincidental_match` vs `analyst_verified`). |
| ID-10 | Email security posture summary | P1 | `built` | `cloudflare-doh` | No | Free | Derived from public MX, SPF (`-all`/`~all`), DMARC (`p=`), and MTA-STS records. |

### 5.2 Domain and DNS Intelligence
| ID | Feature Name | Priority | Status | Provider Adapter | API Key Required | Free/Paid Dependency | Known Limitation |
|---|---|---|---|---|---|---|---|
| DOM-01 | Domain validation and normalization | P0 | `tested` | `local-identity` | No | Free (Local IDN/UTS#46) | Blocks internal `.local`/`.internal`/`.corp` TLDs and IP literals. |
| DOM-02 | A/AAAA lookup | P0 | `tested (live)` | `cloudflare-doh` | No | Free | Live verified against `example.com`. |
| DOM-03 | MX/NS/TXT/CNAME/SOA lookup | P0 | `tested (live)` | `cloudflare-doh` | No | Free | Zone transfers (`AXFR`) intentionally excluded. |
| DOM-04 | RDAP registration metadata | P0 | `tested (live)` | `rdap-registry` | No | Free (IANA RFC 9224 RDAP) | Live verified via `data.iana.org/rdap/dns.json` -> authoritative registry; GDPR redacts personal fields. |
| DOM-05 | SSL/TLS certificate analysis | P0 | `built` | `tls-inspector` | No | Free | Live verified X.509 handshake with SSRF IP-pinning. |
| DOM-06 | Certificate Transparency research | P1 | `built` | `crtsh-ct` | No | Free (`crt.sh`) | Upstream `crt.sh` load spikes/timeouts handled gracefully without failing other providers. |
| DOM-07 | Passive subdomain discovery | P1 | `built` | `crtsh-ct` | No | Free (`crt.sh`) | Passive CT-derived subdomains only; zero active brute-force DNS scanning. |
| DOM-08 | DNS / Certificate history | P2 | `built` | `crtsh-ct` + `wayback-archive` | No | Free passive CT/Archive timeline | Certificate and archive history only. No DNS record history. |
| DOM-09 | Domain reputation | P1 | `built`, needs key | `virustotal` | Yes (`VIRUSTOTAL_API_KEY`) | Free non-commercial / Paid | Requires `VIRUSTOTAL_API_KEY`. |
| DOM-10 | Website technology identification | P1 | `built` | `safe-http` | No | Free | Passive header & HTML meta/generator inspection only. |
| DOM-11 | HTTP security headers | P0 | `built` | `safe-http` | No | Free | Evaluates HSTS, CSP, XFO, XCTO, Referrer-Policy, Permissions-Policy, COOP. |
| DOM-12 | DMARC/SPF/DKIM-related record analysis | P1 | `built` | `cloudflare-doh` | No | Free | Custom undisclosed DKIM selectors cannot be guessed without message headers. |
| DOM-13 | Public website metadata | P1 | `built` | `safe-http` | No | Free | Static HTML response capped at 1 MiB; client JS never executed. |
| DOM-14 | Related domain evidence | P2 | `built` | `crtsh-ct` + `orchestrator` | No | Free | Correlates shared SANs, nameservers, and resolved IPs in `/graph`. |

### 5.3 IP and Network Intelligence
| ID | Feature Name | Priority | Status | Provider Adapter | API Key Required | Free/Paid Dependency | Known Limitation |
|---|---|---|---|---|---|---|---|
| NET-01 | IPv4 and IPv6 validation | P0 | `tested` | `local-identity` | No | Free | Blocks private/RFC1918/loopback/CGNAT/IMDS addresses from external lookup. |
| NET-02 | IP registration and allocation | P0 | `tested (live)` | `rdap-registry` | No | Free (RIR RDAP) | Live verified against `1.1.1.1` via ARIN/APNIC RDAP bootstrap. |
| NET-03 | ASN lookup | P0 | `tested (live)` | `ripestat-asn` | No | Free (RIPEstat) | Live verified (`AS13335` on `1.1.1.1`). |
| NET-04 | Network owner information | P0 | `built` | `rdap-registry` + `ripestat-asn` | No | Free | Reflects RIR organization holder, never end-user identity. |
| NET-05 | Reverse DNS | P0 | `built` | `cloudflare-doh` | No | Free | Queries `.in-addr.arpa` / `.ip6.arpa` `PTR`. |
| NET-06 | IP geolocation estimate | P1 | `built` | `ripestat-asn` + optional `ipinfo` | Optional (`IPINFO_TOKEN`) | Free RIPEstat + optional IPinfo | Explicitly labeled as coarse network-level estimate, never precise personal location. |
| NET-07 | IP reputation | P1 | `built`, needs key | `abuseipdb` | Yes (`ABUSEIPDB_API_KEY`) | Free (1,000/day) / Paid | Requires `ABUSEIPDB_API_KEY`. |
| NET-08 | Public network-range metadata | P1 | `built` | `rdap-registry` + `ripestat-asn` | No | Free | Extracts RIR CIDR blocks and BGP routed prefixes. |
| NET-09 | Passive service observations | P2 | `built`, needs key | `shodan` / `censys` | Yes (`SHODAN_API_KEY` / `CENSYS_*`) | Free limited / Paid | Passive index lookup only; zero active port scanning. |
| NET-10 | Historical passive observations | P2 | `built`, needs key | `censys` | Yes (`CENSYS_PAT` or `ID`+`SECRET`) | Paid / Limited Free | Requires Censys API credentials. |
| NET-11 | Network relationship graph | P2 | `tested` | `orchestrator` + `/graph` | No | Free | Persists Domain -> IP -> ASN -> Organization graph edges. |
| NET-12 | Authorized asset inventory | P2 | `built` | `/api/assets` (`/network`) | No | Free (Database) | Inventory only. **Ownership is not verified**: the analyst's statement is stored as written. |

### 5.4 Website and URL Intelligence
| ID | Feature Name | Priority | Status | Provider Adapter | API Key Required | Free/Paid Dependency | Known Limitation |
|---|---|---|---|---|---|---|---|
| WEB-01 | URL validation | P0 | `tested` | `ssrf-guard` | No | Free | Blocks private/metadata IPs, non-HTTP schemes, credentials, and restricted ports. |
| WEB-02 | Redirect-chain inspection | P0 | `built` | `safe-http` | No | Free | Re-validates DNS & IP pinning on every hop (max 5 redirects). |
| WEB-03 | HTTP response metadata | P0 | `tested (live)` | `safe-http` | No | Free | Live verified against `https://example.com`. |
| WEB-04 | Security headers | P0 | `tested (live)` | `safe-http` | No | Free | Live verified against `https://example.com`. |
| WEB-05 | TLS metadata | P0 | `tested (live)` | `tls-inspector` | No | Free | Live verified X.509 certificate, SANs, validity, and cipher. |
| WEB-06 | URL reputation | P1 | `built`, needs key | `virustotal` | Yes (`VIRUSTOTAL_API_KEY`) | Free non-commercial / Paid | Queries VT v3 `/urls/{base64url}` when key is set. |
| WEB-07 | Phishing reputation | P1 | `built`, needs key | `google-safe-browsing` | Yes (`GOOGLE_SAFE_BROWSING_API_KEY`) | Free non-commercial / Paid | Requires `GOOGLE_SAFE_BROWSING_API_KEY`. |
| WEB-08 | Public website snapshots | P2 | `built` | `wayback-archive` | No | Free | Links to existing Internet Archive captures. Sentinel does not take its own snapshots. |
| WEB-09 | Wayback availability | P1 | `built` | `wayback-archive` | No | Free | Queries `archive.org/wayback/available`. |
| WEB-10 | Public page title and description | P1 | `tested` | `safe-http` | No | Free | Reads tags without building a page tree, so hostile pages cannot slow it down. |
| WEB-11 | Authorized website technology analysis | P1 | `tested` | `safe-http` | No | Free | Passive header & HTML meta fingerprinting only. |
| WEB-12 | Public search indexing evidence | P2 | `built`, needs key | `brave-search` | Yes (`BRAVE_SEARCH_API_KEY`) | Free credit / Paid | Uses official Brave Search API; zero search-engine scraping. |

### 5.5 Social and Username OSINT
| ID | Feature Name | Priority | Status | Provider Adapter | API Key Required | Free/Paid Dependency | Known Limitation |
|---|---|---|---|---|---|---|---|
| SOC-01 | Username availability indicators | P1 | `tested` | `public-profiles` | Optional (`GITHUB_TOKEN`) | Free | Strictly separates `found`, `404` unregistered, and `429`/`error` inconclusive states. |
| SOC-02 | Public profile discovery | P1 | `tested` | `public-profiles` | Optional (`GITHUB_TOKEN`) | Free | Queries official GitHub, GitLab, Keybase, and HackerNews public APIs. |
| SOC-03 | Public profile metadata | P1 | `built` | `public-profiles` | Optional (`GITHUB_TOKEN`) | Free | Assigns `low` person-attribution confidence with explicit identity disclaimer. |
| SOC-04 | Public profile link collection | P1 | `built` | `public-profiles` | Optional | Free | Extracts sanitized `http`/`https` self-declared profile URLs into graph entities. |
| SOC-05 | Public content references | P2 | `built`, needs key | `brave-search` | Yes (`BRAVE_SEARCH_API_KEY`) | Free credit / Paid | Requires `BRAVE_SEARCH_API_KEY`. |
| SOC-06 | Evidence-based profile correlation | P2 | `built` | `orchestrator` + `/graph` | No | Free | Preserves `declares_external_url` & `coincidental_match` relationship semantics. |
| SOC-07 | Public organization accounts | P1 | `built` | `public-profiles` | Optional (`GITHUB_TOKEN`) | Free | Queries official GitHub Organization REST endpoint. |
| SOC-08 | Social source timeline | P2 | `built` | `public-profiles` + `reports` | No | Free | Uses official account `created_at` timestamps in timeline reconstruction. |

### 5.6 Threat Intelligence
| ID | Feature Name | Priority | Status | Provider Adapter | API Key Required | Free/Paid Dependency | Known Limitation |
|---|---|---|---|---|---|---|---|
| THR-01 | File hash reputation | P1 | `tested`, needs key | `virustotal` + `local-identity` | Yes (`VIRUSTOTAL_API_KEY`) | Free non-commercial / Paid | Hashes unknown to VirusTotal are classified `unverified`, never `safe`. Unknown-hash and rate-limit handling are tested. |
| THR-02 | Malicious URL indicators | P1 | `built`, needs key | `virustotal` + `google-safe-browsing` | Yes | Free non-commercial / Paid | Requires configured reputation API key(s). |
| THR-03 | Domain / IP reputation | P1 | `built`, needs key | `virustotal` | Yes (`VIRUSTOTAL_API_KEY`) | Free non-commercial / Paid | Requires `VIRUSTOTAL_API_KEY`. |
| THR-04 | IP abuse reports | P1 | `built`, needs key | `abuseipdb` | Yes (`ABUSEIPDB_API_KEY`) | Free (1,000/day) / Paid | Requires `ABUSEIPDB_API_KEY`. |
| THR-05 | Known indicator matching | P1 | `tested` | `local-ioc-matcher` (`/api/threat/iocs`) | No (ThreatFox optional) | Free | Matches workspace IOC watchlist automatically during investigations. |
| THR-06 | Threat indicator enrichment | P2 | `built`, needs key | `threatfox` | Yes (`THREATFOX_AUTH_KEY`) | Free (abuse.ch Auth-Key) | Requires `THREATFOX_AUTH_KEY`. |
| THR-07 | Indicator tagging | P1 | `built` | `/api/threat/iocs` | No | Free | Workspace-isolated IOC classifications & custom tags. |
| THR-08 | IOC export | P1 | `tested` | `reports/generator.ts` | No | Free | Exports valid OASIS STIX 2.1 JSON Bundles, JSON, and formula-safe CSV. |
| THR-09 | Provider verdict comparison | P2 | `tested` | `verdict-comparator` | No | Free | Synthesizes multi-provider verdict comparison & divergence alerts. |
| THR-10 | Defensive investigation summary | P2 | `tested` | `defensive-posture` | No | Free | Deterministic coverage & risk posture summary on every investigation. |

### 5.7 Image and Document Intelligence
| ID | Feature Name | Priority | Status | Provider Adapter | API Key Required | Free/Paid Dependency | Known Limitation |
|---|---|---|---|---|---|---|---|
| IMG-01 | Image EXIF metadata | P1 | `tested` | `local-media-forensics` | No | Free (`exifr`) | Sanitizes untrusted EXIF tags; zero biometric/facial recognition. |
| IMG-02 | Image hash calculation | P1 | `built` | `local-media-forensics` | No | Free (`node:crypto`) | Computes MD5, SHA-1, and SHA-256 locally in memory. |
| IMG-03 | Perceptual image hashing | P2 | `tested` | `local-media-forensics` | No | Free (`sharp` 64-bit `dHash`) | Computes 64-bit gradient `dHash` with pixel-limit bomb protection. |
| IMG-04 | OCR of authorized uploads | P2 | `built` | `local-media-forensics` | No | Free (`tesseract.js`) | Opt-in, with a 15 second limit. Downloads language data on first use. |
| IMG-05 | PDF metadata inspection | P1 | `tested` | `local-media-forensics` | No | Free (`pdf-lib`) | Inspects PDF metadata & flags `/JavaScript`/`/OpenAction` tokens without executing scripts. |
| IMG-06 | Document metadata inspection | P1 | `tested` | `local-media-forensics` | No | Free (`jszip` + `htmlparser2`) | Parses `.docx`/`.xlsx`/`.pptx` XML metadata with 512 KiB zip-bomb cap; rejects `.docm` macros. |
| IMG-07 | Reverse image search workflow | P1 | `built` | `reverse-image-workflow` | No | Free | Never silently uploads private files externally; provides analyst-controlled workflow. |
| IMG-08 | Image source research | P2 | `planned` | None | N/A | N/A | Not built. The web search adapter does not accept images. |
| IMG-09 | Evidence geolocation metadata | P2 | `tested` | `local-media-forensics` | No | Free | **Redacted by default**; requires >=5-char justification + writes `audit_events` row on reveal. |
| IMG-10 | Duplicate media detection | P2 | `tested` | `local-media-forensics` | No | Free | Matches exact SHA-256 and perceptual `dHash` (Hamming distance `<= 8`) within workspace. |

### 5.8 Organization and Business Intelligence
| ID | Feature Name | Priority | Status | Provider Adapter | API Key Required | Free/Paid Dependency | Known Limitation |
|---|---|---|---|---|---|---|---|
| ORG-01 | Official organization website | P1 | `built` | `gleif-lei` + `public-profiles` + optional `brave-search` | Optional (`BRAVE_SEARCH_API_KEY`) | Free | Extracts verified website links from public org profiles & domain pivots. |
| ORG-02 | Domain and infrastructure summary | P1 | `built` | `cloudflare-doh` + `rdap-registry` + `tls-inspector` | No | Free | Consolidates DNS, MX, SPF/DMARC, TLS, CT, and RDAP posture. |
| ORG-03 | Public business registry references | P2 | `built` | `gleif-lei` | No | Free (`api.gleif.org`) | Queries global GLEIF LEI corporate registry without API keys. |
| ORG-04 | Public organization profiles | P1 | `built` | `public-profiles` | Optional (`GITHUB_TOKEN`) | Free | Queries official GitHub organization metadata; zero employee scraping. |
| ORG-05 | Public technology footprint | P2 | `built` | `safe-http` + `cloudflare-doh` | No | Free | Passive header, DNS TXT/MX, and HTML meta stack inference. |
| ORG-06 | Publicly documented parents/subsidiaries | P2 | `built` | `gleif-lei` | No | Free (`api.gleif.org`) | Finds direct **subsidiaries** of the best-matching company. Does not look up parent companies. |
| ORG-07 | Public security disclosure page | P1 | `built` | `safe-http` | No | Free (RFC 9116) | Reads `/.well-known/security.txt` during domain and URL investigations, not organization ones. |
| ORG-08 | Organization relationship graph | P2 | `built` | `orchestrator` + `/graph` | No | Free | Links organizations to subsidiaries, public profiles and other entities found in investigations. |

### 5.9 Search and Historical Intelligence
| ID | Feature Name | Priority | Status | Provider Adapter | API Key Required | Free/Paid Dependency | Known Limitation |
|---|---|---|---|---|---|---|---|
| SRCH-01 | General web search | P1 | `built`, needs key | `brave-search` | Yes (`BRAVE_SEARCH_API_KEY`) | Free credit / Paid | Returns `not_configured` without key; zero HTML search scraping. |
| SRCH-02 | Search result deduplication | P1 | `tested` | `sanitize.ts` (`canonicalizeUrlForDedup`) | No | Free | Strips `utm_*`/`fbclid`/`gclid` tracking params and deduplicates canonical URLs. |
| SRCH-03 | Search filters | P1 | `built`, needs key | `brave-search` | Yes (`BRAVE_SEARCH_API_KEY`) | Free credit / Paid | Freshness can only be set through the API. There is no control for it in the UI. |
| SRCH-04 | Public archive lookup | P1 | `built` | `wayback-archive` | No | Free (Internet Archive) | Queries `archive.org/wayback/available`. |
| SRCH-05 | Historical URL references | P2 | `built` | `wayback-archive` | No | Free (Wayback CDX API) | Queries collapsed historical captures via `web.archive.org/cdx/search/cdx`. |
| SRCH-06 | Evidence bookmarking | P0 | `built` | `/api/evidence` | No | Free | Workspace-isolated under PostgreSQL RLS. |
| SRCH-07 | Source citation tracking | P0 | `tested` | `evidence_sources` | No | Free | Persists URL, provider ID, `queried_at`, `observed_at`, and SHA-256 content hash. |
| SRCH-08 | Search & investigation history | P0 | `tested` | `/investigations` | No | Free | Workspace-isolated, filterable, re-runnable, and owner-deletable. |
