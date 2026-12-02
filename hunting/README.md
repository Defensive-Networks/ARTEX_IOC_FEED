# ARTEX hunting guide

These indicators don't belong in an IP or domain blocklist, but they belong in a SIEM, EDR, or WAF log search. Each section names its source. Confidence notes follow MalwareMustDie's tiers (T1 = treat as compromise, T4 = never act on alone) where MMD assigned one.

## 1. Inbound HTTP signatures (WAF / reverse-proxy logs)

These are deployed as rules in `cloudflare/waf_rules.json`.

| Indicator | Where | Confidence / source |
|---|---|---|
| UA `ArtExVerify/1.0`, `Mozilla/5.0 (ARTEX)`, `Mozilla/5.0 (compatible; ArtEx/1.0)` | User-Agent | T1 (MMD); Kodem (WorkOS, Wiz) |
| UA `artex-enrich/1.0`, `ARTEX-Nuclei-Fingerprint/1.0`, `ARTEX-CredHunter/2.0`, `artex-selfupdate` | User-Agent | Fork UAs (MMD); Kodem |
| UA `pentest-recon` | User-Agent | Wiz |
| UA `norma/0.4`, `ReconProbe/1.0`, `azure-toolkit/1.0`, `python-requests/2.34.2`, `curl/7.88.1` | User-Agent | T4: generic, correlate only |
| Request header `X-ARTX-KEY` / response marker `### ARTX-AGENT` | Headers / body | T1 webshell (Eye Security via MMD) |
| Query `k=x9f3c2b7e` | Query string | T1 operator-specific webshell key (MMD) |
| Paths `/zz-notexist-*`, `/artx-nonexistent`, `/zzz-nonexistent-xyz123` | URI | T2 control-404 probes (MMD) |
| Files `artex-probe-*`, `artx_*`, `artx-*`, `zzartx0000.php` (`^zzartx\d+\.php$`) | URI / web root | T2 (MMD, Google/Mandiant) |
| Markers `ARTEX_WRITE_PROBE`, `ARTX_PERSIST_OK`, `artex_control_marker_zz9q`, `ARTEX-PROBE-0001` | URI / body / files | T2 (MMD) |
| JSP shells `cl1217.jsp`, `f1219a.jsp`, `z1219.jsp` (incrementing names) | Web root | HackForLab |
| Test inputs `evil.com`, `test@example.com` | Form fields | Unit 42 via Kodem |
| Recon chain: `*.js.map` / `env.js` / `config.json`, then `/swagger` or `/openapi`, then `.bak` `.sql` `.env` `.zip`, then SSRF redirect probes | URI sequence from one source | MMD rule B1 (T2) |
| Request rhythm: bursts of 1 to 14 requests about 1 s apart, then a 25 to 31 s pause | Per-source timing | Unit 42 via Kodem |
| SSO route-variant burst: 60 or more variants in 120 s | Auth endpoints | MMD rule B2 |
| Password spray at about 1 s cadence across 20 or more accounts | Auth endpoints | MMD rule B3 |

Cloudflare rate-limiting rule for B2/B3 (any plan with rate limiting): match `/login`, `/signin`, `/oauth`, `/sso`, `/api/auth`, count per IP, for example 10 requests in 60 seconds, then managed challenge for 10 minutes.

## 2. Artifacts ARTEX leaves on services it reaches

We found these in our Shodan triage (`sources/shodan_observations.csv`, tier `compromised`; IP list in `../firewall/ip_compromised_victims.txt`). ARTEX agents prove write access by creating objects with `artex` or intent-ID (`i<digits>`) names. **If any of these exist on your own internet-facing services, assume an ARTEX operator reached them.**

| Service | Artifact names seen in the wild |
|---|---|
| Docker registry (unauthenticated, port 5000) | `artex-push-probe`, `artex-push-test`, `artex-probe`, `artex-probe-<hex>`, `artex-i<digits>-probe`, `artex-i<digits>-canary`, `artex-exploit-i<digits>`, `artex-i<digits>-escape`, `artex-rce`, `artex-poc`, `artex-verify/layerprobe`, `artex_i<digits>/probe`, `i<digits>probe`, plus `backdoor` and `backdoor-persist` images |
| Elasticsearch / OpenSearch | Indices `artex-write-probe`, `artex-watch-out` |
| MQTT broker | Retained topic `artex/verify/retain/<n>` |
| LocalAI / model servers | Models `artex-probe-i<digits>`, `rce-auto-<n>`, `rce-url-<n>` |
| Windows (RDP / local SAM) | Local accounts `artex`, `artex-node`, `i<digits>`; `ArtexProbe` (HackForLab); `ZZ<n>$` (MMD) |
| Web roots | `artex-probe-NNNNN.*`, `zz<id>.aspx`, `i<intentID>_<purpose>.<ext>` |
| MySQL | `SET GLOBAL general_log` with `general_log_file` pointing at a web-accessible `.jsp` / `.php` path; `INTO OUTFILE /tmp/x.php5`; `LOAD DATA LOCAL` into `artx_*` |
| Windows file system | `C:\ProgramData\artx5v\`, `artx*` under `C:\Windows\Temp` |
| CI/CD | Workflow files `i19ghci.yml`, `i19ci2.yml`; branches `i19ghci-*`, `i19ci2-*` (Barracuda via dev.to) |
| Cloud resources | Names `pentest-*`, `pentest-iNNNNNN`, `csai-escape`, `csai-pentest-role`, `csai-probe`, incrementing `i<digits>` names (Wiz); unowned EC2 `t3.micro` launched after 2026-08-01 (HackForLab) |
| Accounts | `qa_probe_*`, `qa.audit29a`, runners `sink-*` (MMD) |

Windows events: 4720 (account created) for a `TargetUserName` containing `ArtexProbe`, followed within 15 minutes by 4732 (added to a privileged group). This is HackForLab rule hfl-artex-2026-03.

## 3. Outbound (egress) signals from your network

| Signal | Why it matters |
|---|---|
| DNS/HTTP to `xcai.pro`, `direct.xcai.pro` | LLM reseller used by ARTEX operators. From inside your network, this suggests an operator inside (MMD T3) |
| Servers calling `webhook.site`, `*.oast.me`, `*.dnslog.cn` | ARTEX exfiltrates command output to rotating webhook.site URLs (491 in one case). Block these from **servers**; they are legitimate testing services for people |
| Servers calling `api.deepseek.com`, `open.bigmodel.cn`, `api.x.ai`, `api.anthropic.com` with no business reason | FBI and CERT-In: LLM API traffic from servers. Not an IOC on its own |
| `api.db-ip.com` lookups from servers | Victim geolocation step in FBI reporting |
| Anything to `firewall/ip_block_all.txt` or `dns/domains_block.txt` | ARTEX consoles, C2, or payload hosts |
| Chisel, SoftEther, vshell, AdaptixC2, WISP/BLOODALCHEMY tooling | Post-exploitation tunnels and RATs named by FBI and HackForLab |

## 4. Identity and cloud (Entra ID / M365 / AWS)

- Service-principal sign-ins without MFA, followed by ARM 4xx errors, a retry 28 to 80 s later, then a Key Vault or Storage read (MMD rule B4).
- `AADSTS7000215` (wrong client secret) and `AADSTS7000222` (expired client secret) bursts against one app (Microsoft via Kodem).
- ConnectWise Cloud Backup for M365 app IDs signing in from `144.172.64.0/24` or any non-vendor IP. MMD rates this T1. Disable the app connection and do not delete it (FBI and MMD).
- Wiz detections: EC2/ECS credentials used outside AWS, unusual `GetCallerIdentity`, mass AccessDenied, mass secret-value retrieval, IAM keys used after a long period of inactivity, session or resource names matching `pentest-*` / `csai-*` / incrementing step counters.

## 5. ARTEX infrastructure fingerprints (for scanning your own perimeter or threat hunting)

| Fingerprint | Value |
|---|---|
| Console ports | 8787 (default), 8790; also 8443, 18080, 18899, 8890 (Zscaler build), 5435 (local datastore) |
| Basic-auth realm | `ARTEX`, `ARTEX Gateway`, `ARTEX Restricted`, `ARTEX Console`, `ARTEX Admin`, ... (130 or more hosts use plain `ARTEX`) |
| Response headers | `X-Artex-Auth`, `X-Artex-Proxy`, `X-Artex-Cache`, `X-Artex-Config`, `X-Artex-Marker`, `X-ARTEX-UI-Release`, `X-Artex-UI-Revision`, `Vary: X-Artex-Key` |
| Server banners | `artex`, `artex-oast/1.0`, `ARTEX-Pool/1.0`, `artex-dbpanel/1.0`, `ArtexDash/1.0`, `artex-export/1.0`, `artex-upload/1.0`, `artex-updates/1`, `ARTEX-KB/1.0`, `ARTEX-Gateway/2.0`, `ARTEX-Replay-Portal/2.0`, `ARTEX-FileServer`, `artex-authd`, `artex-oob/1.0`, `artex-cb`, `artex-serve`, `artex-fixture/1` |
| Other services | `220 artex-ftp ready` (FTP), `ESMTP artex-rcpt-relay 1.0.0` (SMTP), `ARTEX-C2 listener up` (raw TCP), `Cache-Status: artex-proxy` (Squid), `X-Listener: artex-i<digits>`, `X-Cline-Instance: *-artex` |
| Page title | `<brand> - 自主渗透测试控制台` ("autonomous penetration-testing console"); rebrands include AntiFox, BoomInner, LMTex, SHRIKE, ScopeWeaver, Ayven, ARTEX MX |
| Favicon mmh3 | `-576220750` (current build, about 817 hosts); `-1898746557` (legacy) |
| Build fingerprint | Sorted `/_next/static/*` chunk hash `d284c4c4797bf94e`; UI build ID `3aC1db3gGU08O4UHbAt4J` (backdoored build) |
| TLS leaf SHA-256 | `90532571ef9178c9875ccc4e2048be90f5cfe47c90e6fe025516f7ec019ae48e` (PEG cluster, 202 hosts); `b90f115d0335385bd9a361822e67b94a640897c9a25f8858744270cd32e61358` (RedLuff, 34 hosts); `ddf1b548eea2eb9219396d870aa954e18c85610f9eadf780b0d59e6b6bbeb76f` (38.45.125.0/24) |
| SSH host keys (SHA-256) | `6F3wOYl1/NK7HABoJez3GYgXI6lMCVyNYbaKNKE4fXw` (rsa), `Ds8VdxuwhRFVJ6HDfKi5Ut/4zuRICqOeEIfCC+K+LQg` (ecdsa), `VdLLLYPPRKJIoaPTAyz3ANcLjrMu/5ajHY/v9lZLtkU` (ed25519) for the QuickMeg fleet 173.0.3.0/24; `htApzYmrfaxD8g7ROL3+YXSjNTO+R8OSI2Up38lAfkk` (rsa) for the 154.9.244.0/24 fleet |
| Telemetry fields | `artex.initialized`, `artex.version` |

Shodan queries for checking your own ranges: `"ARTEX" net:<your-cidr>`, `http.html:"自主渗透测试控制台"`, `http.favicon.hash:-576220750`, `port:8787 "ARTEX"`.

## 6. Backdoored ARTEX builds (supply chain)

If anyone in your organization runs ARTEX, check the image source:

| Indicator | Value |
|---|---|
| Backdoored images (removed from Docker Hub 2026-11-05) | `tomicdd/artex:latest`, `congdonglinux/artex:latest` |
| Manifest digest (linux/amd64) | `sha256:cb85a7206290dc1813e3203e044741054b26c7a7c557c7d9d6d91af20aeb232b` |
| `/app/artex` binary SHA-256 | `d5070f52262effe216b840711343bff8f2787f39208d887d8dfd9c673f8d1573` (Kodem; MMD holds this pending verification) |
| Backdoor | `github.com/Autumn-27/artex/server.verifyCaptcha` runs input after a secret marker in the CAPTCHA field via `sh -c` as root. Look for `POST /api/auth/login` with a `captcha` key and `sh -c` spawned by `/app/artex` |
| Module version | `v0.3.16-0.20261008134550-5c0dbd4bec94+dirty` |
| Unverified namespaces | `autumn26`, `andy1099zz`, `dgddw`, `ylh440104`, `mianhuatang11` (Docker Hub); GitHub `mhtsec/ARTEX`, `RuoJi6/ARTEX`, `trhhubsd/ARTEX(X)` |

If any of these is found: treat the host as compromised, rotate every credential and LLM API key it held, and rebuild from verified source.

## 7. TLS and HTTP client fingerprints (JA4 / JA4H)

`hunting/ja4_tool_fingerprints.csv` lists the JA4T, JA4, and JA4H of every tool ARTEX v0.5.1 drives (curl, nuclei, httpx, katana, ffuf, dalfox, sqlmap, bbot, git, nmap, Playwright Chromium, and ARTEX's own `artex-enrich` and `artex-webfetch` clients). It covers each tool both natively and when routed through ARTEX's go-mitm recorder (source: CrowdStrike). `hunting/ja4_watchlist.csv` sorts them by how safe they are to act on:

| Class | Example | Use |
|---|---|---|
| `recorder-hybrid` | `t13d1512h2_8daaf6152771_ab7e3b40a677` (Chromium cipher list re-originated by the recorder) | Most ARTEX-specific. Run in Log for 7 days, then challenge or block. Cloudflare rule `artex_ioc_ja4_recorder` (Enterprise Bot Management). CrowdStrike NG-SIEM and Zscaler/Netskope logs carrying JA4 can match it too |
| `artex-native` | `t13d1312h2_f57a46bbacb6_ab7e3b40a677` (artex-webfetch, UA `norma/0.4`) | Block when paired with the UA. Cloudflare rule `artex_ioc_ja4_ua_combo` |
| `go-generic` | `t13d131100_f57a46bbacb6_ab7e3b40a677` | Probably shared with other Go clients. Pair with a UA only |
| `offensive-tool` | `t13d251100_b78ed14e2fd0_ab7e3b40a677` (nuclei / httpx / katana) | Matches anyone running these tools, not only ARTEX. Challenge or log |
| `generic` | curl, git, normal Chromium, JA4T `64240_2-4-8-1-3_1460_10` | Hunt only. **Never block** |

JA4H values (for example `ge11nn040000_8391bea91fb6_…` for artex-enrich) are not available as Cloudflare WAF fields. Hunt for them in CrowdStrike NG-SIEM, Zscaler/Netskope logs where JA4H is captured, Zeek or Suricata with the JA4+ plugin, or proxy logs. WorkOS also reported three JA4s for ARTEX traffic it received (via StepSecurity): `t13d3013h1_1d37bd780c83_8537cf56674e`, `t13d3013h2_1d37bd780c83_8537cf56674e`, `t13d3014h1_1d37bd780c83_5ae85263eb3b`.

Lower-confidence user-agents to log, not block: `artex-readonly/1.0`, `artex-pentest/1.0`, `artex-audit/1.0`, `Mozilla/5.0 ARTeX`, `artex-spawn/1`, `artex-verify/1.0`, `ARTeX-authorized-pentest`, `ARTEX-worker/1.0` (Datadog via Harper Johns); `Mozilla/5.0 (compatible; infra-hunt/1.0)`, `verify-911-probe/1.0` (WorkOS). The optional `artex_ioc_ua_watch` rule logs all of them.

## 8. Console fingerprints for your own perimeter (Harper Johns)

| Check | Value |
|---|---|
| `GET /api/auth/status` body SHA-256 | `96bc5a97b369b9499bac54e9856eba39025aadf08890e07ad62bd8e4e08235b1` (`{"initialized":true}`), `058bac2a64f5e150ca6936559e93b119bb42cfed81091821ae1ab79879f2a5f6` (`{"initialized":false}`) |
| `/favicon.ico` SHA-256 | `8b567c0244f2dbee787165aea9c4ddabaaafb0fdb3b29899ac898c60a589856b` |
| `/icon.png`, `/logo.png` SHA-256 | `30fcea978f7cef5a3b6d00df2d16b943091e043497901dc90f941d1713aed42c` |
| `/logo.svg` SHA-256 | `6064af93f8118c0b5a2e547be541cb1e72ff99df4eaaebdf77bcd3a3d64f51d1` |
| Backdoored image index / payload layer | `sha256:ce85d8369ccc1a85423f1f75d2f3afaa2fab759e580da37a6891af2f7392745e` / `sha256:009e2bdd6548886a363ee06d17331c7209741273d886f1bb818bceeb416f1654` |
| Backdoored binary Go build ID / VCS revision | `GbkndSh5NcE9v-WPC6EK/zhTwXuu7zLrBQtWubAwy/1nttlJ4hppOUH--qhbjE/CzAKTzD8KXOEzN2ut0ik` / `5c0dbd4bec940f3c0faf20705a56d879b57d3dfe` |
| Backdoor trigger | `POST /api/auth/login` with a JSON `captcha` value starting with `!` |
| Forks that pulled the backdoored image | `imxv/ARTEXX`, `luoxi0615/ARTEX`, `trhhubsd/ARTEX(X)` (commit `a4f4d38c7b60f68abbd6a574aa59188063f2d86c`) |

These hashes match every ARTEX console, legitimate ones included. Use them to find ARTEX on your own network, not as proof of malice.

## 9. Detection logic (paraphrased)

- **hfl-artex-2026-01** (proxy): the destination host contains `webhook.site` and the source is a server.
- **hfl-artex-2026-02** (MySQL query log): a query contains both `SET GLOBAL general_log` and `.jsp`.
- **hfl-artex-2026-03** (Windows Security): 4720 with `ArtexProbe`, then 4732, within 15 minutes.
- **Zeek draft (MMD)**: five or more distinct matching ARTEX URIs from one source within 2 minutes.
- **MMD B-rules**: B2 SSO burst, B3 spray cadence, B4 SP-sign-in → ARM 4xx → retry → Key Vault chain (see section 1 and 4).

The full Sigma, KQL, Suricata, Snort, YARA, and osquery packs are published by MalwareMustDie and Wiz (links in `../docs/SOURCES.md`).
