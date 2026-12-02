# Cloudflare WAF custom rules - copy and paste

For each rule: **Security > WAF > Custom rules > Create rule** > name it > **Edit expression** > paste > choose the action > **Deploy**.
Rule 0 needs the IP list from `waf_ip_list_block.csv` first (see `README.md` in this folder).

## Rule 0 - Block ARTEX IP list (all plans)

Action: **Block**

```
(ip.src in $artex_ioc_block)
```

## Rule 1 - known ARTEX tool user-agents (all plans)

Action: **Block**

```
(lower(http.user_agent) contains "artexverify/") or (lower(http.user_agent) contains "mozilla/5.0 (artex)") or (lower(http.user_agent) contains "(compatible; artex/") or (lower(http.user_agent) contains "artex-enrich/") or (lower(http.user_agent) contains "artex-nuclei-fingerprint/") or (lower(http.user_agent) contains "artex-credhunter/") or (lower(http.user_agent) contains "artex-selfupdate") or (lower(http.user_agent) eq "pentest-recon")
```

Source: Kodem (WorkOS/Wiz), MMD MMD-072-2026, Wiz

## Rule 2 - ARTEX webshell key header (X-ARTX-KEY) or key parameter (all plans)

Action: **Block**

```
any(lower(http.request.headers.names[*])[*] eq "x-artx-key") or (http.request.uri.query contains "k=x9f3c2b7e")
```

Source: MMD MMD-072-2026 (Eye Security, T1)

## Rule 3 - ARTEX probe/marker paths and known webshell names (all plans)

Action: **Block**

```
(lower(http.request.uri.path) contains "/zz-notexist-") or (lower(http.request.uri.path) contains "/artx-nonexistent") or (lower(http.request.uri.path) contains "/zzz-nonexistent-xyz123") or (lower(http.request.uri.path) contains "/artex-probe-") or (lower(http.request.uri.path) contains "/zzartx") or (lower(http.request.uri.path) contains "/artx_") or (lower(http.request.uri.path) contains "/artx-") or (lower(http.request.uri.path) contains "/cl1217.jsp") or (lower(http.request.uri.path) contains "/f1219a.jsp") or (lower(http.request.uri.path) contains "/z1219.jsp") or (lower(http.request.uri) contains "artex_write_probe") or (lower(http.request.uri) contains "artx_persist_ok") or (lower(http.request.uri) contains "artex_control_marker_zz9q") or (lower(http.request.uri) contains "artex-probe-0001")
```

Source: MMD MMD-072-2026 (Eye Security/Wiz, T2), HackForLab, Google/Mandiant via MMD

## Rule 4 - (optional, Enterprise log action) - any 'artex' UA or generic ARTEX-adjacent UAs (Enterprise)

Action: **Log**  (optional)

```
(lower(http.user_agent) contains "artex") or (http.user_agent in {"norma/0.4" "ReconProbe/1.0" "azure-toolkit/1.0" "verify-911-probe/1.0" "Mozilla/5.0 (compatible; infra-hunt/1.0)"})
```

Source: MMD (T4 generic UAs - never act on alone), Kodem, WorkOS via StepSecurity, Datadog via Harper Johns (artex-readonly/artex-pentest/artex-audit/artex-spawn/artex-verify/ARTEX-worker)

## Rule 5 - (optional, Bot Management) - challenge likely-automated traffic on auth endpoints (Bot Management)

Action: **Managed Challenge**  (optional)

```
((lower(http.request.uri.path) contains "/login") or (lower(http.request.uri.path) contains "/signin") or (lower(http.request.uri.path) contains "/oauth") or (lower(http.request.uri.path) contains "/sso") or (lower(http.request.uri.path) contains "/api/auth") or (lower(http.request.uri.path) contains "/register") or (lower(http.request.uri.path) contains "/password")) and (cf.bot_management.score gt 0) and (cf.bot_management.score lt 30) and not cf.bot_management.verified_bot
```

Source: MMD B2/B3 (SSO route-variant bursts, ~1s credential spray cadence), FBI FLASH-20261113-001 (rate limits on business APIs)

## Rule 6 - (optional, Enterprise Bot Management) - ARTEX enrich/webfetch user-agent on ARTEX TLS stack (Bot Management)

Action: **Block**  (optional)

```
((http.user_agent eq "norma/0.4") or (lower(http.user_agent) contains "artex")) and (cf.bot_management.ja4 in {"t13d131100_f57a46bbacb6_ab7e3b40a677" "t13d1312h2_f57a46bbacb6_ab7e3b40a677"})
```

Source: Customer-contributed JA4 tool fingerprints (artex-enrich / artex-webfetch, ARTEX v0.5.1)

## Rule 7 - (optional, Enterprise Bot Management) - TLS re-originated by ARTEX go-mitm recorder (start in Log, review 7 days) (Enterprise + Bot Management)

Action: **Log**  (optional)

```
cf.bot_management.ja4 in {"t13d1512h2_8daaf6152771_ab7e3b40a677" "t13d1712h2_5b57614c22b0_ab7e3b40a677" "t13d2012h2_314f1408a5a6_ab7e3b40a677" "t13i201000_314f1408a5a6_ab7e3b40a677" "t13d1312h2_f57a46bbacb6_ab7e3b40a677"}
```

Source: Customer-contributed JA4 tool fingerprints (chromium/git/curl/sqlmap via recorder, artex-webfetch native)

## Free plan (5 custom rules per zone)

Use Rule 0 plus this single combined rule (Rules 1-3 joined), action **Block**:

```
((lower(http.user_agent) contains "artexverify/") or (lower(http.user_agent) contains "mozilla/5.0 (artex)") or (lower(http.user_agent) contains "(compatible; artex/") or (lower(http.user_agent) contains "artex-enrich/") or (lower(http.user_agent) contains "artex-nuclei-fingerprint/") or (lower(http.user_agent) contains "artex-credhunter/") or (lower(http.user_agent) contains "artex-selfupdate") or (lower(http.user_agent) eq "pentest-recon")) or (any(lower(http.request.headers.names[*])[*] eq "x-artx-key") or (http.request.uri.query contains "k=x9f3c2b7e")) or ((lower(http.request.uri.path) contains "/zz-notexist-") or (lower(http.request.uri.path) contains "/artx-nonexistent") or (lower(http.request.uri.path) contains "/zzz-nonexistent-xyz123") or (lower(http.request.uri.path) contains "/artex-probe-") or (lower(http.request.uri.path) contains "/zzartx") or (lower(http.request.uri.path) contains "/artx_") or (lower(http.request.uri.path) contains "/artx-") or (lower(http.request.uri.path) contains "/cl1217.jsp") or (lower(http.request.uri.path) contains "/f1219a.jsp") or (lower(http.request.uri.path) contains "/z1219.jsp") or (lower(http.request.uri) contains "artex_write_probe") or (lower(http.request.uri) contains "artx_persist_ok") or (lower(http.request.uri) contains "artex_control_marker_zz9q") or (lower(http.request.uri) contains "artex-probe-0001"))
```
