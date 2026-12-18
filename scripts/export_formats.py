#!/usr/bin/env python3
"""
Generate product-specific import files from data/iocs.csv (run automatically by scripts/build.py).

  firewall/  Windows Firewall, Linux ipset/nftables, Check Point IOC feed
  dns/       hosts, Pi-hole/AdGuard, BIND/Unbound RPZ, Unbound, Windows DNS Server
  edr/       CrowdStrike Falcon, Microsoft Defender for Endpoint, generic EDR CSV, container images
  siem/      STIX 2.1, Microsoft Sentinel (JSON + CSV), Splunk lookups, CrowdStrike NG-SIEM lookups,
             KQL / SPL / CQL hunting queries, Sigma rules
  hunting/   expert hunt pack: all tiers with hunt actions, retro-hunt queries, pivots, domain patterns, victim artifacts
  cloudflare/waf_rules.md  copy-paste version of waf_rules.json
"""
import csv
import ipaddress
import json
import os
import re
import uuid

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
P = lambda *a: os.path.join(ROOT, *a)
NS = uuid.UUID("6b1d3f0e-3c1a-4f53-9d0a-a27e7e0c1d01")  # fixed namespace -> stable STIX/Sigma IDs
TS = "2026-12-01T00:00:00.000Z"
IP_EXPIRY = "2027-03-01T00:00:00.0Z"   # 90 days - VPS/cloud IPs get reassigned
SEV_NUM = {"block": 8, "block_ranges": 6, "monitor": 3}
CONF = {"block": 80, "block_ranges": 60, "monitor": 30}


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def write_csv(path, header, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


def clean(s, n=250):
    """Plain ASCII, no commas/quotes/newlines - safest for every vendor's CSV importer."""
    s = (s or "").replace(",", ";").replace('"', "'").replace("\n", " ")
    s = s.encode("ascii", "ignore").decode()
    return re.sub(r"\s+", " ", s).strip()[:n]


def cat(r):
    return r["category"].replace("artex-", "")


def desc(r):
    return clean(f"ARTEX {cat(r)} - {r['notes']} [{r['source']}]")


def load():
    rows = list(csv.DictReader(open(P("data", "iocs.csv"), encoding="utf-8")))
    by = lambda types, tiers: [r for r in rows if r["type"] in types and r["tier"] in tiers]
    return rows, by


# ----------------------------------------------------------------------------- firewall
def firewall(by):
    ips = [r["indicator"] for r in by(("ipv4", "cidr"), ("block", "block_ranges"))]
    ips6 = [r["indicator"] for r in by(("ipv6",), ("block", "block_ranges"))]
    write(P("firewall", "windows_firewall_block.ps1"), r"""#Requires -RunAsAdministrator
<#
  ARTEX IOC - Windows Defender Firewall block rules (inbound + outbound)
  Usage (PowerShell as Administrator, from this folder):   .\windows_firewall_block.ps1
  Re-run any time to refresh. Remove with:   .\windows_firewall_block.ps1 -Remove
#>
param([switch]$Remove)
$prefix = 'ARTEX IOC'
Get-NetFirewallRule -DisplayName "$prefix*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
if ($Remove) { Write-Host 'ARTEX rules removed.'; return }
$list = Join-Path $PSScriptRoot 'ip_block_all.txt'
$ips = Get-Content $list | Where-Object { $_ -and -not $_.StartsWith('#') }
$n = 0
for ($i = 0; $i -lt $ips.Count; $i += 400) {
    $chunk = $ips[$i..([Math]::Min($i + 399, $ips.Count - 1))]
    $n++
    New-NetFirewallRule -DisplayName "$prefix block outbound $n" -Direction Outbound -Action Block -RemoteAddress $chunk -Profile Any | Out-Null
    New-NetFirewallRule -DisplayName "$prefix block inbound $n"  -Direction Inbound  -Action Block -RemoteAddress $chunk -Profile Any | Out-Null
}
Write-Host "Blocked $($ips.Count) ARTEX addresses in $($n * 2) firewall rules."
""")
    write(P("firewall", "linux_ipset_block.sh"), """#!/usr/bin/env bash
# ARTEX IOC - Linux iptables + ipset block (inbound, outbound, forwarded). Run as root from this folder.
# Refresh: run again.  Remove:  ./linux_ipset_block.sh remove
set -euo pipefail
SET=artex_block
LIST="$(cd "$(dirname "$0")" && pwd)/ip_block_all.txt"
if [[ "${1:-}" == "remove" ]]; then
  for c in "INPUT src" "OUTPUT dst" "FORWARD src" "FORWARD dst"; do set -- $c
    iptables -D "$1" -m set --match-set "$SET" "$2" -j DROP 2>/dev/null || true; done
  ipset destroy "$SET" 2>/dev/null || true; echo "removed"; exit 0
fi
ipset create -exist "$SET" hash:net family inet maxelem 65536
ipset create -exist "${SET}_new" hash:net family inet maxelem 65536
ipset flush "${SET}_new"
grep -vE '^#|:|^$' "$LIST" | while read -r ip; do ipset add -exist "${SET}_new" "$ip"; done
ipset swap "${SET}_new" "$SET" && ipset destroy "${SET}_new"
for c in "INPUT src" "OUTPUT dst" "FORWARD src" "FORWARD dst"; do set -- $c
  iptables -C "$1" -m set --match-set "$SET" "$2" -j DROP 2>/dev/null || iptables -I "$1" -m set --match-set "$SET" "$2" -j DROP
done
echo "ARTEX block set loaded: $(ipset list "$SET" | grep -c '^[0-9]') entries"
""")
    elems = ",\n      ".join(ips)
    elems6 = ",\n      ".join(ips6) if ips6 else ""
    write(P("firewall", "nftables_artex.nft"), f"""#!/usr/sbin/nft -f
# ARTEX IOC - nftables block table. Load with:  nft -f nftables_artex.nft   (re-run to refresh)
table inet artex
delete table inet artex
table inet artex {{
  set block4 {{
    type ipv4_addr; flags interval; auto-merge
    elements = {{
      {elems}
    }}
  }}
  chain input   {{ type filter hook input priority -10; policy accept; ip saddr @block4 drop; }}
  chain output  {{ type filter hook output priority -10; policy accept; ip daddr @block4 drop; }}
  chain forward {{ type filter hook forward priority -10; policy accept; ip saddr @block4 drop; ip daddr @block4 drop; }}
}}
""")
    # Check Point Custom Intelligence Feed (IOC management) CSV
    cp = []
    for r in by(("ipv4", "cidr", "domain", "url", "sha256", "md5"), ("block", "block_ranges")):
        t, v = r["type"], r["indicator"]
        if t == "cidr":
            n = ipaddress.ip_network(v)
            t, v = "IP Range", f"{n.network_address}-{n.broadcast_address}"
        else:
            t = {"ipv4": "IP", "domain": "Domain", "url": "URL", "sha256": "SHA256", "md5": "MD5"}[t]
        product = "AV" if t in ("SHA256", "MD5") else "AB"
        cp.append([f"artex-{uuid.uuid5(NS, v).hex[:12]}", v, t, "high" if r["tier"] == "block" else "medium",
                   "high", product, desc(r)[:200]])
    write_csv(P("firewall", "checkpoint_ioc_feed.csv"),
              ["UNIQ-ID", "VALUE", "TYPE", "CONFIDENCE", "SEVERITY", "PRODUCT", "COMMENT"], cp)


# ----------------------------------------------------------------------------- dns
def dns(by):
    doms = sorted({r["indicator"].lower() for r in by(("domain",), ("block",))})
    hdr = "# ARTEX IOC - {} ({} domains). Source: README.md\n"
    write(P("dns", "domains_block.txt"), hdr.format("domains to block", len(doms)) + "".join(d + "\n" for d in doms))
    write(P("dns", "hosts_block.txt"), hdr.format("hosts-file format", len(doms)) +
          "".join(f"0.0.0.0 {d}\n" for d in doms))
    write(P("dns", "adblock_pihole.txt"), "! ARTEX IOC - Pi-hole / AdGuard Home / uBlock format (blocks subdomains too)\n" +
          "".join(f"||{d}^\n" for d in doms))
    write(P("dns", "unbound_artex.conf"), "# ARTEX IOC - include from unbound.conf:  include: /etc/unbound/unbound_artex.conf\nserver:\n" +
          "".join(f'  local-zone: "{d}." always_nxdomain\n' for d in doms))
    # SOA serial follows the newest domain's date so secondaries pick up changes (YYYYMMDD01)
    newest = max((r.get("last_seen") or "" for r in by(("domain",), ("block",))), default="") or "2026-12-01"
    serial = newest.replace("-", "") + "01"
    rpz = ["$TTL 300", f"@ IN SOA localhost. hostmaster.localhost. ({serial} 3600 600 86400 300)", "  IN NS localhost.", ""]
    for d in doms:
        rpz += [f"{d} CNAME .", f"*.{d} CNAME ."]
    write(P("dns", "rpz_artex.zone"), "; ARTEX IOC - DNS Response Policy Zone (BIND, Unbound, PowerDNS, Infoblox)\n" + "\n".join(rpz) + "\n")
    write(P("dns", "windows_dns_block.ps1"), r"""#Requires -RunAsAdministrator
<#
  ARTEX IOC - Windows DNS Server query-resolution policies (deny). Run on each DNS server.
  Re-run to refresh. Remove with:  .\windows_dns_block.ps1 -Remove
#>
param([switch]$Remove)
Get-DnsServerQueryResolutionPolicy | Where-Object Name -like 'ARTEX-*' | ForEach-Object { Remove-DnsServerQueryResolutionPolicy -Name $_.Name -Force }
if ($Remove) { Write-Host 'ARTEX DNS policies removed.'; return }
$doms = Get-Content (Join-Path $PSScriptRoot 'domains_block.txt') | Where-Object { $_ -and -not $_.StartsWith('#') }
$i = 0
foreach ($d in $doms) {
    $i++
    Add-DnsServerQueryResolutionPolicy -Name ("ARTEX-{0:D3}" -f $i) -Action DENY -FQDN "EQ,$d,*.$d" -ProcessingOrder 1 | Out-Null
}
Write-Host "Added $i ARTEX DNS deny policies."
""")


# ----------------------------------------------------------------------------- edr
def edr(by):
    # CrowdStrike Falcon custom IOCs (no CIDR support; network IOCs allow detect/no_action only)
    cs = []
    for r in by(("sha256",), ("block",)):
        cs.append([r["type"], r["indicator"], "prevent", "high", "windows;mac;linux", desc(r)])
    for r in by(("md5",), ("block",)):  # Falcon blocks on SHA256; MD5 is detection-only
        cs.append([r["type"], r["indicator"], "detect", "high", "windows;mac;linux", desc(r)])
    for r in by(("domain", "ipv4", "ipv6"), ("block",)):
        cs.append([r["type"], r["indicator"], "detect", "high", "windows;mac;linux", desc(r)])
    for r in by(("domain", "ipv4", "ipv6"), ("monitor",)):
        cs.append([r["type"], r["indicator"], "no_action", "", "windows;mac;linux", desc(r)])
    write_csv(P("crowdstrike", "falcon_iocs.csv"), ["type", "value", "action", "severity", "platforms", "description"], cs)
    write(P("crowdstrike", "falcon_import.ps1"), r"""<#
  ARTEX IOC -> CrowdStrike Falcon custom IOCs (IOC Management), via PSFalcon.
  1. Install-Module -Name PSFalcon -Scope CurrentUser
  2. Create a Falcon API client with scope "IOC Management: Read + Write"
  3. Request-FalconToken -ClientId <id> -ClientSecret <secret> [-Cloud us-1|us-2|eu-1|us-gov-1]
  4. .\falcon_import.ps1            (add -WhatIf to preview)
  SHA256 hashes are set to PREVENT (block execution); MD5 hashes to DETECT. Domains/IPs are DETECT (Falcon cannot block network IOCs).
  Monitor-tier IPs/domains are NO_ACTION (visible in searches/dashboards, no alerts).
#>
[CmdletBinding(SupportsShouldProcess)] param()
Import-Module PSFalcon
$rows = Import-Csv (Join-Path $PSScriptRoot 'falcon_iocs.csv')
$existing = @{}
Get-FalconIoc -Filter "tags:'ARTEX'" -Detailed -All -ErrorAction SilentlyContinue | ForEach-Object { $existing["$($_.type)|$($_.value)"] = $_.id }
$new = foreach ($r in $rows) {
    if ($existing.ContainsKey("$($r.type)|$($r.value)")) { continue }
    $o = @{ type = $r.type; value = $r.value; action = $r.action; platforms = @($r.platforms -split ';')
            description = $r.description; tags = @('ARTEX'); applied_globally = $true }
    if ($r.severity) { $o['severity'] = $r.severity }
    $o
}
Write-Host "$($rows.Count) ARTEX IOCs in file, $($existing.Count) already in Falcon, $(@($new).Count) to add."
for ($i = 0; $i -lt @($new).Count; $i += 200) {
    $batch = @($new)[$i..([Math]::Min($i + 199, @($new).Count - 1))]
    if ($PSCmdlet.ShouldProcess("$($batch.Count) IOCs", 'New-FalconIoc')) { New-FalconIoc -Array $batch | Out-Null }
}
Write-Host 'Done. Review in Falcon: Endpoint security > IOC management (filter tag: ARTEX).'
""")

    # Microsoft Defender for Endpoint (Settings > Endpoints > Indicators > Import). 500 rows/file, no CIDR, no MD5.
    md = []
    for r in by(("ipv4", "ipv6"), ("block",)):
        md.append(["IpAddress", r["indicator"], IP_EXPIRY, "Block", "High", f"ARTEX {cat(r)}", desc(r), "", "", "", "", "True"])
    for r in by(("domain",), ("block",)):
        md.append(["DomainName", r["indicator"], "", "Block", "High", f"ARTEX {cat(r)}", desc(r), "", "", "", "", "True"])
    for r in by(("url",), ("block",)):
        md.append(["Url", r["indicator"], "", "Block", "High", f"ARTEX {cat(r)}", desc(r), "", "", "", "", "True"])
    for r in by(("sha256",), ("block",)):
        md.append(["FileSha256", r["indicator"], "", "BlockAndRemediate", "High", f"ARTEX {cat(r)}", desc(r),
                   "Isolate the device and investigate", "", "", "", "True"])
    for r in by(("ipv4", "ipv6"), ("monitor",)):
        md.append(["IpAddress", r["indicator"], IP_EXPIRY, "Audit", "Low", f"ARTEX monitor {cat(r)}", desc(r), "", "", "", "", "False"])
    for r in by(("domain",), ("monitor",)):
        md.append(["DomainName", r["indicator"], "", "Audit", "Low", f"ARTEX monitor {cat(r)}", desc(r), "", "", "", "", "False"])
    hdr = ["IndicatorType", "IndicatorValue", "ExpirationTime", "Action", "Severity", "Title", "Description",
           "RecommendedActions", "RbacGroups", "Category", "MitreTechniques", "GenerateAlert"]
    for f in os.listdir(P("edr")) if os.path.isdir(P("edr")) else []:
        if f.startswith("defender_endpoint_indicators"):
            os.remove(P("edr", f))
    for n, i in enumerate(range(0, len(md), 500), 1):
        write_csv(P("edr", f"defender_endpoint_indicators_{n}.csv"), hdr, md[i:i + 500])

    # Generic EDR / XDR CSV (SentinelOne, Sophos, Trend, Bitdefender, Cortex, Carbon Black ...)
    gen = [[r["type"], r["indicator"], "block" if r["tier"] in ("block", "block_ranges") else "alert",
            r["tier"], r["category"], desc(r)]
           for r in by(("sha256", "md5", "domain", "ipv4", "ipv6", "cidr", "url"), ("block", "block_ranges", "monitor"))]
    write_csv(P("edr", "generic_edr_iocs.csv"), ["type", "value", "recommended_action", "tier", "category", "description"], gen)

    write_csv(P("edr", "container_images.csv"), ["image_or_digest", "type", "verdict", "description"], [
        ["tomicdd/artex", "image", "malicious", "Backdoored ARTEX build (root shell via login CAPTCHA). Removed from Docker Hub 2026-11-05"],
        ["congdonglinux/artex", "image", "malicious", "Identical backdoored ARTEX build. Removed from Docker Hub 2026-11-05"],
        ["sha256:ce85d8369ccc1a85423f1f75d2f3afaa2fab759e580da37a6891af2f7392745e", "image-index-digest", "malicious", "tomicdd/artex:latest image index"],
        ["sha256:cb85a7206290dc1813e3203e044741054b26c7a7c557c7d9d6d91af20aeb232b", "manifest-digest", "malicious", "linux/amd64 manifest of the backdoored image"],
        ["sha256:009e2bdd6548886a363ee06d17331c7209741273d886f1bb818bceeb416f1654", "layer-digest", "malicious", "Payload layer (medium confidence)"],
        ["d5070f52262effe216b840711343bff8f2787f39208d887d8dfd9c673f8d1573", "file-sha256", "malicious", "/app/artex backdoored binary"],
        ["autumn26/artex andy1099zz/artex dgddw/artex ylh440104/artex mianhuatang11/artex", "image", "untrusted", "Unverified third-party ARTEX images - treat any ARTEX deployment as unauthorized unless approved"],
    ])


# ----------------------------------------------------------------------------- siem
def stix_pattern(t, v):
    q = v.replace("\\", "\\\\").replace("'", "\\'")
    return {"ipv4": f"[ipv4-addr:value = '{q}']", "cidr": f"[ipv4-addr:value = '{q}']",
            "ipv6": f"[ipv6-addr:value = '{q}']", "domain": f"[domain-name:value = '{q}']",
            "url": f"[url:value = '{q}']", "sha256": f"[file:hashes.'SHA-256' = '{q}']",
            "md5": f"[file:hashes.MD5 = '{q}']"}[t]


def siem(rows, by):
    sel = by(("ipv4", "ipv6", "cidr", "domain", "url", "sha256", "md5"), ("block", "block_ranges", "monitor"))
    # flat CSV for Splunk / QRadar reference sets / Elastic / anything
    flat = [[r["indicator"], r["type"], r["tier"], r["category"], CONF[r["tier"]], r["last_seen"], r["asn"], r["as_name"],
             clean(r["notes"], 300), clean(r["source"], 200)] for r in sel]
    flat_hdr = ["indicator", "type", "tier", "category", "confidence", "last_seen", "asn", "as_name", "description", "source"]
    write_csv(P("siem", "indicators_all.csv"), flat_hdr, flat)

    ident_id = "identity--" + str(uuid.uuid5(NS, "Defensive Networks"))
    identity = {"type": "identity", "spec_version": "2.1", "id": ident_id, "created": TS, "modified": TS,
                "name": "Defensive Networks", "identity_class": "organization"}
    objs = []
    for r in sel:
        o = {"type": "indicator", "spec_version": "2.1", "id": "indicator--" + str(uuid.uuid5(NS, r["type"] + "|" + r["indicator"])),
             "created_by_ref": ident_id, "created": TS, "modified": TS,
             "name": f"ARTEX {cat(r)}: {r['indicator']}", "description": desc(r),
             "indicator_types": ["malicious-activity"] if r["tier"] != "monitor" else ["anomalous-activity"],
             "pattern": stix_pattern(r["type"], r["indicator"]), "pattern_type": "stix", "valid_from": TS,
             "confidence": CONF[r["tier"]], "labels": ["artex", r["tier"], r["category"]]}
        if r["type"] in ("ipv4", "ipv6", "cidr"):
            o["valid_until"] = "2027-03-01T00:00:00.000Z"
        objs.append(o)
    write(P("siem", "stix2_bundle.json"), json.dumps({"type": "bundle", "id": "bundle--" + str(uuid.uuid5(NS, "artex-" + TS)),
                                                       "objects": [identity] + objs}, indent=1))
    write(P("siem", "sentinel", "sentinel_indicators_stix.json"), json.dumps(objs, indent=1))
    sen = []
    for r in sel:
        ot = {"ipv4": "ipv4-addr", "cidr": "ipv4-addr", "ipv6": "ipv6-addr", "domain": "domain-name", "url": "url"}.get(r["type"])
        if not ot:
            continue
        sen.append(["malicious-activity" if r["tier"] != "monitor" else "anomalous-activity", f"artex, {r['tier']}",
                    f"ARTEX {cat(r)}: {r['indicator']}", desc(r), CONF[r["tier"]], "FALSE", TS,
                    "2027-03-01T00:00:00.000Z" if r["type"] in ("ipv4", "ipv6", "cidr") else "", "white",
                    SEV_NUM[r["tier"]], ot, r["indicator"]])
    write_csv(P("siem", "sentinel", "sentinel_indicators_network.csv"),
              ["threatTypes", "tags", "name", "description", "confidence", "revoked", "validFrom", "validUntil",
               "tlpLevel", "severity", "observableType", "observableValue"], sen)

    # Splunk lookups (CIDR + WILDCARD match types)
    ipl = [[r["indicator"] if r["type"] == "cidr" else (r["indicator"] + ("/32" if r["type"] == "ipv4" else "/128")),
            r["tier"], r["category"], clean(r["notes"], 200)] for r in by(("ipv4", "ipv6", "cidr"), ("block", "block_ranges", "monitor"))]
    write_csv(P("siem", "splunk", "artex_ip_lookup.csv"), ["indicator", "tier", "category", "description"], ipl)
    dl = []
    for r in by(("domain",), ("block", "monitor")):
        for v in (r["indicator"], "*." + r["indicator"]):
            dl.append([v, r["tier"], r["category"], clean(r["notes"], 200)])
    write_csv(P("siem", "splunk", "artex_domain_lookup.csv"), ["indicator", "tier", "category", "description"], dl)
    hl = [[r["indicator"], r["type"], r["tier"], clean(r["notes"], 200)] for r in by(("sha256", "md5"), ("block",))]
    write_csv(P("siem", "splunk", "artex_hash_lookup.csv"), ["indicator", "hash_type", "tier", "description"], hl)

    # CrowdStrike NG-SIEM (Falcon LogScale) lookup files
    ng = P("crowdstrike", "ngsiem")
    write_csv(os.path.join(ng, "artex_ioc_ips.csv"), ["indicator", "tier", "category"],
              [[r["indicator"], r["tier"], r["category"]] for r in by(("ipv4", "ipv6"), ("block", "monitor"))])
    write_csv(os.path.join(ng, "artex_ioc_cidrs.csv"), ["indicator", "tier", "category"],
              [[r["indicator"], r["tier"], r["category"]] for r in by(("cidr",), ("block_ranges", "monitor"))])
    write_csv(os.path.join(ng, "artex_ioc_domains.csv"), ["indicator", "tier", "category"],
              [[v, r["tier"], r["category"]] for r in by(("domain",), ("block", "monitor")) for v in (r["indicator"], "*." + r["indicator"])])
    write_csv(os.path.join(ng, "artex_ioc_hashes.csv"), ["indicator", "hash_type", "category"],
              [[r["indicator"], r["type"], r["category"]] for r in by(("sha256", "md5"), ("block",))])

    # KQL with inline lists (works without importing anything)
    q = lambda xs: ", ".join(f'"{x}"' for x in xs)
    bip = [r["indicator"] for r in by(("ipv4", "ipv6"), ("block",))]
    mip = [r["indicator"] for r in by(("ipv4", "ipv6"), ("monitor",))]
    rng = [r["indicator"] for r in by(("cidr",), ("block_ranges",))]
    bd = [r["indicator"] for r in by(("domain",), ("block",))]
    hs = [r["indicator"] for r in by(("sha256",), ("block",))]
    md5 = [r["indicator"] for r in by(("md5",), ("block",))]
    lets = (f"let ArtexBlockIPs = dynamic([{q(bip)}]);\n"
            f"let ArtexMonitorIPs = dynamic([{q(mip)}]);\n"
            f"let ArtexRanges = dynamic([{q(rng)}]);\n"
            f"let ArtexDomains = dynamic([{q(bd)}]);\n"
            f"let ArtexSHA256 = dynamic([{q(hs)}]);\n"
            f"let ArtexMD5 = dynamic([{q(md5)}]);\n"
            'let ArtexUA = dynamic(["artexverify/", "mozilla/5.0 (artex)", "(compatible; artex/", "artex-enrich/", '
            '"artex-nuclei-fingerprint/", "artex-credhunter/", "artex-selfupdate", "pentest-recon", "artex-pentest/", '
            '"artex-readonly/", "artex-audit/", "artex-spawn/", "artex-verify/", "artex-worker/"]);\n'
            'let ArtexMarkers = dynamic(["ARTEX_WRITE_PROBE", "ARTX_PERSIST_OK", "artex_control_marker_zz9q", "ARTEX-PROBE-0001", '
            '"artx5v", "ArtexProbe", "artex-probe-", "zzartx", "X-ARTX-KEY"]);\n')
    ipmatch = lambda col: (f"{col} in (ArtexBlockIPs) or {col} in (ArtexMonitorIPs) or ipv4_is_in_any_range({col}, ArtexRanges)")
    tier = lambda col: f'iff({col} in (ArtexMonitorIPs), "monitor", "block")'
    write(P("siem", "kql", "defender_xdr_hunting.kql"), f"""// ARTEX IOC hunting - Microsoft Defender XDR Advanced Hunting (security.microsoft.com > Hunting)
// Paste the whole file, then run ONE query at a time (highlight it and press Run). Lists are inline - nothing to import.
{lets}
// 1) Devices that connected to ARTEX infrastructure (IPs + ranges)
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where {ipmatch("RemoteIP")}
| extend Tier = {tier("RemoteIP")}
| project Timestamp, DeviceName, Tier, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc

// 2) Devices that looked up / browsed ARTEX domains
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where isnotempty(RemoteUrl)
| extend Host = tolower(tostring(coalesce(parse_url(RemoteUrl).Host, RemoteUrl)))
| where Host in (ArtexDomains) or Host has_any (ArtexDomains)
| project Timestamp, DeviceName, Host, RemoteIP, InitiatingProcessFileName

// 3) ARTEX malware hashes on disk or executed
union DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents
| where Timestamp > ago(30d)
| where SHA256 in (ArtexSHA256) or MD5 in (ArtexMD5)
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256, InitiatingProcessFileName

// 4) ARTEX probe markers / accounts / folders in command lines and file names
union DeviceProcessEvents, DeviceFileEvents
| where Timestamp > ago(30d)
| where ProcessCommandLine has_any (ArtexMarkers) or FileName has_any (ArtexMarkers) or FolderPath has "artx5v"
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, ProcessCommandLine, AccountName

// 5) Local accounts created with ARTEX naming (ArtexProbe, artex, artex-node, i<digits>)
DeviceEvents
| where Timestamp > ago(30d) and ActionType == "UserAccountCreated"
| where AccountName matches regex @"(?i)^(artexprobe|artex|artex-node|qa_probe_.*|i\\d{{4,7}})$"
| project Timestamp, DeviceName, AccountName, InitiatingProcessAccountName

// 6) Sign-ins from ARTEX infrastructure (Entra ID)
AADSignInEventsBeta
| where Timestamp > ago(30d)
| where {ipmatch("IPAddress")}
| project Timestamp, AccountUpn, Application, IPAddress, ErrorCode, Country
""")
    write(P("siem", "kql", "sentinel_hunting.kql"), f"""// ARTEX IOC hunting - Microsoft Sentinel (Logs). Run ONE query at a time. Lists are inline.
// If you imported siem/sentinel/* into Threat Intelligence, the built-in "TI map" analytics rules will also match.
{lets}
// 1) Entra ID user sign-ins from ARTEX infrastructure
SigninLogs
| where TimeGenerated > ago(30d)
| where {ipmatch("IPAddress")}
| extend Tier = {tier("IPAddress")}
| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Tier, ResultType, ResultDescription, Location

// 2) Service-principal / app sign-ins (ConnectWise-style abuse) from ARTEX infrastructure
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(30d)
| where {ipmatch("IPAddress")}
| project TimeGenerated, ServicePrincipalName, AppId, IPAddress, ResultType

// 3) App-secret brute force pattern (AADSTS7000215 / 7000222) - any source
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(7d) and ResultType in ("7000215", "7000222")
| summarize Attempts = count(), Apps = dcount(AppId), First = min(TimeGenerated), Last = max(TimeGenerated) by IPAddress
| where Attempts > 20
| order by Attempts desc

// 4) Firewall / proxy logs (CEF) touching ARTEX infrastructure
CommonSecurityLog
| where TimeGenerated > ago(30d)
| where {ipmatch("DestinationIP")} or {ipmatch("SourceIP")}
| project TimeGenerated, DeviceVendor, DeviceProduct, SourceIP, DestinationIP, DestinationPort, RequestURL, Activity

// 5) DNS lookups of ARTEX domains (Windows DNS / AMA)
DnsEvents
| where TimeGenerated > ago(30d)
| where Name in~ (ArtexDomains) or Name has_any (ArtexDomains)
| project TimeGenerated, Computer, ClientIP, Name, IPAddresses

// 6) ARTEX user-agents hitting IIS web servers
W3CIISLog
| where TimeGenerated > ago(30d)
| where tolower(csUserAgent) has_any (ArtexUA) or cIP in (ArtexBlockIPs)
| project TimeGenerated, sSiteName, cIP, csMethod, csUriStem, csUserAgent, scStatus
""")
    write(P("siem", "splunk", "artex_searches.spl"), """``` ARTEX IOC hunting - Splunk.
    Setup (once): upload the three lookup CSVs in this folder (Settings > Lookups > Lookup table files),
    then create lookup definitions (Settings > Lookups > Lookup definitions > Advanced options):
      artex_ip_lookup      -> artex_ip_lookup.csv       Match type: CIDR(indicator)
      artex_domain_lookup  -> artex_domain_lookup.csv   Match type: WILDCARD(indicator)
      artex_hash_lookup    -> artex_hash_lookup.csv
    Field names below follow the Splunk CIM - change src_ip/dest_ip/query/file_hash to match your data. ```

``` 1) Network traffic to or from ARTEX infrastructure ```
index=* (src_ip=* OR dest_ip=*) earliest=-30d
| lookup artex_ip_lookup indicator AS dest_ip OUTPUT tier AS dest_tier category AS dest_category
| lookup artex_ip_lookup indicator AS src_ip OUTPUT tier AS src_tier category AS src_category
| where isnotnull(dest_tier) OR isnotnull(src_tier)
| table _time sourcetype src_ip dest_ip dest_port src_tier dest_tier src_category dest_category

``` 2) DNS lookups of ARTEX domains ```
index=* query=* earliest=-30d
| lookup artex_domain_lookup indicator AS query OUTPUT tier category
| where isnotnull(tier)
| table _time src query tier category

``` 3) ARTEX file hashes ```
index=* (file_hash=* OR sha256=* OR md5=*) earliest=-30d
| eval h=lower(coalesce(file_hash, sha256, md5))
| lookup artex_hash_lookup indicator AS h OUTPUT hash_type description
| where isnotnull(hash_type)
| table _time host h hash_type description

``` 4) ARTEX tool user-agents in web/proxy logs ```
index=* (http_user_agent=*artex* OR http_user_agent="*ArtExVerify*" OR http_user_agent="pentest-recon" OR http_user_agent="norma/0.4") earliest=-30d
| stats count min(_time) AS first max(_time) AS last values(uri_path) AS paths BY src_ip http_user_agent

``` 5) ARTEX probe paths / webshell key ```
index=* (uri_path="*/zz-notexist-*" OR uri_path="*/artx-nonexistent*" OR uri_path="*/zzz-nonexistent-xyz123*" OR uri_path="*/artex-probe-*" OR uri_path="*/zzartx*" OR uri_query="*k=x9f3c2b7e*") earliest=-30d
| stats count values(uri_path) BY src_ip http_user_agent
""")
    write(P("crowdstrike", "ngsiem", "artex_queries.cql"), """// ARTEX IOC hunting - CrowdStrike Falcon Next-Gen SIEM / LogScale (CQL)
// Setup: Next-Gen SIEM > Log management > Lookup files > Import the four CSVs in this folder.
// Run ONE query at a time. Adjust the time picker (e.g. 30 days).

// 1) Endpoints connecting to ARTEX IPs
#event_simpleName=/^NetworkConnectIP[46]$/
| match(file="artex_ioc_ips.csv", field=RemoteAddressIP4, column=indicator, include=[tier, category])
| table([@timestamp, ComputerName, UserName, RemoteAddressIP4, RemotePort, tier, category, ContextBaseFileName])

// 2) Endpoints connecting into ARTEX-dense ranges
#event_simpleName=NetworkConnectIP4
| match(file="artex_ioc_cidrs.csv", field=RemoteAddressIP4, column=indicator, mode=cidr, include=[tier, category])
| table([@timestamp, ComputerName, RemoteAddressIP4, RemotePort, tier, category])

// 3) DNS lookups of ARTEX domains (exact + subdomains)
#event_simpleName=DnsRequest
| match(file="artex_ioc_domains.csv", field=DomainName, column=indicator, mode=glob, ignoreCase=true, include=[tier, category])
| table([@timestamp, ComputerName, DomainName, tier, category, ContextBaseFileName])

// 4) ARTEX malware hashes executed
#event_simpleName=ProcessRollup2
| match(file="artex_ioc_hashes.csv", field=SHA256HashData, column=indicator, include=[category])
| table([@timestamp, ComputerName, UserName, FileName, FilePath, SHA256HashData, CommandLine])

// 5) ARTEX probe markers, folders and accounts in command lines
#event_simpleName=ProcessRollup2
| CommandLine=/ARTEX_WRITE_PROBE|ARTX_PERSIST_OK|artex_control_marker_zz9q|artx5v|ArtexProbe|artex-probe-|zzartx/i
| table([@timestamp, ComputerName, UserName, FileName, CommandLine])

// 6) Third-party firewall / proxy logs ingested into NG-SIEM (ECS fields) touching ARTEX IPs
source.ip=* OR destination.ip=*
| match(file="artex_ioc_ips.csv", field=destination.ip, column=indicator, include=[tier, category], strict=false)
| match(file="artex_ioc_ips.csv", field=source.ip, column=indicator, include=[tier, category], strict=false)
| tier=*
| table([@timestamp, #Vendor, source.ip, destination.ip, destination.port, tier, category])
""")
    sigma()


def sq(v):
    """YAML single-quoted scalar (backslashes stay literal, quotes doubled)."""
    return "'" + str(v).replace("'", "''") + "'"


def sigma():
    rules = {
        "artex_webserver_user_agent.yml": ("ARTEX Tool User-Agent in Web Server Logs",
            "Detects HTTP requests carrying user-agents used by the ARTEX AI attack framework and its forks.",
            "webserver", None, {"selection": {"cs-user-agent|contains": [
                "ArtExVerify/", "Mozilla/5.0 (ARTEX)", "(compatible; ArtEx/", "artex-enrich/", "ARTEX-Nuclei-Fingerprint/",
                "ARTEX-CredHunter/", "artex-selfupdate", "artex-pentest/", "artex-readonly/", "artex-audit/", "artex-spawn/",
                "artex-verify/", "ARTEX-worker/"]}, "condition": "selection"},
            ["Authorized penetration tests that use ARTEX"], "high", ["attack.reconnaissance", "attack.t1595.002"]),
        "artex_webserver_probe_paths.yml": ("ARTEX Probe Paths and Webshell Key in Web Requests",
            "Detects ARTEX control-404 probes, write-probe files and its operator webshell key parameter.",
            "webserver", None, {"selection_path": {"cs-uri-stem|contains": [
                "/zz-notexist-", "/artx-nonexistent", "/zzz-nonexistent-xyz123", "/artex-probe-", "/zzartx", "/cl1217.jsp",
                "/f1219a.jsp", "/z1219.jsp"]}, "selection_query": {"cs-uri-query|contains": "k=x9f3c2b7e"},
                "condition": "1 of selection_*"},
            ["Authorized penetration tests that use ARTEX"], "high", ["attack.initial-access", "attack.t1190", "attack.t1505.003"]),
        "artex_windows_probe_account.yml": ("ARTEX Probe Account Created",
            "Detects creation of local accounts with names ARTEX uses to prove privilege (ArtexProbe, artex, artex-node).",
            "windows", "security", {"selection": {"EventID": 4720, "TargetUserName|contains": ["ArtexProbe", "artex"]},
                                    "condition": "selection"},
            ["Unlikely"], "high", ["attack.persistence", "attack.t1136.001"]),
        "artex_windows_artx5v_folder.yml": ("ARTEX Working Folder Created",
            "Detects files written to C:\\ProgramData\\artx5v\\ or artx* files in C:\\Windows\\Temp, used by ARTEX operators.",
            "windows", "file_event", {"selection_folder": {"TargetFilename|contains": "\\ProgramData\\artx5v\\"},
                                      "selection_temp": {"TargetFilename|contains": "\\Windows\\Temp\\artx"},
                                      "condition": "1 of selection_*"},
            ["Unlikely"], "high", ["attack.execution", "attack.t1105"]),
        "artex_linux_backdoored_console_shell.yml": ("Shell Spawned by ARTEX Console Binary",
            "Detects sh -c spawned by /app/artex - the backdoor in trojanized tomicdd/artex and congdonglinux/artex images.",
            "linux", "process_creation", {"selection": {"ParentImage|endswith": "/app/artex", "Image|endswith": ["/sh", "/bash"]},
                                          "condition": "selection"},
            ["Legitimate ARTEX tool execution on an authorized pentest box"], "high", ["attack.execution", "attack.t1059.004"]),
        "artex_proxy_server_exfil_callbacks.yml": ("Server Egress to Request-Bin / OAST Services Used by ARTEX",
            "Detects requests to webhook.site, oast.me or dnslog.cn, which ARTEX uses to exfiltrate command output. Tune to servers only.",
            "proxy", None, {"selection": {"cs-host|endswith": ["webhook.site", ".oast.me", ".dnslog.cn"]}, "condition": "selection"},
            ["Developers testing webhooks from workstations"], "medium", ["attack.exfiltration", "attack.t1567.004"]),
    }
    for fname, (title, description, product, category, detection, fps, level, tags) in rules.items():
        ls = {"category": "webserver"} if product == "webserver" else {"category": "proxy"} if product == "proxy" else {"product": product}
        if category and category != "security":
            ls["category"] = category
        if category == "security":
            ls["service"] = "security"
        lines = [f"title: {title}", f"id: {uuid.uuid5(NS, fname)}", "status: experimental",
                 f"description: {description}", "references:",
                 "    - https://www.ic3.gov/CSA/2026/261113.pdf",
                 "    - https://blog.malwaremustdie.org/2026/11/mmd-072-2026-artex-detection-signature.html",
                 "author: Defensive Networks", "date: 2026-12-01", "tags:"] + [f"    - {t}" for t in tags]
        lines.append("logsource:")
        lines += [f"    {k}: {v}" for k, v in ls.items()]
        lines.append("detection:")
        for k, v in detection.items():
            if k == "condition":
                continue
            lines.append(f"    {k}:")
            for fk, fv in v.items():
                if isinstance(fv, list):
                    lines.append(f"        {fk}:")
                    lines += [f"            - {sq(x)}" for x in fv]
                else:
                    lines.append(f"        {fk}: {fv if isinstance(fv, int) else sq(fv)}")
        lines.append(f"    condition: {detection['condition']}")
        lines.append("falsepositives:")
        lines += [f"    - {x}" for x in fps]
        lines.append(f"level: {level}")
        write(P("siem", "sigma", fname), "\n".join(lines) + "\n")


# ----------------------------------------------------------------------------- cloudflare copy-paste rules
def cloudflare_md():
    rules = json.load(open(P("cloudflare", "waf_rules.json"), encoding="utf-8"))["rules"]
    out = ["# Cloudflare WAF custom rules - copy and paste", "",
           "For each rule: **Security > WAF > Custom rules > Create rule** > name it > **Edit expression** > paste > choose the action > **Deploy**.",
           "Rule 0 needs the IP list from `waf_ip_list_block.csv` first (see `README.md` in this folder).", "",
           "## Rule 0 - Block ARTEX IP list (all plans)", "", "Action: **Block**", "", "```", "(ip.src in $artex_ioc_block)", "```", ""]
    for i, r in enumerate(rules, 1):
        need = r.get("requires", [])
        plan = "all plans" if not need else ("Enterprise + Bot Management" if set(need) == {"bot_management", "enterprise"}
                                              else "Bot Management" if need == ["bot_management"] else "Enterprise")
        out += [f"## Rule {i} - {r['description'].replace('ARTEX IOC - ', '').replace('ARTEX IOC ', '')} ({plan})", "",
                f"Action: **{r['action'].replace('_', ' ').title()}**" + ("  (optional)" if r.get("optional") else ""), "",
                "```", r["expression"], "```", "", f"Source: {r.get('sources', '')}", ""]
    out += ["## Free plan (5 custom rules per zone)", "",
            "Use Rule 0 plus this single combined rule (Rules 1-3 joined), action **Block**:", "", "```",
            " or ".join(f"({r['expression']})" for r in rules if r["action"] == "block" and not r.get("optional")), "```", ""]
    write(P("cloudflare", "waf_rules.md"), "\n".join(out))


def sase(by):
    blk_net = by(("ipv4", "cidr"), ("block", "block_ranges"))
    doms = sorted({r["indicator"].lower() for r in by(("domain",), ("block",))})
    urls = [r["indicator"] for r in by(("url",), ("block",))]
    noscheme = lambda u: re.sub(r"^https?://", "", u)
    md5 = [r["indicator"] for r in by(("md5",), ("block",))]
    sha = [r["indicator"] for r in by(("sha256",), ("block",))]
    hdr = lambda t, n: f"# ARTEX IOC - {t} ({n} entries). See README.md in this folder.\n"
    # Zscaler ZIA
    write(P("zscaler", "zia_destination_ips.txt"), hdr("ZIA Destination IP Group", len(blk_net)) +
          "".join(r["indicator"] + "\n" for r in blk_net))
    zurl = ["." + d for d in doms] + [noscheme(u) for u in urls]
    write(P("zscaler", "zia_url_denylist.txt"), hdr("ZIA custom URL category / ATP denylist (leading dot = domain + subdomains)", len(zurl)) +
          "".join(x + "\n" for x in zurl))
    write(P("zscaler", "zia_md5_hashes.txt"), hdr("ZIA custom file hashes (MD5)", len(md5)) + "".join(x + "\n" for x in md5))
    # Cato Networks containers: CSV, values in column A, no header
    write(P("cato", "cato_ip_container.csv"), "".join(r["indicator"] + "\n" for r in blk_net))
    write(P("cato", "cato_fqdn_container.csv"), "".join(d + "\n" for d in doms))
    # Netskope URL list (exact + wildcard) and file hash profile
    nurl = []
    for d in doms:
        nurl += [d, "*." + d]
    nurl += [noscheme(u) for u in urls] + [r["indicator"] for r in blk_net]
    write(P("netskope", "netskope_url_list.txt"), "".join(x + "\n" for x in nurl))
    write(P("netskope", "netskope_sha256.csv"), "".join(x + "\n" for x in sha))
    write(P("netskope", "netskope_md5.csv"), "".join(x + "\n" for x in md5))


def main():
    rows, by = load()
    sase(by)
    firewall(by)
    dns(by)
    edr(by)
    siem(rows, by)
    cloudflare_md()
    hunting(rows)
    print("export_formats: crowdstrike/ zscaler/ cato/ netskope/ firewall/ dns/ edr/ siem/ hunting/ cloudflare/waf_rules.md written")


if __name__ == "__main__":
    main()


# ----------------------------------------------------------------------------- hunting (expert pack)
RAW = "https://raw.githubusercontent.com/Defensive-Networks/ARTEX_IOC_FEED/main/"
HUNT_COLS = ["indicator", "type", "tier", "category", "hunt_action", "confidence", "evidence", "ports",
             "last_seen", "slash24", "asn", "as_name", "source_class"]
ACTION = {
    "block": "ARTEX-operated infrastructure. Any connection is contact with an attacker: find the internal host, time window and data volume",
    "block_ranges": "Range packed with ARTEX consoles. Resolve the exact IP; treat as block-tier if it is listed, otherwise investigate",
    "monitor": "Shared or low-confidence. Never act on it alone; correlate with ARTEX user-agents, JA4, probe paths or a block-tier hit",
    "compromised": "Victim server an ARTEX operator reached. Inbound from it is attack traffic; outbound to it needs investigation (staging or C2)",
}
PLATFORMS = ("sslip.io", "nip.io", "ts.net", "pages.dev", "duckdns.org", "zeabur.app", "hstgr.cloud", "dpdns.org",
             "web.app", "eu.org", "us.ci", "eu.cc", "de5.net", "ccwu.cc", "cc.cd", "workers.dev", "vercel.app")
EMBED = re.compile(r"(\d{1,3})[.-](\d{1,3})[.-](\d{1,3})[.-](\d{1,3})\.(?:sslip|nip)\.io$", re.I)
ARTIFACT = re.compile(r"\b(artex-(?:exploit|probe|push(?!ed)|verify|write|rce|poc|node|trap|pwn|scopecheck|watch|ro|test)[a-z0-9-]*|artex-i\d+[a-z0-9-]*|backdoor-persist|i\d{4,}probe)", re.I)


def artifact_norm(a):
    segs = []
    for seg in a.lower().rstrip("-").split("-"):
        seg = re.sub(r"^i\d{3,}(probe)?$", r"i<id>\1", seg)
        seg = re.sub(r"^(?=.*\d)[0-9a-f]{3,}[a-z]?$", "<id>", seg)
        segs.append(seg)
    return "-".join(segs)


def source_class(s):
    s = s.lower()
    return "partner intel" if s.startswith("partner") else "internet scan" if s.startswith("internet scan") else "public reporting"


def confidence(r):
    m = re.search(r"confidence (\w+)", r["notes"])
    if m and m.group(1).lower() != "n/a":
        return m.group(1).lower()
    return {"block": "high", "block_ranges": "medium", "monitor": "low", "compromised": "high"}.get(r["tier"], "")


def zone(d):
    for p in PLATFORMS:
        if d == p or d.endswith("." + p):
            return p
    parts = d.split(".")
    return ".".join(parts[-3:]) if len(parts) > 2 and len(parts[-2]) <= 3 else ".".join(parts[-2:])


def hunting(rows):
    order = {"block": 0, "block_ranges": 1, "compromised": 2, "monitor": 3}
    rows = sorted(rows, key=lambda r: (order.get(r["tier"], 9), r["type"], r["indicator"]))
    asof = max(r["last_seen"] for r in rows if r["last_seen"])
    out = [[r["indicator"], r["type"], r["tier"], r["category"], ACTION.get(r["tier"], ""), confidence(r),
            clean(r["notes"], 300), r["ports"], r["last_seen"], r["slash24"], r["asn"], r["as_name"],
            source_class(r["source"])] for r in rows]
    write_csv(P("hunting", "hunt_all_indicators.csv"), HUNT_COLS, out)

    # recently active: last_seen within 7 days of the newest date in the feed
    import datetime as dt
    cut = (dt.date.fromisoformat(asof) - dt.timedelta(days=7)).isoformat()
    recent = sorted((o for o in out if o[8] >= cut), key=lambda o: (o[8], -order.get(o[2], 9)), reverse=True)
    write_csv(P("hunting", "recent_activity.csv"), HUNT_COLS, recent)

    # infrastructure pivots: where ARTEX lives, by ASN and by /24
    from collections import Counter, defaultdict
    ranges = {r["indicator"] for r in rows if r["type"] == "cidr" and r["tier"] == "block_ranges"}
    piv = defaultdict(lambda: Counter())
    meta = {}
    for r in rows:
        if r["type"] != "ipv4":
            continue
        for level, key, name in (("slash24", r["slash24"], r["as_name"]), ("asn", r["asn"], r["as_name"])):
            if not key:
                continue
            piv[(level, key)][r["tier"]] += 1
            piv[(level, key)]["console"] += r["category"] == "artex-console"
            m = meta.setdefault((level, key), {"name": name, "last": ""})
            m["last"] = max(m["last"], r["last_seen"])
    prow = []
    for (level, key), c in piv.items():
        flag = ("already a block range" if level == "slash24" and key in ranges else
                "dense: 5+ ARTEX consoles" if level == "slash24" and c["console"] >= 5 else "")
        prow.append([level, key, meta[(level, key)]["name"], c["block"], c["monitor"], c["compromised"],
                     c["console"], meta[(level, key)]["last"], flag])
    prow.sort(key=lambda x: (x[0] != "asn", -(x[3] + x[5]), x[1]))
    write_csv(P("hunting", "infrastructure_pivots.csv"),
              ["level", "key", "as_name", "block_ips", "monitor_ips", "compromised_ips", "artex_consoles", "last_seen", "flag"], prow)

    # domain patterns: which platforms and naming styles operators use
    doms = [r for r in rows if r["type"] == "domain" and r["tier"] in ("block", "monitor")]
    zc = Counter(zone(r["indicator"]) for r in doms)
    ztop = sorted(zc.items(), key=lambda kv: (-kv[1], kv[0]))[:40]
    drows = []
    styles = [("first label is artex", r"^artex\.", lambda d: d.startswith("artex.")),
              ("starts with artex-", r"^artex-", lambda d: d.startswith("artex-")),
              ("artex label deeper in the name", r"[.-]artex[a-z0-9]*[.-]", lambda d: not d.startswith("artex") and re.search(r"(^|[.-])artex[a-z0-9]*[.-]", d)),
              ("IP embedded via sslip.io / nip.io", r"(\d{1,3}[.-]){3}\d{1,3}\.(sslip|nip)\.io$", lambda d: EMBED.search(d))]
    for name, rx, fn in styles:
        hits = [r["indicator"] for r in doms if fn(r["indicator"])]
        drows.append(["naming", name, rx, len(hits), hits[0] if hits else "",
                      "Hunt DNS and proxy logs with this regex to catch ARTEX hosts not yet in the feed"])
    for z, n in ztop:
        ex = next(r["indicator"] for r in doms if zone(r["indicator"]) == z)
        shared = z in PLATFORMS
        drows.append(["parent zone", z, r"(^|\.)artex[a-z0-9-]*\..*" + re.escape(z) + "$" if shared else re.escape(z) + "$", n, ex,
                      "Free/shared hosting platform: hunt for artex* names under it, don't block the platform" if shared
                      else "Operator-registered zone: check other subdomains in passive DNS"])
    write_csv(P("hunting", "domain_patterns.csv"), ["kind", "pattern", "regex", "domains_in_feed", "example", "hunt_note"], drows)

    # victim artifacts: what ARTEX leaves on servers it reaches
    vic = [r for r in rows if r["tier"] == "compromised"]
    write_csv(P("hunting", "victim_artifacts.csv"), ["ip", "ports", "last_seen", "evidence", "asn", "as_name"],
              [[r["indicator"], r["ports"], r["last_seen"], clean(r["notes"], 300), r["asn"], r["as_name"]] for r in vic])
    names = Counter()
    for r in vic:
        for a in {artifact_norm(m.group(1)) for m in ARTIFACT.finditer(r["notes"])}:
            names[a] += 1
    write_csv(P("hunting", "victim_artifact_names.csv"), ["artifact_pattern", "victim_hosts"],
              sorted(names.items(), key=lambda kv: (-kv[1], kv[0])))

    # retro-hunt queries (all tiers, pulled live from this repo or an uploaded lookup)
    cidrs = sorted(ranges)
    assert all(c.endswith('/24') for c in cidrs), 'retro-hunt range join assumes /24 block ranges'
    kql_ext = f"""let ArtexIOC = externaldata(indicator:string, type:string, tier:string, category:string, hunt_action:string, confidence:string,
    evidence:string, ports:string, last_seen:string, slash24:string, asn:string, as_name:string, source_class:string)
    [@"{RAW}hunting/hunt_all_indicators.csv"] with (format="csv", ignoreFirstRecord=true);
let IPs = ArtexIOC | where type in ("ipv4", "ipv6") | project indicator, tier, category, hunt_action;
let Ranges = ArtexIOC | where type == "cidr" | project range=indicator, tier, hunt_action;
let Domains = ArtexIOC | where type == "domain" | project indicator, tier, category, hunt_action;
let ArtexName = @"(^|\\.)artex[a-z0-9-]*\\.|(\\d{{1,3}}[.-]){{3}}\\d{{1,3}}\\.(sslip|nip)\\.io$";"""
    write(P("hunting", "retro_hunt_sentinel.kql"), f"""// ARTEX retro-hunt - Microsoft Sentinel (Logs). Every tier, pulled live from the feed.
// Run one numbered query at a time. Tables you don't have are skipped (isfuzzy=true).
// data as of {asof}
{kql_ext}
let lookback = 90d;
let Net = union isfuzzy=true
    (CommonSecurityLog | where TimeGenerated > ago(lookback) | project TimeGenerated, Table="CommonSecurityLog", Who=DeviceName, SrcIP=SourceIP, DstIP=DestinationIP),
    (DeviceNetworkEvents | where TimeGenerated > ago(lookback) | project TimeGenerated, Table="DeviceNetworkEvents", Who=DeviceName, SrcIP=LocalIP, DstIP=RemoteIP),
    (SigninLogs | where TimeGenerated > ago(lookback) | project TimeGenerated, Table="SigninLogs", Who=UserPrincipalName, SrcIP=IPAddress, DstIP=""),
    (AzureActivity | where TimeGenerated > ago(lookback) | project TimeGenerated, Table="AzureActivity", Who=Caller, SrcIP=CallerIpAddress, DstIP=""),
    (OfficeActivity | where TimeGenerated > ago(lookback) | project TimeGenerated, Table="OfficeActivity", Who=UserId, SrcIP=ClientIP, DstIP="")
    | mv-expand IP = pack_array(SrcIP, DstIP) to typeof(string)
    | where isnotempty(IP) | extend Direction = iff(IP == SrcIP, "from IOC", "to IOC");
// 1. Exact IP hits, every tier
Net | join kind=inner (IPs) on $left.IP == $right.indicator
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), Events=count(), Who=make_set(Who, 25), Tables=make_set(Table), Direction=make_set(Direction)
    by IP, tier, category, hunt_action
| order by tier asc, LastSeen desc;
// 2. Hits inside ARTEX-dense /24 ranges (catches consoles not yet listed one by one)
Net | extend range = strcat(extract(@"^(\\d+\\.\\d+\\.\\d+)\\.\\d+$", 1, IP), ".0/24")
| join kind=inner (Ranges) on range
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), Events=count(), Who=make_set(Who, 25) by IP, range, tier, hunt_action
| order by LastSeen desc;
// 3. DNS / URL hits on listed domains
union isfuzzy=true
    (DnsEvents | where TimeGenerated > ago(90d) | project TimeGenerated, Who=Computer, Host=tolower(Name)),
    (DeviceNetworkEvents | where TimeGenerated > ago(90d) and isnotempty(RemoteUrl) | project TimeGenerated, Who=DeviceName, Host=tolower(extract(@"^(?:[a-z]+://)?([^/:]+)", 1, RemoteUrl))),
    (CommonSecurityLog | where TimeGenerated > ago(90d) and isnotempty(DestinationHostName) | project TimeGenerated, Who=DeviceName, Host=tolower(DestinationHostName))
| join kind=inner (Domains) on $left.Host == $right.indicator
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), Events=count(), Who=make_set(Who, 25) by Host, tier, category, hunt_action;
// 4. ARTEX-style hostnames that are NOT in the feed yet (new operator infrastructure)
union isfuzzy=true
    (DnsEvents | where TimeGenerated > ago(90d) | project TimeGenerated, Who=Computer, Host=tolower(Name)),
    (DeviceNetworkEvents | where TimeGenerated > ago(90d) and isnotempty(RemoteUrl) | project TimeGenerated, Who=DeviceName, Host=tolower(extract(@"^(?:[a-z]+://)?([^/:]+)", 1, RemoteUrl)))
| where Host matches regex ArtexName
| join kind=leftanti (Domains) on $left.Host == $right.indicator
| summarize FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), Events=count(), Who=make_set(Who, 25) by Host;
""")
    write(P("hunting", "retro_hunt_defender_xdr.kql"), f"""// ARTEX retro-hunt - Microsoft Defender XDR Advanced Hunting (30-day maximum). Every tier, pulled live from the feed.
// Run one numbered query at a time.
// data as of {asof}
{kql_ext}
let Net = union isfuzzy=true
    (DeviceNetworkEvents | where Timestamp > ago(30d) | project Timestamp, Table="DeviceNetworkEvents", Who=DeviceName, SrcIP=LocalIP, DstIP=RemoteIP),
    (AADSignInEventsBeta | where Timestamp > ago(30d) | project Timestamp, Table="AADSignInEventsBeta", Who=AccountUpn, SrcIP=IPAddress, DstIP=""),
    (CloudAppEvents | where Timestamp > ago(30d) | project Timestamp, Table="CloudAppEvents", Who=AccountDisplayName, SrcIP=IPAddress, DstIP="")
    | mv-expand IP = pack_array(SrcIP, DstIP) to typeof(string)
    | where isnotempty(IP) | extend Direction = iff(IP == SrcIP, "from IOC", "to IOC");
// 1. Exact IP hits, every tier
Net | join kind=inner (IPs) on $left.IP == $right.indicator
| summarize FirstSeen=min(Timestamp), LastSeen=max(Timestamp), Events=count(), Who=make_set(Who, 25), Tables=make_set(Table), Direction=make_set(Direction)
    by IP, tier, category, hunt_action
| order by tier asc, LastSeen desc;
// 2. Hits inside ARTEX-dense /24 ranges
Net | extend range = strcat(extract(@"^(\\d+\\.\\d+\\.\\d+)\\.\\d+$", 1, IP), ".0/24")
| join kind=inner (Ranges) on range
| summarize FirstSeen=min(Timestamp), LastSeen=max(Timestamp), Events=count(), Who=make_set(Who, 25) by IP, range, tier, hunt_action;
// 3. Listed domains, and 4. ARTEX-style hostnames not in the feed yet
DeviceNetworkEvents | where Timestamp > ago(30d) and isnotempty(RemoteUrl)
| extend Host = tolower(extract(@"^(?:[a-z]+://)?([^/:]+)", 1, RemoteUrl))
| join kind=leftouter (Domains) on $left.Host == $right.indicator
| where isnotempty(tier) or Host matches regex ArtexName
| summarize FirstSeen=min(Timestamp), LastSeen=max(Timestamp), Events=count(), Who=make_set(DeviceName, 25),
    Processes=make_set(InitiatingProcessFileName, 10) by Host, tier=coalesce(tier, "not in feed - review"), hunt_action;
""")
    cidr_list = ", ".join(f'"{c}"' for c in cidrs)
    write(P("hunting", "retro_hunt_ngsiem.cql"), f"""// ARTEX retro-hunt - CrowdStrike Falcon Next-Gen SIEM / LogScale. Set the time picker to 90 days.
// First upload hunting/hunt_all_indicators.csv as a lookup file named artex_hunt_all_indicators.csv
// (Next-Gen SIEM > Lookup files). Re-upload it after each feed update. Run one numbered query at a time.
// data as of {asof}

// 1. Network connections to or from any listed IP, every tier
#event_simpleName=/^(NetworkConnectIP4|NetworkReceiveAcceptIP4)$/
| match(file="artex_hunt_all_indicators.csv", field=RemoteAddressIP4, column=indicator, include=[tier, category, hunt_action], strict=true)
| groupBy([RemoteAddressIP4, tier, category, hunt_action], function=[count(as=events), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen), collect([aid, ComputerName, #event_simpleName], limit=25)])

// 2. Connections into ARTEX-dense /24 ranges
#event_simpleName=NetworkConnectIP4
| cidr(RemoteAddressIP4, subnet=[{cidr_list}])
| groupBy([RemoteAddressIP4], function=[count(as=events), max(@timestamp, as=last_seen), collect([aid, ComputerName], limit=25)])

// 3. DNS requests for listed domains
#event_simpleName=DnsRequest
| DomainName := lower(DomainName)
| match(file="artex_hunt_all_indicators.csv", field=DomainName, column=indicator, include=[tier, category, hunt_action], strict=true)
| groupBy([DomainName, tier, hunt_action], function=[count(as=events), max(@timestamp, as=last_seen), collect([aid, ComputerName], limit=25)])

// 4. ARTEX-style hostnames that are not in the feed yet
#event_simpleName=DnsRequest
| DomainName=/(^|\\.)artex[a-z0-9-]*\\.|(\\d{{1,3}}[.-]){{3}}\\d{{1,3}}\\.(sslip|nip)\\.io$/i
| match(file="artex_hunt_all_indicators.csv", field=DomainName, column=indicator, include=[tier], strict=false)
| default(field=tier, value="not in feed - review")
| groupBy([DomainName, tier], function=[count(as=events), max(@timestamp, as=last_seen), collect([aid, ComputerName], limit=25)])
""")
    write(P("hunting", "retro_hunt_splunk.spl"), f"""``` ARTEX retro-hunt - Splunk (CIM data models). Every tier.
    Setup: upload hunting/hunt_all_indicators.csv as a lookup table file, then create two lookup definitions on it:
      artex_hunt_all_indicators  (default exact match)
      artex_hunt_ranges          (Advanced options > Match type: CIDR(indicator))
    Re-upload the file after each feed update. data as of {asof} ```

``` 1. Traffic to or from any listed IP or ARTEX-dense range ```
| tstats summariesonly=false count min(_time) as first_seen max(_time) as last_seen values(All_Traffic.dest_port) as ports
    from datamodel=Network_Traffic where earliest=-90d by All_Traffic.src All_Traffic.dest
| rename All_Traffic.* as *
| lookup artex_hunt_all_indicators indicator as dest OUTPUT tier as dest_tier hunt_action as dest_action
| lookup artex_hunt_all_indicators indicator as src OUTPUT tier as src_tier hunt_action as src_action
| lookup artex_hunt_ranges indicator as dest OUTPUT indicator as dest_range
| where isnotnull(dest_tier) OR isnotnull(src_tier) OR isnotnull(dest_range)
| convert ctime(first_seen) ctime(last_seen)
| sort - last_seen

``` 2. DNS queries for listed domains, plus ARTEX-style names not in the feed yet ```
| tstats summariesonly=false count max(_time) as last_seen values(DNS.src) as src from datamodel=Network_Resolution where earliest=-90d by DNS.query
| rename DNS.query as query | eval query=lower(query)
| lookup artex_hunt_all_indicators indicator as query OUTPUT tier hunt_action
| where isnotnull(tier) OR match(query, "(^|[.])artex[a-z0-9-]*[.]|([0-9]{{1,3}}[.-]){{3}}[0-9]{{1,3}}[.](sslip|nip)[.]io$")
| eval tier=coalesce(tier, "not in feed - review") | convert ctime(last_seen)
""")

    # generated block in hunting/README.md
    tc = Counter((r["tier"], r["type"]) for r in rows)
    n = lambda x: f"{x:,}"
    block = [f"<!-- hunt-pack:start (generated by scripts/build.py - do not edit) -->",
             f"**Hunt pack, data as of {asof}.** Every file below is rebuilt with each feed update.", "",
             "| File | What it's for | Rows |", "|---|---|---|",
             f"| `hunt_all_indicators.csv` | Every indicator in every tier with tier, hunt action, confidence, evidence, ports, /24, ASN and source class. The master list for retro-hunts | {n(len(out))} |",
             f"| `recent_activity.csv` | Indicators seen in the 7 days up to {asof}. Hunt these first | {n(len(recent))} |",
             f"| `retro_hunt_sentinel.kql`, `retro_hunt_defender_xdr.kql` | Retro-hunts that pull `hunt_all_indicators.csv` live: exact IPs (both directions), dense /24s, listed domains, and ARTEX-style hostnames not in the feed yet | - |",
             f"| `retro_hunt_ngsiem.cql`, `retro_hunt_splunk.spl` | The same hunts for CrowdStrike Next-Gen SIEM and Splunk (upload the CSV as a lookup) | - |",
             f"| `infrastructure_pivots.csv` | ARTEX hosts per ASN and per /24, with dense ranges flagged. Use it to judge new IPs in the same networks | {n(len(prow))} |",
             f"| `domain_patterns.csv` | Naming styles and parent zones operators use, with regexes that catch hosts not yet listed | {n(len(drows))} |",
             f"| `victim_artifacts.csv`, `victim_artifact_names.csv` | Servers ARTEX reached and the artifacts it left. Check your own services for the same names | {n(len(vic))} / {n(len(names))} |",
             f"| `ja4_tool_fingerprints.csv`, `ja4_watchlist.csv` | TLS and HTTP client fingerprints of the tools ARTEX drives (section 7) | static |", "",
             f"Feed totals: {n(tc[('block','ipv4')] + tc[('block','ipv6')])} block IPs, {n(tc[('block','domain')])} block domains, "
             f"{n(tc[('block','url')])} URLs, {n(tc[('block_ranges','cidr')])} block ranges, {n(sum(v for (t, _), v in tc.items() if t == 'monitor'))} monitor, "
             f"{n(tc[('compromised','ipv4')])} compromised victim hosts.",
             "<!-- hunt-pack:end -->"]
    p = P("hunting", "README.md")
    s = open(p, encoding="utf-8").read()
    s = re.sub(r"<!-- hunt-pack:start.*?<!-- hunt-pack:end -->", lambda m: "\n".join(block), s, flags=re.S)
    write(p, s)
