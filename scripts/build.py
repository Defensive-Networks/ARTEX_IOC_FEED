#!/usr/bin/env python3
"""
Build every feed in this repo from the curated sources.

  sources/intel_iocs.csv          published threat-intel IOCs (FBI, Microsoft, CrowdStrike, Wiz, ...)
  sources/shodan_observations.csv every Shodan "artex" host, classified (block / monitor / compromised / exclude)
  sources/shodan_domains.csv      domains seen on ARTEX consoles in Shodan (hostnames, redirects, cert CNs)
  sources/exclusions.csv          indicators deliberately kept out of block feeds (false positives)

Run:  python3 scripts/build.py          (exits non-zero if any validation fails)
"""
import csv
import datetime as dt
import ipaddress
import json
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
P = lambda *a: os.path.join(ROOT, *a)

# Shared infrastructure that must never land in a block tier (CDNs / shared egress).
GUARD_NETS = [ipaddress.ip_network(n) for n in (
    # Cloudflare (incl. WARP egress)
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "104.28.0.0/16", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32", "2a09:bac0::/29",
    # Imperva / Incapsula
    "45.223.0.0/16", "45.60.0.0/16", "45.64.64.0/22", "199.83.128.0/21", "198.143.32.0/19",
    "149.126.72.0/21", "103.28.248.0/22", "185.11.124.0/22", "192.230.64.0/18", "107.154.0.0/16",
)]
BLOCK_TIERS = {"block", "block_ranges"}
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
HEX = {"sha256": 64, "sha1": 40, "md5": 32}
errors = []


def err(msg):
    errors.append(msg)


def read_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def load_asn():
    asn, names, sect = {}, {}, "asn"
    path = P("sources", "raw", "ripestat_asn.psv")
    if not os.path.exists(path):
        return asn, names
    for l in open(path, encoding="utf-8"):
        l = l.rstrip("\n")
        if l.startswith("#NAMES"):
            sect = "names"; continue
        if not l or l.startswith("#"):
            continue
        if sect == "asn":
            k, pfx, a = l.split("|"); asn[k] = (pfx, a)
        else:
            a, n = l.split("|", 1); names[a] = n
    return asn, names


def guarded(net):
    return any(net.version == g.version and net.overlaps(g) for g in GUARD_NETS)


def main():
    intel = read_csv(P("sources", "intel_iocs.csv"))
    shodan = read_csv(P("sources", "shodan_observations.csv"))
    if os.path.exists(P("sources", "shodan_observations_updates.csv")):   # later Shodan pulls, same columns
        shodan += read_csv(P("sources", "shodan_observations_updates.csv"))
    excl = read_csv(P("sources", "exclusions.csv"))
    excluded = {e["indicator"].strip().lower() for e in excl}

    iocs = {}  # (type, indicator) -> record

    def add(ind, typ, tier, category, source, notes, port="", last_seen=""):
        key = (typ, ind.lower())
        if key in iocs:
            r = iocs[key]
            order = ["block", "block_ranges", "monitor", "compromised"]
            if order.index(tier) < order.index(r["tier"]):
                r["tier"], r["category"] = tier, category
            if source not in r["source"]:
                r["source"] += "; " + source
            if notes and notes not in r["notes"]:
                r["notes"] = (r["notes"] + " | " + notes).strip(" |")
            if port and port not in r["ports"].split(","):
                r["ports"] = ",".join(filter(None, [r["ports"], port]))
            r["last_seen"] = max(r["last_seen"], last_seen)
            return
        iocs[key] = {"indicator": ind, "type": typ, "tier": tier, "category": category,
                     "source": source, "notes": notes, "ports": port, "last_seen": last_seen}

    for r in intel + read_csv(P("sources", "shodan_domains.csv")):
        add(r["indicator"].strip(), r["type"], r["tier"], r["category"], r["source"], r["notes"])

    # CrowdStrike Falcon Intelligence export (scripts/import_crowdstrike.py)
    for r in read_csv(P("sources", "crowdstrike_iocs.csv")):
        if r["indicator"].strip().lower() in excluded:
            print(f"note: CrowdStrike indicator {r['indicator']} is in exclusions.csv - skipped")
            continue
        add(r["indicator"].strip(), r["type"], r["tier"], r["category"], r["source"], r["notes"],
            last_seen=r["last_seen"])

    for r in shodan:
        if r["tier"] in ("", "exclude"):
            continue
        add(r["ip"], "ipv4", r["tier"], r["class"], "Shodan " + r["date"],
            f"{r['evidence']} ({'; '.join(x for x in (r['org'], r['country']) if x)})".replace(" ()", ""), r["port"], r["date"])

    # ------------------------------------------------------------ validation
    for (typ, key), r in list(iocs.items()):
        ind = r["indicator"]
        if key in excluded:
            err(f"{ind} is in exclusions.csv but also in a feed")
        if typ in ("ipv4", "ipv6", "cidr"):
            try:
                net = ipaddress.ip_network(ind, strict=True)
            except ValueError as e:
                err(f"bad IP/CIDR {ind}: {e}")
                continue
            if not net.is_global:
                err(f"non-global address {ind}")
            if r["tier"] in BLOCK_TIERS and guarded(net):
                err(f"{ind} overlaps CDN/shared-egress guard range but is tier {r['tier']}")
            if typ == "cidr" and r["tier"] == "block":
                err(f"CIDR {ind} must be tier block_ranges or monitor")
        elif typ == "domain":
            if not DOMAIN_RE.match(ind.lower()):
                err(f"bad domain {ind}")
        elif typ in HEX:
            if not re.fullmatch(r"[0-9a-f]{%d}" % HEX[typ], ind):
                err(f"bad {typ} {ind}")
        elif typ == "url":
            if not re.match(r"^https?://", ind):
                err(f"bad url {ind}")
    # an IP inside a block_ranges CIDR is fine; an IP in block that is also excluded is not
    for e in excl:
        try:
            enet = ipaddress.ip_network(e["indicator"], strict=False)
        except ValueError:
            continue
        for (typ, _), r in iocs.items():
            if typ in ("ipv4", "ipv6", "cidr") and r["tier"] in BLOCK_TIERS:
                if ipaddress.ip_network(r["indicator"], strict=False).overlaps(enet):
                    err(f"{r['indicator']} ({r['tier']}) overlaps exclusion {e['indicator']}")

    if errors:
        print("VALIDATION FAILED:")
        for e in errors:
            print("  -", e)
        sys.exit(1)

    # ------------------------------------------------------------ outputs
    def sel(types, tiers):
        rows = [r for r in iocs.values() if r["type"] in types and r["tier"] in tiers]
        def k(r):
            try:
                n = ipaddress.ip_network(r["indicator"], strict=False)
                return (0, n.version, n.network_address, n.prefixlen)
            except ValueError:
                return (1, 0, r["indicator"], 0)
        return sorted(rows, key=k)

    # "data as of" = newest last_seen in the feed, so files only change when indicators do
    today = max((r["last_seen"] for r in iocs.values() if r["last_seen"]), default=dt.date.today().isoformat())
    head = lambda title, n: (f"# ARTEX IOC feed - {title}\n# data as of {today} - {n} entries\n"
                             f"# Source attribution and tier meanings: see README.md\n")

    def comment(r):
        # Cloudflare list comments: no commas/quotes, ASCII only, <=500 chars
        c = f"ARTEX {r['category'].replace('artex-', '')} - {r['notes']} [{r['source']}]"
        c = c.replace(",", ";").replace('"', "'").replace("\n", " ")
        c = c.encode("ascii", "ignore").decode().replace("''", "'")
        return re.sub(r"\s+", " ", c).strip()[:480]

    ip_types = ("ipv4", "ipv6", "cidr")
    for tier in ("block", "block_ranges", "monitor", "compromised"):
        rows = sel(ip_types, {tier})
        fname = "ip_compromised_victims.txt" if tier == "compromised" else f"ip_{tier}.txt"
        title = ("COMPROMISED VICTIM HOSTS - servers ARTEX broke into or backdoored; may be attacker-controlled. "
                 "Treat as high risk: alert, and block if you have no business need to reach them") if tier == "compromised" else f"IPs ({tier})"
        write(P("firewall", fname), head(title, len(rows)) +
              "".join(r["indicator"] + "\n" for r in rows))
        write(P("cloudflare", f"waf_ip_list_{tier}.csv"),
              "".join(f"{r['indicator']},{comment(r)}\n" for r in rows))

    for tier in ("block", "monitor"):
        rows = sel(("domain",), {tier})
        write(P("firewall", f"domains_{tier}.txt"), head(f"domains ({tier})", len(rows)) +
              "".join(r["indicator"] + "\n" for r in rows))
    urls = sel(("url",), {"block"})
    write(P("firewall", "urls_block.txt"), head("URLs (block)", len(urls)) + "".join(r["indicator"] + "\n" for r in urls))
    allblk = sel(ip_types, BLOCK_TIERS)
    write(P("firewall", "ip_block_all.txt"), head("IPs + CIDRs to block (block + block_ranges) - USE THIS ONE", len(allblk)) +
          "".join(r["indicator"] + "\n" for r in allblk))
    for h in ("sha256", "md5"):
        rows = sel((h,), {"block"})
        write(P("edr", f"hashes_{h}.txt"), head(f"{h} hashes", len(rows)) + "".join(r["indicator"] + "\n" for r in rows))

    # Zero Trust Gateway lists (header row required for descriptions)
    def gw(path, rows):
        lines = ["value,description"] + [f"{r['indicator']},{comment(r)[:280]}" for r in rows]
        write(path, "\n".join(lines) + "\n")
    # Zero Trust lists hold 1,000 entries on Free/Standard plans (5,000 on Enterprise), so big
    # lists are split into numbered parts; gateway_manifest.json tells the push script which files exist.
    GW_MAX = 1000
    manifest = {}
    for ltype, base, rows in (("DOMAIN", "gateway_domains_block", sel(("domain",), {"block"})),
                              ("IP", "gateway_ips_block", sel(ip_types, BLOCK_TIERS)),
                              ("URL", "gateway_urls_block", urls)):
        for old in os.listdir(P("cloudflare")):
            if re.fullmatch(re.escape(base) + r"(_part\d+)?\.csv", old):
                os.remove(P("cloudflare", old))
        parts = [rows[i:i + GW_MAX] for i in range(0, len(rows), GW_MAX)] or [[]]
        # domain and IP lists always use _partN names, so files don't get renamed when a list crosses 1,000
        names = ([f"{base}.csv"] if ltype == "URL" and len(parts) == 1
                 else [f"{base}_part{n}.csv" for n in range(1, len(parts) + 1)])
        for name, chunk in zip(names, parts):
            gw(P("cloudflare", name), chunk)
        manifest[ltype] = ["cloudflare/" + n for n in names]
    write(P("cloudflare", "gateway_manifest.json"), json.dumps(manifest, indent=1) + "\n")

    # Full dataset
    allrows = sel(tuple({r["type"] for r in iocs.values()}), {"block", "block_ranges", "monitor", "compromised"})
    asn, names = load_asn()
    for r in allrows:
        r["slash24"] = r["announced_prefix"] = r["asn"] = r["as_name"] = ""
        if r["type"] in ("ipv4", "cidr"):
            first = str(ipaddress.ip_network(r["indicator"], strict=False).network_address)
            k = ".".join(first.split(".")[:3])
            r["slash24"] = k + ".0/24" if r["type"] == "ipv4" else ""
            pfx, a = asn.get(k, ("", ""))
            r["announced_prefix"], r["asn"] = pfx, a
            r["as_name"] = ("; ".join(names.get(x, "") for x in a.split(",") if x) if a
                            else "not announced in BGP (RIPEstat 2026-12-01)" if k in asn else "")
    cols = ["indicator", "type", "tier", "category", "ports", "last_seen", "slash24", "announced_prefix", "asn",
            "as_name", "source", "notes"]
    with open(P("data", "iocs.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in allrows:
            w.writerow({c: r[c] for c in cols})
    stats = {}
    for r in allrows:
        stats.setdefault(r["tier"], {}).setdefault(r["type"], 0)
        stats[r["tier"]][r["type"]] += 1
    write(P("data", "iocs.json"), json.dumps({"generated": today, "stats": stats,
                                              "indicators": [{c: r[c] for c in cols} for r in allrows]}, indent=1))
    sh_all = sorted({r["ip"] for r in shodan if r["tier"] in ("block", "monitor", "compromised")},
                    key=lambda x: int(ipaddress.ip_address(x)))
    write(P("firewall", "ip_shodan_all_artex_related.txt"),
          head("every Shodan 'artex' IP except false positives (block + monitor + compromised victims) - OPT-IN",
               len(sh_all)) + "".join(x + "\n" for x in sh_all))
    # /24 and ASN roll-ups of block-tier IPs
    by24, byasn = {}, {}
    for r in allrows:
        if r["type"] == "ipv4" and r["tier"] in ("block", "monitor", "compromised"):
            d = by24.setdefault(r["slash24"], {"slash24": r["slash24"], "asn": r["asn"], "as_name": r["as_name"],
                                               "block": 0, "monitor": 0, "compromised": 0})
            d[r["tier"]] += 1
            if r["asn"]:
                e = byasn.setdefault(r["asn"], {"asn": r["asn"], "as_name": r["as_name"], "block": 0, "monitor": 0, "compromised": 0})
                e[r["tier"]] += 1
    for name, rows, key in (("slash24_summary.csv", by24, "slash24"), ("asn_summary.csv", byasn, "asn")):
        rr = sorted(rows.values(), key=lambda d: (-d["block"], -d["compromised"], d[key]))
        with open(P("data", name), "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rr[0].keys())); w.writeheader(); w.writerows(rr)
    print(json.dumps(stats, indent=1))
    import export_formats
    export_formats.main()


if __name__ == "__main__":
    main()
