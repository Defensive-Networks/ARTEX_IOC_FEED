#!/usr/bin/env python3
"""One-time importer: sources/raw/*.psv (exported from the Shodan crawl) -> sources/shodan_observations.csv"""
import csv, ipaddress, os, sys
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
COUNTRIES = {"United Kingdom", "Singapore", "Australia", "United States", "Germany", "China", "Japan", "Hong Kong",
             "Sweden", "Turkey", "Russian Federation", "Viet Nam", "Indonesia", "Malaysia", "Canada", "Switzerland",
             "Thailand", "Ireland", "France", "Spain", "Lithuania", "United Arab Emirates", "Ukraine", "Israel",
             "Philippines", "Denmark", "Netherlands", "Brazil", "Romania", "Croatia", "India", "Latvia", "Georgia"}
RESIDENTIAL = {"82.64.4.131", "160.30.98.170", "220.255.32.4", "85.189.41.53"}  # consumer/business broadband -> monitor
rows = []
for l in open(os.path.join(ROOT, "sources/raw/shodan_block_rows.psv"), encoding="utf-8"):
    if not l.strip():
        continue
    ip, ports, cls, cc, org, date, ev, hosts = l.rstrip("\n").split("|")
    tier = "monitor" if ip in RESIDENTIAL else "block"
    cc = cc if cc in COUNTRIES else ""
    org = org.strip() + (")" if org.count("(") > org.count(")") else "")
    if ip in RESIDENTIAL:
        ev += " (broadband/residential address - monitor only)"
    rows.append(dict(ip=ip, port=ports, tier=tier, **{"class": "artex-" + cls}, country=cc, org=org, date=date,
                     evidence=ev, hostnames=hosts))
cr_ev = ("open Docker registry (same catalog on every IP) with ARTEX-pushed images: artex-exploit-i137302 "
         "artex-i127739 artex-i135597-escape artex-rce backdoor backdoor-persist")
for l in open(os.path.join(ROOT, "sources/raw/shodan_probed_rows.psv"), encoding="utf-8"):
    if not l.strip() or l.startswith("#"):
        continue
    if l.startswith("CR|"):
        for tok in l[3:].split():
            a, _, b = tok.partition("-")
            start = ipaddress.ip_address(a)
            end = ipaddress.ip_address(a.rsplit(".", 1)[0] + "." + b) if b else start
            for n in range(int(start), int(end) + 1):
                rows.append(dict(ip=str(ipaddress.ip_address(n)), port="5000", tier="compromised",
                                 **{"class": "victim-compromised-registry"}, country="United States",
                                 org="CloudRadium L.L.C", date="2026-12-01", evidence=cr_ev, hostnames=""))
        continue
    ip, port, cls, cc, org, date, ev = l.rstrip("\n").split("|")
    cc = cc if cc in COUNTRIES else ""
    rows.append(dict(ip=ip, port=port, tier="compromised", **{"class": "victim-compromised-" + cls.split("-", 1)[1]}, country=cc, org=org, date=date,
                     evidence=ev, hostnames=""))
# keyword collisions / defenders found in the same search (kept for completeness, never fed to block lists)
for e in csv.DictReader(open(os.path.join(ROOT, "sources/exclusions.csv"), encoding="utf-8")):
    if e["type"] == "ipv4":
        rows.append(dict(ip=e["indicator"], port="", tier="exclude",
                         **{"class": "defensive-header" if "Defender" in e["reason"] else "false-positive"},
                         country="", org="", date="", evidence=e["reason"], hostnames=""))
blk = [r for r in rows if r["tier"] in ("block", "monitor") and r["class"] != "victim-compromised-registry"]
prb = [r for r in rows if r["tier"] == "compromised"]
chk = lambda rs: (len(rs), sum(int(ipaddress.ip_address(r["ip"])) for r in rs) % 1000000007)
print("block+monitor", chk(blk), "expect (322, 928044869)")
print("compromised  ", chk(prb), "expect (477, 548912742)")
print("excluded     ", len([r for r in rows if r["tier"] == "exclude"]))
assert chk(blk) == (322, 928044869) and chk(prb) == (477, 548912742), "checksum mismatch"
assert len({r["ip"] for r in rows}) == len(rows), "duplicate IPs"
rows.sort(key=lambda r: ({"block": 0, "monitor": 1, "compromised": 2, "exclude": 3}[r["tier"]], int(ipaddress.ip_address(r["ip"]))))
with open(os.path.join(ROOT, "sources/shodan_observations.csv"), "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=["ip", "port", "tier", "class", "country", "org", "date", "evidence", "hostnames"])
    w.writeheader(); w.writerows(rows)
print("wrote", len(rows), "rows")


# ---------------------------------------------------------------- per-banner dataset with /24 + ASN
def load_asn():
    asn, names, sect = {}, {}, "asn"
    for l in open(os.path.join(ROOT, "sources/raw/ripestat_asn.psv"), encoding="utf-8"):
        l = l.rstrip("\n")
        if l.startswith("#NAMES"):
            sect = "names"; continue
        if not l or l.startswith("#"):
            continue
        if sect == "asn":
            k, p, a = l.split("|"); asn[k] = (p, a)
        else:
            a, n = l.split("|", 1); names[a] = n
    return asn, names


def main_records():
    asn, names = load_asn()
    obs = {r["ip"]: r for r in csv.DictReader(open(os.path.join(ROOT, "sources/shodan_observations.csv"), encoding="utf-8"))}
    recs = []
    for l in open(os.path.join(ROOT, "sources/raw/shodan_records.psv"), encoding="utf-8"):
        l = l.rstrip("\n")
        if not l:
            continue
        if l.startswith("CR|"):
            _, pfx, items = l.split("|")
            for it in items.split():
                o, d = it.split(":")
                recs.append((f"{pfx}.{o}", "5000", f"2026-{d[:2]}-{d[2:]}", ""))
        else:
            recs.append(tuple(l.split("|")))
    out = []
    for ip, port, date, hosts in recs:
        k = ".".join(ip.split(".")[:3])
        prefix, asns = asn.get(k, ("", ""))
        o = obs[ip]
        out.append({"ip": ip, "port": port, "last_seen": date, "slash24": k + ".0/24", "announced_prefix": prefix,
                    "asn": asns, "as_name": "; ".join(names.get(a, "") for a in asns.split(",") if a) if asns else "",
                    "org": o["org"], "country": o["country"],
                    "hostnames": "" if o["tier"] == "exclude" else hosts,  # don't publish third parties' hostnames "tier": o["tier"], "class": o["class"],
                    "evidence": o["evidence"]})
    out.sort(key=lambda r: (int(ipaddress.ip_address(r["ip"])), int(r["port"] or 0), r["last_seen"]))
    with open(os.path.join(ROOT, "data/shodan_artex_all_results.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0].keys())); w.writeheader(); w.writerows(out)
    print("wrote data/shodan_artex_all_results.csv", len(out), "banners,", len({r['ip'] for r in out}), "IPs")


main_records()
