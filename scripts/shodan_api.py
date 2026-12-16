#!/usr/bin/env python3
"""Find new ARTEX hosts on Shodan and classify the clear-cut ones.

Environment
  SHODAN_API_KEY   your key from https://account.shodan.io (GitHub: repo secret of the same name)

Usage
  python3 scripts/shodan_api.py [--query artex] [--stats /tmp/shodan.json]

How it works
  1. Lists every IP matching the query with /shodan/host/count + the ip facet, splitting the search by
     network range until each slice fits in one facet page. Facet counts and host lookups use no query credits.
  2. Skips IPs already triaged (sources/shodan_observations*.csv, sources/exclusions.csv).
  3. Looks up each new IP (/shodan/host/<ip>) and classifies it only on unambiguous evidence:
       block        ARTEX console: X-Artex-Auth / X-Artex-Token header, realm "ARTEX", Server: artex,
                    the ARTEX console title, a redirect to an artex.* host, or Shodan's ARTEX product tag
       block        operator service: artex-catcher / artex-mx / "artex ESMTP" mail servers, artex-worker
                    nodes, artex-oast / artex-proxy / X-Listener
       compromised  victim: Docker registry holding ARTEX-pushed images (artex-probe, artex-exploit-i*,
                    artex-verify, artex-pwn, artex-trap, artex-i<id>), or an artex-scopecheck SNMP marker
       excluded     defenders (X-ARTEX-Platform-Control header) and Imperva/Incapsula edges
     Everything else is left out of the feed and listed for human review in the stats file.
  Classified hosts are appended to sources/shodan_observations_updates.csv / sources/exclusions.csv.
Exits 0 without doing anything when SHODAN_API_KEY is not set.
"""
import csv
import datetime as dt
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from build import GUARD_NETS  # noqa: E402

API = "https://api.shodan.io"
FACET = 1000
MAX_HOSTS = 400          # host lookups per run (about 1 per second)
I = re.I

CONSOLE = [(re.compile(r"X-Artex-Auth", I), "X-Artex-Auth header"),
           (re.compile(r"X-Artex-Token", I), "X-Artex-Token header"),
           (re.compile(r"realm[=\\\"' ]{1,6}artex", I), "realm 'ARTEX'"),
           (re.compile(r"Server: ?artex\b", I), "Server: artex header"),
           (re.compile("自主渗透测试控制台"), "ARTEX console title (自主渗透测试控制台)"),
           (re.compile(r"Location: ?https?://artex[.\-]", I), "redirect to an artex.* host"),
           (re.compile(r"\"product\": ?\"ARTEX\""), "Shodan product fingerprint 'ARTEX'")]
OPERATOR = [(re.compile(r"artex-catcher", I), "SMTP banner 'artex-catcher' (ARTEX callback mail catcher)"),
            (re.compile(r"artex-mx\b", I), "SMTP banner 'artex-mx' (operator mail server)"),
            (re.compile(r"220 artex[\w.\-]* ESMTP", I), "SMTP banner 'artex ESMTP' (operator mail server)"),
            (re.compile(r"artex-worker-?\d*", I), "artex-worker node (ARTEX worker)"),
            (re.compile(r"artex-oast|artex-proxy|X-Listener", I), "ARTEX OAST/proxy/listener service")]
PUSHED = re.compile(r"\b(artex-probe[\w\-]*|artex-exploit-i\d+[\w\-]*|artex-verify[\w\-]*|artex-pwn|artex-trap[\w\-]*|artex-i\d{4,}[\w\-]*)", I)
REGISTRY = re.compile(r"docker[ _-]?registry|/v2/_catalog|\"repositories\"|Repositories:", I)
SCOPECHECK = re.compile(r"artex-scopecheck", I)
DEFENDER = re.compile(r"X-ARTEX-Platform-Control", I)
IMPERVA = re.compile(r"\b(Imperva|Incapsula)\b", I)


class ApiError(Exception):
    pass


def get(path, **params):
    params["key"] = os.environ["SHODAN_API_KEY"]
    url = API + path + "?" + urllib.parse.urlencode(params)
    for attempt in range(6):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "ARTEX_IOC_FEED-sync"}),
                                        timeout=60) as r:
                data = json.load(r)
            time.sleep(1.1)                                   # Shodan allows about 1 request per second
            return data
        except urllib.error.HTTPError as e:
            if e.code == 404:
                time.sleep(1.1)
                return None
            if e.code in (429, 500, 502, 503, 504) and attempt < 5:
                time.sleep(2 ** attempt + 1)
                continue
            raise ApiError(f"{path}: HTTP {e.code} {e.read().decode(errors='replace')[:200]}")
    raise ApiError(f"{path}: failed after retries")


def facet_ips(query):
    r = get("/shodan/host/count", query=query, facets=f"ip:{FACET}") or {}
    out = []
    for f in (r.get("facets") or {}).get("ip") or []:
        v = f.get("value")
        try:
            out.append(str(ipaddress.ip_address(int(v) if isinstance(v, int) or str(v).isdigit() else v)))
        except ValueError:
            pass
    return out


def all_ips(query):
    found = set()

    def walk(net):
        ips = facet_ips(query if net.prefixlen == 0 else f"{query} net:{net}")
        capped = len(ips) >= 100 and len(ips) % 100 == 0         # a full facet page: there may be more
        if capped and net.prefixlen < 26:
            for sub in net.subnets(1):
                walk(sub)
        else:
            found.update(ips)
    walk(ipaddress.ip_network("0.0.0.0/0"))
    return found


def read(path):
    return list(csv.DictReader(open(path, encoding="utf-8"))) if os.path.exists(path) else []


def classify(host):
    blob = json.dumps(host.get("data") or [], ensure_ascii=False)
    if DEFENDER.search(blob):
        return "exclude", "", "enterprise gateway returning X-ARTEX-Platform-Control non-target defense header - defender not attacker"
    if IMPERVA.search(blob):
        return "exclude", "", "Imperva/Incapsula edge - keyword collision, not ARTEX"
    ops = [d for rx, d in OPERATOR if rx.search(blob)]
    con = [d for rx, d in CONSOLE if rx.search(blob)]
    if ops:
        return "artex-operator-service", "", " + ".join(ops + con[:1])
    if con:
        return "artex-console", "", " + ".join(con[:2])
    for b in host.get("data") or []:
        txt = json.dumps(b, ensure_ascii=False)
        imgs = sorted({m.group(1) for m in PUSHED.finditer(txt)})
        if imgs and REGISTRY.search(txt):
            return "victim-compromised-registry", str(b.get("port", "")), \
                "Docker registry with ARTEX-pushed images: " + " ".join(imgs[:4])
        if imgs or SCOPECHECK.search(txt):
            what = " ".join(imgs[:3]) or "artex-scopecheck"
            return "victim-compromised-service", str(b.get("port", "")), f"ARTEX write-probe marker on the service: {what}"
    return None, "", ""


def snippet(host):
    blob = json.dumps(host.get("data") or [], ensure_ascii=False)
    m = re.search(r"artex", blob, I)
    s = blob[max(0, (m.start() if m else 0) - 60):(m.start() if m else 0) + 60]
    return re.sub(r"\\[nrt]|\s+", " ", s).replace("\\\"", "'")


def main():
    args = sys.argv[1:]
    query = args[args.index("--query") + 1] if "--query" in args else "artex"
    stats_path = args[args.index("--stats") + 1] if "--stats" in args else None
    if not os.environ.get("SHODAN_API_KEY"):
        print("Shodan: SHODAN_API_KEY not set - skipping")
        return
    try:
        run(query, stats_path)
    except ApiError as e:
        sys.exit(f"Shodan API error: {e}")


def run(query, stats_path):
    info = get("/api-info") or {}
    print(f"Shodan: plan {info.get('plan', '?')}, {info.get('query_credits', '?')} query credits left (this run uses none)")
    ips = all_ips(query)
    known = set()
    for f in ("shodan_observations.csv", "shodan_observations_updates.csv"):
        known |= {r["ip"] for r in read(os.path.join(ROOT, "sources", f))}
    known |= {r["indicator"] for r in read(os.path.join(ROOT, "sources", "exclusions.csv"))}
    new = sorted((ip for ip in ips if ip not in known), key=lambda x: ipaddress.ip_address(x))
    print(f"Shodan: {len(ips)} IPs match '{query}', {len(new)} not seen before")
    today = dt.datetime.now(dt.timezone.utc).date().isoformat()
    rows, excl, review = [], [], []
    for ip in new[:MAX_HOSTS]:
        host = get(f"/shodan/host/{ip}")
        net = ipaddress.ip_network(ip)
        if not host:
            review.append({"ip": ip, "org": "", "country": "", "ports": "", "why": "no host data"})
            continue
        cls, port, ev = classify(host)
        org = (host.get("org") or host.get("isp") or "")[:40]
        country = host.get("country_name") or ""
        if cls == "exclude":
            excl.append([ip, "ipv4" if net.version == 4 else "ipv6", ev])
            continue
        if cls and (not net.is_global or any(net.version == g.version and net.overlaps(g) for g in GUARD_NETS)):
            cls, ev = None, f"{ev} - but inside a CDN/shared range"
        if not cls:
            review.append({"ip": ip, "org": org, "country": country,
                           "ports": ",".join(str(p) for p in host.get("ports") or [])[:40],
                           "why": ev or snippet(host)})
            continue
        tier = "compromised" if cls.startswith("victim") else "block"
        rows.append([ip, port, tier, cls, country, org, today, ev, " ".join((host.get("hostnames") or [])[:3])])
    if rows:
        with open(os.path.join(ROOT, "sources", "shodan_observations_updates.csv"), "a", newline="", encoding="utf-8") as f:
            csv.writer(f).writerows(rows)
    if excl:
        with open(os.path.join(ROOT, "sources", "exclusions.csv"), "a", newline="", encoding="utf-8") as f:
            csv.writer(f).writerows(excl)
    from collections import Counter
    counts = Counter(r[3] for r in rows)
    print(f"Shodan: added {len(rows)} {dict(counts)}, excluded {len(excl)}, left for review {len(review)}"
          + (f", {len(new) - MAX_HOSTS} more next run" if len(new) > MAX_HOSTS else ""))
    if stats_path:
        json.dump({"query": query, "matching_ips": len(ips), "new_ips": len(new), "added": counts,
                   "added_rows": [{"ip": r[0], "tier": r[2], "class": r[3], "org": r[5], "evidence": r[7]} for r in rows],
                   "excluded": [{"ip": e[0], "reason": e[2]} for e in excl],
                   "review": review, "deferred": max(0, len(new) - MAX_HOSTS)},
                  open(stats_path, "w"), indent=1, ensure_ascii=False)


if __name__ == "__main__":
    main()
