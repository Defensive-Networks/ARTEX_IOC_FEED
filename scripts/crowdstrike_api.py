#!/usr/bin/env python3
"""Pull ARTEX indicators from the CrowdStrike Falcon Intelligence API.

Needs an API client with one scope: Indicators (Falcon Intelligence) - Read.

Environment
  FALCON_CLIENT_ID, FALCON_CLIENT_SECRET   the API client (GitHub: repo secrets of the same names)
  FALCON_BASE_URL                          optional; default https://api.crowdstrike.com (US-1).
                                           US-2 https://api.us-2.crowdstrike.com, EU-1 https://api.eu-1.crowdstrike.com

Usage
  python3 scripts/crowdstrike_api.py --out /tmp/cs.csv          write the pull only
  python3 scripts/crowdstrike_api.py --out /tmp/cs.csv --import also run import_crowdstrike.py --append --authoritative

It fetches every indicator tagged ARTEX plus every indicator matching the text "artex" (the same search as
the Falcon UI) and writes them in the Falcon UI export layout, so import_crowdstrike.py applies the usual
tiering. Keep the output out of git: it carries CrowdStrike report names and other metadata.
Exits 0 without doing anything when the credentials are not set.
"""
import csv
import datetime as dt
import ipaddress
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = (os.environ.get("FALCON_BASE_URL") or "https://api.crowdstrike.com").rstrip("/")
PAGE = 5000
COLS = ["Indicator", "Type", "Threats", "Adversaries", "Reports", "KillChain",
        "PublishDate", "LastUpdated", "MaliciousConfidence", "SHA1", "MD5"]
TYPE_MAP = {"domain": "Domain", "url": "URL",
            "username": "Credentials", "password": "Credentials", "email_address": "Credentials"}
CONF = {"high": "High", "medium": "Medium", "low": "Low"}
ANIMALS = ("PANDA", "BEAR", "KITTEN", "CHOLLIMA", "SPIDER", "JACKAL", "BUFFALO", "TIGER",
           "LEOPARD", "CRANE", "HAWK", "OCELOT", "WOLF", "LYNX")   # VAPORPANDA -> VAPOR PANDA, as in the UI


class ApiError(Exception):
    pass


def http(method, path, params=None, data=None, token=None):
    url = BASE + path + ("?" + urllib.parse.urlencode(params) if params else "")
    body = urllib.parse.urlencode(data).encode() if data else None
    headers = {"Accept": "application/json", "User-Agent": "ARTEX_IOC_FEED-sync"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if body:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    for attempt in range(6):
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and attempt < 5:
                wait = int(e.headers.get("X-RateLimit-RetryAfter", 0) or 0) - int(time.time())
                time.sleep(max(wait, 2 ** attempt))
                continue
            raise ApiError(f"{method} {path}: HTTP {e.code} {e.read().decode(errors='replace')[:300]}")
    raise ApiError(f"{method} {path}: failed after retries")


def token():
    r = http("POST", "/oauth2/token", data={"client_id": os.environ["FALCON_CLIENT_ID"],
                                             "client_secret": os.environ["FALCON_CLIENT_SECRET"]})
    return r["access_token"]


def fetch(tok, **query):
    """All indicators for one query (filter= or q=), paged by offset."""
    out, offset, sort = [], 0, {"sort": "published_date|asc"}
    while True:
        try:
            r = http("GET", "/intel/combined/indicators/v1", token=tok,
                     params={**query, "limit": PAGE, "offset": offset, **sort})
        except ApiError as e:
            if sort and " 400 " in str(e):      # sort syntax not accepted - page without it (dupes are merged by id)
                sort, out, offset = {}, [], 0
                continue
            raise
        res = r.get("resources") or []
        out += res
        total = ((r.get("meta") or {}).get("pagination") or {}).get("total", len(out))
        offset += len(res)
        if not res or offset >= total:
            return out


def iso(epoch):
    return dt.datetime.fromtimestamp(int(epoch), dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if epoch else ""


def actor(a):
    a = a.upper()
    for s in ANIMALS:
        if a.endswith(s) and len(a) > len(s) and a[-len(s) - 1] != " ":
            return a[:-len(s)] + " " + s
    return a


def to_row(i):
    t = i.get("type", "")
    if t == "ip_address":
        try:
            t = "IPv6" if ipaddress.ip_address(i["indicator"]).version == 6 else "IPv4"
        except ValueError:
            t = "ip_address"
    else:
        t = TYPE_MAP.get(t, t)
    kcs = [k.lower() for k in i.get("kill_chains") or []]
    return {
        "Indicator": i.get("indicator", ""),
        "Type": t,
        "Threats": ", ".join(i.get("malware_families") or []),
        "Adversaries": ", ".join(actor(a) for a in i.get("actors") or []),
        "Reports": ", ".join(i.get("reports") or []),
        "KillChain": "C2" if "c2" in kcs else (kcs[0].replace("_", " ").title() if kcs else ""),
        "PublishDate": iso(i.get("published_date")),
        "LastUpdated": iso(i.get("last_updated") or i.get("published_date"))
                       or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "MaliciousConfidence": CONF.get((i.get("malicious_confidence") or "").lower(), ""),
        "SHA1": "", "MD5": "",
    }


def main():
    args = sys.argv[1:]
    if "--out" not in args:
        sys.exit(__doc__)
    out = args[args.index("--out") + 1]
    stats = args[args.index("--stats") + 1] if "--stats" in args else None
    if not (os.environ.get("FALCON_CLIENT_ID") and os.environ.get("FALCON_CLIENT_SECRET")):
        print("CrowdStrike: FALCON_CLIENT_ID / FALCON_CLIENT_SECRET not set - skipping")
        return
    try:
        pull(out, stats, "--import" in args)
    except ApiError as e:
        sys.exit(f"CrowdStrike API error: {e}")


def pull(out, stats, do_import):
    tok = token()
    seen = {}
    for q in ({"filter": "malware_families:'ARTEX'"}, {"q": "artex"}):
        for i in fetch(tok, **q):
            seen[i.get("id") or (i.get("type"), i.get("indicator"))] = i
    rows = [to_row(i) for i in seen.values() if i.get("indicator")]
    tagged = sum(1 for r in rows if "ARTEX" in r["Threats"].upper())
    print(f"CrowdStrike: {len(rows)} indicators pulled ({tagged} tagged ARTEX)")
    if tagged < 1000:
        sys.exit("CrowdStrike: fewer than 1,000 ARTEX-tagged indicators came back - not importing a partial pull")
    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=COLS)
        w.writeheader()
        w.writerows(sorted(rows, key=lambda r: (r["Type"], r["Indicator"])))
    if do_import:
        cmd = [sys.executable, os.path.join(ROOT, "scripts", "import_crowdstrike.py"), "--append", "--authoritative", out]
        if stats:
            cmd += ["--stats", stats]
        subprocess.run(cmd, check=True)


if __name__ == "__main__":
    main()
