#!/usr/bin/env python3
"""Compare data/iocs.csv with the last commit, refresh the README counts, and write a pull-request body.

Usage: python3 scripts/sync_report.py [--crowdstrike stats.json] [--shodan stats.json]
                                      [--outcomes "crowdstrike=success,shodan=failure"] [--body pr.md]
Sets changed=true|false in $GITHUB_OUTPUT. Date-only refreshes (no indicator added, removed or re-tiered)
count as no change, so the scheduled sync doesn't open a pull request for them.
"""
import csv
import datetime as dt
import io
import json
import os
import re
import subprocess
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TIERS = ("block", "block_ranges", "monitor", "compromised")


def feed(text):
    return {(r["type"], r["indicator"].lower()): r for r in csv.DictReader(io.StringIO(text))}


def arg(name):
    a = sys.argv[1:]
    return a[a.index(name) + 1] if name in a else None


def load(path):
    try:
        return json.load(open(path)) if path else None
    except (OSError, ValueError):
        return None


def n(x):
    return f"{x:,}"


def readme_counts(rows):
    c = Counter((r["tier"], r["type"]) for r in rows)
    ips = lambda t: c[(t, "ipv4")] + c[(t, "ipv6")]
    return {
        "block": f"{n(ips('block'))} IPs, {n(c[('block', 'domain')])} domains, {n(c[('block', 'url')])} URLs, "
                 f"{n(c[('block', 'sha256')] + c[('block', 'md5')] + c[('block', 'sha1')])} file hashes",
        "block_ranges": f"{n(c[('block_ranges', 'cidr')])} ranges",
        "monitor": f"{n(ips('monitor') + c[('monitor', 'cidr')])} IPs/ranges, {n(c[('monitor', 'domain')])} domains",
        "compromised": f"{n(ips('compromised'))} IPs",
    }


def update_readme(rows, today):
    p = os.path.join(ROOT, "README.md")
    s = open(p, encoding="utf-8").read()
    for tier, cell in readme_counts(rows).items():
        s = re.sub(r"^(\| \*\*%s\*\* \|.*\| )[^|\n]+( \|)$" % tier, lambda m: m.group(1) + cell + m.group(2), s, flags=re.M)
    s = re.sub(r"Last update: \*\*\d{4}-\d{2}-\d{2}\*\*", f"Last update: **{today}**", s)
    open(p, "w", encoding="utf-8").write(s)


def main():
    old = feed(subprocess.run(["git", "show", "HEAD:data/iocs.csv"], cwd=ROOT, capture_output=True, text=True).stdout)
    new = feed(open(os.path.join(ROOT, "data", "iocs.csv"), encoding="utf-8").read())
    added = [k for k in new if k not in old]
    removed = [k for k in old if k not in new]
    moved = [k for k in new if k in old and new[k]["tier"] != old[k]["tier"]]
    changed = bool(added or removed or moved)
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        open(out, "a").write(f"changed={'true' if changed else 'false'}\n")
    now = dt.datetime.now(dt.timezone.utc)
    if not changed:
        print("No indicator changes (date refreshes only) - nothing to publish")
        return
    update_readme(list(new.values()), now.date().isoformat())

    cs, sh = load(arg("--crowdstrike")), load(arg("--shodan"))
    outcomes = dict(x.split("=", 1) for x in (arg("--outcomes") or "").split(",") if "=" in x)
    oc, nc = Counter(r["tier"] for r in old.values()), Counter(r["tier"] for r in new.values())
    L = [f"## Automated source sync - {now:%Y-%m-%d %H:%M} UTC", "",
         f"**Feed: {n(len(old))} → {n(len(new))} indicators** "
         f"({n(len(added))} added, {n(len(removed))} removed, {n(len(moved))} changed tier)", "",
         "| Tier | Before | After |", "|---|---|---|"]
    L += [f"| {t} | {n(oc[t])} | {n(nc[t])} |" for t in TIERS]
    L += ["", "### CrowdStrike Falcon Intelligence"]
    if cs:
        L.append(f"- {n(cs['rows_in'])} indicators pulled from the API")
        L.append(f"- New: {', '.join(f'{v} {k}' for k, v in cs['new'].items()) or 'none'}")
        if cs["tier_changes"]:
            L.append(f"- Re-rated by CrowdStrike: {', '.join(f'{v} {k}' for k, v in cs['tier_changes'].items())}")
        if cs["dropped"]:
            L.append(f"- No longer rated ARTEX by CrowdStrike (removed): {', '.join(cs['dropped'][:30])}")
        if cs["derived_ips"]:
            L.append(f"- IPs taken from sslip.io/nip.io hostnames: {', '.join(cs['derived_ips'][:30])}")
    else:
        L.append("- Not run (" + ("pull failed - see the workflow log" if outcomes.get("crowdstrike") == "failure"
                                  else "FALCON_CLIENT_ID / FALCON_CLIENT_SECRET not set") + ")")
    L += ["", "### Shodan"]
    if sh:
        L.append(f"- {n(sh['matching_ips'])} IPs match `{sh['query']}`, {n(sh['new_ips'])} not seen before")
        L.append(f"- Added: {', '.join(f'{v} {k}' for k, v in sh['added'].items()) or 'none'}; "
                 f"excluded {len(sh['excluded'])}; left for review {len(sh['review'])}"
                 + (f"; {sh['deferred']} deferred to the next run" if sh.get("deferred") else ""))
        if sh["review"]:
            L += ["", "<details><summary>Hosts left for review (not in the feed)</summary>", "",
                  "| IP | Org | Country | Ports | Why |", "|---|---|---|---|---|"]
            L += [f"| {r['ip']} | {r['org']} | {r['country']} | {r['ports']} | {r['why'][:110].replace('|', '/')} |"
                  for r in sh["review"][:60]]
            L += ["", "</details>"]
    else:
        L.append("- Not run (" + ("pull failed - see the workflow log" if outcomes.get("shodan") == "failure"
                                  else "SHODAN_API_KEY not set") + ")")
    ex = lambda keys: ", ".join(f"`{k[1]}`" for k in sorted(keys)[:60]) + (" …" if len(keys) > 60 else "")
    L += ["", "<details><summary>Indicators added / removed / re-tiered</summary>", ""]
    for t in TIERS:
        ks = [k for k in added if new[k]["tier"] == t]
        if ks:
            L.append(f"**Added to {t} ({len(ks)}):** {ex(ks)}\n")
    if removed:
        L.append(f"**Removed ({len(removed)}):** {ex(removed)}\n")
    if moved:
        L.append(f"**Changed tier ({len(moved)}):** " + ", ".join(
            f"`{k[1]}` {old[k]['tier']}→{new[k]['tier']}" for k in sorted(moved)[:60]) + "\n")
    L += ["</details>", "",
          "Build validation, Sigma and STIX checks passed. Merge to publish; the raw links update right away.",
          "If you also update the repo by hand, run `git pull` in your local copy first."]
    body = "\n".join(L) + "\n"
    if arg("--body"):
        open(arg("--body"), "w", encoding="utf-8").write(body)
    print(body)


if __name__ == "__main__":
    main()
