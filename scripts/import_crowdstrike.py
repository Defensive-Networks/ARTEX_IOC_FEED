#!/usr/bin/env python3
"""Turn a CrowdStrike Falcon Intelligence indicator export (CSV) into sources/crowdstrike_iocs.csv.

Usage:  python3 scripts/import_crowdstrike.py <falcon_indicators_export.csv>            full export: replaces the list
        python3 scripts/import_crowdstrike.py --append <recent_indicators.csv> [...]    adds/refreshes rows, keeps the rest
        python3 scripts/import_crowdstrike.py --append --authoritative <api_pull.csv>    as --append, and also drops kept
                                                                                        rows that this pull now rates as not ARTEX
        add --stats <file.json> to write a summary of what changed (used by the scheduled sync)

scripts/crowdstrike_api.py produces the input from the Falcon API in the same layout as a UI export.
Block-tier artex.<ip>.sslip.io / nip.io hostnames also get their embedded IP added to sources/intel_iocs.csv
(source "CrowdStrike Falcon Intelligence (derived)").

The raw export is NOT committed (it carries CrowdStrike report titles and other metadata).
Only the indicator, its tier, and a short note are kept.

Tiering
  block    ARTEX-tagged, MaliciousConfidence High or Medium (or unscored but tied to a report / named actor)
           + untagged payload URLs whose path is ARTEX tooling (/artex..., ARTEX-*)
  monitor  ARTEX-tagged with Low/blank confidence, untagged Low-confidence artex* hostnames,
           and anything that falls inside a CDN/shared-egress guard range
  skipped  Credentials (never published), and rows that only match "artex" as a substring of
           another threat (phishing kits, SEO spam for "Artex ELT manual" / "cleartext",
           QakBot DGAs, CobaltStrike on secure.artex.lc, MailU spoofing of Baykar, ...).
           Skipped rows are listed in sources/crowdstrike_out_of_scope.csv (credentials omitted).
"""
import csv
import ipaddress
import json
import os
import re
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from build import GUARD_NETS  # noqa: E402

TYPES = {"IPv4": "ipv4", "IPv6": "ipv6", "Domain": "domain", "URL": "url"}
ARTEX_HOST = re.compile(r"(^|[.\-\d])artex[a-z0-9-]*\.", re.I)   # artex.x.y, cue-artex.x, artexplus.x, ks2artex.x
ARTEX_PATH = re.compile(r"^https?://[^/]+/(?:[^?]*/)?artex[_\-/]", re.I)  # /artex_src/..., /ARTEX-Friend/..., /ARTEX/skills/...
EMBEDDED_IP = re.compile(r"(\d{1,3})[.-](\d{1,3})[.-](\d{1,3})[.-](\d{1,3})\.(?:sslip|nip)\.io$", re.I)


def tier_for(row):
    t, ind, conf = row["Type"], row["Indicator"].strip(), row["MaliciousConfidence"]
    tags = [x.strip().upper() for x in row["Threats"].split(",") if x.strip()]
    if t == "Credentials":
        return None, "credentials - never published"
    if t not in TYPES:
        return None, f"unsupported type {t}"
    if t == "URL" and ARTEX_PATH.match(ind):
        return "block", ""                      # ARTEX source / payload served from an operator box
    if "ARTEX" in tags:
        if conf in ("High", "Medium"):
            return "block", ""
        if not conf and (row["Adversaries"] or row["Reports"] or row["KillChain"] == "C2"):
            return "block", ""                  # unscored, but tied to a finished report or named actor
        return "monitor", ""
    if not tags and t == "Domain" and conf == "Low" and ARTEX_HOST.search(ind + "."):
        return "monitor", ""                    # untagged, low-confidence ARTEX console hostnames
    return None, f"not ARTEX: threats '{row['Threats'] or 'none'}'"


def read(path):
    return list(csv.DictReader(open(path, encoding="utf-8"))) if os.path.exists(path) else []


def derive_ips(out):
    """IP embedded in block-tier sslip.io / nip.io hostnames -> sources/intel_iocs.csv (idempotent)."""
    intel_path = os.path.join(ROOT, "sources", "intel_iocs.csv")
    have = {r["indicator"] for r in read(intel_path)}
    have |= {d["indicator"] for d in out}
    for f in ("shodan_observations.csv", "shodan_observations_updates.csv"):
        have |= {r["ip"] for r in read(os.path.join(ROOT, "sources", f))}
    excluded = {r["indicator"] for r in read(os.path.join(ROOT, "sources", "exclusions.csv"))}
    added = []
    for d in out:
        m = EMBEDDED_IP.search(d["indicator"]) if d["type"] == "domain" and d["tier"] == "block" else None
        if not m:
            continue
        ip = ".".join(m.groups())
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        net = ipaddress.ip_network(ip)
        if (ip in have or ip in excluded or not a.is_global
                or any(net.version == g.version and net.overlaps(g) for g in GUARD_NETS)):
            continue
        have.add(ip)
        added.append([ip, "ipv4", "block", "artex-console", "CrowdStrike Falcon Intelligence (derived)",
                      f"IP behind CrowdStrike-listed ARTEX host {d['indicator']}"])
    if added:
        with open(intel_path, "a", newline="", encoding="utf-8") as f:
            csv.writer(f).writerows(added)
    return [a[0] for a in added]


def main(srcs, append=False, authoritative=False, stats_path=None):
    cols = ["indicator", "type", "tier", "category", "source", "notes", "last_seen"]
    out_path = os.path.join(ROOT, "sources", "crowdstrike_iocs.csv")
    skip_path = os.path.join(ROOT, "sources", "crowdstrike_out_of_scope.csv")
    out, skipped = [], []
    if append:
        out = list(csv.DictReader(open(out_path, encoding="utf-8")))
        skipped = list(csv.DictReader(open(skip_path, encoding="utf-8")))
    known = {(d["type"], d["indicator"].lower()): d for d in out}
    before = {k: d["tier"] for k, d in known.items()}
    rows = [r for src in srcs for r in csv.DictReader(open(src, encoding="utf-8-sig"))]
    added = 0
    dropped = []
    for r in rows:
        tier, why = tier_for(r)
        typ = TYPES.get(r["Type"], "")
        ind = r["Indicator"].strip()
        if typ == "domain":
            ind = ind.lower().rstrip(".")
        if tier is None:
            if r["Type"] != "Credentials":
                skipped.append({"indicator": ind, "type": typ or r["Type"], "reason": why})
                if authoritative and (typ, ind.lower()) in known:
                    dropped.append(known.pop((typ, ind.lower())))
            else:
                skipped.append({"indicator": "[redacted credential]", "type": "credentials", "reason": why})
            continue
        if typ in ("ipv4", "ipv6"):
            net = ipaddress.ip_network(ind)
            if any(net.version == g.version and net.overlaps(g) for g in GUARD_NETS):
                tier = "monitor"
        threats = ", ".join(x.strip() for x in r["Threats"].split(",") if x.strip() and x.strip() != "ARTEX")
        kc = r["KillChain"]
        category = ("artex-payload-url" if typ == "url" else
                    "artex-c2" if kc == "C2" else
                    "artex-low-confidence" if tier == "monitor" else "artex-infrastructure")
        notes = "; ".join(x for x in (
            f"confidence {r['MaliciousConfidence'] or 'n/a'}",
            f"also {threats}" if threats else "",
            f"kill chain {kc}" if kc else "",
            "VAPOR PANDA" if "VAPOR PANDA" in r["Adversaries"] else "",
            f"updated {r['LastUpdated'][:10]}",
        ) if x)
        rec = {"indicator": ind, "type": typ, "tier": tier, "category": category,
               "source": "CrowdStrike Falcon Intelligence", "notes": notes,
               "last_seen": r["LastUpdated"][:10]}
        if (typ, ind.lower()) in known:
            known[(typ, ind.lower())].update(rec)     # refresh confidence / dates
        else:
            out.append(rec)
            known[(typ, ind.lower())] = rec
            added += 1
    if len(dropped) > max(50, len(before) // 20):
        sys.exit(f"refusing to drop {len(dropped)} indicators in one run - check the pull before importing")
    if dropped:
        gone = {id(d) for d in dropped}
        out = [d for d in out if id(d) not in gone]
    out.sort(key=lambda d: (["block", "monitor"].index(d["tier"]), d["type"], d["indicator"]))
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(out)
    kept_keys = {(d["type"], d["indicator"].lower()) for d in out}
    seen_skip, uniq = set(), []
    for d in skipped:   # one row per indicator; drop rows that are now kept
        k = (d["type"], d["indicator"].lower())
        if k in seen_skip or k in kept_keys:
            continue
        seen_skip.add(k)
        uniq.append(d)
    skipped = uniq
    with open(skip_path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["indicator", "type", "reason"])
        w.writeheader()
        w.writerows(skipped)
    derived = derive_ips(out)
    after = {(d["type"], d["indicator"].lower()): d["tier"] for d in out}
    new = [k for k in after if k not in before]
    changed = [(k, before[k], after[k]) for k in after if k in before and before[k] != after[k]]
    print("kept", len(out), dict(Counter((d["tier"], d["type"]) for d in out)), "| new this run:", added)
    print("skipped", len(skipped), "| tier changes:", len(changed), "| dropped:", len(dropped),
          "| derived IPs:", len(derived))
    if stats_path:
        json.dump({"rows_in": len(rows),
                   "new": Counter(after[k] for k in new),
                   "new_examples": {t: sorted(k[1] for k in new if after[k] == t)[:40] for t in ("block", "monitor")},
                   "tier_changes": Counter(f"{a} -> {b}" for _, a, b in changed),
                   "tier_change_examples": sorted(f"{k[1]} ({a} -> {b})" for k, a, b in changed)[:40],
                   "dropped": sorted(d["indicator"] for d in dropped),
                   "derived_ips": derived}, open(stats_path, "w"), indent=1)


if __name__ == "__main__":
    args = sys.argv[1:]
    stats = None
    if "--stats" in args:
        i = args.index("--stats")
        stats = args[i + 1]
        del args[i:i + 2]
    flags = {"--append", "--authoritative"}
    files = [a for a in args if a not in flags]
    if not files:
        sys.exit(__doc__)
    main(files, append="--append" in args, authoritative="--authoritative" in args, stats_path=stats)
