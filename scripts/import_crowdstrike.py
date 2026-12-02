#!/usr/bin/env python3
"""Turn a CrowdStrike Falcon Intelligence indicator export (CSV) into sources/crowdstrike_iocs.csv.

Usage:  python3 scripts/import_crowdstrike.py <falcon_indicators_export.csv>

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
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from build import GUARD_NETS  # noqa: E402

TYPES = {"IPv4": "ipv4", "IPv6": "ipv6", "Domain": "domain", "URL": "url"}
ARTEX_HOST = re.compile(r"(^|[.\-\d])artex[a-z0-9-]*\.", re.I)   # artex.x.y, cue-artex.x, artexplus.x, ks2artex.x
ARTEX_PATH = re.compile(r"^https?://[^/]+/(?:[^?]*/)?artex[_-]", re.I)  # /artex_src/..., /ARTEX-Friend/..., /x/artex_y.py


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


def main(src):
    out, skipped = [], []
    for r in csv.DictReader(open(src, encoding="utf-8-sig")):
        tier, why = tier_for(r)
        typ = TYPES.get(r["Type"], "")
        ind = r["Indicator"].strip()
        if tier is None:
            if r["Type"] != "Credentials":
                skipped.append({"indicator": ind, "type": typ or r["Type"], "reason": why})
            else:
                skipped.append({"indicator": "[redacted credential]", "type": "credentials", "reason": why})
            continue
        if typ == "domain":
            ind = ind.lower().rstrip(".")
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
        out.append({"indicator": ind, "type": typ, "tier": tier, "category": category,
                    "source": "CrowdStrike Falcon Intelligence", "notes": notes,
                    "last_seen": r["LastUpdated"][:10]})
    out.sort(key=lambda d: (["block", "monitor"].index(d["tier"]), d["type"], d["indicator"]))
    cols = ["indicator", "type", "tier", "category", "source", "notes", "last_seen"]
    with open(os.path.join(ROOT, "sources", "crowdstrike_iocs.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(out)
    with open(os.path.join(ROOT, "sources", "crowdstrike_out_of_scope.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["indicator", "type", "reason"])
        w.writeheader()
        w.writerows(skipped)
    from collections import Counter
    print("kept", len(out), dict(Counter((d["tier"], d["type"]) for d in out)))
    print("skipped", len(skipped))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
