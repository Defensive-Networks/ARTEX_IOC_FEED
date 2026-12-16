#!/usr/bin/env python3
"""
Push the ARTEX IOC feeds in this repo into a Cloudflare account.

Standard library only (Python 3.8+). Idempotent: every run replaces the list
contents with the current feed, so it is safe to run on a schedule.

Sub-commands
  waf-list   Create/refresh an account-level WAF custom IP list (e.g. $artex_ioc_block)
  waf-rule   Create/refresh zone WAF custom rules that use the list + ARTEX signatures
  gateway    Create/refresh Zero Trust (Gateway) DNS/IP/URL lists, optionally DNS + network block policies

Auth
  export CLOUDFLARE_API_TOKEN=...   (never pass the token on the command line)
  Token permissions:
    waf-list  -> Account | Account Filter Lists | Edit
    waf-rule  -> Zone    | Zone WAF | Edit            (for each zone)
    gateway   -> Account | Zero Trust | Edit

Feed source
  By default the feeds are read from this checkout. Use --source with a raw GitHub
  base URL (e.g. https://raw.githubusercontent.com/<org>/<repo>/main) to pull the
  latest published feeds instead.

Examples
  python3 scripts/push_to_cloudflare.py waf-list --account-id $CF_ACCOUNT --dry-run
  python3 scripts/push_to_cloudflare.py waf-list --account-id $CF_ACCOUNT --tiers block,block_ranges
  python3 scripts/push_to_cloudflare.py waf-rule --zone-id $CF_ZONE --list-name artex_ioc_block
  python3 scripts/push_to_cloudflare.py gateway  --account-id $CF_ACCOUNT --create-policies
"""
import argparse
import csv
import io
import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.request

API = "https://api.cloudflare.com/client/v4"
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
USER_AGENT = "artex-ioc-push/1.0"
RULE_PHASE = "http_request_firewall_custom"

WAF_TIERS = ("block", "block_ranges", "monitor", "compromised")
GATEWAY_FEEDS = {
    # list type -> (single-file feed, default list name). Lists over 1,000 entries are split into
    # numbered parts (cloudflare/gateway_manifest.json); each part becomes "<name> part N".
    "DOMAIN": ("cloudflare/gateway_domains_block.csv", "ARTEX IOC - domains (block)"),
    "IP": ("cloudflare/gateway_ips_block.csv", "ARTEX IOC - IPs (block)"),
    "URL": ("cloudflare/gateway_urls_block.csv", "ARTEX IOC - URLs (block)"),
}
GATEWAY_MANIFEST = "cloudflare/gateway_manifest.json"


class CFError(RuntimeError):
    pass


# --------------------------------------------------------------------------- HTTP
def token():
    t = os.environ.get("CLOUDFLARE_API_TOKEN", "").strip()
    if not t:
        sys.exit("CLOUDFLARE_API_TOKEN is not set.")
    return t


def cf(method, path, body=None, allow_404=False):
    url = API + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Bearer " + token())
    req.add_header("Content-Type", "application/json")
    req.add_header("User-Agent", USER_AGENT)
    for attempt in range(6):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                payload = json.loads(r.read().decode() or "{}")
                break
        except urllib.error.HTTPError as e:
            raw = e.read().decode(errors="replace")
            if e.code == 404 and allow_404:
                return None
            if e.code == 429 and attempt < 5:  # list op still running / rate limited
                time.sleep(5 * (attempt + 1))
                continue
            raise CFError(f"{method} {path} -> HTTP {e.code}: {raw[:800]}")
    if not payload.get("success", False):
        raise CFError(f"{method} {path} -> {payload.get('errors')}")
    return payload


def cf_paged(path):
    """GET every page of a v4 collection (page/per_page or cursor pagination)."""
    out, page, cursor = [], 1, None
    while True:
        sep = "&" if "?" in path else "?"
        q = f"{sep}cursor={cursor}" if cursor else f"{sep}page={page}&per_page=100"
        p = cf("GET", path + q)
        res = p.get("result") or []
        # some Zero Trust endpoints return [[...]]
        if res and isinstance(res[0], list):
            res = [i for chunk in res for i in chunk]
        out.extend(res)
        info = p.get("result_info") or {}
        cursor = (info.get("cursors") or {}).get("after")
        if cursor:
            continue
        total_pages = info.get("total_pages")
        if total_pages and page < total_pages:
            page += 1
            continue
        return out


# --------------------------------------------------------------------------- feeds
def read_feed(rel_path, source):
    if source:
        url = source.rstrip("/") + "/" + rel_path
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.read().decode()
    with open(os.path.join(REPO_ROOT, rel_path), encoding="utf-8") as f:
        return f.read()


def load_waf_items(tiers, source):
    """cloudflare/waf_ip_list_<tier>.csv  ->  [{'ip':..., 'comment':...}] (no header)."""
    items, seen = [], set()
    for tier in tiers:
        text = read_feed(f"cloudflare/waf_ip_list_{tier}.csv", source)
        for row in csv.reader(io.StringIO(text)):
            if not row or row[0].startswith("#"):
                continue
            ip = row[0].strip()
            ipaddress.ip_network(ip, strict=False)  # validate
            if ip in seen:
                continue
            seen.add(ip)
            comment = (row[1].strip() if len(row) > 1 else "")[:500]
            items.append({"ip": ip, "comment": comment} if comment else {"ip": ip})
    return items


def load_gateway_items(rel_path, source):
    """value,description CSV with header -> [{'value':..., 'description':...}]"""
    text = read_feed(rel_path, source)
    rows = list(csv.DictReader(io.StringIO(text)))
    return [{"value": r["value"].strip(), "description": (r.get("description") or "").strip()[:300]}
            for r in rows if r.get("value", "").strip()]


# --------------------------------------------------------------------------- WAF list
def wait_bulk(account_id, op_id):
    for _ in range(120):
        r = cf("GET", f"/accounts/{account_id}/rules/lists/bulk_operations/{op_id}")["result"]
        if r.get("status") == "completed":
            return
        if r.get("status") == "failed":
            raise CFError(f"bulk operation {op_id} failed: {r.get('error')}")
        time.sleep(2)
    raise CFError(f"bulk operation {op_id} did not finish in time")


def cmd_waf_list(a):
    tiers = [t.strip() for t in a.tiers.split(",") if t.strip()]
    bad = [t for t in tiers if t not in WAF_TIERS]
    if bad:
        sys.exit(f"Unknown tier(s): {bad}. Choose from {WAF_TIERS}.")
    name = a.list_name or ("artex_ioc_" + "_".join(tiers))[:50]
    items = load_waf_items(tiers, a.source)
    print(f"[waf-list] {len(items)} items from tiers {tiers} -> list '{name}'")
    if a.dry_run:
        for i in items[:10]:
            print("   ", i)
        print("    ... (dry run, nothing sent)")
        return
    lists = cf_paged(f"/accounts/{a.account_id}/rules/lists")
    lst = next((l for l in lists if l["name"] == name), None)
    if lst is None:
        desc = "ARTEX AI attack framework IOCs - managed by artex-ioc push script"
        lst = cf("POST", f"/accounts/{a.account_id}/rules/lists",
                 {"name": name, "kind": "ip", "description": desc})["result"]
        print(f"[waf-list] created list {name} ({lst['id']})")
    elif lst.get("kind") != "ip":
        sys.exit(f"List '{name}' exists but is kind={lst.get('kind')}, expected ip.")
    op = cf("PUT", f"/accounts/{a.account_id}/rules/lists/{lst['id']}/items", items)["result"]
    wait_bulk(a.account_id, op["operation_id"])
    print(f"[waf-list] list '{name}' now holds {len(items)} items. "
          f"Reference it in rules as: ip.src in ${name}")


# --------------------------------------------------------------------------- WAF rules
def signature_expression():
    with open(os.path.join(REPO_ROOT, "cloudflare/waf_rules.json"), encoding="utf-8") as f:
        rules = json.load(f)["rules"]
    return {r["ref"]: r for r in rules}


def cmd_waf_rule(a):
    rules = []
    if a.list_name:
        rules.append({
            "ref": f"ip_list_{a.list_name}"[:64],
            "description": f"ARTEX IOC - block source IPs in ${a.list_name}",
            "expression": f"(ip.src in ${a.list_name})",
            "action": a.action,
        })
    if not a.no_signatures:
        local = a.source is None
        if not local:
            print("[waf-rule] note: signature rules are read from the local checkout")
        sigs = []
        for ref, r in signature_expression().items():
            if r.get("optional") and not a.include_optional:
                continue
            have = {"enterprise"} if a.enterprise else set()
            if a.bot_management:
                have.add("bot_management")
            if not set(r.get("requires", [])) <= have:
                print(f"    skip {ref}: needs {', '.join(r['requires'])} (pass --enterprise / --bot-management)")
                continue
            sigs.append({"ref": ref, "description": r["description"],
                         "expression": r["expression"], "action": r["action"]})
        if a.combine:  # Free plan: 5 custom rules per zone - fold the block signatures into one rule
            blocks = [r for r in sigs if r["action"] == "block"]
            if blocks:
                sigs = [r for r in sigs if r["action"] != "block"] + [{
                    "ref": "artex_ioc_signatures",
                    "description": "ARTEX IOC - user-agents, webshell header, probe paths",
                    "expression": " or ".join(f"({r['expression']})" for r in blocks),
                    "action": "block"}]
        rules.extend(sigs)
    if not rules:
        sys.exit("Nothing to do: pass --list-name and/or drop --no-signatures.")
    print(f"[waf-rule] {len(rules)} rule(s) for zone {a.zone_id}:")
    for r in rules:
        print(f"    [{r['action']}] {r['description']}")
    if a.dry_run:
        print("    ... (dry run, nothing sent)")
        return
    ep = cf("GET", f"/zones/{a.zone_id}/rulesets/phases/{RULE_PHASE}/entrypoint", allow_404=True)
    if ep is None:
        cf("PUT", f"/zones/{a.zone_id}/rulesets/phases/{RULE_PHASE}/entrypoint",
           {"description": "Zone custom rules", "rules": [dict(r, enabled=True) for r in rules]})
        print("[waf-rule] created custom-rules entrypoint with ARTEX rules")
        return
    rs = ep["result"]
    existing = {r.get("ref"): r for r in rs.get("rules", []) if r.get("ref")}
    for r in rules:
        body = dict(r, enabled=True)
        if r["ref"] in existing:
            rid = existing[r["ref"]]["id"]
            cf("PATCH", f"/zones/{a.zone_id}/rulesets/{rs['id']}/rules/{rid}", body)
            print(f"    updated  {r['ref']}")
        else:
            if a.first:
                body["position"] = {"index": 1}
            cf("POST", f"/zones/{a.zone_id}/rulesets/{rs['id']}/rules", body)
            print(f"    created  {r['ref']}")


# --------------------------------------------------------------------------- Gateway
def gateway_files(source):
    """list type -> [feed files]; falls back to the single-file layout if there is no manifest."""
    try:
        return json.loads(read_feed(GATEWAY_MANIFEST, source))
    except (OSError, urllib.error.URLError, ValueError):
        return {t: [f] for t, (f, _) in GATEWAY_FEEDS.items()}


def cmd_gateway(a):
    acct = a.account_id
    existing_lists = [] if a.dry_run else cf_paged(f"/accounts/{acct}/gateway/lists")
    files = gateway_files(a.source)
    list_ids, keep = {}, set()
    for ltype, (_, default_name) in GATEWAY_FEEDS.items():
        feeds = files.get(ltype, [])
        base = f"{a.prefix}{default_name}"
        list_ids[ltype] = []
        for n, feed in enumerate(feeds, 1):
            items = load_gateway_items(feed, a.source)
            name = f"{base} part {n}" if "_part" in feed else base   # list names follow the file names
            keep.add(name)
            print(f"[gateway] {ltype:6} {len(items):4} items -> list '{name}'")
            if a.dry_run:
                continue
            lst = next((l for l in existing_lists if l["name"] == name), None)
            if lst is None:
                lst = cf("POST", f"/accounts/{acct}/gateway/lists",
                         {"name": name, "type": ltype, "items": items,
                          "description": "ARTEX AI attack framework IOCs - managed by artex-ioc push script"})["result"]
                print(f"          created ({lst['id']})")
            else:
                current = cf_paged(f"/accounts/{acct}/gateway/lists/{lst['id']}/items")
                have = {i["value"] for i in current}
                want = {i["value"] for i in items}
                append = [i for i in items if i["value"] not in have]
                remove = sorted(have - want)
                if append or remove:
                    cf("PATCH", f"/accounts/{acct}/gateway/lists/{lst['id']}",
                       {"append": append, "remove": remove})
                print(f"          updated (+{len(append)} / -{len(remove)})")
            list_ids[ltype].append(lst["id"])
    if a.dry_run:
        print("    ... (dry run, nothing sent)")
        return
    # lists this script made earlier that the current feed no longer uses (e.g. a part that went away)
    bases = tuple(f"{a.prefix}{n}" for _, n in GATEWAY_FEEDS.values())
    stale = [l for l in existing_lists
             if l["name"] not in keep and any(l["name"] == b or l["name"].startswith(b + " part ") for b in bases)]
    if not a.create_policies:
        print("[gateway] lists ready. Re-run with --create-policies to add DNS + network block policies.")
        if stale:
            print("[gateway] note: no longer used (remove from your policies, then delete): "
                  + ", ".join(l["name"] for l in stale))
        return
    any_in = lambda field, ids: " or ".join(f"any({field}[*] in ${i})" for i in ids)
    policies = [
        {"name": f"{a.prefix}ARTEX IOC - DNS block", "filters": ["dns"],
         "traffic": any_in("dns.domains", list_ids["DOMAIN"])},
        {"name": f"{a.prefix}ARTEX IOC - DNS resolved-IP block", "filters": ["dns"],
         "traffic": any_in("dns.resolved_ips", list_ids["IP"])},
        {"name": f"{a.prefix}ARTEX IOC - Network IP block", "filters": ["l4"],
         "traffic": " or ".join(f"net.dst.ip in ${i}" for i in list_ids["IP"])},
    ]
    current = cf_paged(f"/accounts/{acct}/gateway/rules")
    for p in policies:
        if not p["traffic"]:
            print(f"[gateway] skip policy '{p['name']}' (empty list)")
            continue
        body = dict(p, action="block", enabled=True,
                    description="ARTEX AI attack framework IOCs - managed by artex-ioc push script")
        hit = next((r for r in current if r.get("name") == p["name"]), None)
        if hit:
            cf("PUT", f"/accounts/{acct}/gateway/rules/{hit['id']}", body)
            print(f"[gateway] updated policy '{p['name']}'")
        else:
            cf("POST", f"/accounts/{acct}/gateway/rules", body)
            print(f"[gateway] created policy '{p['name']}'")
    for l in stale:  # policies no longer reference these
        cf("DELETE", f"/accounts/{acct}/gateway/lists/{l['id']}")
        print(f"[gateway] deleted unused list '{l['name']}'")


# --------------------------------------------------------------------------- CLI
def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--source", help="raw GitHub base URL to pull feeds from (default: local checkout)")
    p.add_argument("--dry-run", action="store_true", help="show what would be pushed, send nothing")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("waf-list", help="create/refresh a WAF custom IP list")
    s.add_argument("--account-id", required=True)
    s.add_argument("--tiers", default="block", help="comma list of: block, block_ranges, monitor, compromised (default: block)")
    s.add_argument("--list-name", help="default: artex_ioc_<tiers>")
    s.set_defaults(fn=cmd_waf_list)

    s = sub.add_parser("waf-rule", help="create/refresh zone WAF custom rules")
    s.add_argument("--zone-id", required=True)
    s.add_argument("--list-name", help="IP list to block on (e.g. artex_ioc_block)")
    s.add_argument("--action", default="block", choices=["block", "managed_challenge", "js_challenge", "log"])
    s.add_argument("--no-signatures", action="store_true", help="skip the UA/header/URI signature rules")
    s.add_argument("--include-optional", action="store_true", help="also deploy optional rules")
    s.add_argument("--enterprise", action="store_true", help="zone is Enterprise (allows the Log action)")
    s.add_argument("--bot-management", action="store_true", help="zone has Bot Management (bot score / JA4 fields)")
    s.add_argument("--first", action="store_true", help="insert new rules at the top of the custom rules")
    s.add_argument("--combine", action="store_true",
                   help="merge the block signature rules into one rule (Free plan allows 5 custom rules per zone)")
    s.set_defaults(fn=cmd_waf_rule)

    s = sub.add_parser("gateway", help="create/refresh Zero Trust Gateway lists (+ policies)")
    s.add_argument("--account-id", required=True)
    s.add_argument("--prefix", default="", help="prefix for list/policy names")
    s.add_argument("--create-policies", action="store_true", help="create DNS + network block policies")
    s.set_defaults(fn=cmd_gateway)

    a = p.parse_args(argv)
    try:
        a.fn(a)
    except CFError as e:
        sys.exit(f"Cloudflare API error: {e}")


if __name__ == "__main__":
    main()
