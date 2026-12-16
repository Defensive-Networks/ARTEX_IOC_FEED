# Cloudflare

Three things you can turn on, from easiest to most complete. Do step 1 at minimum.

| File | What it is |
|---|---|
| `waf_ip_list_block.csv` | ARTEX attacker IPs (high confidence). **Start here** |
| `waf_ip_list_block_ranges.csv` | /24 ranges packed with ARTEX consoles. Add to the same list if you don't expect visitors from hosting providers |
| `waf_ip_list_monitor.csv` | Shared or transient IPs (VPNs, proxies, Cloudflare WARP). **Never block**. Log or challenge only |
| `waf_ip_list_compromised.csv` | **Compromised victim hosts, high risk.** Servers ARTEX broke into that may now be attacker-controlled. Optional: put them in their own list and block or challenge them |
| `waf_rules.md` | Copy-paste WAF rule expressions |
| `waf_rules.json` | The same rules, for the push script |
| `gateway_*.csv` | Zero Trust (Gateway) lists for blocking employees' outbound traffic |

## 1. Block ARTEX IPs on your websites (all plans, about 5 minutes)

1. Log in to the Cloudflare dashboard. In the left menu, open **Manage Account > Configurations > Lists**.
2. Click **Create new list**. Set the name to `artex_ioc_block` and the type to **IP**, then click **Create**.
3. Click **Add items > Upload CSV** and choose `waf_ip_list_block.csv`. Click **Add to list**.
4. Optional: upload `waf_ip_list_block_ranges.csv` into the same list.
5. Open your website (zone), then **Security > WAF > Custom rules > Create rule**.
6. Name it `ARTEX - block IP list`. Click **Edit expression** and paste `(ip.src in $artex_ioc_block)`. Set the action to **Block** and click **Deploy**.

Repeat step 6 for each website. The list is shared across the whole account.

## 2. Block ARTEX tools by fingerprint (all plans)

Open `waf_rules.md` and add Rules 1 to 3 the same way as step 6. They catch ARTEX's user-agents, its webshell header, and its probe URLs from **any** IP, including new ones not in the list yet.

**Free plan:** you get 5 custom rules per zone. Use the single combined rule at the bottom of `waf_rules.md`.

Rules 4 to 7 are optional and need Enterprise and/or Bot Management. The bot-score rule never challenges score 0 (unscored) or verified bots.

## 3. Block employees from reaching ARTEX (Cloudflare Zero Trust / Gateway)

1. Open **Zero Trust > Reusable components > Lists > Upload CSV**.
2. Upload each file listed in `gateway_manifest.json` as its own list. Zero Trust lists hold 1,000 entries on Free and Standard plans, so the domain and IP lists come in numbered parts:
   - `gateway_domains_block_part1.csv`, `_part2.csv`, …, type **Domains**, names `ARTEX domains 1`, `ARTEX domains 2`, …
   - `gateway_ips_block_part1.csv`, `_part2.csv`, …, type **IP addresses**, names `ARTEX IPs 1`, `ARTEX IPs 2`, …
   - `gateway_urls_block.csv`, type **URLs**, name `ARTEX URLs`
3. Open **Traffic policies > DNS policies > Add a policy**. Selector **Domain**, operator **in list**, value `ARTEX domains 1`. Add an **Or** condition for each other domain part. Action **Block**.
4. Open **Traffic policies > Network policies > Add a policy**. Selector **Destination IP**, operator **in list**, value `ARTEX IPs 1`. Add an **Or** condition for each other IP part. Action **Block**.

The number of parts changes as lists cross 1,000 entries, so check `gateway_manifest.json` after each update. The push script below handles this for you.

## Keep it updated automatically (optional)

`../scripts/push_to_cloudflare.py` does all of the above through the API and replaces list contents on each run. Its options are documented at the top of the script and in the main README. `../examples/github-actions-sync.yml` runs it on a schedule.

## Before you turn on Block

- If your own pentest vendor uses ARTEX, add their IPs to a **Skip** rule placed above these rules.
- Check **Security > Events** after a day to see what was blocked.
