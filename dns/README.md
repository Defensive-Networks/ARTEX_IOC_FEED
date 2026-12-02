# DNS filtering

Blocking ARTEX domains at your DNS server stops infected or misused machines from reaching ARTEX command-and-control servers and the AI resellers operators use, whatever the device.

| File | For |
|---|---|
| `domains_block.txt` | Plain list, one domain per line (works almost everywhere, including Cisco Umbrella) |
| `windows_dns_block.ps1` | Windows Server DNS (Active Directory DNS) |
| `rpz_artex.zone` | Infoblox, BlueCat, BIND, PowerDNS, Unbound (Response Policy Zone) |
| `unbound_artex.conf` | Unbound without RPZ |
| `adblock_pihole.txt` | Pi-hole, AdGuard Home, NextDNS |
| `hosts_block.txt` | A single computer's `hosts` file |

**Cloudflare Gateway, Zscaler, Cato, and Netskope** users: use those folders instead. They block on and off network.

Blocking a domain also blocks its subdomains in every format except `hosts_block.txt`.

## Steps (in order of preference)

**Cloudflare Zero Trust (Gateway DNS):** see `../cloudflare/README.md` step 3.

**Zscaler, Cato Networks, Netskope:** the domain lists in `../zscaler`, `../cato`, and `../netskope` block these domains for every user on the SASE, on or off network. Prefer that over a DNS-server block.

**Windows Server DNS (Active Directory DNS):** copy this folder to each DNS server. Open PowerShell **as Administrator** and run `.\windows_dns_block.ps1`. To undo, run `.\windows_dns_block.ps1 -Remove`.

**Cisco Umbrella:** **Policies > Destination lists > Add**. Choose **Block**, then upload `domains_block.txt`.

**Infoblox / BlueCat / BIND (RPZ):** load `rpz_artex.zone` as a response-policy zone. For BIND, add to `named.conf`:
```
zone "artex.rpz" { type master; file "/etc/bind/rpz_artex.zone"; };
options { response-policy { zone "artex.rpz"; }; };
```
Then run `rndc reload`.

**Unbound:** copy `unbound_artex.conf` to `/etc/unbound/`, add `include: /etc/unbound/unbound_artex.conf` to `unbound.conf`, then run `unbound-control reload`.

**Pi-hole / AdGuard Home (small offices):** add the URL of `adblock_pihole.txt` as a blocklist (Pi-hole: **Adlists**, then **Tools > Update Gravity**; AdGuard: **Filters > DNS blocklists**).

## Not included on purpose

`../firewall/domains_monitor.txt` holds legitimate services ARTEX abuses (`webhook.site`, `oast.me`, `dnslog.cn`). Block those only for **servers**, not for staff. Developers use them legitimately.
