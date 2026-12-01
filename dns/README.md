# DNS filtering

Blocking ARTEX domains at your DNS server stops infected or misused machines from reaching ARTEX command-and-control servers and the AI resellers operators use, whatever the device.

| File | For |
|---|---|
| `domains_block.txt` | Plain list, one domain per line (works almost everywhere) |
| `adblock_pihole.txt` | Pi-hole, AdGuard Home, AdGuard DNS, NextDNS, uBlock |
| `hosts_block.txt` | A computer's `hosts` file (single machines only) |
| `rpz_artex.zone` | BIND, Unbound, PowerDNS, Infoblox, BlueCat (Response Policy Zone) |
| `unbound_artex.conf` | Unbound without RPZ |
| `windows_dns_block.ps1` | Windows Server DNS (Active Directory DNS) |

Blocking a domain also blocks its subdomains in every format except `hosts_block.txt`.

## Steps

**Pi-hole:** open **Adlists** and add the URL of `adblock_pihole.txt` (or paste the domains into **Domains > Add domain to deny list**). Then run **Tools > Update Gravity**.

**AdGuard Home / AdGuard DNS / NextDNS:** **Filters > DNS blocklists > Add blocklist** using the URL of `adblock_pihole.txt` (or paste the lines into **Custom filtering rules**).

**Windows Server DNS:** copy this folder to each DNS server. Open PowerShell **as Administrator** and run `.\windows_dns_block.ps1`. To undo, run `.\windows_dns_block.ps1 -Remove`.

**BIND:** add to `named.conf`:
```
zone "artex.rpz" { type master; file "/etc/bind/rpz_artex.zone"; };
options { response-policy { zone "artex.rpz"; }; };
```
Then run `rndc reload`.

**Unbound:** copy `unbound_artex.conf` to `/etc/unbound/`, add `include: /etc/unbound/unbound_artex.conf` to `unbound.conf`, then run `unbound-control reload`.

**Cloudflare Zero Trust / Gateway:** see `../cloudflare/README.md` step 3.

**Cisco Umbrella:** **Policies > Destination lists > Add**. Choose **Block**, then upload `domains_block.txt`.

## Not included on purpose

`../firewall/domains_monitor.txt` holds legitimate services ARTEX abuses (`webhook.site`, `oast.me`, `dnslog.cn`). Block those only for **servers**, not for staff. Developers use them legitimately.
