# Firewalls

| File | Use it for |
|---|---|
| `ip_block_all.txt` | **The one to use.** Every ARTEX IP and /24 to block (block + block_ranges) |
| `ip_block.txt` / `ip_block_ranges.txt` | The same list split into single IPs and ranges, if your firewall wants them separate |
| `domains_block.txt` | ARTEX domains (for firewalls with FQDN / DNS filtering) |
| `urls_block.txt` | Payload and C2 URLs (for web filtering / URL categories) |
| `ip_monitor.txt` | Shared or VPN IPs. **Log only, don't block** |
| `ip_probed.txt`, `ip_shodan_all_artex_related.txt` | Victims / everything Shodan matched. Context only |
| `checkpoint_ioc_feed.csv` | Check Point IOC import format |
| `windows_firewall_block.ps1` | Script that blocks the list on Windows servers and PCs |
| `linux_ipset_block.sh`, `nftables_artex.nft` | Scripts that block the list on Linux |

Lines starting with `#` are comments. Most firewalls ignore them. If yours doesn't, open the file and delete the first three lines.

> **URL feeds:** most firewalls below can pull a file straight from a URL and refresh it automatically. That only works once this repository (or a copy of these files) is reachable without a login. While the repo is private, download the file and upload it by hand instead.

## Block both directions

Create **two** rules per firewall:

- **Inbound:** source = ARTEX list, action = deny.
- **Outbound:** destination = ARTEX list, action = deny.

Put them near the top of your rule base, above any broad "allow" rules.

## By vendor

**Palo Alto Networks (PAN-OS / Panorama)**
**Objects > External Dynamic Lists > Add**. Type **IP List**, Source = URL of `ip_block_all.txt`, recurring **Hourly**. Add a second EDL of type **Domain List** using `domains_block.txt`, and a third of type **URL List** using `urls_block.txt`. Use the IP EDL as source and destination in two security policies with action Deny. Use the URL EDL in a URL Filtering profile set to block.

**Fortinet FortiGate**
**Security Fabric > External Connectors > Create New > Threat Feeds**:
- **IP Address** with `ip_block_all.txt`. Use it in firewall policies as source and destination.
- **Domain Name** with `domains_block.txt`. Use it in DNS Filter as a remote category set to Block.
- **Malware Hash** with `../edr/hashes_sha256.txt`. Use it in AntiVirus.

**Cisco Secure Firewall (FMC / FTD)**
**Objects > Security Intelligence > Network Lists and Feeds > Add Network Lists and Feeds**. Type **Feed** (URL) or **List** (upload `ip_block_all.txt`). For domains, use **DNS Lists and Feeds** with `domains_block.txt`. Add both to the Security Intelligence tab of your access-control policy as **Block**.

**Cisco ASA / Meraki MX**
There is no URL-feed support. Create a network object-group from `ip_block_all.txt` (ASA) or Layer 3 deny rules (Meraki, limited rule count). Prefer DNS blocking (`../dns`) or Cloudflare Gateway for these.

**SonicWall (SonicOS 7)**
**Object > Match Objects > Addresses > Dynamic External Address Groups (DEAG) > Add**. Point it at the URL of `ip_block_all.txt`, then use the group in two deny rules.

**Sophos Firewall (XGS)**
**Active threat response > Third-party threat feeds > Add**. Indicator type **IPv4 address**, using `ip_block_all.txt`. Add a second feed of type **Domain** using `domains_block.txt`. Action **Block**.

**Check Point (R81+ / Quantum)**
In SmartConsole, open **Security Policies > Threat Prevention > IOC Management > Import**, then import `checkpoint_ioc_feed.csv`. Or add it as a Custom Intelligence Feed. Check the column mapping against your version's import dialog.

**WatchGuard Firebox**
**Configuration > Default Threat Protection > Blocked Sites > Import** using `ip_block_all.txt`.

**pfSense / OPNsense**
**Firewall > Aliases > Add**. Type **URL Table (IPs)**, URL of `ip_block_all.txt`, refresh 1 day. Create block rules on WAN (inbound) and LAN (outbound) using the alias. pfBlockerNG users: add the same URL as an IPv4 list, plus `domains_block.txt` under DNSBL.

**Windows servers / PCs (no network firewall)**
Copy this folder to the machine. Open PowerShell **as Administrator** and run `.\windows_firewall_block.ps1`. Run it again to refresh; run `.\windows_firewall_block.ps1 -Remove` to undo.

**Linux servers**
As root, run `./linux_ipset_block.sh` (iptables), or `nft -f nftables_artex.nft` (nftables).

## Check it's working

Look for denied connections in your firewall log against these lists. A hit on an **outbound** rule means a machine inside your network tried to reach ARTEX infrastructure. Treat that as an incident: see `../hunting/README.md`.
