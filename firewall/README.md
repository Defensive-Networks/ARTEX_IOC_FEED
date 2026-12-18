# Firewalls

> **Cloudflare (WAF / Zero Trust), Zscaler, Cato Networks, Netskope:** use their own folders: [`../cloudflare`](../cloudflare/README.md), [`../zscaler`](../zscaler/README.md), [`../cato`](../cato/README.md), [`../netskope`](../netskope/README.md). They protect users on and off the network, so start there. This folder covers traditional firewalls.

| File | Use it for |
|---|---|
| `ip_block_all.txt` | **The one to use.** Every ARTEX IP and /24 to block (block + block_ranges) |
| `ip_block.txt` / `ip_block_ranges.txt` | The same list split into single IPs and ranges |
| `domains_block.txt` | ARTEX domains (for firewalls with FQDN / DNS filtering) |
| `urls_block.txt` | Payload and C2 URLs (for web filtering) |
| `ip_monitor.txt` | Shared or VPN IPs. **Log only, don't block** |
| `ip_compromised_victims.txt` | **Compromised victim hosts, high risk.** Servers ARTEX broke into that may now be attacker-controlled. Alert on any connection. Block if you have no business need to reach them |
| `ip_all_artex_related.txt` | Every ARTEX-related IP from our scan triage except false positives (block + monitor + compromised). Reference only. It includes `monitor` addresses, so don't block it as a whole |
| `checkpoint_ioc_feed.csv` | Check Point IOC import format |
| `windows_firewall_block.ps1`, `linux_ipset_block.sh`, `nftables_artex.nft` | Host-firewall scripts for servers |

Lines starting with `#` are comments. If your firewall rejects them, delete the first three lines.

> **URL feeds:** most firewalls below can pull a file straight from a URL and refresh it automatically. Use the raw GitHub link, for example `https://raw.githubusercontent.com/Defensive-Networks/ARTEX_IOC_FEED/main/firewall/ip_block_all.txt`. Swap in the file name for the other lists.

## Block both directions

Create **two** rules per firewall:

- **Inbound:** source = ARTEX list, action = deny.
- **Outbound:** destination = ARTEX list, action = deny.

Place them above any broad "allow" rules.

## By vendor

**Sophos Firewall (XGS)**
**Active threat response > Third-party threat feeds > Add**. Indicator type **IPv4 address**, using `ip_block_all.txt`. Add a second feed of type **Domain** using `domains_block.txt`. Action **Block**.

**Palo Alto Networks (PAN-OS / Panorama)**
**Objects > External Dynamic Lists > Add**. Type **IP List**, source = URL of `ip_block_all.txt`, refresh **Hourly**. Add a **Domain List** EDL using `domains_block.txt` and a **URL List** EDL using `urls_block.txt`. Use the IP EDL as source and destination in two Deny policies. Use the URL EDL in a URL Filtering profile set to block.

**Fortinet FortiGate**
**Security Fabric > External Connectors > Create New > Threat Feeds**:
- **IP Address** with `ip_block_all.txt`. Use it in firewall policies.
- **Domain Name** with `domains_block.txt`. Use it in DNS Filter, set to Block.
- **Malware Hash** with `../edr/hashes_sha256.txt`. Use it in AntiVirus.

**Check Point (R81+ / Quantum)**
In SmartConsole, open **Security Policies > Threat Prevention > IOC Management > Import** and import `checkpoint_ioc_feed.csv`. Check the column mapping against your version's import dialog.

**Cisco Secure Firewall (FMC / FTD)**
**Objects > Security Intelligence > Network Lists and Feeds > Add**. Choose **Feed** (URL) or **List** (upload `ip_block_all.txt`). Use **DNS Lists and Feeds** for `domains_block.txt`. Add both to the access-control policy's Security Intelligence tab as **Block**.

**SonicWall (SonicOS 7)**
**Object > Match Objects > Addresses > Dynamic External Address Groups > Add**. Point it at the URL of `ip_block_all.txt`, then use it in two deny rules.

**WatchGuard Firebox**
**Configuration > Default Threat Protection > Blocked Sites > Import** using `ip_block_all.txt`.

**pfSense / OPNsense**
**Firewall > Aliases > Add**. Type **URL Table (IPs)**, URL of `ip_block_all.txt`. Block on WAN (inbound) and LAN (outbound).

**Cisco ASA / Meraki MX**
There is no feed support. Use a manual object-group (ASA) or Layer 3 rules (Meraki, limited rule count). Better: front these sites with Cloudflare, Zscaler, Cato, or Netskope.

**Servers without a network firewall**
- Windows: run `.\windows_firewall_block.ps1` as Administrator (`-Remove` to undo).
- Linux: run `./linux_ipset_block.sh` as root, or `nft -f nftables_artex.nft`.

## Check it's working

A hit on an **outbound** rule means a machine inside your network tried to reach ARTEX infrastructure. Treat it as an incident: see `../hunting/README.md`.
