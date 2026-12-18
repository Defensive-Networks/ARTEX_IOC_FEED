// ARTEX retro-hunt - CrowdStrike Falcon Next-Gen SIEM / LogScale. Set the time picker to 90 days.
// First upload hunting/hunt_all_indicators.csv as a lookup file named artex_hunt_all_indicators.csv
// (Next-Gen SIEM > Lookup files). Re-upload it after each feed update. Run one numbered query at a time.
// data as of 2026-12-18

// 1. Network connections to or from any listed IP, every tier
#event_simpleName=/^(NetworkConnectIP4|NetworkReceiveAcceptIP4)$/
| match(file="artex_hunt_all_indicators.csv", field=RemoteAddressIP4, column=indicator, include=[tier, category, hunt_action], strict=true)
| groupBy([RemoteAddressIP4, tier, category, hunt_action], function=[count(as=events), min(@timestamp, as=first_seen), max(@timestamp, as=last_seen), collect([aid, ComputerName, #event_simpleName], limit=25)])

// 2. Connections into ARTEX-dense /24 ranges
#event_simpleName=NetworkConnectIP4
| cidr(RemoteAddressIP4, subnet=["103.48.132.0/24", "107.149.90.0/24", "154.9.244.0/24", "173.0.3.0/24", "180.178.58.0/24", "182.16.14.0/24", "182.16.98.0/24", "185.202.103.0/24", "186.244.247.0/24", "23.153.36.0/24", "23.225.199.0/24", "23.248.203.0/24", "38.11.173.0/24", "38.11.221.0/24", "38.11.56.0/24", "38.11.63.0/24", "38.12.72.0/24", "38.12.90.0/24", "38.38.166.0/24", "38.38.174.0/24", "38.38.175.0/24", "38.38.190.0/24", "38.45.125.0/24", "45.197.4.0/24", "82.158.192.0/24"])
| groupBy([RemoteAddressIP4], function=[count(as=events), max(@timestamp, as=last_seen), collect([aid, ComputerName], limit=25)])

// 3. DNS requests for listed domains
#event_simpleName=DnsRequest
| DomainName := lower(DomainName)
| match(file="artex_hunt_all_indicators.csv", field=DomainName, column=indicator, include=[tier, category, hunt_action], strict=true)
| groupBy([DomainName, tier, hunt_action], function=[count(as=events), max(@timestamp, as=last_seen), collect([aid, ComputerName], limit=25)])

// 4. ARTEX-style hostnames that are not in the feed yet
#event_simpleName=DnsRequest
| DomainName=/(^|\.)artex[a-z0-9-]*\.|(\d{1,3}[.-]){3}\d{1,3}\.(sslip|nip)\.io$/i
| match(file="artex_hunt_all_indicators.csv", field=DomainName, column=indicator, include=[tier], strict=false)
| default(field=tier, value="not in feed - review")
| groupBy([DomainName, tier], function=[count(as=events), max(@timestamp, as=last_seen), collect([aid, ComputerName], limit=25)])
