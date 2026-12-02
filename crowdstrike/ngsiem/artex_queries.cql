// ARTEX IOC hunting - CrowdStrike Falcon Next-Gen SIEM / LogScale (CQL)
// Setup: Next-Gen SIEM > Log management > Lookup files > Import the four CSVs in this folder.
// Run ONE query at a time. Adjust the time picker (e.g. 30 days).

// 1) Endpoints connecting to ARTEX IPs
#event_simpleName=/^NetworkConnectIP[46]$/
| match(file="artex_ioc_ips.csv", field=RemoteAddressIP4, column=indicator, include=[tier, category])
| table([@timestamp, ComputerName, UserName, RemoteAddressIP4, RemotePort, tier, category, ContextBaseFileName])

// 2) Endpoints connecting into ARTEX-dense ranges
#event_simpleName=NetworkConnectIP4
| match(file="artex_ioc_cidrs.csv", field=RemoteAddressIP4, column=indicator, mode=cidr, include=[tier, category])
| table([@timestamp, ComputerName, RemoteAddressIP4, RemotePort, tier, category])

// 3) DNS lookups of ARTEX domains (exact + subdomains)
#event_simpleName=DnsRequest
| match(file="artex_ioc_domains.csv", field=DomainName, column=indicator, mode=glob, ignoreCase=true, include=[tier, category])
| table([@timestamp, ComputerName, DomainName, tier, category, ContextBaseFileName])

// 4) ARTEX malware hashes executed
#event_simpleName=ProcessRollup2
| match(file="artex_ioc_hashes.csv", field=SHA256HashData, column=indicator, include=[category])
| table([@timestamp, ComputerName, UserName, FileName, FilePath, SHA256HashData, CommandLine])

// 5) ARTEX probe markers, folders and accounts in command lines
#event_simpleName=ProcessRollup2
| CommandLine=/ARTEX_WRITE_PROBE|ARTX_PERSIST_OK|artex_control_marker_zz9q|artx5v|ArtexProbe|artex-probe-|zzartx/i
| table([@timestamp, ComputerName, UserName, FileName, CommandLine])

// 6) Third-party firewall / proxy logs ingested into NG-SIEM (ECS fields) touching ARTEX IPs
source.ip=* OR destination.ip=*
| match(file="artex_ioc_ips.csv", field=destination.ip, column=indicator, include=[tier, category], strict=false)
| match(file="artex_ioc_ips.csv", field=source.ip, column=indicator, include=[tier, category], strict=false)
| tier=*
| table([@timestamp, #Vendor, source.ip, destination.ip, destination.port, tier, category])
