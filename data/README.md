# Data (for analysts)

| File | What's in it |
|---|---|
| `iocs.csv` / `iocs.json` | Every indicator in the repo, with tier, category, ports, last-seen date, /24, announced BGP prefix, ASN, AS name, source, and evidence |
| `scan_artex_all_results.csv` | All 851 internet-scan banners (820 IPs) returned for `artex` on 2026-12-01. Each row has the port, date, /24, ASN, org, country, every hostname, and our triage (`block` / `monitor` / `probed` / `exclude`) |
| `slash24_summary.csv` | Count of ARTEX IPs per /24 (useful for deciding which ranges to block) |
| `asn_summary.csv` | Count of ARTEX IPs per hosting network (ASN) |

How the data was collected and triaged: `../docs/METHODOLOGY.md`. Where each indicator came from: `../docs/SOURCES.md`.
