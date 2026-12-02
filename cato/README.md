# Cato Networks SASE

Cato blocks custom IOCs with **containers**: lists of IPs or domains that firewall rules can reference.

| File | Container type |
|---|---|
| `cato_ip_container.csv` | **IP** container: single IPs and /24 ranges (values in column A, no header, as Cato expects) |
| `cato_fqdn_container.csv` | **FQDN** container: ARTEX domains |

## 1. Create the containers

1. In the Cato Management Application, open **Resources > Categories > Containers > New**.
2. Set Display Name `ARTEX IOC - IPs` and Type **IP**. Under Source, choose **Upload file**, then select `cato_ip_container.csv`. Click **Save**.
3. Repeat with Display Name `ARTEX IOC - Domains`, Type **FQDN**, and file `cato_fqdn_container.csv`.

Uploading a new file later **replaces** the container's contents, so refreshes are clean. To skip manual uploads, choose **Sync from URL** (hourly or daily) with the raw GitHub link, for example `https://raw.githubusercontent.com/Defensive-Networks/ARTEX_IOC_FEED/main/cato/cato_ip_container.csv`.

## 2. Block them

1. Open **Security > Internet Firewall > New**. Under **App/Category**, choose **IP Container**, select `ARTEX IOC - IPs`, set action **Block**, and enable tracking.
2. Add a second rule with **FQDN Container** `ARTEX IOC - Domains`, action **Block**.
3. Move both rules near the top, then click **Publish**.
4. Optional: add the IP container to a **WAN Firewall** rule too, to stop site-to-site traffic toward ARTEX IPs.

## What Cato doesn't take from this list

**File hashes.** Cato's custom containers hold IPs and domains only. Block the ARTEX SHA256 hashes on the endpoint with CrowdStrike Falcon (`../crowdstrike`). Cato's own managed threat intelligence (part of the Threat Prevention license) also adds Cato's ARTEX IOCs on its own.

## Check it's working

Open **Monitoring > Events** and filter by the rule names. A blocked hit from a site or SDP user means a device tried to reach ARTEX infrastructure. See `../hunting/README.md`.
