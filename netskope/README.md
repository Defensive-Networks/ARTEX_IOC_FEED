# Netskope One (SWG / Cloud Firewall)

| File | Load into |
|---|---|
| `netskope_url_list.txt` | A **URL List**: ARTEX domains (each listed both as `domain` and `*.domain`), payload URLs, IPs, and /24 ranges |
| `netskope_sha256.csv`, `netskope_md5.csv` | A **File Hash** list for the Malware Detection profile |

## 1. Block ARTEX domains, URLs, and IPs (needs Netskope SWG)

1. Open **Policies > Profiles > URL Lists > New URL List**. Name it `ARTEX IOC`, set URL Type **Exact**, and paste or upload `netskope_url_list.txt`.
2. Open **Policies > Profiles > Custom Categories > New**. Add `ARTEX IOC` as an included URL list.
3. In **Policies > Real-time Protection**, add a policy: Destination = the `ARTEX IOC` category, all users, action **Block**. Place it near the top.
4. Click **Apply Changes**.

Blocking by destination IP needs a Real-time Protection policy and, for traffic without SNI, a tenant setting enabled by Netskope Support. The domains and URLs work without it.

## 2. Block ARTEX malware hashes

The File Hash feature is enabled by Netskope; ask your account team if you don't see it.

1. Open **Policies > File > New File Profile > File Hash**. Select **SHA-256**, then **Import from CSV** with `netskope_sha256.csv`. Name it `ARTEX SHA256` and click **Save**.
2. Repeat with **MD5** and `netskope_md5.csv`.
3. Open **Policies > Threat Protection** and edit your Malware Detection profile. Add both lists as **blocklists**.
4. Click **Apply Changes**.

## 3. Automate it with Netskope Cloud Exchange (optional)

Cloud Threat Exchange (CTE) can ingest `../siem/stix2_bundle.json` and push the same indicators to your Netskope tenant **and** to CrowdStrike Falcon and other connected tools in one place. Add a STIX/TAXII or file source plugin pointing at this repo's files, then share to the Netskope tenant plugin.

## Check it's working

Search **Skope IT > Alerts / Page Events** for the `ARTEX IOC` category or the hash profiles. Blocked hits mean a user or device tried to reach ARTEX infrastructure. See `../hunting/README.md`.
