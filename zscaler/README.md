# Zscaler Internet Access (ZIA)

| File | Load into |
|---|---|
| `zia_destination_ips.txt` | A **Destination IP Group** used in a Firewall Filtering block rule. Single IPs and /24 ranges |
| `zia_url_denylist.txt` | The **Advanced Threat Protection denylist** or a **custom URL category** set to Block. A leading dot (`.example.com`) covers the domain and all its subdomains. Payload URLs are listed without `http://` |
| `zia_md5_hashes.txt` | **Custom file hashes** (MD5) for Malware Protection / Sandbox |

ZIA admin menus move between releases. If a menu below doesn't match yours, type the **bold name** into the ZIA Admin Portal search box.

## 1. Block ARTEX IPs (Firewall Filtering)

1. Open **Destination IP Groups** and click **Add**. Name it `ARTEX IOC`, type **Destination IP**, and paste the contents of `zia_destination_ips.txt` (skip the first `#` line).
2. Open **Firewall Filtering > Add Firewall Filtering Rule**. Set Destination = the `ARTEX IOC` group, action **Block/Drop**, and place it near the top.
3. Click **Save**, then **Activate**.

## 2. Block ARTEX domains and payload URLs

**Option A, simplest:** open **Advanced Threat Protection** policy > **Blocked Malicious URLs** (the ATP denylist) and paste `zia_url_denylist.txt`.

**Option B:** open **URL Categories > Add** and create a custom category named `ARTEX IOC` with the same entries. Then in **URL & Cloud App Control** add a rule that **Blocks** that category for all users. Use this option if you also want reporting on it.

Then click **Save > Activate**.

## 3. Block ARTEX malware hashes

Open **Custom File Hashes** (under Sandbox / Malware Protection) and add the MD5 values from `zia_md5_hashes.txt`. ZIA's custom hash list is MD5-based. The SHA256 hashes are blocked on the endpoint by CrowdStrike Falcon (`../crowdstrike`).

## 4. Keep it current

Zscaler's API can update all three lists automatically, and many teams drive it from their SOAR. Otherwise, re-paste the files after each update to this repo. Updates replace the old values.

## Check it's working

Filter **Web Insights** and **Firewall Insights** logs by the `ARTEX IOC` URL category or Destination IP Group. A blocked hit from an internal user means a device tried to reach ARTEX infrastructure. Investigate it with `../hunting/README.md`.
