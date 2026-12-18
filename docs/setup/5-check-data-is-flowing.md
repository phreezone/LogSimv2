# Step 5 — Check data is flowing

## 1. Run the health check

In the new dashboard, open the **Health** screen. The worst areas are listed first, and
each failing area has a **How to fix** link that opens the right guide beside it. The
screen first shows the last result the server kept. Click **Check again** to run every
check now.

Open the dashboard and click the **Health** tab. Each connection you set up in `.env`
shows a result. Fix anything red before going on; the message says what is wrong.

![Health checks for syslog and AWS](../images/dashboard-health.png)

## 2. Start one module

1. Click the **Modules** tab.
2. Pick one module you connected, for example **Cisco ASA**, and click **Start**.
3. Its log count should start climbing within a few seconds.

![Cisco ASA running, with its log count](../images/dashboard-module-running.png)

## 3. Find the logs in XSIAM

Logs take a few minutes to appear the first time. In XSIAM, open **Investigation →
Query Builder → XQL** and run the query for your module:

```
dataset = cisco_asa_raw
| sort desc _time
| limit 10
```

Swap in the dataset for the module you started:

| Module | Dataset |
|---|---|
| Cisco ASA | `cisco_asa_raw` |
| Cisco Firepower | `cisco_firepower_raw` |
| Check Point | `check_point_vpn_1_firewall_1_raw` |
| Fortinet FortiGate | `fortinet_fortigate_raw` |
| Palo Alto NGFW | `panw_ngfw_traffic_raw` |
| Zscaler | `zscaler_nssweblog_raw` |
| Apache httpd | `apache_httpd_raw` |
| Infoblox | `infoblox_infoblox_raw` |
| VMware ESXi | `vmware_esxi_raw` |
| Okta | `okta_sso_raw` |
| Cisco Duo | `duo_duo_raw` |
| Proofpoint | `proofpoint_tap_raw` |
| Windows | `microsoft_windows_raw` |
| AWS | `amazon_aws_raw` |
| Google Cloud | `google_cloud_logging_raw` |
| Entra ID sign-ins | `msft_azure_ad_raw` |
| Entra ID directory audit | `msft_azure_ad_audit_raw` |
| Exchange Online | `msft_o365_exchange_online_raw` |
| SharePoint / OneDrive | `msft_o365_sharepoint_online_raw` |

![TODO: screenshot — XQL results for cisco_asa_raw](../images/xsiam-xql-results.png)

Rows here mean LogSim is connected. You are done with setup.

## Nothing showing up?

| What you see | What to check |
|---|---|
| Health check red for a source | The `.env` values for that source, then restart LogSim |
| Health green, but no rows after 10 minutes | The data source in XSIAM is turned on, and the [content pack](4-connect-your-tenant.md#install-the-content-packs) is installed |
| Syslog sources only: no rows | The Broker VM listener port matches the table in [Step 4](4-connect-your-tenant.md#syslog-sources), and the port is open from the LogSim machine |
| Dashboard does not open | LogSim is still running, and nothing else uses port 5000 |

**Next:** [Use LogSim](../using/README.md)
