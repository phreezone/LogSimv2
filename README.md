# LogSim — log simulator for Cortex XSIAM

LogSim sends realistic logs from more than 20 security products into a Palo Alto Networks
Cortex XSIAM tenant. Use it to build analytics baselines, test parsing and detection rules,
demo attacks, and run training classes, without a real network to generate the data.

![The LogSim dashboard's Storyboard screen](docs/images/dashboard-storyboard.png)

## What it does

- **Normal traffic and threats.** Each product sends everyday activity and mixes in
  threats at the level you choose, from none to constant.
- **One company, every product.** Users, devices and IP addresses are shared across all
  products, so a sign-in, a firewall session and a DNS lookup belong to the same person.
- **Attacks on demand.** Fire a single threat, or run one of more than 20 attack scenarios
  that move across several products and land as one incident.
- **One user under attack.** Bad User mode concentrates suspicious activity on one user so
  they rise to the top of XSIAM's user risk scores.
- **Training classes.** Give every student the same attack story under their own identity.
- **Real endpoint attacks.** Run real attack techniques on a lab workstation with the
  Cortex XDR agent, alongside matching network logs.
- **Vulnerability scans.** LogSim plays Rapid7 InsightVM, Tenable and Greenbone OpenVAS, and reports
  current CVEs on the company's servers, workstations, IoT devices and old machines.
- **A web dashboard** to control all of it, plus a scheduler and health checks.

## Get started

1. [Set up LogSim](docs/setup/README.md): run it in Docker or with Python, fill in `.env`,
   connect your tenant and check data is arriving.
2. [Use LogSim](docs/using/README.md): run modules, fire threats, run scenarios and more.

The fastest route needs a single token from XSIAM's built-in Cribl integration, and sends
every product's logs.

## Supported products

| Product | XSIAM dataset | Sent by | Details |
|---|---|---|---|
| Cisco ASA | `cisco_asa_raw` | Syslog | [cisco-asa.md](docs/modules/cisco-asa.md) |
| Cisco Firepower | `cisco_firepower_raw` | Syslog | [cisco-firepower.md](docs/modules/cisco-firepower.md) |
| Check Point | `check_point_vpn_1_firewall_1_raw` | Syslog | [checkpoint.md](docs/modules/checkpoint.md) |
| Fortinet FortiGate | `fortinet_fortigate_raw` | Syslog | [fortinet.md](docs/modules/fortinet.md) |
| Palo Alto Networks NGFW | `panw_ngfw_traffic_raw`, `_url_raw`, `_threat_raw` | Syslog | [panw-ngfw.md](docs/modules/panw-ngfw.md) |
| Zscaler | `zscaler_nssweblog_raw`, `zscaler_nssfwlog_raw` | Syslog | [zscaler.md](docs/modules/zscaler.md) |
| Apache httpd | `apache_httpd_raw` | Syslog | [httpd.md](docs/modules/httpd.md) |
| Infoblox NIOS | `infoblox_infoblox_raw`, `infoblox_nios_raw`, `infoblox_nios_threat_raw` | Syslog | [infoblox.md](docs/modules/infoblox.md) |
| VMware ESXi | `vmware_esxi_raw` | Syslog | [vmware-esxi.md](docs/modules/vmware-esxi.md) |
| Linux (sshd, sudo, cron, auditd) | `linux_linux_raw` | Syslog | [linux-auth.md](docs/modules/linux-auth.md) |
| Okta | `okta_sso_raw` | HTTP collector | [okta.md](docs/modules/okta.md) |
| Cisco Duo | `duo_duo_raw` | HTTP collector | [cisco-duo.md](docs/modules/cisco-duo.md) |
| Proofpoint TAP | `proofpoint_tap_raw` | HTTP collector | [proofpoint.md](docs/modules/proofpoint.md) |
| Windows | `microsoft_windows_raw` | Windows Event Collector | [windows.md](docs/modules/windows.md) |
| AWS CloudTrail | `amazon_aws_raw` | S3 | [aws.md](docs/modules/aws.md) |
| Google Cloud | `google_cloud_logging_raw` | Pub/Sub | [gcp.md](docs/modules/gcp.md) |
| Entra ID sign-ins, audit and Identity Protection | `msft_azure_ad_raw`, `msft_azure_ad_audit_raw`, `msft_o365_azure_ad_raw`, `msft_azure_raw` | Cribl | [microsoft-entra.md](docs/modules/microsoft-entra.md) |
| Azure Activity, Storage, Key Vault, Azure AI, AKS | `msft_azure_raw` | Cribl | [azure-activity.md](docs/modules/azure-activity.md) |
| Microsoft 365 (Exchange, SharePoint and OneDrive, DLP, Copilot, Power BI) | `msft_o365_*_raw` | Cribl | [microsoft-365.md](docs/modules/microsoft-365.md) |
| Vulnerability scanners: Rapid7 InsightVM, Tenable, Greenbone OpenVAS | `uvm_findings`, `asset_inventory` | XSIAM's own integrations through an engine; Vulnerability Ingest API for Greenbone | [vuln-scanner.md](docs/modules/vuln-scanner.md) |
| Cortex XDR agent (real attacks on a lab workstation) | The agent's own data | WinRM | [xdr-orchestration.md](docs/modules/xdr-orchestration.md) |

Every product can also be sent through Cribl when its own connection is not set up. See
[Transports](docs/transports.md).

## Documentation

| Topic | Page |
|---|---|
| Setup guide | [docs/setup/README.md](docs/setup/README.md) |
| Using LogSim | [docs/using/README.md](docs/using/README.md) |
| Attack scenarios | [docs/attack-scenarios.md](docs/attack-scenarios.md) |
| Bad User use cases | [docs/bad-user-playbooks.md](docs/bad-user-playbooks.md) |
| Training mode | [docs/training-mode.md](docs/training-mode.md) |
| Detections, and the product that generates each | [docs/detections.md](docs/detections.md) |
| Firewall management plane | [docs/firewall-management-plane.md](docs/firewall-management-plane.md) |
| Generated values (domains, files, cloud IDs, user-agents) | [docs/value-cardinality.md](docs/value-cardinality.md) |
| Transports and the Cribl fallback | [docs/transports.md](docs/transports.md) |
| `config.json` reference | [docs/configuration.md](docs/configuration.md) |
| Terminal menu and run modes | [docs/how-to-run.md](docs/how-to-run.md) |
| Adding a module | [docs/extensibility.md](docs/extensibility.md) |
| What changed | [CHANGELOG.md](CHANGELOG.md) |
