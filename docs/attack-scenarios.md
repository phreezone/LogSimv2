# Attack scenarios

A scenario is an attack in several steps across several products, using the same victim, host
and addresses throughout. Run one from the dashboard (**Threats & Scenarios → Run Attack
Scenario**, see [Fire threats and run scenarios](using/3-threats-and-scenarios.md)) or from the
terminal menu. Each scenario needs the modules it uses to be connected.

Steps marked **All loaded firewalls** go to every firewall module you have running (Cisco ASA,
Firepower, Check Point, FortiGate, Palo Alto NGFW, Zscaler), each in its own format and dataset.

Which detection each threat triggers, and what XSIAM needs before it fires, is in
[Detections](detections.md). Many steps have no built-in analytic and need a correlation rule;
the rules LogSim ships are in the `XSIAM imports` folder.

| Scenarios | What they are |
|---|---|
| 1–10 | Kill chains across cloud, identity, email, web and network products. 9 and 10 need Infoblox |
| 11–17 | Single Infoblox threats, for testing one detection |
| 18–23 | Linked kill chains, each built around one pivot so the alerts land in one case |
| 24–29 | Real attacks on a lab workstation with the Cortex XDR agent. See [XDR attack orchestration](modules/xdr-orchestration.md) |

The 21 Entra identity campaigns are listed in the same dashboard panel. See
[Identity campaigns](modules/microsoft-entra.md#identity-campaigns).

## Kill chains (1–17)

### Scenario 1 — AWS Cloud Pentest (Privilege Escalation + Defense Evasion)

*Narrative:* An attacker launches a Kali Linux instance in AWS, logs into the console from a Tor exit node as a second compromised user, escalates privileges by attaching the AdministratorAccess policy, then disables CloudTrail and GuardDuty before making an S3 bucket public for data staging.

| Step | Module | Dataset | Event | Key Hunt Fields |
|---|---|---|---|---|
| 1 | AWS CloudTrail | `amazon_aws_raw` | RunInstances (Kali AMI) | AMI contains "kali" |
| 2 | AWS CloudTrail | `amazon_aws_raw` | ConsoleLogin from Tor IP | `xdm.source.ip` = Tor node |
| 3 | AWS CloudTrail | `amazon_aws_raw` | AttachUserPolicy (AdministratorAccess) | `xdm.event.operation` = AttachUserPolicy |
| 4 | AWS CloudTrail | `amazon_aws_raw` | StopLogging (CloudTrail) | Defense evasion |
| 5 | AWS CloudTrail | `amazon_aws_raw` | DisableDetector (GuardDuty) | Defense evasion |
| 6 | AWS CloudTrail | `amazon_aws_raw` | PutBucketAcl (public ACL) | `xdm.target.resource.name` = bucket |

*Hunt:* Sequence query: same `xdm.auth.auth_username` performs AttachPolicy → StopLogging → DisableDetector within 10 minutes.


### Scenario 2 — Phishing Kill Chain (Email → Click → DNS → C2 → Credential Theft)

*Narrative:* A phishing email is delivered to a victim and not blocked. The victim clicks the malicious link. The browser resolves the phishing domain via Infoblox DNS *(if loaded)*, Zscaler or Check Point detects and may block the web request, all loaded network firewalls record the C2 callback, and the attacker authenticates to Okta with stolen credentials.

| Step | Module | Dataset | Event | Key Hunt Fields |
|---|---|---|---|---|
| 1 | Proofpoint | `proofpoint_tap_raw` | Phishing email delivered | `xdm.email.recipients`; `shared_guid` |
| 2 | Proofpoint | `proofpoint_tap_raw` | URL click permitted | `xdm.network.http.url` = phishing URL |
| 2b *(if Infoblox loaded)* | Infoblox | `infoblox_infoblox_raw` | DNS A query for phishing domain | `xdm.source.ip` = victim; `xdm.target.hostname` = phishing domain |
| 3 | Zscaler or Check Point | `zscaler_nssweblog_raw` / `check_point_vpn_1_firewall_1_raw` | Threat block or allowed web request | `xdm.source.ip` = victim; phishing URL |
| 4 | **All loaded firewalls** (Firepower, ASA, Checkpoint, Fortinet, Zscaler) | each firewall's dataset | Large outbound egress (C2 callback) | `xdm.source.sent_bytes` = large |
| 5 | Okta | `okta_sso_raw` | Login success from external IP | `xdm.source.ip` = attacker |

*Hunt:* Correlate `shared_guid` across Proofpoint events. Find victim `xdm.source.ip` appearing in Proofpoint click → Infoblox DNS query → firewall egress events within same session window.


### Scenario 3 — Insider Threat / Cloud Data Exfiltration (with DNS correlation)

*Narrative:* A malicious insider authenticates normally via Okta, accesses cloud credentials in AWS Secrets Manager/SSM, disables AWS Security Hub and Config, resolves the exfil destination domain via Infoblox DNS *(if loaded)*, uploads a large file to external cloud storage via Zscaler, and the outbound transfer is recorded by the network firewall.

| Step | Module | Dataset | Event | Key Hunt Fields |
|---|---|---|---|---|
| 1 | Okta | `okta_sso_raw` | Normal login from office IP | `xdm.event.outcome` = Success |
| 2 | AWS CloudTrail | `amazon_aws_raw` | GetSecretValue on credential path | `xdm.target.resource.name` contains "credential" |
| 3 | AWS CloudTrail | `amazon_aws_raw` | DisableSecurityHub | Defense evasion |
| 4 | AWS CloudTrail | `amazon_aws_raw` | StopConfigurationRecorder | Defense evasion |
| 4b *(if Infoblox loaded)* | Infoblox | `infoblox_infoblox_raw` | DNS A query for cloud storage domain | `xdm.source.ip` = insider; `xdm.target.hostname` = exfil destination |
| 5 | Zscaler | `zscaler_nssweblog_raw` | DLP event: large upload to cloud storage | `xdm.source.sent_bytes` > threshold |
| 6 | **All loaded firewalls** (Firepower, ASA, Checkpoint, Fortinet, Zscaler) | each firewall's dataset | Large outbound TCP session | `xdm.source.sent_bytes` > 50MB |

*Hunt:* Find `xdm.auth.auth_username` that appears in both AWS `DisableSecurityHub` and Zscaler DLP events within same day. Correlate `xdm.source.ip` across Okta login → Infoblox DNS → Zscaler upload.


### Scenario 4 — GCP Cloud Pentest (Privilege Escalation + Defense Evasion)

*Narrative:* An attacker accesses the GCP API from a Tor exit node to conduct reconnaissance, escalates privileges via IAM policy binding, creates a service account key for persistence, then disables Cloud Audit Logging and Security Command Center before making a GCS bucket public and exfiltrating a disk snapshot to an attacker-controlled project.

| Step | Module | Dataset | Event | Key Hunt Fields |
|---|---|---|---|---|
| 1 | GCP | `google_cloud_logging_raw` | API access from Tor exit node | `protoPayload.requestMetadata.callerIp` = Tor node |
| 2 | GCP | `google_cloud_logging_raw` | SetIamPolicy → roles/owner (privilege escalation) | `protoPayload.methodName` = SetIamPolicy |
| 3 | GCP | `google_cloud_logging_raw` | CreateServiceAccountKey (persistence) | `protoPayload.methodName` = CreateKey |
| 4 | GCP | `google_cloud_logging_raw` | UpdateSink (disable audit logging) | Defense evasion |
| 5 | GCP | `google_cloud_logging_raw` | UpdateNotificationConfig (disable SCC) | Defense evasion |
| 6 | GCP | `google_cloud_logging_raw` | SetIamPolicy on GCS bucket (make public) | `resource.type` = gcs_bucket |
| 7 | GCP | `google_cloud_logging_raw` | CreateSnapshot + SetIamPolicy (exfiltrate disk) | `protoPayload.methodName` = CreateSnapshot |

*Hunt:* Chain on `protoPayload.authenticationInfo.principalEmail` + Tor `callerIp` across SetIamPolicy → CreateKey → UpdateSink → SetBucketAcl events within the same 15-minute window.


### Scenario 5 — Web Application Compromise → Server C2

*Narrative:* An attacker scans a web application, exploits a web shell upload vulnerability, delivers a malicious payload through the shell, then the compromised server initiates anomalous outbound connections (post-exploit C2 beacon) — an unusual pattern since servers should not initiate external connections. The outbound beacon is visible across all loaded network firewall datasets.

**Firewall coverage:** Step 4 (server C2 beacon) sends to **all** loaded firewall modules simultaneously. Hunt by finding the server IP appearing as a *source* (not destination) in outbound Allow events — this reversal of normal traffic direction is the key detection signal.

| Step | Module | Dataset | Event | Key Hunt Fields |
|---|---|---|---|---|
| 1 | Apache httpd | `apache_httpd_raw` | Recon scan — directory traversal / scanner probing | `src_ip` = attacker; 4xx burst |
| 2 | Apache httpd | `apache_httpd_raw` | Web shell execution — POST to upload/script path | Unusual response code + body size pattern |
| 3 | Apache httpd | `apache_httpd_raw` | Malicious payload delivery via web shell | Error log entries; `AH01276` / script execution |
| 4 | **All loaded firewalls** | `cisco_firepower_raw`, `cisco_asa_raw`, `check_point_vpn_1_firewall_1_raw`, `fortinet_fortigate_raw`, `zscaler_*` | Anomalous outbound Allow from server IP | `xdm.source.ip` = server (not client!); `xdm.observer.action` = Allow |

*Hunt:* Find the server IP in `apache_httpd_raw` (victim of web shell) then find the same IP as `xdm.source.ip` in firewall Allow events shortly after. Servers initiating outbound connections to unknown external IPs is a high-fidelity indicator.


### Scenario 6 — VPN Compromise → Lateral Movement

*Narrative:* An attacker brute-forces VPN credentials, authenticates with impossible travel (same user connecting from two geographically distant IPs within minutes), then uses the VPN-assigned internal IP to enumerate SMB shares and move laterally to high-value hosts. Okta logs an impossible travel alert when the attacker also authenticates to SSO using the stolen credentials.

**Firewall coverage:** Steps 3–4 (SMB enumeration and lateral movement) send to **all** loaded firewall modules simultaneously. Join on the VPN-assigned IP across ASA VPN session logs → firewall SMB events to trace the full intrusion path.

| Step | Module | Dataset | Event | Key Hunt Fields |
|---|---|---|---|---|
| 1 | Cisco ASA | `cisco_asa_raw` | VPN brute-force — 109006 auth failures against VPN gateway | `xdm.source.ip` = attacker; `xdm.auth.auth_username` = victim |
| 2 | Cisco ASA | `cisco_asa_raw` | Impossible travel — VPN login from distant IP | Same username; different country in short time window |
| 3 | **All loaded firewalls** | each firewall's dataset | SMB share enumeration from VPN-assigned IP | `xdm.source.ip` = VPN-assigned; `xdm.network.application_protocol` = SMB |
| 4 | **All loaded firewalls** | each firewall's dataset | SMB lateral movement — new host target | `xdm.target.ip` = new internal host; SMB port 445 |
| 5 | Okta | `okta_sso_raw` | Impossible travel — SSO login from attacker IP | `xdm.source.ip` = attacker; `xdm.auth.auth_username` = victim |

*Hunt:* Find `xdm.auth.auth_username` in both `cisco_asa_raw` (vpn_bruteforce → vpn_impossible_travel) and `okta_sso_raw` (impossible_travel) within 30 min. Pivot on VPN-assigned IP across firewall SMB lateral events.


### Scenario 7 — AiTM Session Hijack → Cloud Abuse

*Narrative:* An attacker delivers a QR-code phishing email that bypasses Proofpoint's URL scanner (QR code images are not followed). The victim authenticates through an attacker-controlled reverse proxy (Adversary-in-the-Middle), and the session cookie is stolen. The attacker replays the token from a new IP, the session roams to an unrecognized device, and the attacker then pivots to AWS using the hijacked cloud session to assume a cross-account role and disable Security Hub.

| Step | Module | Dataset | Event | Key Hunt Fields |
|---|---|---|---|---|
| 1 | Proofpoint | `proofpoint_tap_raw` | QR-code phishing delivered — bypasses link scan | `xdm.email.recipients`; attachment type = image |
| 2 | Okta | `okta_sso_raw` | AiTM phishing — victim auth through reverse proxy | Session anomaly; `xdm.source.ip` = proxy IP |
| 3 | Okta | `okta_sso_raw` | Token reuse — stolen session cookie replayed | New IP; same session token |
| 4 | Okta | `okta_sso_raw` | Session roaming — hijacked session on new device | IP/device mismatch |
| 5 | AWS CloudTrail | `amazon_aws_raw` | AssumeRole — cross-account pivot with hijacked creds | `xdm.auth.auth_username` = victim; source = attacker IP |
| 6 | AWS CloudTrail | `amazon_aws_raw` | DisableSecurityHub — suppress GuardDuty findings | Defense evasion |

*Hunt:* Correlate Okta session start for the victim → AWS API calls from same access key or source IP within 10 min. Chain: aitm_phishing → token_reuse → session_roaming → AssumeRole → DisableSecurityHub on same `xdm.auth.auth_username`.


### Scenario 8 — Ransomware Precursor Kill Chain

*Narrative:* Multi-phase attack spanning the broadest module coverage in the simulator. A malware attachment is delivered via email. The attacker uses harvested credentials to brute-force Okta and bypass MFA. Once on the network, SMB shares are enumerated, files are staged via rare SMB transfers, AWS security controls are disabled, and large outbound egress sessions — consistent with pre-encryption data staging — appear across all loaded network firewall datasets.

**Firewall coverage:** Steps 4–5 (SMB enumeration + file staging) and Step 8 (large egress) send to **all** loaded firewall modules simultaneously.

| Step | Module | Dataset | Event | Key Hunt Fields |
|---|---|---|---|---|
| 1 | Proofpoint | `proofpoint_tap_raw` | Malware attachment delivered to victim mailbox | `xdm.email.attachments`; `xdm.event.outcome` = delivered |
| 2 | Okta | `okta_sso_raw` | Credential brute-force — attacker cycling harvested passwords | High-volume auth failures; `xdm.source.ip` = attacker |
| 3 | Okta | `okta_sso_raw` | MFA bypass — second factor bypassed after credential success | `xdm.event.type` = MFA bypass |
| 4 | **All loaded firewalls** | each firewall's dataset | SMB share enumeration — discovering accessible file shares | Port 445; many short connections to diverse internal hosts |
| 5 | **All loaded firewalls** | each firewall's dataset | SMB rare file transfer — bulk staging of sensitive data | Large `xdm.source.sent_bytes`; unusual file paths |
| 6 | AWS CloudTrail | `amazon_aws_raw` | StopConfigurationRecorder — halt AWS Config change tracking | Defense evasion before encryption |
| 7 | AWS CloudTrail | `amazon_aws_raw` | DeleteWebACL — remove inbound WAF protection | Defense evasion |
| 8 | **All loaded firewalls** | each firewall's dataset | Large egress — data staging outbound (pre-encryption exfil) | `xdm.source.sent_bytes` > 50MB; unusual destination |

*Hunt:* Timeline from Proofpoint delivery → Okta auth compromise → firewall SMB enumeration → AWS defense evasion → LARGE_EGRESS on the same day. Look for the victim username spanning Proofpoint → Okta → AWS events, and victim IP spanning all firewall datasets.


### Scenario 9 — DNS C2 Kill Chain *(requires Infoblox NIOS)*

*Narrative:* An attacker's implant on a compromised internal host attempts to beacon to a C2 controller. The first domain attempt is blocked at DNS (RPZ). The implant cycles through DGA-generated names (NXDOMAIN storm). The second domain is blocked at **every loaded network firewall** simultaneously. The third domain is new infrastructure — it resolves successfully and the C2 connection is established across all loaded firewalls.

**Firewall coverage:** This scenario sends firewall events to **all** loaded firewall modules simultaneously — Cisco Firepower, Cisco ASA, Check Point, Fortinet FortiGate, and Zscaler — each generating a block (Step 5) and an allowed connection (Step 7) in their respective log format and dataset. Load only the firewall modules you want to hunt in, or load all of them to practice cross-dataset correlation.

| Step | Module | Dataset | Event | Key Hunt Fields |
|---|---|---|---|---|
| 1 | Infoblox | `infoblox_infoblox_raw` | DHCPACK — victim host gets IP lease | `xdm.source.ip`; `xdm.source.host.mac_address`; `xdm.source.host.hostname` |
| 2 | Infoblox | `infoblox_infoblox_raw` | DNS A query — benign domain (connectivity check) | Normal NOERROR — establishes baseline |
| 3 | Infoblox | `infoblox_infoblox_raw` | DNS query + RPZ NXDOMAIN — 1st C2 domain blocked | `xdm.target.hostname` = C2 domain; `xdm.network.dns.dns_response_code` = NXDOMAIN |
| 4 | Infoblox | `infoblox_infoblox_raw` | NXDOMAIN storm — DGA cycling (2nd domain attempts) | 20–50 query+NXDOMAIN pairs (40–100 events); high-entropy subdomains; same `xdm.source.ip` |
| 5 | **All loaded firewalls** | `cisco_firepower_raw`, `cisco_asa_raw`, `check_point_vpn_1_firewall_1_raw`, `fortinet_fortigate_raw`, `zscaler_*` | Security Intel / URL block — 2nd domain blocked at FW | `xdm.observer.action` = Block; same `xdm.source.ip` across all datasets |
| 6 | Infoblox | `infoblox_infoblox_raw` | DNS A query — 3rd domain resolves (NOERROR) | `xdm.network.dns.dns_response_code` = NOERROR |
| 7 | **All loaded firewalls** | same as Step 5 | Allow — outbound connection established | `xdm.observer.action` = Allow; same `xdm.source.ip` across all datasets |

*Hunt:* Find `xdm.source.ip` generating both a NXDOMAIN storm in `infoblox_infoblox_raw` AND a successful outbound connection in any firewall dataset within the same hour. Join on `xdm.source.ip` across three datasets: DHCP (who is the device?) → DNS (what did they try to resolve?) → Firewall (what did they connect to?).


### Scenario 10 — Device Compromise: Full Lifecycle (DHCP → DNS → C2 → Threat Protect) *(requires Infoblox NIOS)*

*Narrative:* Complete device compromise story from the moment a device joins the network through C2 establishment. Spans **four or more XSIAM datasets**. The Threat Protect event at Step 7 is often the first alert — use it to pivot backward and build the full timeline. Steps 3 and 5 generate events across **all loaded network firewalls** simultaneously.

**Firewall coverage:** Steps 3 (benign baseline) and 5 (C2 block) send to **all** loaded firewall modules — Cisco Firepower, Cisco ASA, Check Point, Fortinet FortiGate, and Zscaler. Each produces events in its own dataset and format, giving you correlated evidence across all your network security tools for a single device's activity.

| Step | Module | Dataset | Event | Key Hunt Fields |
|---|---|---|---|---|
| 1 | Infoblox | `infoblox_infoblox_raw` | DHCPACK — device joins network | `xdm.source.mac_address`; `xdm.source.host.hostname`; lease timestamp |
| 2 | Infoblox | `infoblox_infoblox_raw` | DNS A query — normal domain (baseline) | NOERROR — establishes device is active |
| 3 | **All loaded firewalls** | each firewall's dataset | Allow — normal outbound web browsing | Legitimate destination; benign baseline for this IP |
| 4 | Infoblox | `infoblox_infoblox_raw` | DNS query + RPZ NXDOMAIN — 1st C2 attempt | `xdm.target.hostname` = C2 domain; RPZ CEF event logged |
| 5 | **All loaded firewalls** | each firewall's dataset | URL/Security Intel block — 2nd C2 attempt | `xdm.target.hostname` = C2 domain 2; Block action across all firewall datasets |
| 6 | Infoblox | `infoblox_infoblox_raw` | DNS A query — 3rd domain resolves (not yet blocked) | NOERROR; `xdm.target.hostname` = C2 domain 3 |
| 7 | Infoblox | `infoblox_infoblox_raw` | Threat Protect CEF DROP — post-connection detection | `xdm.alert.category` = C&C; `threat-protect-log` process |

*Hunt:* Find device MAC in `infoblox_infoblox_raw` → find same IP in `infoblox_infoblox_raw` NXDOMAIN storm → find same IP in `infoblox_infoblox_raw` CEF within same day. The Threat Protect event (Step 7) is likely the first alert; pivot backward through Steps 1–6 to build the complete device compromise timeline.


### Scenarios 11–17 — Infoblox threats

These single-event scenarios allow direct testing and validation of any specific Infoblox threat type without running a full multi-module kill chain.

| # | Name | Description |
|---|---|---|
| 11 | Infoblox — C2 Beacon | DNS query to C2 domain → NXDOMAIN (query+response pair) |
| 12 | Infoblox — DNS Tunneling | TXT exfil subdomain → SERVFAIL (query+response pair) |
| 13 | Infoblox — RPZ Block | `named` RPZ CEF rewrite (NXDOMAIN, NODATA or Local-Data) (query+CEF pair) |
| 14 | Infoblox — Threat Protect Block | NIOS `threat-protect-log` CEF DROP (single event) |
| 15 | Infoblox — NXDOMAIN Storm / DGA | 20–50 query+NXDOMAIN pairs (40–100 total events) from one source IP |
| 16 | Infoblox — DNS Flood | 20–50 rapid queries across diverse domains/types |
| 17 | Infoblox — DHCP Starvation | 20–50 DHCPDISCOVER events from spoofed random MACs |

## Linked kill chains (18–23)

Each of these is built around one pivot (a host, a server address, an attacker address, an AWS
principal or a user), so every stage's alert can group into one case. Alerts carry the user, the
address and the host wherever the event type allows. Where a chain crosses from one identity
system to another (Okta to AWS, an on-premises server to a cloud role), the matching value
appears on both sides.

### Scenario 18 — Domain Dominance (Phish → AD Recon → Kerberoast → DCSync → Lateral → Persistence)

*Narrative:* A phishing email lands on a domain user. The compromised host performs reverse-DNS and zone-transfer reconnaissance, then the attacker Kerberoasts service accounts, abuses directory-replication rights (DCSync) to pull credentials, moves laterally over SMB, and grants themselves delegation rights for persistence. **Pivot:** the victim user + host. A DHCP anchor (IP↔host) and a 4624 network-logon binding (IP↔user) let the IP-keyed DNS/SMB alerts resolve to the same identity as the DC-side AD alerts.

| Step | Module | Dataset | Event | Key Hunt Fields |
|---|---|---|---|---|
| Anchor | Infoblox | `infoblox_infoblox_raw` | DHCP_ACK — binds victim IP ↔ host | `xdm.source.ipv4`; MAC; hostname |
| Bind | Windows | `microsoft_windows_raw` | 4624 type-3 network logon — binds IP ↔ user | `IpAddress`; `TargetUserName` |
| 1 | Proofpoint | `proofpoint_tap_raw` | Malware attachment delivered to victim | `xdm.email.recipients` |
| 2 | Infoblox | `infoblox_infoblox_raw` | PTR reverse-DNS sweep + AXFR/IXFR zone transfer | ≥100 PTR / ≥50 distinct; AXFR queries |
| 3 | Windows | `microsoft_windows_raw` | Kerberoasting — 4769 RC4 service-ticket burst | `xdm.event.id` = 4769; weak encryption |
| 4 | Windows | `microsoft_windows_raw` | DCSync — 4662 directory-replication rights | `xdm.event.id` = 4662; replication GUID |
| 5 | **All loaded firewalls** | `cisco_asa_raw`, … | SMB share enumeration to unseen hosts | Port 445; ≥10 distinct targets |
| 6 | Windows | `microsoft_windows_raw` | Delegation rights modified (persistence) | delegation change event |

*Hunt:* Timeline the victim user + host across `microsoft_windows_raw` (Kerberoast → DCSync → delegation) and `infoblox_infoblox_raw`/`cisco_asa_raw` (recon + SMB) joined on the workstation IP via the 4624 binding.


### Scenario 19 — Beaconing Implant (Execution → DNS/Web C2 → Egress → Persistence → Anti-Forensics)

*Narrative:* A single infected workstation runs an implant end-to-end: a phishing document spawns a hidden-PowerShell process tree, the implant beacons to C2 over DNS and the web proxy, exfiltrates over HTTPS and periodic firewall egress, installs an auto-start service for persistence, and finally clears the Security event log. **Pivot:** the infected host (IP + hostname) — every stage keys to it, so the whole chain lands in one case.

| Step | Module | Dataset | Event | Key Hunt Fields |
|---|---|---|---|---|
| Anchor | Infoblox | `infoblox_infoblox_raw` | DHCP_ACK — binds host IP ↔ hostname | `xdm.source.ipv4`; MAC; hostname |
| Bind | Windows | `microsoft_windows_raw` | 4624 type-3 network logon — binds IP ↔ user | `IpAddress`; `TargetUserName` |
| 0 | Windows | `microsoft_windows_raw` | 4688 process tree — WINWORD → PowerShell → cmd → LOLBin | `NewProcessName`; `ParentProcessName`; `CommandLine` |
| 1 | Infoblox | `infoblox_infoblox_raw` | DNS C2 beacon — recurring queries to one domain | same `xdm.source.ipv4`; ≥10 queries/domain |
| 2 | Infoblox | `infoblox_infoblox_raw` | DNS tunneling — TXT query burst | ≥15 TXT queries |
| 2b | Zscaler | `zscaler_nssweblog_raw` | Web-layer C2 beacon — periodic HTTP callbacks | uncategorized URL; non-browser UA; small symmetric bytes |
| 3 | Zscaler | `zscaler_nssweblog_raw` | Data exfil / DLP upload over HTTPS | large `bytesout` |
| 4 | **All loaded firewalls** | `cisco_asa_raw`, … | Periodic outbound to the C2 IP | `xdm.source.ipv4` = host; C2 dst |
| 5 | Windows | `microsoft_windows_raw` | 4697 — implant service installed (auto-start) | `ServiceName`; suspicious `ServiceFileName` |
| 6 | Windows | `microsoft_windows_raw` | 1102 — Security audit log cleared (anti-forensics) | `xdm.event.id` = 1102 |

*Hunt:* Pivot on the host IP across `infoblox_infoblox_raw` (C2 beacon + tunnel), `zscaler_nssweblog_raw` (web C2), and `microsoft_windows_raw` (process tree, service install, log clear). The DNS C2/tunnel alerts carry the resolved user via the 4624 binding.


### Scenario 20 — Server Breach → Cloud Takeover (Web Exploit → Reverse Shell → DNS Exfil → S3 Exfil)

*Narrative:* A public web server is scanned, a web shell is uploaded and used to run commands, the server opens a reverse shell outbound, stages a DNS-tunnel exfil, and the attacker steals the server's EC2 instance-role credentials via SSRF/IMDS and uses them from an external IP to bulk-read and exfiltrate S3. **Pivot (on-prem):** the web server IP. The cloud stage links through the instance role.

| Step | Module | Dataset | Event | Key Hunt Fields |
|---|---|---|---|---|
| 1 | Apache httpd | `apache_httpd_raw` | Recon scan — 4xx burst from one attacker IP | `src_ip` = attacker; ≥50 4xx |
| 2 | Apache httpd | `apache_httpd_raw` | Web-shell upload — POST to script path | small response; upload path |
| 3 | Apache httpd | `apache_httpd_raw` | Command-injection payload via web shell | SQL/cmd patterns in URL |
| 4 | **All loaded firewalls** | `cisco_asa_raw`, … | Reverse shell / egress from the server IP | `xdm.source.ipv4` = server (not client!) |
| 5 | Infoblox | `infoblox_infoblox_raw` | DNS tunneling exfil from the server | ≥15 TXT queries from server IP |
| 6 | AWS CloudTrail | `amazon_aws_raw` | IMDS/SSRF credential theft — instance role used from external IP | `userIdentity.type` = AssumedRole; external `sourceIPAddress` |
| 7 | AWS CloudTrail | `amazon_aws_raw` | S3 read-exfil chain — ListBuckets → bulk GetObject | many GetObject; sensitive bucket |

*Hunt:* Find the web server IP in `apache_httpd_raw` (web shell) then as `xdm.source.ipv4` in firewall egress and `infoblox_infoblox_raw` DNS tunnel. In `amazon_aws_raw`, find the instance role used from a non-AWS `sourceIPAddress` (IMDS theft) followed by bulk S3 reads.


### Scenario 21 — Cloud Ransomware (Brute Force → Admin → Defense Evasion → Exfil → Encrypt → Key Destruction)

*Narrative:* A compromised AWS principal brute-forces the console, attaches AdministratorAccess, stops CloudTrail and S3 access logging, bulk-reads and exfiltrates S3 (double extortion), re-encrypts objects with a foreign-account KMS key and drops a ransom note, then disables and schedules deletion of the KMS keys so the data can never be recovered. **Pivot:** the AWS principal + attacker IP, threaded across every CloudTrail stage.

| Step | Module | Dataset | Event | Key Hunt Fields |
|---|---|---|---|---|
| 1 | AWS CloudTrail | `amazon_aws_raw` | Console-login credential brute force | high-volume ConsoleLogin failures |
| 2 | AWS CloudTrail | `amazon_aws_raw` | AttachUserPolicy (AdministratorAccess) | privilege escalation |
| 3 | AWS CloudTrail | `amazon_aws_raw` | StopLogging (CloudTrail) | defense evasion |
| 4 | AWS CloudTrail | `amazon_aws_raw` | PutBucketLogging disabled (S3 access logs) | defense evasion |
| 5 | AWS CloudTrail | `amazon_aws_raw` | S3 read-exfil chain (before encryption) | ListBuckets → bulk GetObject |
| 6 | AWS CloudTrail | `amazon_aws_raw` | CopyObject + GenerateDataKey ×N → DeleteObjects → ransom-note PutObject | foreign-account KMS key; ransom note key |
| 7 | AWS CloudTrail | `amazon_aws_raw` | DisableKey → ScheduleKeyDeletion (KMS) | `eventName` = ScheduleKeyDeletion |

*Hunt:* Chain the same principal / `sourceIPAddress` across AttachPolicy → StopLogging → S3 exfil → mass CopyObject-with-foreign-KMS → ScheduleKeyDeletion. The paired `GenerateDataKey` calls correctly show `sourceIPAddress` = s3.amazonaws.com.


### Scenario 22 — Perimeter Intrusion (Port Scan → Denied Inbound → VPN Brute Force → Web Exploit)

*Narrative:* A single external attacker IP probes the edge: it port-scans the perimeter firewalls, floods high-volume denied-inbound connections, brute-forces the VPN gateway, then attempts to exploit the public web server (Log4Shell and injection). **Pivot:** the external attacker IP — every stage uses the same address.

| Step | Module | Dataset | Event | Key Hunt Fields |
|---|---|---|---|---|
| 1 | **All loaded firewalls** | `cisco_asa_raw`, … | External port scan against the perimeter | one src IP → many ports |
| 2 | **All loaded firewalls** | `cisco_asa_raw`, … | High-volume denied inbound connections | 50–150 106023 denies from one IP |
| 3 | **All loaded firewalls** | `cisco_asa_raw`, … | VPN credential brute force | 109006 auth failures from one IP |
| 4 | Apache httpd | `apache_httpd_raw` | Log4Shell exploitation probe | `${jndi:` pattern in request |
| 5 | Apache httpd | `apache_httpd_raw` | Command/SQL injection payloads | injection patterns in URL |

*Hunt:* Pivot on the attacker IP across `cisco_asa_raw` (port scan → denied burst → VPN brute force) and `apache_httpd_raw` (Log4Shell + injection).


### Scenario 23 — Identity Attack → Cloud (MFA Fatigue + Tor Login → AWS SAML Federation → Privesc → Exfil)

*Narrative:* An attacker MFA-fatigues an Okta user and logs in from a Tor exit node, then the compromised identity federates into AWS via `AssumeRoleWithSAML` (the SAML `roleSessionName` is the Okta username), escalates to AdministratorAccess, and bulk-exfiltrates S3 — all as the same identity. **Pivot:** the victim username, carried from Okta into the AWS SAML session and every subsequent AWS call.

| Step | Module | Dataset | Event | Key Hunt Fields |
|---|---|---|---|---|
| 1 | Okta | `okta_sso_raw` | MFA-fatigue push bombing | repeated MFA prompts; one user |
| 2 | Okta | `okta_sso_raw` | Account takeover — successful login from Tor | `xdm.source.ipv4` = Tor; victim user |
| 3 | AWS CloudTrail | `amazon_aws_raw` | AssumeRoleWithSAML — Okta identity federates into AWS | `roleSessionName` = Okta user; SAML provider |
| 4 | AWS CloudTrail | `amazon_aws_raw` | AttachUserPolicy (AdministratorAccess) — as the victim | privilege escalation; victim principal |
| 5 | AWS CloudTrail | `amazon_aws_raw` | S3 read-exfil chain — as the victim | ListBuckets → bulk GetObject |

*Hunt:* Follow the victim username from `okta_sso_raw` (MFA bombing → Tor login) into `amazon_aws_raw` (`AssumeRoleWithSAML` roleSessionName → AttachUserPolicy → S3 exfil). The same username appears on both sides.


---
