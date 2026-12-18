"""MITRE ATT&CK technique tags for every LogSim threat.

The dashboard storyboard shows threats as ATT&CK techniques: a tile per technique that lights
up when one of its threats fires. This module says which techniques each threat represents.

Tagged against Enterprise ATT&CK v18. A threat gets one or more technique IDs; the first is
its primary technique (the tile it lights). A threat that represents no single technique
(a generic "IPS event" or "URL blocked" feed) is tagged [] and shows as Unmapped. Every
threat must resolve to a list, even an empty one: tests/test_attack_tags.py fails on a
threat no rule covers, so a new threat cannot slip in untagged.

How a threat is resolved, first match wins:

  1. OVERRIDES[module][threat]   hand tags for keys whose words would mislead the rules
  2. _module_rule(module, ...)   per-module logic (PAN vulnerability signatures by category)
  3. RULES                       ordered keyword rules over the threat key's words
  4. RULES over the alert name   for keys too terse to read (e.g. Okta "attack_start")

Threat keys are matched case-insensitively with any "wip_" prefix removed (wip_ marks a threat
not yet validated in the tenant; it does not change what the threat is).

Placeholders in a rule's tags resolve per module, so one rule fits every source:
  VALID   T1078.004 Cloud Accounts for cloud and SaaS identity sources, T1078.002 Domain
          Accounts for Windows, T1078.003 Local Accounts for Linux and ESXi, else T1078.
"""

from __future__ import annotations

import re

ATTACK_VERSION = "v18"

# Tactic columns, in kill-chain order.
TACTICS = [
    ("TA0043", "Reconnaissance"),
    ("TA0001", "Initial Access"),
    ("TA0002", "Execution"),
    ("TA0003", "Persistence"),
    ("TA0004", "Privilege Escalation"),
    ("TA0005", "Defense Evasion"),
    ("TA0006", "Credential Access"),
    ("TA0007", "Discovery"),
    ("TA0008", "Lateral Movement"),
    ("TA0009", "Collection"),
    ("TA0011", "Command and Control"),
    ("TA0010", "Exfiltration"),
    ("TA0040", "Impact"),
]
_TACTIC_NAME = dict(TACTICS)

# id -> (name, primary tactic id). Several techniques belong to more than one tactic in
# ATT&CK; the column shown is the tactic the threats here most often represent.
TECHNIQUES: dict[str, tuple[str, str]] = {
    # Reconnaissance
    "T1595": ("Active Scanning", "TA0043"),
    "T1595.001": ("Active Scanning: Scanning IP Blocks", "TA0043"),
    "T1595.002": ("Active Scanning: Vulnerability Scanning", "TA0043"),
    "T1590.002": ("Gather Victim Network Information: DNS", "TA0043"),
    # Initial Access
    "T1078": ("Valid Accounts", "TA0001"),
    "T1078.001": ("Valid Accounts: Default Accounts", "TA0001"),
    "T1078.002": ("Valid Accounts: Domain Accounts", "TA0001"),
    "T1078.003": ("Valid Accounts: Local Accounts", "TA0001"),
    "T1078.004": ("Valid Accounts: Cloud Accounts", "TA0001"),
    "T1133": ("External Remote Services", "TA0001"),
    "T1190": ("Exploit Public-Facing Application", "TA0001"),
    "T1199": ("Trusted Relationship", "TA0001"),
    "T1200": ("Hardware Additions", "TA0001"),
    "T1566": ("Phishing", "TA0001"),
    "T1566.001": ("Phishing: Spearphishing Attachment", "TA0001"),
    "T1566.002": ("Phishing: Spearphishing Link", "TA0001"),
    "T1566.004": ("Phishing: Spearphishing Voice", "TA0001"),
    # Execution
    "T1059": ("Command and Scripting Interpreter", "TA0002"),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", "TA0002"),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", "TA0002"),
    "T1059.009": ("Command and Scripting Interpreter: Cloud API", "TA0002"),
    "T1059.012": ("Command and Scripting Interpreter: Hypervisor CLI", "TA0002"),
    "T1053.003": ("Scheduled Task/Job: Cron", "TA0002"),
    "T1053.005": ("Scheduled Task/Job: Scheduled Task", "TA0002"),
    "T1053.007": ("Scheduled Task/Job: Container Orchestration Job", "TA0002"),
    "T1204.001": ("User Execution: Malicious Link", "TA0002"),
    "T1204.002": ("User Execution: Malicious File", "TA0002"),
    "T1569.002": ("System Services: Service Execution", "TA0002"),
    "T1609": ("Container Administration Command", "TA0002"),
    "T1610": ("Deploy Container", "TA0002"),
    "T1648": ("Serverless Execution", "TA0002"),
    "T1651": ("Cloud Administration Command", "TA0002"),
    # Persistence
    "T1098": ("Account Manipulation", "TA0003"),
    "T1098.001": ("Account Manipulation: Additional Cloud Credentials", "TA0003"),
    "T1098.002": ("Account Manipulation: Additional Email Delegate Permissions", "TA0003"),
    "T1098.003": ("Account Manipulation: Additional Cloud Roles", "TA0003"),
    "T1098.004": ("Account Manipulation: SSH Authorized Keys", "TA0003"),
    "T1098.005": ("Account Manipulation: Device Registration", "TA0003"),
    "T1098.007": ("Account Manipulation: Additional Local or Domain Groups", "TA0003"),
    "T1136.001": ("Create Account: Local Account", "TA0003"),
    "T1136.002": ("Create Account: Domain Account", "TA0003"),
    "T1136.003": ("Create Account: Cloud Account", "TA0003"),
    "T1543.002": ("Create or Modify System Process: Systemd Service", "TA0003"),
    "T1543.003": ("Create or Modify System Process: Windows Service", "TA0003"),
    "T1547.006": ("Boot or Logon Autostart Execution: Kernel Modules and Extensions", "TA0003"),
    "T1556": ("Modify Authentication Process", "TA0003"),
    "T1556.003": ("Modify Authentication Process: Pluggable Authentication Modules", "TA0003"),
    "T1556.006": ("Modify Authentication Process: Multi-Factor Authentication", "TA0003"),
    "T1556.007": ("Modify Authentication Process: Hybrid Identity", "TA0003"),
    "T1556.009": ("Modify Authentication Process: Conditional Access Policies", "TA0003"),
    "T1505.003": ("Server Software Component: Web Shell", "TA0003"),
    "T1574.006": ("Hijack Execution Flow: Dynamic Linker Hijacking", "TA0003"),
    "T1574.007": ("Hijack Execution Flow: Path Interception by PATH Environment Variable", "TA0003"),
    # Privilege Escalation
    "T1068": ("Exploitation for Privilege Escalation", "TA0004"),
    "T1134.005": ("Access Token Manipulation: SID-History Injection", "TA0004"),
    "T1484.001": ("Domain or Tenant Policy Modification: Group Policy Modification", "TA0004"),
    "T1484.002": ("Domain or Tenant Policy Modification: Trust Modification", "TA0004"),
    "T1548.001": ("Abuse Elevation Control Mechanism: Setuid and Setgid", "TA0004"),
    "T1548.003": ("Abuse Elevation Control Mechanism: Sudo and Sudo Caching", "TA0004"),
    "T1548.005": ("Abuse Elevation Control Mechanism: Temporary Elevated Cloud Access", "TA0004"),
    "T1611": ("Escape to Host", "TA0004"),
    # Defense Evasion
    "T1027": ("Obfuscated Files or Information", "TA0005"),
    "T1036": ("Masquerading", "TA0005"),
    "T1070": ("Indicator Removal", "TA0005"),
    "T1070.002": ("Indicator Removal: Clear Linux or Mac System Logs", "TA0005"),
    "T1070.008": ("Indicator Removal: Clear Mailbox Data", "TA0005"),
    "T1207": ("Rogue Domain Controller", "TA0005"),
    "T1218": ("System Binary Proxy Execution", "TA0005"),
    "T1535": ("Unused/Unsupported Cloud Regions", "TA0005"),
    "T1550.001": ("Use Alternate Authentication Material: Application Access Token", "TA0005"),
    "T1550.003": ("Use Alternate Authentication Material: Pass the Ticket", "TA0005"),
    "T1550.004": ("Use Alternate Authentication Material: Web Session Cookie", "TA0005"),
    "T1562": ("Impair Defenses", "TA0005"),
    "T1562.001": ("Impair Defenses: Disable or Modify Tools", "TA0005"),
    "T1562.002": ("Impair Defenses: Disable Windows Event Logging", "TA0005"),
    "T1562.004": ("Impair Defenses: Disable or Modify System Firewall", "TA0005"),
    "T1562.006": ("Impair Defenses: Indicator Blocking", "TA0005"),
    "T1562.007": ("Impair Defenses: Disable or Modify Cloud Firewall", "TA0005"),
    "T1562.008": ("Impair Defenses: Disable or Modify Cloud Logs", "TA0005"),
    "T1562.012": ("Impair Defenses: Disable or Modify Linux Audit System", "TA0005"),
    "T1564.008": ("Hide Artifacts: Email Hiding Rules", "TA0005"),
    "T1578": ("Modify Cloud Compute Infrastructure", "TA0005"),
    "T1578.001": ("Modify Cloud Compute Infrastructure: Create Snapshot", "TA0005"),
    "T1578.002": ("Modify Cloud Compute Infrastructure: Create Cloud Instance", "TA0005"),
    "T1578.003": ("Modify Cloud Compute Infrastructure: Delete Cloud Instance", "TA0005"),
    "T1578.005": ("Modify Cloud Compute Infrastructure: Modify Cloud Compute Configurations", "TA0005"),
    "T1620": ("Reflective Code Loading", "TA0005"),
    "T1666": ("Modify Cloud Resource Hierarchy", "TA0005"),
    # Credential Access
    "T1003.001": ("OS Credential Dumping: LSASS Memory", "TA0006"),
    "T1003.006": ("OS Credential Dumping: DCSync", "TA0006"),
    "T1003.007": ("OS Credential Dumping: Proc Filesystem", "TA0006"),
    "T1003.008": ("OS Credential Dumping: /etc/passwd and /etc/shadow", "TA0006"),
    "T1040": ("Network Sniffing", "TA0006"),
    "T1110": ("Brute Force", "TA0006"),
    "T1110.001": ("Brute Force: Password Guessing", "TA0006"),
    "T1110.003": ("Brute Force: Password Spraying", "TA0006"),
    "T1110.004": ("Brute Force: Credential Stuffing", "TA0006"),
    "T1528": ("Steal Application Access Token", "TA0006"),
    "T1539": ("Steal Web Session Cookie", "TA0006"),
    "T1552.001": ("Unsecured Credentials: Credentials In Files", "TA0006"),
    "T1552.004": ("Unsecured Credentials: Private Keys", "TA0006"),
    "T1552.005": ("Unsecured Credentials: Cloud Instance Metadata API", "TA0006"),
    "T1552.007": ("Unsecured Credentials: Container API", "TA0006"),
    "T1555.006": ("Credentials from Password Stores: Cloud Secrets Management Stores", "TA0006"),
    "T1557": ("Adversary-in-the-Middle", "TA0006"),
    "T1557.001": ("Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay", "TA0006"),
    "T1557.003": ("Adversary-in-the-Middle: DHCP Spoofing", "TA0006"),
    "T1558": ("Steal or Forge Kerberos Tickets", "TA0006"),
    "T1558.001": ("Steal or Forge Kerberos Tickets: Golden Ticket", "TA0006"),
    "T1558.003": ("Steal or Forge Kerberos Tickets: Kerberoasting", "TA0006"),
    "T1558.004": ("Steal or Forge Kerberos Tickets: AS-REP Roasting", "TA0006"),
    "T1606.002": ("Forge Web Credentials: SAML Tokens", "TA0006"),
    "T1621": ("Multi-Factor Authentication Request Generation", "TA0006"),
    "T1649": ("Steal or Forge Authentication Certificates", "TA0006"),
    # Discovery
    "T1018": ("Remote System Discovery", "TA0007"),
    "T1046": ("Network Service Discovery", "TA0007"),
    "T1069.002": ("Permission Groups Discovery: Domain Groups", "TA0007"),
    "T1069.003": ("Permission Groups Discovery: Cloud Groups", "TA0007"),
    "T1082": ("System Information Discovery", "TA0007"),
    "T1087.002": ("Account Discovery: Domain Account", "TA0007"),
    "T1087.003": ("Account Discovery: Email Account", "TA0007"),
    "T1087.004": ("Account Discovery: Cloud Account", "TA0007"),
    "T1135": ("Network Share Discovery", "TA0007"),
    "T1526": ("Cloud Service Discovery", "TA0007"),
    "T1580": ("Cloud Infrastructure Discovery", "TA0007"),
    "T1613": ("Container and Resource Discovery", "TA0007"),
    "T1619": ("Cloud Storage Object Discovery", "TA0007"),
    "T1654": ("Log Enumeration", "TA0007"),
    # Lateral Movement
    "T1021.001": ("Remote Services: Remote Desktop Protocol", "TA0008"),
    "T1021.002": ("Remote Services: SMB/Windows Admin Shares", "TA0008"),
    "T1021.004": ("Remote Services: SSH", "TA0008"),
    "T1021.007": ("Remote Services: Cloud Services", "TA0008"),
    "T1021.008": ("Remote Services: Direct Cloud VM Connections", "TA0008"),
    "T1570": ("Lateral Tool Transfer", "TA0008"),
    # Collection
    "T1114.002": ("Email Collection: Remote Email Collection", "TA0009"),
    "T1114.003": ("Email Collection: Email Forwarding Rule", "TA0009"),
    "T1213": ("Data from Information Repositories", "TA0009"),
    "T1213.002": ("Data from Information Repositories: Sharepoint", "TA0009"),
    "T1530": ("Data from Cloud Storage", "TA0009"),
    # Command and Control
    "T1071.001": ("Application Layer Protocol: Web Protocols", "TA0011"),
    "T1071.003": ("Application Layer Protocol: Mail Protocols", "TA0011"),
    "T1071.004": ("Application Layer Protocol: DNS", "TA0011"),
    "T1090.003": ("Proxy: Multi-hop Proxy", "TA0011"),
    "T1102": ("Web Service", "TA0011"),
    "T1105": ("Ingress Tool Transfer", "TA0011"),
    "T1568": ("Dynamic Resolution", "TA0011"),
    "T1568.001": ("Dynamic Resolution: Fast Flux DNS", "TA0011"),
    "T1568.002": ("Dynamic Resolution: Domain Generation Algorithms", "TA0011"),
    "T1571": ("Non-Standard Port", "TA0011"),
    "T1572": ("Protocol Tunneling", "TA0011"),
    # Exfiltration
    "T1041": ("Exfiltration Over C2 Channel", "TA0010"),
    "T1048": ("Exfiltration Over Alternative Protocol", "TA0010"),
    "T1048.003": ("Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol", "TA0010"),
    "T1537": ("Transfer Data to Cloud Account", "TA0010"),
    "T1567.002": ("Exfiltration Over Web Service: Exfiltration to Cloud Storage", "TA0010"),
    # Impact
    "T1485": ("Data Destruction", "TA0040"),
    "T1486": ("Data Encrypted for Impact", "TA0040"),
    "T1489": ("Service Stop", "TA0040"),
    "T1490": ("Inhibit System Recovery", "TA0040"),
    "T1496.001": ("Resource Hijacking: Compute Hijacking", "TA0040"),
    "T1496.003": ("Resource Hijacking: SMS Pumping", "TA0040"),
    "T1496.004": ("Resource Hijacking: Cloud Service Hijacking", "TA0040"),
    "T1498": ("Network Denial of Service", "TA0040"),
    "T1499": ("Endpoint Denial of Service", "TA0040"),
    "T1529": ("System Shutdown/Reboot", "TA0040"),
    "T1531": ("Account Access Removal", "TA0040"),
    "T1565.001": ("Data Manipulation: Stored Data Manipulation", "TA0040"),
}

_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")

# Module file name -> which Valid Accounts sub-technique "VALID" means there.
_CLOUD_IDENTITY = {
    "okta_sso", "cisco_duo", "azuread_signin", "azuread_audit", "azuread_identity_protection",
    "o365_azuread", "o365_exchange", "o365_sharepoint", "o365_dlp", "o365_general", "aws", "gcp",
    "azure_activity",
}
_VALID = {"windows_events": "T1078.002", "linux_auth": "T1078.003", "vmware_esxi": "T1078.003"}

# Ordered keyword rules: (regex over the threat key's words, tags). Words are the key in lower
# case with "_" and "-" turned into spaces. The first rule that matches wins, so specific
# phrases come before the general ones they contain.
RULES: list[tuple[str, list[str]]] = [
    # ── Deliberately unmapped: a whole feed, not one behaviour ────────────────────────────
    (r"^(ips|identity|smartdefense|app control|app control block|url block|url filtering|"
     r"webfilter block|security intel|network anomaly|antivirus|malware|fw threat|web threat|"
     r"cloud app threat|policy deny|threat web detect only|critical error|server error burst|"
     r"security events provider|third party signal access|risk detect|risk change|"
     r"policy risk action|policy reeval fail|threat detected|reported suspicious|generic risk|"
     r"file data web|file data internal|file data ocsp|host attack chain|"
     r"multiple risk indicators|multiple unusual activities|iam unusual activity|"
     r"newly seen resource change|new iam user resource mod|new domain activity|"
     r"anomalous user activity risk|unfamiliar features risk|sp anomalous activity|"
     r"admin confirmed compromised risk|sp admin confirmed compromised|threat intel risk|"
     r"sp threat intel|user reported suspicious risk|attack start|defense evasion|"
     r"ca operation unusual|vpc create flow log)$", []),

    # ── Multi-stage chains: tag the stage the storyboard should show first ───────────────
    (r"linux killchain|linux cred theft lateral", ["T1021.004", "T1003.008"]),
    (r"linux ransomware chain", ["T1486", "T1021.004"]),
    (r"linux fileless implant", ["T1620", "T1105"]),
    (r"linux c2 crossfeed", ["T1059.004", "T1071.001"]),
    (r"linux cred to cloud", ["T1078.004", "T1552.001"]),
    (r"linux to ad lateral", ["T1558.003", "T1021.004"]),
    (r"linux exfil to sharepoint", ["T1567.002", "T1078.004"]),
    (r"ssm execution chain|ssm send command|vmss command|vm command\b", ["T1651"]),
    (r"ses phishing chain", ["T1496.004", "T1566"]),
    (r"s3 read exfil chain", ["T1530"]),
    (r"sa create key impersonate chain", ["T1098.001", "T1078.004"]),

    # ── Phishing and email ────────────────────────────────────────────────────────────────
    (r"qr code phishing|credential phishing|phishing url|phishing campaign|bec impostor|"
     r"fastpass phishing", ["T1566.002"]),
    (r"aitm phishing|aitm token theft", ["T1557", "T1539"]),
    (r"callback phishing", ["T1566.004"]),
    (r"malware attachment|malicious macro", ["T1566.001", "T1204.002"]),
    (r"click permitted|click blocked", ["T1204.001", "T1566.002"]),
    (r"spam campaign", ["T1566"]),
    (r"email hiding|catch all hiding|sent to deleted scripted", ["T1564.008"]),
    (r"inbox manipulation", ["T1564.008"]),
    (r"forwarding", ["T1114.003"]),
    (r"mailbox delegation|send as permission|folder permission mod|mailbox permission removed",
     ["T1098.002"]),
    (r"mailbox rule create", ["T1564.008"]),
    (r"compliance search purge|recoverable items purge", ["T1070.008"]),
    (r"mailbox export log removal", ["T1070.008"]),
    (r"mailbox export|compliance search created", ["T1114.002"]),
    (r"mail accessed multi ip|single ip multi mailbox", ["T1114.002"]),
    (r"mailbox enumeration|cloud email infrastructure enum", ["T1087.003"]),
    (r"sensitive mail external", ["T1048"]),
    (r"cas mailbox changed|mailbox cas change", ["T1098"]),
    (r"anti phish policy|malware filter removed|safe attachment|safe link|dkim disabled|"
     r"transport rule disabled|dlp policy disabled", ["T1562.001"]),
    (r"exchange audit log disabled|audit bypass", ["T1562.008"]),
    (r"suspicious sending patterns|cloud email service abuse|ses sending enabled|"
     r"ses production request|ses activity|cloud email service activity", ["T1496.004"]),

    # ── Cloud logging, monitoring and security services turned off ──────────────────────
    (r"stop cloudtrail|trail deleted|update trail|put event selectors|disable audit logging|"
     r"logging sink|logging bucket|disable s3 logging|delete log stream|"
     r"route53 resolver logging|disable vpc flow logs|logging disabled|diagnostic settings|"
     r"bedrock delete logging|vertex disable model logging|logging external kms|"
     r"remote syslog disabled|log rotation disabled|log stream evasion|event hook deletion|"
     r"kube events delete|kube events removed|eventbridge rule deleted|stop config recorder|"
     r"network watcher delete|alert rule delete|suppression rule create|budget alert delete|"
     r"pubsub (subscription|topic) delete|eventhub delete|vpc create flow log",
     ["T1562.008"]),
    (r"mgmt logging suppressed", ["T1562.006"]),
    (r"disable (guardduty|security hub|macie|inspector|scc)|"
     r"guardrail deleted|model armor delete|ai safeguard|ai safeguards modified",
     ["T1562.001"]),
    (r"delete waf rule|cloud armor delete|firewall (rule )?(delete|change|modify|expose all)|"
     r"firewall policy delete|firewall rule (collection|group)|nsg rule change|"
     r"security group open all|sg remote access unknown|kube network policy|app gateway change",
     ["T1562.007"]),
    (r"^firewall disable", ["T1562.004"]),

    # ── Kubernetes ───────────────────────────────────────────────────────────────────────
    (r"kube exec|gke exec into pod|kube ephemeral", ["T1609"]),
    (r"kube (privileged pod|host ipc|host pid|host network|sensitive volume)|"
     r"gke privileged pod|privileged container", ["T1611", "T1610"]),
    (r"kube (sidecar pod|unknown registry|deployment|daemonset|statefulset|replicaset)",
     ["T1610"]),
    (r"kube cronjob", ["T1053.007"]),
    (r"kube (secret enumeration|unusual secret access|secret access|secret\b)", ["T1552.007"]),
    (r"kube (rbac enumeration|permission enumeration|enumeration|denied enumeration)|"
     r"kube scan tool", ["T1613"]),
    (r"kube (rolebinding|clusterrolebinding|clusterrole|rolebinding create delete|"
     r"clusterrole created)|gke cluster admin binding", ["T1098.003"]),
    (r"kube (anonymous|dashboard external|node external|service account external|"
     r"unusual sa api|denied api)|k8s sa outside cluster", ["T1078.004", "T1552.007"]),
    (r"kube admission controller", ["T1610"]),
    (r"kube (serviceaccount|serviceaccount create delete)", ["T1136.003"]),
    (r"kube (configmap|namespace|service|pod delete)$", []),
    (r"aks cluster change|kube cluster created deleted", ["T1578"]),

    # ── AI services ──────────────────────────────────────────────────────────────────────
    (r"denial of wallet", ["T1496.004"]),
    (r"bedrock model share", ["T1537"]),
    (r"(ai|ml) (model|dataset) download|vertex model exfil",
     ["T1530"]),
    (r"dataset (modification|poison|label)|label modification|"
     r"(rag )?kb modification|rag corpus modify|ai agent modified|vertex training malicious",
     ["T1565.001"]),
    (r"ml artifact destruction|vertex dataset delete", ["T1485"]),
    (r"ai model discovery|unusual model access", ["T1526"]),
    (r"tor predict|bedrock tor usage", ["T1090.003", "T1078.004"]),

    # ── Cloud compute, storage, keys and secrets ─────────────────────────────────────────
    (r"imds credential theft|compute outside region|lambda role remote", ["T1552.005"]),
    (r"secrets mass dump|secret mass access|ssm parameters dump|keyvault secret dump|"
     r"credential file access|secretmanager self grant", ["T1555.006"]),
    (r"storage key|eventhub auth rule", ["T1098.001"]),
    (r"storage shared key access|storage sas access", ["T1550.001"]),
    (r"cosmos key read", ["T1552.001"]),
    (r"s3 ransomware encrypt|s3 suspicious encryption", ["T1486"]),
    (r"keyvault certificate", ["T1649"]),
    (r"keyvault secret modified", ["T1565.001"]),
    (r"kms key policy foreign", ["T1537"]),
    (r"disable encryption", ["T1562"]),
    (r"kms key (destruction|destroy|disabled|version disable)|keyvault key|"
     r"keyvault secret deleted", ["T1485"]),
    (r"backup vault (deleted|policy)|backup delete protection|backup policy change|"
     r"storage (versioning|soft delete) disabled|cloudsql backup delete|ebs snapshot deletion|"
     r"gcs lifecycle tamper", ["T1490"]),
    (r"multiple (deletes|resource deletions)|bigquery table delete|project delete|"
     r"resource group delete|gcs bucket delete|vpc network delete|vertex dataset delete",
     ["T1485"]),
    (r"(make s3|make gcs|storage|blob|bigquery|sql instance|artifact registry) public|"
     r"blob (public|anonymous) access|cloudrun public deploy|s3 foreign bucket policy",
     ["T1530", "T1537"]),
    (r"s3 copy to foreign|storage cross account copy|s3 set replication|storage replication|"
     r"rds snapshot export unknown|cloudsql export external|ec2 export to s3|"
     r"compute image exfil|snapshot exfil|public snapshot share|rds share snapshot|"
     r"create and share snapshot|multiple snapshot export|snapshot sas|ebs snapshot block download",
     ["T1537"]),
    (r"(gcs bulk download|storage (multiple downloads|suspicious bulk download|"
     r"multiple objects suspicious)|bigquery data exfil|athena query exfil|glue job exfil|"
     r"database export|sql export|m365 storage exfiltration|backup storage access|"
     r"storage backup access|storage first access|unusual cloud object read)",
     ["T1530"]),
    (r"storage enumeration", ["T1619"]),
    (r"ebs snapshot created|snapshot create", ["T1578.001"]),
    (r"ebs (detach|volume attach)|vm disk attach", ["T1578.005"]),
    (r"ec2 instance type change|heavy compute allocation", ["T1496.001"]),
    (r"compute instance insert|vm create|multi region compute|compute allocation",
     ["T1578.002"]),
    (r"vm delete", ["T1578.003"]),
    (r"vm stop", ["T1489"]),
    (r"ec2 instance type change|heavy compute allocation", ["T1496.001"]),
    (r"dormant region compute", ["T1535"]),
    (r"modify user data|user data modify reboot|vm metadata modify|vm extension", ["T1651"]),
    (r"ec2 user data read", ["T1552.005"]),
    (r"ssh key modification", ["T1098.004"]),
    (r"serial console", ["T1021.008"]),
    (r"ssm start session", ["T1021.008"]),
    (r"ec2 backdoor public|vpc peering backdoor|vpn route create|modify route table|"
     r"route table change|vnet (device )?change|vpn connection change|p2s vpn change|"
     r"dns zone change|vpc route delete|mgmt config route change", ["T1578.005"]),
    (r"traffic mirroring|network packet capture|promiscuous", ["T1040"]),
    (r"transfer family server", ["T1048"]),
    (r"lambda (update code|unusual runtime|cross account permission)|iam passrole|"
     r"cloud function malicious deploy|cli from serverless", ["T1648"]),
    (r"runbook (write|delete)|automation account create|webhook create|cloudbuild trigger",
     ["T1648"]),
    (r"ssm inventory association", ["T1580"]),
    (r"org policy modify|organizations recon", ["T1666"]),
    (r"keyvault (config|modified exact|modification exact)|gcs bucket config modify|"
     r"storage config|container registry|kube (configmap|namespace|service|pod delete)\b|"
     r"gke public endpoint enabled", []),

    # ── Cloud identity and permissions ───────────────────────────────────────────────────
    (r"assume role with saml|token issuer anomaly", ["T1606.002"]),
    (r"cross account assume role|cross project|iam cross account role|"
     r"iam trust policy foreign|cross tenant|multitenant org join|delegated admin partner|"
     r"unknown tenant app access|app access unknown tenant", ["T1199"]),
    (r"failed assume role|service account impersonation|sa impersonation", ["T1078.004"]),
    (r"(create sa key|create access key|app credential added|app credential first use|"
     r"api token abuse|oauth2 token farm|refresh token persistence)", ["T1098.001"]),
    (r"(sp|mi) token remote usage|remote (service principal|managed identity) token|"
     r"session roaming|token reuse|anomalous token|universal logout bypass|"
     r"session clear bypass", ["T1550.001"]),
    (r"impersonation", ["T1550.004"]),
    (r"consent risky app|oauth consent abuse|malicious oauth app|oauth consent screen abuse|"
     r"rogue oauth client|delegated permission grant|permission delegation granted|"
     r"sp malicious application", ["T1528"]),
    (r"unauth app access|oauth2 scope denied|app sign on deny", ["VALID"]),
    (r"federated domain backdoor|federation change|failed federation change|"
     r"domain authentication change|shadow idp attack|cross idp hijack|rogue forest trust|"
     r"existing trust sid filter downgrade", ["T1484.002"]),
    (r"onprem sync collision|aad connect sync unusual host", ["T1556.007"]),
    (r"(ca policy|conditional access|named location|sign on policy downgrade|"
     r"risk policy bypass|device assurance bypass|tor zone bypass|zone blacklist|"
     r"device registration policy)", ["T1556.009"]),
    (r"mfa (bombing|fatigue)|push fatigue|sms otp bombing", ["T1621"]),
    (r"(mfa (bypass|reset|disabled|state disabled|downgrade|enroll)|authenticator downgrade|"
     r"bulk mfa reset|security info disabled|delete mfa device|auth method (added|removed)|"
     r"priv auth method added|tap registered|bypass code abuse|new phone takeover|"
     r"policy weakened)", ["T1556.006"]),
    (r"device swap enrollment", ["T1098.005"]),
    (r"new device signin", ["VALID"]),
    (r"sms pumping", ["T1496.003"]),
    (r"admin privilege revoke|site collection admin removed", ["T1531"]),
    (r"atypical account deletion", ["T1531"]),
    (r"(admin role add|attach admin policy|iam privilege escalation|"
     r"cloud permission escalation|role assigned outside pim|role assignment|"
     r"admin privilege|rogue admin creation|iam binding add|group privilege escalation|"
     r"app privilege escalation|sp app role assigned|sensitive role to group|"
     r"functions sensitive role|deploymentmanager self grant|external user added|"
     r"admin role granted|iam role create|granting access account|iam persistence|"
     r"sp owner granted|owner added to application|app owner added)", ["T1098.003"]),
    (r"pim elevation request", ["T1548.005"]),
    (r"pim alert disabled", ["T1562.001"]),
    (r"(pim role settings change|pim role change)", ["T1556.009", "T1098.003"]),
    (r"(admin role removals|multiple admin role removals|pim member removal|"
     r"owner removed from application|app owner removed|admin privilege revoke|"
     r"remove billing admin|billing role removed|account access removal|account disabled|"
     r"mass account deletion|user deletion|user deleted|user account deleted|"
     r"delete service account|disable service account|delete sa key|iam deny policy create|"
     r"idp delete|sp removed|service principal removed|application removed)", ["T1531"]),
    (r"rogue app (lifecycle|persists)", ["T1098.001"]),
    (r"(create suspicious user|user account created|user created|ephemeral account|"
     r"short lived account|user create delete short|account created nonstandard|"
     r"scim bulk create|registration abuse|unusual guest invitation|"
     r"external guest invitation|service principal (application )?created|sp created|"
     r"kube serviceaccount)", ["T1136.003"]),
    (r"(update login profile|user password reset|account unlock password reset|"
     r"admin password reset|rds master password change|cloud group change|"
     r"azure group create delete|group created deleted|"
     r"application uri modification)", ["T1098"]),
    (r"unverified domain added|domain verification", ["T1484.002"]),
    (r"adfs health server added", ["T1556.007"]),
    (r"bitlocker key retrieval", ["T1552.004"]),
    (r"(iam recon|graph enumeration|admin role enumeration|graph privileged app|"
     r"multi region (discovery|enumeration)|iam recon testpermissions)", ["T1087.004"]),
    (r"(graph (throttling|denied burst|large responses|response size spike)|api throttling|"
     r"multiple denied actions|unusual resource access by app|unusual resource by app|"
     r"first sso resource org|multi resource sso|sso multi unusual|sso first resource org)",
     ["T1526"]),
    (r"log enumeration", ["T1654"]),
    (r"powershell signin|first powershell op", ["T1059.009", "T1078.004"]),
    (r"pentest", ["T1595"]),
    (r"device code", ["T1528"]),
    (r"breached credential|leaked credentials|sp leaked credentials", ["VALID"]),
    (r"root user activity", ["T1078.004"]),
    (r"console login brute force", ["T1110.001"]),
    (r"console first login nonuser", ["T1078.004"]),
    (r"break glass login", ["T1078.004"]),
    (r"impossible travel cloud|unusual country api|cloud identity unusual country|"
     r"high risk ip activity|unusual cloud identity user agent", ["T1078.004"]),
    (r"mfa fraud reported|fraud report", ["T1621"]),

    # ── Sign-in patterns (cloud IdPs, VPN, SSO) ─────────────────────────────────────────
    (r"vpn data exfil", ["T1048"]),
    (r"vpn (brute force|password spray)", ["T1110.003", "T1133"]),
    (r"vpn (tor login)", ["T1090.003", "T1133"]),
    (r"vpn", ["T1133", "VALID"]),
    (r"password spray|user spray|spray ip rotation|ip rotation sso|lateral sso attempts|"
     r"account lockout spray|internal password spray", ["T1110.003"]),
    (r"smtp spray", ["T1071.003"]),
    (r"credential stuffing", ["T1110.004"]),
    (r"radius brute force|brute force|bruteforce|brute\b|intense sso failures|"
     r"multiple failed logins|auth bruteforce|sso brute force|su brute|sudo brute|"
     r"faillock lockout|account lock limit", ["T1110.001"]),
    (r"^tor$|^tor connection$", ["T1090.003"]),
    (r"(^| )tor( |$)|tor (login|signin|api access)|api call from tor|"
     r"saas api from tor|tor admin app pivot|anonymous ip|multi sso anon proxy|sso tunnel",
     ["T1090.003", "VALID"]),
    (r"impossible travel|imp travel|new country|first country|suspicious country|"
     r"rejected country|suspicious asn|first asn|new asn|abnormal (ua|user agent|os)|new os|"
     r"suspicious browser|unusual time|suspicious auth|malicious ip|malware ip|risky ip|"
     r"high risk signin|honey|disabled user|dormant account|machine account sso|"
     r"service account (sso|login abuse)|sso (machine|service) account|"
     r"dormant account reactivation|suspicious signins|suspicious api traffic|"
     r"password spray risk", ["VALID"]),

    # ── Windows Active Directory ─────────────────────────────────────────────────────────
    (r"dcshadow", ["T1207"]),
    (r"golden ticket", ["T1558.001"]),
    (r"malicious gpo", ["T1484.001"]),
    (r"as rep roasting|irregular tgt burst", ["T1558.004"]),
    (r"dcsync", ["T1003.006"]),
    (r"dmsa privesc|delegation change|new machine delegation", ["T1098", "T1558"]),
    (r"kerberos preauth pattern", ["T1558.004"]),
    (r"irregular service tgs|multiple service tickets",
     ["T1558.003"]),
    (r"samaccountname spoofing|suspicious sam change|dnshostname spoofing|spn cleared",
     ["T1068"]),
    (r"esc4 template modification|priv cert request|pkinit auth|shadow credentials",
     ["T1649"]),
    (r"adminsdholder", ["T1098"]),
    (r"priv group add|machine account to domain admins|sms admins|sudo group add",
     ["T1098.007"]),
    (r"sccm container recon|ldap recon", ["T1087.002"]),
    (r"suspicious account creation|default account masquerade", ["T1136.002"]),
    (r"sensitive password reset|password never expires|default account enabled", ["T1098"]),
    (r"lsass handle access", ["T1003.001"]),
    (r"psexec lateral", ["T1569.002", "T1021.002"]),
    (r"remote scheduled task", ["T1053.005"]),
    (r"share enumeration", ["T1135"]),
    (r"malicious service install", ["T1543.003"]),
    (r"sid history injection", ["T1134.005"]),
    (r"adfs dkm access", ["T1552.004"]),
    (r"kerberos relay|ntlm relay", ["T1557.001"]),
    (r"account lockout|suspicious account lockout", ["T1110"]),

    # ── Linux and ESXi hosts ─────────────────────────────────────────────────────────────
    (r"root ssh external|root login rare source|ssh service enabled", ["T1021.004", "VALID"]),
    (r"ssh lateral hop", ["T1021.004"]),
    (r"internal ssh scan", ["T1046"]),
    (r"sudo shell", ["T1548.003"]),
    (r"sudoers nopasswd", ["T1548.003"]),
    (r"authorized keys", ["T1098.004"]),
    (r"cron persistence", ["T1053.003"]),
    (r"systemd persistence", ["T1543.002"]),
    (r"user backdoor|local account created", ["T1136.001"]),
    (r"kernel module load", ["T1547.006"]),
    (r"audit tamper", ["T1562.012"]),
    (r"disable security tools", ["T1562.001"]),
    (r"selinux permissive", ["T1562.001"]),
    (r"lolbin exec", ["T1218"]),
    (r"memfd exec", ["T1620"]),
    (r"credential harvest", ["T1552.001", "T1003.008"]),
    (r"proc mem dump|ptrace attach", ["T1003.007"]),
    (r"process masquerade", ["T1036"]),
    (r"path hijack", ["T1574.007"]),
    (r"ld preload", ["T1574.006"]),
    (r"clock change", ["T1070"]),
    (r"cryptominer|crypto miner|cryptomining", ["T1496.001"]),
    (r"setuid crash loop", ["T1068"]),
    (r"suid backdoor", ["T1548.001"]),
    (r"root password su", ["T1098"]),
    (r"sshd backdoor config", ["T1556"]),
    (r"pam backdoor", ["T1556.003"]),
    (r"log clearing|wtmp tamper", ["T1070.002"]),
    (r"account manipulation", ["T1098"]),
    (r"uncommon host command", ["T1059.012"]),
    (r"vuln scan", ["T1595.002"]),
    (r"mass vm power off|unplanned reboot", ["T1529"]),
    (r"vm disk export", ["T1537"]),
    (r"guest ops exec", ["T1059.012"]),
    (r"datastore upload", ["T1105"]),
    (r"snmp external target", ["T1562.006"]),
    (r"config harvest|mgmt config harvest", ["T1082"]),
    (r"permission denied burst", ["T1082"]),

    # ── DNS, DHCP and web servers ────────────────────────────────────────────────────────
    (r"dns tunnel|dns tunneling|dns tunnel pattern", ["T1071.004", "T1572"]),
    (r"dga|nxdomain storm", ["T1568.002"]),
    (r"fast flux", ["T1568.001"]),
    (r"web c2 beacon", ["T1071.001"]),
    (r"dns c2|c2 beacon|dns c2 beacon", ["T1071.004"]),
    (r"zone transfer|nxdomain recon|ptr sweep", ["T1590.002"]),
    (r"dns rebinding", ["T1071.001"]),
    (r"dns flood|dos anomaly|iax2 dos", ["T1498"]),
    (r"dhcp starvation", ["T1499"]),
    (r"dhcp mac spoof|dhcp ip hop", ["T1557.003"]),
    (r"rogue device join", ["T1200"]),
    (r"rpz block|threat protect", ["T1071.004"]),
    (r"recon scan|method probing", ["T1595.002"]),
    (r"directory traversal|malicious payload|log4shell probe|shellshock probe|"
     r"threat (log4j exploit|php rce|php memory corruption|web rce|moxa|trendnet|dnsmasq|"
     r"web sqli overflow dos|legacy service exploit|web infoleak)|waf attack", ["T1190"]),
    (r"webshell execution", ["T1505.003"]),
    (r"data exfiltration", ["T1041"]),

    # ── Network sessions (firewalls, proxies) ────────────────────────────────────────────
    (r"threat (nmap nse scan|openvas scan|scanner campaign)", ["T1595.002"]),
    (r"threat (rpc portmapper dump|nfs export probe)", ["T1046"]),
    (r"threat rpc fragmentation evasion", ["T1027"]),
    (r"threat ssh bruteforce", ["T1110.001", "T1021.004"]),
    (r"threat (bot backdoor beacon|bot agobot backdoor|schoolboy downloader)", ["T1071.001"]),
    (r"threat pastebin c2|ipfs", ["T1102"]),
    (r"threat wd mycloud backdoor", ["T1190"]),
    (r"threat default credentials http", ["T1078.001"]),
    (r"external port scan", ["T1595.001"]),
    (r"port scan|port sweep|external fanout|failed connections|rare port connection|"
     r"new ftp server port scan", ["T1046"]),
    (r"lateral movement|rdp lateral|workstation (rdp|lateral rdp)|rare rdp|abnormal rdp|"
     r"rdp (rare session|unmanaged)|unusual rdp|rare external rdp", ["T1021.001"]),
    (r"smb share enumeration", ["T1135"]),
    (r"smb from dc|dc smb outbound", ["T1021.002", "T1048"]),
    (r"smb rare file transfer", ["T1570"]),
    (r"smb|workstation smb|internal smb", ["T1021.002"]),
    (r"unusual ssh session", ["T1021.004"]),
    (r"reverse ssh tunnel|ssh proxy|ssh over https|unusual ssh|ssh high volume|"
     r"ssh suspicious nonstd", ["T1572"]),
    (r"uncommon ssh|rare ssh|unusual ssh session", ["T1021.004"]),
    (r"new ssh admin behavior|new admin behavior|mgmt admin unexpected source|"
     r"snmp unexpected source", ["T1078"]),
    (r"recurring rare ip|server outbound http|web c2 beacon|recurring rare domain|"
     r"rare domain|dormant host", ["T1071.001"]),
    (r"ddns", ["T1568"]),
    (r"rare appid|torrent|p2p (upload|download)|app control", ["T1071.001"]),
    (r"spam bot|rare smtp", ["T1071.003"]),
    (r"smtp large exfil|ftp large exfil|large upload (smtp|ftp)", ["T1048.003"]),
    (r"large upload https nonstd|large upload nonstd port", ["T1048", "T1571"]),
    (r"large upload|large file upload|cumulative upload|data exfil|vpn data exfil|"
     r"large single upload", ["T1048"]),
    (r"large download", ["T1105"]),
    (r"new ftp server", ["T1048.003"]),
    (r"sandbox threat", ["T1204.002"]),
    (r"dlp (threat|block|exfil block|sharepoint block|sensitive external|match burst)",
     ["T1048"]),
    (r"dlp undo after block", ["T1562.001"]),
    (r"\btor\b", ["T1090.003"]),

    # ── SharePoint, OneDrive, Power BI ───────────────────────────────────────────────────
    (r"mass download|full sync download|onedrive file download|aip sensitive file access|"
     r"powerbi (mass export|bulk download|print bulk)", ["T1213.002"]),
    (r"anonymous link|anon link used external|external sharing|powerbi publish to web",
     ["T1567.002"]),
    (r"malware (detected|suspicious filename)", ["T1105"]),
    (r"site collection admin", ["T1098.003"]),
    (r"sync client blocked", ["T1078.004"]),
    (r"mass file deletion", ["T1485"]),
    (r"mass file editing", ["T1486"]),
    (r"mass file upload|onedrive file upload|onedrive folder creation", ["T1105"]),
    (r"(sharepoint|onedrive|onenote|teams) enumeration|unusual m365 storage access",
     ["T1213"]),
]

# Hand tags where a key's words would mislead the rules.
OVERRIDES: dict[str, dict[str, list[str]]] = {
    # Multi-stage identity campaigns: the stage that defines each one comes first.
    "azuread_campaigns": {
        "hybrid_onprem_cloud": ["T1556.007", "T1078.004"],
        "rt_to_prt_transition": ["T1550.001", "T1528"],
        "bec_campaign": ["T1566.002", "T1114.003"],
        "ransomware_campaign": ["T1486", "T1078.004"],
        "oauth_app_abuse": ["T1528"],
        "stale_account_reactivation": ["T1078.004"],
        "insider_threat": ["T1567.002", "T1530"],
        "spray_compromise_persist": ["T1110.003", "T1098"],
        "golden_saml_federation": ["T1606.002", "T1484.002"],
        "illicit_oauth_consent": ["T1528"],
        "sp_credential_abuse": ["T1098.001"],
        "privesc_global_admin": ["T1098.003"],
        "mfa_tamper_takeover": ["T1556.006"],
        "backdoor_user": ["T1136.003"],
        "legacy_auth_bypass": ["T1078.004"],
    },
    "okta_sso": {
        "impersonation": ["T1550.004"],       # Okta session impersonation: a hijacked session
        "honey_auth": ["T1078.004"],
    },
    "cisco_asa": {
        "ssh_proxy_attack": ["T1572"],
        "vpn_concurrent_sessions": ["T1133", "T1078"],
    },
    "panw_ngfw": {
        "dns_tunnel_pattern": ["T1071.004", "T1572"],
    },
}

# PAN NGFW vulnerability signatures by their PAN threat category.
_PAN_VULN_CATEGORY = {
    "code-execution": ["T1190"],
    "overflow": ["T1190"],
    "sql-injection": ["T1190"],
    "info-leak": ["T1190"],
    "dos": ["T1499"],
    "brute-force": ["T1110.001"],
    "insecure-credentials": ["T1078.001"],
    "code-obfuscation": ["T1027"],
    "hacktool": ["T1595"],
}

_COMPILED = [(re.compile(p), tags) for p, tags in RULES]
_cache: dict[tuple[str, str], list[str]] = {}
_pan_categories: dict[str, str] | None = None


def _words(text: str) -> str:
    text = (text or "").lower().strip()
    if text.startswith("wip_"):
        text = text[4:]
    return re.sub(r"[_\-]+", " ", text)


def _resolve(tags: list[str], module_key: str) -> list[str]:
    valid = ("T1078.004" if module_key in _CLOUD_IDENTITY
             else _VALID.get(module_key, "T1078"))
    out: list[str] = []
    for t in tags:
        t = valid if t == "VALID" else t
        if t not in out:
            out.append(t)
    return out


def _pan_vuln_tags(threat: str) -> list[str] | None:
    global _pan_categories
    if _pan_categories is None:
        try:
            from modules import panw_ngfw_vulns as v
            _pan_categories = {r["event"]: r["category"] for r in v._SIGNATURES}
        except Exception:
            _pan_categories = {}
    cat = _pan_categories.get(threat)
    if cat is None:
        return None
    return list(_PAN_VULN_CATEGORY.get(cat, ["T1190"]))


def match(module_key: str, threat: str, alert: str = "") -> list[str] | None:
    """Technique IDs for a threat, primary first. [] = deliberately unmapped; None = no rule
    covers it (a gap the test reports)."""
    key = (module_key, threat)
    if key in _cache:
        return _cache[key]
    tags: list[str] | None = None
    over = OVERRIDES.get(module_key, {})
    bare = threat[4:] if threat.lower().startswith("wip_") else threat
    if threat in over or bare in over:
        tags = over.get(threat, over.get(bare))
    elif module_key == "panw_ngfw_vulns":
        tags = _pan_vuln_tags(threat)
    if tags is None:
        words = _words(threat)
        for rx, t in _COMPILED:
            if rx.search(words):
                tags = t
                break
    if tags is None and alert:
        words = _words(alert)
        for rx, t in _COMPILED:
            if rx.search(words):
                tags = t
                break
    result = None if tags is None else _resolve(tags, module_key)
    _cache[key] = result
    return result


def techniques_for(module_key: str, threat: str, alert: str = "") -> list[str]:
    """Technique IDs for a threat, primary first; [] when unmapped or not covered."""
    return match(module_key, threat, alert) or []


def technique_info(tid: str) -> dict:
    """{"id", "name", "tactic", "tactic_id", "url"} for a technique ID."""
    name, tactic = TECHNIQUES.get(tid, (tid, ""))
    return {"id": tid, "name": name, "tactic_id": tactic, "tactic": _TACTIC_NAME.get(tactic, ""),
            "url": "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"}


def is_valid_id(tid: str) -> bool:
    return bool(_ID_RE.match(tid)) and tid in TECHNIQUES


def check() -> list[str]:
    """Problems with the tags of every installed module: a threat no rule covers, or a tag that
    is malformed or missing from TECHNIQUES. Empty list = all good."""
    import importlib
    import os
    from modules import threat_catalog

    problems: list[str] = []
    for tid, (name, tactic) in TECHNIQUES.items():
        if not _ID_RE.match(tid) or tactic not in _TACTIC_NAME or not name:
            problems.append(f"TECHNIQUES[{tid!r}] is malformed")
    here = os.path.dirname(os.path.abspath(__file__))
    for fn in sorted(os.listdir(here)):
        if not fn.endswith(".py") or fn.startswith("__"):
            continue
        mod = importlib.import_module(f"modules.{fn[:-3]}")
        if not hasattr(mod, "NAME") or not callable(getattr(mod, "generate_log", None)):
            continue
        key = fn[:-3]
        alerts = {t["event"]: t["alert"] for t in threat_catalog.on_demand_threats(mod, correlation=True)}
        for threat in threat_catalog._threat_names(mod):
            tags = match(key, threat, alerts.get(threat, ""))
            if tags is None:
                problems.append(f"{key}:{threat} has no ATT&CK tag (add a rule, or tag it [] for Unmapped)")
                continue
            for t in tags:
                if not is_valid_id(t):
                    problems.append(f"{key}:{threat} -> {t} is not a known technique ID")
    return problems


if __name__ == "__main__":
    import sys
    if "--check" in sys.argv:
        found = check()
        for p in found:
            print(p)
        print(f"ATT&CK tags: {'FAIL' if found else 'OK'} ({len(found)} problem(s))")
        sys.exit(1 if found else 0)
