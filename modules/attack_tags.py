"""MITRE ATT&CK technique tags for every LogSim threat.

The dashboard storyboard shows threats as ATT&CK techniques: a tile per technique that lights
up when one of its threats fires. This module says which techniques each threat represents.

Techniques come from the current Enterprise ATT&CK (modules/attack_catalog.json, built from
MITRE's STIX data by integrations/attack_mitre_sync.py); a revoked ID anywhere resolves to its
replacement, so a rule still saying T1562.008 lights T1685.002 (v19 Defense Impairment).

A threat's techniques are, in order:

  1. what its DETECTION reports: the Cortex analytic it targets, as Palo Alto's analytics docs
     map it, and every LogSim correlation rule that catches it (the rule's mitre_defs);
     modules/detection_mitre.json holds both. A fired event so lights the tile its alert
     carries in XSIAM.
  2. the threat's own tags (below), which name what the threat itself is when the detection
     is coarse (one Entra "user left at risk" rule covers 30 risk types).

A threat with neither is tagged [] and shows as Unmapped (a generic "IPS event" or "URL
blocked" feed). Every threat must resolve to a list, even an empty one:
`python -m modules.attack_tags --check` (CI) fails on a threat no rule covers, so a new
threat cannot slip in untagged.

The threat's own tags, first match wins:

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

import json
import os
import re

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name: str) -> dict:
    with open(os.path.join(_HERE, name), encoding="utf-8") as f:
        return json.load(f)


# The current Enterprise ATT&CK, from MITRE's STIX bundle (integrations/attack_mitre_sync.py).
_CATALOG = _load("attack_catalog.json")
ATTACK_VERSION = "v" + str(_CATALOG["version"])

# Tactic columns, in matrix (kill-chain) order.
TACTICS: list[tuple[str, str]] = [(i, n) for i, n in _CATALOG["tactics"]]
_TACTIC_NAME = dict(TACTICS)
_TACTIC_ORDER = [i for i, _ in TACTICS]

# id -> (name, column tactic id). A technique in several tactics shows in the first of them
# in matrix order (Valid Accounts: Initial Access).
TECHNIQUES: dict[str, tuple[str, str]] = {
    tid: (name, tactics[0]) for tid, (name, tactics) in _CATALOG["techniques"].items()}
# Revoked id -> its replacement (ATT&CK v19 moved Impair Defenses to T1685/T1686, etc.).
_REVOKED: dict[str, str] = _CATALOG["revoked"]

# What each detection reports (integrations/attack_mitre_sync.py): Cortex analytics as Palo
# Alto's docs publish them, and LogSim's correlation rules' mitre_defs.
_DETECTIONS = _load("detection_mitre.json")
_ANALYTIC_MITRE = {k.lower(): v for k, v in _DETECTIONS.get("analytics", {}).items()}
_RULE_MITRE: dict[str, list[str]] = _DETECTIONS.get("rules", {})
# A module's analytic name -> the name the analytics docs publish, where they differ only in
# wording (the module keeps the name the tenant raises).
_ANALYTIC_ALIASES = {
    "user mail items accessed from multiple ips":
        "user mail items accessed from multiple ips in the same subnet",
    "user moved sent items to deleted items": "user moved exchange sent messages to deleted items",
    "azure domain federation settings modification":
        "azure domain federation settings modification attempt",
}
# PAN NGFW threat-log signatures ("Name(ID)"): firewall threat alerts, not Cortex analytics,
# so the docs map none of them; their threats keep their own tags.
_SIGNATURE = re.compile(r"\(\d+\)|^Name\(ID\)")


def canonical(tid: str) -> str:
    """The current ID for a technique ID, following revocations (T1562.008 -> T1685.002)."""
    seen = set()
    while tid in _REVOKED and tid not in seen:
        seen.add(tid)
        tid = _REVOKED[tid]
    return tid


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
     r"transport rule disabled|dlp policy disabled", ["T1685"]),
    (r"exchange audit log disabled|audit bypass", ["T1685.002"]),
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
     ["T1685.002"]),
    (r"mgmt logging suppressed", ["T1685"]),
    (r"disable (guardduty|security hub|macie|inspector|scc)|"
     r"guardrail deleted|model armor delete|ai safeguard|ai safeguards modified",
     ["T1685"]),
    (r"delete waf rule|cloud armor delete|firewall (rule )?(delete|change|modify|expose all)|"
     r"firewall policy delete|firewall rule (collection|group)|nsg rule change|"
     r"security group open all|sg remote access unknown|kube network policy|app gateway change",
     ["T1686.001"]),
    (r"^firewall disable", ["T1686"]),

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
    (r"disable encryption", ["T1685"]),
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
    (r"pim alert disabled", ["T1685"]),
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
    (r"audit tamper", ["T1685.004"]),
    (r"disable security tools", ["T1685"]),
    (r"selinux permissive", ["T1685"]),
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
    (r"log clearing|wtmp tamper", ["T1685.006"]),
    (r"account manipulation", ["T1098"]),
    (r"uncommon host command", ["T1059.012"]),
    (r"vuln scan", ["T1595.002"]),
    (r"mass vm power off|unplanned reboot", ["T1529"]),
    (r"vm disk export", ["T1537"]),
    (r"guest ops exec", ["T1059.012"]),
    (r"datastore upload", ["T1105"]),
    (r"snmp external target", ["T1685"]),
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
    (r"dlp undo after block", ["T1685"]),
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
        # Stolen credentials through residential proxy exits (External Proxy).
        "residential_proxy_rotation": ["T1078.004", "T1090.002"],
    },
    "cisco_asa": {
        "ssh_proxy_attack": ["T1572"],
        "vpn_concurrent_sessions": ["T1133", "T1078"],
        "vpn_slow_guessing": ["T1110.001", "T1133"],   # password guessing at the VPN
    },
    "cisco_firepower": {
        "ips_critical_exploit": ["T1190"],             # inbound, against published services
    },
    "proofpoint_email": {
        "targeted_phishing_repeat": ["T1566.002"],     # quarantined link phish, one target
        "repeat_link_clicks": ["T1204.001", "T1566.002"],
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
        t = canonical(valid if t == "VALID" else t)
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


# Scenario step labels that are not a threat key of their module (log_simulator scenarios
# name some sends by step). Techniques match the scenario step rules in XSIAM imports
# (e.g. "Cisco ASA — Large Outbound Egress" T1041). Context steps (BENIGN_TRAFFIC, DHCP_ACK)
# are absent on purpose: they are not attack activity.
SCENARIO_STEPS: dict[str, list[str]] = {
    "phishing_delivered": ["T1566"],
    "dns_query": ["T1071.004"],                # the phishing / C2 domain resolving
    "threat_block": ["T1071.001"],
    "c2_egress": ["T1071.001"],
    "large_egress": ["T1041"],
    "login": ["VALID"],                        # victim sign-in from the attacker's address
    "vpn_bruteforce": ["T1110"],
    "log_cleared": ["T1685.005"],
    "network_logon": ["T1021.002"],
    "process_tree": ["T1059"],
    "service_install": ["T1543.003"],
}


def scenario_step_tags(module_key: str, label: str) -> list[str] | None:
    """Techniques for a scenario step label that is not one of the module's threats."""
    tags = SCENARIO_STEPS.get((label or "").lower())
    return None if tags is None else _resolve(tags, module_key)


# Correlation rules a scenario step raises that no standalone fire does: the step is
# scenario-only (LARGE_EGRESS), or the scenario shapes the event (a fixed web-server source,
# a delivered rather than quarantined attachment), and multi-source chain rules, on the step
# that completes the chain. {(module key, step label lower-cased): {scenario: [rule names]}},
# where scenario is a log_simulator scenario function, "name#N" for only the Nth time that
# step is recorded in the run (a scenario resolving a benign domain before the C2 one), or
# "*" for any scenario. Checked 2026-12-18 against every log-only scenario's generated events
# and each rule's query (joins, thresholds, the XTI lookup's categories).
SCENARIO_STEP_RULES: dict[tuple[str, str], dict[str, list[str]]] = {
    # --- Single-source steps a scenario shapes ----------------------------------------
    # Every scenario brute force sends 15-36 failures: the Credential rule's >= 10, never
    # the single-IP rule's slow 3-9.
    ("cisco_asa", "vpn_bruteforce"): {"*": ["Cisco ASA — VPN Credential Brute Force"]},
    # One session: 22-60 MB after the phishing click (C2 rule: 20-50 MB), 20-50 MB in the DNS
    # C2 chain, 50-200 MB of insider / pre-ransomware exfil (exfil rule: >= 50 MB). The DNS C2
    # chain's connection goes to the address its XTI C2 domain resolved to (the post-DNS rule);
    # the ransomware host also opened SMB to >= 10 hosts in the hour (the precursor chain).
    ("cisco_asa", "large_egress"): {
        "run_phishing_kill_chain_scenario": ["Cisco ASA — Large Outbound C2 Callback Post-Click"],
        "run_dns_c2_killchain_scenario": ["Cisco ASA — Large Outbound C2 Callback Post-Click",
                                          "Cisco ASA — Outbound C2 Connection Allowed (Post DNS Resolve)"],
        "run_insider_threat_scenario": ["Cisco ASA — Large Outbound Egress (Pre-Encryption Exfil)"],
        "run_ransomware_precursor_scenario": ["Cisco ASA — Large Outbound Egress (Pre-Encryption Exfil)",
                                              "Ransomware Precursor — SMB Enumeration + Large Outbound Egress"],
    },
    # The rule keys on the apache server IPs, which only these scenarios use as the source.
    ("cisco_asa", "server_outbound_http"): {
        "run_web_app_compromise_scenario": ["Cisco ASA — Internal Web Server Initiating Outbound Connection"],
        "run_server_breach_cloud_scenario": ["Cisco ASA — Internal Web Server Initiating Outbound Connection"],
    },
    # The insider signs in from the office; the phishing victim's account signs in from the
    # phishing mail's own sending IP after the click (1691).
    ("okta_sso", "login"): {
        "run_insider_threat_scenario": ["Okta — Sign-in From an Internal (RFC1918) Address"],
        "run_phishing_kill_chain_scenario": [
            "Threat Hunting - Proofpoint clicked and then user had a login shortly after - Okta possible compromised account"],
    },
    # The insider resolves mega.nz / transfer.fileshare.io. The DNS C2 and device-compromise
    # chains resolve a benign domain first, then an XTI C2 domain (threat_domains draws it
    # from the lookup's cache): only that second resolution is the C2 rule's.
    ("infoblox_dns", "dns_query"): {
        "run_insider_threat_scenario": ["Infoblox — DNS Resolution of Unsanctioned Cloud Storage"],
        "run_dns_c2_killchain_scenario#2": ["Infoblox — C2 Domain Resolves NOERROR (New Infrastructure)"],
        # The phishing victim looks up two malware domains (NXDOMAIN) and then the XTI
        # phishing domain they reach, which resolves. The three lookups are one burst, which
        # the storyboard records once, so the whole step carries the rule.
        "run_phishing_kill_chain_scenario": ["Infoblox — DNS Resolution of Phishing or C2 Domain"],
        "run_device_compromise_scenario#2": ["Infoblox — C2 Domain Resolves NOERROR (New Infrastructure)"],
    },
    # The cloud pentest signs in from 3-4 Tor exits on distinct /16 networks (rule: >= 3).
    ("aws", "tor_login"): {
        "run_aws_pentest_scenario": ["AWS — Console Login From Multiple External IPs"],
    },
    ("proofpoint_email", "malware_attachment"): {   # delivered here; quarantined elsewhere
        "run_ransomware_precursor_scenario": ["Proofpoint — Malware Attachment Delivered"],
    },
    # Zscaler blocks the clicked phishing payload as Malicious Content: with no DNS RPZ block
    # for the host that is the web-only rule, and the click joins it (Proofpoint / Zscaler).
    # In the DNS C2 and device-compromise chains RPZ blocked the same host first.
    ("zscaler", "threat_block"): {
        "run_phishing_kill_chain_scenario": ["Zscaler — Malicious Web Content Blocked (Post-Phishing)",
                                             "Proofpoint / Zscaler"],
        "run_dns_c2_killchain_scenario": ["Zscaler — C2 / Malicious Domain Blocked (Post-DNS Beacon)"],
        "run_device_compromise_scenario": ["Zscaler — C2 / Malicious Domain Blocked (Post-DNS Beacon)"],
    },
    # The implant's HTTPS callbacks: 11-16 small sessions (<= 1,000 bytes each way) from the
    # host to one C2 address and name on every firewall (beacon rules: >= 8 in 15 minutes).
    ("checkpoint_firewall", "c2_egress"): {
        "run_beaconing_implant_scenario": ["Check Point — Web C2 Beacon (entity-mapped v2)"],
    },
    ("cisco_firepower", "c2_egress"): {
        "run_beaconing_implant_scenario": ["Cisco Firepower — Web C2 Beacon (entity-mapped v2)"],
    },
    ("fortinet_fortigate", "c2_egress"): {
        "run_beaconing_implant_scenario": ["Fortinet FortiGate — Web C2 Beacon (entity-mapped v2)"],
    },
    # --- Chains, on the step that completes them ---------------------------------------
    # The QR phishing kit that mailed the victim is the AiTM proxy that signs in as them, from
    # the mail's sending IP, with no click (a click would be 1691's).
    ("okta_sso", "aitm_phishing"): {
        "run_aitm_session_hijack_scenario": ["Okta — Victim Successful Login From External IP (Post-Phishing)"],
    },
    # The clicker's own >= 10 MB Firepower session within the hour of the click.
    ("cisco_firepower", "large_egress"): {
        "run_phishing_kill_chain_scenario": [
            "Threat Hunt - Proofpoint click permitted  - Cisco Firepower showing the connection after phishing click"],
    },
    # Third distinct kill-chain operation from the one attacker IP.
    ("aws", "attach_admin_policy"): {
        "run_aws_pentest_scenario": ["AWS — Cloud Pentest Kill Chain (Multi-Op Privilege Escalation + Defense Evasion)"],
    },
    ("aws", "stop_cloudtrail"): {   # brute-force login, admin attach, then CloudTrail off
        "run_cloud_ransomware_scenario": ["AWS — Cloud Pentest Kill Chain (Multi-Op Privilege Escalation + Defense Evasion)"],
    },
    ("aws", "disable_security_hub"): {   # after the insider read credential-class secrets
        "run_insider_threat_scenario": ["AWS — Insider Threat: Credential Access + Defense Evasion"],
    },
    ("gcp", "create_sa_key"): {   # second escalation / tamper operation by the one principal
        "run_gcp_cloud_pentest_scenario": ["GCP — Cloud Pentest (IAM Escalation + Logging Tamper)"],
    },
    ("cisco_asa", "vpn_impossible_travel"): {   # the brute-forced user's session start
        "run_vpn_compromise_scenario": ["VPN Compromise Confirmed — Brute Force + Successful Login Same User"],
    },
    ("infoblox_dns", "threat_protect"): {   # the RPZ-blocked client is also dropped
        "run_device_compromise_scenario": ["Device Compromise Lifecycle — RPZ Block + Threat-Protect DROP Same IP"],
    },
}


def scenario_rules(module_key: str, label: str, scenario: str | None,
                   occurrence: int | None = None) -> list[str]:
    """Rules a scenario's step raises (SCENARIO_STEP_RULES); [] outside a scenario.
    `occurrence` is which recording of this step in the run this is (1 = first)."""
    if not scenario:
        return []
    by = SCENARIO_STEP_RULES.get((module_key, (label or "").lower()), {})
    out = list(by.get("*", ()))
    for key in (scenario, f"{scenario}#{occurrence}" if occurrence else None):
        out += [r for r in by.get(key, ()) if r not in out]
    return out


def with_rules(rules, tags) -> list[str]:
    """The rules' techniques first, then `tags`, without repeats."""
    out: list[str] = []
    for r in rules or ():
        for t in detection_techniques(r) or ():
            if t not in out:
                out.append(t)
    for t in tags or ():
        if t not in out:
            out.append(t)
    return out


def detections_for(module) -> dict[str, list[str]]:
    """{threat key: [detection names]} for a module object: the Cortex analytic each threat
    targets, the further alerts the tenant raised for it (ANALYTIC_ALERTS_SECONDARY), then
    every LogSim correlation rule that catches it."""
    from modules import threat_catalog
    out: dict[str, list[str]] = {}
    try:
        for t in threat_catalog.analytic_threats(module):
            out.setdefault(t["event"], []).append(t["alert"])
        keys = {n.lower(): n for n in threat_catalog._threat_names(module)}
        for threat, names in (getattr(module, "ANALYTIC_ALERTS_SECONDARY", None) or {}).items():
            key = keys.get(threat.lower())
            if key:
                have = out.setdefault(key, [])
                have.extend(n for n in names if n not in have)
        for t in threat_catalog.correlation_threats(module):
            have = out.setdefault(t["event"], [])
            have.extend(r for r in t["rules"] if r not in have)
    except Exception:
        pass
    return out


def detection_techniques(name: str) -> list[str] | None:
    """Current technique IDs a detection reports, or None when LogSim does not know the
    detection: a LogSim correlation rule by exact name, else a Cortex analytic (or one of its
    variations) by name, case ignored."""
    tids = _RULE_MITRE.get(name)
    if tids is None:
        low = (name or "").lower()
        tids = _ANALYTIC_MITRE.get(_ANALYTIC_ALIASES.get(low, low))
    if tids is None:
        return None
    out: list[str] = []
    for t in tids:
        t = canonical(t)
        if t in TECHNIQUES and t not in out:
            out.append(t)
    return out


def techniques_for(module_key: str, threat: str, alert: str = "",
                   detections=()) -> list[str]:
    """Technique IDs for a threat: its detections' techniques first, then its own tags.
    [] when it has neither. `detections` names the analytic and rules that catch it
    (detections_for); `alert` is the on-demand alert name the keyword rules may read."""
    out: list[str] = []
    for name in detections or ():
        for t in detection_techniques(name) or ():
            if t not in out:
                out.append(t)
    for t in match(module_key, threat, alert) or ():
        if t not in out:
            out.append(t)
    return out


def technique_info(tid: str) -> dict:
    """{"id", "name", "tactic", "tactic_id", "url"} for a technique ID."""
    tid = canonical(tid)
    name, tactic = TECHNIQUES.get(tid, (tid, ""))
    return {"id": tid, "name": name, "tactic_id": tactic, "tactic": _TACTIC_NAME.get(tactic, ""),
            "url": "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"}


def is_valid_id(tid: str) -> bool:
    return bool(_ID_RE.match(tid)) and tid in TECHNIQUES


# Enabled rules in XSIAM imports that are not LogSim detections, so carry no ATT&CK mapping.
_NOT_DETECTIONS = {"Performance Monitoring Alert"}   # Cortex data-feed health rule


def unknown_detections() -> list[str]:
    """Analytics a threat targets that the docs do not publish (renamed, tenant-observed or
    provisional names). Not an error: the threat still shows through its own tags."""
    import importlib
    out = []
    for fn in sorted(os.listdir(_HERE)):
        if not fn.endswith(".py") or fn.startswith("__"):
            continue
        mod = importlib.import_module(f"modules.{fn[:-3]}")
        if not hasattr(mod, "NAME") or not callable(getattr(mod, "generate_log", None)):
            continue
        for threat, names in detections_for(mod).items():
            for d in names:
                if not _SIGNATURE.search(d) and d not in _RULE_MITRE \
                        and detection_techniques(d) is None:
                    out.append(f"{fn[:-3]}:{threat} -> '{d}'")
    return out


def check() -> list[str]:
    """Problems with ATT&CK coverage. Empty list = all good. Reports:
      - a threat no tag rule covers (add a rule, or tag it [] for Unmapped)
      - a tag that is malformed, unknown, or a revoked/deprecated ID
      - an enabled correlation rule with no technique in mitre_defs, or an unknown one
      - detection_mitre.json rules out of step with XSIAM imports
    Analytics the docs do not publish are listed by unknown_detections(), not failed."""
    import importlib
    from modules import threat_catalog
    from integrations import attack_mitre_sync as sync

    problems: list[str] = []
    for tid, (name, tactic) in TECHNIQUES.items():
        if not _ID_RE.match(tid) or tactic not in _TACTIC_NAME or not name:
            problems.append(f"attack_catalog.json: {tid!r} is malformed")
    for _rx, tags in RULES:
        for t in tags:
            if t != "VALID" and t != canonical(t):
                problems.append(f"RULES tag {t} is revoked: use {canonical(t)}")
    for label, tags in SCENARIO_STEPS.items():
        for t in tags:
            if t != "VALID" and not is_valid_id(t):
                problems.append(f"SCENARIO_STEPS[{label!r}]: {t} is not a current technique ID")
    for mod_over in OVERRIDES.values():
        for th, tags in mod_over.items():
            for t in tags:
                if t != canonical(t):
                    problems.append(f"OVERRIDES {th}: {t} is revoked: use {canonical(t)}")

    rules = sync.load_rules()
    modules_seen: set[str] = set()
    if _RULE_MITRE != sync.build_rules():
        problems.append("modules/detection_mitre.json rules are stale: run "
                        "python integrations/attack_mitre_sync.py")
    for name, r in rules.items():
        if not r.get("is_enabled") or name in _NOT_DETECTIONS:
            continue
        tids = sync.rule_techniques(r.get("mitre_defs"))
        if not tids:
            problems.append(f"rule '{name}' has no ATT&CK technique in mitre_defs")
        for t in tids:
            if canonical(t) not in TECHNIQUES:
                problems.append(f"rule '{name}': {t} is not an ATT&CK technique")
            elif canonical(t) != t:
                problems.append(f"rule '{name}': {t} is revoked in ATT&CK {ATTACK_VERSION}: "
                                f"use {canonical(t)}")
        # Each technique must sit under a tactic it belongs to, labelled with the current name.
        for label, techs in (r.get("mitre_defs") or {}).items():
            m = re.match(r"\s*(TA\d{4})\s*-\s*(.+?)\s*$", label)
            if not m or _TACTIC_NAME.get(m.group(1)) != m.group(2):
                problems.append(f"rule '{name}': tactic '{label}' is not a current ATT&CK tactic")
                continue
            for t in techs or ():
                tm = re.match(r"\s*(T\d{4}(?:\.\d{3})?)", t)
                tid = canonical(tm.group(1)) if tm else ""
                if tid in TECHNIQUES and m.group(1) not in _CATALOG["techniques"][tid][1]:
                    problems.append(f"rule '{name}': {tid} is not in tactic {label}")

    for fn in sorted(os.listdir(_HERE)):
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
                    problems.append(f"{key}:{threat} -> {t} is not a current technique ID")
        # A misspelled key would drop its rules without a word: threat_catalog matches keys.
        names = {n.lower() for n in threat_catalog._threat_names(mod)}
        for threat, linked in (getattr(mod, "CORRELATION_RULES", None) or {}).items():
            if threat.lower() not in names and f"wip_{threat.lower()}" not in names:
                problems.append(f"{key}.CORRELATION_RULES: {threat!r} is not a threat of the module")
            for r in linked:
                if not (rules.get(r) or {}).get("is_enabled"):
                    problems.append(f"{key}.CORRELATION_RULES[{threat!r}]: '{r}' is not an enabled rule")
        modules_seen.add(key)

    sim = open(os.path.join(os.path.dirname(_HERE), "log_simulator.py"), encoding="utf-8").read()
    for (mk, label), by in SCENARIO_STEP_RULES.items():
        if mk not in modules_seen:
            problems.append(f"SCENARIO_STEP_RULES: {mk!r} is not a LogSim module")
        for scen, linked in by.items():
            if scen != "*" and f"def {scen.split('#')[0]}(" not in sim:
                problems.append(f"SCENARIO_STEP_RULES[{mk!r}, {label!r}]: no scenario {scen}() "
                                "in log_simulator.py")
            for r in linked:
                if not (rules.get(r) or {}).get("is_enabled"):
                    problems.append(f"SCENARIO_STEP_RULES[{mk!r}, {label!r}]: '{r}' is not an "
                                    "enabled rule")
    return problems


def coverage() -> dict:
    """How many threats light a technique, and from where. For --check's summary."""
    import importlib
    from modules import threat_catalog
    from integrations import attack_mitre_sync as sync
    c = {"threats": 0, "from_detection": 0, "own_only": 0, "unmapped": 0}
    linked = {r for by in SCENARIO_STEP_RULES.values() for rs in by.values() for r in rs}
    for fn in sorted(os.listdir(_HERE)):
        if not fn.endswith(".py") or fn.startswith("__"):
            continue
        mod = importlib.import_module(f"modules.{fn[:-3]}")
        if not hasattr(mod, "NAME") or not callable(getattr(mod, "generate_log", None)):
            continue
        key = fn[:-3]
        alerts = {t["event"]: t["alert"] for t in threat_catalog.on_demand_threats(mod, correlation=True)}
        dets = detections_for(mod)
        linked.update(d for ds in dets.values() for d in ds)
        for threat in threat_catalog._threat_names(mod):
            c["threats"] += 1
            if any(detection_techniques(d) for d in dets.get(threat, [])):
                c["from_detection"] += 1
            elif techniques_for(key, threat, alerts.get(threat, "")):
                c["own_only"] += 1
            else:
                c["unmapped"] += 1
    c["rules_unlinked"] = sorted(n for n, r in sync.load_rules().items()
                                 if r.get("is_enabled") and n not in _NOT_DETECTIONS
                                 and n not in linked)
    return c


if __name__ == "__main__":
    import sys
    if "--check" in sys.argv:
        found = check()
        for p in found:
            print(p)
        unknown = unknown_detections()
        if unknown:
            print(f"note: {len(unknown)} analytic name(s) not in the Cortex analytics docs "
                  "(those threats map by their own tags):")
            for u in unknown:
                print("   ", u)
        c = coverage()
        print(f"ATT&CK {ATTACK_VERSION}: {c['threats']} threats, {c['from_detection']} mapped by "
              f"their detection, {c['own_only']} by own tags only, {c['unmapped']} unmapped")
        print(f"{len(c['rules_unlinked'])} enabled correlation rule(s) no threat or scenario step "
              "is linked to (their techniques light only through the threat's own tags):")
        for n in c["rules_unlinked"]:
            print("   ", n)
        print(f"ATT&CK tags: {'FAIL' if found else 'OK'} ({len(found)} problem(s))")
        sys.exit(1 if found else 0)
