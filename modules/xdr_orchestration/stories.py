# modules/xdr_orchestration/stories.py
#
# A STORY is the unit of work (per plan): a coherent, ordered narrative where each
# step blends a REAL endpoint technique (fired by an executor) with ALIGNED
# synthetic network events, so XSIAM reads the whole run as one incident with a
# beginning, middle, and end — not a scatter of isolated alerts.
#
# Stories are pure DATA here; orchestrator.py sequences them. Each step declares
# its network artifacts once in `params`; the orchestrator threads `params` into
# BOTH the executor (as Atomic input args) AND the synthetic network `context`, so
# the endpoint and the network agree on dest/port/app. (v1 also lets a NetworkEvent
# carry explicit context for module-specific field names; the shared identity —
# src_ip/hostname — is injected by the orchestrator, mirroring the proven
# run_beaconing_implant_scenario pattern.)

import os
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class NetworkEvent:
    """One synthetic network log to emit alongside a step's real technique.
    `module` is the all_modules key (e.g. "Infoblox NIOS"); `event` is the
    module's scenario_event; `context` adds module-specific keys (the orchestrator
    injects the shared identity — src_ip/hostname — automatically)."""
    module: str
    event: str
    context: dict = field(default_factory=dict)
    external: bool = False   # True => use the egress/public IP as src_ip (Zscaler, perimeter FW)
    # CONDITIONAL emission: when set, this event is emitted ONLY if the step's real
    # technique produced a truthy output under this key (ExecResult.outputs[<key>]).
    # Lets a step carry a synthetic network half that pairs with an OPTIONAL behaviour
    # (e.g. the cradle's egress half, emitted only when a real http(s) url was fetched
    # -> outputs["remote"] is True). The scorecard scores only what was emitted
    # (orchestrator records summary["network_emitted"]), so a run that didn't take the
    # conditional path never reads as a network miss.
    only_if_output: Optional[str] = None


@dataclass
class ChainAction:
    """One builtin payload inside a same-root chain step.

    `technique` uses the same shape as `Step.technique`, e.g.
        {"id": "T1218.010", "executor": "builtin", "payload": "squiblydoo"}
    Every action in a chain is composed into ONE PowerShell script and executed by
    a single root powershell.exe, so all spawned children share one causal process
    tree in Cortex XDR. Chain actions are builtin payloads only (fixed, reviewed
    scripts with explicit cleanup and JSON output)."""
    technique: dict = field(default_factory=dict)
    narrative: str = ""
    params: dict = field(default_factory=dict)
    network: List[NetworkEvent] = field(default_factory=list)
    expected_alerts: List[str] = field(default_factory=list)
    mitre: dict = field(default_factory=dict)
    cleanup: bool = False
    # Start this action in a same-process runspace and continue with the next
    # actions immediately; joined (with a timeout guard) before chain results are
    # emitted. Used for overlapping telemetry (e.g. packet capture during later
    # actions). Background actions cannot consume hand-off references.
    background: bool = False


@dataclass
class Step:
    narrative: str
    technique: dict = field(default_factory=dict)  # {"id","test_numbers","executor"?, "input_args"?}
    params: dict = field(default_factory=dict)      # shared per-step vars (dest/port/app/domain/url)
    network: List[NetworkEvent] = field(default_factory=list)
    # ENDPOINT detection expectation: alert-name substrings that are ALTERNATES of the
    # one detection the technique itself should raise on the Cortex agent. Left empty,
    # _annotate() fills it from TECHNIQUE_CATALOG. Network expectations are NOT set
    # here -- the scorecard derives them from each NetworkEvent's emitting module
    # (expectations.py), so they always match what the generator was built to trip.
    expected_alerts: List[str] = field(default_factory=list)
    mitre: dict = field(default_factory=dict)        # {"tactic","technique_id","technique"}
    prereqs: bool = False                 # run the atomic's -GetPrereqs before firing (tests that
                                          # need a target file/tool staged first, e.g. file deletion)
    cleanup: bool = False                 # run the atomic's -Cleanup after the step (persistence etc.)
    pre_delay: float = 0.0
    post_delay: float = 2.0
    # Same-root multi-step chain: when non-empty this Step is a chain container and
    # `technique` is ignored. All actions execute in one PowerShell root process.
    chain: List[ChainAction] = field(default_factory=list)


def is_chain_step(step) -> bool:
    """True when `step` is a same-root chain container (has >=1 ChainAction)."""
    return bool(getattr(step, "chain", None))


def chain_actions(step) -> List[ChainAction]:
    """The ChainActions of a chain step, else []."""
    return list(getattr(step, "chain", None) or [])


def step_technique_specs(step) -> list:
    """Every technique declaration carried by a step: the ChainActions' techniques
    for a chain step, else the step's single technique (as a 1-item list)."""
    if is_chain_step(step):
        return [a.technique or {} for a in step.chain]
    return [step.technique or {}]


def step_network_events(step) -> list:
    """Every network event a step can emit: the aggregate of its ChainActions for a
    chain step, else the step's own list."""
    if is_chain_step(step):
        out = []
        for a in step.chain:
            out.extend(a.network or [])
        return out
    return list(step.network or [])


def _domain_units(step):
    """The objects that own params/network/technique for domain rewriting: a chain
    step's actions, else the step itself."""
    if is_chain_step(step):
        return list(step.chain)
    return [step]


def chain_action(technique_id: str, payload: str, narrative: str = "", *,
                 cleanup: bool = False, params: Optional[dict] = None,
                 network=None, expected_alerts=None,
                 background: bool = False) -> ChainAction:
    """Convenience builder for a builtin ChainAction inside a Story Step.

    Example:
        Step("same-root evasion chain", chain=[
            chain_action("T1036.005", "masquerade_copy", cleanup=True),
            chain_action("T1218.010", "squiblydoo", cleanup=True),
        ], cleanup=True)
    """
    return ChainAction(
        technique={"id": technique_id, "executor": "builtin", "payload": payload},
        narrative=narrative,
        params=dict(params or {}),
        network=list(network or []),
        expected_alerts=list(expected_alerts or []),
        cleanup=cleanup,
        background=background,
    )


@dataclass
class Story:
    id: str
    name: str
    steps: List[Step]
    # ATT&CK tactics this story exercises (display-only, for the console picker).
    tactics: List[str] = field(default_factory=list)
    # Identity anchor: emit an Infoblox DHCP lease binding the box's IP<->hostname
    # before firing, so XSIAM's identity graph ties the synthetic network IP to the
    # same host the Cortex agent reports (see reference_ip_user_binding). Off unless
    # the Infoblox module is present.
    anchor_dhcp: bool = True
    # Identity anchor: emit a Windows 4624 type-3 network logon binding the box's
    # IP<->user, so XSIAM can resolve IP-keyed network alerts (e.g. the DNS C2
    # beacon, which lands with host_ip but NO_HOST/no user) to the same user the
    # endpoint case is keyed on — the prerequisite for the network alert to merge
    # into the endpoint incident. Requires the Windows Event Log module (WEC).
    anchor_logon: bool = True


# ── Reference story (P1) ──────────────────────────────────────────────────────

def _wa(tid, tn="1"):
    """Shorthand for a winrm_atomic technique step spec."""
    return {"id": tid, "test_numbers": tn, "executor": "winrm_atomic"}


# ── Shared synthetic-network building blocks ───────────────────────────────────
# Reused across stories so the egress/recon/lateral stitches stay consistent. Every
# event name here is one the orchestrator path already proved against the modules.

def _fw_egress(domain=None) -> List["NetworkEvent"]:
    """Perimeter-firewall egress fan-out: whichever vendor is onboarded logs the same
    beacon from the box (the others skip). Optionally pinned to a destination domain."""
    ctx = {"domain": domain} if domain else {}
    return [
        NetworkEvent("Cisco Firepower", "C2_EGRESS", context=dict(ctx)),
        NetworkEvent("Check Point Firewall", "C2_EGRESS", context=dict(ctx)),
        NetworkEvent("Fortinet FortiGate", "C2_EGRESS", context=dict(ctx)),
    ]


def _internal_recon_net() -> List["NetworkEvent"]:
    """Synthetic INTERNAL network recon from the box — SMB share enumeration + a port
    scan. Internal (not external), so the source is the box's LAN IP and the events
    stitch to the same host the endpoint recon runs on."""
    return [
        NetworkEvent("Zscaler Web Gateway", "smb_share_enumeration"),
        NetworkEvent("Zscaler Web Gateway", "port_scan"),
    ]


def _internal_lateral_net() -> List["NetworkEvent"]:
    """Synthetic INTERNAL lateral movement from the box to other hosts: SMB to a new
    host, an RDP pivot, and a rare SMB file transfer — the network half of a pivot."""
    return [
        NetworkEvent("Zscaler Web Gateway", "smb_new_host_lateral"),
        NetworkEvent("Zscaler Web Gateway", "rdp_lateral"),
        NetworkEvent("Zscaler Web Gateway", "smb_rare_file_transfer"),
    ]


def _remote_fetch_egress(gate="remote") -> List["NetworkEvent"]:
    """The perimeter half of an outbound tool/script fetch, emitted ONLY when the step
    really reached out (outputs[gate] truthy). A web-proxy record that names the exact
    URL/host/hash the box fetched (Zscaler `sandbox_threat` consumes the run artifact),
    plus the firewall egress fan-out. The orchestrator pins the destination from the
    run artifact (the fetched host -> `domain`), so the fired URL and the perimeter
    egress agree. Used by the cradle's optional http(s)-url mode; a file:// run emits
    none of it."""
    evs = [NetworkEvent("Zscaler Web Gateway", "sandbox_threat")]
    evs += _fw_egress()                    # C2_EGRESS; domain pinned at emit time
    for e in evs:
        e.only_if_output = gate
    return evs


# ── Detection / ATT&CK catalog ─────────────────────────────────────────────────
# Maps each validated technique id to its ATT&CK (tactic, technique name) and a
# best-effort set of alert-name substrings it should trigger. _annotate() fills any
# Step that didn't set these explicitly. The expected_alerts are EXPECTATIONS the
# user tunes against their own tenant's analytic names — a miss on the scorecard
# means "not observed", which is itself the signal worth seeing. Low-signal recon
# techniques intentionally carry no expected_alerts (they rarely alert alone) but
# still carry their ATT&CK mapping for the coverage map.
TECHNIQUE_CATALOG = {
    "T1082":     {"tactic": "Discovery", "technique": "System Information Discovery", "expected_alerts": []},
    "T1016":     {"tactic": "Discovery", "technique": "System Network Configuration Discovery", "expected_alerts": []},
    "T1033":     {"tactic": "Discovery", "technique": "System Owner/User Discovery", "expected_alerts": []},
    "T1057":     {"tactic": "Discovery", "technique": "Process Discovery", "expected_alerts": []},
    "T1049":     {"tactic": "Discovery", "technique": "System Network Connections Discovery", "expected_alerts": []},
    "T1087.001": {"tactic": "Discovery", "technique": "Account Discovery: Local Account", "expected_alerts": []},
    "T1518.001": {"tactic": "Discovery", "technique": "Security Software Discovery", "expected_alerts": ["Security Software"]},
    "T1105":     {"tactic": "Command and Control", "technique": "Ingress Tool Transfer",
                  "expected_alerts": ["Ingress Tool", "LOLBin", "Download", "certutil",
                                      "Certificate Management"]},
    # Builtin download_cradle payload. Cortex keys on the deobfuscated script block
    # (WebClient + DownloadString + Invoke-Expression); best-effort names, tune per tenant.
    "T1059.001": {"tactic": "Execution", "technique": "Command and Scripting Interpreter: PowerShell",
                  "expected_alerts": ["Suspicious PowerShell", "PowerShell", "DownloadString", "Invoke-Expression", "Download Cradle", "WebClient", "Encoded"]},
    # Builtin encoded_command payload. powershell.exe -EncodedCommand <base64>; the
    # detector keys on the encoded-command flag + blob. Best-effort names, tune per tenant.
    "T1027.010": {"tactic": "Defense Evasion", "technique": "Obfuscated Files or Information: Command Obfuscation",
                  "expected_alerts": ["Encoded", "Obfuscat", "Suspicious PowerShell", "PowerShell", "EncodedCommand", "Base64", "enc"]},
    # Names the agent actually raised on 2026-11-18 (XDR Agent, box-tied):
    # "Credential Gathering Protection - <id>" (many ids, one per rule hit) and
    # "Memory dumping with comsvcs.dll". Matching is case-insensitive substring.
    # Confirmed 2026-12-03 (procdump_lsass): "Credential Gathering Protection" (several
    # IDs, incl. MiniDumpWriteDump / Open handle to lsass.exe), "Possible LSASS memory
    # dump", "LSASS dump file written to disk". Same day (comsvcs_minidump):
    # "Memory dumping with comsvcs.dll" + "Credential Gathering Protection".
    "T1003.001": {"tactic": "Credential Access", "technique": "OS Credential Dumping: LSASS Memory",
                  "expected_alerts": ["Credential Gathering Protection",
                                      "Possible LSASS memory dump",
                                      "LSASS dump file written to disk",
                                      "Memory dumping with comsvcs.dll",
                                      "Memory dumping", "LSASS", "Credential Dump",
                                      "comsvcs", "MiniDump"]},
    "T1552.001": {"tactic": "Credential Access", "technique": "Unsecured Credentials: Credentials In Files", "expected_alerts": ["Unsecured Credential", "Credentials In Files", "password"]},
    "T1070.004": {"tactic": "Defense Evasion", "technique": "Indicator Removal: File Deletion", "expected_alerts": ["Indicator Removal", "File Deletion"]},
    "T1074.001": {"tactic": "Collection", "technique": "Data Staged: Local Data Staging", "expected_alerts": ["Data Staged", "Staging", "Archive"]},
    "T1048.003": {"tactic": "Exfiltration", "technique": "Exfiltration Over Unencrypted Non-C2 Protocol", "expected_alerts": ["Exfiltration", "Exfil"]},
    "T1547.001": {"tactic": "Persistence", "technique": "Boot/Logon Autostart: Registry Run Keys", "expected_alerts": ["Run Key", "Registry Run", "Autostart"]},
    # Matches the analytics alert "Uncommon local scheduled task created" (2026-11-25).
    "T1053.005": {"tactic": "Persistence", "technique": "Scheduled Task/Job: Scheduled Task",
                  "expected_alerts": ["Uncommon local scheduled task created",
                                      "Highly rare scheduled task", "Scheduled Task"]},
    # Builtin wildfire_pe payload. Confirmed 2026-11-18: "WildFire Malware", source
    # XDR Agent, high, action "Detected (Post Detected)", ~10 min after the run (the
    # file stays on disk so the agent can upload it for the verdict).
    "T1204.002": {"tactic": "Execution", "technique": "User Execution: Malicious File",
                  "expected_alerts": ["File Drop", "WildFire Malware", "Local Analysis Malware",
                                      "Malware", "Quarantine"]},
    # Builtin squiblydoo payload. Best-effort names (BTP / LOLBin regsvr32 abuse);
    # confirm against the tenant on the first run and tune these substrings.
    "T1218.010": {"tactic": "Defense Evasion", "technique": "System Binary Proxy Execution: Regsvr32",
                  "expected_alerts": ["Regsvr32", "Squiblydoo", "scrobj", "Signed Binary Proxy", "LOLBIN"]},
    # Confirmed 2026-12-03: `delete shadows /all` raised four HIGH analytics; a
    # delete of a random non-existent id raised none, so the payload now creates its
    # own shadow copy and deletes it via /all (net-zero, self-reverting).
    "T1490":     {"tactic": "Impact", "technique": "Inhibit System Recovery",
                  "expected_alerts": ["Volume Shadow Deletion Attempt",
                                      "Process requests the deletion of Windows Shadowcopies",
                                      "Shadow Cop", "Volume Shadow", "Inhibit System Recovery",
                                      "vssadmin", "Ransomware"]},
    # ── P4 scenario techniques (builtin payloads). expected_alerts are best-effort
    # ── Cortex names; tune against the tenant after the first run.
    "T1486":     {"tactic": "Impact", "technique": "Data Encrypted for Impact",
                  "expected_alerts": ["Ransomware", "Encrypt", "Mass", "File Modification", "Behavioral Threat"]},
    "T1489":     {"tactic": "Impact", "technique": "Service Stop",
                  # Best-effort names for disabling/stopping Volume Shadow Copy; tune on
                  # the first tenant run.
                  "expected_alerts": ["Volume Shadow Copy", "VSS", "Service Stop",
                                      "Service Disabled", "Backup Service", "sc.exe",
                                      "Ransomware"]},
    "T1003.002": {"tactic": "Credential Access", "technique": "OS Credential Dumping: Security Account Manager",
                  # Confirmed 2026-11-30: five alerts across three analytics for one reg-save step.
                  "expected_alerts": ["Uncommon sensitive registry hive dump",
                                      "Dumping Registry hives with passwords",
                                      "Credential Gathering",
                                      "SAM", "Registry Hive", "reg save", "Credential Dump"]},
    "T1003.003": {"tactic": "Credential Access", "technique": "OS Credential Dumping: NTDS",
                  # Confirmed 2026-12-03: copying the LIVE SAM hive through VSS raised four
                  # HIGH analytics. The earlier scratch .edb produced none, so the gap was
                  # the target file, not the detector. Cortex maps these to T1003.002 (SAM).
                  "expected_alerts": ["Uncommon filesystem registry SAM hive access by a lolbin actor in a shadow copy folder",
                                      "Uncommon creation or access operation of sensitive shadow copy by a high-risk process",
                                      "Credential Gathering Protection",
                                      "esentutl", "NTDS", "Credential Gathering",
                                      "Credential Dump", "Shadow Copy"]},
    "T1555":     {"tactic": "Credential Access", "technique": "Credentials from Password Stores",
                  "expected_alerts": ["LaZagne", "Credential", "Password Store", "Hacktool", "Credential Gathering"]},
    "T1218.005": {"tactic": "Defense Evasion", "technique": "System Binary Proxy Execution: Mshta",
                  "expected_alerts": ["Mshta", "mshta", "Signed Binary Proxy", "LOLBIN", "Suspicious"]},
    "T1127.001": {"tactic": "Defense Evasion", "technique": "Trusted Developer Utilities Proxy Execution: MSBuild",
                  "expected_alerts": ["MSBuild", "Trusted Developer", "LOLBIN", "Code Execution", "Suspicious"]},
    # Confirmed 2026-12-03 (amsi_bypass): "Protection Against Security Measures
    # Bypass Techniques - <id>" (HIGH, description "Suspicious script engine
    # activity"; tagged T1059.001, so it matches this row by name). The rest are the
    # Defender-tamper names from disable_defender, still best-effort.
    "T1562.001": {"tactic": "Defense Evasion", "technique": "Impair Defenses: Disable or Modify Tools",
                  "expected_alerts": ["Protection Against Security Measures Bypass",
                                      "Security Measures Bypass", "AMSI",
                                      "Impair", "Defender", "Tamper", "Real-time",
                                      "Disable", "Exclusion"]},
    "T1070.001": {"tactic": "Defense Evasion", "technique": "Indicator Removal: Clear Windows Event Logs",
                  "expected_alerts": ["Clear", "Event Log", "wevtutil", "Indicator Removal", "Log Clear"]},
    "T1543.003": {"tactic": "Persistence", "technique": "Create or Modify System Process: Windows Service",
                  # Confirmed 2026-12-03: the service start (sc.exe -> cmd.exe) raised the
                  # high-integrity LOLBIN analytic; no separate "service created" name fired.
                  "expected_alerts": ["LOLBIN process executed with a high integrity level",
                                      "Service", "New Service", "sc.exe",
                                      "Service Creation", "Persistence"]},
    "T1546.003": {"tactic": "Persistence", "technique": "Event Triggered Execution: WMI Event Subscription",
                  "expected_alerts": ["WMI", "Event Subscription", "Event Consumer", "Persistence", "CommandLineEventConsumer"]},
    "T1546.007": {"tactic": "Persistence", "technique": "Event Triggered Execution: Netsh Helper DLL",
                  "expected_alerts": ["Netsh Helper", "Helper DLL", "Netsh", "netsh",
                                      "LOLBIN", "Persistence"]},
    "T1546.013": {"tactic": "Persistence", "technique": "Event Triggered Execution: PowerShell Profile",
                  "expected_alerts": ["PowerShell Profile", "profile.ps1", "Profile",
                                      "PowerShell", "Persistence"]},
    "T1553.004": {"tactic": "Defense Evasion", "technique": "Subvert Trust Controls: Install Root Certificate",
                  "expected_alerts": ["Install Root Certificate", "Root Certificate",
                                      "Root CA", "Trusted Root", "Certificate Trust"]},
    # ── Atomic-test-backed stages (vetted Red Canary tests run by test number via the
    # ── executor -- no bespoke offensive payloads). Best-effort names; tune per tenant.
    "T1548.002": {"tactic": "Privilege Escalation", "technique": "Abuse Elevation Control Mechanism: Bypass UAC",
                  "expected_alerts": ["UAC", "Bypass User Account", "Fodhelper", "fodhelper", "Elevation", "Auto-elevate"]},
    # lolbin_elevated_powershell payload. The doc maps the analytic to T1548
    # (Abuse Elevation Control Mechanism), severity Low, 30-day training ("not observed
    # in the last 30 days"). Fires on a high/system-integrity LOLBIN (powershell) with
    # an uncommon command line. sc_service_exec already confirmed this exact name via a
    # SYSTEM cmd.exe (see T1543.003); this step reproduces it with powershell.exe.
    "T1548": {"tactic": "Privilege Escalation", "technique": "Abuse Elevation Control Mechanism",
              "expected_alerts": ["LOLBIN process executed with a high integrity level",
                                  "high integrity level", "High Integrity",
                                  "LOLBIN", "Elevation", "Privilege"]},
    "T1036.003": {"tactic": "Defense Evasion", "technique": "Masquerading: Rename System Utilities",
                  "expected_alerts": ["Masquerad", "Rename", "svchost", "LOLBIN", "Suspicious Process Name"]},
    "T1136.001": {"tactic": "Persistence", "technique": "Create Account: Local Account",
                  "expected_alerts": ["Uncommon net localgroup administrators command execution",
                                      "Account Creation", "New Local Account", "net user",
                                      "Create Account", "User Account",
                                      "User added to a Windows privileged group"]},
    "T1047":     {"tactic": "Execution", "technique": "Windows Management Instrumentation",
                  "expected_alerts": ["Script Activity", "WmiPrvSe.exe Rare Child Command Line",
                                      "WMI", "wmic", "Win32_Process", "WMI Process",
                                      "Process Creation"]},
    "T1197":     {"tactic": "Defense Evasion", "technique": "BITS Jobs",
                  "expected_alerts": ["Bitsadmin.exe persistence using command-line callback",
                                      "BITS", "bitsadmin", "Background Intelligent",
                                      "Transfer Job"]},
    # ── Advanced activity payloads (activities.py). One entry per builtin, so each
    # ── step gets its ATT&CK row and an endpoint expectation on the scorecard.
    # ── Alert names are best-effort Cortex/BTP wording: confirm on the first run and
    # ── tune the substrings; a miss is "not observed", not necessarily a gap.
    "T1218.003": {"tactic": "Defense Evasion", "technique": "System Binary Proxy Execution: CMSTP",
                  "expected_alerts": ["Connection Manager Profile Installer", "CMSTP", "cmstp",
                                      "Signed Binary Proxy", "Inf"]},
    "T1218.011": {"tactic": "Defense Evasion", "technique": "System Binary Proxy Execution: Rundll32",
                  "expected_alerts": ["Rundll32", "rundll32", "ShellExec", "Signed Binary Proxy", "LOLBIN"]},
    "T1220":     {"tactic": "Defense Evasion", "technique": "XSL Script Processing",
                  "expected_alerts": ["XSL stylesheet", "Script Activity", "XSL", "wmic", "WMIC"]},
    "T1140":     {"tactic": "Defense Evasion", "technique": "Deobfuscate/Decode Files or Information",
                  "expected_alerts": ["Encoded information using Windows certificate management tool",
                                      "certutil", "Certutil", "Decode", "Base64"]},
    "T1027.004": {"tactic": "Defense Evasion", "technique": "Obfuscated Files or Information: Compile After Delivery",
                  "expected_alerts": ["malicious .NET compilation", "csc", "Compile", "Compiler"]},
    "T1059.005": {"tactic": "Execution", "technique": "Command and Scripting Interpreter: Visual Basic",
                  # No T1059.005 alert was observed for the cscript step. The "Script Engine
                  # Activity" alerts this host produces are the executor's own PowerShell
                  # wrapper (T1059.001), not the payload -- see the docs' scoring note.
                  "expected_alerts": ["Windows Script Host", "cscript", "VBScript",
                                      "Script Engine Activity"]},
    "T1055":     {"tactic": "Defense Evasion", "technique": "Process Injection",
                  "expected_alerts": ["Injection", "CreateRemoteThread", "Remote Thread", "WriteProcessMemory", "Process Injection"]},
    "T1555.004": {"tactic": "Credential Access", "technique": "Credentials from Password Stores: Windows Credential Manager",
                  "expected_alerts": ["Credential Manager", "cmdkey", "vaultcmd", "Vault", "Credential",
                                      "DPAPI", "SharpDPAPI", "Hacktool"]},
    "T1555.003": {"tactic": "Credential Access", "technique": "Credentials from Password Stores: Credentials from Web Browsers",
                  # SharpChrome is best-effort/catalog-name-free until the first run.
                  "expected_alerts": ["Browser", "Chrome", "SharpChrome", "Credential",
                                      "Password Store", "Cookie", "Hacktool"]},
    "T1056.001": {"tactic": "Collection", "technique": "Input Capture: Keylogging",
                  "expected_alerts": ["Keyboard", "Keylog", "Hook", "SetWindowsHookEx", "Input Capture"]},
    "T1546.012": {"tactic": "Persistence", "technique": "Event Triggered Execution: Image File Execution Options Injection",
                  "expected_alerts": ["Manipulation of the MonitorProcess Registry key",
                                      "IFEO", "Image File Execution", "Debugger",
                                      "Persistence", "SilentProcessExit", "MonitorProcess"]},
    "T1546.008": {"tactic": "Persistence", "technique": "Event Triggered Execution: Accessibility Features",
                  "expected_alerts": ["Accessibility", "sethc", "Sticky Key", "IFEO", "Image File Execution"]},
    "T1547.014": {"tactic": "Persistence", "technique": "Boot or Logon Autostart Execution: Active Setup",
                  "expected_alerts": ["Active Setup", "StubPath", "Installed Components", "Persistence"]},
    "T1546.015": {"tactic": "Persistence", "technique": "Event Triggered Execution: Component Object Model Hijacking",
                  "expected_alerts": ["COM Hijack", "CLSID", "InprocServer32", "scrobj", "Scriptlet"]},
    "T1562.004": {"tactic": "Defense Evasion", "technique": "Impair Defenses: Disable or Modify System Firewall",
                  "expected_alerts": ["Firewall", "advfirewall", "netsh", "Impair Defenses", "Disable"]},
    "T1562.002": {"tactic": "Defense Evasion", "technique": "Impair Defenses: Disable Windows Event Logging",
                  "expected_alerts": ["Event Log", "wevtutil", "Logging", "Channel", "Impair Defenses"]},
    "T1222.001": {"tactic": "Defense Evasion", "technique": "File and Directory Permissions Modification: Windows File and Directory Permissions Modification",
                  "expected_alerts": ["icacls", "Permission", "ACL", "Everyone", "File Permission"]},
    "T1070.006": {"tactic": "Defense Evasion", "technique": "Indicator Removal: Timestomp",
                  "expected_alerts": ["Timestomp", "Timestamp", "File Time", "Indicator Removal", "Anti-Forensic"]},
    "T1564.004": {"tactic": "Defense Evasion", "technique": "Hide Artifacts: NTFS File Attributes",
                  "expected_alerts": ["Alternate Data Stream", "ADS", "Hidden", "NTFS", "Stream"]},
    "T1553.005": {"tactic": "Defense Evasion", "technique": "Subvert Trust Controls: Mark-of-the-Web Bypass",
                  "expected_alerts": ["Mark-of-the-Web", "MOTW", "Zone.Identifier", "Unblock", "Trust"]},
    "T1113":     {"tactic": "Collection", "technique": "Screen Capture",
                  "expected_alerts": ["Screen Capture", "Screenshot", "Screen", "Capture", "Collection"]},
    "T1046":     {"tactic": "Discovery", "technique": "Network Service Discovery",
                  "expected_alerts": ["Port Scan", "Network Service", "Scan", "Discovery",
                                      "Nmap"]},
    "T1187":     {"tactic": "Credential Access", "technique": "Forced Authentication",
                  "expected_alerts": ["Forced Authentication", "NTLM", "SCF", "Responder", "Authentication"]},
    "T1021.003": {"tactic": "Lateral Movement", "technique": "Remote Services: Distributed Component Object Model",
                  "expected_alerts": ["DCOM", "MMC20", "Distributed COM", "Remote", "Lateral"]},
    "T1090.001": {"tactic": "Command and Control", "technique": "Proxy: Internal Proxy",
                  "expected_alerts": ["Portproxy", "Port Proxy", "netsh", "Proxy", "Tunnel"]},
    "T1491.001": {"tactic": "Impact", "technique": "Defacement: Internal Defacement",
                  "expected_alerts": ["Wallpaper", "Deface", "Impact", "Desktop"]},

    # ── Tranche 2/3 payloads (activities.py): detection classes the tenant is known
    # ── to alert on. Names are best-effort; tune from the first run's alert list.
    "T1218.013": {"tactic": "Defense Evasion", "technique": "System Binary Proxy Execution: Mavinject",
                  "expected_alerts": ["Evasion Technique", "Mavinject", "INJECTRUNNING",
                                      "Process Injection", "LOLBIN"]},
    "T1218.004": {"tactic": "Defense Evasion", "technique": "System Binary Proxy Execution: InstallUtil",
                  "expected_alerts": ["InstallUtil", "Signed Binary Proxy", "LOLBIN", ".NET"]},
    "T1218.009": {"tactic": "Defense Evasion", "technique": "System Binary Proxy Execution: Regsvcs/Regasm",
                  "expected_alerts": ["RegAsm", "RegSvcs", "Signed Binary Proxy", "LOLBIN"]},
    "T1036.005": {"tactic": "Defense Evasion", "technique": "Masquerading: Match Legitimate Name or Location",
                  "expected_alerts": ["Execution of significantly renamed lolbin", "renamed lolbin",
                                      "Masquerad", "svchost"]},
    "T1040":     {"tactic": "Credential Access", "technique": "Network Sniffing",
                  "expected_alerts": ["Packet Capture", "Sniff", "pktmon", "Network Monitor"]},
    "T1560.001": {"tactic": "Collection", "technique": "Archive Collected Data: Archive via Utility",
                  "expected_alerts": ["Archive", "7z", "Compressed", "Collected Data"]},
    "T1569.002": {"tactic": "Execution", "technique": "System Services: Service Execution",
                  "expected_alerts": ["PsExec was executed with a suspicious command line by a LOLBIN",
                                      "Elevation to SYSTEM via service creation",
                                      "PsExec", "PSEXESVC", "Service Execution"]},
    "T1021.004": {"tactic": "Lateral Movement", "technique": "Remote Services: SSH",
                  "expected_alerts": ["SSH", "plink", "PuTTY", "Remote Service"]},

    # ── Tranche 4: credential access / indirect execution (activities.py). MSDT has no
    # ── dedicated T1218 sub-technique (T1218.007 is Msiexec), so it maps to the parent.
    "T1218":     {"tactic": "Defense Evasion", "technique": "System Binary Proxy Execution",
                  # No alert was observed for msdt.exe on 2026-11-30 -- unconfirmed.
                  "expected_alerts": ["msdt", "MSDT", "Signed Binary Proxy", "LOLBIN",
                                      "Diagnostic"]},
    "T1202":     {"tactic": "Defense Evasion", "technique": "Indirect Command Execution",
                  # Confirmed for pcalua on 2026-11-30; forfiles produced no distinct alert.
                  "expected_alerts": ["Indirect command execution using the Program Compatibility Assistant",
                                      "pcalua", "forfiles", "Indirect Command", "LOLBIN"]},

    # ── Tranche 5: service execution, signed-binary proxy, Winlogon persistence.
    # ── Names are best-effort until the first run; tune from the tenant's alert list.
    "T1218.008": {"tactic": "Defense Evasion", "technique": "System Binary Proxy Execution: Odbcconf",
                  # Confirmed 2026-12-03: two HIGH analytics, both keyed on the odbcconf
                  # command line even though the process then blocked on a modal dialog.
                  "expected_alerts": ["Uncommon execution of ODBCConf to load dll directly",
                                      "Evasion Technique - 3048798454",
                                      "Odbcconf", "odbcconf", "REGSVR",
                                      "Signed Binary Proxy", "LOLBIN"]},
    "T1218.007": {"tactic": "Defense Evasion", "technique": "System Binary Proxy Execution: Msiexec",
                  # Confirmed 2026-12-03 for /q /i <http URL> (install itself failed 1619).
                  "expected_alerts": ["Malicious Installer - 2216858168",
                                      "Msiexec", "msiexec", "Remote Install",
                                      "Signed Binary Proxy", "LOLBIN"]},
    "T1547.004": {"tactic": "Persistence", "technique": "Boot or Logon Autostart Execution: Winlogon Helper DLL",
                  # Confirmed 2026-12-03: the analytic names Userinit specifically.
                  "expected_alerts": ["Malicious Registry Operation - 3774858619",
                                      "Winlogon", "Shell", "Userinit",
                                      "Logon Autostart", "Persistence"]},

    # ── Tranche 8: DPAPI/browser harvest, Kerberos/AD, privilege escalation.
    # ── Best-effort names; AD/Kerberos/ADCS alerts need a domain-joined lab.
    "T1558.003": {"tactic": "Credential Access", "technique": "Steal or Forge Kerberos Tickets: Kerberoasting",
                  "expected_alerts": ["Kerberoast", "Rubeus", "TGS", "Kerberos",
                                      "Hacktool", "Credential"]},
    "T1558.004": {"tactic": "Credential Access", "technique": "Steal or Forge Kerberos Tickets: AS-REP Roasting",
                  "expected_alerts": ["AS-REP", "Roast", "Rubeus", "Kerberos",
                                      "Hacktool", "Credential"]},
    "T1550.003": {"tactic": "Lateral Movement", "technique": "Use Alternate Authentication Material: Pass the Ticket",
                  "expected_alerts": ["Pass the Ticket", "Ticket", "Kerberos",
                                      "Rubeus", "Hacktool", "Alternate Authentication"]},
    "T1003.006": {"tactic": "Credential Access", "technique": "OS Credential Dumping: DCSync",
                  "expected_alerts": ["DCSync", "Mimikatz", "krbtgt", "Credential",
                                      "Directory Replication", "Hacktool"]},
    "T1098":     {"tactic": "Persistence", "technique": "Account Manipulation",
                  "expected_alerts": ["Shadow Credentials", "KeyCredential", "Whisker",
                                      "Account Manipulation", "Active Directory", "Hacktool"]},
    "T1649":     {"tactic": "Credential Access", "technique": "Steal or Forge Authentication Certificates",
                  "expected_alerts": ["ADCS", "Certificate", "Certify", "ESC",
                                      "Certificate Template", "Hacktool"]},
    "T1482":     {"tactic": "Discovery", "technique": "Domain Trust Discovery",
                  "expected_alerts": ["Domain Trust", "Trust Discovery", "nltest",
                                      "DC List", "Discovery"]},
    "T1087.002": {"tactic": "Discovery", "technique": "Account Discovery: Domain Account",
                  "expected_alerts": ["Domain Account", "Account Discovery", "SharpHound",
                                      "BloodHound", "Active Directory", "LDAP"]},
    "T1069.002": {"tactic": "Discovery", "technique": "Permission Groups Discovery: Domain Groups",
                  "expected_alerts": ["Domain Group", "Permission Group", "Group Enumeration",
                                      "net group", "Domain Admins", "Discovery"]},
    "T1134.001": {"tactic": "Privilege Escalation", "technique": "Access Token Manipulation: Token Impersonation/Theft",
                  "expected_alerts": ["Token Impersonation", "Impersonate", "PrintSpoofer",
                                      "GodPotato", "Named Pipe", "Privilege Escalation",
                                      "Hacktool"]},
    "T1068":     {"tactic": "Privilege Escalation", "technique": "Exploitation for Privilege Escalation",
                  "expected_alerts": ["Privilege Escalation", "Exploit", "GodPotato",
                                      "Potato", "Token", "Hacktool"]},
    "T1574.009": {"tactic": "Privilege Escalation", "technique": "Hijack Execution Flow: Path Interception by Unquoted Path",
                  "expected_alerts": ["Unquoted Service Path", "Unquoted", "Service Path",
                                      "Path Interception", "ImagePath", "sc.exe"]},
    "T1574.011": {"tactic": "Privilege Escalation", "technique": "Hijack Execution Flow: Services Registry Permissions Weakness",
                  "expected_alerts": ["Service Registry", "Registry Permission", "Services",
                                      "Weak Permission", "Hijack", "Privilege Escalation"]},
}


# Network-signal expectations are derived, not written here: the scorecard asks each
# NetworkEvent's emitting module which analytic / correlation rule that event is built
# to trip (expectations.py). A step can therefore never expect an alert it doesn't
# emit, and a network miss always means "sent, the detector didn't fire".


# ── Palo Alto NGFW as the default network vendor ──────────────────────────────
# Every step's network signal also gets a PAN NGFW rendering, derived from the vendor
# events it already declares (so YAML stories get it too). PAN is the one network
# vendor sent by default; the others are opt-in per run (orchestrator network_vendors).
PANW_MODULE = "Palo Alto Networks NGFW"
DEFAULT_NETWORK_VENDORS = (PANW_MODULE,)

# other-vendor event -> PAN NGFW event (panw_ngfw._THREAT_DISPATCH / _XDR_EVENTS)
PANW_EQUIVALENT = {
    "C2_BEACON": "xdr_c2_beacon", "web_c2_beacon": "xdr_c2_beacon", "C2_EGRESS": "xdr_c2_beacon",
    "DNS_TUNNEL": "dns_tunnel_pattern",
    "port_scan": "port_scan",
    "smb_share_enumeration": "rare_smb", "smb_new_host_lateral": "rare_smb",
    "smb_rare_file_transfer": "rare_smb",
    "rdp_lateral": "rare_rdp",
    "data_exfil": "large_upload_https",
    "large_download": "xdr_web_download", "sandbox_threat": "xdr_web_download",
    "reverse_ssh_tunnel": "unusual_ssh_external",
}


def panw_equivalents(network) -> List["NetworkEvent"]:
    """The PAN NGFW events matching a step's other-vendor events, one per distinct
    (event, domain). Internal source (the box's LAN IP): the firewall logs the
    pre-NAT client, as PAN does."""
    out, seen = [], set()
    for ne in network or []:
        if ne.module == PANW_MODULE:
            continue
        ev = PANW_EQUIVALENT.get(ne.event)
        if not ev:
            continue
        dom = ne.context.get("domain") if ev == "xdr_c2_beacon" else None
        # A conditional source event mirrors to a conditional PAN event on the SAME
        # gate, so the default-vendor PAN rendering isn't emitted when the source half
        # was gated off (e.g. the cradle's egress on a file:// run).
        gate = getattr(ne, "only_if_output", None)
        if (ev, dom, gate) in seen:
            continue
        seen.add((ev, dom, gate))
        out.append(NetworkEvent(PANW_MODULE, ev, context={"domain": dom} if dom else {},
                                external=ne.external, only_if_output=gate))
    return out


def _annotate(story: "Story") -> "Story":
    """Fill each step's (or chain action's) mitre + expected_alerts from
    TECHNIQUE_CATALOG where it wasn't set explicitly, and add the PAN NGFW network
    events (unless it already lists some). Idempotent; returns the same story. Every
    consumer (run_story, list_stories, mitre_coverage) annotates, so steps always
    carry their ATT&CK mapping without the builders having to repeat it."""
    def _annotate_unit(unit):
        if unit.network and not any(ne.module == PANW_MODULE for ne in unit.network):
            unit.network = list(unit.network) + panw_equivalents(unit.network)
        tid = (unit.technique or {}).get("id")
        cat = TECHNIQUE_CATALOG.get(tid, {})
        if not unit.mitre:
            unit.mitre = {"tactic": cat.get("tactic"), "technique_id": tid,
                          "technique": cat.get("technique")}
        if not unit.expected_alerts:
            unit.expected_alerts = list(cat.get("expected_alerts") or [])

    for step in story.steps:
        if is_chain_step(step):
            for action in step.chain:
                _annotate_unit(action)
        else:
            _annotate_unit(step)
    return story


def get_reference_story() -> Story:
    """The full kill-chain arc: a broad real-endpoint recon sweep → C2 beacon (DNS +
    DNS-tunnel + web) → collection → persistence (two techniques), with synthetic
    network logs pinned to the SAME discovered identity (host, IP, user) so endpoint
    + network read as one incident.

    Every technique is non-destructive and cleanup-capable; persistence steps run
    -Cleanup so no artifact is left behind. This is the richest event mix — use the
    'quick' story for fast isolated runs."""
    c2_domain = "cdn-sync-telemetry.net"     # single source of truth for the C2 step
    return Story(
        id="xdr_reference",
        name="XDR Full Kill-Chain: recon sweep → C2 (DNS/tunnel/web) → persistence x2",
        tactics=["Discovery", "Command & Control", "Persistence"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            # ── Discovery sweep (TA0007) — many distinct endpoint detections ──────
            Step("Discovery — System Information (systeminfo / reg).", _wa("T1082")),
            Step("Discovery — System Network Configuration (ipconfig / arp / route).", _wa("T1016")),
            Step("Discovery — System Owner/User (whoami).", _wa("T1033")),
            Step("Discovery — Process Discovery (tasklist).", _wa("T1057")),
            Step("Discovery — System Network Connections (netstat), paired with synthetic "
                 "internal SMB share enumeration and a port scan from the box.",
                 _wa("T1049"), network=_internal_recon_net()),
            Step("Discovery — Local Account enumeration (net user).", _wa("T1087.001")),
            Step("Discovery — Security Software Discovery (find AV/EDR).", _wa("T1518.001")),
            # ── Command & Control (TA0011) — real recon + aligned synthetic C2 ────
            Step(
                "Command & Control — endpoint activity paired with a synthetic DNS beacon, "
                "DNS tunnel, and web C2 to the same domain, from the same host and user.",
                _wa("T1082"),
                params={"domain": c2_domain, "protocol": "https", "port": 443},
                network=[
                    NetworkEvent("Infoblox NIOS", "C2_BEACON", context={"domain": c2_domain}),
                    NetworkEvent("Infoblox NIOS", "DNS_TUNNEL"),
                    NetworkEvent("Zscaler Web Gateway", "web_c2_beacon",
                                 context={"domain": c2_domain}, external=True),
                    # Perimeter firewall egress — whichever vendor is onboarded logs the
                    # same beacon from the box, carrying the bare box user (stitches).
                    NetworkEvent("Cisco Firepower", "C2_EGRESS", context={"domain": c2_domain}),
                    NetworkEvent("Check Point Firewall", "C2_EGRESS", context={"domain": c2_domain}),
                    NetworkEvent("Fortinet FortiGate", "C2_EGRESS", context={"domain": c2_domain}),
                ],
                post_delay=2.0,
            ),
            # ── Persistence (TA0003) — two techniques, both cleaned up ───────────
            Step("Persistence — Registry Run Key (HKCU ...\\Run); cleaned up after.",
                 _wa("T1547.001"), cleanup=True),
            Step("Persistence — Scheduled Task (schtasks); cleaned up after.",
                 _wa("T1053.005"), cleanup=True),
        ],
    )


def get_quick_story() -> Story:
    """A short, fast arc for small isolated runs from the console: one recon
    technique + a single identity-aligned DNS/web C2 beacon. Minimal footprint,
    exercises the full endpoint→network→stitch path end to end."""
    c2_domain = "sync-metrics-cdn.net"
    return Story(
        id="xdr_quick",
        name="XDR Quick: recon + aligned C2 beacon (fast, small run)",
        tactics=["Discovery", "Command & Control"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery — System Owner/User (whoami).", _wa("T1033")),
            Step(
                "Command & Control — recon + synthetic DNS + web C2 beacon + perimeter "
                "egress, same host/user.",
                _wa("T1082"),
                params={"domain": c2_domain},
                network=[
                    NetworkEvent("Infoblox NIOS", "C2_BEACON", context={"domain": c2_domain}),
                    NetworkEvent("Zscaler Web Gateway", "web_c2_beacon",
                                 context={"domain": c2_domain}, external=True),
                    *_fw_egress(c2_domain),
                ],
            ),
        ],
    )


def get_recon_story() -> Story:
    """Discovery/Recon sweep (TA0007) as a one-shot, fire-on-demand stage — the seven
    low-signal host-recon techniques the reference kill-chain opens with, broken out so
    the recon arc can be fired on its own. Every step is a read-only Atomic (systeminfo,
    ipconfig/arp/route, whoami, tasklist, netstat, net user, AV/EDR discovery); the
    netstat step is paired with a synthetic internal SMB share enumeration + port scan
    from the box, so the on-box recon and the network recon stitch to one identity.
    Non-destructive and nothing to clean up. These rarely alert alone (hence no
    expected_alerts), but they build the behavioural picture and the correlation volume
    the analytics key on."""
    return Story(
        id="xdr_recon",
        name="XDR Recon Sweep: system / network / account / security discovery",
        tactics=["Discovery"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery — System Information (systeminfo / reg).", _wa("T1082")),
            Step("Discovery — System Network Configuration (ipconfig / arp / route).", _wa("T1016")),
            Step("Discovery — System Owner/User (whoami).", _wa("T1033")),
            Step("Discovery — Process Discovery (tasklist).", _wa("T1057")),
            Step("Discovery — System Network Connections (netstat), paired with synthetic "
                 "internal SMB share enumeration and a port scan from the box.",
                 _wa("T1049"), network=_internal_recon_net()),
            Step("Discovery — Local Account enumeration (net user).", _wa("T1087.001")),
            Step("Discovery — Security Software Discovery (find AV/EDR).", _wa("T1518.001"),
                 post_delay=3.0),
        ],
    )


# ── WildFire malware-delivery story ───────────────────────────────────────────

def _builtin(tid: str, payload: str) -> dict:
    """Builtin payload step spec (payloads.py), run by the executor over the same
    channel as the Atomic tests but with no Atomic dependency."""
    return {"id": tid, "executor": "builtin", "payload": payload}


def _wildfire_pe() -> dict:
    """Builtin payload step spec: download + run Palo Alto's WildFire test PE
    (payloads.py). T1204.002 = User Execution: Malicious File."""
    return _builtin("T1204.002", "wildfire_pe")


def get_wildfire_story() -> Story:
    """Malware delivery that the Cortex agent judges with a REAL WildFire verdict.

    The Atomic techniques exercise behaviour; this exercises the agent's malware
    module. Palo Alto's WildFire test PE (fresh SHA-256 on every download, verdict
    always malware) is fetched over plain HTTP to C:\\Users\\Public\\Downloads -- outside
    the Atomic allow-list paths -- and executed, so the agent queries WildFire on a
    never-seen hash and raises its WildFire malware alert (allow ~5 min for the
    verdict). The paired Zscaler sandbox record names the same file, hash and URL.
    The file stays until the next WildFire run removes it: deleting it right away
    stopped the agent's WildFire upload (no verdict, no alert)."""
    return Story(
        id="xdr_wildfire",
        name="XDR WildFire: malware test file delivered and run (real WildFire verdict)",
        tactics=["Discovery", "Execution"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery — System Owner/User (whoami), the operator orienting first.",
                 _wa("T1033")),
            Step(
                "Execution — download Palo Alto's WildFire test PE over HTTP and run it; "
                "Zscaler records the same file with a malicious sandbox verdict.",
                _wildfire_pe(),
                network=[NetworkEvent("Zscaler Web Gateway", "sandbox_threat")],
                # No cleanup: the agent needs the file on disk to upload it for the
                # WildFire verdict. The next run removes it (payloads.py).
                cleanup=False,
                post_delay=5.0,
            ),
        ],
    )


# ── Builtin-payload behaviour stories (self-contained, no Atomic prereqs) ──────
# Each pairs a light orient step with ONE high-signal builtin payload (payloads.py).
# All are endpoint-only: the detection is the behaviour on the box, so there is no
# synthetic network half. The payloads drop their files outside the Atomic allow-list
# paths (like wildfire_pe) so the agent actually examines them.

def get_shadow_delete_story() -> Story:
    """Inhibit System Recovery (T1490) — the ransomware-prep move the Cortex agent
    flags and usually PREVENTS: a process invoking vssadmin to delete volume shadow
    copies. NON-DESTRUCTIVE by design — the payload targets a random, non-existent
    shadow id, so no real shadow copy is removed while the command line the detector
    keys on is still produced (payloads.py). Endpoint-only."""
    return Story(
        id="xdr_shadow_delete",
        name="XDR Inhibit Recovery: vssadmin shadow-copy deletion (ransomware-prep)",
        tactics=["Discovery", "Impact"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery — System Owner/User (whoami), the operator orienting first.",
                 _wa("T1033")),
            Step("Impact — Inhibit System Recovery: create a shadow copy, then delete "
                 "it with vssadmin /all (only the copy we created; net-zero).",
                 _builtin("T1490", "vss_shadow_delete"),
                 cleanup=True, post_delay=3.0),
        ],
    )


def get_procdump_story() -> Story:
    """OS Credential Dumping: LSASS Memory (T1003.001) with a SIGNED tool. Downloads
    Sysinternals ProcDump to C:\\Users\\Public\\Downloads (outside the Atomic allow-list)
    and runs `procdump -ma lsass.exe`, so the agent's Credential Gathering / LSASS-
    access detection fires on a legitimately-signed binary — a complement to the
    comsvcs.dll MiniDump path in the intrusion/lateral stories. The dump (LSASS
    memory) is deleted immediately; the tool is cleaned up after. Endpoint-only."""
    return Story(
        id="xdr_procdump",
        name="XDR Credential Dumping: ProcDump LSASS memory dump (signed tool)",
        tactics=["Discovery", "Credential Access"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery — System Owner/User (whoami).", _wa("T1033")),
            Step("Credential Access — download Sysinternals ProcDump and dump LSASS "
                 "memory; the dump is deleted at once, the tool cleaned up after.",
                 _builtin("T1003.001", "procdump_lsass"),
                 cleanup=True, post_delay=3.0),
        ],
    )


def get_squiblydoo_story() -> Story:
    """Signed Binary Proxy Execution: Regsvr32 / Squiblydoo (T1218.010). Stages a
    benign COM scriptlet and runs `regsvr32 /s /n /u /i:<sct> scrobj.dll`, so regsvr32
    proxy-executes script and spawns a child process — the behaviour the Cortex
    agent's BTP flags. The scriptlet only writes a marker (no real payload); scriptlet
    and marker are cleaned up after. Endpoint-only (local scriptlet, no fetch)."""
    return Story(
        id="xdr_squiblydoo",
        name="XDR Squiblydoo: regsvr32 scrobj.dll proxy execution (LOLBin)",
        tactics=["Discovery", "Defense Evasion"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery — System Owner/User (whoami).", _wa("T1033")),
            Step("Defense Evasion — Squiblydoo: regsvr32 proxy-executes a local COM "
                 "scriptlet via scrobj.dll; scriptlet + marker cleaned up after.",
                 _builtin("T1218.010", "squiblydoo"),
                 cleanup=True, post_delay=3.0),
        ],
    )


def get_cradle_story() -> Story:
    """Command and Scripting Interpreter: PowerShell (T1059.001) — the classic
    `IEX (New-Object Net.WebClient).DownloadString(<url>)` download cradle. Cortex's
    behavioral / command-line analytics key on the deobfuscated script block
    (WebClient + DownloadString + Invoke-Expression), so the detection fires on the
    command-line SHAPE, not on what runs. Benign + self-contained by default: the
    payload stages a tiny LOCAL marker-writing script and points the cradle at it over
    a file:// URL, so no bytes leave the box and IEX only ever runs our own marker
    write (payloads.py). The cradle runs as a real CHILD powershell.exe with the literal
    on its command line (deliberately NOT via the base64/certutil delivery that hides
    legit scripts) so the agent sees exactly the artifact. Script + marker cleaned up
    after. Endpoint-only by default. An http(s) url can be passed per run for a true-
    egress test; in THAT mode the step also emits a synthetic perimeter half (web-proxy
    record naming the fetched URL + firewall egress), pinned to the same host, so the
    scorecard shows a network-sourced detection too. A file:// run emits none of it."""
    return Story(
        id="xdr_cradle",
        name="XDR Download Cradle: IEX WebClient.DownloadString (PowerShell)",
        tactics=["Discovery", "Execution"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery — System Owner/User (whoami).", _wa("T1033")),
            Step("Execution — PowerShell download cradle: a child powershell.exe runs "
                 "`IEX (New-Object Net.WebClient).DownloadString(<url>)` (benign local "
                 "file:// script by default); script + marker cleaned up after. With an "
                 "http(s) url, a synthetic perimeter egress half is emitted too.",
                 _builtin("T1059.001", "download_cradle"),
                 network=_remote_fetch_egress(),
                 cleanup=True, post_delay=3.0),
        ],
    )


def get_encoded_story() -> Story:
    """Obfuscated Files or Information: Command Obfuscation (T1027.010) — the
    `powershell.exe -EncodedCommand <base64>` pattern. A near-universal "suspicious
    PowerShell" heuristic keys on the -EncodedCommand/-enc flag carrying a base64
    UTF-16LE blob on a powershell command line. Benign: the decoded command only
    writes a marker and prints a line (payloads.py). Run as a real CHILD
    powershell.exe with the encoded blob on ITS command line — deliberately NOT via
    the base64/certutil delivery that hides legit scripts (that delivery exists to
    AVOID this very alert), so the agent sees exactly the artifact. Marker cleaned up
    after. Endpoint-only."""
    return Story(
        id="xdr_encoded",
        name="XDR Encoded Command: powershell.exe -EncodedCommand (base64)",
        tactics=["Discovery", "Defense Evasion"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery — System Owner/User (whoami).", _wa("T1033")),
            Step("Defense Evasion — Command Obfuscation: a child powershell.exe runs a "
                 "base64 `-EncodedCommand` of a benign marker write; marker cleaned up after.",
                 _builtin("T1027.010", "encoded_command"),
                 cleanup=True, post_delay=3.0),
        ],
    )


def get_tamper_story() -> Story:
    """Impair Defenses: Disable or Modify Tools (T1562.001) — a REVERSIBLE tamper.
    Reuses the `disable_defender` builtin (payloads.py): disable Defender real-time
    protection and add a benign exclusion path, then revert BOTH immediately (the
    detection fires on the attempt; protection is left ON). Cleanup re-asserts the
    revert as a belt-and-suspenders. This is the same payload the `xdr_evasion` chain
    uses, broken out as a one-shot so the tamper trigger can be fired on its own.
    Endpoint-only. If Tamper Protection is on, the disable is blocked — itself the
    detection."""
    return Story(
        id="xdr_tamper",
        name="XDR Impair Defenses: disable Defender real-time protection (reverted)",
        tactics=["Discovery", "Defense Evasion"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery — System Owner/User (whoami).", _wa("T1033")),
            Step("Defense Evasion — Impair Defenses: disable Defender real-time "
                 "protection and add an exclusion, then revert both immediately.",
                 _builtin("T1562.001", "disable_defender"),
                 cleanup=True, post_delay=3.0),
        ],
    )


# ── P4 scenario stories (recombine builtins + validated Atomic steps) ──────────

def get_ransomware_story() -> Story:
    """A full same-root ransomware kill-chain — Cortex's flagship behavioural
    detection. One powershell.exe root runs: a local loopback certutil delivery whose
    exact path+sha256 is handed off to staged_exec, an LSASS dump via staged ProcDump,
    a sustained firewall tamper, shadow-copy deletion, sustained bcdedit recovery
    disable and VSS backup-service stop, then a NON-DESTRUCTIVE mass-encryption
    simulation in a scratch dir with a ransom note. The two sustained tamper actions
    hold their original state until chain cleanup, cleanup restores every change, and
    the only shadow copy deleted is one the payload created itself."""
    leak_domain = "ransom-leak-drop.top"
    return Story(
        id="xdr_ransomware",
        name="XDR Ransomware Chain: loopback delivery -> LSASS dump -> tamper -> recovery/backup -> encryption sim",
        tactics=["Discovery", "Execution", "Credential Access", "Defense Evasion", "Impact"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step(
                "Impact - same-root ransomware chain: one powershell.exe root runs "
                "certutil loopback delivery -> hash-verified staged_exec -> ProcDump "
                "LSASS dump -> sustained firewall disable -> shadow-copy deletion -> "
                "sustained recovery disable -> sustained VSS backup service stop -> "
                "mass-encryption simulation with a ransom note; all changes reverted "
                "and artifacts removed in cleanup.",
                chain=[
                    chain_action(
                        "T1105", "certutil_urlcache",
                        "certutil -urlcache -f downloads a benign .cmd from a loopback "
                        "HTTP server.", cleanup=True),
                    chain_action(
                        "T1204.002", "staged_exec",
                        "Verify the handed-off sha256 and execute the downloaded file.",
                        params={"path": {"from": 1, "output": "path"},
                                "sha256": {"from": 1, "output": "sha256"},
                                "marker": {"from": 1, "output": "marker"}},
                        cleanup=True),
                    chain_action(
                        "T1003.001", "procdump_lsass",
                        "Staged ProcDump dumps LSASS memory; the dump is deleted at once.",
                        cleanup=True),
                    chain_action(
                        "T1562.004", "firewall_disable",
                        "Disable firewall profiles; original profile state held until "
                        "chain cleanup.", cleanup=True),
                    chain_action(
                        "T1490", "vss_shadow_delete",
                        "Create our own shadow copy then delete it with vssadmin /all "
                        "(net-zero).", cleanup=True),
                    chain_action(
                        "T1490", "bcdedit_recovery",
                        "Disable Windows recovery; original setting held until cleanup.",
                        cleanup=True),
                    chain_action(
                        "T1489", "backup_service_stop",
                        "Disable and stop the Volume Shadow Copy service; original "
                        "start mode/running state held until cleanup.", cleanup=True),
                    chain_action(
                        "T1486", "ransomware_sim",
                        "Simulate mass encryption in a scratch dir and drop a ransom "
                        "note; paired with a synthetic exfil leak signal.",
                        network=[
                            NetworkEvent("Zscaler Web Gateway", "data_exfil",
                                         context={"domain": leak_domain}, external=True),
                            *_fw_egress(leak_domain),
                        ],
                        cleanup=True),
                ],
                cleanup=True, post_delay=3.0),
        ],
    )


def get_cred_theft_story() -> Story:
    """Hands-on-keyboard credential theft with real tooling: LOLBin ingress -> Mimikatz
    (staged) -> SAM/SYSTEM/SECURITY hive dump via reg.exe -> LaZagne (staged) -> HTTP
    exfil with aligned synthetic network. Mimikatz/LaZagne are staged by the Kickstarter;
    if the agent blocked their download, those steps report 'not staged' (itself a
    signal) and the LOLBin SAM dump still fires."""
    exfil_domain = "cred-dropbox-sync.net"
    return Story(
        id="xdr_cred_theft",
        name="XDR Credential Theft: ingress -> Mimikatz -> SAM dump -> LaZagne -> exfil",
        tactics=["Command & Control", "Credential Access", "Exfiltration"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Ingress Tool Transfer - LOLBin download via MpCmdRun.exe, paired with a "
                 "synthetic large web download.",
                 _wa("T1105", "13"),
                 network=[NetworkEvent("Zscaler Web Gateway", "large_download", external=True)]),
            Step("Credential Access - run Mimikatz (sekurlsa::logonpasswords) from the "
                 "staged copy.", _builtin("T1003.001", "mimikatz"), post_delay=2.0),
            Step("Credential Access - dump the SAM/SYSTEM/SECURITY registry hives via "
                 "reg.exe; the hives are deleted at once.",
                 _builtin("T1003.002", "sam_hive_dump"), cleanup=True),
            Step("Credential Access - run the LaZagne harvester from the staged copy.",
                 _builtin("T1555", "lazagne"), post_delay=2.0),
            Step("Exfiltration Over Alternative Protocol - the endpoint POSTs over HTTP to "
                 "the exfil domain, paired with synthetic web upload + DNS tunnel + egress.",
                 _wa("T1048.003", "4"),
                 params={"domain": exfil_domain, "protocol": "https", "port": 443,
                         "input_args": {"input_file": r"C:\Windows\win.ini",
                                        "ip_address": f"http://{exfil_domain}/upload"}},
                 network=[
                     NetworkEvent("Zscaler Web Gateway", "data_exfil",
                                  context={"domain": exfil_domain}, external=True),
                     NetworkEvent("Infoblox NIOS", "DNS_TUNNEL"),
                     *_fw_egress(exfil_domain),
                 ], post_delay=2.0),
        ],
    )


def get_evasion_story() -> Story:
    """A LOLBin / defense-evasion chain: two signed-binary proxy executions (Squiblydoo
    regsvr32, then mshta), a trusted-developer-utility proxy (MSBuild inline task),
    disabling Defender real-time protection (reverted), and clearing an event log. All
    endpoint-only Behavioral Threat Protection triggers; artifacts cleaned up / reverted."""
    return Story(
        id="xdr_evasion",
        name="XDR Defense Evasion: Squiblydoo -> mshta -> MSBuild -> disable Defender -> clear log",
        tactics=["Discovery", "Defense Evasion"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step("Defense Evasion - Squiblydoo: regsvr32 proxy-executes a local scriptlet.",
                 _builtin("T1218.010", "squiblydoo"), cleanup=True),
            Step("Defense Evasion - mshta proxy-executes a local scriptlet.",
                 _builtin("T1218.005", "mshta_proxy"), cleanup=True),
            Step("Defense Evasion - MSBuild compiles and runs an inline C# task.",
                 _builtin("T1127.001", "msbuild_inline"), cleanup=True),
            Step("Defense Evasion - Impair Defenses: disable Defender real-time protection "
                 "and add an exclusion, then revert.",
                 _builtin("T1562.001", "disable_defender"), cleanup=True),
            Step("Defense Evasion - Indicator Removal: clear an event log via wevtutil "
                 "(an own custom log; non-destructive).",
                 _builtin("T1070.001", "clear_event_log"), cleanup=True, post_delay=2.0),
        ],
    )


def get_persistence_sweep_story() -> Story:
    """A persistence sweep: Registry Run key and a Scheduled Task (Atomic), then a new
    Windows service, a WMI permanent event subscription, and a Startup-folder shortcut
    (builtins). Every foothold is removed in cleanup, so the box is left clean while the
    agent still sees five distinct persistence techniques."""
    return Story(
        id="xdr_persistence_sweep",
        name="XDR Persistence Sweep: Run key -> scheduled task -> service -> WMI sub -> startup",
        tactics=["Discovery", "Persistence"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step("Persistence - Registry Run Key (HKCU ...\\Run); cleaned up after.",
                 _wa("T1547.001"), cleanup=True),
            Step("Persistence - Scheduled Task (schtasks); cleaned up after.",
                 _wa("T1053.005"), cleanup=True),
            Step("Persistence - create a Windows service via sc.exe; deleted after.",
                 _builtin("T1543.003", "new_service"), cleanup=True),
            Step("Persistence - WMI permanent event subscription; removed after.",
                 _builtin("T1546.003", "wmi_subscription"), cleanup=True),
            Step("Persistence - drop a .lnk in the common Startup folder; removed after.",
                 _builtin("T1547.001", "startup_folder"), cleanup=True, post_delay=2.0),
        ],
    )


def get_privesc_story() -> Story:
    """Privilege escalation -> evasion -> foothold, built entirely from VETTED Atomic
    Red Team tests (run by pinned test number via the executor -- no bespoke offensive
    payloads). Each pinned test is non-destructive, self-contained (no remote
    download), and has Atomic cleanup, which the step runs:
      * T1548.002-4  Bypass UAC via Fodhelper (PowerShell); HKCU ms-settings hijack.
      * T1036.003-7  Rename a built-in exe (cmd.exe -> svchost.exe in %TEMP%) and run it.
      * T1136.001-4  Create a local user with net.exe; cleanup deletes it.
    This fills Privilege Escalation, which no other story covered."""
    return Story(
        id="xdr_privesc",
        name="XDR Privilege Escalation & Foothold: UAC bypass -> masquerade -> local account",
        tactics=["Discovery", "Privilege Escalation", "Defense Evasion", "Persistence"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step("Privilege Escalation - Bypass UAC via Fodhelper (HKCU ms-settings hijack); "
                 "cleaned up after.", _wa("T1548.002", "4"), cleanup=True),
            Step("Defense Evasion - Masquerading: copy a built-in exe to a trusted name "
                 "(svchost.exe) and run it; cleaned up after.", _wa("T1036.003", "7"), cleanup=True),
            Step("Persistence - Create Account: add a local user via net.exe; the account "
                 "is deleted after.", _wa("T1136.001", "4"), cleanup=True, post_delay=2.0),
        ],
    )


def get_lolbin_story() -> Story:
    """LOLBin execution + transfer, from VETTED Atomic Red Team tests (run by pinned
    test number -- no bespoke payloads). Both are Windows, non-destructive, self-
    contained enough for a lab, and cleanup-capable:
      * T1047-5    WMI Execute Local Process: wmic process call create notepad.exe;
                   cleanup ends the process.
      * T1197-1    Bitsadmin Download: bitsadmin /transfer creates a BITS job that
                   fetches a benign Atomic-repo markdown (not executed); cleanup
                   deletes the file. The BITS job creation is the detection; a failed
                   download is non-fatal."""
    return Story(
        id="xdr_lolbin",
        name="XDR LOLBin: WMI process execution -> BITS transfer job",
        tactics=["Discovery", "Execution", "Defense Evasion"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step("Execution - WMI: create a process via wmic (Win32_Process Create); "
                 "the process is ended after.", _wa("T1047", "5"), cleanup=True),
            Step("Defense Evasion - BITS Jobs: create a BITS transfer job via bitsadmin; "
                 "the downloaded file is deleted after.", _wa("T1197", "1"),
                 cleanup=True, post_delay=2.0),
        ],
    )


# ── Credential-theft story (P2) ───────────────────────────────────────────────

def get_intrusion_story() -> Story:
    """A hands-on-keyboard 'smash-and-grab' arc that deliberately AVOIDS the
    recon-heavy techniques of the reference story, so the Cortex agent produces a
    completely different set of endpoint detections: LOLBin ingress → OS credential
    dumping (LSASS) → credentials-in-files → indicator removal → local data staging
    → exfiltration over HTTP. This broadens XDR's view from 'discovery noise' to the
    high-severity credential-theft/exfil detections that anchor real incidents.

    Every test is validated non-destructive against the live box (2026-08-14):
      • T1105-13   MpCmdRun.exe LOLBin download   (cmd; cleanup deletes temp file)
      • T1003.001-2 comsvcs.dll LSASS MiniDump     (ps, elevated; cleanup deletes dmp)
      • T1552.001-4 findstr passwords in files     (ps; read-only)
      • T1070.004-6 file deletion / indicator removal (ps; prereq creates the target)
      • T1074.001-3 Compress-Archive data staging  (ps; cleanup deletes the zip)
      • T1048.003-4 exfil over HTTP                (ps; POSTs to the C2 domain)

    Network artifacts are pinned to the same discovered identity so the download and
    exfil beats stitch into the endpoint incident: a large web download on ingress,
    and web-exfil + DNS-tunnel + perimeter-firewall egress on exfil.
    """
    exfil_domain = "sync-backup-store.net"     # single source of truth for the exfil step
    return Story(
        id="xdr_intrusion",
        name="XDR Credential-Theft: LOLBin ingress → LSASS dump → creds-in-files → "
             "evasion → staging → HTTP exfil",
        tactics=["Execution", "Credential Access", "Defense Evasion",
                 "Collection", "Exfiltration"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            # ── Execution / Ingress Tool Transfer (TA0011/TA0002) ────────────────
            Step(
                "Ingress Tool Transfer — a Living-off-the-Land download via Windows "
                "Defender's own MpCmdRun.exe, paired with a synthetic large web "
                "download from the same host.",
                _wa("T1105", "13"),
                network=[
                    NetworkEvent("Zscaler Web Gateway", "large_download", external=True),
                ],
            ),
            # ── Credential Access (TA0006) — the high-severity core ──────────────
            Step("OS Credential Dumping — dump LSASS memory via comsvcs.dll MiniDump "
                 "(native rundll32); the dump file is cleaned up after.",
                 _wa("T1003.001", "2"), cleanup=True),
            Step("Unsecured Credentials — search local files for passwords with findstr.",
                 _wa("T1552.001", "4")),
            # ── Defense Evasion (TA0005) — anti-forensics ────────────────────────
            Step("Indicator Removal — delete a file from disk (prereq stages the "
                 "target file first so the deletion is self-contained).",
                 _wa("T1070.004", "6"), prereqs=True),
            # ── Collection / Local Data Staging (TA0009) ─────────────────────────
            Step("Data Staged — archive collected data into a zip in the temp folder "
                 "for later exfiltration; the staged archive is cleaned up after.",
                 _wa("T1074.001", "3"), cleanup=True),
            # ── Exfiltration (TA0010) — real endpoint POST + aligned synthetic net ─
            Step(
                "Exfiltration Over Alternative Protocol — the endpoint POSTs data over "
                "HTTP to the exfil domain, paired with a synthetic web upload, DNS "
                "tunnel, and perimeter-firewall egress from the same host and user.",
                _wa("T1048.003", "4"),
                params={"domain": exfil_domain, "protocol": "https", "port": 443,
                        "input_args": {"input_file": r"C:\Windows\win.ini",
                                       "ip_address": f"http://{exfil_domain}/upload"}},
                network=[
                    NetworkEvent("Zscaler Web Gateway", "data_exfil",
                                 context={"domain": exfil_domain}, external=True),
                    NetworkEvent("Infoblox NIOS", "DNS_TUNNEL"),
                    NetworkEvent("Zscaler Web Gateway", "reverse_ssh_tunnel", external=True),
                    NetworkEvent("Cisco Firepower", "C2_EGRESS", context={"domain": exfil_domain}),
                    NetworkEvent("Check Point Firewall", "C2_EGRESS", context={"domain": exfil_domain}),
                    NetworkEvent("Fortinet FortiGate", "C2_EGRESS", context={"domain": exfil_domain}),
                ],
                post_delay=2.0,
            ),
        ],
    )


# ── New stories (P3) — recombine the validated technique palette ───────────────
# Every technique id/test below is one already proven non-destructive + cleanup-
# capable by the reference/quick/intrusion stories above; only the narratives and
# the synthetic-network mixes are new. No new live-box technique is introduced.

def get_lateral_story() -> Story:
    """A credential-access → lateral-movement arc: light identity recon, OS credential
    dumping (LSASS) and credentials-in-files on the endpoint, paired with synthetic
    INTERNAL network recon (SMB share enumeration, port scan) and lateral movement
    (SMB to a new host, RDP pivot, rare SMB file transfer) from the same box — so
    XSIAM sees the box reach OTHER internal hosts right after the creds are taken."""
    return Story(
        id="xdr_lateral",
        name="XDR Lateral Movement: recon → LSASS dump → creds-in-files → SMB/RDP pivot",
        tactics=["Discovery", "Credential Access", "Lateral Movement", "Collection"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery — System Owner/User (whoami).", _wa("T1033")),
            Step("Discovery — System Network Connections (netstat), paired with synthetic "
                 "internal SMB share enumeration and a port scan from the box.",
                 _wa("T1049"), network=_internal_recon_net()),
            Step("Discovery — Local Account enumeration (net user).", _wa("T1087.001")),
            Step("OS Credential Dumping — LSASS MiniDump via comsvcs.dll (native "
                 "rundll32); the dump file is cleaned up after.",
                 _wa("T1003.001", "2"), cleanup=True),
            Step("Unsecured Credentials — search local files for passwords with findstr.",
                 _wa("T1552.001", "4")),
            Step("Lateral Movement — endpoint process discovery paired with synthetic "
                 "SMB-to-new-host, an RDP pivot, and a rare SMB file transfer from the "
                 "same box and user.",
                 _wa("T1057"), network=_internal_lateral_net(), post_delay=2.0),
        ],
    )


def get_persistence_story() -> Story:
    """A persistence + defense-evasion arc that isolates the footholds/anti-forensics
    detections: a Run key and a scheduled task (both cleaned up), an indicator-removal
    file deletion, then a C2 beacon to the persistence callback domain so the two
    footholds read as 'installed, now phoning home' rather than isolated artifacts."""
    c2_domain = "update-check-svc.net"     # single source of truth for the beacon step
    return Story(
        id="xdr_persistence",
        name="XDR Persistence & Evasion: Run key → scheduled task → indicator removal → beacon",
        tactics=["Discovery", "Persistence", "Defense Evasion", "Command & Control"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery — System Owner/User (whoami).", _wa("T1033")),
            Step("Persistence — Registry Run Key (HKCU ...\\Run); cleaned up after.",
                 _wa("T1547.001"), cleanup=True),
            Step("Persistence — Scheduled Task (schtasks); cleaned up after.",
                 _wa("T1053.005"), cleanup=True),
            Step("Defense Evasion — Indicator Removal: delete a file from disk (prereq "
                 "stages the target file first so the deletion is self-contained).",
                 _wa("T1070.004", "6"), prereqs=True),
            Step("Command & Control — recon paired with a synthetic DNS + web C2 beacon "
                 "and perimeter-firewall egress to the persistence callback domain.",
                 _wa("T1082"),
                 params={"domain": c2_domain, "protocol": "https", "port": 443},
                 network=[
                     NetworkEvent("Infoblox NIOS", "C2_BEACON", context={"domain": c2_domain}),
                     NetworkEvent("Zscaler Web Gateway", "web_c2_beacon",
                                  context={"domain": c2_domain}, external=True),
                     *_fw_egress(c2_domain),
                 ],
                 post_delay=2.0),
        ],
    )


def get_fullchain_story() -> Story:
    """The maximal single-incident arc: the reference recon sweep + C2, then the
    intrusion's ingress → LSASS dump → creds-in-files → evasion → staging → exfil, and
    finally two persistence footholds — all pinned to one identity so XSIAM reads the
    whole thing as one long incident spanning seven tactics. The richest run; slower
    and highest-footprint, so use the shorter stories for quick iterations."""
    c2_domain    = "telemetry-sync-cdn.net"
    exfil_domain = "backup-store-sync.net"
    return Story(
        id="xdr_fullchain",
        name="XDR Extended Kill-Chain: recon → C2 → ingress → LSASS → creds → evasion → "
             "staging → exfil → persistence x2",
        tactics=["Discovery", "Command & Control", "Credential Access", "Defense Evasion",
                 "Collection", "Exfiltration", "Persistence"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            # ── Discovery sweep ──────────────────────────────────────────────────
            Step("Discovery — System Information (systeminfo / reg).", _wa("T1082")),
            Step("Discovery — System Network Configuration (ipconfig / arp / route).", _wa("T1016")),
            Step("Discovery — System Owner/User (whoami).", _wa("T1033")),
            Step("Discovery — Process Discovery (tasklist).", _wa("T1057")),
            Step("Discovery — Security Software Discovery (find AV/EDR).", _wa("T1518.001")),
            # ── Command & Control ────────────────────────────────────────────────
            Step("Command & Control — recon paired with a synthetic DNS beacon, DNS "
                 "tunnel, web C2 and perimeter egress to the same domain.",
                 _wa("T1082"),
                 params={"domain": c2_domain, "protocol": "https", "port": 443},
                 network=[
                     NetworkEvent("Infoblox NIOS", "C2_BEACON", context={"domain": c2_domain}),
                     NetworkEvent("Infoblox NIOS", "DNS_TUNNEL"),
                     NetworkEvent("Zscaler Web Gateway", "web_c2_beacon",
                                  context={"domain": c2_domain}, external=True),
                     *_fw_egress(c2_domain),
                 ]),
            # ── Ingress Tool Transfer ────────────────────────────────────────────
            Step("Ingress Tool Transfer — a LOLBin download via MpCmdRun.exe, paired "
                 "with a synthetic large web download from the same host.",
                 _wa("T1105", "13"),
                 network=[NetworkEvent("Zscaler Web Gateway", "large_download", external=True)]),
            # ── Credential Access ────────────────────────────────────────────────
            Step("OS Credential Dumping — LSASS MiniDump via comsvcs.dll; cleaned up after.",
                 _wa("T1003.001", "2"), cleanup=True),
            Step("Unsecured Credentials — search local files for passwords with findstr.",
                 _wa("T1552.001", "4")),
            # ── Defense Evasion ──────────────────────────────────────────────────
            Step("Defense Evasion — Indicator Removal: delete a file from disk (prereq "
                 "stages the target first).", _wa("T1070.004", "6"), prereqs=True),
            # ── Collection / staging ─────────────────────────────────────────────
            Step("Data Staged — archive collected data into a zip in temp; cleaned up after.",
                 _wa("T1074.001", "3"), cleanup=True),
            # ── Exfiltration ─────────────────────────────────────────────────────
            Step("Exfiltration Over Alternative Protocol — endpoint POSTs over HTTP to "
                 "the exfil domain, paired with a synthetic web upload, DNS tunnel, "
                 "reverse SSH tunnel and perimeter egress from the same host/user.",
                 _wa("T1048.003", "4"),
                 params={"domain": exfil_domain, "protocol": "https", "port": 443,
                         "input_args": {"input_file": r"C:\Windows\win.ini",
                                        "ip_address": f"http://{exfil_domain}/upload"}},
                 network=[
                     NetworkEvent("Zscaler Web Gateway", "data_exfil",
                                  context={"domain": exfil_domain}, external=True),
                     NetworkEvent("Infoblox NIOS", "DNS_TUNNEL"),
                     NetworkEvent("Zscaler Web Gateway", "reverse_ssh_tunnel", external=True),
                     *_fw_egress(exfil_domain),
                 ],
                 post_delay=2.0),
            # ── Persistence x2 ───────────────────────────────────────────────────
            Step("Persistence — Registry Run Key (HKCU ...\\Run); cleaned up after.",
                 _wa("T1547.001"), cleanup=True),
            Step("Persistence — Scheduled Task (schtasks); cleaned up after.",
                 _wa("T1053.005"), cleanup=True),
        ],
    )


# ── Data-driven stories (YAML) ─────────────────────────────────────────────────
# Tier-2 #4: author stories as YAML under modules/xdr_orchestration/stories/ without
# touching Python. The built-in Python builders above are the validated canon; YAML
# files ADD new stories (or override a built-in of the same id). YAML is optional —
# if PyYAML isn't installed, the loader logs once and returns nothing.

STORY_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "stories")


def _network_from_dict(items) -> List[NetworkEvent]:
    nets = []
    for ne in (items or []):
        nets.append(NetworkEvent(
            module=ne["module"], event=ne["event"],
            context=dict(ne.get("context") or {}),
            external=bool(ne.get("external", False)),
            only_if_output=ne.get("only_if_output")))
    return nets


def _chain_action_from_dict(cd: dict) -> ChainAction:
    """Parse one YAML chain action. Accepts either a `technique:` mapping/string
    (like a step, defaulted to the builtin executor) plus `payload:`, or shorthand
    `{id, payload}` fields directly on the action."""
    tech = cd.get("technique") or {}
    if isinstance(tech, str):
        tech = {"id": tech}
    else:
        tech = dict(tech)
    if cd.get("id") and not tech.get("id"):
        tech["id"] = cd["id"]
    if cd.get("payload") and not tech.get("payload"):
        tech["payload"] = cd["payload"]
    tech.setdefault("executor", "builtin")
    return ChainAction(
        technique=tech,
        narrative=cd.get("narrative", ""),
        params=dict(cd.get("params") or {}),
        network=_network_from_dict(cd.get("network")),
        expected_alerts=list(cd.get("expected_alerts") or []),
        mitre=dict(cd.get("mitre") or {}),
        cleanup=bool(cd.get("cleanup", False)),
        background=bool(cd.get("background", False)),
    )


def story_from_dict(d: dict) -> Story:
    """Build a Story (with Steps + NetworkEvents) from a plain dict — the shape a
    YAML file deserializes to. Unknown keys are ignored; sensible defaults fill the
    rest, so a minimal story file is just id/name/steps.

    A step may instead be a same-root chain container: give it a `chain:` list of
    builtin actions (see _chain_action_from_dict). All of a chain step's actions run
    inside ONE root powershell.exe process."""
    steps = []
    for sd in (d.get("steps") or []):
        if sd.get("chain"):
            chain = [_chain_action_from_dict(cd) for cd in (sd.get("chain") or [])]
            steps.append(Step(
                narrative=sd.get("narrative", ""),
                technique={},
                params=dict(sd.get("params") or {}),
                network=_network_from_dict(sd.get("network")),
                prereqs=bool(sd.get("prereqs", False)),
                cleanup=bool(sd.get("cleanup", False)),
                pre_delay=float(sd.get("pre_delay", 0.0)),
                post_delay=float(sd.get("post_delay", 2.0)),
                chain=chain,
            ))
            continue
        tech = sd.get("technique") or {}
        if isinstance(tech, str):                     # allow `technique: T1033` shorthand
            tech = {"id": tech, "test_numbers": "1", "executor": "winrm_atomic"}
        tech.setdefault("executor", "winrm_atomic")
        tech.setdefault("test_numbers", "1")
        steps.append(Step(
            narrative=sd.get("narrative", ""),
            technique=tech,
            params=dict(sd.get("params") or {}),
            network=_network_from_dict(sd.get("network")),
            expected_alerts=list(sd.get("expected_alerts") or []),
            mitre=dict(sd.get("mitre") or {}),
            prereqs=bool(sd.get("prereqs", False)),
            cleanup=bool(sd.get("cleanup", False)),
            pre_delay=float(sd.get("pre_delay", 0.0)),
            post_delay=float(sd.get("post_delay", 2.0)),
        ))
    return Story(
        id=d["id"], name=d.get("name", d["id"]),
        steps=steps,
        tactics=list(d.get("tactics") or []),
        anchor_dhcp=bool(d.get("anchor_dhcp", True)),
        anchor_logon=bool(d.get("anchor_logon", True)),
    )


def load_yaml_stories(story_dir: str = STORY_DIR, *, verbose: bool = False) -> dict:
    """Return {id: builder} for every *.yaml/*.yml in `story_dir`. Each builder is a
    closure that rebuilds a fresh Story from the parsed dict on every call (so a run
    can mutate its own copy). Best-effort: a bad file is skipped with a note, never
    raised; a missing dir or missing PyYAML returns {}."""
    if not os.path.isdir(story_dir):
        return {}
    try:
        import yaml
    except Exception as e:
        print(f"[XDR] YAML stories skipped — PyYAML not installed ({e}); "
              "`pip install pyyaml` to author stories as files.")
        return {}
    builders = {}
    for fn in sorted(os.listdir(story_dir)):
        if not fn.lower().endswith((".yaml", ".yml")):
            continue
        path = os.path.join(story_dir, fn)
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
            if not data.get("id"):
                print(f"[XDR] YAML story {fn} skipped — no 'id'.")
                continue
            built = story_from_dict(data)              # validate it builds now
            # ...and that it names real modules/events (validate.py). Errors keep the
            # file out of the registry so it can never be fired; warnings just print.
            from .validate import validate_story, errors, format_problems
            problems = validate_story(built)
            if errors(problems):
                print(f"[XDR] YAML story {fn} skipped — invalid:\n{format_problems(problems)}")
                continue
            if problems:
                print(f"[XDR] YAML story {fn} loaded with warnings:\n{format_problems(problems)}")
            builders[data["id"]] = (lambda dd: (lambda: story_from_dict(dd)))(data)
            if verbose:
                print(f"[XDR] loaded YAML story {data['id']} from {fn}")
        except Exception as e:
            print(f"[XDR] YAML story {fn} skipped — {e}")
    return builders


# ── Advanced activity stories (activities.py) ────────────────────────────────
# These 25 steps are bespoke PowerShell payloads, not Atomic tests. Each is
# reversible: cleanup removes its files/keys/services, and the actions that must
# not linger (firewall, event channel, ACL, portproxy, wallpaper) are reverted
# inside the payload itself. Mirroring the Atomic stories, every run starts with a
# whoami orient step so the endpoint case has an identity anchor before the noisy
# behaviour begins.
#
# Session note: builtins run under wsmprovhost in session 0. Files, registry, WMI,
# DCOM, service and SMB telemetry behave normally; screen capture, the low-level
# keyboard hook and the wallpaper change may record no visible output there. The
# payload still makes the API call (that call is the telemetry) and the judge
# counts a blocked or empty-visual result as an attempt, not a failure.

def get_exec_lolbins_story() -> Story:
    """Six proxy-execution paths the agent should see as a chain: cmstp INF, rundll32
    ShellExec, wmic XSL, certutil decode-and-run, runtime C# compile, and cscript.
    Every spawned child is a marker write; every artifact is removed after."""
    return Story(
        id="xdr_exec_lolbins",
        name="XDR Execution: cmstp INF -> rundll32 ShellExec -> wmic XSL -> certutil -> csc -> cscript",
        tactics=["Discovery", "Execution", "Defense Evasion"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step("Execution - cmstp.exe silently installs a local INF whose "
                 "RunPreSetupCommands spawns cmd.exe.", _builtin("T1218.003", "cmstp_inf"),
                 cleanup=True),
            Step("Execution - rundll32 shell32.dll,ShellExec_RunDLL proxy-executes "
                 "cmd.exe (ShellExecute path).", _builtin("T1218.011", "rundll32_shellexec"),
                 cleanup=True),
            Step("Execution - wmic /format: loads a local XSL whose embedded JScript "
                 "spawns a child.", _builtin("T1220", "wmic_xsl"), cleanup=True),
            Step("Defense Evasion - certutil -decode rebuilds a base64 script on disk, "
                 "then the script is run.", _builtin("T1140", "certutil_decode"),
                 cleanup=True),
            Step("Defense Evasion - csc.exe compiles a C# program at runtime and runs "
                 "the produced binary.", _builtin("T1027.004", "csc_compile"), cleanup=True),
            Step("Execution - cscript //nologo runs a VBScript that spawns a child.",
                 _builtin("T1059.005", "cscript_vbs"), cleanup=True, post_delay=2.0),
        ],
    )


def get_cred_access_advanced_story() -> Story:
    """Three credential-access behaviours beyond LSASS/SAM: remote-thread injection
    into a benign process, Windows Credential Manager enumeration, and a low-level
    keyboard hook. Injection and the hook are self-contained and undone in-process;
    the enumeration is read-only."""
    return Story(
        id="xdr_cred_access",
        name="XDR Credential Access: remote-thread injection -> cmdkey/vaultcmd -> keyboard hook",
        tactics=["Discovery", "Credential Access", "Collection", "Defense Evasion"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step("Defense Evasion - Process Injection: OpenProcess + VirtualAllocEx + "
                 "WriteProcessMemory + CreateRemoteThread into notepad, then exit it.",
                 _builtin("T1055", "remote_thread_inject"), cleanup=True),
            Step("Credential Access - enumerate Windows Credential Manager with "
                 "cmdkey /list and vaultcmd /listcreds (read-only).",
                 _builtin("T1555.004", "cred_store_enum")),
            Step("Collection - Input Capture: install a WH_KEYBOARD_LL hook for 15 s, "
                 "then unhook.", _builtin("T1056.001", "keyboard_hook"),
                 cleanup=True, post_delay=2.0),
        ],
    )


def get_persist_vectors_story() -> Story:
    """Four autostart/trigger footholds that the existing sweep does not cover: IFEO
    debugger, the accessibility (sethc) backdoor, Active Setup, and a COM hijack via
    a scriptlet. Every key is removed in cleanup; an existing IFEO key keeps its
    other values."""
    return Story(
        id="xdr_persist_vectors",
        name="XDR Persistence: IFEO debugger -> sethc backdoor -> Active Setup -> COM hijack",
        tactics=["Discovery", "Persistence", "Defense Evasion"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step("Persistence - Event Triggered Execution: set an IFEO Debugger on "
                 "notepad.exe, then launch notepad so the hook fires.",
                 _builtin("T1546.012", "ifeo_debugger"), cleanup=True),
            Step("Persistence - Accessibility Features: set an IFEO Debugger on "
                 "sethc.exe (sticky keys) and launch it.",
                 _builtin("T1546.008", "accessibility_backdoor"), cleanup=True),
            Step("Persistence - Active Setup: register an Installed Components "
                 "StubPath under HKLM.", _builtin("T1547.014", "active_setup"),
                 cleanup=True),
            Step("Persistence - COM hijacking: point a fresh CLSID at scrobj.dll with "
                 "a scriptlet, then instantiate it.", _builtin("T1546.015", "com_hijack"),
                 cleanup=True, post_delay=2.0),
        ],
    )


def get_evasion_advanced_story() -> Story:
    """Six anti-forensic / impair-defenses behaviours the earlier evasion story did
    not cover: firewall off-and-on, an event channel disabled then re-enabled,
    Everyone:F ACLs granted then removed, timestomping, an alternate data stream,
    and clearing a mark-of-the-web. Each action is reverted or its artifact deleted."""
    return Story(
        id="xdr_evasion2",
        name="XDR Defense Evasion: firewall off -> channel disable -> Everyone:F -> timestomp -> ADS -> MOTW",
        tactics=["Discovery", "Defense Evasion"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step("Defense Evasion - Impair Defenses: disable all three firewall "
                 "profiles, then turn them back on.", _builtin("T1562.004", "firewall_disable")),
            Step("Defense Evasion - grant Everyone:(OI)(CI)F on a scratch directory via "
                 "icacls, then remove the ACE.", _builtin("T1222.001", "acl_everyone_full"),
                 cleanup=True),
            Step("Defense Evasion - Indicator Removal: backdate a dropped file's "
                 "timestamps to 2019.", _builtin("T1070.006", "timestomp"), cleanup=True),
            Step("Defense Evasion - Hide Artifacts: write a hidden NTFS alternate data "
                 "stream on a carrier file.", _builtin("T1564.004", "ads_hidden"),
                 cleanup=True),
            Step("Defense Evasion - Subvert Trust Controls: write a Zone.Identifier "
                 "mark-of-the-web, then remove it with Unblock-File.",
                 _builtin("T1553.005", "motw_remove"), cleanup=True),
            Step("Defense Evasion - Impair Defenses: disable the PowerShell/Operational "
                 "event channel, then re-enable it (last, so a failed re-enable cannot "
                 "blind later steps).", _builtin("T1562.002", "event_channel_disable"),
                 post_delay=2.0),
        ],
    )


def get_collect_impact_story() -> Story:
    """Six collection/impact behaviours: a GDI screen capture, an internal port scan,
    an SCF forced-authentication file, DCOM MMC20.Application child execution, a
    portproxy rule, and a wallpaper defacement. Capture/scan/DCOM leave a marker;
    the portproxy rule and wallpaper are reverted and every file is cleaned up."""
    return Story(
        id="xdr_collect_impact",
        name="XDR Collection & Impact: screen capture -> port scan -> SCF forced auth -> DCOM -> portproxy -> wallpaper",
        tactics=["Discovery", "Collection", "Credential Access", "Lateral Movement",
                 "Command and Control", "Impact"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step("Collection - Screen Capture: grab the desktop via GDI to a PNG.",
                 _builtin("T1113", "screen_capture"), cleanup=True),
            Step("Discovery - Network Service Discovery: connect-scan the /24 on "
                 "445/3389/5985.", _builtin("T1046", "port_scan"), post_delay=3.0),
            Step("Credential Access - Forced Authentication: drop a .scf whose icon "
                 "points at a UNC path and render it.",
                 _builtin("T1187", "forced_auth_scf"), cleanup=True),
            Step("Lateral Movement - Remote Services: instantiate MMC20.Application "
                 "and ExecuteShellCommand a child.", _builtin("T1021.003", "dcom_mmc20"),
                 cleanup=True),
            Step("Command and Control - Proxy: add and then remove a netsh portproxy "
                 "v4tov4 rule.", _builtin("T1090.001", "portproxy")),
            Step("Impact - Defacement: draw a defacement BMP, set it as wallpaper, "
                 "then restore the previous one.",
                 _builtin("T1491.001", "wallpaper_deface"), cleanup=True, post_delay=2.0),
        ],
    )


# ── Tranche 2: detection-class coverage ───────────────────────────────────────
# These stories target the detectors the tenant demonstrably runs but no earlier
# story reached: scheduled-task / privileged-group analytics, file reputation
# (EICAR), BITS, Mavinject / InstallUtil / RegAsm proxy execution, SilentProcessExit
# and masquerading. All endpoint-only; no network events to coalesce.

def get_exec_proxy2_story() -> Story:
    """Five more execution paths that batch 1 showed the tenant scores differently:
    plain WMI process creation, Mavinject injection, the two .NET developer utilities
    (InstallUtil / RegAsm), and a masquerading system-binary copy. Every artifact and
    registry key is removed after its step."""
    return Story(
        id="xdr_exec_proxy2",
        name="XDR Execution 2: wmic process create -> Mavinject -> InstallUtil -> RegAsm -> masquerade",
        tactics=["Discovery", "Execution", "Defense Evasion"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step("Execution - WMI: wmic process call create runs a batch child "
                 "(plain Win32_Process.Create, not the XSL output path).",
                 _builtin("T1047", "wmic_process_create"), cleanup=True),
            Step("Defense Evasion - Mavinject.exe injects version.dll into notepad "
                 "(/INJECTRUNNING), then the target is closed.",
                 _builtin("T1218.013", "mavinject_inject"), cleanup=True),
            Step("Defense Evasion - InstallUtil executes a RunInstaller class compiled "
                 "at run time with csc.", _builtin("T1218.004", "installutil_proxy"),
                 cleanup=True),
            Step("Defense Evasion - RegAsm registers a COM-visible assembly and invokes "
                 "its ComRegisterFunction.", _builtin("T1218.009", "regasm_proxy"),
                 cleanup=True),
            Step("Defense Evasion - copy cmd.exe to svchost.exe in a user-writable "
                 "directory and run it.", _builtin("T1036.005", "masquerade_copy"),
                 cleanup=True, post_delay=2.0),
        ],
    )


def get_persist_events_story() -> Story:
    """Four footholds the tenant's event analytics are known to score: a SYSTEM
    scheduled task, a local account promoted to Administrators, an IFEO
    SilentProcessExit monitor, and a BITS job with a notify command. The account, the
    task, the BITS job and every key/file are removed in cleanup."""
    return Story(
        id="xdr_persist_events",
        name="XDR Persistence 2: scheduled task -> local admin account -> SilentProcessExit -> BITS job",
        tactics=["Discovery", "Persistence", "Defense Evasion"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step("Persistence - Scheduled Task: create an onlogon task running as "
                 "SYSTEM with a batch action, then run it once.",
                 _builtin("T1053.005", "schtasks_persist"), cleanup=True),
            Step("Persistence - Create Account: net user /add a local account and add "
                 "it to Administrators.", _builtin("T1136.001", "local_account_add"),
                 cleanup=True,
                 # Identity half: a 4720 (local account created) and a 4732 (added to
                 # Administrators) on the box, named after the account the builtin made
                 # (outputs["user"]), gated on it actually creating / elevating it. These
                 # ride the WEC identity plane regardless of the network-vendor selection.
                 network=[
                     NetworkEvent("Windows Event Log", "LOCAL_ACCOUNT_CREATED", only_if_output="created"),
                     NetworkEvent("Windows Event Log", "PRIV_GROUP_ADD", only_if_output="admin_added"),
                 ]),
            Step("Persistence - Event Triggered Execution: IFEO SilentProcessExit with "
                 "MonitorProcess plus GlobalFlag 0x200 on notepad.",
                 _builtin("T1546.012", "silent_process_exit"), cleanup=True),
            Step("Persistence - BITS Job: create a transfer job with a notify command "
                 "line, then cancel it.", _builtin("T1197", "bits_job"),
                 cleanup=True, post_delay=2.0),
        ],
    )


def get_file_evasion_story() -> Story:
    """Audit-policy tamper, recovery inhibition, packet capture, a certutil download
    and a file-reputation probe. auditpol and bcdedit revert inside the payload; the
    EICAR carrier is deliberately left on disk (like the WildFire test PE) so the
    agent can finish its analysis -- the next run replaces it."""
    return Story(
        id="xdr_file_evasion",
        name="XDR File & Evasion: auditpol -> bcdedit -> pktmon -> certutil download -> EICAR",
        tactics=["Discovery", "Defense Evasion", "Credential Access",
                 "Command and Control", "Execution"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step("Defense Evasion - Impair Defenses: disable Logon auditing, then "
                 "restore success+failure.", _builtin("T1562.002", "auditpol_disable")),
            Step("Impact - Inhibit System Recovery: bcdedit disables recovery, then "
                 "re-enables it.", _builtin("T1490", "bcdedit_recovery")),
            Step("Credential Access - Network Sniffing: pktmon captures TCP/445 for 6 s.",
                 _builtin("T1040", "pktmon_capture"), cleanup=True),
            Step("Command and Control - Ingress Tool Transfer: certutil -urlcache -f "
                 "downloads a file.", _builtin("T1105", "certutil_urlcache"),
                 cleanup=True),
            Step("Execution - File reputation: write the inert EICAR test string and "
                 "leave it for the agent's local analysis.", _builtin("T1204.002", "eicar_drop"),
                 post_delay=5.0),
        ],
    )


def get_staged_tools_story() -> Story:
    """Five staged hacktools: PsExec over the local admin share, nmap, a password-
    protected 7z archive of collected host data, a plink SSH attempt and winPEAS.
    Requires the Kickstarter to have staged the tools in C:\\ProgramData\\LogSim --
    a missing tool fails its step with an explicit 'not staged' message instead of
    quietly scoring as a detector miss."""
    return Story(
        id="xdr_staged_tools",
        name="XDR Staged Tools: PsExec -> nmap -> 7z archive -> plink SSH -> winPEAS",
        tactics=["Discovery", "Execution", "Lateral Movement", "Collection"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step("Execution - Service Execution: PsExec64 runs a child as SYSTEM over "
                 "the local admin share.", _builtin("T1569.002", "psexec_local"),
                 cleanup=True),
            Step("Discovery - Network Service Discovery: staged nmap scans localhost.",
                 _builtin("T1046", "nmap_scan"), cleanup=True, post_delay=3.0),
            Step("Collection - Archive Collected Data: 7zr packs host data into a "
                 "password-protected archive.", _builtin("T1560.001", "archive_collected"),
                 cleanup=True),
            Step("Lateral Movement - Remote Services: plink attempts a batch SSH login "
                 "to localhost.", _builtin("T1021.004", "plink_auth")),
            Step("Discovery - System Information Discovery: staged winPEAS runs its "
                 "systeminfo checks.", _builtin("T1082", "winpeas_recon"),
                 expected_alerts=["Rare binary connected to a rare external host",
                                  "Hacktool", "winPEAS", "winPEASx64",
                                  "Local Analysis Malware", "Malware"],
                 cleanup=True, post_delay=2.0),
        ],
    )


# ── Tranche 4: credential access / indirect execution ─────────────────────────

def get_cred_proxy_story() -> Story:
    """The tenant's Credential Gathering and signed-binary-proxy analytics that no
    earlier story reached: a reg.exe hive save (the existing sam_hive_dump builtin),
    an esentutl /y /vss database copy (the NTDS-dump code path, exercised on a scratch
    file because this box is not a DC), an msdt diagnostic launch, and the two indirect
    command executors pcalua and forfiles. Every artifact is removed in cleanup."""
    return Story(
        id="xdr_cred_proxy",
        name="XDR Credential & Proxy: reg save hives -> esentutl /vss -> msdt -> pcalua/forfiles",
        tactics=["Discovery", "Credential Access", "Defense Evasion"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step("Credential Access - OS Credential Dumping: reg.exe saves the SAM, "
                 "SYSTEM and SECURITY hives, then deletes them.",
                 _builtin("T1003.002", "sam_hive_dump"), cleanup=True),
            Step("Credential Access - OS Credential Dumping: esentutl /y /vss copies the "
                 "live SAM hive through VSS (the ntds.dit path).",
                 _builtin("T1003.003", "esentutl_copy"), cleanup=True),
            Step("Defense Evasion - System Binary Proxy Execution: msdt.exe runs a "
                 "diagnostic package.", _builtin("T1218", "msdt_diag"),
                 cleanup=True, post_delay=2.0),
            Step("Defense Evasion - Indirect Command Execution: pcalua.exe -a and "
                 "forfiles /c each run a cmd child.",
                 _builtin("T1202", "pcalua_forfiles"), cleanup=True, post_delay=2.0),
        ],
    )


# ── Tranche 5: service execution / signed-binary proxy / logon persistence ─────

def get_service_proxy_story() -> Story:
    """Four detector classes the earlier stories did not reach: an sc.exe service
    that is created, started and deleted; odbcconf's REGSVR action (the last
    practical signed-binary proxy sub-technique); an msiexec install from an HTTP
    URL; and Winlogon Shell/Userinit persistence that self-reverts within seconds.
    The service and the registry values are removed in cleanup, and the Winlogon
    values are restored twice (immediately and again in cleanup)."""
    return Story(
        id="xdr_service_proxy",
        name="XDR Service & Proxy: sc service execution -> odbcconf REGSVR -> msiexec URL -> Winlogon",
        tactics=["Discovery", "Persistence", "Defense Evasion"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step("Persistence - Create or Modify System Process: sc.exe creates a "
                 "LocalSystem service that runs a batch child, starts it, then stops "
                 "and deletes it.", _builtin("T1543.003", "sc_service_exec"),
                 cleanup=True, post_delay=2.0),
            Step("Defense Evasion - System Binary Proxy Execution: odbcconf /a "
                 "{REGSVR ...} invokes DllRegisterServer through a signed Microsoft "
                 "binary.", _builtin("T1218.008", "odbcconf_regsvr"),
                 cleanup=True),
            Step("Defense Evasion - System Binary Proxy Execution: msiexec installs "
                 "from an HTTP URL (attempt is the telemetry).",
                 _builtin("T1218.007", "msiexec_web"), cleanup=True, post_delay=3.0),
            Step("Persistence - Boot or Logon Autostart: Winlogon Shell/Userinit point "
                 "at a marker command, then are restored from a saved copy.",
                 _builtin("T1547.004", "winlogon_shell"), cleanup=True, post_delay=2.0),
        ],
    )


# ── Tranche 6: LSASS via comsvcs / AMSI bypass ────────────────────────────────

def get_comsvcs_lsass_story() -> Story:
    """The `rundll32 comsvcs.dll,MiniDump` LSASS path as a builtin, with no Atomic
    dependency. The dump is deleted immediately and again in cleanup."""
    return Story(
        id="xdr_comsvcs_lsass",
        name="XDR Credential Access: comsvcs MiniDump (LSASS)",
        tactics=["Discovery", "Credential Access"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step("Credential Access - OS Credential Dumping: rundll32 comsvcs.dll,"
                 "MiniDump dumps LSASS memory, then deletes the dump.",
                 _builtin("T1003.001", "comsvcs_minidump"), cleanup=True, post_delay=3.0),
        ],
    )


def get_amsi_bypass_story() -> Story:
    """AMSI tamper from a detached SYSTEM task: the agent terminates the patch
    process, but Task Scheduler keeps it outside the WinRM tree so the run still
    reports whether the child started (blocked counts as the detection)."""
    return Story(
        id="xdr_amsi_bypass",
        name="XDR Defense Evasion: AMSI Bypass (detached task)",
        tactics=["Discovery", "Defense Evasion"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step("Defense Evasion - Impair Defenses: patch AmsiUtils.amsiInitFailed "
                 "from a scheduled task outside the WinRM process tree.",
                 _builtin("T1562.001", "amsi_bypass"), cleanup=True, post_delay=2.0),
        ],
    )


def get_lolbin_highint_story() -> Story:
    """Privilege Escalation — "LOLBIN process executed with a high integrity level"
    (T1548, XDR Agent, Low). Reproduces the elevated "Run as administrator" PowerShell
    the tenant flagged (powershell.exe at High integrity via a broker), done benignly:
    a one-shot SYSTEM/HIGHEST scheduled task launches powershell.exe directly with a
    unique, harmless command line (writes one marker), so the agent sees a LOLBIN at
    system integrity with an uncommon command line. Task, script and marker are all
    removed afterwards. Endpoint-only. wip_ payload until a live run confirms the alert."""
    return Story(
        id="xdr_lolbin_highint",
        name="XDR Privilege Escalation: high-integrity LOLBIN (elevated PowerShell)",
        tactics=["Discovery", "Privilege Escalation"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery — System Owner/User (whoami).", _wa("T1033")),
            Step("Privilege Escalation — Abuse Elevation Control Mechanism: a SYSTEM "
                 "scheduled task launches powershell.exe at high integrity with an "
                 "uncommon (benign) command line; task and artifacts removed after.",
                 _builtin("T1548", "lolbin_elevated_powershell"),
                 cleanup=True, post_delay=3.0),
        ],
    )


def get_lolbin_highint_svc_story() -> Story:
    """services.exe-parent variant of the high-integrity LOLBIN (T1548). A LocalSystem
    service whose image is powershell.exe itself, so the service control manager
    (services.exe) launches powershell.exe at SYSTEM integrity with an uncommon,
    benign command line. Same detection family the sc_service_exec sibling already
    confirmed; service and artifacts removed after. Endpoint-only. wip_ until validated."""
    return Story(
        id="xdr_lolbin_highint_svc",
        name="XDR Privilege Escalation: high-integrity LOLBIN via services.exe (PowerShell)",
        tactics=["Discovery", "Privilege Escalation"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery — System Owner/User (whoami).", _wa("T1033")),
            Step("Privilege Escalation — Abuse Elevation Control Mechanism: a LocalSystem "
                 "service runs powershell.exe (parent services.exe) at system integrity "
                 "with an uncommon benign command line; service removed after.",
                 _builtin("T1548", "lolbin_svc_powershell"),
                 cleanup=True, post_delay=3.0),
        ],
    )


def get_same_root_chain_story() -> Story:
    """Same-root multi-step chain: masquerading copy -> certutil decode -> runtime C#
    compile. Unlike the earlier multi-step stories (whose steps each get their own
    fresh powershell.exe), all three actions here are composed into ONE root
    powershell.exe script and executed in sequence, so every spawned child process
    shares one causal root in Cortex XDR. Each action is benign/local (a marker
    write), prints its own result (marker_created / compiled), and is cleaned up
    after the chain."""
    return Story(
        id="xdr_same_root_chain",
        name="XDR Same-Root Chain: masquerade -> certutil decode -> csc compile (one PowerShell root)",
        tactics=["Discovery", "Defense Evasion"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step(
                "Defense Evasion - same-root chain: one powershell.exe root runs a "
                "masqueraded cmd.exe copy, certutil decode-and-run, and a runtime C# "
                "compile; all artifacts cleaned up after.",
                chain=[
                    chain_action(
                        "T1036.005", "masquerade_copy",
                        "Masquerading: copy cmd.exe to svchost.exe and run it.",
                        cleanup=True),
                    chain_action(
                        "T1140", "certutil_decode",
                        "Deobfuscate: certutil decodes a staged batch script, then runs it.",
                        cleanup=True),
                    chain_action(
                        "T1027.004", "csc_compile",
                        "Compile After Delivery: csc compiles a C# marker writer and runs it.",
                        cleanup=True),
                ],
                cleanup=True, post_delay=3.0),
        ],
    )


# ── Registry ──────────────────────────────────────────────────────────────────

def get_persistence_chain_story() -> Story:
    """Same-root persistence and trust chain: Registry Run key -> PowerShell profile
    -> Netsh helper DLL -> self-signed Root CA. All four actions are builtin payloads
    composed into ONE root powershell.exe, each benign/local, each reporting explicit
    outcome fields, and each reverted by its own cleanup (the profile is restored and
    the certificate/helper/keys are removed)."""
    return Story(
        id="xdr_persistence_chain",
        name="XDR Persistence Chain: Run key -> PowerShell profile -> Netsh helper -> Root CA (one root)",
        tactics=["Discovery", "Persistence", "Defense Evasion"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step(
                "Persistence - same-root chain: one powershell.exe root writes an HKCU "
                "Run value, appends the CurrentUserAllHosts PowerShell profile and "
                "triggers a child powershell.exe, registers a benign netsh helper DLL "
                "and invokes netsh, then installs and validates a self-signed Root CA; "
                "all artifacts are removed/reverted in cleanup.",
                chain=[
                    chain_action(
                        "T1547.001", "registry_run_key",
                        "Registry Run key pointing at a benign marker command.", cleanup=True),
                    chain_action(
                        "T1546.013", "powershell_profile_persist",
                        "PowerShell profile append triggered by a child powershell.exe; "
                        "profile restored.", cleanup=True),
                    chain_action(
                        "T1546.007", "netsh_helper_dll",
                        "Benign helper DLL registered via netsh add helper, then netsh "
                        "invoked to load helpers.", cleanup=True),
                    chain_action(
                        "T1553.004", "root_ca_install",
                        "Self-signed Root CA installed and chain-validated.", cleanup=True),
                ],
                cleanup=True, post_delay=3.0),
        ],
    )


def get_handoff_exec_chain_story() -> Story:
    """Stateful hand-off + repeat isolation in one same-root chain: action 1 uses
    certutil -urlcache -f against a local loopback HTTP server (no external URL)
    to write a benign .cmd and reports its exact path + SHA-256; action 2 reads
    both through `{"from": 1, "output": ...}` hand-off refs, verifies the hash,
    and executes that exact downloaded file. Actions 3 and 4 repeat the SAME two
    payloads with their own per-action tags (distinct artifact paths), proving
    repeated payloads no longer overwrite each other. All artifacts/markers are
    removed in cleanup and action 2/4 consume resolved paths there too."""
    return Story(
        id="xdr_chain_handoff_exec",
        name="XDR Same-Root Handoff: loopback certutil download -> hash-verified execution (x2)",
        tactics=["Discovery", "Defense Evasion", "Command and Control", "Execution"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step(
                "Command and Control / Execution - same-root chain: certutil "
                "downloads a benign .cmd from a loopback HTTP server and hands its "
                "path+sha256 to staged_exec, which verifies and runs that exact "
                "file; the same download->execute pair repeats with per-action tags "
                "so artifacts stay isolated. Everything is cleaned up after.",
                chain=[
                    chain_action(
                        "T1105", "certutil_urlcache",
                        "certutil -urlcache -f downloads the loopback payload.",
                        cleanup=True),
                    chain_action(
                        "T1204.002", "staged_exec",
                        "Verify the handed-off file's sha256 and execute it.",
                        params={"path": {"from": 1, "output": "path"},
                                "sha256": {"from": 1, "output": "sha256"},
                                "marker": {"from": 1, "output": "marker"}},
                        cleanup=True),
                    chain_action(
                        "T1105", "certutil_urlcache",
                        "Repeat the same payload with a distinct per-action tag.",
                        cleanup=True),
                    chain_action(
                        "T1204.002", "staged_exec",
                        "Execute the second downloaded file from action 3's outputs.",
                        params={"path": {"from": 3, "output": "path"},
                                "sha256": {"from": 3, "output": "sha256"},
                                "marker": {"from": 3, "output": "marker"}},
                        cleanup=True),
                ],
                cleanup=True, post_delay=3.0),
        ],
    )


def get_overlap_tamper_chain_story() -> Story:
    """Concurrent telemetry + sustained tamper window in one same-root chain:
    firewall_disable applies first and HOLDS its change until chain cleanup;
    pktmon_capture starts as a background same-process runspace action so its 6 s
    capture overlaps forced_auth_scf and the two further tamper actions; the
    event-channel and audit-policy changes also remain in effect until cleanup,
    which restores each target's captured original state. The background action
    is joined (with a timeout guard) before the chain emits its results."""
    return Story(
        id="xdr_chain_overlap_tamper",
        name="XDR Same-Root Overlap + Tamper Window: firewall -> concurrent pktmon/forced-auth -> channel/audit hold",
        tactics=["Discovery", "Defense Evasion", "Credential Access"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step(
                "Defense Evasion / Credential Access - same-root chain: disable the "
                "firewall profiles (held until cleanup), start a background 6 s "
                "pktmon capture that overlaps forced_auth_scf and the event-channel/"
                "audit-policy holds, then restore every captured original state in "
                "cleanup and join the background capture.",
                chain=[
                    chain_action(
                        "T1562.004", "firewall_disable",
                        "Disable firewall profiles; original profile states held "
                        "until chain cleanup.", cleanup=True),
                    chain_action(
                        "T1040", "pktmon_capture",
                        "Background packet capture (6 s) overlapping later actions.",
                        cleanup=True, background=True),
                    chain_action(
                        "T1187", "forced_auth_scf",
                        "Forced-authentication .scf processed while capture runs.",
                        cleanup=True),
                    chain_action(
                        "T1562.002", "event_channel_disable",
                        "Disable PowerShell/Operational channel; original state held "
                        "until cleanup.", cleanup=True),
                    chain_action(
                        "T1562.002", "auditpol_disable",
                        "Disable Logon auditing; original policy held until cleanup.",
                        cleanup=True),
                ],
                cleanup=True, post_delay=3.0),
        ],
    )


def get_kerberos_ad_story() -> Story:
    """Kerberos/Active Directory attack chain in ONE same-root PowerShell chain:
    staged SharpHound domain collection, nltest domain-trust + DC discovery, net group
    domain-group enumeration, staged Rubeus kerberoast/asreproast/klist, staged
    Mimikatz DCSync attempt, Whisker read-only shadow-credential enumeration, and
    staged Certify ADCS template discovery. Every tool runs read-only (or inspects
    output in memory only), records an explicit domain-joined flag and fails
    gracefully off a domain; staged tools report `missing` (judge False) when the
    Kickstarter did not stage them. SharpHound output is removed in cleanup."""
    return Story(
        id="xdr_kerberos_ad",
        name="XDR Kerberos/AD Chain: SharpHound/trust/group recon -> Kerberoast/AS-REP/ticket -> DCSync/shadow/ADCS",
        tactics=["Discovery", "Credential Access", "Lateral Movement", "Persistence"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step(
                "Credential Access / Discovery - same-root Active Directory chain: one "
                "powershell.exe root runs SharpHound Default collection, nltest trust/"
                "DC discovery, net group domain-group enumeration, Rubeus kerberoast/"
                "asreproast/klist, Mimikatz DCSync attempt, Whisker shadow-credential "
                "enumeration (read-only), and Certify ADCS template discovery; all "
                "artifacts cleaned up after.",
                chain=[
                    chain_action(
                        "T1087.002", "sharphound_recon",
                        "Staged SharpHound Default domain collection into a per-tag "
                        "dir (removed in cleanup).", cleanup=True),
                    chain_action(
                        "T1482", "domain_trust_recon",
                        "nltest domain trust and DC list discovery.", cleanup=True),
                    chain_action(
                        "T1069.002", "domain_group_enum",
                        "net group domain-group enumeration (read-only).", cleanup=True),
                    chain_action(
                        "T1558.003", "rubeus_kerberoast",
                        "Staged Rubeus kerberoast requests TGS hashes (memory only).",
                        cleanup=True),
                    chain_action(
                        "T1558.004", "rubeus_asreproast",
                        "Staged Rubeus asreproast attempts AS-REP roasting (memory only).",
                        cleanup=True),
                    chain_action(
                        "T1550.003", "rubeus_ticket",
                        "Staged Rubeus klist enumerates cached Kerberos tickets.",
                        cleanup=True),
                    chain_action(
                        "T1003.006", "mimikatz_dcsync",
                        "Staged Mimikatz DCSync attempt against krbtgt (memory only).",
                        cleanup=True),
                    chain_action(
                        "T1098", "whisker_shadow_cred",
                        "Staged Whisker lists msDS-KeyCredentialLink for this computer "
                        "(read-only shadow-credentials reconnaissance).", cleanup=True),
                    chain_action(
                        "T1649", "certify_adcs",
                        "Staged Certify enumerates vulnerable ADCS certificate "
                        "templates (read-only).", cleanup=True),
                ],
                cleanup=True, post_delay=3.0),
        ],
    )


def get_uac_fodhelper_story() -> Story:
    """Standalone Fodhelper UAC bypass with a benign marker child. Writes the HKCU
    ms-settings Shell\\Open\\command default + DelegateExecute, launches fodhelper.exe
    so the auto-elevating binary runs the command, then removes the keys and marker
    in cleanup."""
    return Story(
        id="xdr_uac_fodhelper",
        name="XDR Privilege Escalation: Fodhelper UAC bypass -> benign marker child",
        tactics=["Discovery", "Privilege Escalation"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step("Privilege Escalation - Abuse Elevation Control Mechanism: HKCU "
                 "ms-settings Shell\\Open\\command hijack; fodhelper.exe launches the "
                 "benign marker child; keys and marker removed after.",
                 _builtin("T1548.002", "fodhelper_uac_bypass"),
                 cleanup=True, post_delay=3.0),
        ],
    )


def get_privesc_toolkit_story() -> Story:
    """Privilege-escalation toolkit in ONE same-root PowerShell chain: alternative
    auto-elevating UAC bypasses (computerdefaults, sdclt /K, SilentCleanup, and the
    existing cmstp INF), staged PrintSpoofer/GodPotato token-impersonation attempts
    (report a caveat unless running in a service-context token; `missing` if not
    staged), a read-only service-registry ACL scan, and a temporary unquoted
    service-path create/start/delete test. All registry edits and artifacts are
    restored immediately and again in cleanup."""
    return Story(
        id="xdr_privesc_toolkit",
        name="XDR Privilege Escalation Toolkit: UAC variants -> token impersonation -> unquoted service path",
        tactics=["Discovery", "Privilege Escalation", "Persistence"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step(
                "Privilege Escalation - same-root escalation toolkit: one powershell.exe "
                "root runs computerdefaults/sdclt/SilentCleanup/cmstp UAC bypass variants, "
                "staged PrintSpoofer and GodPotato token-impersonation attempts, a "
                "read-only service-registry ACL scan, and an unquoted service-path "
                "create/start/delete test; every registry change and artifact is "
                "restored/removed in cleanup.",
                chain=[
                    chain_action(
                        "T1548.002", "uac_computerdefaults",
                        "HKCU ms-settings command hijack launched via computerdefaults.exe; "
                        "key removed immediately and in cleanup.", cleanup=True),
                    chain_action(
                        "T1548.002", "uac_sdclt",
                        "HKCU Folder shell open command hijack launched via sdclt.exe /K; "
                        "key removed immediately and in cleanup.", cleanup=True),
                    chain_action(
                        "T1548.002", "uac_silentcleanup",
                        "HKCU Environment windir override with the SilentCleanup scheduled "
                        "task; original windir restored immediately and in cleanup.",
                        cleanup=True),
                    chain_action(
                        "T1218.003", "cmstp_inf",
                        "cmstp silent INF install whose RunPreSetupCommands spawns cmd "
                        "(UAC auto-elevation variant); INF/marker removed in cleanup.",
                        cleanup=True),
                    chain_action(
                        "T1134.001", "printspoofer_token",
                        "Staged PrintSpoofer attempts token impersonation; reports a "
                        "service-context caveat when not privileged.", cleanup=True),
                    chain_action(
                        "T1068", "godpotato_token",
                        "Staged GodPotato attempts token impersonation; reports a "
                        "service-context caveat when not privileged.", cleanup=True),
                    chain_action(
                        "T1574.011", "service_registry_perms",
                        "Read-only scan of service registry key ACLs for non-privileged "
                        "write rights.", cleanup=True),
                    chain_action(
                        "T1574.009", "unquoted_service_path",
                        "Scan existing unquoted service ImagePaths, then create/start/delete "
                        "a temporary unquoted service with a spaced ImagePath.",
                        cleanup=True),
                ],
                cleanup=True, post_delay=3.0),
        ],
    )


def get_dpapi_harvest_story() -> Story:
    """DPAPI + browser credential harvest in ONE same-root PowerShell chain: staged
    ProcDump grabs LSASS memory (dump deleted at once), staged SharpDPAPI runs its
    machine triage, staged SharpChrome extracts browser logins (both summarize output
    in memory only), then cmdkey/vaultcmd enumerate the credential stores, staged 7zr
    packages benign host data into an encrypted archive (paired with a synthetic
    exfil DNS tunnel + egress), and cleanup removes the archive/scratch files. The
    three staged tools report `missing` if the Kickstarter did not stage them."""
    exfil_domain = "browser-creds-drop.net"
    return Story(
        id="xdr_dpapi_harvest",
        name="XDR DPAPI/Browser Harvest: LSASS -> SharpDPAPI -> SharpChrome -> vault enum -> 7z -> exfil",
        tactics=["Discovery", "Credential Access", "Collection", "Exfiltration"],
        anchor_dhcp=True, anchor_logon=True,
        steps=[
            Step("Discovery - System Owner/User (whoami).", _wa("T1033")),
            Step(
                "Credential Access - same-root DPAPI/browser harvest chain: one "
                "powershell.exe root dumps LSASS via staged ProcDump, runs staged "
                "SharpDPAPI machinetriage and SharpChrome logins (output summarized in "
                "memory), enumerates cmdkey/vaultcmd stores, packages a benign host "
                "snapshot with staged 7zr, and pairs the archive with a synthetic exfil "
                "DNS tunnel/egress; all artifacts cleaned up after.",
                chain=[
                    chain_action(
                        "T1003.001", "procdump_lsass",
                        "Staged ProcDump dumps LSASS memory; the dump is deleted at once.",
                        cleanup=True),
                    chain_action(
                        "T1555.004", "sharpdpapi",
                        "Staged SharpDPAPI machinetriage harvests DPAPI machine "
                        "masterkeys/credentials (output inspected in memory only).",
                        cleanup=True),
                    chain_action(
                        "T1555.003", "sharpchrome",
                        "Staged SharpChrome logins extracts browser login data "
                        "(output inspected in memory only).", cleanup=True),
                    chain_action(
                        "T1555.004", "cred_store_enum",
                        "cmdkey /list and vaultcmd /listcreds enumerate credential "
                        "stores (read-only).", cleanup=True),
                    chain_action(
                        "T1560.001", "archive_collected",
                        "Staged 7zr packages a benign host snapshot into a "
                        "password-protected archive; paired with synthetic exfil.",
                        network=[
                            NetworkEvent("Zscaler Web Gateway", "data_exfil",
                                         context={"domain": exfil_domain}, external=True),
                            NetworkEvent("Infoblox NIOS", "DNS_TUNNEL"),
                            *_fw_egress(exfil_domain),
                        ],
                        cleanup=True),
                ],
                cleanup=True, post_delay=3.0),
        ],
    )


_STORY_BUILDERS = {
    "xdr_quick":       get_quick_story,
    "xdr_recon":       get_recon_story,
    "xdr_reference":   get_reference_story,
    "xdr_intrusion":   get_intrusion_story,
    "xdr_lateral":     get_lateral_story,
    "xdr_persistence": get_persistence_story,
    "xdr_fullchain":   get_fullchain_story,
    "xdr_wildfire":    get_wildfire_story,
    "xdr_shadow_delete": get_shadow_delete_story,
    "xdr_procdump":      get_procdump_story,
    "xdr_squiblydoo":    get_squiblydoo_story,
    "xdr_cradle":        get_cradle_story,
    "xdr_encoded":       get_encoded_story,
    "xdr_tamper":        get_tamper_story,
    "xdr_ransomware":         get_ransomware_story,
    "xdr_cred_theft":         get_cred_theft_story,
    "xdr_evasion":            get_evasion_story,
    "xdr_persistence_sweep":  get_persistence_sweep_story,
    "xdr_privesc":            get_privesc_story,
    "xdr_lolbin":             get_lolbin_story,
    "xdr_exec_lolbins":       get_exec_lolbins_story,
    "xdr_cred_access":        get_cred_access_advanced_story,
    "xdr_persist_vectors":    get_persist_vectors_story,
    "xdr_evasion2":           get_evasion_advanced_story,
    "xdr_collect_impact":     get_collect_impact_story,
    "xdr_exec_proxy2":        get_exec_proxy2_story,
    "xdr_persist_events":     get_persist_events_story,
    "xdr_file_evasion":       get_file_evasion_story,
    "xdr_staged_tools":       get_staged_tools_story,
    "xdr_cred_proxy":         get_cred_proxy_story,
    "xdr_service_proxy":      get_service_proxy_story,
    "xdr_comsvcs_lsass":      get_comsvcs_lsass_story,
    "xdr_amsi_bypass":        get_amsi_bypass_story,
    "xdr_same_root_chain":    get_same_root_chain_story,
    "xdr_persistence_chain":  get_persistence_chain_story,
    "xdr_chain_handoff_exec": get_handoff_exec_chain_story,
    "xdr_chain_overlap_tamper": get_overlap_tamper_chain_story,
    "xdr_uac_fodhelper":      get_uac_fodhelper_story,
    "xdr_dpapi_harvest":      get_dpapi_harvest_story,
    "xdr_kerberos_ad":        get_kerberos_ad_story,
    "xdr_privesc_toolkit":    get_privesc_toolkit_story,
    "xdr_lolbin_highint":         get_lolbin_highint_story,
    "xdr_lolbin_highint_svc":     get_lolbin_highint_svc_story,
}
# YAML stories add to / override the built-ins (user-authored canon lives in files).
_STORY_BUILDERS.update(load_yaml_stories())


def list_stories() -> list:
    """[{id, name, steps, techniques, tactics, expectations, problems}] for the console
    picker. `expectations` counts DETECTIONS (endpoint + derived network), not needles;
    `problems` is validate_story()'s list (warnings only -- errored stories never load)."""
    from .scorecard import collect_expectations   # lazy: scorecard reads module maps
    from .validate import validate_story
    out = []
    for sid, build in _STORY_BUILDERS.items():
        s = _annotate(build())
        out.append({
            "problems": validate_story(s),
            "id": s.id,
            "name": s.name,
            "steps": len(s.steps),
            "techniques": [t.get("id") for st in s.steps
                           for t in step_technique_specs(st) if t.get("id")],
            "tactics": list(s.tactics),
            # with the default vendor set (PAN NGFW only)
            "expectations": len(collect_expectations(s, vendors=list(DEFAULT_NETWORK_VENDORS))),
            "network_vendors": sorted({ne.module for st in s.steps
                                       for ne in step_network_events(st)}),
        })
    return out


def mitre_coverage() -> dict:
    """ATT&CK coverage map across all registered stories (Tier-1 #2): which tactics
    and techniques the suite exercises, and which stories cover each technique.
    Feeds a coverage heatmap in the console / an at-a-glance 'what do we cover?'."""
    tactics = {}            # tactic -> {technique_id -> {"technique","stories":[...]}}
    for sid, build in _STORY_BUILDERS.items():
        s = _annotate(build())
        for st in s.steps:
            units = st.chain if is_chain_step(st) else [st]
            for unit in units:
                m = unit.mitre or {}
                tac = m.get("tactic") or "Unmapped"
                tid = m.get("technique_id") or (unit.technique or {}).get("id")
                bucket = tactics.setdefault(tac, {})
                row = bucket.setdefault(tid, {"technique": m.get("technique"), "stories": []})
                if s.id not in row["stories"]:
                    row["stories"].append(s.id)
    # Flatten to a stable, display-friendly structure.
    out = []
    for tac in sorted(tactics):
        techs = [{"technique_id": tid, "technique": v["technique"], "stories": v["stories"]}
                 for tid, v in sorted(tactics[tac].items(), key=lambda kv: kv[0] or "")]
        out.append({"tactic": tac, "techniques": techs})
    totals = {"tactics": len(tactics),
              "techniques": len({tid for b in tactics.values() for tid in b})}
    return {"totals": totals, "by_tactic": out}


def override_domain(story: Story, new_domain: str) -> Story:
    """Per-run option: rewrite a story's C2/exfil domain in place. Replaces each step
    param `domain`, the same domain where it is embedded in that step's input_args (so
    the REAL endpoint technique hits the overridden host too), and any NetworkEvent
    context `domain`. Returns the same (freshly built) Story for chaining. No-op when
    `new_domain` is falsy or the story declares no domain."""
    if not new_domain:
        return story
    for step in story.steps:
        for unit in _domain_units(step):
            old = unit.params.get("domain")
            if old:
                unit.params["domain"] = new_domain
            ia = unit.params.get("input_args")
            if isinstance(ia, dict) and old:
                for k, v in list(ia.items()):
                    if isinstance(v, str) and old in v:
                        ia[k] = v.replace(old, new_domain)
            for ne in unit.network:
                if ne.context.get("domain"):
                    ne.context = {**ne.context, "domain": new_domain}
    return story


def story_domains(story: Story) -> list:
    """Every distinct C2/exfil domain the story uses (step/action params + network)."""
    out = []
    for step in story.steps:
        for unit in _domain_units(step):
            for d in ([unit.params.get("domain")]
                      + [ne.context.get("domain") for ne in unit.network]):
                if d and d not in out:
                    out.append(d)
    return out


def fresh_domain(domain: str, token: str) -> str:
    """'update-check-svc.net' + 'k3f9' -> 'update-check-svc-k3f9.net'."""
    name, dot, tld = domain.rpartition(".")
    return f"{name}-{token}.{tld}" if dot else f"{domain}-{token}"


def freshen_domains(story: Story, token: str) -> dict:
    """Per-run option (default ON): give every story domain a run-unique tag, in place.

    Why: the shipped C2 correlation rules suppress repeats for 1 hour keyed on
    source IP + domain, and every run fires from the same box IP. Two runs of a
    story within the hour (2026-11-18: persistence at 18:42 and 19:15) left Check
    Point, Fortinet and Infoblox silent on the second -- suppressed, not missed. A
    fresh domain per run keeps each run independently detectable. Distinct domains
    stay distinct (each gets the same tag). Rewrites step params, input_args
    strings (so the real technique hits the same host) and network contexts.
    Returns {old: new}."""
    mapping = {d: fresh_domain(d, token) for d in story_domains(story)}
    for step in story.steps:
        for unit in _domain_units(step):
            d = unit.params.get("domain")
            if d in mapping:
                unit.params["domain"] = mapping[d]
            for holder in (unit.params.get("input_args"),
                           (unit.technique or {}).get("input_args")):
                if isinstance(holder, dict):
                    for k, v in list(holder.items()):
                        if isinstance(v, str):
                            for old, new in mapping.items():
                                v = v.replace(old, new)
                            holder[k] = v
            for ne in unit.network:
                if ne.context.get("domain") in mapping:
                    ne.context = {**ne.context,
                                  "domain": mapping[ne.context["domain"]]}
    return mapping


def all_technique_ids() -> list:
    """Every distinct ATOMIC technique id across all stories — used by the Kickstarter
    to install exactly the prereqs any story might need. Builtin payload steps
    (payloads.py) are skipped: they need no Atomic prereqs, and asking Atomic for
    their technique's prereqs would stage unrelated test files."""
    ids = []
    for build in _STORY_BUILDERS.values():
        for st in build().steps:
            for t in step_technique_specs(st):
                if t.get("executor") == "builtin":
                    continue
                tid = t.get("id")
                if tid and tid not in ids:
                    ids.append(tid)
    return ids


def all_atomic_tests() -> list:
    """Every distinct Atomic (technique id, test numbers) the stories actually fire:
    [{"id": "T1105", "test_numbers": "13"}, ...], one row per technique with its test
    numbers unioned across stories. The Kickstarter resolves prereqs with these EXACT
    test numbers (`-GetPrereqs -TestNumbers ...`) instead of per-technique, so Atomic
    only stages what the pinned tests need -- it never tries to satisfy unrelated
    tests' prereqs (e.g. cloud tests that pull the retired AzureAD module and then
    report 'failed to meet prerequisites'). Builtin steps are skipped."""
    by_id = {}            # id -> list of test-number tokens, in first-seen order
    for build in _STORY_BUILDERS.values():
        for st in build().steps:
            for t in step_technique_specs(st):
                if t.get("executor") == "builtin":
                    continue
                tid = t.get("id")
                if not tid:
                    continue
                seen = by_id.setdefault(tid, [])
                for tok in str(t.get("test_numbers") or "1").split(","):
                    tok = tok.strip()
                    if tok and tok not in seen:
                        seen.append(tok)
    return [{"id": tid, "test_numbers": ",".join(toks)} for tid, toks in by_id.items()]


def all_builtin_payloads() -> list:
    """Every distinct builtin payload name across all stories (the counterpart to
    all_technique_ids, which SKIPS builtin steps). The Kickstarter stages whatever
    tooling these need (e.g. ProcDump for procdump_lsass) so the builtin stages work
    without a runtime download."""
    out = []
    for build in _STORY_BUILDERS.values():
        for st in build().steps:
            for t in step_technique_specs(st):
                if t.get("executor") == "builtin" and t.get("payload") and t["payload"] not in out:
                    out.append(t["payload"])
    return out


def get_story(story_id: str) -> Optional[Story]:
    """Resolve a story by id (defaults handled by the caller). Annotated so every
    step carries its ATT&CK mapping + detection expectations."""
    build = _STORY_BUILDERS.get(story_id)
    return _annotate(build()) if build else None
