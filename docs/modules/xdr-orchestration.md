# XDR attack orchestration

Runs real attack techniques on a real Windows machine with the Cortex XDR agent, so the agent's
endpoint analytics fire, and sends matching synthetic network logs for the same user, host and
address. XSIAM then joins the endpoint and network alerts into one case.

| | |
|---|---|
| Runs on | A dedicated lab workstation with the Cortex XDR agent, reached over WinRM |
| Techniques | [Atomic Red Team](https://github.com/redcanaryco/invoke-atomicredteam) tests, plus LogSim's own reviewed PowerShell payloads |
| Network logs | Palo Alto NGFW by default; Infoblox, Zscaler, Firepower, Check Point and Fortinet are optional per run |
| Settings | `XDR_*` and `XSIAM_API_*` in `.env` |
| Where | The dashboard's **⚔ XDR Attack** tab |

> **Lab only.** Use a dedicated, authorized demo machine. Every technique is non-destructive
> and cleans up after itself.

## Settings

Everything about the target lives in `.env`. You never edit `config.json` to point at a box.

| Variable | Default | Meaning |
|---|---|---|
| `XDR_TARGET_HOST` | | The box's IP address or host name |
| `XDR_TARGET_WINRM_USER`, `XDR_TARGET_WINRM_PASSWORD` | | A local admin on the box (no `DOMAIN\` prefix on a workgroup box) |
| `XDR_TARGET_WINRM_PORT`, `XDR_TARGET_WINRM_SCHEME` | `5985`, `http` | Use `5986` and `https` for WinRM over TLS |
| `XDR_TARGET_WINRM_AUTH` | `ntlm` | `ntlm`, `basic` or `kerberos` |
| `XDR_TARGET_TRANSPORT` | `winrm` | `stub` runs without a box, for development |
| `XDR_TARGET_EGRESS_IP` | | The office's public address, for internet-facing logs such as Zscaler |
| `XDR_EMAIL_DOMAIN` | | Used to build the user's email if the box doesn't report one |
| `XDR_TARGET_LABEL` | The host | The box's name in the console's agent picker |
| `XDR_TARGET2_*`, `XDR_TARGET3_*`, … | | More boxes. See [More than one box](#more-than-one-box) |
| `XSIAM_API_BASE`, `XSIAM_API_KEY_ID`, `XSIAM_API_KEY` | | A Standard API key. Optional, but needed for the scorecard and for switching the agent between alert and block |

The user, host name and internal address come from the box itself, so the synthetic logs match
whatever machine you point at.

### More than one box

Add more boxes with a numbered prefix: the first box is the unnumbered `XDR_TARGET_*` block,
the second is `XDR_TARGET2_*`, and so on. Each box takes the same settings, and the numbering
stops at the first gap.

```bash
XDR_TARGET_HOST=<first box>
XDR_TARGET_LABEL=Alert-policy box
XDR_TARGET2_HOST=<second box>
XDR_TARGET2_WINRM_USER=<local admin>
XDR_TARGET2_WINRM_PASSWORD=<password>
XDR_TARGET2_LABEL=Prevent-policy box
```

With more than one box, preflight gets an agent picker and **Run a story** gets a checkbox per
box. Each checked box runs the story at the same time as a separate run, with its own
preflight, identity and scorecard. For example, fire one story at an alert-policy box and a
prevent-policy box to compare what XSIAM does with each. The boxes don't interact; this
isn't lateral movement from one box to another.

## Prepare the box

1. On the XDR Attack tab, click **Generate workstation installer** and run the downloaded script
   elevated on the box. It turns on WinRM (firewall scoped to the console's address), installs
   Atomic Red Team and the tests the stories need without prompts, stages the tools some stages
   use (ProcDump, Mimikatz, LaZagne), checks the Cortex agent and reports back to the console.
2. Let the agent allow the test files. In **Endpoints → Policy Management → Prevention →
   Profiles**, either add `C:\AtomicRedTeam\`, the user's `AppData\Local\Temp\` and the
   `invoke-atomicredteam` module folder to the Malware allow list, or put the box in its own
   group with Malware, Exploit and Behavioral Threat Protection set to **Report**. Don't turn
   prevention off: the endpoint alerts are the point.

The installer registers a **LogSim XDR Self-Heal** task that reruns it at boot and daily. Each
rerun restores WinRM and installs anything a newly added story needs, so you run it once. Run
it with `-Uninstall` to remove everything.

### Windows Firewall

The console connects to the box on one port: WinRM, TCP 5985, inbound from the console's
address. Everything else the box does is outbound.

The installer limits the built-in **Windows Remote Management (HTTP-In)** rule to the
console's address. That still leaves the console blocked when:

| Cause | Fix |
|---|---|
| The box's network is **Public**. The built-in rule covers only Domain and Private networks, and the Public one allows only the box's own subnet | Make the network Private (`Set-NetConnectionProfile -NetworkCategory Private`), or add the rule below |
| The box sees the console at another address (a second network card, NAT, a VPN) | Before running the script, set `$ConsoleIP` at its top to the address the box sees |
| WinRM over HTTPS (`XDR_TARGET_WINRM_SCHEME=https`) | The installer opens only 5985. Add the rule below with `-LocalPort 5986` and create an HTTPS listener |
| Group Policy manages the firewall and ignores local rules | Add the rule to the GPO |
| The Cortex agent's host firewall profile blocks inbound | Allow TCP 5985 from the console in the box's host firewall profile in Cortex |

A rule that works on every network type, run elevated on the box (`-Uninstall` removes it):

```powershell
New-NetFirewallRule -DisplayName 'LogSim WinRM (scoped)' -Direction Inbound -Protocol TCP -LocalPort 5985 -RemoteAddress <console IP> -Profile Any -Action Allow
```

Check it from the console machine. `TcpTestSucceeded` should be `True`:

```powershell
Test-NetConnection <box> -Port 5985
```

On a dedicated lab box you can turn Windows Firewall off instead. Group Policy may turn it
back on, and this doesn't affect the Cortex host firewall:

```powershell
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled False
```

Windows Firewall allows all outbound traffic by default. If outbound is restricted, the box
needs:

| Destination | Used by |
|---|---|
| The console's URL | The installer and self-heal task: the provisioning list and readiness reports |
| `www.powershellgallery.com`, `github.com`, `raw.githubusercontent.com`, and their download hosts | Installing Atomic Red Team, its tests, Mimikatz and LaZagne |
| `live.sysinternals.com` (443) | ProcDump |
| `downloads.sourceforge.net` (443) | Process Hacker |
| `wildfire.paloaltonetworks.com` (80) | `xdr_wildfire`, at run time |

The installer's last step reports whether the box can reach Sysinternals and WildFire.

Before any run, **preflight** checks the `.env` settings, WinRM sign-in, the box's identity,
Atomic Red Team and the agent's `cyserver` service. Nothing fires unless it passes.

## Stories

| Story | What it does |
|---|---|
| `xdr_quick` | `whoami` and one DNS and web C2 beacon. Fast |
| `xdr_recon` | Seven read-only discovery commands, with an internal share enumeration and port scan |
| `xdr_reference` | Discovery sweep, C2 (beacon, DNS tunnel, web), then a Run key and a scheduled task |
| `xdr_intrusion` | Download with a LOLBin, LSASS dump, credentials in files, file deletion, staging, HTTP exfiltration |
| `xdr_lateral` | Credential theft, then internal share enumeration, port scan, and SMB and RDP to other hosts |
| `xdr_persistence` | Run key, scheduled task, file deletion, then a beacon to the callback domain |
| `xdr_fullchain` | Recon, C2, credential theft, evasion, staging, exfiltration and persistence in one case |
| `xdr_wildfire` | Downloads Palo Alto's WildFire test file and runs it, for the agent's WildFire alert |
| `xdr_procdump` | ProcDump of LSASS |
| `xdr_squiblydoo` | `regsvr32` running a local scriptlet |
| `xdr_shadow_delete` | `vssadmin delete shadows` against a shadow copy that doesn't exist |
| `xdr_cradle` | A PowerShell download cradle, local by default |
| `xdr_encoded` | `powershell -EncodedCommand` |
| `xdr_tamper` | Turns Defender real-time protection off and back on at once |
| `xdr_ransomware` | LSASS dump, shadow-copy deletion, encryption of its own scratch files, ransom note |
| `xdr_cred_theft` | Mimikatz, registry hive dump, LaZagne, exfiltration |
| `xdr_evasion` | `regsvr32`, `mshta`, MSBuild inline task, Defender tamper, clearing a custom event log |
| `xdr_persistence_sweep` | Run key, scheduled task, new service, WMI subscription, Startup-folder shortcut |
| `xdr_privesc` | Fodhelper UAC bypass, masqueraded `cmd.exe`, new local user |
| `xdr_lolbin` | `wmic process call create`, `bitsadmin` download |

`xdr_reference`, `xdr_quick`, `xdr_intrusion`, `xdr_lateral`, `xdr_persistence` and
`xdr_fullchain` are also terminal-menu scenarios 24 to 29. You can
add your own stories as YAML files in `modules/xdr_orchestration/stories/`; `validate.py` checks
each one, and a story with errors isn't loaded. `example_c2_hunt.yaml` there is a working
example (`xdr_c2_hunt`: discovery, then a layered beacon to one domain).

**Run options:**

- **Dry-run** sends the synthetic logs without firing anything on the box.
- **Network logs** picks the vendors. Palo Alto NGFW is always on; the Windows logon is always
  sent.
- **Fresh C2 domain each run** (on by default) adds a random tag to each story domain, such as
  `update-check-svc-k3f9.net`. The shipped C2 correlation rules suppress repeats from one
  address and domain for an hour, so a rerun without it raises nothing.

`xdr_wildfire` needs outbound HTTP to `wildfire.paloaltonetworks.com` and leaves the test file on
disk, because deleting it early stops the agent from getting a verdict. Allow about 10 minutes
for the alert.

## Scorecard

With the `XSIAM_API_*` settings, each run gets a scorecard of which expected alerts fired and
whether they landed in one case. Click **Re-score** later to pick up slow alerts.

- Only alerts that name the run's user, host, internal address or a domain the run used count.
  A same-named alert from other traffic shows as "did fire, but not for this run".
- Endpoint rows match on the ATT&CK technique, its parent or a sub-technique.
- Alerts the run raised that weren't expected appear under **Also fired for this run**.
- Case numbers and alert names link to the Cortex console.
