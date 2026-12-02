# VMware ESXi

Host syslog from a cluster of vCenter-managed ESXi hosts: `hostd`, `vpxa`, `vobd`, `vmkernel`,
`sshd`, shell and `crond`.

| | |
|---|---|
| Dataset | `vmware_esxi_raw` |
| Sent by | Syslog (TCP), Format Raw (not CEF), vendor VMware, product ESXi, port 1518 by default |
| Content pack | VMware ESXi, from the Marketplace |
| Settings | `vmware_esxi_config` in `config.json` |

ESXi needs its own port. Plain syslog has no field to route on, so the collector tells
sources apart by port (ASA 1514, Apache 1515, Infoblox 1516, ESXi 1518).

A real host is quiet, so this module sends about one event every 100 seconds by default.
Change it with `vmware_esxi_config.event_interval`, or per run from the dashboard.

## What it sends

Routine operations, weighted by time of day: admin activity clusters in business hours, and
machine activity runs around the clock.

- **vCenter traffic:** `vpxa` status polls (the most common event), `vpxuser` logins,
  inventory syncs and heartbeats.
- **Shell commands:** common `esxcli` and `vim-cmd` commands. These are the baseline the
  uncommon-command detection learns from.
- **Logins:** SSH, ESXi Shell, DCUI and vSphere Client logins and logouts, including
  failures and attempts against disabled or departed accounts
  (`vmware_esxi_config.disabled_accounts`, `former_accounts`).
- **Accounts:** create, disable, delete, lockout, password change and role changes.
- **VMs:** power changes, create, clone, reconfigure, vMotion and snapshots.
- **Configuration:** advanced settings, lockdown mode, NTP and DNS, port-group security,
  firewall rules, service policies, and turning SSH and the ESXi Shell on and off.
- **Operations:** backup jobs (snapshot, disk read, snapshot removal), signed VIB patches,
  datastore and storage events, HA and DRS, maintenance mode, `vmkernel` hardware and path
  events, and service restarts.

Remote admin logins come from the same ops jump hosts the firewall management traffic uses.
Operators are LogSim's shared users, so ESXi sign-ins match the other feeds.

## Threats

One threat can be fired on demand: `uncommon_host_command`, which triggers *Uncommon command
executed on a virtualization host*. It runs a shell command from the ESXi ransomware
playbook. It needs the common-command baseline to have trained first: 14 days to activate
and 30 days of training. See [Detections](../detections.md#virtualization).

XSIAM has no published sign-in, identity or VM-lifecycle analytic for ESXi. These threats run
only in long-running sessions, for hunting and correlation: `ssh_brute_force`, `vuln_scan`,
`root_login_rare_source`, `ssh_service_enabled`, `local_account_created`,
`mass_vm_power_off`, `remote_syslog_disabled`, `vm_disk_export`.

### Custom-rule targets

These threats have no analytic, but each has clear log evidence and a matching benign
baseline, so a custom correlation or BIOC rule has something to compare against:

| Threat | What to match |
|---|---|
| `guest_ops_exec` | `Guest operation StartProgramInGuest` or `InitiateFileTransferToGuest` |
| `datastore_upload` | `File upload to path /vmfs/volumes/… was initiated from`, to a hidden, script or ELF path |
| `vm_disk_attach` | `Reconfigured … added existing disk` from another VM's folder |
| `kernel_module_load` | `esxcli system module load`, then `vmkernel … not in VMware signed set` |
| `promiscuous_mode` | `promiscuous mode set to Accept` on a port group |
| `unplanned_reboot` | A reboot while the host isn't in maintenance mode |
| `snmp_external_target` | An SNMP trap target that's an external address |
| `log_rotation_disabled` | `--size 0 --rotate 0`, or `Syslog.global.logDir` set to `/tmp` |
| `config_harvest` | A burst of `esxcli … list` and `vim-cmd … get` within seconds |
| `permission_denied_burst` | Repeated `Permission to perform this operation was denied` |

## Format notes

```
<30>2026-10-29T19:26:35.684Z esxi02.corp.examplecorp.local Hostd: info hostd[2423828] [Originator@6876 sub=Vimsvc.ha-eventmgr opID=esxui-76a5-c4db user=vmadmin] Event 992789 : User vmadmin@127.0.0.1 logged in as VMware-client/8.0.0
<86>2026-10-29T19:26:35.684Z esxi01.corp.examplecorp.local sshd[2138731]: Invalid user administrator from 104.168.77.66 port 41105
```

- **PRI:** `hostd`, `vpxa`, `vobd` and `vmkernel` use facility `daemon`; `sshd` and
  `pam_unix` use `authpriv`.
- **Timestamps are ISO 8601 UTC** with milliseconds. The content pack only sets `_time` from
  this form; ESXi 6.0's BSD timestamp would leave it empty.
- The `[Originator@6876 sub=… opID=… user=…]` tag is in the message body, as on a real host.
- The pack maps the user, identity, source IP, outcome and, for `vmkernel` process events,
  the target process and command line. It also builds Virtualization Stories.
- **Host, not vCenter.** The module sends only host-side programs. `vpxa` exists only on a
  vCenter-managed host. No `vpxd` or SSO lines are sent, because those come from the vCenter
  appliance, which would be a separate source.

## Settings

| Key | Default | Meaning |
|---|---|---|
| `syslog_port` | `1518` | Collector port |
| `event_interval` | `100` | Seconds between events |
| `hosts` | 24 `esxiNN.corp.examplecorp.local` | Host names |
| `mgmt_ip` | `127.0.0.1` | Address `hostd` records for local console logins |
| `admins` | `root`, `svc_vcenter`, `vmadmin` | Local accounts, used when no shared user is available |
| `datastores` | 8 names | Datastores for storage and snapshot events |
| `vms` | The domain controllers and member servers | VM names |
| `disabled_accounts`, `former_accounts` | | Accounts for stale-login attempts |
