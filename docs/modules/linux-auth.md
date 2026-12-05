# Linux Auth

Authentication and system syslog from a dozen Linux servers: `sshd`, PAM (`pam_unix`,
`pam_sss`, `pam_duo`), `sudo`, `su`, cron and anacron, `systemd-logind`, `useradd`/`passwd`,
systemd, the kernel (ufw drops, module loads, promiscuous mode, docker bridge ports, the OOM
killer), `rsyslogd`, `chronyd`, `dockerd`/`containerd`, `snapd`, `systemd-resolved`, and the
auditd records `audisp-syslog` forwards.

| | |
|---|---|
| Dataset | `linux_linux_raw` |
| Sent by | Syslog (TCP), Format Raw, vendor `linux`, product `linux`, port 1520 by default |
| Content pack | Linux Events Collection, from the Marketplace |
| Settings | `linux_auth_config` in `config.json` |
| Module | `modules/linux_auth.py` |

Linux needs its own port. Plain syslog has no field to route on, so the collector tells
sources apart by port (ASA 1514, Apache 1515, Infoblox 1516, ESXi 1518, Linux 1520).

The default rate is one burst every 15 seconds, set by `linux_auth_config.event_interval`.
A burst is one SSH session, Ansible job, deploy or cron run, so it is several lines.

## Line format

```
<38>2026-12-04T21:45:00.123456+00:00 cmh-web01 sshd[48211]: Accepted publickey for ansible from 10.0.20.126 port 51514 ssh2: ED25519 SHA256:…
```

- **Timestamp.** RFC 3339 with an offset, in UTC: rsyslog's high-precision file format,
  from servers set to UTC. The pack's parsing rule sets `_time` from it exactly.
  - An RFC 3164 stamp (`Dec  4 21:45:00`) would be read as UTC, so a server logging local
    time would land hours off. That is why this module never sends one.
- **Facility.** Each line carries the facility the real daemon uses, which decides the
  modeling branch the pack applies:

  | Facility | Lines | Pack branch |
  |---|---|---|
  | auth (4) | `sshd` on Ubuntu, `systemd-logind`, `useradd` | authentication |
  | authpriv (10) | `sshd` on RHEL, every `pam_unix`/`pam_sss` line, `sudo`, `pam_duo` | authentication |
  | cron (9) | `CRON`/`CROND` `CMD`, `crontab`, `anacron` | cron |
  | syslog (5) | `rsyslogd` start, HUP and exit | general |
  | user (1) | `audisp-syslog` | general |
  | daemon (3) | `systemd[1]`, `chronyd`, `dnf`, `dockerd`, `containerd`, `snapd`, `systemd-resolved` | general |
  | kern (0) | `kernel`: ufw drops, module taint, promiscuous mode, bridge ports, OOM killer, boot banner | general |

  The general branch keeps only host, process and message text: it does not extract the
  `SRC=`/`DST=` of a ufw line. Correlation rules can still match the raw text.
- **systemd unit names.** Debian and Ubuntu build systemd with
  `status-unit-format-default=combined`, so Ubuntu hosts write
  `Started session-5.scope - Session 5 of User x.`. RHEL 9 keeps the upstream default and
  writes `Started Session 5 of User x.`.
- **Kernel lines.** rsyslog's imklog drops the `[uptime]` prefix by default. Kernel 6.8
  (Ubuntu 24.04) logs promiscuous mode as `vmxnet3 0000:0b:00.0 ens160: entered promiscuous
  mode`; 5.14 (RHEL 9) as `device ens192 entered promiscuous mode`.

- **pam_sss.** People are SSSD users, so their passwords go through `pam_sss`:
  - Ubuntu's `common-auth` tries `pam_unix` first. It fails for a domain user and says so,
    then `pam_sss` logs `authentication success` (or `failure` plus `received for user x: 7
    (Authentication failure)`).
  - RHEL's authselect `sssd` profile skips `pam_unix` for non-local users
    (`pam_localuser`), so only the `pam_sss` lines appear.
  - The same applies to `sudo`: the first `sudo` of a session asks for the password.
  - Local accounts (ansible, deploy, partners, root) show only `pam_unix`.
- **The `(systemd)` tag.** The user manager's PAM line is tagged `(systemd)[pid]`. The pack's
  process regex does not match a tag that starts with `(`, so those lines keep host and
  message only. Real data behaves the same.
- **sudo severity.** Permitted commands are `notice`. Refusals and three wrong passwords are
  `alert`, as sudo's `syslog_goodpri` and `syslog_badpri` defaults have it.

## The servers

`linux_auth_config.hosts`. Each host has a `role`, a `distro` (`ubuntu` or `rhel`), and
optionally `exposed` (sshd reachable from the internet), `auditd`, and `firewall: ufw`
(logs `[UFW BLOCK]` drops; on the exposed host its `limit 22/tcp` rule drops a source's 6th
new connection inside 30 s as `[UFW LIMIT BLOCK]`, logged at most 3 a minute).

| Host | Address | Role | Notes |
|---|---|---|---|
| cmh-web01–03 | 10.0.10.50–52 | web | The Apache httpd module's published web servers; ufw |
| cmh-sftp01 | 10.0.10.55 | sftp | Partner file exchange on Ubuntu; the only internet-facing sshd; ufw with `limit 22/tcp` |
| cmh-app01–02 | 10.0.20.120–121 | app | |
| cmh-db01 | 10.0.20.122 | db | PostgreSQL on RHEL |
| cmh-jenkins01 | 10.0.20.123 | ci | Source of the deploy jobs |
| cmh-bitbucket01 | 10.0.20.124 | scm | |
| cmh-grafana01 | 10.0.20.125 | monitoring | |
| cmh-ansible01 | 10.0.20.126 | automation | Source of the Ansible jobs |
| cmh-log01 | 10.0.20.127 | log | |

## Who signs in

- **People.** The estate's own users, SSSD-joined to AD:
  - Short names, as in every other feed.
  - UIDs from SSSD's ID mapping: slice base + the user's domain RID, so a UID lines up
    with the user's Windows SID.
  - Only departments that run servers hold a Linux login, each as a stable share: IT 60%,
    DevOps 70%, Security 35%, Data Science 15%, Engineering 4%.
  - Each person works on 1–4 servers their department administers.
  - About a third use SSH keys. The rest use a password plus Duo, so `pam_duo` logs
    `Successful Duo login`.
  - Admins (IT, DevOps, Security) come from the ops jump hosts about half the time. Everyone
    else comes from their own computer.
- **ansible** (UID 1001) from cmh-ansible01, key login, a `sudo` BECOME line per task.
- **deploy** (UID 1002) from cmh-jenkins01, restarting app or web services.
- **svc_backup** (UID 1003) from backup01 (10.1.5.20), dumping PostgreSQL.
- **svc_nessus** (UID 1004) from the vulnerability scanner (`linux_auth_config.scanner_ip`,
  10.0.30.50 in the admin subnet), for the weekly credentialed scan.
- **SFTP partners** (`linux_auth_config.sftp_partners`): local accounts, each from its own
  fixed internet address.

## What it sends

Human sessions follow office hours. Cron, Ansible, backups and internet noise run around the
clock.

- **Admin sessions:** sign in, a few `sudo` commands for the server's role, sometimes `su` to
  `postgres`, sign out. About 8% start with a mistyped password.
  - **A user manager** (`user-UID.slice`, `user-runtime-dir@`, `user@UID.service`) starts on
    a user's first logon per server per day. Real hosts start it on every logon with no other
    session open and stop it 10 seconds after the last one ends. The stop half and the
    manager's own unit lines are left out for volume.
  - **Look-alikes of the inside threats,** from IT and DevOps: `sudo -i` (logged as
    `COMMAND=/bin/bash`), `sudo su -`, a 500-packet `tcpdump` on port 443 on a web or app
    server (promiscuous mode for a few seconds), and `modprobe br_netfilter`/`nf_conntrack`
    on app and CI servers.
- **Ansible jobs, deploys and backups.** Ansible tasks include `authorized_key` (deploy's
  keys), and now and then the `user` module creating a system account for an agent
  (`node_exporter`, `promtail`, …): `useradd` with a UID below 1000, `/usr/sbin/nologin`,
  `from=none`, each name once per server.
- **Cron:** the distro's hourly and sysstat jobs and one job per role. On RHEL the hourly
  run starts anacron, which runs `cron.daily` once a day after 03:00 and otherwise exits
  with `0 jobs run`.
- **Partner SFTP** sessions.
- **Internet noise** on the SFTP server: scanners that connect and leave, and the odd unknown
  user.
- **systemd:** a session scope started and stopped with every SSH login, and timer jobs
  (`apt-daily`, `logrotate`, `man-db`, `sysstat-collect`, `dnf-makecache`, …) as
  Starting / Deactivated successfully / Finished.
- **sshd reloads** when an Ansible task changes `sshd_config`: `Reloading`, `Received
  SIGHUP; restarting.`, `Server listening on …`, `Reloaded`.
- **ufw:** the gateway's IGMP query dropped as `[UFW BLOCK]` on the ufw hosts.
- **chronyd** switching to another Columbus DC as its time source.
- **rsyslog** `rsyslogd was HUPed` after each logrotate run.
- **Weekly credentialed scan,** Saturday 01:00–04:00 Eastern: weak key-exchange probes
  (`Unable to negotiate … diffie-hellman-group1-sha1`), then `svc_nessus` runs read-only
  `sudo` commands: package list, `sshd_config`, `sudoers`, the SUID sweep.
- **Monthly patch reboot,** second Sunday 02:00–05:00 Eastern, each server once (never the
  Ansible server): Ansible's `shutdown -r 0 "Reboot initiated by Ansible"`, rsyslog exits,
  then the kernel banner, sshd listening (RHEL only; Ubuntu 24.04 starts sshd from
  `ssh.socket`), `Startup finished`, and Ansible signing in again. logind session numbers
  restart at 1.
- **Docker** on the app servers: a container exits and restarts. containerd cleans up the
  shim, dockerd logs `ignoring event … TaskDelete`, and the kernel swaps the container's veth
  on `docker0`. The new veth `entered promiscuous mode`, a common harmless promiscuous line.
- **OOM killer** on the Jenkins or Bitbucket server: java killed, then systemd's `oom-kill`
  result and an automatic restart.
- **snapd** `auto-refresh: all snaps are up-to-date`, and **systemd-resolved** falling back
  from EDNS0 to plain UDP for a DC (Ubuntu).

## Threats

Cortex publishes no analytic for this data source, so these feed correlation rules and
hunting only. None is offered on demand. All keys carry the `wip_` prefix until a rule built
on them has been seen to alert. Pacing follows `threat_generation_levels`, like ESXi.

| Threat | What it sends |
|---|---|
| `wip_ssh_brute_force` | 12–24 password guesses on the SFTP server from one of three recurring addresses, in connections of up to six tries (`Too many authentication failures`), then usually a partner account falls. The connections are spaced widely enough that ufw's limit rarely trips |
| `wip_ssh_user_spray` | 15–30 unknown account names from one address, none lands. Fast enough that ufw's limit drops about half the connections (`[UFW LIMIT BLOCK]`), so those names never reach sshd |
| `wip_root_ssh_external` | root signs in with a password from the internet |
| `wip_sudo_brute` | 2–4 rounds of `3 incorrect password attempts` |
| `wip_sudo_shell` | a root shell, `/etc/shadow` read or `sudoers` edit; sometimes on a server outside the person's set, refused with `user NOT in sudoers` |
| `wip_authorized_keys` | a key appended to `/root/.ssh/authorized_keys` through sudo (plus the auditd record where auditd runs), then root signs in with a new key from another employee's computer |
| `wip_cron_persistence` | root's crontab edited through sudo, then the new job runs: a downloader or reverse shell to a rare address |
| `wip_user_backdoor` | a local account created through sudo, in `sudo`/`wheel` or with UID 0, given a password, then used to sign in; the name is drawn from 18 per run |
| `wip_kernel_module_load` | an unsigned module loaded with `sudo insmod /tmp/.…/<name>.ko`: the kernel logs `loading out-of-tree module taints kernel` and `module verification failed` (plus the auditd `init_module` record where auditd runs) |
| `wip_promiscuous_sniff` | `sudo tcpdump` of Kerberos/LDAP or the DB port to a hidden file: the NIC enters promiscuous mode, and leaves it 1–20 minutes later |

In Bad User mode only the seven inside threats run (`wip_sudo_brute`, `wip_sudo_shell`,
`wip_authorized_keys`, `wip_cron_persistence`, `wip_user_backdoor`,
`wip_kernel_module_load`, `wip_promiscuous_sniff`), from the target's own computer. `modules/bad_user_policy.py` excludes the three internet-sourced ones.

## Things to check in testing

- **Collector.** Add a Broker VM Syslog listener on 1520, TCP, Format Raw, vendor `linux`,
  product `linux`. Without `SYSLOG_HOST`, the module goes through Cribl on the generic UUID.
- **Modeling.** Check `xdm.source.user.username`, `xdm.source.ipv4` and
  `xdm.target.process.command_line` on `sudo` lines. The pack's username regex keeps the
  `(uid=N)` suffix on newer PAM `session opened for user x(uid=N)` lines. That is the pack's
  behavior on real data too.
- **Not yet tied to other feeds:**
  - The new servers (everything but cmh-web01–03) are not in `internal_servers`, so the
    firewall modules do not show traffic to them yet.
  - Duo's `UNIX Application` approvals do not yet name these servers.

## Sources

- [Linux Events Collection pack](https://github.com/demisto/content/tree/master/Packs/LinuxEventsCollection):
  the parsing rule (timestamp formats), the modeling rule (facility branches, field regexes)
  and the README (Broker VM settings, UTC note).
- OpenSSH `sshd`, `pam_unix`, sudo (`syslog_goodpri`/`syslog_badpri`), cronie, shadow-utils
  and `duo_unix` source for the message texts and facilities.
- Linux kernel source: `net/core/dev.c` (promiscuous mode, v5.14 and v6.8) and
  `kernel/module/main.c` (module taint messages).
- systemd source (`unit_status_string`, `status-unit-format-default`), Debian's
  `debian/rules` (combined) and the CentOS Stream 9 spec (upstream default).
- chrony 4.5 `sources.c` (`Selected source <ip> (<name>)`).
- SSSD `pam_sss.c` (authentication success/failure and `received for user` lines); the
  Ubuntu `common-auth` and RHEL authselect `sssd` profile stacks.
- systemd v255: `user-runtime-dir@`/`user@` unit descriptions, job status texts, the
  service OOM-kill and restart messages, `Startup finished`, and resolved's
  `Using degraded feature set` (notice for EDNS0 → UDP; the server string carries the
  link's ifindex).
- Linux 6.8 `mm/oom_kill.c`, `net/bridge/br_stp.c` and `net/core/dev.c`.
- cronie `anacron` (job and exit messages, `0anacron`), rsyslog 8.2312.0 (internal
  `[origin …]` messages), OpenSSH 9.6 and 8.7 (`Unable to negotiate`; `kex_exchange_identification`
  is error-level only on 8.7, so it is RHEL-only), snapd 2.66.1 `autorefresh.go`, moby
  27.3.1 and containerd 1.7.24.
- The kernel banners are representative builds (6.8.0-49 for Ubuntu, 5.14.0-503 for RHEL),
  not taken from a specific host.
- Ansible's `become` implementation for the `BECOME-SUCCESS` sudo command shape.
