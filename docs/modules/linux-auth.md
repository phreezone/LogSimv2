# Linux Auth

Authentication and system syslog from a dozen Linux servers: `sshd`, PAM (`pam_unix`,
`pam_sss`, `pam_duo`), `sudo`, `su`, cron and anacron, `systemd-logind`, `useradd`/`passwd`,
systemd, the kernel (ufw drops, module loads, promiscuous mode, docker bridge ports, the OOM
killer), `rsyslogd`, `chronyd`, `dockerd`/`containerd`, `snapd`, `systemd-resolved`, and the
auditd records the audit `audisp-syslog` plugin forwards (tagged `audispd`, facility user),
including the `SYSCALL`/`EXECVE`/`PROCTITLE`
triple for a command (where auditd runs) — the richest hunting record, emitted for the
notable command in several threats and, benignly, for the weekly credentialed scan.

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
  | user (1) | `audispd` (auditd records via the audisp-syslog plugin) | general |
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
    server (promiscuous mode for a few seconds), `modprobe br_netfilter`/`nf_conntrack`
    on app and CI servers, IT adding an IT/DevOps colleague to `sudo`/`wheel` with
    `gpasswd -a`, a throwaway non-privileged `docker run --rm -it alpine sh` on the app
    servers, `sestatus` and `firewall-cmd --list-all` on RHEL, and about 4% of IT/DevOps
    sessions opened from the Ansible server's address instead of the person's computer.
    Also a single failed `su -` before the person falls back to `sudo -i` (twin of
    `wip_su_brute`), and `usermod -aG docker deploy` adding the local service account to
    a group once per app/CI server (twin of `wip_sudo_group_add`).
  - **A config-management sweep:** the Ansible control node opening a short publickey
    session on 5–10 servers within seconds (fact gather) — the false-positive neighbour of
    `wip_internal_ssh_scan`: same many-hosts-one-source shape, but authenticated and from
    the known automation host, not bare connections from a workstation.
  - **Benign account and permission changes:** IT onboarding a new partner's chrooted SFTP
    login (a `nologin` account in `sftponly`, a password, its upload dir — twin of
    `wip_user_backdoor`, but no shell, no admin group, never used interactively), `chown`/
    `chmod` fixing ownership on app, web, CI and SFTP directories (twins of
    `wip_suid_backdoor`), a one-off application `segfault` (twin of `wip_setuid_crash_loop`),
    and a developer attaching `gdb`/`py-spy`/`strace` to the app's own process, refused by
    Yama (twin of `wip_ptrace_attach`).
- **Ansible jobs, deploys and backups.** Ansible tasks include `authorized_key` (deploy's
  keys), and now and then the `user` module creating a system account for an agent
  (`node_exporter`, `promtail`, …): `useradd` with a UID below 1000, `/usr/sbin/nologin`,
  `from=none`, each name once per server. Other look-alikes from Ansible:
  - the `ufw`/`firewalld` module (a `BECOME-SUCCESS` sudo line);
  - a role deploying an agent as a service (`daemon-reload`, then `Started node_exporter.service
    - Prometheus Node Exporter.` and the like, each agent once per server);
  - a handler restarting rsyslog (stopped, then straight back up).
- **Cron:** the distro's hourly and sysstat jobs and one job per role. On RHEL the hourly
  run starts anacron, which runs `cron.daily` once a day after 03:00 and otherwise exits
  with `0 jobs run`.
- **Partner SFTP** sessions, with the file activity `internal-sftp -f AUTHPRIV -l INFO`
  logs inside the chroot: `session opened for local user`, `opendir`/`closedir`, `open "…"
  flags WRITE,CREATE,TRUNCATE mode 0644` and `close "…" bytes read 0 written N` for uploads to
  `/inbound`, `flags READ` reads and `remove name` for replies collected from `/outbound`,
  sometimes `set "…" modtime` (`sftp -p`), then `session closed`.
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
- **Monitoring probes** from cmh-grafana01: `Connection closed by 10.0.20.125 port N
  [preauth]` on every server.
- **Postfix** (facility mail) relaying root's mail to Exchange: `pickup`, `cleanup`, `qmgr`,
  `smtp … relay=exchange.<domain>[10.0.20.40]:25 … status=sent`, `removed`.
- **Kernel:** `Possible SYN flooding on port 0.0.0.0:443. Sending cookies.` on the web
  servers, a VMXNET3 `NIC Link is Down` / `NIC Link is Up 10000 Mbps` pair, and now and then
  an application crash (`apache2[…]: segfault at … in libphp.so[…]` or `node`).
- **Applications through the journal.** journald forwards service output to rsyslog, so
  these reach the feed as facility daemon:
  - **Jenkins** (`jenkins[pid]`): `<job> #<n> main build action completed: SUCCESS` and the
    periodic `Started`/`Finished <task>. N ms` lines, in Jenkins' tab-separated format.
  - **Grafana** (`grafana[pid]`): `logger=cleanup … msg="Completed cleanup jobs"` and
    `Update check succeeded`, in logfmt.
  - **node_exporter 1.9** (`node_exporter[pid]`): its start-up lines when Ansible deploys it.
- **IT chores:** rotating a local service account's password (`passwd` …
  `password changed for svc_backup`), and `journalctl --vacuum-size=2G` on the log server.

### Other feeds that see the same sessions

These links are in-process, so they only appear when the other modules run in the same
dashboard.

- **Firewalls:** each SSH session is handed to Cisco ASA and Palo Alto NGFW as a TCP/22 flow
  with the same source port, start and end times (outside→inside for internet sources). The
  threats' own **outbound** connections now ride the same feed: the miner's HTTP loader
  fetch, the reverse shells in `wip_cron_persistence` and `wip_linux_killchain`, each show
  up as an internal host → rare external IP session (inside→outside), so a rule can join the
  syslog story to a firewall flow to the same destination.
- **Windows:** a domain user's password logon makes the DC log a 4768 from the server's
  address and a 4769 for `host/<server>.<domain>` (AES256, `0x12`).
- **Duo:** a person's logon on a Duo-protected server shows up as a Duo UNIX Application
  authentication naming the server's FQDN.
- **DNS:** the resolver zone names the Linux servers, so 10.0.10.50–52 now resolve as
  cmh-web01–03.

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
| `wip_ssh_lateral_hop` | a person signs in to a web server, then a public-key logon from the web server's address to a db, automation or log server, then `sudo -l` there (logged as `COMMAND=list`) |
| `wip_audit_tamper` | `auditctl -e 0` (with the `CONFIG_CHANGE … audit_enabled=0 old=1` record), `service auditd stop` (`The audit daemon is exiting.`), or, on servers without auditd, rsyslog stopped and nothing more from the burst |
| `wip_firewall_disable` | `ufw disable`, or `systemctl disable --now firewalld` on RHEL (reload, Stopping, Stopped `firewalld - dynamic firewall daemon`) |
| `wip_selinux_permissive` | `setenforce 0` with the `MAC_STATUS enforcing=0 old_enforcing=1` record (RHEL) |
| `wip_clock_change` | `date -s` or `timedatectl set-time`, then chronyd's `Backward/Forward time jump detected!` |
| `wip_sudo_group_add` | `gpasswd -a` putting the person or a colleague outside IT/DevOps in `sudo`/`wheel` (the three shadow-utils lines) |
| `wip_systemd_persistence` | a unit written with `tee /etc/systemd/system/<name>.service`, `daemon-reload`, `enable --now`, then `Started <unit>.` with no description |
| `wip_faillock_lockout` | repeated sssd password failures on RHEL until `pam_faillock(sshd:auth): Consecutive login failures for user … account temporarily locked`, then refused retries |
| `wip_privileged_container` | `docker run --rm -it --privileged -v /:/host <image> chroot /host`, the container's veth up, then down |
| `wip_cryptominer` | a root cron job fetches a loader from a rare address and pipes it to a shell, then the kernel warns `msr: Write to unrecognized MSR 0x1a4 by <comm>` (XMRig and its renamed copies write the Intel prefetch MSR). Not tied to a session; cron-driven |
| `wip_setuid_crash_loop` | the same setuid binary (`sudoedit`, `pkexec`, `su`, `chsh`) faulting 4–9 times in under a minute (`segfault … error 4 … in libc.so.6`, with the `Code:` dump) — a local exploit being tuned |
| `wip_ptrace_attach` | Yama refusing a `ptrace attach` to another session's sensitive process (the keyring, `ssh-agent`, a privd `sshd`) from a tool that is not a debugger, inside the person's own session (Ubuntu) |
| `wip_suid_backdoor` | `sudo cp /bin/bash <scratch path>`, then `sudo chmod 4755` on it (plus the auditd record where auditd runs): a setuid-root shell copy |
| `wip_ld_preload` | `sudo tee /etc/ld.so.preload` (plus the auditd `CREATE` record): the loader then maps that library into every dynamically linked program, the userland-rootkit step |
| `wip_root_password_su` | `sudo passwd root` (`password changed for root`), then `su -` into root with the new password — the su opener names the person's own UID, not `uid=0` as `sudo su -` shows |
| `wip_sshd_backdoor_config` | `sudo tee /etc/ssh/sshd_config.d/99-maint.conf` turning root login on and opening port 2222, the daemon restarted (`Server listening on … port 2222`), then a root password login; on RHEL, forgetting `semanage port` makes sshd log `Bind to port 2222 … Permission denied` |
| `wip_internal_ssh_scan` | one inside workstation sweeping sshd across 6–12 servers within seconds — each logs a bare connection or `banner exchange … invalid format` from the same internal source, no auth attempt |
| `wip_internal_password_spray` | one inside workstation trying a shared password against 3–6 domain accounts across 3–6 RHEL servers (a few `pam_sss` failures per account), the same source on server after server |
| `wip_log_clearing` | `journalctl --vacuum-time=1s` (the sudo line is the only record — journald's `Vacuuming done` is debug now), or `truncate -s 0` on the auth log, or `sed -i` removing rsyslog's forwarding rule and a restart (after which the burst ships nothing) |
| `wip_su_brute` | repeated wrong-password `su` attempts in one session (`FAILED SU (to root)`), sometimes landing at the end |
| `wip_sudoers_nopasswd` | a `NOPASSWD: ALL` rule written into `/etc/sudoers.d/` through sudo, then `visudo -cf` to check it (plus the auditd exec/create records) |
| `wip_pam_backdoor` | a PAM stack file under `/etc/pam.d/` edited through sudo (an added `sufficient` line) — nothing benign rewrites these by hand here |
| `wip_wtmp_tamper` | the binary login records (`wtmp`/`btmp`/`lastlog`) truncated through sudo, so `last`/`lastb` no longer show the sessions — distinct from `wip_log_clearing`'s text/journal logs |
| `wip_account_manipulation` | a dormant or service account armed: `usermod -s /bin/bash` (a `nologin` account given a shell), `chage -E -1 -M -1`, and `passwd -u` to unlock |
| `wip_linux_killchain` | the full chain across feeds: an internet source brute-forces the SFTP server, a partner account falls and its files are pulled, the credential is reused to pivot to an internal host, and a user crontab there installs a reverse shell and a miner. The pivot (SSH) and both C2 connections are published to the firewall feed |

A successful `wip_ssh_brute_force` now ends with the partner account pulling every file it can
reach over SFTP: opendir on `/`, `/inbound`, `/outbound`, `/archive`, then 24–75 `flags READ`
opens and closes. Benign partners write to `/inbound` and read only from `/outbound`.

In Bad User mode only the inside threats run, from the target's own computer.
`modules/bad_user_policy.py` excludes the internet-sourced ones (`wip_ssh_brute_force`,
`wip_ssh_user_spray`, `wip_root_ssh_external`, `wip_linux_killchain`) and the two with no
session attribution (`wip_cryptominer`, cron-driven; `wip_setuid_crash_loop`, kernel-only).
The internal scan and spray run from the target's own workstation address under focus.

## Things to check in testing

- **Collector.** Add a Broker VM Syslog listener on 1520, TCP, Format Raw, vendor `linux`,
  product `linux`. Without `SYSLOG_HOST`, the module goes through Cribl on the generic UUID.
- **Modeling.** Check `xdm.source.user.username`, `xdm.source.ipv4` and
  `xdm.target.process.command_line` on `sudo` lines. The pack's username regex keeps the
  `(uid=N)` suffix on newer PAM `session opened for user x(uid=N)` lines. That is the pack's
  behavior on real data too.
- **Cross-feed links.** Run Linux Auth with Cisco ASA, Palo Alto NGFW, Windows Event Log and
  Cisco Duo in one dashboard. The servers stay out of `internal_servers` on purpose: the ASA
  pairs that list with random SMB/RPC/LDAP ports.
- **Not modeled, because they don't log to syslog by default:**
  - open-vm-tools: its default handler is `file+`, writing to `/var/log/vmware-*.log`.
  - fail2ban: writes to `/var/log/fail2ban.log`.
  - PostgreSQL: on RHEL it writes to its own log directory (`logging_collector`).
  - Bitbucket: writes to its own log file.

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
- Linux kernel `arch/x86/kernel/msr.c` (`Write to unrecognized MSR 0x1a4 by <comm>`, a
  rate-limited warning; XMRig's MSR mod for the register it writes), `kernel/signal.c`
  `show_signal_msg` (the `segfault`/`Code:` shape), and `security/yama/yama_lsm.c`
  (`ptrace attach of … was attempted by …`, `ptrace_scope` default 1 on Ubuntu).
- auditd `EXECVE`/`PROCTITLE` record shapes (argc + quoted argv; proctitle as the NUL-joined
  argv, hex-encoded) and syscall=59 (execve); shadow-utils `usermod` log line, Linux-PAM
  stack files under `/etc/pam.d`, `wtmp`/`btmp`/`lastlog` as the binary login records.
- util-linux `su`/`login` (`FAILED SU (to …)`, `pam_unix(su-l:*)`), shadow-utils `usermod`,
  OpenSSH `sshd_config.d` drop-ins and the `Server listening on … port N` / `Bind to port N
  … Permission denied` bind path, `semanage port` for the SELinux `ssh_port_t` label.
- The kernel banners are representative builds (6.8.0-49 for Ubuntu, 5.14.0-503 for RHEL),
  not taken from a specific host.
- Ansible's `become` implementation for the `BECOME-SUCCESS` sudo command shape.
- OpenSSH `sftp-server.c` (v1.156): the `logit()` lines for session open/close, `open` with
  portable flags, `close` byte counts, `opendir`/`closedir`, `set … modtime`, `remove name`.
  IBM's sftp-server logging note for `-l INFO -f AUTH`.
- Postfix `pickup`/`cleanup`/`qmgr`/`smtp` delivery lines; Linux 6.8 `tcp_syn_flood_action`
  and the VMXNET3 driver's link messages.
- audit userspace (`CONFIG_CHANGE`, `MAC_STATUS`, `The audit daemon is exiting.`),
  shadow-utils `gpasswd` (`log_gpasswd_success`), Linux-PAM `pam_faillock`, systemd v255
  `log_caller` (`Reloading requested from client PID`), chrony `Backward/Forward time jump`.
- Jenkins' systemd migration notes and a journal sample for the log format, `Run.java`
  (`main build action completed`), `AsyncPeriodicWork`; a Grafana journal sample (`logger=cleanup`);
  node_exporter 1.9 / exporter-toolkit start-up lines; open-vm-tools `vmtoolsLog.c`
  (`DEFAULT_HANDLER "file+"`).
