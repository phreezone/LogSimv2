# Linux Auth

Authentication syslog from a dozen Linux servers: `sshd`, PAM, `sudo`, `su`, cron,
`systemd-logind`, `useradd`/`passwd`, `pam_duo`, and the auditd records `audisp-syslog`
forwards.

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
  | authpriv (10) | `sshd` on RHEL, every `pam_unix` line, `sudo`, `pam_duo` | authentication |
  | cron (9) | `CRON`/`CROND` `CMD`, `crontab` | cron |
  | user (1) | `audisp-syslog` | general |

- **sudo severity.** Permitted commands are `notice`. Refusals and three wrong passwords are
  `alert`, as sudo's `syslog_goodpri` and `syslog_badpri` defaults have it.

## The servers

`linux_auth_config.hosts`. Each host has a `role`, a `distro` (`ubuntu` or `rhel`), and
optionally `exposed` (sshd reachable from the internet) and `auditd`.

| Host | Address | Role | Notes |
|---|---|---|---|
| cmh-web01–03 | 10.0.10.50–52 | web | The Apache httpd module's published web servers |
| cmh-sftp01 | 10.0.10.55 | sftp | Partner file exchange; the only internet-facing sshd |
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
- **SFTP partners** (`linux_auth_config.sftp_partners`): local accounts, each from its own
  fixed internet address.

## What it sends

Human sessions follow office hours. Cron, Ansible, backups and internet noise run around the
clock.

- **Admin sessions:** sign in, a few `sudo` commands for the server's role, sometimes `su` to
  `postgres`, sign out. About 8% start with a mistyped password.
- **Ansible jobs, deploys and backups.**
- **Cron:** the distro's hourly and sysstat jobs and one job per role.
- **Partner SFTP** sessions.
- **Internet noise** on the SFTP server: scanners that connect and leave, and the odd unknown
  user.

## Threats

Cortex publishes no analytic for this data source, so these feed correlation rules and
hunting only. None is offered on demand. All keys carry the `wip_` prefix until a rule built
on them has been seen to alert. Pacing follows `threat_generation_levels`, like ESXi.

| Threat | What it sends |
|---|---|
| `wip_ssh_brute_force` | 12–24 password guesses on the SFTP server from one of three recurring addresses, in connections of up to six tries (`Too many authentication failures`), then usually a partner account falls |
| `wip_ssh_user_spray` | 15–30 unknown account names from one address, none lands |
| `wip_root_ssh_external` | root signs in with a password from the internet |
| `wip_sudo_brute` | 2–4 rounds of `3 incorrect password attempts` |
| `wip_sudo_shell` | a root shell, `/etc/shadow` read or `sudoers` edit; sometimes on a server outside the person's set, refused with `user NOT in sudoers` |
| `wip_authorized_keys` | a key appended to `/root/.ssh/authorized_keys` through sudo (plus the auditd record where auditd runs), then root signs in with a new key from another employee's computer |
| `wip_cron_persistence` | root's crontab edited through sudo, then the new job runs: a downloader or reverse shell to a rare address |
| `wip_user_backdoor` | a local account created through sudo, in `sudo`/`wheel` or with UID 0, given a password, then used to sign in; the name is drawn from 18 per run |

In Bad User mode only the five inside threats run (`wip_sudo_brute`, `wip_sudo_shell`,
`wip_authorized_keys`, `wip_cron_persistence`, `wip_user_backdoor`), from the target's own
computer. `modules/bad_user_policy.py` excludes the three internet-sourced ones.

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
- Ansible's `become` implementation for the `BECOME-SUCCESS` sudo command shape.
