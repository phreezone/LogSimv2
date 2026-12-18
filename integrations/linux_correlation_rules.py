"""Build the Linux Auth correlation rules (one per modules/linux_auth.py threat worth a rule).

    python integrations/linux_correlation_rules.py            # write XSIAM imports/linux_*.json + bundle
    python integrations/linux_correlation_rules.py --check [--minutes N]   # run each query on tenant data
    python integrations/linux_correlation_rules.py --apply    # create missing rules / update changed ones

XSIAM ships no OOTB analytic for the Linux auth syslog feed (linux_linux_raw), which arrives
as a raw body through Cribl. So each detection is a custom correlation rule that extracts its
fields from _raw_log. Authored to the gocortexio Correlation Rule Author method: provenance
recorded in the query (corroborated vs observed), suppression key = the entity, threshold
measured against a labelled benign set, no hard-coded exclusions (the actor/host are surfaced
as fields for the platform to exclude on). Modelled on integrations/esxi_correlation_rules.py
and integrations/msft_dns_dhcp_correlation_rules.py; the first Linux correlation rule here is
the SignalBench-inspired "kill the EDR" sweep (T1562.001).
"""

import argparse
import json
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
from integrations.rule_generator_common import flatten_alert_host, merge_into_bundle, mitre_defs_for, mitre_text, report, verify  # noqa: E402
if hasattr(sys.stdout, "reconfigure"):   # None under pythonw (the dashboard imports these)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

_IMPORTS = os.path.join(_ROOT, "XSIAM imports")
_PREFIX = "Linux — "
_DATASET = "linux_linux_raw"

# Endpoint-security / AV agents a "kill the EDR" sweep targets. Broader than the set the
# generator emits, so the rule generalises to a real estate. auditd is deliberately excluded
# (its own audit_tamper rule owns that signal).
_AGENTS = (r"falcon-sensor|crowdstrike|cortex-xdr|cortex-agent|traps_pmd|cb-response|cbagentd|"
           r"carbonblack|wazuh-agent|osqueryd|osquery|falcod?|sysdig|clamd|clamav|s1agent|"
           r"sentinelone|xagt|mdatp")

# Each rule carries its own field-extraction (common), comp aggregates and alert-field map,
# so the one generator holds dissimilar Linux detections (a sudo-command rule and an auditd
# EXECVE rule read different lines). The host prefix is shared.
_HOST = r'arrayindex(regextract(_raw_log, "^<\d+>\S+\s+(\S+)\s"), 0)'

# --- Kill-the-EDR: sudo COMMAND= line ---
#   <pri>TIMESTAMP HOST sudo:    user : TTY=pts/0 ; PWD=... ; USER=root ; COMMAND=<cmd>
# host/actor/command come off the one line; the targeted agent and whether the verb is a
# stop/kill/disable (not restart/status) are read off the command. actor_user is one-to-one
# with the group, so it rides in the `by` clause.
_KILL_EDR_COMMON = r'''| alter linux_host = ''' + _HOST + r''',
        actor_user = arrayindex(regextract(_raw_log, "sudo:\s+(\S+)\s+:\s"), 0),
        sudo_command = arrayindex(regextract(_raw_log, "COMMAND=(.*)$"), 0)
| alter security_agent = arrayindex(regextract(_raw_log, "COMMAND=.*?\b(''' + _AGENTS + r''')\b"), 0),
        kill_verb = arrayindex(regextract(_raw_log, "COMMAND=.*?\b(pkill|kill|systemctl (?:stop|disable))\b"), 0)
'''
_KILL_EDR_COMP = ("count() as event_count,\n"
                  "       values(security_agent) as agents,\n"
                  "       values(sudo_command) as commands,\n"
                  "       values(_raw_log) as events_seen,\n"
                  "       count_distinct(security_agent) as agents_targeted")
_KILL_EDR_ALERTS = {"agent_hostname": "linux_host", "actor_effective_username": "actor_user",
                    "action_evtlog_message": "commands"}

# --- LOLBin / GTFOBins shell-out: auditd EXECVE record (tag audispd) ---
# An interpreter/utility forks a shell or reads a secret; the shell-out argv is the signature
# and a0 is the binary. A `.` stands for a literal double quote and [^\x22] for "not a quote"
# (the repo's auditd-regex convention). auid lives on the sibling SYSCALL record, not here, so
# the rule keys on the host and names the audit event for the pivot to the actor. One attack
# usually tries several binaries in a burst; they are listed in `binaries`, one alert per host
# (keying on host + binary raised 4-5 alerts for one attack, 2026-12-17).
_LOLBIN_SIG = (r"BEGIN\{system\(|pty\.spawn\(|--checkpoint-action=exec=|:!/(?:usr/)?bin/|"
               r"system\(./(?:usr/)?bin/(?:sh|bash|dash)|-exec. a\d+=./(?:usr/)?bin/(?:sh|bash|dash)|"
               r"-ex. a\d+=.shell /(?:usr/)?bin/|xxd. a\d+=./etc/(?:shadow|passwd)")
_LOLBIN_COMMON = r'''| alter linux_host = ''' + _HOST + r''',
        lolbin = arrayindex(regextract(_raw_log, "argc=\d+ a0=.([^\x22]+)"), 0),
        lolbin_sig = arrayindex(regextract(_raw_log, "(''' + _LOLBIN_SIG + r''')"), 0)
'''
_LOLBIN_COMP = ("count() as event_count,\n"
                "       values(lolbin) as binaries,\n"
                "       values(lolbin_sig) as signatures,\n"
                "       values(_raw_log) as events_seen,\n"
                "       count_distinct(lolbin) as binaries_used")
_LOLBIN_ALERTS = {"agent_hostname": "linux_host", "actor_process_image_name": "binaries",
                  "action_evtlog_message": "events_seen"}

# --- Fileless memfd exec: auditd SYSCALL record whose exe is anonymous memory ---
# A process executed from a memfd shows exe="/memfd:<name> (deleted)" in the SYSCALL record,
# which (unlike EXECVE) also carries auid, so this rule keys on the actor. . = a literal quote.
_MEMFD_COMMON = r'''| alter linux_host = ''' + _HOST + r''',
        memfd_exe = arrayindex(regextract(_raw_log, "exe=.(/memfd:[^\x22]*)"), 0),
        proc_comm = arrayindex(regextract(_raw_log, "comm=.([^\x22]+)"), 0),
        actor_uid = arrayindex(regextract(_raw_log, "\bauid=(\d+)"), 0)
'''
_MEMFD_COMP = ("count() as event_count,\n"
               "       values(proc_comm) as process_names,\n"
               "       values(memfd_exe) as memfd_paths,\n"
               "       values(_raw_log) as events_seen")
_MEMFD_ALERTS = {"agent_hostname": "linux_host", "actor_process_image_name": "process_names",
                 "action_evtlog_message": "events_seen"}

# --- Credential-store harvest: sudo COMMAND= line (a REAL benign negative class exists here,
# unlike the EXECVE-surface rules -- admins run many sudo commands, just not against secrets).
# cred_cat labels which store the command reached for; a harvest spans two or more categories.
# The AWS-key signature matches a real key (AKIA + 16) OR the grep-for-keys pattern
# (AKIA[0-9A-Z]...), so it fires whether a key is present or someone is hunting for one.
_CRED_SIG = (r"/etc/(?:shadow|gshadow)|id_(?:rsa|ed25519|dsa|ecdsa)|"
             r"\.(?:aws/credentials|kube/config|git-credentials|netrc|docker/config)|"
             r"AKIA(?:[0-9A-Z]{16}|\[0-9A-Z\])|BEGIN.*PRIVATE.?KEY")
_CRED_COMMON = r'''| alter linux_host = ''' + _HOST + r''',
        actor_user = arrayindex(regextract(_raw_log, "sudo:\s+(\S+)\s+:\s"), 0),
        sudo_command = arrayindex(regextract(_raw_log, "COMMAND=(.*)$"), 0)
| alter cred_cat = if(sudo_command ~= "/etc/(?:shadow|gshadow)", "shadow_hash",
                   if(sudo_command ~= "id_(?:rsa|ed25519|dsa|ecdsa)", "ssh_private_key",
                   if(sudo_command ~= "\.(?:aws/credentials|kube/config|git-credentials|netrc|docker/config)", "cloud_cred",
                   if(sudo_command ~= "AKIA(?:[0-9A-Z]{16}|\[0-9A-Z\])", "aws_access_key",
                   if(sudo_command ~= "BEGIN.*PRIVATE.?KEY", "private_key_material", null)))))
'''
_CRED_COMP = ("count() as event_count,\n"
              "       values(cred_cat) as credential_types,\n"
              "       values(sudo_command) as commands,\n"
              "       values(_raw_log) as events_seen,\n"
              "       count_distinct(cred_cat) as credential_types_hit")
_CRED_ALERTS = {"agent_hostname": "linux_host", "actor_effective_username": "actor_user",
                "action_evtlog_message": "commands"}

# --- Process-memory dump: sudo COMMAND= reading /proc/<pid>/mem or gcore (real benign class) ---
_PROCMEM_COMMON = r'''| alter linux_host = ''' + _HOST + r''',
        actor_user = arrayindex(regextract(_raw_log, "sudo:\s+(\S+)\s+:\s"), 0),
        sudo_command = arrayindex(regextract(_raw_log, "COMMAND=(.*)$"), 0)
| alter dump_method = if(sudo_command ~= "\bgcore\b", "gcore",
                      if(sudo_command ~= "/proc/\d+/mem", "proc_mem_read", null)),
        target_pid = coalesce(arrayindex(regextract(sudo_command, "/proc/(\d+)/mem"), 0),
                              arrayindex(regextract(sudo_command, "gcore\s+(?:-o\s+\S+\s+)?(\d+)"), 0))
'''
_PROCMEM_COMP = ("count() as event_count,\n"
                 "       values(dump_method) as methods,\n"
                 "       values(target_pid) as target_pids,\n"
                 "       values(sudo_command) as commands,\n"
                 "       values(_raw_log) as events_seen")
_PROCMEM_ALERTS = {"agent_hostname": "linux_host", "actor_effective_username": "actor_user",
                   "action_evtlog_message": "commands"}

# --- Process masquerade: auditd SYSCALL with a bracketed kernel-thread comm but a real exe ---
# A genuine kernel thread has no backing file (exe="(null)") and never execs or opens sockets,
# so comm="[kworker/...]" with exe="/<real path>" is the invariant violation. SYSCALL carries
# auid, so the rule keys on the actor. . = a literal quote.
_MASQ_COMMON = r'''| alter linux_host = ''' + _HOST + r''',
        kthread_comm = arrayindex(regextract(_raw_log, "comm=.(\[[^\x22]+\])"), 0),
        proc_exe = arrayindex(regextract(_raw_log, "exe=.(/[^\x22]+)"), 0),
        actor_uid = arrayindex(regextract(_raw_log, "\bauid=(\d+)"), 0)
'''
_MASQ_COMP = ("count() as event_count,\n"
              "       values(kthread_comm) as kernel_thread_names,\n"
              "       values(proc_exe) as backing_files,\n"
              "       values(_raw_log) as events_seen")
_MASQ_ALERTS = {"agent_hostname": "linux_host", "actor_process_image_name": "kernel_thread_names",
                "action_evtlog_message": "events_seen"}

# --- PATH hijack: auditd record for a core command whose exe is outside a system bin dir ---
# comm is the core utility, exe is the resolved binary; a trojaned ls/ps/sudo resolves to /tmp,
# ~/.local/bin or /dev/shm instead of /bin or /usr/bin. The system-bin exclusion is a property
# of the shape (where the binary IS), not a per-estate exclusion.
_SYSBIN = r"^/(?:usr/(?:local/)?)?s?bin/"
_PATHHIJACK_COMMON = r'''| alter linux_host = ''' + _HOST + r''',
        proc_comm = arrayindex(regextract(_raw_log, "comm=.([^\x22]+)"), 0),
        proc_exe = arrayindex(regextract(_raw_log, "exe=.(/[^\x22]+)"), 0),
        actor_uid = arrayindex(regextract(_raw_log, "\bauid=(\d+)"), 0)
| alter hijacked_cmd = if(proc_comm in ("ls","ps","sudo","ssh","curl","wget","whoami","id","netstat","ss","cat","find"), proc_comm, null)
'''
_PATHHIJACK_COMP = ("count() as event_count,\n"
                    "       values(hijacked_cmd) as hijacked_commands,\n"
                    "       values(proc_exe) as exe_paths,\n"
                    "       values(_raw_log) as events_seen,\n"
                    "       count_distinct(hijacked_cmd) as distinct_commands")
_PATHHIJACK_ALERTS = {"agent_hostname": "linux_host", "actor_process_image_name": "hijacked_commands",
                      "action_file_name": "exe_paths", "action_evtlog_message": "events_seen"}

# --- PATH-LEVEL: multi-stage intrusion (kill chain) on one host ---
# Classify each line into the ATT&CK tactic it evidences (reusing the component rules'
# signatures), then fire when one host shows >=3 distinct tactics in an hour -- an active
# intrusion, not a single stray event. Benign hosts show 0-1 of these high-fidelity signals.
# Each line is classified once (first match wins). . = a literal quote, [^\x22] = not a quote.
_SIG_EVASION = (r"COMMAND=.*(?:pkill|kill|systemctl (?:stop|disable)).*(?:" + _AGENTS + r")|"
                r"ufw disable|systemctl (?:stop|disable --now) firewalld|setenforce 0|"
                r"auditctl -e 0|service auditd stop|truncate -s0 /var/log|"
                r"comm=.\[[^\x22]+\].*exe=./|"
                r"exe=.(?:/tmp|/dev/shm|/home/[^\x22/]+/\.local/bin)\S*/(?:ls|ps|sudo|ssh|curl|wget|whoami|id|netstat)")
_SIG_CRED = _CRED_SIG + r"|/proc/\d+/mem|\bgcore\b"
_SIG_EXEC = (r"BEGIN\{system\(|pty\.spawn\(|--checkpoint-action=exec=|:!/(?:usr/)?bin/|"
             r"exe=./memfd:|-exec. a\d+=./(?:usr/)?bin/(?:sh|bash|dash)")
_SIG_C2 = r"/dev/tcp/|curl -fsSL http|\)\s*\|\s*sh\b"
_SIG_PERSIST = r"crontab\[|systemctl enable --now|authorized_keys|tee -a /home/\S+/\.bashrc|/etc/cron\.d/"
_SIG_IMPACT = r"msr: Write to unrecognized MSR"

_KC_STAGES = [(_SIG_EVASION, "defense_evasion"), (_SIG_CRED, "credential_access"),
              (_SIG_EXEC, "execution"), (_SIG_C2, "command_and_control"),
              (_SIG_PERSIST, "persistence"), (_SIG_IMPACT, "impact")]


def _kc_classifier():
    expr = "null"
    for sig, label in reversed(_KC_STAGES):
        expr = f'if(_raw_log ~= "{sig}", "{label}",\n           {expr})'
    return expr


_KC_ANY = "(" + "|".join(sig for sig, _ in _KC_STAGES) + ")"
_KC_COMMON = r'''| alter linux_host = ''' + _HOST + r''',
        kc_actor = coalesce(arrayindex(regextract(_raw_log, "sudo:\s+(\S+)\s+:\s"), 0),
                            arrayindex(regextract(_raw_log, "\bauid=(\d+)"), 0),
                            arrayindex(regextract(_raw_log, "Accepted \S+ for (?:user )?(\S+) from"), 0))
| alter kc_stage = ''' + _kc_classifier() + '''
'''
_KC_COMP = ("count() as event_count,\n"
            "       count_distinct(kc_stage) as stages_seen,\n"
            "       values(kc_stage) as attack_stages,\n"
            "       values(kc_actor) as actors,\n"
            "       values(_raw_log) as events_seen")
_KC_ALERTS = {"agent_hostname": "linux_host", "actor_effective_username": "actors",
              "action_evtlog_message": "events_seen"}
_KC_MITRE = {"TA0112 - Defense Impairment": ["T1685 - Disable or Modify Tools"],
             "TA0006 - Credential Access": ["T1003 - OS Credential Dumping"],
             "TA0002 - Execution": ["T1059 - Command and Scripting Interpreter"],
             "TA0003 - Persistence": ["T1053.003 - Scheduled Task/Job: Cron"],
             "TA0040 - Impact": ["T1496 - Resource Hijacking"]}

# --- PATH-LEVEL (cross-host): lateral movement with attack activity ---
# One account logs into two or more hosts AND trips at least one attack-stage signal. Benign
# admins pivot across many hosts but never match the high-fidelity attack signatures (measured
# 0), so the attack-stage requirement -- not the host count -- is what keeps this out of the
# admin-jump-host false positives, and it needs no hardcoded server-subnet list. Attributed by
# username (the SSH Accepted line and the sudo attack commands both carry it).
_LAT_COMMON = r'''| alter linux_host = ''' + _HOST + r''',
        actor_user = coalesce(arrayindex(regextract(_raw_log, "Accepted \S+ for (?:user )?(\S+) from"), 0),
                              arrayindex(regextract(_raw_log, "sudo:\s+(\S+)\s+:\s"), 0)),
        is_login = if(_raw_log ~= "Accepted \S+ for (?:user )?\S+ from", 1, 0),
        attack_flag = if(_raw_log ~= "''' + _KC_ANY + r'''", 1, 0)
| alter login_host = if(is_login = 1, linux_host, null)
'''
_LAT_COMP = ("count() as event_count,\n"
             "       count_distinct(login_host) as hosts_logged_in,\n"
             "       sum(attack_flag) as attack_events,\n"
             "       values(login_host) as login_hosts,\n"
             "       values(_raw_log) as events_seen")
_LAT_ALERTS = {"actor_effective_username": "actor_user", "agent_hostname": "login_hosts",
               "action_evtlog_message": "events_seen"}

# --- CROSS-MODULE (cross-dataset): stolen Linux credential reused in a cloud/SaaS feed ---
# The identity-joined attack path: an actor with sudo on a Linux host reads ANOTHER user's
# credential/sync material (SSH key, cloud creds, rclone/.netrc, OneDrive mirror), naming that
# victim in the /home/<victim>/ path; the victim's account then pulls a burst of files out of
# SharePoint. The two feeds join on the VICTIM USERNAME, which is the compromised entity.
#
# This is the only rule here that unions two datasets, so it supplies its own full query
# (raw_query) instead of the single-dataset scaffold. Surfaces per dataset:
#   - linux_linux_raw: raw-body (regex on _raw_log), same as every other Linux rule here.
#   - msft_o365_sharepoint_online_raw: PARSED O365 Management Activity (native UserId/Operation/
#     ObjectId; _raw_log is empty on parsed rows) via the dedicated-UUID Cribl pipe.
# Both arms project the SAME columns (| fields ...) before the union so the schemas align.
# victim = Linux local username == the SharePoint UserId local-part (lowercased both sides).
# Threshold measured on the generators: benign Linux never names a /home/<victim>/secret path
# (0 in 23,734 benign lines) and benign SharePoint downloads peak at 2/user per window, while
# the exfil burst is 35-70 downloads -> sp_download_events >= 20 sits in a clean gap.
_XMOD_VICTIM = r"/home/([^/ ]+)/(?:\.ssh/|\.aws/|\.config/rclone|\.netrc|OneDrive)"
_XMOD_THEFT = r"/home/[^/ ]+/(?:\.ssh/id_|\.aws/credentials|\.config/rclone|\.netrc|OneDrive)"
_XMOD_QUERY = (
    'dataset = ' + _DATASET + '\n'
    '| filter _raw_log contains "COMMAND=" and _raw_log ~= "' + _XMOD_THEFT + '"\n'
    '| alter victim = lowercase(arrayindex(regextract(_raw_log, "' + _XMOD_VICTIM + '"), 0)),\n'
    '        source_linux_host = ' + _HOST + ',\n'
    '        theft_actor = arrayindex(regextract(_raw_log, "sudo:\\s+(\\S+)\\s+:\\s"), 0),\n'
    '        feed = "linux_cred_theft",\n'
    '        evidence = _raw_log\n'
    '| fields victim, source_linux_host, theft_actor, feed, evidence, _time\n'
    '| union (\n'
    '    dataset = msft_o365_sharepoint_online_raw\n'
    '    | filter Operation = "FileDownloaded"\n'
    '    | alter victim = lowercase(arrayindex(regextract(to_string(UserId), "([^@]+)@"), 0)),\n'
    '            source_linux_host = null,\n'
    '            theft_actor = null,\n'
    '            feed = "sharepoint_download",\n'
    '            evidence = to_string(ObjectId)\n'
    '    | fields victim, source_linux_host, theft_actor, feed, evidence, _time\n'
    '  )\n'
    '| filter victim != null and victim != ""\n'
    '| bin _time span = 1h\n'
    '| comp sum(if(feed = "linux_cred_theft", 1, 0)) as linux_theft_events,\n'
    '       sum(if(feed = "sharepoint_download", 1, 0)) as sp_download_events,\n'
    '       values(feed) as feeds_seen,\n'
    '       values(source_linux_host) as source_linux_hosts,\n'
    '       values(theft_actor) as theft_actors,\n'
    '       values(evidence) as events_seen\n'
    '       by _time, victim\n'
    '| filter linux_theft_events >= 1 and sp_download_events >= 20\n'
)
_XMOD_ALERTS = {"actor_effective_username": "victim", "agent_hostname": "source_linux_hosts",
                "action_evtlog_message": "events_seen"}
_XMOD_MITRE = {"TA0006 - Credential Access": ["T1552.001 - Unsecured Credentials: Credentials In Files"],
               "TA0010 - Exfiltration": ["T1567.002 - Exfiltration Over Web Service: Exfiltration to Cloud Storage"],
               "TA0005 - Stealth": ["T1078 - Valid Accounts"]}

# --- CROSS-MODULE: stolen Linux credential reused for a Duo (MFA) sign-in ---
# Sibling of the SharePoint join: the same Linux credential-theft arm, joined on the victim
# username to a SUCCESSFUL Duo authentication for that identity. duo_duo_raw is PARSED (HTTP
# collector + the "DUO Admin" pack) and the Duo Auth Logs v2 record keeps its JSON keys as
# columns, nested objects as JSON (user.name, access_device.ip, application.name), so the
# victim/ip/app come off json_extract_scalar(...) -- the same shape the shipped Windows rule
# uses on event_data. Benign Duo UNIX-app sign-ins come from INTERNAL addresses; the reuse
# here is a successful auth for a victim whose on-host secrets were just read. The ~0-benign
# Linux theft arm is the gate (0 theft lines in 34,896 benign), so theft>=1 AND duo_success>=1
# fires only in the attack window.
_XDUO_QUERY = (
    'dataset = ' + _DATASET + '\n'
    '| filter _raw_log contains "COMMAND=" and _raw_log ~= "' + _XMOD_THEFT + '"\n'
    '| alter victim = lowercase(arrayindex(regextract(_raw_log, "' + _XMOD_VICTIM + '"), 0)),\n'
    '        source_linux_host = ' + _HOST + ',\n'
    '        theft_actor = arrayindex(regextract(_raw_log, "sudo:\\s+(\\S+)\\s+:\\s"), 0),\n'
    '        feed = "linux_cred_theft",\n'
    '        evidence = _raw_log\n'
    '| fields victim, source_linux_host, theft_actor, feed, evidence, _time\n'
    '| union (\n'
    '    dataset = duo_duo_raw\n'
    '    | filter eventtype = "authentication" and result = "success"\n'
    '    | alter victim = lowercase(json_extract_scalar(user, "$.name")),\n'
    '            source_linux_host = null,\n'
    '            theft_actor = null,\n'
    '            feed = "duo_signin",\n'
    '            evidence = concat("Duo ", coalesce(json_extract_scalar(application, "$.name"), "auth"),\n'
    '                              " success from ", coalesce(json_extract_scalar(access_device, "$.ip"), "?"))\n'
    '    | fields victim, source_linux_host, theft_actor, feed, evidence, _time\n'
    '  )\n'
    '| filter victim != null and victim != ""\n'
    '| bin _time span = 1h\n'
    '| comp sum(if(feed = "linux_cred_theft", 1, 0)) as linux_theft_events,\n'
    '       sum(if(feed = "duo_signin", 1, 0)) as duo_success_events,\n'
    '       values(feed) as feeds_seen,\n'
    '       values(source_linux_host) as source_linux_hosts,\n'
    '       values(theft_actor) as theft_actors,\n'
    '       values(evidence) as events_seen\n'
    '       by _time, victim\n'
    '| filter linux_theft_events >= 1 and duo_success_events >= 1\n'
)
_XDUO_ALERTS = {"actor_effective_username": "victim", "agent_hostname": "source_linux_hosts",
                "action_evtlog_message": "events_seen"}
_XDUO_MITRE = {"TA0006 - Credential Access": ["T1552.001 - Unsecured Credentials: Credentials In Files"],
               "TA0005 - Stealth": ["T1078 - Valid Accounts"]}

# --- CROSS-MODULE (Windows-side footprint): Kerberos credential-replay burst from one source ---
# The AD leg of the Linux->AD lateral path (linux_to_ad_lateral) replays stolen creds to
# request Kerberos TGTs for MANY distinct users from one compromised host, so the DC logs a
# burst of 4768 for many accounts all from ONE source IP -- TGTs only: kinit-style replay asks
# for no service ticket afterwards. The Linux syslog never carries
# the host's own IP (and the victims are not named on the Linux side), so there is no queryable
# cross-dataset join key -- the detectable, high-fidelity signal is the Windows footprint:
# one source IP getting TGTs for >=3 distinct (non-machine) accounts in 10 minutes that it then
# requests NO service ticket for. The source IP is the pivot back to the compromised host.
# Why TGT-only: an AD-joined Linux server's own SSSD password logons are a 4768 followed by a
# 4769 for the server's host principal (krb5_validate), and a busy server legitimately sees 5+
# people in 10 minutes -- the old count of any 4768/4769 raised ~160 alerts a week, all from
# LogSim's 12 Linux servers. Measured 2026-12-16 over 7 days: of 6,763 source/10-minute windows
# holding a TGT-only account, every one held a single account except one 7-account burst.
# Also, 4769 names the account user@REALM while 4768 names it bare; the old count saw every
# person twice. tgt_user drops the realm.
# microsoft_windows_raw is PARSED (event_id native column, event_data a JSON column) -- fields
# via json_extract_scalar, exactly like the shipped "New Active Directory User Created" rule.
# Machine accounts (HOST$) legitimately request many tickets, so they are excluded by shape.
# Windows writes an IPv4 client as "::ffff:10.0.10.50" in 4768/4769; src_ip drops that prefix
# so the alert names the plain address and one host never splits into two sources
# (first fire-validated 2026-12-17, alert 1033983, showed the prefix in its title).
_XAD_QUERY = (
    'dataset = microsoft_windows_raw\n'
    '| filter event_id in ("4768", "4769")\n'
    '| alter src_ip = replace(json_extract_scalar(event_data, "$.IpAddress"), "::ffff:", ""),\n'
    '        tgt_user = arrayindex(split(lowercase(json_extract_scalar(event_data, "$.TargetUserName")), "@"), 0),\n'
    '        is_tgt = if(event_id = "4768", 1, 0),\n'
    '        is_tgs = if(event_id = "4769", 1, 0),\n'
    '        dc_host = computer_name\n'
    '| filter src_ip != null and src_ip != "" and src_ip != "-" and tgt_user != null\n'
    '        and tgt_user != "" and not (tgt_user ~= "\\$$")\n'
    '| bin _time span = 10m\n'
    '| comp sum(is_tgt) as tgts, sum(is_tgs) as tgss, values(dc_host) as dcs\n'
    '       by _time, src_ip, tgt_user\n'
    '| filter tgts > 0 and tgss = 0\n'
    '| alter dcs = arraystring(dcs, ", ")\n'
    '| comp count_distinct(tgt_user) as distinct_accounts,\n'
    '       sum(tgts) as ticket_requests,\n'
    '       values(tgt_user) as accounts,\n'
    '       values(dcs) as domain_controllers\n'
    '       by _time, src_ip\n'
    '| filter distinct_accounts >= 3\n'
)
_XAD_ALERTS = {"agent_hostname": "domain_controllers", "actor_effective_username": "accounts",
               "action_evtlog_message": "accounts"}
_XAD_MITRE = {
    "TA0006 - Credential Access": ["T1110.003 - Brute Force: Password Spraying",
                                   "T1558 - Steal or Forge Kerberos Tickets"],
}


# ═══ Wave 2: one single-technique rule per queued wip_ threat ═════════════════════════
# Each rule is ONE structured spec. _w2() renders it to the dict shape the rules above use
# (filter / common / post_filter / comp / threshold) and keeps the spec under "spec", which
# _local_validation/linux_threshold_measure.py replays in Python over a simulated benign
# stream (the module's real 15 s cadence, binned like the rule's `bin _time span`) and over
# each threat fired at a random phase. Every threshold below is read off that replay against
# the exact logic the tenant runs, and the numbers are recorded in the rule's own provenance.
_IP = r"\d{1,3}(?:\.\d{1,3}){3}"
# A command that WRITES the path that follows it: a write verb ahead of the path, or a shell
# redirect. The read-only twins (cat, grep, ls, last -f, utmpdump, visudo -c) never match.
_WRITE = r"(?:\b(?:tee|cp|mv|install|sed|dd|ln)\b.*|>>?\s*)"
# A command that EMPTIES or removes the path that follows it.
_ERASE = r"(?:\b(?:truncate|shred|rm|cp|dd|tee)\b.*|>\s*)"
_SUDO_ACTOR = ("actor_user", r"sudo:\s+(\S+)\s+:\s")
_SUDO_CMD = ("sudo_command", r"COMMAND=(.*)$")


def _rx(rx, numeric=False):
    """XQL for the first capture of rx (or the first of several rx that matches)."""
    rxs = list(rx) if isinstance(rx, (list, tuple)) else [rx]
    parts = [f'arrayindex(regextract(_raw_log, "{x}"), 0)' for x in rxs]
    expr = parts[0] if len(parts) == 1 else "coalesce(" + ", ".join(parts) + ")"
    return f"to_integer({expr})" if numeric else expr


def _w2_agg(alias, kind, field):
    if kind == "count":
        return f"count() as {alias}"
    if kind == "distinct":
        return f"count_distinct({field}) as {alias}"
    if kind == "countif":
        col, label = field
        return f'sum(if({col} = "{label}", 1, 0)) as {alias}'
    return f"{kind}({field}) as {alias}"          # values / sum / min / max


def _w2(event, threat, *, sig, fields, keys, aggs, when, span, alert_fields, classify=None,
        require=(), require_any=(), spread=None, stage=None, same=(), **meta):
    """stage = (extra_keys, aggs, when): a first comp by _time, keys and extra_keys whose
    surviving rows the main comp then aggregates (e.g. accounts that failed and never got in).
    same = [(field_a, field_b)]: keep a line only when both extractions are equal (e.g. the
    sudo actor is also the account the command targets)."""
    fields = [f if len(f) == 3 else (*f, False) for f in fields]
    common = "| alter linux_host = " + _HOST + "".join(
        f",\n        {n} = {_rx(rx, num)}" for n, rx, num in fields) + "\n"
    if spread:   # bin rewrites _time to the bin start: keep each event's own time for the spread
        common += "| alter event_time = _time\n"
    if classify:
        name, rules = classify
        expr = "null"
        for rx, label in reversed(rules):
            expr = f'if(_raw_log ~= "{rx}", "{label}",\n           {expr})'
        common += f"| alter {name} = {expr}\n"
    conds = [f"{f} != null" for f in require]
    if require_any:
        conds.append("(" + " or ".join(f"{f} != null" for f in require_any) + ")")
    conds += [f"{a} = {b}" for a, b in same]
    aggs = list(aggs)
    post_comp = None
    when = list(when)
    if spread:
        alias, max_s = spread
        aggs += [("first_seen", "min", "event_time"), ("last_seen", "max", "event_time")]
        post_comp = f'| alter {alias} = timestamp_diff(last_seen, first_seen, "SECOND")\n'
        when.append((alias, "<=", max_s))
    pre_comp = None
    if stage:
        s_keys, s_aggs, s_when = stage
        by = "".join(f", {k}" for k in list(keys) + list(s_keys))
        pre_comp = ("| comp " + ",\n       ".join(_w2_agg(*a) for a in s_aggs) + f"\n       by _time{by}\n"
                    + "| filter " + " and ".join(f"{a} {op} {v}" for a, op, v in s_when) + "\n")
        pre_comp += "".join(f'| alter {a} = arraystring({a}, "\\n")\n'
                            for a, kind, _ in s_aggs if kind == "values")
    spec = dict(sig=sig, fields=fields, classify=classify, require=tuple(require),
                require_any=tuple(require_any), keys=list(keys), aggs=aggs, when=when,
                span=span, spread=spread, stage=stage, same=[list(p) for p in same])
    return dict(
        pre_comp=pre_comp,
        event=event, threat=threat, spec=spec, keys=list(keys), span=span,
        filter=f'_raw_log ~= "{sig}"', common=common,
        post_filter=" and ".join(conds) or None,
        comp=",\n       ".join(_w2_agg(*a) for a in aggs),
        post_comp=post_comp,
        threshold=" and ".join(f"{a} {op} {v}" for a, op, v in when),
        metric=when[0][0], alert_fields=alert_fields, **meta)


def _inv(*lines, tune):
    return "".join(f"  - {ln}\n" for ln in lines) + f"  - Tune: {tune}"


_WAVE2 = [
    # ── Credential access: guessing ──────────────────────────────────────────────
    _w2("ssh_brute_force", "ssh_brute_force",
        title="SSH Password Brute Force from One Source",
        category="CREDENTIAL_ACCESS", tactic="TA0006 - Credential Access",
        techniques=["T1110.001 - Brute Force: Password Guessing"],
        # Failures against accounts that EXIST only: "for <one word> from" cannot match
        # "for invalid user X from" (RE2 has no lookahead, so the shape does the excluding).
        # An unknown name is enumeration, the username-spray rule's signal; counting it here
        # made a spray of 6+ names also raise this rule (offline cross-fire ~50%).
        sig=r"Failed (?:password|keyboard-interactive/pam) for \S+ from " + _IP + r" port",
        fields=[("src_ip", r"Failed \S+ for \S+ from (" + _IP + r") port"),
                ("target_user", r"Failed \S+ for (\S+) from")],
        require=["src_ip"], keys=["src_ip", "linux_host"],
        aggs=[("failed_attempts", "count", None), ("accounts_tried", "distinct", "target_user"),
              ("accounts", "values", "target_user"), ("events_seen", "values", "_raw_log")],
        when=[("failed_attempts", ">=", 6)], span="10m",
        alert_fields={"action_remote_ip": "src_ip", "agent_hostname": "linux_host",
                      "actor_effective_username": "accounts", "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="Repeated sshd password failures from one source is the canonical "
                         "brute-force detection (Cortex, fail2ban, every SIEM); SignalBench T1110.",
            observed="Internet-facing sshd is guessed around the clock; MaxAuthTries=6 splits each "
                     "run into connections of six tries until an account falls.",
            measured='Benign 14 simulated days (878,173 lines, every hour at peak): 842 failure lines against existing accounts, at most 2 per source+host per 10 min (admins mistyping from the shared jump host). Attack: median 14 failures against real accounts. >= 6 (one full MaxAuthTries connection): 0 benign windows, 95.7% of 300 fires at random bin phase; the misses spent their guesses on the nonexistent admin account. Username sprays (unknown names only) no longer raise this rule: 0 of 40, was about half.'),
        what="One source failed SSH password authentication against one Linux host many times "
             "within 10 minutes.",
        why="A person who mistypes a password fails once or twice and then gets in; a run of "
            "failures from one address is guessing, and an account that then succeeds is "
            "compromised.",
        investigate=_inv(
            "Read accounts for the names tried and events_seen for the failure lines.",
            "Check whether any Accepted line followed from src_ip on linux_host (a guessed "
            "account) and what that session did.",
            tune="exclude a known scanner or monitoring address on src_ip.")),

    _w2("ssh_user_spray", "ssh_user_spray",
        title="SSH Username Spray (Many Unknown Accounts) from One Source",
        category="CREDENTIAL_ACCESS", tactic="TA0006 - Credential Access",
        techniques=["T1110.003 - Brute Force: Password Spraying"],
        sig=r"Invalid user \S+ from " + _IP + r" port",
        fields=[("src_ip", r"Invalid user \S+ from (" + _IP + r") port"),
                ("tried_user", r"Invalid user (\S+) from")],
        require=["src_ip", "tried_user"], keys=["src_ip"],
        aggs=[("distinct_accounts", "distinct", "tried_user"), ("attempts", "count", None),
              ("accounts", "values", "tried_user"), ("target_hosts", "values", "linux_host"),
              ("events_seen", "values", "_raw_log")],
        when=[("distinct_accounts", ">=", 3)], span="10m",
        alert_fields={"action_remote_ip": "src_ip", "agent_hostname": "target_hosts",
                      "actor_effective_username": "accounts", "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="Many distinct unknown usernames from one source is the standard "
                         "account-enumeration / spray detection (Cortex, CrowdSec); SignalBench T1110.",
            observed="Spray bots walk a wordlist of default and service account names "
                     "(admin, oracle, git, postgres, ec2-user...) against every exposed sshd.",
            measured='Benign 14 simulated days (878,173 lines, every hour at peak): 938 invalid-user lines from internet scanners, at most 1 distinct name per source per 10 min. Attack 5-15 names reach sshd (ufw limit drops the rest). >= 3: 0 benign windows, 100% of 300 fires at random bin phase.'),
        what="One source tried many distinct account names that do not exist on a Linux host "
             "within 10 minutes.",
        why="Background scanners try one or two names and leave; walking a list of account "
            "names is enumeration ahead of a password spray.",
        investigate=_inv(
            "Read accounts for the wordlist and target_hosts for which servers were walked.",
            "Check whether src_ip went on to fail or succeed against a REAL account (the "
            "brute-force rule) on the same hosts.",
            tune="exclude an authorised external scanner on src_ip.")),

    _w2("su_brute", "su_brute",
        title="Repeated Failed su to Another Account (su Brute Force)",
        category="CREDENTIAL_ACCESS", tactic="TA0006 - Credential Access",
        techniques=["T1110.001 - Brute Force: Password Guessing"],
        sig=r"FAILED SU \(to \S+\) \S+ on ",
        fields=[("actor_user", r"FAILED SU \(to \S+\) (\S+) on "),
                ("target_account", r"FAILED SU \(to (\S+)\)")],
        require=["actor_user"], keys=["linux_host", "actor_user"],
        aggs=[("failed_su", "count", None), ("targets", "values", "target_account"),
              ("events_seen", "values", "_raw_log")],
        when=[("failed_su", ">=", 3)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actor_user",
                      "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="Repeated FAILED SU from one session is a recognised local password-"
                         "guessing detection (auditd/PAM monitoring); SignalBench T1110.",
            observed="Root is locked on Ubuntu and nobody carries the RHEL root password, so a "
                     "habitual `su -` fails once before sudo -i; guessing fails again and again.",
            measured='Benign 14 simulated days (878,173 lines, every hour at peak): 455 single failed `su -` (the habit before sudo -i), at most 1 per user+host per 10 min. Attack 3-6. >= 3: 0 benign windows, 99.0% of 300 fires at random bin phase (a minimal 3-try run split across a bin is the miss).'),
        what="One user failed `su` to another account (usually root) repeatedly on one Linux "
             "host within 10 minutes.",
        why="One failed `su -` is habit; several in a row is someone guessing the target "
            "account's password from an existing foothold.",
        investigate=_inv(
            "Read targets for the account being guessed and events_seen for the tries.",
            "Look for a successful `(to root)` su from actor_user afterwards and what ran in it.",
            tune="exclude a known break-glass account on actor_user.")),

    _w2("sudo_brute", "sudo_brute",
        title="Repeated sudo Password Failures (sudo Brute Force)",
        category="CREDENTIAL_ACCESS", tactic="TA0006 - Credential Access",
        techniques=["T1110.001 - Brute Force: Password Guessing"],
        sig=r"sudo:\s+\S+\s+:\s+\d+ incorrect password attempts?",
        fields=[("actor_user", r"sudo:\s+(\S+)\s+:\s+\d+ incorrect"),
                ("wrong_passwords_n", r":\s+(\d+) incorrect password attempt", True), _SUDO_CMD],
        require=["actor_user"], keys=["linux_host", "actor_user"],
        aggs=[("wrong_passwords", "sum", "wrong_passwords_n"), ("failed_rounds", "count", None),
              ("commands", "values", "sudo_command"), ("events_seen", "values", "_raw_log")],
        when=[("wrong_passwords", ">=", 4)], span="1h",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actor_user",
                      "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="sudo's own 'N incorrect password attempts' record is the standard "
                         "signal for sudo password guessing (auditd/PAM, Cortex); SignalBench T1110.",
            observed="An intruder holding a session but not the user's password guesses at the "
                     "sudo prompt three tries at a time; a person who mistypes gets in next try.",
            measured='Benign 14 simulated days (878,173 lines, every hour at peak): 27 sudo give-ups after one miss, at most 1 wrong password per user+host per hour. Attack 6-12 in 2-4 three-strike rounds. >= 4 per hour (more than one round): 0 benign windows, 100% of 300 fires at random bin phase; a 10-minute span missed two-round attacks split across a bin.'),
        what="One user gave sudo many wrong passwords on one Linux host within 10 minutes, "
             "across repeated three-strike rounds.",
        why="A mistyped sudo password succeeds on the next try and sudo only records a give-up; "
            "round after round of wrong passwords is someone without the password guessing it.",
        investigate=_inv(
            "Read commands for what sudo was asked to run and events_seen for the rounds.",
            "Check where actor_user's session came from (the sshd Accepted line) — a session "
            "whose owner cannot type their own password is a stolen session or key.",
            tune="exclude a known automation account on actor_user.")),

    _w2("internal_password_spray", "internal_password_spray",
        title="Password Spray Across Linux Servers from One Source",
        category="CREDENTIAL_ACCESS", tactic="TA0006 - Credential Access",
        techniques=["T1110.003 - Brute Force: Password Spraying"],
        sig=r"(?:Failed|Accepted) (?:password|keyboard-interactive/pam|publickey) for (?:invalid user )?\S+ from " + _IP + r" port",
        fields=[("src_ip", r"(?:Failed|Accepted) \S+ for (?:invalid user )?\S+ from (" + _IP + r") port"),
                ("target_user", r"(?:Failed|Accepted) \S+ for (?:invalid user )?(\S+) from")],
        classify=("outcome", [(r"\]: Failed ", "failed"), (r"\]: Accepted ", "ok")]),
        require=["src_ip", "target_user"], keys=["src_ip"],
        # Per account and server first: keep only accounts that failed there and never got in.
        # A person mistyping on the jump host signs in moments later; a spray does not.
        stage=(["target_user", "linux_host"],
               [("fails", "countif", ("outcome", "failed")), ("oks", "countif", ("outcome", "ok")),
                ("ev", "values", "_raw_log")],
               [("fails", ">=", 1), ("oks", "=", 0)]),
        aggs=[("accounts_tried", "distinct", "target_user"),
              ("servers_targeted", "distinct", "linux_host"), ("failures", "sum", "fails"),
              ("accounts", "values", "target_user"), ("servers", "values", "linux_host"),
              ("events_seen", "values", "ev")],
        when=[("accounts_tried", ">=", 3), ("servers_targeted", ">=", 2)],
        span="10m",
        alert_fields={"action_remote_ip": "src_ip", "agent_hostname": "servers",
                      "actor_effective_username": "accounts", "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="Few tries against many accounts, fanned across hosts from one source, is "
                         "the textbook spray shape (Cortex Identity Analytics); SignalBench T1110.003.",
            observed="An inside actor tries one shared password against a handful of domain "
                     "accounts on server after server, staying under the per-account lockout. "
                     "Counting only accounts that failed and never signed in keeps a jump "
                     "host's mistypes out.",
            measured='Benign 14 simulated days (878,173 lines, every hour at peak): admins on the shared jump hosts mistype and sign in moments later; a busier hour reaches 3-5 failed accounts per source, but at most 1 that never got in. Attack 3-6 accounts on 3-6 servers, none signing in. >= 3 accounts with no success and >= 2 servers (the second excludes single-host brute force): 0 benign windows, 99.3% of 300 fires at random bin phase.'),
        what="One source failed SSH password authentication for several different accounts on "
             "several different Linux servers within 10 minutes.",
        why="A brute force hammers one account on one host and a lockout is many tries on one "
            "account; the same source failing as several people across several servers is a "
            "spray that stays under lockout thresholds.",
        investigate=_inv(
            "Read accounts and servers for the spray's spread, and identify the asset at src_ip.",
            "Check every account in accounts for a later successful sign-in from src_ip.",
            tune="exclude a jump host only after confirming its fan-out is people, on src_ip.")),

    # ── Discovery ────────────────────────────────────────────────────────────────
    _w2("internal_ssh_scan", "internal_ssh_scan",
        title="SSH Sweep: One Source Touches Many Linux Servers Without Signing In",
        category="DISCOVERY", tactic="TA0007 - Discovery",
        techniques=["T1046 - Network Service Discovery"],
        sig=r"(?:Connection closed by|banner exchange: Connection from) " + _IP + r" port \d+",
        fields=[("src_ip", r"(?:Connection closed by|banner exchange: Connection from) (" + _IP + r") port")],
        require=["src_ip"], keys=["src_ip"],
        aggs=[("servers_touched", "distinct", "linux_host"), ("probes", "count", None),
              ("servers", "values", "linux_host"), ("events_seen", "values", "_raw_log")],
        when=[("servers_touched", ">=", 5)], span="10m", spread=("sweep_seconds", 60),
        alert_fields={"action_remote_ip": "src_ip", "agent_hostname": "servers",
                      "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="Many hosts' sshd seeing a bare, unauthenticated connection from one "
                         "source in seconds is a horizontal port sweep (Cortex Port Scan, NIDS).",
            observed="An inside workstation banner-grabs sshd across the server estate in seconds; "
                     "the monitoring check and the weekly credentialed scan touch one server at a time.",
            measured="Benign 14 simulated days (878,173 lines, every hour at peak): 9,758 bare-connection lines (monitoring probe, weekly credentialed scan, internet noise) reach up to 6 servers per source per 10 min but spread over 8-9 minutes; a busier monitoring cadence reaches 11 servers, still spread over 6+ minutes. Attack 6-12 servers in 2-11 s. >= 5 servers within <= 60 s (each event's own time, kept before binning): 0 benign windows, 100% of 300 fires at random bin phase."),
        what="One source opened bare SSH connections (no authentication attempt) to many Linux "
             "servers within seconds.",
        why="Monitoring probes and the vulnerability scanner reach servers one at a time, minutes "
            "apart; a sweep across the estate inside a minute is discovery ahead of lateral "
            "movement.",
        investigate=_inv(
            "Identify the asset at src_ip and whether it has any reason to reach these servers.",
            "Read servers for the sweep's spread and sweep_seconds for its speed.",
            "Check src_ip for follow-on sign-in attempts (password spray, brute force).",
            tune="exclude a scanner or monitoring host on src_ip.")),

    # ── Persistence ──────────────────────────────────────────────────────────────
    _w2("authorized_keys", "authorized_keys",
        title="SSH authorized_keys Written Through sudo",
        category="PERSISTENCE", tactic="TA0003 - Persistence",
        techniques=["T1098.004 - Account Manipulation: SSH Authorized Keys"],
        severity="SEV_030_MEDIUM",
        sig=r"COMMAND=.*" + _WRITE + r"\S*\.ssh/authorized_keys2?\b|type=PATH .*name=.[^\x22]*/\.ssh/authorized_keys",
        fields=[_SUDO_ACTOR, _SUDO_CMD,
                ("key_owner", [r"/home/([^/\s\x22]+)/\.ssh/authorized_keys", r"/(root)/\.ssh/authorized_keys"])],
        keys=["linux_host"],
        aggs=[("event_count", "count", None), ("actors", "values", "actor_user"),
              ("key_owners", "values", "key_owner"), ("commands", "values", "sudo_command"),
              ("events_seen", "values", "_raw_log")],
        when=[("event_count", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actors",
                      "action_file_name": "key_owners", "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="A write to an authorized_keys file is a top Linux persistence detection "
                         "(Elastic, auditd -w ~/.ssh, Cortex); SignalBench T1098.004.",
            observed="Intruders append their own key to root's authorized_keys and come back with "
                     "it later from somewhere else; keys are normally pushed by config management.",
            measured='Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines match, including 111 `sudo cat /root/.ssh/authorized_keys` reads and 2,195 Ansible authorized_key tasks. Attack 1-2 lines. >= 1: 100% of 300 fires at random bin phase.'),
        what="An authorized_keys file (root's or a user's) was written through sudo, or a write "
             "to one was recorded by auditd, on a Linux host.",
        why="Config management installs keys through its own module, not a sudo tee; a key "
            "written by hand is a back door that survives password resets.",
        investigate=_inv(
            "Read key_owners for whose keys changed and actors/commands for who wrote them.",
            "Look for a later 'Accepted publickey for <key_owner>' from a new source on linux_host.",
            tune="exclude a known key-rotation account on actors.")),

    _w2("cron_persistence", "cron_persistence",
        title="Cron Job Downloads and Executes a Payload",
        category="PERSISTENCE", tactic="TA0003 - Persistence",
        techniques=["T1053.003 - Scheduled Task/Job: Cron"],
        severity="SEV_030_MEDIUM",
        sig=(r"crontab\[\d+\]: \(\S+\) (?:REPLACE|BEGIN EDIT)|COMMAND=\S*crontab\s+(?:-u\s+\S+\s+)?-e\b|"
             r"CROND?\[\d+\]: \(\S+\) CMD \(.*(?:(?:curl|wget)\b.*\|\s*(?:ba|da)?sh\b|/dev/tcp/|"
             r"\bchmod\s+\+x\b|base64\s+-d.*\|\s*(?:ba)?sh)"),
        fields=[_SUDO_ACTOR, ("cron_command", r"CMD \((.*)\)\s*$")],
        classify=("cron_stage", [(r"CROND?\[\d+\]: \(\S+\) CMD \(", "payload_run"),
                                 (r"crontab", "crontab_edit")]),
        keys=["linux_host"],
        aggs=[("payload_runs", "countif", ("cron_stage", "payload_run")),
              ("crontab_edits", "countif", ("cron_stage", "crontab_edit")),
              ("cron_commands", "values", "cron_command"), ("actors", "values", "actor_user"),
              ("events_seen", "values", "_raw_log")],
        when=[("payload_runs", ">=", 1)], span="1h",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actors",
                      "action_evtlog_message": "cron_commands"},
        provenance=dict(
            corroborated="A cron job that pipes a download into a shell or opens /dev/tcp is a "
                         "standard Linux persistence/C2 detection (Elastic, Falco); SignalBench T1053.003.",
            observed="Intruders and coin-miner droppers install a root cron job that re-fetches "
                     "their payload every minute (curl|bash, wget && chmod +x, bash -i >& /dev/tcp).",
            measured='Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines match among 39,624 cron lines (run-parts, certbot, backups, workspace cleanup). Attack 1 payload run. >= 1: 100% of 300 fires at random bin phase. Also fires on the miner and on the kill-chain, ransomware and C2 chains, which carry the same dropper.'),
        what="A cron job on a Linux host downloaded and executed a payload (curl/wget piped to a "
             "shell, a fetched file made executable and run, or a /dev/tcp reverse shell).",
        why="Scheduled maintenance runs local scripts; a cron job that fetches code from the "
            "network and runs it is persistence for a dropper or a reverse shell. crontab_edits "
            "shows whether root's crontab was edited by hand in the same hour.",
        investigate=_inv(
            "Read cron_commands for the payload URL or C2 address and pivot on it in the "
            "firewall/proxy feeds.",
            "Check crontab_edits and actors for who installed the job, and remove it.",
            tune="exclude a vetted bootstrap job by its command on cron_commands.")),

    _w2("systemd_persistence", "systemd_persistence",
        title="systemd Unit File Written by Hand Through sudo",
        category="PERSISTENCE", tactic="TA0003 - Persistence",
        techniques=["T1543.002 - Create or Modify System Process: Systemd Service"],
        severity="SEV_030_MEDIUM",
        sig=(r"COMMAND=.*" + _WRITE + r"/etc/systemd/system/[^/\s]+\.(?:service|timer|socket|path)\b|"
             r"type=PATH .*name=./etc/systemd/system/[^\x22/]+\.(?:service|timer|socket|path).|"
             r"COMMAND=\S*systemctl\s+enable\s+--now\s+\S+"),
        fields=[_SUDO_ACTOR, _SUDO_CMD,
                ("unit_name", [r"/etc/systemd/system/([^/\s\x22]+)", r"systemctl\s+enable\s+--now\s+(\S+)"])],
        classify=("unit_action", [(r"systemctl\s+enable\s+--now", "unit_enable"),
                                  (r"/etc/systemd/system/", "unit_write")]),
        keys=["linux_host"],
        aggs=[("unit_writes", "countif", ("unit_action", "unit_write")),
              ("unit_enables", "countif", ("unit_action", "unit_enable")),
              ("units", "values", "unit_name"), ("actors", "values", "actor_user"),
              ("commands", "values", "sudo_command"), ("events_seen", "values", "_raw_log")],
        when=[("unit_writes", ">=", 1)], span="1h",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actors",
                      "action_file_name": "units", "action_evtlog_message": "commands"},
        provenance=dict(
            corroborated="A new unit file under /etc/systemd/system is a standard Linux persistence "
                         "detection (Elastic, auditd -w /etc/systemd); SignalBench T1543.002.",
            observed="Intruders write a service named like a system daemon, daemon-reload and "
                     "enable --now it; config management templates its units through its own module.",
            measured='Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines match, including 2,603 Ansible systemd-module tasks (agent units templated, daemon-reload, started). Attack 1-2 lines. >= 1: 100% of 300 fires at random bin phase.'),
        what="A systemd unit file under /etc/systemd/system was written through sudo (or a write "
             "recorded by auditd) on a Linux host; unit_enables shows whether it was then enabled.",
        why="Services are installed by packages and config management, not by a person typing "
            "tee into /etc/systemd/system; a hand-written unit is a persistent foothold that "
            "survives reboots.",
        investigate=_inv(
            "Read units for the unit name and commands for how it was written and enabled.",
            "Inspect the unit's ExecStart on linux_host and its network activity.",
            tune="exclude a known deployment account on actors.")),

    _w2("user_backdoor", "user_backdoor",
        title="Local Account Created with Root UID or Admin Group",
        category="PERSISTENCE", tactic="TA0003 - Persistence",
        techniques=["T1136.001 - Create Account: Local Account"],
        severity="SEV_030_MEDIUM",
        sig=(r"useradd\[\d+\]: new user: name=[^,]+, UID=0,|"
             r"useradd\[\d+\]: add '[^']+' to group '(?:sudo|wheel|root|adm)'|"
             r"COMMAND=\S*useradd\s+.*(?:-o\s+-u\s*0\b|-u\s*0\s+-o\b|-G\s+\S*\b(?:sudo|wheel|root)\b)"),
        fields=[_SUDO_ACTOR, _SUDO_CMD,
                ("new_account", [r"new user: name=([^,]+),", r"add '([^']+)' to group",
                                 r"COMMAND=\S*useradd\s.*\s(\S+)$"])],
        keys=["linux_host"],
        aggs=[("event_count", "count", None), ("new_accounts", "values", "new_account"),
              ("actors", "values", "actor_user"), ("commands", "values", "sudo_command"),
              ("events_seen", "values", "_raw_log")],
        when=[("event_count", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "new_accounts",
                      "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="A new local account with UID 0 or in sudo/wheel is a standard Linux "
                         "persistence detection (auditd, Cortex, Elastic); SignalBench T1136.001.",
            observed="Intruders add a plausibly named local admin (sysadm, supp0rt) or a second "
                     "UID 0 account, set its password and sign in with it later.",
            measured='Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines match, including SFTP partner onboarding (useradd -G sftponly, nologin) and Ansible system accounts (useradd -r). Attack 2 lines. >= 1: 100% of 300 fires at random bin phase.'),
        what="A local account was created with UID 0 or straight into the sudo/wheel/root admin "
             "group on a Linux host.",
        why="Domain users get admin rights through SSSD/AD groups and service accounts are "
            "created without a shell; a new local account with root's UID or admin rights is a "
            "back door that survives a domain password reset.",
        investigate=_inv(
            "Read new_accounts and commands; a second UID 0 account is never legitimate.",
            "Look for sign-ins by the new account and lock or remove it.",
            tune="exclude a provisioning account on actors.")),

    _w2("kernel_module_load", "kernel_module_load",
        title="Kernel Module Loaded from a Writable Path (LKM Rootkit)",
        category="PERSISTENCE", tactic="TA0003 - Persistence",
        techniques=["T1547.006 - Boot or Logon Autostart Execution: Kernel Modules and Extensions"],
        severity="SEV_040_HIGH",
        sig=(r"COMMAND=\S*\b(?:insmod|modprobe)\b\s+(?:-\S+\s+)*\S*(?:/tmp/|/var/tmp/|/dev/shm/|/home/)|"
             r"kernel: \S+: (?:loading out-of-tree module taints kernel|module verification failed: signature)|"
             r"type=PATH .*name=.(?:/tmp|/var/tmp|/dev/shm)/[^\x22]*\.ko."),
        fields=[_SUDO_ACTOR, _SUDO_CMD,
                ("module_name", [r"kernel: (\S+): (?:loading out-of-tree|module verification failed)",
                                 r"/([^/\s\x22]+)\.ko\b"])],
        keys=["linux_host"],
        aggs=[("event_count", "count", None), ("modules", "values", "module_name"),
              ("actors", "values", "actor_user"), ("commands", "values", "sudo_command"),
              ("events_seen", "values", "_raw_log")],
        when=[("event_count", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actors",
                      "action_file_name": "modules", "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="Unsigned/out-of-tree module loads and insmod from writable paths are "
                         "standard LKM-rootkit detections (Falco, Elastic, auditd); SignalBench T1547.006.",
            observed="Diamorphine/Reptile-class rootkits are insmod'ed from /tmp; the kernel "
                     "taints itself and logs the missing signature.",
            measured='Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines match, including 191 modprobe loads by name (br_netfilter, nf_conntrack). Attack 3-4 lines (insmod, taint, signature). >= 1: 100% of 300 fires at random bin phase.'),
        what="A kernel module was loaded from a writable path (/tmp, /var/tmp, /dev/shm, /home) "
             "or the kernel reported an unsigned out-of-tree module tainting it, on a Linux host.",
        why="In-tree modules are loaded by name with modprobe and are signed; a .ko loaded from a "
            "scratch directory, or one that fails signature checks, is how a kernel rootkit hides "
            "processes, files and connections from every tool on the host.",
        investigate=_inv(
            "Read modules for the module name; a vendor DKMS driver (e.g. a GPU or storage "
            "driver) taints the kernel legitimately, a random name from /tmp does not.",
            "Treat linux_host as untrusted: a loaded rootkit can hide from on-host tools.",
            tune="exclude a known DKMS module by name on modules.")),

    _w2("pam_backdoor", "pam_backdoor",
        title="PAM Stack or PAM Module Modified by Hand",
        category="CREDENTIAL_ACCESS", tactic="TA0006 - Credential Access",
        techniques=["T1556.003 - Modify Authentication Process: Pluggable Authentication Modules"],
        severity="SEV_040_HIGH",
        sig=(r"COMMAND=.*" + _WRITE + r"(?:/etc/pam\.d/|\S*/security/pam_[\w-]+\.so)|"
             r"type=PATH .*name=./etc/pam\.d/"),
        fields=[_SUDO_ACTOR, _SUDO_CMD,
                ("pam_file", r"(/etc/pam\.d/[^\s\x22]+|/\S*security/pam_[\w-]+\.so)")],
        keys=["linux_host"],
        aggs=[("event_count", "count", None), ("pam_files", "values", "pam_file"),
              ("actors", "values", "actor_user"), ("commands", "values", "sudo_command"),
              ("events_seen", "values", "_raw_log")],
        when=[("event_count", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actors",
                      "action_file_name": "pam_files", "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="Writes to /etc/pam.d or a pam_*.so are standard PAM-backdoor detections "
                         "(auditd -w /etc/pam.d, Elastic); SignalBench T1556.003.",
            observed="Intruders append a `sufficient` line (or swap pam_unix.so) so any password "
                     "is accepted and every typed password can be logged.",
            measured='Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines match, including 117 `grep pam_duo /etc/pam.d/sshd` reads. Attack 1-2 lines. >= 1: 100% of 300 fires at random bin phase.'),
        what="A PAM configuration file under /etc/pam.d or a PAM module (.so) was written by hand "
             "through sudo, or a write was recorded by auditd, on a Linux host.",
        why="PAM stacks are owned by packages and config-management templates; a hand edit can "
            "accept any password for any account and harvest the real ones.",
        investigate=_inv(
            "Read pam_files and commands, then diff the file on linux_host against the package's.",
            "Assume passwords used on linux_host since the edit are compromised.",
            tune="exclude a hardening account on actors only with a change ticket.")),

    _w2("ld_preload", "ld_preload",
        title="Global Library Preload File Written (/etc/ld.so.preload)",
        category="EVASION", tactic="TA0005 - Stealth",
        techniques=["T1574.006 - Hijack Execution Flow: Dynamic Linker Hijacking"],
        severity="SEV_040_HIGH",
        sig=r"COMMAND=.*" + _WRITE + r"/etc/ld\.so\.preload|type=PATH .*name=./etc/ld\.so\.preload.",
        fields=[_SUDO_ACTOR, _SUDO_CMD],
        keys=["linux_host"],
        aggs=[("event_count", "count", None), ("actors", "values", "actor_user"),
              ("commands", "values", "sudo_command"), ("events_seen", "values", "_raw_log")],
        when=[("event_count", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actors",
                      "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="Any write to /etc/ld.so.preload is a high-fidelity userland-rootkit "
                         "detection (Falco, Elastic, auditd); SignalBench T1574.006.",
            observed="Userland rootkits (Azazel, Jynx, libprocesshider) register their library in "
                     "ld.so.preload so it is mapped into every dynamically linked program.",
            measured='Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines match, including 139 `sudo cat /etc/ld.so.preload` reads. Attack 1-2 lines. >= 1: 100% of 300 fires at random bin phase.'),
        what="/etc/ld.so.preload was written through sudo, or a write to it was recorded by "
             "auditd, on a Linux host.",
        why="The file does not exist on a normal host; whatever library it names is loaded into "
            "every program, which is how a userland rootkit hides itself and hooks credentials.",
        investigate=_inv(
            "Read commands, then inspect /etc/ld.so.preload and the library it names on linux_host.",
            "Treat on-host tooling as untrusted (ps/ls/netstat are hooked).",
            tune="nothing benign writes this file; exclude only a known EDR agent on actors.")),

    _w2("sshd_backdoor_config", "sshd_backdoor_config",
        title="sshd Configuration Changed by Hand (Root Login or Extra Port)",
        category="PERSISTENCE", tactic="TA0003 - Persistence",
        techniques=["T1556 - Modify Authentication Process"],
        severity="SEV_030_MEDIUM",
        sig=(r"COMMAND=.*" + _WRITE + r"/etc/ssh/sshd_config|type=PATH .*name=./etc/ssh/sshd_config|"
             r"sshd\[\d+\]: Server listening on \S+ port (?:[013-9]\d*|2|2[013-9]\d*|22\d+)\b|"
             r"sshd\[\d+\]: error: Bind to port \d+ on \S+ failed"),
        fields=[_SUDO_ACTOR, _SUDO_CMD,
                ("alt_port", [r"Server listening on \S+ port (\d+)", r"Bind to port (\d+) on"])],
        classify=("sshd_stage", [(r"Server listening on|Bind to port", "alt_listener"),
                                 (r"sshd_config", "config_write")]),
        keys=["linux_host"],
        aggs=[("config_writes", "countif", ("sshd_stage", "config_write")),
              ("alt_listeners", "countif", ("sshd_stage", "alt_listener")),
              ("alt_ports", "values", "alt_port"), ("actors", "values", "actor_user"),
              ("commands", "values", "sudo_command"), ("events_seen", "values", "_raw_log")],
        when=[("config_writes", ">=", 1)], span="1h",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actors",
                      "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="Hand edits to sshd_config / sshd_config.d are a recognised SSH-backdoor "
                         "detection (auditd -w /etc/ssh, Elastic); SignalBench T1556.",
            observed="Intruders drop a config that re-enables PermitRootLogin and opens a second "
                     "port, restart sshd and come back as root; on RHEL the unlabelled port fails "
                     "to bind.",
            measured='Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines match, including 2,142 scanner `cat /etc/ssh/sshd_config` reads and Ansible template tasks with their sshd reloads. Attack 1-2 config writes. >= 1: 100% of 300 fires at random bin phase.'),
        what="sshd's configuration (sshd_config or a drop-in under sshd_config.d) was written by "
             "hand through sudo, or a write was recorded by auditd, on a Linux host; alt_ports "
             "shows any non-22 port sshd then listened on or failed to bind.",
        why="sshd's configuration is owned by config management and only read by scanners; a "
            "hand-written drop-in that opens root login or a second port is a back door.",
        investigate=_inv(
            "Read commands and alt_ports, then inspect /etc/ssh/sshd_config.d on linux_host.",
            "Look for a root sign-in after the restart and from where.",
            tune="exclude a hardening account on actors only with a change ticket.")),

    _w2("sudoers_nopasswd", "sudoers_nopasswd",
        title="sudoers File Written Outside visudo (Privilege Grant)",
        category="PRIVILEGE_ESCALATION", tactic="TA0004 - Privilege Escalation",
        techniques=["T1548.003 - Abuse Elevation Control Mechanism: Sudo and Sudo Caching"],
        severity="SEV_030_MEDIUM",
        sig=r"COMMAND=.*" + _WRITE + r"/etc/sudoers|type=PATH .*name=./etc/sudoers",
        fields=[_SUDO_ACTOR, _SUDO_CMD,
                ("sudoers_file", r"(/etc/sudoers(?:\.d/[^\s\x22]+)?)")],
        keys=["linux_host"],
        aggs=[("event_count", "count", None), ("sudoers_files", "values", "sudoers_file"),
              ("actors", "values", "actor_user"), ("commands", "values", "sudo_command"),
              ("events_seen", "values", "_raw_log")],
        when=[("event_count", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actors",
                      "action_file_name": "sudoers_files", "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="Writes to /etc/sudoers or sudoers.d are a standard privilege-escalation "
                         "persistence detection (auditd -w /etc/sudoers, Elastic); SignalBench T1548.003.",
            observed="Intruders drop a NOPASSWD:ALL rule into sudoers.d with tee, then check it "
                     "with visudo -cf so the file parses.",
            measured='Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines match, including 2,112 scanner `cat /etc/sudoers` reads and 98 `ls -l /etc/sudoers.d`. Attack 1-2 lines. >= 1: 100% of 300 fires at random bin phase.'),
        what="/etc/sudoers or a file under /etc/sudoers.d was written by hand through sudo, or a "
             "write was recorded by auditd, on a Linux host.",
        why="sudoers is managed by config management and edited interactively only through "
            "visudo; a tee into sudoers.d is a quiet, persistent grant of root.",
        investigate=_inv(
            "Read sudoers_files and commands, then read the file on linux_host for NOPASSWD rules.",
            "Check which account the rule grants and what it has run since.",
            tune="exclude a provisioning account on actors.")),

    _w2("account_manipulation", "account_manipulation",
        title="Service Account Armed for Interactive Use",
        category="PERSISTENCE", tactic="TA0003 - Persistence",
        techniques=["T1098 - Account Manipulation"],
        severity="SEV_030_MEDIUM",
        sig=(r"usermod\[\d+\]: change user '[^']+' shell from \S*(?:nologin|/false) to |"
             r"COMMAND=\S*usermod\s+(?:-\S+\s+)*-s\s+\S*/(?:ba|z|da|k|c|tc)?sh\s+\S+|"
             # XQL is case-insensitive here, so `usermod -U` would also match `-u <uid>`:
             # only the long --unlock form is used.
             r"COMMAND=\S*chage\s+.*-E\s*-1\b|COMMAND=\S*passwd\s+-u\s+\S+|COMMAND=\S*usermod\s+.*--unlock\b"),
        fields=[_SUDO_ACTOR, _SUDO_CMD,
                ("target_account", [r"change user '([^']+)'", r"COMMAND=\S.*\s(\S+)$"])],
        classify=("manip_step", [(r"chage\s", "expiry_cleared"),
                                 (r"passwd\s+-u\s|usermod\s+.*--unlock\b", "unlocked"),
                                 (r"shell from|usermod\s", "shell_enabled")]),
        require=["target_account"], keys=["linux_host", "target_account"],
        aggs=[("steps", "distinct", "manip_step"), ("event_count", "count", None),
              ("changes", "values", "manip_step"), ("actors", "values", "actor_user"),
              ("commands", "values", "sudo_command"), ("events_seen", "values", "_raw_log")],
        when=[("steps", ">=", 2)], span="1h",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "target_account",
                      "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="Giving a no-login account a shell and clearing its lock/expiry is a "
                         "recognised account-manipulation detection (auditd, Elastic); SignalBench T1098.",
            observed="Intruders revive a dormant or service account (svc_backup, deploy, postgres): "
                     "nologin -> /bin/bash, chage -E -1, passwd -u, then sign in as it.",
            measured='Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines match (usermod -aG docker for the deploy account, service-account password rotations). Attack 2-3 distinct steps. >= 2 steps: 100% of 300 fires at random bin phase.'),
        what="One account on a Linux host had two or more of: a no-login shell replaced by an "
             "interactive shell, its expiry cleared, its password unlocked — within an hour.",
        why="Service accounts are created without a shell and are not unlocked by hand; arming "
            "one for interactive login gives an intruder an inconspicuous account to return as.",
        investigate=_inv(
            "Read changes and commands for what was done to target_account.",
            "Look for sign-ins as target_account after the change; reset and re-lock it.",
            tune="exclude a provisioning account on actors.")),

    # ── Defense evasion ──────────────────────────────────────────────────────────
    _w2("audit_tamper", "audit_tamper",
        title="Linux Audit or Syslog Forwarding Disabled",
        category="EVASION", tactic="TA0112 - Defense Impairment",
        techniques=["T1685.004 - Disable or Modify Tools: Disable or Modify Linux Audit System Log"],
        severity="SEV_030_MEDIUM",
        sig=(r"COMMAND=\S*(?:auditctl\s+(?:-e\s*0|-D)\b|service\s+auditd\s+stop|"
             r"systemctl\s+(?:stop|disable|mask|kill)\s+(?:--now\s+)?(?:auditd|rsyslog|syslog-ng|systemd-journald)\b)|"
             r"type=CONFIG_CHANGE .*audit_enabled=0"),
        fields=[_SUDO_ACTOR, _SUDO_CMD],
        classify=("mechanism", [(r"audit_enabled=0|auditctl", "auditing_disabled"),
                                (r"auditd", "auditd_stopped"),
                                (r"rsyslog|syslog-ng|journald", "log_forwarding_stopped")]),
        keys=["linux_host"],
        aggs=[("event_count", "count", None), ("mechanisms", "values", "mechanism"),
              ("actors", "values", "actor_user"), ("commands", "values", "sudo_command"),
              ("events_seen", "values", "_raw_log")],
        when=[("event_count", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actors",
                      "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="auditctl -e 0, stopping auditd and stopping the syslog forwarder are "
                         "standard log-tampering detections (Cortex, Elastic); SignalBench T1562.012.",
            observed="Intruders blind the host before acting: auditing switched off in the kernel, "
                     "auditd stopped, or rsyslog stopped so nothing more reaches the collector.",
            measured='Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines match, including 210 `systemctl restart rsyslog` and Ansible rsyslog restarts. Attack 1-2 lines. >= 1: 100% of 300 fires at random bin phase.'),
        what="Kernel auditing was disabled (auditctl -e 0 / CONFIG_CHANGE audit_enabled=0), "
             "auditd was stopped, or the syslog forwarder was stopped by hand on a Linux host.",
        why="Restarts of rsyslog are routine; switching auditing off or stopping the forwarder "
            "is how an intruder makes the host go quiet before the real work. A host that stops "
            "sending logs right after this alert is the tell.",
        investigate=_inv(
            "Read mechanisms and commands; confirm linux_host is still sending logs.",
            "Treat the window after the alert as unobserved: pivot to firewall/EDR for linux_host.",
            tune="exclude a maintenance account on actors only with a change ticket.")),

    _w2("log_clearing", "log_clearing",
        title="Linux Authentication Logs or Journal Cleared",
        category="EVASION", tactic="TA0112 - Defense Impairment",
        techniques=["T1685.006 - Disable or Modify Tools: Clear Linux or Mac System Logs"],
        severity="SEV_030_MEDIUM",
        sig=(r"COMMAND=\S*journalctl\s+.*--vacuum-(?:time=\d+s|size=\d+[KM]?)\b|"
             r"COMMAND=.*" + _ERASE + r"/var/log/(?:auth\.log|secure|messages|syslog|audit/audit\.log)\b|"
             r"COMMAND=.*\bsed\s+-i\S*\s+.*/etc/r?syslog(?:-ng)?(?:\.conf|\.d/)|"
             r"type=PATH .*name=./var/log/(?:auth\.log|secure|messages|syslog|audit/audit\.log)."),
        fields=[_SUDO_ACTOR, _SUDO_CMD],
        classify=("method", [(r"vacuum", "journal_vacuumed"), (r"syslog(?:-ng)?(?:\.conf|\.d/)", "forwarding_rule_removed"),
                             (r"/var/log/", "log_file_erased")]),
        keys=["linux_host"],
        aggs=[("event_count", "count", None), ("methods", "values", "method"),
              ("actors", "values", "actor_user"), ("commands", "values", "sudo_command"),
              ("events_seen", "values", "_raw_log")],
        when=[("event_count", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actors",
                      "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="Truncating auth logs, vacuuming the journal to nothing and editing the "
                         "forwarding rule are standard log-clearing detections (Elastic, Cortex); "
                         "SignalBench T1070.002.",
            observed="Intruders cover their tracks with journalctl --vacuum-time=1s, truncate -s 0 "
                     "/var/log/auth.log, or sed out the @@collector line and restart rsyslog.",
            measured='Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines match, including 177 `journalctl --vacuum-size=2G` and 2,474 logrotate lines. Attack 1-2 lines. >= 1: 100% of 300 fires at random bin phase.'),
        what="Authentication/system logs were emptied, the journal was vacuumed to almost nothing, "
             "or the syslog forwarding rule was edited out, by hand on a Linux host.",
        why="Log housekeeping is size-based vacuums and logrotate; emptying the auth log or the "
            "journal by hand removes the record of what was just done.",
        investigate=_inv(
            "Read methods and commands; recover the lost window from the collector's copy.",
            "Pivot to what actors did on linux_host just before the clearing.",
            tune="exclude a housekeeping account on actors.")),

    _w2("wtmp_tamper", "wtmp_tamper",
        title="Binary Login Records (wtmp/btmp/lastlog) Cleared",
        category="EVASION", tactic="TA0112 - Defense Impairment",
        techniques=["T1685.006 - Disable or Modify Tools: Clear Linux or Mac System Logs"],
        severity="SEV_030_MEDIUM",
        sig=(r"COMMAND=.*" + _ERASE + r"/var/(?:log|run)/(?:wtmp|btmp|lastlog|utmp)\b|"
             r"type=PATH .*name=./var/(?:log|run)/(?:wtmp|btmp|lastlog|utmp)."),
        fields=[_SUDO_ACTOR, _SUDO_CMD,
                ("login_record", r"/var/(?:log|run)/(wtmp|btmp|lastlog|utmp)")],
        keys=["linux_host"],
        aggs=[("event_count", "count", None), ("login_records", "values", "login_record"),
              ("actors", "values", "actor_user"), ("commands", "values", "sudo_command"),
              ("events_seen", "values", "_raw_log")],
        when=[("event_count", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actors",
                      "action_file_name": "login_records", "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="Emptying wtmp/btmp/lastlog is a recognised anti-forensics detection "
                         "(auditd -w /var/log/wtmp, Elastic); SignalBench T1070.",
            observed="Intruders truncate the binary login records so `last`/`lastb` no longer show "
                     "their sessions or the failed attempts that preceded them.",
            measured='Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines match, including 370 reads of the login records (last -f btmp, utmpdump wtmp, lastb). Attack 1-2 lines. >= 1: 100% of 300 fires at random bin phase.'),
        what="A binary login record (wtmp, btmp, lastlog or utmp) was emptied or removed by hand "
             "on a Linux host.",
        why="These files are rotated by logrotate, never emptied by a person; clearing them "
            "erases who signed in and from where.",
        investigate=_inv(
            "Read login_records and commands; rebuild the session history from sshd lines "
            "in the collector.",
            "Pivot to actors' sessions on linux_host in the hour before.",
            tune="exclude a housekeeping account on actors.")),

    _w2("promiscuous_sniff", "promiscuous_sniff",
        title="Packet Capture of Credential Traffic Written to a Hidden or Temp File",
        category="CREDENTIAL_ACCESS", tactic="TA0006 - Credential Access",
        techniques=["T1040 - Network Sniffing"],
        severity="SEV_030_MEDIUM",
        sig=r"COMMAND=\S*\b(?:tcpdump|tshark|dumpcap)\b.*\s-w\s+\S+",
        fields=[_SUDO_ACTOR, _SUDO_CMD,
                ("capture_file", r"\s-w\s+(\S+)"),
                ("cred_port", r"\bport\s+(88|389|636|21|23|110|143|445|1433|1521|3306|5432)\b"),
                ("stash", r"\s-w\s+((?:/tmp|/var/tmp|/dev/shm)/\S*|\S*/\.[^/\s]+)")],
        require=["actor_user"], require_any=["cred_port", "stash"],
        keys=["linux_host", "actor_user"],
        aggs=[("event_count", "count", None), ("capture_files", "values", "capture_file"),
              ("cred_ports", "values", "cred_port"), ("commands", "values", "sudo_command"),
              ("events_seen", "values", "_raw_log")],
        when=[("event_count", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actor_user",
                      "action_file_name": "capture_files", "action_evtlog_message": "commands"},
        provenance=dict(
            corroborated="Packet captures of authentication protocols to a file are a standard "
                         "sniffing detection (Elastic, auditd execve); SignalBench T1040.",
            observed="Intruders capture Kerberos/LDAP/database/cleartext-protocol traffic to a "
                     "hidden file in /tmp or /dev/shm for offline credential extraction.",
            measured='Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines match, including 64 short on-screen `tcpdump -c 500 port 443` captures. Attack 1 line. >= 1: 100% of 300 fires at random bin phase.'),
        what="A packet capture was written to a file through sudo, filtered on a credential-"
             "bearing protocol port (Kerberos, LDAP, FTP, Telnet, POP/IMAP, SMB, databases) or "
             "saved to a hidden or temporary file, on a Linux host.",
        why="Troubleshooting captures are short, on the service's own port and read on screen; "
            "a capture of authentication traffic saved to a hidden scratch file is credential "
            "collection.",
        investigate=_inv(
            "Read commands for the capture filter and capture_files for where it was saved.",
            "Assume credentials for the protocols in cred_ports that crossed linux_host are exposed.",
            tune="exclude a network-engineering account on actor_user.")),
]


RULES = [
    dict(
        event="disable_security_tools",
        title="Endpoint Security Tooling Disabled (Kill the EDR)",
        category="EVASION", tactic="TA0112 - Defense Impairment",
        techniques=["T1685 - Disable or Modify Tools"],
        common=_KILL_EDR_COMMON, comp=_KILL_EDR_COMP, alert_fields=_KILL_EDR_ALERTS,
        # A sudo command that stops/kills/disables a known security agent. restart and status
        # do not match (kill_verb requires stop|disable|pkill|kill), so benign maintenance of
        # one agent is not caught here, and the >=3-distinct-agent threshold needs a sweep.
        filter=r'_raw_log ~= "COMMAND=.*?\b(pkill|kill|systemctl (?:stop|disable))\b" and '
               r'_raw_log ~= "\b(' + _AGENTS + r')\b"',
        post_filter="security_agent != null and kill_verb != null",
        keys=["linux_host", "actor_user"],
        threshold="agents_targeted >= 3", span="10m",
        provenance=dict(
            corroborated="Cortex XDR analytics and every major EDR flag this natively; "
                         "gocortexio SignalBench models it as T1562.001.",
            observed="CISA 2025 advisories name `pkill -f falcon-sensor` / `systemctl stop "
                     "wazuh-agent` the #1 precursor to Linux ransomware deployment."),
        what="One actor stopped, killed or disabled three or more distinct endpoint-security "
             "agents (EDR/AV) through sudo on one host within 10 minutes.",
        why="Disabling the security agents is the first move of nearly every Linux ransomware "
            "operator; a sweep across several agents by one account is not maintenance.",
    ),
    dict(
        event="lolbin_exec",
        title="Living-off-the-Land Binary Shell-Out",
        category="EXECUTION", tactic="TA0005 - Stealth",
        techniques=["T1218 - System Binary Proxy Execution",
                   "T1059.004 - Command and Scripting Interpreter: Unix Shell"],
        mitre_defs={"TA0005 - Stealth": ["T1218 - System Binary Proxy Execution"],
                    "TA0002 - Execution": ["T1059.004 - Command and Scripting Interpreter: Unix Shell"]},
        common=_LOLBIN_COMMON, comp=_LOLBIN_COMP, alert_fields=_LOLBIN_ALERTS,
        # auditd EXECVE record whose argv carries a living-off-the-land shell-out signature.
        # Matches the shell-out form (-exec /bin/sh, BEGIN{system(, pty.spawn(, ...), not the
        # binary, so benign find -exec rm / tar / awk are not caught.
        filter=r'_raw_log contains "type=EXECVE" and _raw_log ~= "' + _LOLBIN_SIG + r'"',
        post_filter="lolbin_sig != null",
        keys=["linux_host"],
        threshold="event_count >= 1", span="10m",
        provenance=dict(
            corroborated="Parent-process-anomaly / LOLBin abuse is flagged natively by "
                         "CrowdStrike, Defender, SentinelOne and Elastic; SignalBench T1218.",
            observed="GTFOBins documents these exact shell-out vectors; routinely used for "
                     "sudo privilege escalation and parent-heuristic evasion."),
        what="An interpreter or utility (awk, find, vim, python, perl, tar, gdb, xxd) spawned "
             "a shell or read a secret via a living-off-the-land shell-out, in an auditd "
             "EXECVE event.",
        why="These binaries almost never fork a shell in normal use; the shell-out argv is the "
            "signature of GTFOBins privilege escalation or parent-process evasion.",
    ),
    dict(
        event="memfd_exec",
        title="Fileless ELF Execution from Anonymous Memory (memfd)",
        category="EVASION", tactic="TA0005 - Stealth",
        techniques=["T1620 - Reflective Code Loading"],
        common=_MEMFD_COMMON, comp=_MEMFD_COMP, alert_fields=_MEMFD_ALERTS,
        # An execve SYSCALL whose exe is backed by an anonymous memfd. /memfd: specifically,
        # not any "(deleted)" path, so a binary updated while running is not caught.
        filter=r'_raw_log contains "type=SYSCALL" and _raw_log ~= "exe=./memfd:"',
        post_filter="memfd_exe != null",
        keys=["linux_host", "actor_uid"],
        threshold="event_count >= 1", span="10m",
        provenance=dict(
            corroborated="Elastic, Falco and Sysdig cover the memfd_create+fexecve pair "
                         "natively; gocortexio SignalBench models it as T1620.",
            observed="Fileless-ELF pattern of BPFDoor, Symbiote and most modern Linux implants; "
                     "the empty-name memfd is an eBPF/EDR fingerprint, auditd shows the execve "
                     "backed by /memfd:... (deleted)."),
        what="A process executed from an anonymous in-memory file (exe backed by /memfd:... "
             "(deleted)) — fileless ELF execution that leaves nothing on disk.",
        why="Running an ELF straight from a memfd bypasses on-disk AV/YARA and inotify watches; "
            "it is the hallmark of modern Linux implants (BPFDoor, Symbiote).",
    ),
    dict(
        event="credential_harvest",
        title="Sensitive Credential Store Harvest",
        category="CREDENTIAL_ACCESS", tactic="TA0006 - Credential Access",
        techniques=["T1552.001 - Unsecured Credentials: Credentials In Files",
                    "T1003.008 - OS Credential Dumping: /etc/passwd and /etc/shadow"],
        common=_CRED_COMMON, comp=_CRED_COMP, alert_fields=_CRED_ALERTS,
        # A sudo command that reads/copies/greps a secret store. The >=2-distinct-categories
        # threshold separates a harvest from a benign admin reading one file (the single
        # /etc/shadow read in sudo_shell trips one category, not two).
        filter=r'_raw_log contains "COMMAND=" and _raw_log ~= "(' + _CRED_SIG + r')"',
        post_filter="cred_cat != null",
        keys=["linux_host", "actor_user"],
        threshold="credential_types_hit >= 2", span="10m",
        provenance=dict(
            corroborated="Credential-file access / shadow-dump detection is widely shipped "
                         "(Cortex Analytics, auditd rules); SignalBench models T1552.001/T1003.008.",
            observed="Standard post-exploitation looting: /etc/shadow for offline cracking, "
                     "~/.ssh and ~/.aws for lateral movement and cloud pivots."),
        what="One actor read, copied or grepped two or more distinct secret stores (/etc/shadow, "
             "SSH private keys, cloud/kube credentials, AWS keys, PEM material) through sudo on "
             "one host within 10 minutes.",
        why="Reaching across several credential stores in one session is collection for "
            "offline cracking, lateral movement and cloud pivots, not routine administration.",
    ),
    dict(
        event="proc_mem_dump",
        title="Process Memory Dump for Credentials",
        category="CREDENTIAL_ACCESS", tactic="TA0006 - Credential Access",
        techniques=["T1003.007 - OS Credential Dumping: Proc Filesystem"],
        common=_PROCMEM_COMMON, comp=_PROCMEM_COMP, alert_fields=_PROCMEM_ALERTS,
        # A sudo command reading another process's memory (/proc/<pid>/mem) or gcore. maps-only
        # reads do not fire (dump_method requires mem or gcore); surface actor_user to exclude a
        # legitimate crash-debugging account.
        filter=r'_raw_log contains "COMMAND=" and _raw_log ~= "(/proc/\d+/mem|\bgcore\b)"',
        post_filter="dump_method != null",
        keys=["linux_host", "actor_user"],
        threshold="event_count >= 1", span="10m",
        provenance=dict(
            corroborated="/proc/<pid>/mem and gcore memory scraping is a recognised credential-"
                         "dump technique (Cortex/EDR, auditd rules); SignalBench models T1003.007.",
            observed="The Linux equivalent of LSASS dumping: ssh-agent, sshd and gnome-keyring "
                     "memory is scraped for decrypted keys, tokens and passwords."),
        what="An actor read another process's memory via /proc/<pid>/mem or gcore through sudo "
             "on one host — memory scraping for credentials.",
        why="Process memory holds decrypted keys, tokens and passwords (ssh-agent, sshd, "
            "keyring); dumping it is credential theft, not administration.",
    ),
    dict(
        event="process_masquerade",
        title="Process Masquerading as a Kernel Thread",
        category="EVASION", tactic="TA0005 - Stealth",
        techniques=["T1036.003 - Masquerading: Rename Legitimate Utilities"],
        common=_MASQ_COMMON, comp=_MASQ_COMP, alert_fields=_MASQ_ALERTS,
        # A SYSCALL whose comm is a bracketed kernel-thread name but whose exe is a real file.
        # Genuine kernel threads have exe="(null)", so the exe=/ requirement excludes them.
        filter=r'_raw_log contains "type=SYSCALL" and _raw_log ~= "comm=.\[[^\x22]+\]" and '
               r'_raw_log ~= "exe=./"',
        post_filter="kthread_comm != null and proc_exe != null",
        keys=["linux_host", "actor_uid"],
        threshold="event_count >= 1", span="10m",
        provenance=dict(
            corroborated="Kernel-thread-name masquerade with a userspace backing is a recognised "
                         "evasion (Falco, auditd rules); gocortexio SignalBench models T1036.003.",
            observed="Linux implants rename themselves to [kworker/...] / [kthreadd] to hide in "
                     "`ps`; the userspace exe and socket activity break the kernel-thread invariant."),
        what="A process with a kernel-thread name (e.g. [kworker/0:0]) executed from, or ran "
             "with, a real userspace backing file — a masquerade, since genuine kernel threads "
             "have no backing file.",
        why="Naming a userspace implant after a kernel worker hides it from eyeballing `ps`; the "
            "real exe and the syscalls it makes (exec, sockets) are activity no kworker performs.",
    ),
    dict(
        event="path_hijack",
        title="Core Command Run from Outside a System Bin Directory (PATH Hijack)",
        category="EVASION", tactic="TA0005 - Stealth",
        techniques=["T1574.007 - Hijack Execution Flow: Path Interception by PATH Environment Variable"],
        common=_PATHHIJACK_COMMON, comp=_PATHHIJACK_COMP, alert_fields=_PATHHIJACK_ALERTS,
        # A core system command (comm) whose exe resolves outside a system bin directory. Normal
        # ls/ps/sudo always resolve to /bin or /usr/bin, so the _SYSBIN exclusion leaves only the
        # trojaned copies in /tmp, ~/.local/bin, /dev/shm, etc.
        filter=r'_raw_log contains "type=SYSCALL" and '
               r'_raw_log ~= "comm=.(?:ls|ps|sudo|ssh|curl|wget|whoami|id|netstat|ss|cat|find)\b"',
        post_filter=r'hijacked_cmd != null and proc_exe != null and not (proc_exe ~= "' + _SYSBIN + r'")',
        keys=["linux_host", "actor_uid"],
        threshold="event_count >= 1", span="10m",
        provenance=dict(
            corroborated="Common-command-from-non-standard-path is a recognised PATH-hijack / "
                         "trojan-binary detection (Elastic, auditd rules); SignalBench T1574.007.",
            observed="Trojan wrappers for ls/ps/sudo/ssh in a PATH-preceding directory intercept "
                     "commands for logging, credential capture and privilege escalation."),
        what="A core system command (ls, ps, sudo, ssh, …) was executed from a binary outside "
             "any system bin directory (e.g. /tmp, ~/.local/bin, /dev/shm) — a PATH hijack.",
        why="These utilities always live in /bin or /usr/bin; a copy run from a writable "
            "directory ahead of them in PATH is command interception, not normal execution.",
    ),
    dict(
        event="multistage_intrusion",
        # The attack path(s) that fire this rule (on-demand fire maps them here).
        threats=["linux_ransomware_chain", "linux_fileless_implant"],
        title="Multi-Stage Intrusion on a Linux Host (Kill Chain)",
        category="TAMPERING", tactic="TA0112 - Defense Impairment",
        techniques=["T1685 - Disable or Modify Tools",
                   "T1003 - OS Credential Dumping",
                   "T1059 - Command and Scripting Interpreter",
                   "T1053.003 - Scheduled Task/Job: Cron",
                   "T1496 - Resource Hijacking"],
        severity="SEV_030_MEDIUM", mitre_defs=_KC_MITRE,
        common=_KC_COMMON, comp=_KC_COMP, alert_fields=_KC_ALERTS,
        # Pre-select lines matching any stage signature, classify each into its ATT&CK tactic,
        # then require >=3 distinct tactics on one host in the window. This is the path-level
        # detection: it fires on all three attack paths (ransomware chain, fileless implant,
        # cred-theft-to-lateral) and on any real multi-stage intrusion, where the component
        # rules each see only their own slice.
        filter='_raw_log ~= "' + _KC_ANY + '"',
        post_filter="kc_stage != null",
        keys=["linux_host"],
        threshold="stages_seen >= 3", span="1h",
        provenance=dict(
            corroborated="Multi-tactic co-occurrence on one host is the standard kill-chain "
                         "correlation (XSIAM case-grouping, SOC runbooks); SignalBench chains it.",
            observed="Linux ransomware and implant operators run exactly this sequence -- disable "
                     "defenses, steal credentials, execute, persist, impact -- within minutes."),
        what="One Linux host showed three or more distinct ATT&CK tactics (defense evasion, "
             "credential access, execution, C2, persistence, impact) within an hour.",
        why="A single host exhibiting several kill-chain stages together is an active, "
            "multi-stage intrusion, not isolated noise; the attack_stages field shows the chain.",
    ),
    dict(
        event="lateral_with_attack",
        # The attack path(s) that fire this rule (on-demand fire maps them here).
        threats=["linux_cred_theft_lateral", "linux_killchain"],
        title="Lateral Movement with Attack Activity (Cross-Host Chain)",
        category="LATERAL_MOVEMENT", tactic="TA0008 - Lateral Movement",
        techniques=["T1021.004 - Remote Services: SSH", "T1570 - Lateral Tool Transfer"],
        severity="SEV_030_MEDIUM",
        mitre_defs={"TA0008 - Lateral Movement": ["T1021.004 - Remote Services: SSH"],
                    "TA0006 - Credential Access": ["T1003 - OS Credential Dumping"]},
        common=_LAT_COMMON, comp=_LAT_COMP, alert_fields=_LAT_ALERTS,
        # Pre-select SSH accepts and any attack-stage line; attribute by username; fire when one
        # account both logged into >=2 hosts and tripped >=1 attack-stage signal in the window.
        # The attack_events requirement is the false-positive guard against benign admin pivots.
        filter='_raw_log ~= "Accepted \\S+ for " or _raw_log ~= "' + _KC_ANY + '"',
        post_filter="actor_user != null",
        keys=["actor_user"],
        threshold="hosts_logged_in >= 2 and attack_events >= 1", span="1h",
        provenance=dict(
            corroborated="Correlating an account's cross-host logins with hands-on-keyboard "
                         "attack activity is standard lateral-movement detection; SignalBench "
                         "models SSH lateral movement (T1021.004).",
            observed="After stealing a key or password, operators reuse it to pivot server to "
                     "server; the pivot plus credential/execution activity is the hands-on chain."),
        what="One account logged into two or more Linux hosts and also triggered at least one "
             "attack-stage signal (credential access, execution, defense evasion, persistence) "
             "within an hour.",
        why="Benign admins pivot across many hosts but do not trip the attack signatures; a "
            "pivoting account that also runs hands-on-keyboard attack activity is an intrusion "
            "spreading laterally. Tune by excluding a known automation account on actor_user.",
    ),
    dict(
        event="stolen_cred_cloud_reuse",
        # The attack path(s) that fire this rule (on-demand fire maps them here).
        threats=["linux_exfil_to_sharepoint"],
        title="Stolen Linux Credential Reused in Cloud Storage (Cross-Module Identity Compromise)",
        category="EXFILTRATION", tactic="TA0006 - Credential Access",
        techniques=["T1552.001 - Unsecured Credentials: Credentials In Files",
                   "T1567.002 - Exfiltration Over Web Service: Exfiltration to Cloud Storage",
                   "T1078 - Valid Accounts"],
        severity="SEV_030_MEDIUM", mitre_defs=_XMOD_MITRE,
        raw_query=_XMOD_QUERY, alert_fields=_XMOD_ALERTS, keys=["victim"], span="1h",
        sources_note=(
            "Sources: linux_linux_raw (raw-body, regex on _raw_log) JOINED to "
            "msft_o365_sharepoint_online_raw (parsed O365 Management Activity: native "
            "UserId/Operation/ObjectId) on the victim username. Threshold measured on the "
            "generators (benign Linux secret-theft 0/23,734 lines; benign SharePoint downloads "
            "<=2/user/window; exfil burst 35-70)."),
        provenance=dict(
            corroborated="Correlating on-host credential theft with that identity's downstream "
                         "cloud/SaaS activity is standard identity-threat (ITDR) detection; "
                         "gocortexio SignalBench models both legs (T1552.001, T1567.002).",
            observed="LogSim attack path linux_exfil_to_sharepoint (modules/linux_auth.py -> "
                     "sharepoint_exfil bus -> o365_sharepoint): an actor reads a victim's cloud-"
                     "sync creds via sudo, then the victim's account bulk-downloads from SharePoint."),
        what="One victim identity had its credential/sync material read through sudo on a Linux "
             "host (SSH key, cloud creds, rclone/.netrc, OneDrive mirror) AND, within the hour, "
             "that same identity pulled 20 or more files out of SharePoint — a stolen on-host "
             "credential reused to exfiltrate the victim's cloud data.",
        why="Neither leg is conclusive alone, but the same username being looted on a Linux host "
            "and then mass-downloading from SharePoint in the same window is a credential-theft-"
            "to-exfiltration chain across two data sources — a high-fidelity identity compromise.",
        investigate=(
            "  - Read theft_actors for WHO ran the sudo credential reads on source_linux_hosts, "
            "and events_seen for the exact sudo lines and the downloaded ObjectIds.\n"
            "  - Confirm whether the victim identity legitimately operates on that Linux host; a "
            "third party reading /home/<victim>/.ssh or .aws is theft, not self-service.\n"
            "  - Pivot on the victim username to their other feeds in the window (Duo/Entra sign-"
            "ins from new locations, mailbox rules, further SharePoint/OneDrive sharing).\n"
            "  - Tune by excluding a known backup/sync service account on the victim field."),
    ),
    dict(
        event="stolen_cred_duo_reuse",
        # The attack path(s) that fire this rule (on-demand fire maps them here).
        threats=["linux_cred_to_cloud"],
        title="Stolen Linux Credential Reused for an MFA Sign-In (Cross-Module Identity Compromise)",
        category="CREDENTIAL_ACCESS", tactic="TA0006 - Credential Access",
        techniques=["T1552.001 - Unsecured Credentials: Credentials In Files",
                   "T1078 - Valid Accounts"],
        severity="SEV_030_MEDIUM", mitre_defs=_XDUO_MITRE,
        raw_query=_XDUO_QUERY, alert_fields=_XDUO_ALERTS, keys=["victim"], span="1h",
        sources_note=(
            "Sources: linux_linux_raw (raw-body, regex on _raw_log) JOINED to duo_duo_raw "
            "(parsed Duo Auth Logs v2: json_extract_scalar on user/access_device/application) "
            "on the victim username. The ~0-benign Linux credential-theft arm is the gate "
            "(0 theft lines in 34,896 benign); benign Duo UNIX sign-ins are internal."),
        provenance=dict(
            corroborated="Tying on-host credential theft to that identity's MFA sign-in is "
                         "standard identity-threat (ITDR) correlation; gocortexio SignalBench "
                         "models the theft leg (T1552.001).",
            observed="LogSim attack path linux_cred_to_cloud (modules/linux_auth.py -> "
                     "duo_unix_auth bus -> cisco_duo): an actor reads a victim's SSH/cloud creds "
                     "via sudo, then the victim authenticates via Duo from a rare external IP."),
        what="One victim identity had its credential material read through sudo on a Linux host "
             "(SSH key, cloud creds, rclone/.netrc, OneDrive mirror) AND, within the hour, that "
             "same identity completed a successful Duo (MFA) authentication — a stolen on-host "
             "credential reused to sign in as the victim.",
        why="The on-host theft and a successful MFA sign-in for the same username in one window "
            "is credential theft followed by reuse across two data sources; benign Duo UNIX "
            "sign-ins come from internal addresses, and the theft leg never fires benignly.",
        investigate=(
            "  - Read theft_actors for WHO ran the sudo credential reads on source_linux_hosts, "
            "and events_seen for the sudo lines and the Duo app/source-IP of the sign-in.\n"
            "  - Confirm the Duo sign-in's source IP and device against the victim's norm; a "
            "UNIX-app Duo success from an external address is itself anomalous.\n"
            "  - Pivot on the victim username to their other feeds in the window (SharePoint/"
            "OneDrive downloads, Entra sign-ins, mailbox rules).\n"
            "  - Tune by excluding a known automation/service identity on the victim field."),
    ),
    dict(
        event="kerberos_replay_burst",
        # The attack path(s) that fire this rule (on-demand fire maps them here).
        threats=["linux_to_ad_lateral"],
        title="Kerberos Ticket Requests for Many Accounts from One Source (Credential Replay)",
        prefix="Windows — ",
        category="CREDENTIAL_ACCESS", tactic="TA0006 - Credential Access",
        techniques=["T1110.003 - Brute Force: Password Spraying",
                    "T1558 - Steal or Forge Kerberos Tickets"],
        severity="SEV_030_MEDIUM", mitre_defs=_XAD_MITRE,
        raw_query=_XAD_QUERY, alert_fields=_XAD_ALERTS, keys=["src_ip"], span="10m",
        sources_note=(
            "Source: microsoft_windows_raw (parsed Security channel: native event_id, event_data "
            "a JSON column -> json_extract_scalar for TargetUserName/IpAddress), same surface as "
            "the shipped 'New Active Directory User Created' rule. Single-dataset: the Linux host "
            "IP is not carried in linux_linux_raw, so src_ip is the pivot back to the host."),
        provenance=dict(
            corroborated="One source requesting Kerberos tickets for many distinct accounts is a "
                         "recognised credential-replay / password-spray pattern (Cortex Identity "
                         "Analytics, AD monitoring); gocortexio SignalBench models Kerberos abuse.",
            observed="LogSim attack path linux_to_ad_lateral (modules/linux_auth.py -> "
                     "kerberos_password_logon bus -> windows_events): a compromised Linux host "
                     "replays stolen creds, so the DC logs TGT-only 4768s for 5-7 victims from "
                     "one IP.",
            measured="2026-12-16, 7 days: 6,763 source/10-minute windows held a TGT-only account; "
                     "all but one held exactly one (the other: 7, a workstation). Benign SSSD "
                     "logons always pair 4768 with a 4769 and never count."),
        what="One source IP obtained Kerberos TGTs (4768) for three or more distinct non-machine "
             "accounts within 10 minutes without requesting a service ticket (4769) for any of "
             "them — kinit-style credential replay / validation from a single host against "
             "Active Directory.",
        why="A real logon gets a TGT and then uses it (a 4769 for the machine or a service). TGTs "
            "for several accounts that are never used are passwords being tested or replayed "
            "from a compromised host (e.g. a Linux server replaying stolen passwords). The "
            "source IP is the pivot to that host.",
        investigate=(
            "  - Read accounts for the distinct identities targeted and domain_controllers for "
            "which DC logged the burst.\n"
            "  - Identify the asset at src_ip; a non-Windows server (e.g. a Linux host) spraying "
            "Kerberos is a strong compromise indicator — pivot to its on-host activity.\n"
            "  - Correlate the targeted accounts with any on-host credential theft in the same "
            "window (the stolen-credential rules).\n"
            "  - Tune by excluding a known AAA/SSO/jump host that legitimately brokers Kerberos "
            "for many users, on the src_ip field."),
    ),
]
RULES += _WAVE2


# ═══ Wave 3: the remaining single-technique wip_ threats ═══════════════════════════════
# Same method as wave 2. The two multi-stage chains (ransomware precursor, fileless implant)
# get no rule here: the wave-1 kill-chain and memfd rules are their detectors.
_PRIV = r"(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|127\.)"
_DMZ = r"10\.0\.10\.\d{1,3}"           # published web/SFTP servers (config linux_auth_config hosts)
_SUDO_LINE = r"sudo:\s+\S+ : (?:user NOT in sudoers ; )?TTY=\S+ ; PWD=\S+ ; USER=root ; COMMAND="
_SETUID_BINS = r"(?:sudo|sudoedit|pkexec|su|chsh|chfn|passwd|newgrp|gpasswd|mount|umount|fusermount3?|polkit-agent-helper-1)"

_WAVE3 = [
    _w2("root_ssh_external", "root_ssh_external",
        title="root Signed In over SSH from an Internet Address",
        category="INFILTRATION", tactic="TA0001 - Initial Access",
        techniques=["T1078.003 - Valid Accounts: Local Accounts"],
        severity="SEV_040_HIGH",
        sig=r"Accepted (?:password|keyboard-interactive/pam|publickey) for root from " + _IP + r" port",
        fields=[("src_ip", r"Accepted \S+ for root from (" + _IP + r") port"),
                ("auth_method", r"Accepted (\S+) for root from")],
        classify=("src_scope", [(r"for root from " + _PRIV, "internal"), (r"for root from ", "external")]),
        require=["src_ip"], keys=["linux_host", "src_ip"],
        aggs=[("external_logins", "countif", ("src_scope", "external")),
              ("methods", "values", "auth_method"), ("events_seen", "values", "_raw_log")],
        when=[("external_logins", ">=", 1)], span="10m",
        alert_fields={"action_remote_ip": "src_ip", "agent_hostname": "linux_host",
                      "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="Direct root logins from the internet are a CIS benchmark violation "
                         "(PermitRootLogin no) and a standard SIEM detection; SignalBench T1078.",
            observed="Internet-facing hosts left with PermitRootLogin yes are taken over by "
                     "credential-stuffing bots that then sign in as root with the guessed password.",
            measured="Benign 14 simulated days (878,173 lines, every hour at peak): 0 root sign-ins from a public address (root keys from the management network do not match). Attack 1 Accepted line. >= 1: 0 benign windows, 100% of 300 fires at random bin phase."),
        what="root signed in over SSH to a Linux host from a public (non-RFC1918) address.",
        why="Administrators sign in as themselves from the management network and escalate with "
            "sudo; root arriving from the internet means a guessed or stolen root password and "
            "an sshd that permits it.",
        investigate=_inv(
            "Read src_ip for the origin and methods for how root authenticated.",
            "Check what the root session ran and whether PermitRootLogin is still on.",
            tune="exclude a known vendor support address on src_ip.")),

    _w2("sudo_shell", "sudo_shell",
        title="Interactive root Shell or Shadow Read Through sudo",
        category="PRIVILEGE_ESCALATION", tactic="TA0004 - Privilege Escalation",
        techniques=["T1548.003 - Abuse Elevation Control Mechanism: Sudo and Sudo Caching"],
        # Admins open root shells from their home directory every day (sudo /bin/bash, sudo su -:
        # 1,213 benign lines in 14 simulated days), so a shell alone is not the signal. These are:
        # refused by sudo; a shell started from a scratch directory; or a tool no admin runs
        # (pty-spawn one-liner, setuid hunt, sudoers edited outside visudo). A plain shadow read
        # is the wave-1 credential_harvest rule's.
        sig=(r"sudo:\s+\S+ : user NOT in sudoers ; .*COMMAND=|"
             r"sudo:\s+\S+ : TTY=\S+ ; PWD=/(?:tmp|var/tmp|dev/shm)\S* ; USER=root ; COMMAND=\S*(?:bash|/sh|su -|cat /etc/shadow)|"
             r"COMMAND=\S*(?:python3? -c import pty|find / -perm -4000|vi /etc/sudoers$)"),
        fields=[_SUDO_ACTOR, _SUDO_CMD],
        classify=("outcome", [(r"user NOT in sudoers", "refused"), (r"COMMAND=", "ran")]),
        require=["actor_user"], keys=["linux_host", "actor_user"],
        aggs=[("event_count", "count", None), ("refused", "countif", ("outcome", "refused")),
              ("commands", "values", "sudo_command"), ("events_seen", "values", "_raw_log")],
        when=[("event_count", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actor_user",
                      "action_process_image_command_line": "commands", "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="sudo to a bare shell, a pty-spawn one-liner, a SUID hunt or a shadow read is "
                         "the GTFOBins privilege path every Linux EDR flags; SignalBench T1548.003.",
            observed="Administration here is single commands through sudo (systemctl, journalctl, "
                     "package tools); an intruder with a sudo-capable account opens a shell instead, "
                     "and one without sudo rights is refused and logged.",
            measured="Benign 14 simulated days (878,173 lines, every hour at peak): 1,213 home-directory root shells (sudo /bin/bash, sudo su -) and 0 lines of this rule's shape. Attack 1 line. >= 1: 0 benign windows, 100% of 300 fires at random bin phase. Was 1,504 benign windows before the shell-alone case was dropped."),
        what="On a Linux host a person was refused by sudo, started a root shell from a scratch "
             "directory (/tmp, /var/tmp, /dev/shm), or ran a pty-spawn one-liner, a setuid-binary "
             "hunt or a by-hand sudoers edit through sudo.",
        why="These commands give unrestricted root or the password hashes rather than doing a "
            "piece of administration; a refusal means someone tried where they hold no rights.",
        investigate=_inv(
            "Read commands and refused: a refusal on a server outside actor_user's set is "
            "probing; an accepted shell needs the session's next commands.",
            "Check where actor_user signed in from and whether that matches their computer.",
            tune="exclude a break-glass admin on actor_user.")),

    _w2("ssh_lateral_hop", "ssh_lateral_hop",
        title="SSH Sign-In Sourced from a Published Web Server (Lateral Hop)",
        category="LATERAL_MOVEMENT", tactic="TA0008 - Lateral Movement",
        techniques=["T1021.004 - Remote Services: SSH"],
        severity="SEV_030_MEDIUM",
        sig=r"Accepted (?:password|keyboard-interactive/pam|publickey) for \S+ from " + _DMZ + r" port",
        fields=[("src_ip", r"Accepted \S+ for \S+ from (" + _DMZ + r") port"),
                ("target_user", r"Accepted \S+ for (\S+) from")],
        require=["src_ip"], keys=["linux_host", "src_ip"],
        aggs=[("logins", "count", None), ("accounts", "values", "target_user"),
              ("events_seen", "values", "_raw_log")],
        when=[("logins", ">=", 1)], span="10m",
        alert_fields={"action_remote_ip": "src_ip", "agent_hostname": "linux_host",
                      "actor_effective_username": "accounts", "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="SSH from a DMZ host into the internal estate is the textbook pivot after a "
                         "web-server compromise (MITRE T1021.004; Cortex lateral-movement analytics).",
            observed="People and Ansible reach servers from workstations, the jump hosts and the "
                     "automation server; the published web/SFTP servers (10.0.10.0/24) never "
                     "originate SSH to another server.",
            measured="Benign 14 simulated days (878,173 lines, every hour at peak): 0 sign-ins sourced from 10.0.10.0/24. Attack 1 Accepted line on the target. >= 1: 0 benign windows, 100% of 300 fires at random bin phase."),
        what="An SSH sign-in on a Linux host came from the address of a published web or SFTP server.",
        why="An internet-facing server is the likeliest to be compromised; when it starts signing "
            "in to internal servers the attacker is moving inward with a key or password found "
            "there.",
        investigate=_inv(
            "Read src_ip for the web server used as the pivot and accounts for whose key it used.",
            "Review that web server for the foothold and what the hop ran on linux_host.",
            tune="exclude a known deployment flow on src_ip.")),

    _w2("firewall_disable", "firewall_disable",
        title="Host Firewall Disabled Through sudo",
        category="EVASION", tactic="TA0112 - Defense Impairment",
        techniques=["T1686 - Disable or Modify System Firewall"],
        severity="SEV_030_MEDIUM",
        sig=(_SUDO_LINE + r"\S*(?:ufw disable|systemctl (?:disable --now|stop|disable|mask) firewalld|"
             r"iptables -F|nft flush ruleset)"),
        fields=[_SUDO_ACTOR, _SUDO_CMD],
        require=["actor_user"], keys=["linux_host"],
        aggs=[("event_count", "count", None), ("actors", "values", "actor_user"),
              ("commands", "values", "sudo_command"), ("events_seen", "values", "_raw_log")],
        when=[("event_count", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actors",
                      "action_process_image_command_line": "commands", "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="Turning off ufw/firewalld or flushing the ruleset is a standard "
                         "defense-impairment detection (Elastic, Falco); SignalBench T1562.004.",
            observed="Firewall changes here are rule edits pushed by Ansible's ufw/firewalld modules, "
                     "never the service switched off by a person.",
            measured="Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines (Ansible's firewall tasks edit rules, never stop the service). Attack 1 sudo line. >= 1: 0 benign windows, 100% of 300 fires at random bin phase."),
        what="A person turned off the host firewall (ufw disable, firewalld stopped or disabled, or "
             "the ruleset flushed) through sudo on a Linux host.",
        why="The host firewall is the last filter between the server and the network; switching it "
            "off opens every listening port, which is a step ahead of a reverse shell or a "
            "listener.",
        investigate=_inv(
            "Read actors and commands, then check whether the firewall came back on.",
            "Look for a new listener or outbound session on linux_host right after.",
            tune="exclude a change window's admin on actors.")),

    _w2("selinux_permissive", "selinux_permissive",
        title="SELinux Switched to Permissive",
        category="EVASION", tactic="TA0112 - Defense Impairment",
        techniques=["T1685 - Disable or Modify Tools"],
        severity="SEV_030_MEDIUM",
        sig=(_SUDO_LINE + r"\S*setenforce (?:0|Permissive)|"
             r"type=MAC_STATUS .*enforcing=0 old_enforcing=1"),
        fields=[_SUDO_ACTOR, _SUDO_CMD, ("audit_uid", r"type=MAC_STATUS .*auid=(\d+)")],
        keys=["linux_host"],
        aggs=[("event_count", "count", None), ("actors", "values", "actor_user"),
              ("commands", "values", "sudo_command"), ("events_seen", "values", "_raw_log")],
        when=[("event_count", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actors",
                      "action_process_image_command_line": "commands", "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="setenforce 0 and the kernel's MAC_STATUS enforcing=0 record are the standard "
                         "SELinux-tamper detection (Red Hat, Elastic); SignalBench T1562.001.",
            observed="The RHEL servers run enforcing; nothing in normal operation changes the mode.",
            measured="Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines. Attack 2 (sudo setenforce 0, MAC_STATUS). >= 1: 0 benign windows, 100% of 300 fires at random bin phase."),
        what="SELinux was switched from enforcing to permissive on a RHEL host (setenforce 0, or the "
             "kernel's MAC_STATUS record).",
        why="Permissive mode stops SELinux from blocking anything, so an exploit or implant that "
            "the policy would have contained now runs freely.",
        investigate=_inv(
            "Read actors for who ran it and check whether enforcing was restored.",
            "Look for what ran on linux_host while SELinux was permissive.",
            tune="exclude a documented troubleshooting window's admin on actors.")),

    _w2("clock_change", "clock_change",
        title="System Clock Set by Hand",
        category="EVASION", tactic="TA0005 - Stealth",
        techniques=["T1070.006 - Indicator Removal: Timestomp"],
        sig=(_SUDO_LINE + r"\S*(?:/date -s|/date --set|timedatectl set-time|hwclock --set)|"
             r"chronyd\[\d+\]: (?:Backward|Forward) time jump detected"),
        fields=[_SUDO_ACTOR, _SUDO_CMD],
        classify=("kind", [(r"COMMAND=", "set"), (r"time jump detected", "jump")]),
        keys=["linux_host"],
        aggs=[("sets", "countif", ("kind", "set")), ("actors", "values", "actor_user"),
              ("commands", "values", "sudo_command"), ("events_seen", "values", "_raw_log")],
        when=[("sets", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actors",
                      "action_process_image_command_line": "commands", "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="Manual clock changes are flagged by CIS (time-change audit rules) and "
                         "SIEM timestomp detections; SignalBench T1070.006.",
            observed="chrony disciplines every host; nobody sets the time by hand, so a set command "
                     "is the record, and chronyd's jump warning confirms it took effect.",
            measured="Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines (chrony slews; no step warnings without a manual set). Attack 1 set + 1 jump. sets >= 1: 0 benign windows, 100% of 300 fires at random bin phase."),
        what="A person set the system clock by hand (date -s, timedatectl set-time, hwclock --set) "
             "through sudo on a Linux host.",
        why="Moving the clock back makes new log lines and file times look old, hiding activity "
            "among older records and breaking correlation and certificate checks.",
        investigate=_inv(
            "Read commands for the time it was set to and actors for who did it.",
            "Treat linux_host's timestamps after the change as unreliable.",
            tune="exclude a lab host that is reset by hand on linux_host.")),

    _w2("sudo_group_self_grant", "sudo_group_add",
        title="User Added Themselves to the Local Admin Group (sudo/wheel)",
        category="PRIVILEGE_ESCALATION", tactic="TA0004 - Privilege Escalation",
        techniques=["T1098 - Account Manipulation"],
        severity="SEV_030_MEDIUM",
        sig=(_SUDO_LINE + r"\S*(?:gpasswd -a \S+ (?:sudo|wheel|admin)$|"
             r"usermod -a?G (?:sudo|wheel|admin) \S+$|usermod -aG (?:sudo|wheel|admin) \S+$)"),
        fields=[_SUDO_ACTOR, _SUDO_CMD,
                ("member", [r"gpasswd -a (\S+) (?:sudo|wheel|admin)$",
                            r"usermod -a?G (?:sudo|wheel|admin) (\S+)$"]),
                ("admin_group", [r"gpasswd -a \S+ (sudo|wheel|admin)$", r"usermod -a?G (sudo|wheel|admin) "])],
        require=["actor_user", "member"], same=[("actor_user", "member")],
        keys=["linux_host", "actor_user"],
        aggs=[("event_count", "count", None), ("groups", "values", "admin_group"),
              ("commands", "values", "sudo_command"), ("events_seen", "values", "_raw_log")],
        when=[("event_count", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actor_user",
                      "action_process_image_command_line": "commands", "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="A user granting their own account the admin group is a standard "
                         "privilege-escalation detection (Elastic 'user added to privileged group'); "
                         "SignalBench T1098.",
            observed="IT adds colleagues to sudo/wheel by hand now and then (51 benign grants in 14 "
                     "simulated days), always someone else; nobody legitimately grants themselves "
                     "root. A grant to a colleague without Linux access is the other half of the "
                     "threat, covered by 'Admin Group Granted to an Account With No Linux Login'.",
            measured="Benign 14 simulated days (878,173 lines, every hour at peak): 51 admin-group grants by IT, all to a colleague, so 0 self-grants. The threat grants itself 40% of the time (the rest name a colleague without Linux access, caught by the no-Linux-login rule). >= 1: 0 benign windows, 40% of 300 fires (every self-grant)."),
        what="A person used sudo to add their own account to the local admin group (sudo, wheel or "
             "admin) on a Linux host.",
        why="Admin group membership is permanent root through sudo; granting it to yourself turns "
            "a temporary or narrow sudo right into full, lasting control of the host.",
        investigate=_inv(
            "Read actor_user and commands, and check for an access request.",
            "Remove the membership and review what actor_user ran as root afterwards.",
            tune="exclude a provisioning account's own bootstrap on actor_user.")),

    _w2("faillock_lockout", "faillock_lockout",
        title="Linux Account Locked Out by pam_faillock",
        category="CREDENTIAL_ACCESS", tactic="TA0006 - Credential Access",
        techniques=["T1110.001 - Brute Force: Password Guessing"],
        sig=r"pam_faillock\(\S+\): Consecutive login failures for user \S+ account temporarily locked",
        fields=[("target_user", r"Consecutive login failures for user (\S+) account")],
        require=["target_user"], keys=["linux_host", "target_user"],
        aggs=[("lockouts", "count", None), ("events_seen", "values", "_raw_log")],
        when=[("lockouts", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "target_user",
                      "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="pam_faillock lockouts are the Linux account-lockout signal (Red Hat, CIS "
                         "5.4.2); SignalBench T1110.",
            observed="faillock locks after three failures in 15 minutes; people who mistype get in "
                     "before the third, so a lockout is someone guessing.",
            measured="Benign 14 simulated days (878,173 lines, every hour at peak): 0 lockouts (mistypes succeed before the third failure). Attack 1 lockout line. >= 1: 0 benign windows, 100% of 300 fires at random bin phase."),
        what="pam_faillock locked a Linux account after consecutive failed logins.",
        why="A lockout means at least three wrong passwords in a row for one account, which is "
            "what guessing a colleague's password looks like from inside.",
        investigate=_inv(
            "Read target_user and find the source of the failures on the same host.",
            "Ask the account owner whether it was them; if not, check the source computer.",
            tune="exclude a service account with a known stale password on target_user.")),

    _w2("privileged_container", "privileged_container",
        title="Privileged Container or Host Filesystem Mounted into a Container",
        category="PRIVILEGE_ESCALATION", tactic="TA0004 - Privilege Escalation",
        techniques=["T1611 - Escape to Host"],
        severity="SEV_040_HIGH",
        sig=(r"COMMAND=\S*(?:docker|podman|nerdctl) run .*(?:--privileged|-v /:/|--volume /:/|"
             r"--pid=host|--pid host|--cap-add=SYS_ADMIN|--cap-add SYS_ADMIN)"),
        fields=[_SUDO_ACTOR, _SUDO_CMD],
        require=["actor_user"], keys=["linux_host"],
        aggs=[("event_count", "count", None), ("actors", "values", "actor_user"),
              ("commands", "values", "sudo_command"), ("events_seen", "values", "_raw_log")],
        when=[("event_count", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actors",
                      "action_process_image_command_line": "commands", "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="Privileged containers and host-root mounts are the standard container-"
                         "escape detection (Falco, Sysdig, Cortex CDR); SignalBench T1611.",
            observed="Developers run throwaway debug containers (docker run --rm -it alpine sh); none "
                     "needs --privileged or the host's root filesystem.",
            measured="Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines, against the throwaway debug containers (docker run --rm -it alpine sh) app servers start. Attack 1 sudo line. >= 1: 0 benign windows, 100% of 300 fires at random bin phase."),
        what="A container was started privileged, with the host's root filesystem mounted, the host "
             "PID namespace or CAP_SYS_ADMIN, through sudo on a Linux host.",
        why="Such a container is root on the host: chroot into the mount or nsenter into PID 1 and "
            "every host control is bypassed.",
        investigate=_inv(
            "Read commands for the image and flags, and actors for who ran it.",
            "Check what the container did on linux_host (the chroot target, files written).",
            tune="exclude a known node-agent image on commands.")),

    _w2("cryptominer", "cryptominer",
        title="Coin Miner Writing the CPU Prefetch MSR",
        category="OTHER", tactic="TA0040 - Impact",
        techniques=["T1496 - Resource Hijacking"],
        severity="SEV_040_HIGH",
        sig=r"kernel: msr: Write to unrecognized MSR 0x1a4 by \S+",
        fields=[("process_name", r"MSR 0x1a4 by (\S+) \(pid")],
        keys=["linux_host"],
        aggs=[("event_count", "count", None), ("processes", "values", "process_name"),
              ("events_seen", "values", "_raw_log")],
        when=[("event_count", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "action_process_image_name": "processes",
                      "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="XMRig's RandomX tuning writes MSR 0x1a4 and the kernel warns by process "
                         "name; Elastic and Sysdig key on it because a rename does not hide it.",
            observed="No workload here tunes the hardware prefetcher; the warning appears only when "
                     "a miner starts.",
            measured="Benign 14 simulated days (878,173 lines, every hour at peak): 0 MSR warnings. Attack 1 warning. >= 1: 0 benign windows, 100% of 300 fires at random bin phase."),
        what="The kernel warned that a process wrote the Intel prefetch-control MSR 0x1a4 on a Linux "
             "host.",
        why="Coin miners write this register to speed up mining; a server doing it is running a "
            "miner, whatever the process calls itself.",
        investigate=_inv(
            "Read processes for the miner's (possibly disguised) name.",
            "Find how it arrived: a cron job or service fetching a loader shortly before.",
            tune="exclude a sanctioned benchmarking host on linux_host.")),

    _w2("setuid_crash_loop", "setuid_crash_loop",
        title="setuid Program Crashing Repeatedly (Exploit Tuning)",
        category="PRIVILEGE_ESCALATION", tactic="TA0004 - Privilege Escalation",
        techniques=["T1068 - Exploitation for Privilege Escalation"],
        severity="SEV_030_MEDIUM",
        sig=r"kernel: " + _SETUID_BINS + r"\[\d+\]: segfault at ",
        fields=[("process_name", r"kernel: (\S+)\[\d+\]: segfault at ")],
        require=["process_name"], keys=["linux_host", "process_name"],
        aggs=[("crashes", "count", None), ("events_seen", "values", "_raw_log")],
        when=[("crashes", ">=", 3)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "action_process_image_name": "process_name",
                      "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="Repeated crashes of a setuid binary are the trace of local exploit attempts "
                         "(CVE-2021-4034 pkexec, Baron Samedit sudoedit); SignalBench T1068.",
            observed="Applications (Apache, Node) occasionally crash once; setuid tools do not "
                     "crash at all in normal use.",
            measured="Benign 14 simulated days (878,173 lines, every hour at peak): 0 setuid-binary segfaults (the Apache/Node one-off crashes do not match). Attack 4-9 crashes, median 6. >= 3: 0 benign windows, 100% of 300 fires at random bin phase."),
        what="The same setuid program (pkexec, sudoedit, su, chsh...) crashed several times within "
             "10 minutes on a Linux host.",
        why="An exploit for a setuid binary is tuned by running it again and again; each failed "
            "try is a segfault, and the one that works is root.",
        investigate=_inv(
            "Read process_name and check its package version against known local-root CVEs.",
            "Find who was signed in to linux_host at the time and look for a new root shell.",
            tune="exclude a fuzzing host on linux_host.")),

    _w2("ptrace_attach", "ptrace_attach",
        title="ptrace Attach to a Credential-Holding Process",
        category="CREDENTIAL_ACCESS", tactic="TA0004 - Privilege Escalation",
        techniques=["T1055.008 - Process Injection: Ptrace System Calls"],
        severity="SEV_030_MEDIUM",
        sig=r"kernel: ptrace attach of .\S*(?:gnome-keyring-daemon|ssh-agent|systemd --user|sshd: \S+ \[priv\]|polkitd|sudo)",
        fields=[("target_process", r"ptrace attach of .([^\x22]+)."),
                ("tracer", r"was attempted by .([^\x22]+).")],
        keys=["linux_host"],
        aggs=[("attempts", "count", None), ("targets", "values", "target_process"),
              ("tracers", "values", "tracer"), ("events_seen", "values", "_raw_log")],
        when=[("attempts", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "action_process_image_name": "tracers",
                      "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="ptrace against ssh-agent, the keyring or a privileged sshd is credential "
                         "theft by injection (MITRE T1055.008; Yama exists to log it).",
            observed="Developers attach gdb/py-spy/strace to their own app processes, which Yama "
                     "also refuses; nothing debugs the keyring, ssh-agent or sshd.",
            measured="Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines against credential holders; the developer debugger attaches (gdb/py-spy/strace on the app's own process) do not match. Attack 1 Yama line. >= 1: 0 benign windows, 100% of 300 fires at random bin phase."),
        what="A process tried to ptrace-attach to a process that holds credentials (ssh-agent, the "
             "keyring, a privileged sshd) on a Linux host.",
        why="Attaching to those processes reads keys and passwords from their memory or injects "
            "code into them; there is no debugging reason to touch them.",
        investigate=_inv(
            "Read targets and tracers; a tracer from /tmp or named ./x is an attack tool.",
            "Find the session that ran the tracer and rotate any key the target held.",
            tune="exclude a security agent that inspects processes on tracers.")),

    _w2("suid_backdoor", "suid_backdoor",
        title="setuid Bit Set on a File Through sudo",
        category="PERSISTENCE", tactic="TA0004 - Privilege Escalation",
        techniques=["T1548.001 - Abuse Elevation Control Mechanism: Setuid and Setgid"],
        severity="SEV_040_HIGH",
        sig=r"COMMAND=\S*chmod (?:-\S+ )*(?:[4-7][0-7]{3}|[ugoa]*\+[rwx]*s[rwx]*) \S+",
        fields=[_SUDO_ACTOR, _SUDO_CMD,
                ("file_path", r"COMMAND=\S*chmod (?:-\S+ )*\S+ (\S+)")],
        require=["actor_user"], keys=["linux_host"],
        aggs=[("event_count", "count", None), ("actors", "values", "actor_user"),
              ("files", "values", "file_path"), ("commands", "values", "sudo_command"),
              ("events_seen", "values", "_raw_log")],
        when=[("event_count", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actors",
                      "action_file_path": "files", "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="chmod u+s / 4xxx by hand is the classic setuid backdoor (GTFOBins, Elastic "
                         "'SUID bit set'); SignalBench T1548.001.",
            observed="Admins fix permissions (640, 750) and ownership; setuid bits come only from "
                     "packages, never from a person's chmod.",
            measured="Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines against the routine chmod 640/750 fixes. Attack 1 sudo chmod 4755. >= 1: 0 benign windows, 100% of 300 fires at random bin phase."),
        what="A person set the setuid (or setgid) bit on a file with chmod through sudo on a Linux "
             "host.",
        why="A setuid-root copy of a shell lets any account become root later without sudo or a "
            "password, and survives the removal of the person's own access.",
        investigate=_inv(
            "Read files: a shell copy in /tmp, /dev/shm or a hidden name is a backdoor.",
            "Remove the bit and look for who has run that file since.",
            tune="exclude a vendor installer's known path on files.")),

    _w2("root_password_su", "root_password_su",
        title="root Password Changed by Hand",
        category="PERSISTENCE", tactic="TA0003 - Persistence",
        techniques=["T1098 - Account Manipulation"],
        severity="SEV_030_MEDIUM",
        sig=r"passwd\[\d+\]: pam_unix\(passwd:chauthtok\): password changed for root$",
        fields=[],
        keys=["linux_host"],
        aggs=[("event_count", "count", None), ("events_seen", "values", "_raw_log")],
        when=[("event_count", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="A root password change outside the vault rotation is a standard "
                         "account-manipulation detection (CIS, Elastic); SignalBench T1098.",
            observed="root has no interactive password in use here; admins rotate service-account "
                     "passwords, never root's.",
            measured="Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines; service-account password resets (svc_backup, deploy) do not match. Attack 1 line. >= 1: 0 benign windows, 100% of 300 fires at random bin phase."),
        what="root's password was changed on a Linux host.",
        why="Setting root's password gives a way in that needs no sudo rights and outlives the "
            "person's own account; it is usually followed by su to root.",
        investigate=_inv(
            "Find the sudo line just before (passwd root) for who changed it.",
            "Check for su to root afterwards and reset the password from the vault.",
            tune="exclude the password-vault rotation account's host on linux_host.")),

    _w2("reverse_shell", "linux_c2_crossfeed",
        title="Reverse Shell over /dev/tcp",
        category="EXECUTION", tactic="TA0002 - Execution",
        techniques=["T1059.004 - Command and Scripting Interpreter: Unix Shell"],
        severity="SEV_040_HIGH",
        sig=r"/dev/(?:tcp|udp)/" + _IP + r"/\d+",
        fields=[("remote_ip", r"/dev/(?:tcp|udp)/(" + _IP + r")/\d+"),
                ("run_as", [r"CRON\[\d+\]: \((\S+)\) CMD", r"sudo:\s+(\S+)\s+:\s"])],
        require=["remote_ip"], keys=["linux_host", "remote_ip"],
        aggs=[("event_count", "count", None), ("accounts", "values", "run_as"),
              ("events_seen", "values", "_raw_log")],
        when=[("event_count", ">=", 1)], span="10m",
        alert_fields={"agent_hostname": "linux_host", "action_remote_ip": "remote_ip",
                      "actor_effective_username": "accounts", "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="bash's /dev/tcp redirection is the canonical reverse shell (GTFOBins, "
                         "Elastic, Falco); SignalBench T1059.004.",
            observed="No script or cron job here opens a socket through /dev/tcp; it appears only "
                     "in a planted job or command.",
            measured="Benign 14 simulated days (878,173 lines, every hour at peak): 0 lines. Attack 1 cron line. >= 1: 0 benign windows, 100% of 300 fires at random bin phase."),
        what="A command on a Linux host redirected a shell to a network address through /dev/tcp "
             "(a cron job, sudo command or audited exec).",
        why="That one-liner hands an interactive shell to whoever listens at remote_ip, usually "
            "an attacker's command-and-control server.",
        investigate=_inv(
            "Read remote_ip and check firewall and DNS logs for the session and domain.",
            "Find how the command was planted (cron, unit, profile) and remove it.",
            tune="exclude an internal test listener on remote_ip.")),

    # The other half of sudo_group_add: the grant names a colleague who has no Linux login.
    # Logins stand in for directory data: everyone IT legitimately makes an admin already
    # signs in to Linux, so "no sshd Accepted for the member in the 7 days before" is the
    # department check the log can make.
    dict(
        event="sudo_group_grant_no_linux_login",
        threat="sudo_group_add",
        title="Admin Group Granted to an Account With No Linux Login (sudo/wheel)",
        category="PRIVILEGE_ESCALATION", tactic="TA0004 - Privilege Escalation",
        techniques=["T1098 - Account Manipulation"],
        severity="SEV_030_MEDIUM",
        keys=["member"], span="7d",
        search_window="7 days", crontab="0 * * * *", suppression_duration="24 hours",
        raw_query=(
            "// One alert per member added to sudo/wheel/admin in the last 70 minutes who had no\n"
            "// successful SSH login to any Linux host in the 7 days before the grant; suppressed per\n"
            "// member for 24 hours. No count threshold: one such grant is the event.\n"
            "// Measured 2026-12-16 over 30 days: 151 grants to a colleague; all 149 by IT to IT/DevOps\n"
            "// staff went to people with a Linux login at most 1 day earlier, and both threat grants\n"
            "// (to Support staff) went to accounts with no Linux login in 30 days. 7-day pre-flight: 1\n"
            "// threat, 0 benign. Exclude on: member (a new hire made admin before their first login).\n"
            f"dataset = {_DATASET}\n"
            f'| filter _raw_log ~= "{_SUDO_LINE}\\S*(?:gpasswd -a \\S+ (?:sudo|wheel|admin)$|'
            r'usermod -a?G (?:sudo|wheel|admin) \S+$)" or _raw_log ~= "sshd\[\d+\]: Accepted \S+ for \S+ from"' "\n"
            r'| alter granted = coalesce(arrayindex(regextract(_raw_log, "gpasswd -a (\S+) (?:sudo|wheel|admin)$"), 0), '
            r'arrayindex(regextract(_raw_log, "usermod -a?G (?:sudo|wheel|admin) (\S+)$"), 0)),' "\n"
            r'        login_user = arrayindex(regextract(_raw_log, "sshd\[\d+\]: Accepted \S+ for (\S+) from"), 0)' "\n"
            "| alter member = coalesce(granted, login_user),\n"
            "        grant_time = if(granted != null, _time, null),\n"
            "        login_time = if(login_user != null, _time, null),\n"
            f"        grant_host = if(granted != null, {_HOST}, null),\n"
            r'        actor_user = if(granted != null, arrayindex(regextract(_raw_log, "sudo:\s+(\S+)\s+:\s"), 0), null),' "\n"
            r'        sudo_command = if(granted != null, arrayindex(regextract(_raw_log, "COMMAND=(.*)$"), 0), null),' "\n"
            r'        admin_group = if(granted != null, coalesce(arrayindex(regextract(_raw_log, "gpasswd -a \S+ (sudo|wheel|admin)$"), 0), '
            r'arrayindex(regextract(_raw_log, "usermod -a?G (sudo|wheel|admin) "), 0)), null),' "\n"
            "        grant_log = if(granted != null, _raw_log, null)\n"
            "| filter member != null\n"
            "| comp max(grant_time) as last_grant,\n"
            "       min(login_time) as first_login,\n"
            "       count(login_time) as linux_logins_7d,\n"
            "       values(grant_host) as linux_host,\n"
            "       values(actor_user) as actors,\n"
            "       values(admin_group) as groups,\n"
            "       values(sudo_command) as commands,\n"
            "       values(grant_log) as events_seen\n"
            "       by member\n"
            '| filter last_grant != null and timestamp_diff(current_time(), last_grant, "MINUTE") <= 70\n'
            "         and (first_login = null or first_login > last_grant)\n"
            '| alter linux_host = arraystring(linux_host, ", "), actors = arraystring(actors, ", "),\n'
            '        groups = arraystring(groups, ", "), commands = arraystring(commands, "\\n"),\n'
            '        events_seen = arraystring(events_seen, "\\n")\n'),
        alert_fields={"agent_hostname": "linux_host", "actor_effective_username": "actors",
                      "user_name": "member",
                      "action_process_image_command_line": "commands", "action_evtlog_message": "events_seen"},
        provenance=dict(
            corroborated="Admin rights granted to an account that never uses the system is the "
                         "'privileged group change for an unexpected member' detection (Elastic "
                         "'user added to privileged group', MS Defender for Identity); SignalBench T1098.",
            observed="IT adds IT/DevOps colleagues to sudo/wheel, and those people sign in to Linux "
                     "daily. The threat adds someone from a department that holds no Linux login, "
                     "so the member's own SSH history is the directory check."),
        what="Someone used sudo to add an account to the local admin group (sudo, wheel or admin) "
             "on a Linux host, and that account had not logged in to any Linux host in the "
             "previous 7 days.",
        why="Admins are granted to people who already work on the servers. Root rights for an "
            "account that never signs in to Linux point to a planted backdoor account or a "
            "colleague's credentials being set up for later use.",
        investigate=_inv(
            "Read actors and commands for who made the grant, and check for an access request.",
            "Ask member's manager whether they need Linux admin rights; remove the membership if not.",
            tune="exclude a new hire made admin before their first login on member.")),
]
RULES += _WAVE3


def _provenance(r):
    import textwrap
    p = r["provenance"]
    if r.get("sources_note"):        # cross-dataset rule: wrap its custom sources line
        note = "\n".join("//   " + ln for ln in textwrap.wrap(r["sources_note"], 74))
    else:                            # single-dataset default (kept byte-identical)
        note = (f"//   Source {_DATASET} is raw-body (unmodelled): fields are regex-extracted from\n"
                f"//   _raw_log. Retrofit to datamodel/xdm.* pending an XDM-modelling pass.")
    # Wave-2 rules carry the threshold's measured basis (benign stream vs fired threat).
    measured = "".join(f"//   {ln}\n" for ln in textwrap.wrap("Measured: " + p["measured"], 74,
                                                              subsequent_indent="  ")) \
        if p.get("measured") else ""
    return (f"// Provenance (gocortexio Correlation Rule Author method):\n"
            f"//   Corroborated: {p['corroborated']}\n"
            f"//   Observed: {p['observed']}\n"
            f"{measured}{note}\n")


def _query(r):
    q = _provenance(r)
    if r.get("raw_query"):           # cross-dataset rule supplies its own full query
        return q + r["raw_query"]
    q += f"dataset = {_DATASET}\n| filter {r['filter']}\n" + r["common"]
    if not q.endswith("\n"):
        q += "\n"
    if r.get("post_filter"):
        q += f"| filter {r['post_filter']}\n"
    by = "".join(f", {k}" for k in r["keys"])
    q += f"| bin _time span = {r['span']}\n"
    if r.get("pre_comp"):            # a first per-sub-key comp (e.g. per account and server)
        q += r["pre_comp"]
    q += "| comp " + r["comp"] + f"\n       by _time{by}\n"
    if r.get("post_comp"):           # e.g. a first->last spread computed from the aggregates
        q += r["post_comp"]
    q += f"| filter {r['threshold']}\n"
    return q


_SEV_LABEL = {"SEV_010_INFO": "Informational", "SEV_020_LOW": "Low",
              "SEV_030_MEDIUM": "Medium", "SEV_040_HIGH": "High", "SEV_050_CRITICAL": "Critical"}


def _build_rule(r):
    name = r.get("prefix", _PREFIX) + r["title"]
    keys = r["keys"]
    mitre = mitre_text(mitre_defs_for(r))
    sev_label = _SEV_LABEL.get(r.get("severity", "SEV_020_LOW"), "Low")
    investigate = r.get("investigate") or (
        "  - Read commands/events_seen for the exact sudo lines and which agents were hit.\n"
        "  - Confirm with the host/security owner whether this was planned maintenance "
        "(change ticket) or an intrusion — a sweep across several agents is rarely planned.\n"
        f"  - Pivot on the alert's key ({', '.join(keys)}) to the host's other activity in "
        "the same window (new accounts, cron/systemd persistence, mass file writes).\n"
        "  - Tune by excluding a legitimate maintenance account on the actor_user field, "
        "not in the rule.")
    return {
        "name": name,
        "severity": r.get("severity", "SEV_020_LOW"),
        "xql_query": _query(r),
        "is_enabled": True,
        "description": r["what"],
        "alert_name": f"{name} on ${keys[0]}",
        "alert_category": r["category"],
        "alert_type": None,
        "alert_description": (
            f"What fired: {r['what']}\n\n"
            f"Why it matters: {r['why']} Assessed severity: {sev_label}.\n\n"
            f"MITRE ATT&CK: {mitre}.\n\n"
            "Investigate:\n"
            f"{investigate}"
        ),
        "alert_domain": "DOMAIN_SECURITY",
        "alert_fields": dict(r["alert_fields"]),
        "execution_mode": "SCHEDULED",
        "search_window": r.get("search_window", "1 hours"),
        "simple_schedule": "10 minutes",
        "timezone": "America/New_York",
        "crontab": r.get("crontab", "*/10 * * * *"),
        "suppression_enabled": True,
        "suppression_duration": r.get("suppression_duration", "1 hours"),
        "suppression_fields": list(keys),
        "dataset": "alerts",
        "user_defined_severity": None,
        "user_defined_category": None,
        "mitre_defs": mitre_defs_for(r),
        "investigation_query_link": "",
        "drilldown_query_timeframe": "ALERT",
        "mapping_strategy": "CUSTOM",
        "action": "ALERTS",
        "lookup_mapping": [],
    }


def build(r):
    return flatten_alert_host(_build_rule(r))


def _file_name(r):
    return f"linux_{r['event']}.json"


def verify_generated():
    """Differences between this generator's output and the committed JSON."""
    return verify([build(r) for r in RULES], _IMPORTS, [_file_name(r) for r in RULES])


def _bundle_path():
    return os.path.join(_IMPORTS, "bundle.json")


def write():
    rules = [build(r) for r in RULES]
    for r, rule in zip(RULES, rules):
        with open(os.path.join(_IMPORTS, _file_name(r)), "w", encoding="utf-8") as f:
            json.dump([rule], f, indent=2)
            f.write("\n")
    total = merge_into_bundle(_bundle_path(), rules)
    print(f"wrote {len(rules)} rule files + bundle.json ({total} rules)")


def check(minutes):
    from integrations.xsiam_client import XsiamClient
    c = XsiamClient()
    bad = 0
    for r in RULES:
        try:
            rows = c.xql_query(_query(r), minutes_back=minutes, limit=50)
            print(f"  {len(rows):>3} hit window(s)  {r['event']}")
            for row in rows[:2]:
                print("        ", {k: row.get(k) for k in (r["keys"][0], r.get("metric", "event_count"))})
        except Exception as e:  # noqa: BLE001
            bad += 1
            print(f"  ERROR  {r['event']}: {str(e)[:600]}")
    return 1 if bad else 0


def apply():
    diffs = verify_generated()
    if diffs:   # pushing now would deploy rules the committed JSON does not hold
        report("Linux rules", diffs)
        print("Refusing to apply: bring the generator and the JSON back in sync first.")
        return 2
    from integrations.xsiam_client import XsiamClient
    c = XsiamClient()
    live = {r["name"]: r for r in c.get_correlation_rules()}
    failed = 0
    for rule in (build(r) for r in RULES):
        cur = live.get(rule["name"])
        if cur is not None:
            if all(cur.get(k) == rule[k] for k in ("description", "xql_query", "suppression_fields")):
                print(f"  exists   {rule['name']}")
                continue
            rep = c.insert_correlation_rules([dict(rule, rule_id=cur["rule_id"])])
            rep = rep.get("reply", rep) or {}
            now = {r["name"]: r for r in c.get_correlation_rules()}.get(rule["name"]) or {}
            ok = all(now.get(k) == rule[k] for k in ("description", "xql_query", "suppression_fields"))
            failed += not ok
            print(f"  {'updated' if ok else 'FAILED '}  {rule['name']}  {'' if ok else rep}")
            if not ok:
                break
            continue
        rep = c.insert_correlation_rules([rule])
        rep = rep.get("reply", rep) or {}
        ok = rule["name"] in {r["name"] for r in c.get_correlation_rules()}
        failed += not ok
        print(f"  {'created' if ok else 'FAILED '}  {rule['name']}  {'' if ok else rep}")
        if not ok:
            break
    return 1 if failed else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--minutes", type=int, default=7 * 1440)
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--verify", action="store_true",
                    help="exit 1 if the committed JSON differs from this generator's output")
    args = ap.parse_args()
    if args.verify:
        return report("Linux rules", verify_generated())
    if args.check:
        return check(args.minutes)
    if args.apply:
        return apply()
    write()
    return 0


if __name__ == "__main__":
    sys.exit(main())
