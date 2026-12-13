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
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

_IMPORTS = os.path.join(_ROOT, "XSIAM imports")
_PREFIX = "Linux — "
_DATASET = "linux_linux_raw"

# Endpoint-security / AV agents a "kill the EDR" sweep targets. Broader than the set the
# generator emits, so the rule generalises to a real estate. auditd is deliberately excluded
# (its own wip_audit_tamper rule owns that signal).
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
# the rule keys on host + binary and names the audit event for the pivot to the actor.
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
_KC_MITRE = {"TA0005 - Defense Evasion": ["T1562.001 - Impair Defenses: Disable or Modify Tools"],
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
_XMOD_MITRE = {
    "TA0006 - Credential Access": ["T1552.001 - Unsecured Credentials: Credentials In Files"],
    "TA0010 - Exfiltration": ["T1567.002 - Exfiltration Over Web Service: Exfiltration to Cloud Storage"],
    "TA0005 - Defense Evasion": ["T1078 - Valid Accounts"],
}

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
_XDUO_MITRE = {
    "TA0006 - Credential Access": ["T1552.001 - Unsecured Credentials: Credentials In Files"],
    "TA0005 - Defense Evasion": ["T1078 - Valid Accounts"],
}

# --- CROSS-MODULE (Windows-side footprint): Kerberos credential-replay burst from one source ---
# The AD leg of the Linux->AD lateral path (wip_linux_to_ad_lateral) replays stolen creds to
# request Kerberos TGTs for MANY distinct users from one compromised host, so the DC logs a
# burst of 4768/4769 for many accounts all from ONE source IP. The Linux syslog never carries
# the host's own IP (and the victims are not named on the Linux side), so there is no queryable
# cross-dataset join key -- the detectable, high-fidelity signal is the Windows footprint:
# one source IP requesting tickets for >=5 distinct (non-machine) accounts in 10 minutes. The
# source IP is the pivot back to the compromised host (asset lookup / case-grouping).
# microsoft_windows_raw is PARSED (event_id native column, event_data a JSON column) -- fields
# via json_extract_scalar, exactly like the shipped "New Active Directory User Created" rule.
# Machine accounts (HOST$) legitimately request many tickets, so they are excluded by shape.
_XAD_QUERY = (
    'dataset = microsoft_windows_raw\n'
    '| filter event_id in ("4768", "4769")\n'
    '| alter src_ip = json_extract_scalar(event_data, "$.IpAddress"),\n'
    '        tgt_user = lowercase(json_extract_scalar(event_data, "$.TargetUserName")),\n'
    '        dc_host = computer_name\n'
    '| filter src_ip != null and src_ip != "" and src_ip != "-" and tgt_user != null\n'
    '        and tgt_user != "" and not (tgt_user ~= "\\$$")\n'
    '| bin _time span = 10m\n'
    '| comp count_distinct(tgt_user) as distinct_accounts,\n'
    '       count() as ticket_requests,\n'
    '       values(tgt_user) as accounts,\n'
    '       values(dc_host) as domain_controllers\n'
    '       by _time, src_ip\n'
    '| filter distinct_accounts >= 5\n'
)
_XAD_ALERTS = {"agent_hostname": "domain_controllers", "actor_effective_username": "accounts",
               "action_evtlog_message": "accounts"}
_XAD_MITRE = {
    "TA0006 - Credential Access": ["T1110.003 - Brute Force: Password Spraying",
                                   "T1558 - Steal or Forge Kerberos Tickets"],
}


RULES = [
    dict(
        event="disable_security_tools",
        title="Endpoint Security Tooling Disabled (Kill the EDR)",
        category="EVASION", tactic="TA0005 - Defense Evasion",
        techniques=["T1562.001 - Impair Defenses: Disable or Modify Tools"],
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
        category="EXECUTION", tactic="TA0002 - Execution",
        techniques=["T1218 - System Binary Proxy Execution",
                    "T1059.004 - Command and Scripting Interpreter: Unix Shell"],
        common=_LOLBIN_COMMON, comp=_LOLBIN_COMP, alert_fields=_LOLBIN_ALERTS,
        # auditd EXECVE record whose argv carries a living-off-the-land shell-out signature.
        # Matches the shell-out form (-exec /bin/sh, BEGIN{system(, pty.spawn(, ...), not the
        # binary, so benign find -exec rm / tar / awk are not caught.
        filter=r'_raw_log contains "type=EXECVE" and _raw_log ~= "' + _LOLBIN_SIG + r'"',
        post_filter="lolbin_sig != null",
        keys=["linux_host", "lolbin"],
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
        category="EVASION", tactic="TA0005 - Defense Evasion",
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
        # /etc/shadow read in wip_sudo_shell trips one category, not two).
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
        category="EVASION", tactic="TA0005 - Defense Evasion",
        techniques=["T1036.003 - Masquerading: Rename System Utilities"],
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
        category="EVASION", tactic="TA0005 - Defense Evasion",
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
        title="Multi-Stage Intrusion on a Linux Host (Kill Chain)",
        category="TAMPERING", tactic="TA0040 - Impact",
        techniques=["T1562.001 - Impair Defenses", "T1003 - OS Credential Dumping",
                    "T1496 - Resource Hijacking"],
        severity="SEV_040_MEDIUM", mitre_defs=_KC_MITRE,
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
        title="Lateral Movement with Attack Activity (Cross-Host Chain)",
        category="LATERAL_MOVEMENT", tactic="TA0008 - Lateral Movement",
        techniques=["T1021.004 - Remote Services: SSH", "T1570 - Lateral Tool Transfer"],
        severity="SEV_040_MEDIUM",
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
        title="Stolen Linux Credential Reused in Cloud Storage (Cross-Module Identity Compromise)",
        category="EXFILTRATION", tactic="TA0010 - Exfiltration",
        techniques=["T1552.001 - Unsecured Credentials: Credentials In Files",
                    "T1567.002 - Exfiltration Over Web Service: Exfiltration to Cloud Storage",
                    "T1078 - Valid Accounts"],
        severity="SEV_040_MEDIUM", mitre_defs=_XMOD_MITRE,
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
            observed="LogSim attack path wip_linux_exfil_to_sharepoint (modules/linux_auth.py -> "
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
        title="Stolen Linux Credential Reused for an MFA Sign-In (Cross-Module Identity Compromise)",
        category="CREDENTIAL_ACCESS", tactic="TA0006 - Credential Access",
        techniques=["T1552.001 - Unsecured Credentials: Credentials In Files",
                    "T1078 - Valid Accounts"],
        severity="SEV_040_MEDIUM", mitre_defs=_XDUO_MITRE,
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
            observed="LogSim attack path wip_linux_cred_to_cloud (modules/linux_auth.py -> "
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
        title="Kerberos Ticket Requests for Many Accounts from One Source (Credential Replay)",
        prefix="Windows — ",
        category="CREDENTIAL_ACCESS", tactic="TA0006 - Credential Access",
        techniques=["T1110.003 - Brute Force: Password Spraying",
                    "T1558 - Steal or Forge Kerberos Tickets"],
        severity="SEV_040_MEDIUM", mitre_defs=_XAD_MITRE,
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
            observed="LogSim attack path wip_linux_to_ad_lateral (modules/linux_auth.py -> "
                     "kerberos_password_logon bus -> windows_events): a compromised Linux host "
                     "replays stolen creds, so the DC logs 4768/4769 for 5-7 victims from one IP."),
        what="One source IP requested Kerberos tickets (4768/4769) for five or more distinct "
             "non-machine accounts within 10 minutes — a credential-replay / spray burst from a "
             "single host against Active Directory.",
        why="A normal workstation requests tickets for its own user; one address requesting them "
            "for many distinct accounts is credential replay from a compromised host (e.g. a "
            "Linux server replaying stolen passwords). The source IP is the pivot to that host.",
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


def _provenance(r):
    p = r["provenance"]
    if r.get("sources_note"):        # cross-dataset rule: wrap its custom sources line
        import textwrap
        note = "\n".join("//   " + ln for ln in textwrap.wrap(r["sources_note"], 74))
    else:                            # single-dataset default (kept byte-identical)
        note = (f"//   Source {_DATASET} is raw-body (unmodelled): fields are regex-extracted from\n"
                f"//   _raw_log. Retrofit to datamodel/xdm.* pending an XDM-modelling pass.")
    return (f"// Provenance (gocortexio Correlation Rule Author method):\n"
            f"//   Corroborated: {p['corroborated']}\n"
            f"//   Observed: {p['observed']}\n"
            f"{note}\n")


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
    q += "| comp " + r["comp"] + f"\n       by _time{by}\n"
    q += f"| filter {r['threshold']}\n"
    return q


_SEV_LABEL = {"SEV_010_INFO": "Informational", "SEV_020_LOW": "Low",
              "SEV_040_MEDIUM": "Medium", "SEV_070_HIGH": "High", "SEV_100_CRITICAL": "Critical"}


def build(r):
    name = r.get("prefix", _PREFIX) + r["title"]
    keys = r["keys"]
    mitre = "; ".join(r["techniques"])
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
            f"MITRE ATT&CK: {mitre} ({r['tactic']}).\n\n"
            "Investigate:\n"
            f"{investigate}"
        ),
        "alert_domain": "DOMAIN_SECURITY",
        "alert_fields": dict(r["alert_fields"]),
        "execution_mode": "SCHEDULED",
        "search_window": "1 hours",
        "simple_schedule": "10 minutes",
        "timezone": "America/New_York",
        "crontab": "*/10 * * * *",
        "suppression_enabled": True,
        "suppression_duration": "1 hours",
        "suppression_fields": list(keys),
        "dataset": "alerts",
        "user_defined_severity": None,
        "user_defined_category": None,
        "mitre_defs": r.get("mitre_defs") or {r["tactic"]: list(r["techniques"])},
        "investigation_query_link": "",
        "drilldown_query_timeframe": "ALERT",
        "mapping_strategy": "CUSTOM",
        "action": "ALERTS",
        "lookup_mapping": [],
    }


def _bundle_path():
    return os.path.join(_IMPORTS, "bundle.json")


def write():
    rules = [build(r) for r in RULES]
    for r, rule in zip(RULES, rules):
        with open(os.path.join(_IMPORTS, f"linux_{r['event']}.json"), "w", encoding="utf-8") as f:
            json.dump([rule], f, indent=2)
            f.write("\n")
    with open(_bundle_path(), encoding="utf-8") as f:
        bundle = json.load(f)
    names = {r["name"] for r in rules}
    bundle = [b for b in bundle if b.get("name") not in names] + rules
    with open(_bundle_path(), "w", encoding="utf-8") as f:
        json.dump(bundle, f, indent=2)
        f.write("\n")
    print(f"wrote {len(rules)} rule files + bundle.json ({len(bundle)} rules)")


def check(minutes):
    from integrations.xsiam_client import XsiamClient
    c = XsiamClient()
    bad = 0
    for r in RULES:
        try:
            rows = c.xql_query(_query(r), minutes_back=minutes, limit=50)
            print(f"  {len(rows):>3} hit window(s)  {r['event']}")
            for row in rows[:2]:
                print("        ", {k: row.get(k) for k in (r["keys"][0], "event_count")})
        except Exception as e:  # noqa: BLE001
            bad += 1
            print(f"  ERROR  {r['event']}: {str(e)[:600]}")
    return 1 if bad else 0


def apply():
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
    args = ap.parse_args()
    if args.check:
        return check(args.minutes)
    if args.apply:
        return apply()
    write()
    return 0


if __name__ == "__main__":
    sys.exit(main())
