# Configuration

`config.json` is the engine of the simulator — it defines all simulated environment data, event mixes, and transport settings. **You do not need to edit `config.json`** for a standard deployment. All environment-specific values (project IDs, account IDs, credentials) are set in your `.env` file and automatically substituted into `config.json` at startup. See [Fill in your `.env`](setup/3-create-your-env.md) for the full `.env` reference.

**Do not** commit credentials or real IP addresses to source control.

Here is a breakdown of the key sections:

## Global settings

These settings control the simulator's overall behavior.

```json
{
  "syslog_port": 514,
  "base_event_interval_seconds": 1.5,
  "threat_generation_levels": {
    "Benign Traffic Only": 86400,
    "Realistic": 7200,
    "Elevated": 3600,
    "High": 1800,
    "Extreme": 600,
    "Insane": 0
  }
}
```

**`syslog_port`** — The global default TCP port for Syslog transport. Individual modules can override this with their own `syslog_port` setting.

---

> ### ⚡ `base_event_interval_seconds` — Event Generation Rate
>
> **This is the most important tuning knob in the simulator.** It controls the sleep delay between every individual log event across all modules. A lower value means events are generated faster; a higher value means fewer events per second.
>
> **Lower bound (CLI): `0.01` seconds** (100 events/sec). Values below this are not effective in the CLI loop — Python's sleep precision makes sub-10ms sleeps unreliable. The dashboard and API pace each module on a fixed schedule instead (it makes every call that is due back to back rather than sleeping per call), so a module's `event_interval` there goes down to `0.0001` s (10,000 calls/sec).
>
> **How to calculate throughput:**
>
> In **Serial mode** (round-robin), the interval is divided evenly across all running modules:
> `events per second ≈ number_of_modules / base_event_interval_seconds`
>
> | `base_event_interval_seconds` | 3 modules | 6 modules | 12 modules |
> |---|---|---|---|
> | `0.01` | ~300 events/sec | ~600 events/sec | ~1,200 events/sec |
> | `0.1` | ~30 events/sec | ~60 events/sec | ~120 events/sec |
> | `0.5` | ~6 events/sec | ~12 events/sec | ~24 events/sec |
> | `1.5` *(default)* | ~2 events/sec | ~4 events/sec | ~8 events/sec |
> | `5.0` | ~0.6 events/sec | ~1.2 events/sec | ~2.4 events/sec |
>
> In **Parallel mode** (each module in its own thread), all modules fire simultaneously so throughput scales differently — each module independently sleeps for `base_event_interval_seconds` between its own events, giving approximately `1 / base_event_interval_seconds` events/sec *per module*.
>
> **Note:** Some threat generators (port scan, brute force, DGA storm) return bursts of 20–100 events at once — these are sent without inter-event sleep, so peak throughput will briefly spike above the steady-state rate during a threat injection.

---

**`threat_scheduler`** — The tenant-wide threat budget and rotation (`modules/threat_scheduler.py`). See [Threat levels](using/2-run-modules.md).

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | `false` goes back to each module timing its own threats (`threat_generation_levels`) |
| `threats_per_day` | Realistic 48, Elevated 144, High 480, Extreme 1440 | Threats per day across all running modules. A level not listed (Insane) uses the module's own timer |
| `min_repeat_hours` | `24` | No detection is targeted again sooner than this |
| `warmup_minutes` | `10` | A module sends only benign traffic for this long after it starts |
| `background_weight` | `0.3` | How often a threat with no detection comes round, relative to one with |
| `module_weights` | `panw_ngfw_vulns: 0.25` | Scales a module's share of the budget |
| `daily_spacing_minutes` | `30` | Minimum gap between a module's once-a-day threats |

**`threat_generation_levels`** — The *minimum time in seconds* between threat events, per module. With `threat_scheduler` enabled it applies only to Insane and to Bad User runs; with it disabled it paces every module. `0` means a threat can fire on any cycle. A module's own `threat_interval_seconds` and `analytic_rotation` (ASA, Firepower) are likewise used only when the scheduler is off.

## Transports

This section defines *how* logs are sent. Each module has a native transport — Syslog TCP, HTTP Collector, AWS S3, Google Cloud Pub/Sub, WEC, or the XSIAM Cribl receiver — and falls back to the Cribl receiver when that transport is not configured or fails. See [Transports](transports.md).

**`cribl_fallback`** (top level, default `true`) — set `false` to keep every module on its native transport. A module's own section can set it too.

**`transport_retry_s`** (top level, default `300`) — after a native transport fails, how long its sends go to Cribl before it is tried again.

**`syslog_health_probe`** (top level, default `true`) — before a syslog send, check that the Broker's Syslog Collector accepts a TCP connection on the module's port (`SYSLOG_HOST`:514 for generic syslog, the module's own `syslog_port` otherwise). A port that does not connect sends its modules to the Cribl receiver until it connects again. Set `false` to send syslog without the check.

**`syslog_probe_interval_s`** (top level, default `60`) — how long a probe result is reused before the port is checked again.

**`SYSLOG_RECONNECT_S`** (`.env`, default `300`) — how often LogSim replaces each busy syslog connection with a new one, give or take 20%. This clears a connection the Broker has tied to the wrong listener (see [transports](transports.md#when-a-send-goes-to-cribl)). `0` keeps connections open indefinitely.

```json
"http_collectors": {
  "okta_collector": {
    "url_env_var": "OKTA_COLLECTOR_URL",
    "auth_type_env_var": "OKTA_AUTH_TYPE",
    "api_key_env_var": "OKTA_KEY",
    "content_type": "application/json"
  },
  "proofpoint_collector": {
    "url_env_var": "PROOFPOINT_COLLECTOR_URL",
    "auth_type_env_var": "PROOFPOINT_AUTH_TYPE",
    "api_key_env_var": "PROOFPOINT_KEY",
    "content_type": "application/json"
  },
  "windows_events_collector": {
    "url_env_var": "WINDOWS_EVENTS_COLLECTOR_URL",
    "api_key_env_var": "WINDOWS_EVENTS_KEY",
    "content_type": "application/json"
  }
},
"aws_config": {
  "transport": "s3",
  "users_and_roles": [ ... ]
},
"gcp_config": {
  "transport": "pubsub",
  "gcp_project_id": "PLACEHOLDER_GCP_PROJECT_ID",
  "pubsub_topic": "xsiam-audit-logs",
  "organization_id": "123456789012"
}
```

**`http_collectors`** — used by the HTTP modules: Okta, Proofpoint, and Windows only if you set its `transport` to `http` instead of WEC. Each entry has these fields:
- `url_env_var` — names the `.env` variable holding the XSIAM HTTP Collector endpoint URL for this collector
- `auth_type_env_var` — names the `.env` variable holding the authentication type (e.g., `"api_key"`)
- `api_key_env_var` — names the `.env` variable holding the API key for this collector
- `content_type` — MIME type sent in the `Content-Type` header (always `"application/json"`)

The dict key (e.g., `"okta_collector"`) is referenced by the module's `collector_id` setting.

**`aws_config`** — required for the AWS module. Contains `transport: "s3"` and a `users_and_roles` array defining the simulated IAM identities used to generate CloudTrail events. All AWS credentials (access key, secret key, bucket name, region, account ID) live in `.env` — see [AWS](setup/4-connect-your-tenant.md#aws) in the setup guide, and `.env.example` for every setting.

**`gcp_config`** — required for the GCP module. Contains `transport: "pubsub"`, the `gcp_project_id` and `pubsub_topic` (fallbacks if `GCP_PROJECT_ID` / `GCP_PUBSUB_TOPIC` env vars are not set), plus extensive simulated environment data (regions, service accounts, clusters, buckets, secrets, etc.). The `config.json` file ships with three placeholder strings that are automatically substituted at startup from your `.env` — **you do not need to edit `config.json` manually**:

| Placeholder | Replaced by env var | What it populates |
|---|---|---|
| `PLACEHOLDER_GCP_PROJECT_ID` | `GCP_PROJECT_ID` | Service account emails, resource paths, bucket names, secret IDs, Pub/Sub topics |
| `PLACEHOLDER_GCP_PROJECT_NUMBER` | `GCP_PROJECT_NUMBER` | Serverless service account emails (`NNN-compute@developer.gserviceaccount.com`) |
| `PLACEHOLDER_AWS_ACCOUNT_ID` | `AWS_ACCOUNT_ID` | KMS key ARNs, ELB ARNs, target group ARNs in `aws_config` |

Every `.env` key is matched in any letter case: at startup each key is also made available under its upper-case name, so `aws_account_id=` or `Cribl_Token=` works under Docker and Linux as well as on Windows (an upper-case key that is set always wins). If a variable is not set, its placeholder is replaced by a fixed stand-in (`418263950174` for the AWS account, `examplecorp-sim-prod` for the GCP project ID, `583920174625` for the GCP project number), so events sent through the Cribl fallback still carry well-formed ids. A stand-in never counts as a configured S3 or Pub/Sub destination.

GCP credentials are set in `.env`. See [Google Cloud](setup/4-connect-your-tenant.md#google-cloud) in the setup guide.

---

### AWS S3 without CloudFormation

The usual route is the template in [AWS](setup/4-connect-your-tenant.md#aws). To build the
same resources by hand, create everything in one region:

1. **Bucket.** A private S3 bucket (Block all public access on). Add lifecycle rules that
   expire `AWSLogs/` after 30 days and `logsim-healthcheck/` after 1 day; LogSim never
   deletes what it writes.
2. **Queues.** A standard SQS queue, and a second queue as its dead-letter queue (maximum
   receives 5). The main queue's access policy lets `s3.amazonaws.com` call
   `SQS:SendMessage`.
3. **Notification.** On the bucket, an event notification for `s3:ObjectCreated:*` with the
   prefix filter `AWSLogs/`, sent to the main queue. Without the prefix filter XSIAM is told
   about the health-check file too, fails to read it as CloudTrail, and ingestion stalls.
4. **LogSim user.** An IAM user with an access key and this policy:
   `s3:PutObject` and `s3:DeleteObject` on `arn:aws:s3:::<bucket>/*`, and `s3:ListBucket` on
   `arn:aws:s3:::<bucket>` (the health check uses it).
5. **XSIAM role.** An IAM role whose trust policy lets account `006742885340` (Palo Alto
   Networks) call `sts:AssumeRole` with the condition `sts:ExternalId` = your UUID. Its
   policy allows `s3:GetObject` on `arn:aws:s3:::<bucket>/*`, `s3:ListBucket` on the bucket,
   and `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `sqs:GetQueueAttributes` and
   `sqs:ChangeMessageVisibility` on the main queue.

Then continue from [Fill in `.env`](setup/4-connect-your-tenant.md#2-fill-in-env), using the
user's access key, the bucket, the role ARN and the queue URL.

To have LogSim use a named AWS CLI profile instead of a key in `.env`, set `AWS_PROFILE` and
leave `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` empty.

---

### Google Cloud Pub/Sub without Terraform

The usual route is the Terraform in [Google Cloud](setup/4-connect-your-tenant.md#google-cloud).
To build the same resources by hand in one project:

1. Turn on the **Pub/Sub** and **IAM** APIs.
2. Create a topic, for example `xsiam-audit-logs`.
3. Create a **pull** subscription on it, for example `xsiam-logsim-pull`, with a 60-second
   acknowledgement deadline and 7-day retention.
4. Create a service account for LogSim. On the topic, grant it **Pub/Sub Publisher**.
   Create a JSON key.
5. Create a service account for XSIAM. On the subscription, grant it **Pub/Sub
   Subscriber**; on the topic, grant it **Pub/Sub Viewer**. Create a JSON key.
6. In `.env`, set `GCP_PROJECT_ID`, `GCP_PROJECT_NUMBER` and `GCP_PUBSUB_TOPIC`. For the
   LogSim key, either:
   - set `GCP_SERVICE_ACCOUNT_KEY_JSON` to the key on one line. Leave the backslash-n
     sequences inside `private_key` as they are; don't turn them into real line breaks. Or
   - set `GOOGLE_APPLICATION_CREDENTIALS` to the key file's path. On Docker, put the file in
     the `secrets` folder and use `/app/secrets/<file>.json` (see
     [Files the .env points to](setup/2a-run-in-docker.md#files-the-env-points-to)).

   If both are set, `GCP_SERVICE_ACCOUNT_KEY_JSON` wins.
7. Continue from [Add the data source in XSIAM](setup/4-connect-your-tenant.md#3-add-the-data-source-in-xsiam-1),
   using the XSIAM key file and your subscription name.

### Delivery: buffers, not limits

Nothing in the delivery path caps volume or drops events to keep up. Where producers
outrun delivery they **wait** (backpressure), and anything that still cannot be delivered
is **counted** in the health check rather than lost silently.

| Setting | Where | Default | What it controls |
|---|---|---|---|
| `wks_interval_multiplier` | `windows_events_config` | `1.0` | **Windows pacing without a cap.** Seconds between batches per workstation, as a multiple of `base_event_interval_seconds`. At 1.0 the 265 workstations send ~484 events/s (~42 M/day); lower values send proportionally more. In the **dashboard** the Windows card's rate caps the TOTAL benign Windows events/s instead (0.1/s = one event every 10 s across all hosts; threats keep their threat-level timing) and the workers speed up when the cap asks for more; the multipliers apply as-is only in the CLI and direct callers. |
| `dc_interval_multiplier` | `windows_events_config` | `0.5` | Domain-controller pacing (~7 events/s). |
| `output_queue_size` / `threat_queue_size` | `windows_events_config` | `20000` / `100` | Memory buffers between Windows workers and delivery. Workers wait when full. Drained once per interval, so `output_queue_size` must exceed events per interval or it becomes a ceiling (at 1000 it held 4x pacing to exactly 1,000/s). |
| `wec_batch_size` / `wec_sender_threads` | `windows_events_config` | `100` / `4` | Events per WEC POST and concurrent POSTs. Measured broker latency is ~28 ms per POST almost regardless of size, so size matters more than threads: 100 per POST is ~3,600 events/s per thread. |
| `wec_send_retries` / `wec_retry_backoff_s` | `windows_events_config` | `3` / `1.0` | Retries per failed POST, with exponential backoff. |
| `wec_max_pending` | `windows_events_config` | `10000` | WEC backlog at which the **Windows** module pauses generation. Other modules are never held by it. |
| `s3_flush_idle_s` / `s3_flush_max_age_s` / `s3_flush_max_events` | `aws_config` | `4` / `30` / `500` | When a CloudTrail object is cut. More events mean more objects, never fewer events. |
| `SEND_QUEUE_SIZE` | env | `5000` | Buffer between module workers and the shared sender pool. Modules wait when full. |
| `SEND_WORKERS` | env | `8` | Shared sender threads. |
| `HTTP_POOL_SIZE` | env | `32` | Reused HTTP connections. Not a cap: extra requests open new connections. |

**Measured capacity** (real chain, broker stubbed at the measured 28 ms per POST):

| Pacing | Delivered | CPU (one core) |
|---|---|---|
| 1x (production) | ~484/s, ~42 M/day | 22% |
| 4x | ~1,785/s, ~154 M/day | 72% |
| 10x | ~2,480/s, falls behind | 99% |

The remaining ceiling, ~2,500 events/s, is physical: the simulator is one Python process
and its threads share one core. Going beyond it (the WEC broker scales to ~25,000
production workstations) would need generation split across processes.

## Module settings

These sections allow modules to override global settings or provide their own metadata.

```json
"cisco_asa_config": {
  "transport": "tcp",
  "syslog_port": 1514,
  "hostname": "ASA-FW-01"
},
"checkpoint_config": {
  "hostname": "CP-FW-1"
},
"okta_config": {
  "transport": "http",
  "collector_id": "okta_collector"
}
```

* **Example 1 (cisco_asa_config):** This module overrides the global syslog_port and sends to port 1514 instead.
* **Example 2 (okta_config):** This module specifies its transport is http and tells the simulator to use the collector details found in `http_collectors["okta_collector"]`.

## The simulated company and threat intel

These sections build the "world" your simulated logs live in. They provide realistic and consistent data for users, devices, and external sites.

The people, devices, offices and servers (`user_profiles`, `sites`, `domain_controller_hosts`, `file_server_sites`, `server_roles`, `internal_servers`, `okta_config.app_entitlements`) were generated for a 5,000-person company by a local estate generator (not in the repo). New hires carry a `start_date`. With `user_behavior.onboarding.enabled` set to `false` (the default) all 5,000 users are eligible at once and the monthly rotation below picks each month's busy set from the whole roster. Set it to `true` to hold each new hire inactive until their start date instead (about 50 start each day until 2027-02-18).

### Monthly user rotation (`user_behavior.monthly_rotation`)

On by default. While `enabled` is `true`, the set of busy users changes every UTC calendar month, so the logs keep showing a fresh mix of people. It draws from all 5,000 users in `user_profiles`: about 3,500 are busy in a given month and roughly 750 of them were not busy the month before. No users are invented.

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Turns rotation on. Set it to `false` for output byte-identical to a build without rotation (no extra random draws are made). |
| `core_pct` | `40` | Share of users (a stable hash of the username) who are active every month: the regulars. |
| `monthly_pct` | `50` | Share of the remaining users who are active in a given month. Each month is drawn afresh from `seed` and the year-month, so every restart within a month gets the same set. |
| `quiet_share` | `0.1` | Share of benign picks that still come from the whole roster. Users who rotate out keep a light trickle of activity, so they never look like dormant accounts when they rotate back in. |
| `new_hire_grace_days` | `60` | Only while `onboarding.enabled` is `true`: a new hire stays active for this many days after their `start_date`, whatever the rotation says. With onboarding off, new hires rotate like everyone else. |
| `seed` | `"logsim-rotation-v1"` | Change it to get a different sequence of monthly sets. |
| `month` | `null` | Pins the period (`"YYYY-MM"`). Use it for testing only. |
| `novelty.enabled` | `true` | Gives newly active users month-specific "new things" (below). |
| `novelty.host_pct` / `host_prob` | `50` / `0.1` | Share of newly active users who also work at a colleague's Windows workstation this month (same department when possible, fixed for the month), and the share of their Windows picks that land there. |
| `novelty.trip_pct` / `trip_days` | `20` / `4` | Share of newly active users who visit an office in another country (Dublin, London, Toronto or a US office) for `trip_days` consecutive days of the month. |

**What rotates.** The general benign pickers are rotated:

- `session_utils.get_random_user`, used by the firewalls, proxy, DNS, Okta, AWS and Proofpoint feeds.
- `azure_common.pick_user`, used by the Entra and O365 feeds.
- The GCP user picker.
- The Windows `_pick_windows_user`.

The activity correlation bus follows automatically, because its sessions are published by those picks.

**What stays put:**

- Role pools (`pick_by_role`, admins and app owners) and the lifecycle cohorts. Dormant and departed accounts stay reserved, and with onboarding on, pending new hires stay inactive.
- Threat-scenario actor choices.
- The CIE identity map.
- Every user's baseline: devices, home and office egress, and habitual apps.

**Doing new things.** A user who is active this month, was not active last month, and is neither core nor a new hire in grace gets month-specific novelty, chosen deterministically from the month and username:

- **App:** one interactive Entra app outside their habitual set. The org already knows the app, but this user has never used it, and they keep it for the month.
- **Host:** sometimes a colleague's workstation, as described above.
- **Country:** sometimes a short trip. During the trip, the user's Entra and Okta egress, phone included, is that office's NAT. The country is new for this user but already known to the org, and the user is never in two countries at once.

Because the novelty goes to whoever rotated in, the noisy users change every month. Org-level first-seen pools are not consumed: the onboarded-app drift and the VPN reserve countries are unaffected.

Limits:

- A trip changes only cloud sign-in egress. On-prem and firewall records still place the user's laptop in their home office.
- In the first month after you enable rotation, "newly active" is judged against what last month's rotation would have chosen, not against what actually ran.

### Browser and OS versions

You do not need to update versions in `config.json`. `modules/device_versions.py` works out what each device runs today:

- `os_version` in `user_profiles` is a starting point. Macs, iPhones and Android phones move on to newer releases from there. Windows and Ubuntu keep the value you set.
- Browser strings in `user_agents` keep their browser and operating system, and get a current version number when they are used. Scanner, bot and tool strings are sent as written.
- A device is updated on the patch date the vulnerability scanner uses (`patch_tiers`), so the logs and the scan agree.

### Curated pools vs generated values

Most of the pools in this section are a **head, not the whole population**. Threat
domains, file names and cloud resource identifiers are composed
per event by `modules/threat_domains.py`, `modules/threat_files.py` and
`modules/cloud_ids.py`, because a fixed list of 25 entries
stops being rare the moment a run is long enough — every entry accumulates thousands of
hits and UEBA learns it as normal.

What the curated pools still do:

* **Manual hunting.** You need a handful of names you can remember and type, and the
  scenario walkthroughs quote them. They stay in circulation for that reason.
* **Detection contracts.** Nine tokens are matched as literal substrings of the threat
  domain names (`command-control`, `credential-stealer`, `phishing-kit`,
  `ransomware-payload` and others). Those tokens are reproduced verbatim in every
  generated domain of that family. **Renaming one silences live detections** — the rule
  goes quiet with no error anywhere.

| Setting | Default | Effect |
|---|---|---|
| `infoblox_threats.generated_share` | `0.75` | Fraction of threat-domain draws that are generated rather than taken from `malicious_domains` / `dga_domains`. `0` pins everything to the curated pools; `1` generates every one. |

Two pools are deliberately **not** generated over:

* `exfiltration_destinations` — the shared file-sharing pool every network module draws
  from. It holds **real** services (60 of them: `mega.nz`, `dropbox.com`, `transfer.sh`,
  `filebin.net`, `pastebin.com` and more) rather than generated names, because the
  "Infoblox — DNS Resolution of Unsanctioned Cloud Storage" rule matches them as literals.
  Grow it by adding genuine services; a generated name would never match. Tag an entry
  `"direction": "upload"` only when a download is not credible (paste and snippet sites
  are text-sized).
* `aws_config.pentest_ami_ids` — these encode distro names
  (`ami-kali-linux-official`, `ami-parrot-sec-os`) that the Kali-AMI rule matches.

At startup you will see the cloud pools being grown, which is expected:

```
[cloud_ids] expanded 15 identifier pool(s): ec2_instances 26->400, ebs_volumes 26->600, ...
```

Your own AWS account ID and GCP project ID are never generated — they are your identity
and are read from `.env`. Only *foreign* account IDs (the counterparty in a cross-account
AssumeRole) vary.

Full rationale, measurements and the list of what may never be renamed:
[value-cardinality.md](value-cardinality.md).

### Users and devices

Every module draws people from `user_profiles`, keyed by username. Each profile carries the
person's name, department, office, Windows SID and devices, so one user is the same person in
every feed:

```json
"user_profiles": {
  "a.tucker": {
    "display_name": "Adam Tucker",
    "department": "Sales",
    "office": "Dublin",
    "email": "a.tucker@examplecorp.com",
    "sid_rid": 3627,
    "devices": [
      {"type": "laptop", "hostname": "SALES-LT-001", "os_type": "Windows",
       "subnet": "192.168.10.0/24", "is_primary": true}
    ]
  }
}
```

A device's address is derived from its subnet and stays fixed, so the firewalls, proxy, DNS
and Windows logs all tie the same address to the same user and host.

### Networks and outside addresses

| Key | What it holds |
|---|---|
| `internal_networks` | Internal ranges that unnamed internal hosts are drawn from. Don't add user subnets: user devices already have their own |
| `internal_servers` | Internal server addresses used as destinations |
| `benign_egress_destinations` | Everyday outbound destinations for firewall and proxy traffic |
| `benign_ingress_sources` | Home-country address ranges for remote sign-ins |
| `exfiltration_destinations` | Real file-sharing services used by exfiltration threats (see above) |
| `tor_exit_nodes` | Fallback Tor exits, used only if the live list can't be fetched |
| `scenario_threats` | Named malware families with the domain and IP their threats use |
