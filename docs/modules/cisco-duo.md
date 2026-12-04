# Cisco Duo

Duo authentication, administrator and telephony logs, in the Duo Admin API JSON format.

| | |
|---|---|
| Dataset | `duo_duo_raw` |
| Sent by | HTTP collector (`HTTP_COLLECTOR_URL`, `DUO_KEY`), vendor `duo`, product `duo` |
| Settings | `cisco_duo_config` in `config.json` |
| Module | `modules/cisco_duo.py` |

## What it sends

The three log types the Marketplace "DUO Admin" pack's event collector pulls:

| Log | API | Records |
|---|---|---|
| Authentication | `/admin/v2/logs/authentication` | `access_device`, `adaptive_trust_assessments`, `application`, `auth_device`, `email`, `event_type`, `factor`, `reason`, `result`, `trusted_endpoint_status`, `txid`, `user` |
| Administrator | `/admin/v1/logs/administrator` | `action`, `description` (a JSON string), `object`, `username` |
| Telephony | `/admin/v1/logs/telephony` (v1, the one the collector calls) | `context`, `credits`, `phone`, `type` |

Every record also carries `isotimestamp`, `timestamp` (epoch seconds), `eventtype`
(`authentication`, `administrator` or `telephony`), `host` (the Duo API hostname) and
`_time`. The pack's modeling rule filters on `eventtype` and maps `host` to the observer.
A record without them is never modeled.

`result` is only `success`, `denied` or `fraud`. `reason` uses the Duo v2 values:
- `user_approved`, `valid_passcode`, `remembered_device`
- `no_response`, `user_cancelled`, `user_mistake`, `invalid_passcode`
- `credential_denied`, `location_restricted`, `user_disabled`, `user_marked_fraud`
- `bypass_user`

## Where Duo sits

Okta stays the main SaaS sign-in. Duo is the second factor for:

| Application | Kind | Source address |
|---|---|---|
| Cisco ASA SSL VPN | Duo Authentication Proxy (RADIUS) | the user's home or mobile egress; only from outside the office |
| UNIX Application | `pam_duo` on Linux SSH | the user's internal address |
| Microsoft RDP | Duo for Windows Logon | the user's internal address |
| vCenter, Veeam, Panorama, Jenkins, Grafana, Bitbucket, Citrix Gateway, Duo Central | Duo Universal Prompt | the user's egress, as Entra and Okta see it |

Each department has its own app set (`cisco_duo_config.applications` overrides the
built-in list). So an app outside the set is new for that user.

## The baseline

The 25 Cortex Duo analytics are the Identity Analytics SSO family. Each needs:
- Identity Analytics enabled
- a 14-day activation period
- 30 days of training

**Run benign traffic for at least 30 days before expecting any threat to alert.**

What stays the same for each user:
- **Apps.** Their department's apps only.
- **Device.** Browser and OS come from the user's device agent in `session_utils`, so they
  match their other feeds.
- **Duo Desktop.** About 65% of managed laptops report a stable endpoint key (`epkey`) and
  `trusted`.
- **Phone and factor.** The phone has a stable key (`DP…`) and a name, numbered in the
  fictional 555-01xx / Ofcom 7700 900xxx ranges. Most users approve by push; some IT and
  Security staff use WebAuthn keys; a few use SMS or phone (with a matching telephony
  record).
- **Egress.** `azure_common.egress`: the same office NAT and home ISP the Microsoft and
  Okta feeds use.
- **Hours.** Benign sign-ins go to users whose office is between 07:00 and 19:00 on a
  weekday, plus a 5% trickle of late or weekend logins. When no office is working, most
  calls return nothing.

Background noise:
- missed pushes and wrong passcodes, each followed by the real approval
- AD sync runs
- help-desk user and phone updates
- admin logins
- new hires enrolling

## Threats

All keys carry the `wip_` prefix until each one has been seen to alert in the tenant.
Pacing follows `threat_generation_levels`, like Okta and ESXi. `Insane` makes every other
call a threat.

| Threat | Cortex analytic | What it sends |
|---|---|---|
| `wip_sso_brute_force` | SSO Brute Force | 10–18 password failures on one user from cloud hosting, then a success |
| `wip_intense_sso_failures` | Intense SSO failures | 2–4 failures each on 15–30 users from one source, one success |
| `wip_sso_password_spray` | SSO Password Spray | one failure each on 25–60 users, one success |
| `wip_ip_rotation_sso` | IP Rotation Pattern in SSO Spray | a spray rotating through 5–9 addresses in one hosting /24 |
| `wip_sso_tor` | A successful SSO sign-in from TOR | a success from a Tor exit; each run picks a user with no Tor history |
| `wip_sso_tunnel_operator` | A user authenticated successfully via SSO from a suspicious tunnel operator | a success from a commercial VPN exit |
| `wip_sso_tunnel_success` | Successful SSO authentication from a suspicious tunnel operator | the same |
| `wip_sso_suspicious_asn` | Suspicious SSO access from ASN | a success from cloud hosting |
| `wip_sso_first_asn_user` | First SSO access from ASN for user | a success from a home ISP in another office's metro |
| `wip_sso_first_asn_org` | First SSO access from ASN in organization | a success from an ASN the estate has not used |
| `wip_sso_impossible_travel` | Impossible traveler - SSO | home, then Japan, Singapore or Australia 4–15 minutes later |
| `wip_sso_possible_imp_travel` | Possible Impossible Travel Pattern - SSO | home, then Western Europe 45–90 minutes later |
| `wip_sso_new_country` | A user connected from a new country | a success from another office's country |
| `wip_sso_first_country_org` | First connection from a country in organization | a success from `org_first_country_pool` (KR, SG, MD) |
| `wip_sso_suspicious_country` | User attempted to connect from a suspicious country | a denied attempt from Russia, `location_restricted` |
| `wip_sso_abnormal_os` | SSO with abnormal operating system | the user's egress, with an OS they never use |
| `wip_sso_new_os` | SSO with new operating system | a mobile browser for a user who has only signed in from a computer |
| `wip_sso_abnormal_ua` | SSO with abnormal user agent | `python-requests`, `curl`, `Go-http-client`, headless Chrome or Postman |
| `wip_sso_multi_unusual` | A user accessed multiple unusual resources via SSO | 4–6 apps outside the user's set within minutes |
| `wip_sso_first_resource_org` | First SSO Resource Access in the Organization | an app nobody has used |
| `wip_sso_unusual_time` | A user logged in at an unusual time via SSO | a sign-in between 01:00 and 05:00 in the user's office local time |
| `wip_honey_sso` | SSO authentication attempt by a honey user | a denied attempt on a honey account |
| `wip_sso_machine_account` | SSO authentication by a machine account | a `HOST$` account on RDP |
| `wip_sso_service_account` | SSO authentication by a service account | an `svc_*` account on SSH from a jump host |
| `wip_disabled_user_sso` | A disabled user attempted to authenticate via SSO | a departed user, denied `user_disabled` |

Duo-only threats run in long sessions only and target no Cortex analytic. They are there
for correlation rules.

| Threat | What it sends |
|---|---|
| `wip_push_fatigue` | 6–12 unanswered or cancelled pushes from attacker infrastructure, then an approval |
| `wip_fraud_report` | the user presses "Report" on a push: `result` is `fraud` |
| `wip_new_phone_takeover` | help desk adds a new phone (`phone_create`), then it approves a sign-in from hosting |
| `wip_bypass_code_abuse` | help desk creates a bypass code (`bypass_create`), then it is used from hosting |
| `wip_sms_pumping` | a burst of SMS passcodes to premium international numbers |
| `wip_policy_weakened` | the Global Policy is set to allow new users and bypass |

In Bad User mode only these run, from the target's own egress:
- `wip_sso_abnormal_os`
- `wip_sso_new_os`
- `wip_sso_multi_unusual`
- `wip_sso_first_resource_org`
- `wip_sso_unusual_time`

`modules/bad_user_policy.py` excludes the rest.

## Things to check in testing

- **`eventtype` and `host`.** The modeling rule needs both. We believe the collector's
  `duo_client` library adds them, but the pack's own code does not set them. If a real Duo
  feed is ever available, compare one record.
- **Administrator action names.** These come from Duo's documentation:
  - `admin_login`, `ad_sync_begin`, `ad_sync_finish`
  - `user_update`, `phone_update`, `phone_create`
  - `bypass_create`, `policy_update`

  The `description` keys are best effort.
- **Unusual time.** The paced picker only chooses `wip_sso_unusual_time` while some office
  is between 01:00 and 05:00 local time. That happens roughly between 01:00 and 13:00 UTC,
  depending on DST.
  - A forced fire outside that window uses the office nearest to night, and may not alert.
  - Records are never back-dated, because `_time` may be read as ingestion time.
- **Tor.** `wip_sso_tor` needs `tor_exit_nodes`, which is filled at startup from Onionoo.
  Without it, the sign-in comes from a commercial VPN and lands as a tunnel-operator event.
- **First country and first ASN in the organization.** Both use `azure_common.rare_asn_loc`.
  Other modules draw from that pool too, so a country or ASN may already have been seen in
  the tenant before Duo uses it.
- **Honey users.** `wip_honey_sso` only alerts if `honey_users` (the same four names as
  Okta) are registered as honey users in Cortex.
- **The same alert from two sources.** The detectors are shared with Okta, so an alert
  from either source fires the same detector. Check the alert's data source when
  validating.

## Sources

- Duo Admin API: Authentication Logs v2, Administrator Logs, Telephony Logs (v1 and v2).
- Duo Log Sync (`duo_log_sync`): JSON output and field set.
- Cortex Marketplace "DUO Admin" pack: `DuoEventCollector`, and the `duo_duo_raw` modeling
  rule.
- Cortex documentation: Analytics alerts by data source, Duo.
