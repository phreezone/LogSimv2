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
`_time`:
- `eventtype` and `host` are added by the `duo_client` library the collector calls.
- `_time` is set by the collector, from `isotimestamp`.

The pack's modeling rule (`DuoModelingRule_2_11`) filters on those three `eventtype`
values and maps `host` to `xdm.observer.name`. A record without them is never modeled.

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
- directory syncs: `ad_sync_finish` by `AD User Sync: <DC>` with a `user_update` for each
  changed user, and an `admin_sync_begin`/`admin_sync_finish` pair by
  `AD Admin Sync: AD Admin Sync`
- help-desk user and phone updates
- admin logins, mostly through Okta SSO (`saml_idp`), some with an SMS passcode
  (telephony context `administrator login`)
- new hires enrolling: an activation SMS (context `enrollment`), `phone_create`, then an
  `enrollment` authentication record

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
| `wip_new_phone_takeover` | help desk adds a new phone (`phone_create`) and attaches it to the user (`user_update`), Duo texts it to verify (context `verify`), then it approves a sign-in from hosting |
| `wip_bypass_code_abuse` | help desk issues a bypass code (`user_update`), then it is used from hosting |
| `wip_sms_pumping` | a burst of SMS passcodes to premium international numbers |
| `wip_policy_weakened` | a high-value application's policy is relaxed (`integration_update`) |

In Bad User mode only these run, from the target's own egress:
- `wip_sso_abnormal_os`
- `wip_sso_new_os`
- `wip_sso_multi_unusual`
- `wip_sso_first_resource_org`
- `wip_sso_unusual_time`

`modules/bad_user_policy.py` excludes the rest.

## Things to check in testing

- **Administrator `description` keys.** Every `action` value appears in `duo_client`'s
  action list or in Elastic's sample records.
  - These follow Elastic's real records, key for key: `admin_login`, `ad_sync_finish`,
    `admin_sync_begin`/`admin_sync_finish` (with a shared `Sync Ref. Code`),
    `phone_create`, `phone_update` and the help-desk and sync `user_update` records.
  - Still best effort: the bypass-code `user_update` and `integration_update`, which no
    public sample shows.
  - The modeling rule reads only `ip_address`, `email`, `factor` and `role` from
    `description`.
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

- [Duo Admin API](https://duo.com/docs/adminapi): allowed values for v2 authentication
  `result`, `reason`, `factor` and `event_type`, and telephony `type` and `context`.
- [duo_client_python `admin.py`](https://github.com/duosecurity/duo_client_python/blob/master/duo_client/admin.py):
  adds `eventtype` and `host`; lists the administrator actions.
- [DuoAdminApi pack](https://github.com/demisto/content/tree/master/Packs/DuoAdminApi): the
  `DuoEventCollector` (vendor and product `duo`, `_time` from `isotimestamp`) and
  `DuoModelingRule_2_11`.
- [Elastic Cisco Duo test samples](https://github.com/elastic/integrations/tree/main/packages/cisco_duo/data_stream):
  raw auth, admin and telephony records.
- [Sekoia Cisco Duo](https://docs.sekoia.com/integration/categories/iam/cisco_duo_security):
  sample records.
- [Duo Log Sync](https://github.com/duosecurity/duo_log_sync): JSON or CEF output.
- Cortex documentation: Analytics alerts by data source, Duo.
