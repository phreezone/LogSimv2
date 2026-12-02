# Okta

Okta Identity Engine System Log events, in the `/api/v1/logs` JSON format.

| | |
|---|---|
| Dataset | `okta_sso_raw` |
| Sent by | HTTP collector (`HTTP_COLLECTOR_URL`, `OKTA_KEY`) |
| Settings | `okta_config` in `config.json` |

## What it sends

166 System Log event types. Sign-ins, SSO and MFA checks are weighted three times heavier
than everything else, as in a real tenant.

| Area | Types | Examples |
|---|---|---|
| Sessions | 6 | `user.session.start`, `user.session.end`, `user.session.access_admin_app` |
| Authentication | 11 | `user.authentication.sso`, `auth_via_mfa`, `auth_via_webauthn`, `auth_via_radius` |
| Accounts | 13 | Password changes and resets, unlocks, profile updates |
| Lifecycle | 8 | `user.lifecycle.create`, `activate`, `suspend`, `deactivate` |
| MFA factors | 9 | Factor enrol, reset, suspend |
| Risk and registration | 3 | `user.risk.detect`, `user.risk.change`, `user.registration.create` |
| Groups | 9 | Group create and delete, membership changes |
| Applications | 35 | App lifecycle and membership, SCIM provisioning, access requests, OAuth 2.0 and OIDC |
| Policy | 14 | `policy.evaluate_sign_on`, policy and rule changes |
| Security | 11 | `security.threat.detected`, attack start and end |
| Network zones | 7 | Zone create, update, delete |
| System | 25 | API tokens, org settings, log streams, email and SMS delivery |
| Admin roles | 5 | Custom roles and resource sets |
| Devices | 9 | Enrolment, device assignment |
| Hooks | 1 | `hook.outbound.request.sent` |

**SSO stays inside each user's apps.** `okta_config.app_entitlements` gives each user the
core apps, their department's apps and one to three optional ones, from 350 apps. Normal
SSO stays in that set, so an app outside it is new for that user.

**Each user keeps their own device.** User-agents are generated per device and stay the same
across restarts. Only the threats that need a strange agent (`abnormal_user_agent`, `new_os`,
`abnormal_os`) change it.

## Threats

The 42 threats you can fire on demand, and the detection each one triggers, are in
[Detections](../detections.md#identity).

These run only in long-running sessions and are not offered on demand: `policy_deny`, `break_glass_login`, `breached_credential`, `session_roaming`, `token_reuse`, `risk_detect`, `risk_change`, `policy_risk_action`, `policy_reeval_fail`, `account_lock_limit`, `unauth_app_access`, `oauth2_scope_denied`, `app_sign_on_deny`, `security_events_provider`, `idp_delete`, `admin_privilege_revoke`, `breached_credential_login`, `risk_policy_bypass`, `shadow_idp_attack`, `universal_logout_bypass`, `defense_evasion`, `third_party_signal_access`, `dormant_account_reactivation`, `oauth_consent_abuse`, `session_clear_bypass`, `rogue_oauth_client_spray`, `ephemeral_account`, `lateral_sso_attempts`, `log_stream_evasion`, `radius_brute_force`, `cross_idp_hijack`, `scim_bulk_create`, `device_assurance_bypass`, `oauth2_token_farm`, `registration_abuse`, `group_privilege_escalation`, `refresh_token_persistence`, `sms_otp_bombing`, `aitm_phishing`, `event_hook_deletion`, `malicious_oauth_app`.

## Where attacks come from

Tor is used only where it is the signal: `tor_login`, `sso_tor`, `tor_zone_bypass_access`,
`tor_admin_app_pivot` and `mfa_bombing`. If Tor showed up in every attack, it would become
normal for users, and *A successful SSO sign-in from TOR* would stop firing. Each Tor threat
picks a user with no Tor activity yet in the run, unless a scenario names the victim.

Every other threat comes from cloud hosting (55%, real provider ranges), a commercial VPN
(30%) or a residential proxy (15%).

## Format notes

Each event is a complete Okta `LogEvent` JSON object. The Okta parser maps `actor`,
`client.ipAddress`, `client.geographicalContext`, `eventType`, `outcome.result`,
`authenticationContext` and `securityContext` to the data model. The collector is set by
`okta_config.collector_id`, which points at an entry in `http_collectors`.
