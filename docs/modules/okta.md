# Okta SSO

**Dataset:** `okta_sso_raw`
**Transport:** HTTP Collector
**Format:** Okta System Log REST API JSON (`/api/v1/logs` response format)

Simulates Okta Identity Engine (OIE) system log events for the XSIAM `okta_sso_raw` dataset. The XSIAM built-in Okta parser maps the System Log event schema to XDM. Each event is a complete Okta `LogEvent` JSON object matching the `/api/v1/logs` API response format, including `actor`, `client`, `authenticationContext`, `securityContext`, `debugContext`, `target`, and `outcome` sub-objects.

- **XIF:** XSIAM built-in Okta parser
- **Key XDM fields:** `actor.displayName`, `actor.alternateId` (email), `client.ipAddress`, `client.geographicalContext`, `eventType`, `outcome.result`, `authenticationContext.authenticationProvider`, `securityContext.domain`
- **Transport config:** `okta_config.collector_id` references the `okta_collector` entry in `http_collectors`

---

## Okta SSO — Benign Events

Events are generated continuously as background noise. Core authentication events (session.start, SSO, MFA verify) are weighted 3× heavier than all others to produce a realistic enterprise baseline.

SSO targets follow `okta_config.app_entitlements` (`okta_sso.user_apps`). Each user is assigned the core apps, their department's apps and 1-3 optional ones out of 350; benign SSO stays inside that set (80% habitual apps). An app outside a user's assignments is therefore genuinely new for them.

**User Session**

| EventType | Description |
|---|---|
| `user.session.start` | User login to Okta (password, FastPass, or MFA). Includes `debugContext`, `authenticationContext`, geo/IP context, and authenticator targets. |
| `user.session.end` | User logout from Okta. |
| `user.session.clear` | Admin clears all active sessions for a user. |
| `user.session.access_admin_app` | User accesses the Okta Admin Console from an active session. |
| `user.session.context.change` | Session context changes (network, device, or risk level shift). |
| `user.session.expire` | Session expires due to inactivity timeout. |

**User Authentication**

| EventType | Description |
|---|---|
| `user.authentication.sso` | User single sign on to app (SAML 2.0 or OIDC). |
| `user.authentication.auth_via_mfa` | MFA factor verification (Okta Verify Push, TOTP, SMS, Email, FastPass). |
| `user.authentication.verify` | Identity verification step (password accepted; MFA step now required). |
| `user.authentication.auth_via_webauthn` | WebAuthn/FIDO2 hardware key or passkey authentication (YubiKey, Touch ID, Windows Hello, Passkey). |
| `user.authentication.auth_via_kerberos` | Kerberos authentication via Okta Desktop SSO / AD-joined machine. |
| `user.authentication.auth_via_radius` | RADIUS authentication (corporate WiFi, VPN gateway, NAC). |
| `user.authentication.auth_via_IDP` | Authentication delegated to an external Identity Provider. |
| `user.authentication.auth_via_inbound_SAML` | Inbound SAML assertion from a federated IdP. |
| `user.authentication.auth_via_social` | Social login (Google, Apple, LinkedIn, GitHub, Microsoft, Facebook). |
| `user.authentication.slo` | Single logout — user session terminated across federated apps. |
| `user.authentication.universal_logout` | Universal Logout — all sessions terminated across all devices and apps. |

**User Account**

| EventType | Description |
|---|---|
| `user.account.update_password` | User self-service password change. |
| `user.account.reset_password` | Admin resets a user's password. |
| `user.account.expire_password` | Admin expires a user's password (forces reset on next login). |
| `user.account.unlock` | User self-unlocks via email/SMS recovery flow. |
| `user.account.unlock_by_admin` | Admin manually unlocks a locked account. |
| `user.account.unlock_token` | Account unlocked via one-time token. |
| `user.account.update_profile` | User or admin updates profile attributes (name, department, title). |
| `user.account.update_primary_email` | User changes their primary email address. |
| `user.account.update_secondary_email` | User changes their recovery/secondary email address. |
| `user.account.update_phone` | User changes their SMS/voice phone number. |
| `user.account.privilege.grant` | Admin role or privilege granted to a user. |
| `user.account.privilege.revoke` | Admin role or privilege revoked from a user. |
| `user.account.report_suspicious_activity_by_enduser` | User flags their own session as suspicious via end-user email alert. |

**User Lifecycle**

| EventType | Description |
|---|---|
| `user.lifecycle.create` | New user account created. |
| `user.lifecycle.activate` | User account activated (first login enabled). |
| `user.lifecycle.reactivate` | Previously deactivated account reactivated. |
| `user.lifecycle.suspend` | Account suspended (retains data; blocks login). |
| `user.lifecycle.unsuspend` | Suspended account restored. |
| `user.lifecycle.deactivate` | Account deactivated (soft delete). |
| `user.lifecycle.delete.initiated` | Account deletion initiated. |
| `user.lifecycle.delete.completed` | Account permanently deleted. |

**User MFA**

| EventType | Description |
|---|---|
| `user.mfa.factor.activate` | MFA factor enrolled and activated (Okta Verify, TOTP, SMS, Email, WebAuthn). |
| `user.mfa.factor.deactivate` | MFA factor removed from user's account. |
| `user.mfa.factor.suspend` | MFA factor temporarily suspended. |
| `user.mfa.factor.update` | MFA factor configuration updated. |
| `user.mfa.factor.reset_all` | Admin resets all MFA factors for a user. |
| `user.mfa.factor.challenge` | Okta presents MFA challenge (pre-verify step in OIE flow). |
| `user.mfa.okta_verify` | Okta Verify push notification sent. |
| `user.mfa.okta_verify.deny_push` | User explicitly denies an Okta Verify push notification. |
| `user.mfa.attempt_bypass` | Attempt to bypass MFA step detected. |

**User Risk**

| EventType | Description |
|---|---|
| `user.risk.detect` | Risk signal detected for a user (new country, anomalous behaviour, known threat IP). |
| `user.risk.change` | User's risk level changes (escalated or de-escalated). |

**User Registration**

| EventType | Description |
|---|---|
| `user.registration.create` | Self-service user registration submitted. |

**Group**

| EventType | Description |
|---|---|
| `group.lifecycle.create` | New group created. |
| `group.lifecycle.delete` | Group deleted. |
| `group.user_membership.add` | User added to a group. |
| `group.user_membership.remove` | User removed from a group. |
| `group.profile.update` | Group name or description updated. |
| `group.privilege.grant` | Admin privilege granted to a group. |
| `group.privilege.revoke` | Admin privilege revoked from a group. |
| `group.application_assignment.add` | Application assigned to a group. |
| `group.application_assignment.remove` | Application unassigned from a group. |

**Application Lifecycle & Membership**

| EventType | Description |
|---|---|
| `application.lifecycle.create` | New application integration created in Okta. |
| `application.lifecycle.activate` | Application activated. |
| `application.lifecycle.deactivate` | Application deactivated. |
| `application.lifecycle.delete` | Application deleted. |
| `application.lifecycle.update` | Application settings updated. |
| `application.user_membership.add` | User assigned to an application. |
| `application.user_membership.remove` | User unassigned from an application. |
| `application.user_membership.provision` | User provisioned in a downstream application (SCIM). |
| `application.user_membership.deprovision` | User deprovisioned in a downstream application (SCIM). |
| `application.policy.sign_on.deny_access` | Sign-on policy denied user access to an application. |
| `app.generic.provision.assign_user_to_app` | User assigned to app via provisioning. |
| `app.generic.import.started.incremental_import` | AD/LDAP incremental sync job started. |
| `app.generic.import.success` | AD/LDAP sync job completed successfully. |
| `app.generic.unauth_app_access_attempt` | Unauthorized attempt to access an application. |

**App User Management (SCIM / Provisioning)**

| EventType | Description |
|---|---|
| `app.user_management.push_new_user` | SCIM push creates a new user account in a downstream app. |
| `app.user_management.push_user_deactivation` | SCIM push deactivates a user account in a downstream app. |
| `app.user_management.push_password_update.success` | Password sync pushed successfully to downstream app. |
| `app.user_management.push_password_update.failure` | Password sync push failed (app unavailable, invalid credentials). |
| `app.user_management.push_profile_update.success` | Profile attribute sync pushed successfully to downstream app. |

**App Access Requests**

| EventType | Description |
|---|---|
| `app.access_request.request` | User requests access to an application. |
| `app.access_request.grant` | Access request approved. |
| `app.access_request.deny` | Access request denied. |

**App OAuth2 / OIDC**

| EventType | Description |
|---|---|
| `app.oauth2.as.authorize` | OAuth2 authorization request (SUCCESS or FAILURE). |
| `app.oauth2.as.authorize.scope_denied` | OAuth2 scope denied by policy. |
| `app.oauth2.as.token.grant.access_token` | Access token issued (authorization_code or client_credentials flow). |
| `app.oauth2.as.token.grant.refresh_token` | Refresh token issued. |
| `app.oauth2.as.token.grant.id_token` | OIDC id_token issued alongside access token. Fires on every OIDC login. |
| `app.oauth2.as.introspect` | Token introspection — API/service validates a bearer token. Common in microservice architectures. |
| `app.oauth2.as.token.revoke` | OAuth2 token revoked. |
| `app.oauth2.as.token.detect_reuse` | One-time refresh token reuse detected (potential session hijack). |
| `app.oauth2.as.consent.grant` | User grants OAuth2 consent to an app. |
| `app.oauth2.as.consent.revoke` | User revokes OAuth2 consent from an app. |
| `app.oauth2.signon` | OIDC SSO sign-on event. |
| `app.oauth2.client.lifecycle.create` | New OAuth2 client application registered. |
| `app.oauth2.client.lifecycle.delete` | OAuth2 client application deleted. |

**Policy**

| EventType | Description |
|---|---|
| `policy.evaluate_sign_on` | Sign-on policy evaluated for a user login attempt. |
| `policy.lifecycle.create` | New policy created. |
| `policy.lifecycle.update` | Policy updated. |
| `policy.lifecycle.delete` | Policy deleted. |
| `policy.lifecycle.activate` | Policy activated. |
| `policy.lifecycle.deactivate` | Policy deactivated. |
| `policy.rule.add` | Rule added to a policy. |
| `policy.rule.update` | Policy rule updated (e.g., MFA requirement changed). |
| `policy.rule.delete` | Policy rule deleted. |
| `policy.rule.activate` | Policy rule activated. |
| `policy.rule.deactivate` | Policy rule deactivated. |
| `policy.auth_reevaluate.fail` | Re-evaluation of auth policy failed for an active session. |
| `policy.entity_risk.evaluate` | Entity risk policy evaluated. |
| `policy.entity_risk.action` | Entity risk policy action taken (step-up MFA, session termination). |

**Security**

| EventType | Description |
|---|---|
| `security.threat.detected` | Okta ThreatInsight detected a threat (credential stuffing, brute force). |
| `security.attack.start` | Okta identifies the start of an attack pattern. |
| `security.attack.end` | Okta identifies the end of an attack pattern. |
| `security.breached_credential.detected` | Breached credential detected (dark web exposure, known breach). |
| `security.session.detect_client_roaming` | Session token used from a different IP than it was issued to. |
| `security.trusted_origin.create` | New trusted origin (CORS/redirect) added. |
| `security.trusted_origin.update` | Trusted origin updated. |
| `security.trusted_origin.delete` | Trusted origin deleted. |
| `security.events.provider.receive_event` | Third-party risk signal received (RISKY_USER from Zscaler, CrowdStrike, etc.). |
| `security.authenticator.lifecycle.activate` | Authenticator method activated org-wide. |
| `security.authenticator.lifecycle.deactivate` | Authenticator method deactivated org-wide. |

**Zone**

| EventType | Description |
|---|---|
| `zone.create` | New network zone created. |
| `zone.update` | Network zone updated. |
| `zone.delete` | Network zone deleted. |
| `zone.activate` | Network zone activated. |
| `zone.deactivate` | Network zone deactivated. |
| `zone.make_blacklist` | Zone added to blocklist. |
| `zone.remove_blacklist` | Zone removed from blocklist. |

**System**

| EventType | Description |
|---|---|
| `system.api_token.create` | API token created by an admin. |
| `system.api_token.revoke` | API token revoked. |
| `system.api_token.update` | API token updated. |
| `system.api_token.enable` | API token re-enabled. |
| `system.agent.ad.push_password_update` | AD agent syncs a password change from on-premises Active Directory. Actor is SystemPrincipal (not a human). Very high volume in hybrid deployments. |
| `system.email.send_factor_verify_message` | Email OTP verification message sent. |
| `system.email.password_reset.sent_message` | Password reset email sent. |
| `system.email.new_device_notification.sent_message` | New device notification email sent. |
| `system.sms.send_factor_verify_message` | SMS OTP verification message sent. |
| `system.sms.send_password_reset_message` | SMS password reset message sent. |
| `system.voice.send_mfa_challenge_call` | Voice call MFA challenge placed. |
| `system.voice.send_password_reset_call` | Voice call password reset placed. |
| `system.push.send_factor_verify_push` | Okta Verify push notification sent. |
| `system.idp.lifecycle.create` | External Identity Provider created. |
| `system.idp.lifecycle.update` | External Identity Provider updated. |
| `system.idp.lifecycle.delete` | External Identity Provider deleted. |
| `system.idp.lifecycle.activate` | External Identity Provider activated. |
| `system.idp.lifecycle.deactivate` | External Identity Provider deactivated. |
| `system.org.rate_limit.violation` | Org-level API rate limit violated. |
| `system.org.rate_limit.warning` | Org-level API rate limit warning threshold reached. |
| `system.org.rate_limit.burst` | Org-level API rate limit burst detected. |
| `system.log_stream.lifecycle.create` | Log streaming destination created (SIEM/Splunk/Datadog). |
| `system.log_stream.lifecycle.delete` | Log streaming destination deleted. |
| `system.mfa.factor.activate` | MFA factor type activated org-wide. |
| `system.mfa.factor.deactivate` | MFA factor type deactivated org-wide. |

**IAM (Custom Roles & Resource Sets)**

| EventType | Description |
|---|---|
| `iam.role.create` | Custom admin role created. |
| `iam.role.delete` | Custom admin role deleted. |
| `iam.role.update` | Custom admin role updated. |
| `iam.resourceset.bindings.add` | Admin role binding created (user assigned to custom role). |
| `iam.resourceset.bindings.delete` | Admin role binding removed. |

**Device**

| EventType | Description |
|---|---|
| `device.enrollment.create` | New device enrolled in Okta Device Trust. |
| `device.user.add` | Device assigned to a user. |
| `device.user.remove` | Device unassigned from a user. |
| `device.lifecycle.activate` | Device activated. |
| `device.lifecycle.deactivate` | Device deactivated. |
| `device.lifecycle.delete` | Device deleted from Okta. |
| `device.lifecycle.suspend` | Device suspended. |
| `device.lifecycle.unsuspend` | Device unsuspended. |
| `device.assurance.policy.evaluate` | Device assurance policy evaluated (COMPLIANT or NON_COMPLIANT). |

**Hooks**

| EventType | Description |
|---|---|
| `hook.outbound.request.sent` | Outbound event hook request sent to an external endpoint (Slack, SIEM, ServiceNow). Actor is SystemPrincipal. |

---

## Threats

The 42 threats you can fire on demand, and the detection each one triggers, are in
[Detections](../detections.md#identity).

These run only in long-running sessions and are not offered on demand: `policy_deny`, `break_glass_login`, `breached_credential`, `session_roaming`, `token_reuse`, `risk_detect`, `risk_change`, `policy_risk_action`, `policy_reeval_fail`, `account_lock_limit`, `unauth_app_access`, `oauth2_scope_denied`, `app_sign_on_deny`, `security_events_provider`, `idp_delete`, `admin_privilege_revoke`, `breached_credential_login`, `risk_policy_bypass`, `shadow_idp_attack`, `universal_logout_bypass`, `defense_evasion`, `third_party_signal_access`, `dormant_account_reactivation`, `oauth_consent_abuse`, `session_clear_bypass`, `rogue_oauth_client_spray`, `ephemeral_account`, `lateral_sso_attempts`, `log_stream_evasion`, `radius_brute_force`, `cross_idp_hijack`, `scim_bulk_create`, `device_assurance_bypass`, `oauth2_token_farm`, `registration_abuse`, `group_privilege_escalation`, `refresh_token_persistence`, `sms_otp_bombing`, `aitm_phishing`, `event_hook_deletion`, `malicious_oauth_app`.

## Attack Source Infrastructure (Tor is reserved)

Sourcing threats from Tor exits fills users' Okta profiles with Tor activity, and the
profile-scored Analytics BIOC "A successful SSO sign-in from TOR" stops firing once Tor
is normal for a user. So Tor is reserved for the threats where it is the signal.

- **Tor is used only by the threats where it is the signal:** `tor_login`, `sso_tor`,
  `tor_zone_bypass_access`, `tor_admin_app_pivot`, and `mfa_bombing`.
- **Every other threat** comes from attacker infrastructure: cloud/VPS hosting (55%,
  real provider ranges and ASNs), a commercial VPN (30%, still flagged as anonymized),
  or a residential-proxy exit (15%).
- **Tor is rare per user:** a Tor threat targets a user with no Tor activity yet in the
  current run, unless a scenario names its victim.

Measured locally: Tor is ~1.6% of threat events.

## User-Agent Fidelity

Okta previously picked a user-agent **at random per event** from a 33-entry pool, so one
person appeared to own 33 browsers — exactly backwards for "new device for this user".

Each event now reports the acting user's own sticky device agent, composed by
`modules/user_agents.py` and stable across restarts (a device fingerprint that changed on
every restart would make the whole estate look like new hardware). ~110 distinct agents
across the corpus, up from 33.

Threat generators that *need* an anomalous agent — `abnormal_user_agent`, `new_os`,
`abnormal_os` — still override it deliberately, so those detections continue to work.

Related: `Windows NT 11.0` was removed from the agent pools. It does not exist —
Windows 11 reports `Windows NT 10.0`, and Microsoft deliberately did not bump it.
