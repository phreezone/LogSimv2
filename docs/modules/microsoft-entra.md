# Microsoft Entra ID (Azure AD)

Sign-ins and directory changes from a Microsoft Entra tenant, for XSIAM's Identity and Cloud
analytics. Users come from LogSim's shared user model, so a user who signs in to Entra is the
same person who logs on to Windows, browses through Zscaler and signs in to Okta.

| | |
|---|---|
| Sent by | The tenant's built-in Cribl receiver (`CRIBL_COLLECTOR_URL`, `CRIBL_TOKEN`); no Cribl instance or Microsoft tenant needed |
| Content packs | Office 365, and Azure AD / Entra ID |
| Settings | `azure_ad_signin_config`, `azure_ad_audit_config`, `o365_azure_ad_config`, `azuread_identity_protection_config`, `azuread_campaigns_config` in `config.json` |

Setup is in [The quick route](../setup/4-connect-your-tenant.md#the-quick-route-one-token-for-everything).
How sends are routed is in [Transports](../transports.md).

| Module | What it sends | Dataset |
|---|---|---|
| `azuread_signin` | Microsoft Graph sign-ins | `msft_azure_ad_raw` |
| `azuread_audit` | Microsoft Graph directory audit | `msft_azure_ad_audit_raw` |
| `o365_azuread` | Office 365 Management Activity, Azure AD workload (sign-ins and directory operations) | `msft_o365_azure_ad_raw` |
| `azuread_identity_protection` | Provisioning logs and Identity Protection risk detections | `msft_azure_raw` |
| `azuread_campaigns` | Multi-stage campaigns sent through the feeds above and Windows | |

Exchange, SharePoint, DLP and Copilot are on [Microsoft 365](microsoft-365.md).

## What it sends

- **Sign-ins:** mostly silent token refreshes (Outlook, Teams, OneDrive, mobile), then
  interactive sign-ins, then routine failures such as a mistyped password or MFA required.
  Each user keeps a stable office and home address, so analytics build steady per-user
  profiles.
- **Directory audit:** user and group maintenance, app consent, password resets and device
  registration. Admin actions come from IT staff during business hours. Activity names match
  Microsoft's audit activity reference.
- **O365 Azure AD:** mostly successful sign-ins, some failures and occasional directory
  changes. This is a separate feed from the Graph sign-ins, as in a tenant that collects both.
- **Identity Protection:** provisioning sync cycles and low-level, dismissed risk detections.

**Addresses look real to XSIAM.** XSIAM geolocates addresses itself, so every office, home ISP,
mobile carrier and attacker hosting range is announced by the ISP and located in the city the
record names. A day at home or a phone sign-in stays in the user's own metro, so it never
looks like travel. If you change an address block, check it against a GeoIP and ASN lookup.

### Event Hub copies

XSIAM's Cloud analytics read `cloud_audit_logs`, which the Graph
datasets don't reach. So the modules also send Event Hub copies to `msft_azure_raw`:

| Copy | Lands in `cloud_audit_logs` as |
|---|---|
| Every sign-in | `azure_ad_signin_logs` |
| Every directory change | `azure_ad_audit_logs` |
| The Graph API request behind a change, and routine Graph calls after some sign-ins | `microsoft_graph_activity_logs` |

Benign traffic leaves out any change or Graph request that a Cloud analytic alerts on by
itself. To stop the copies for a module, set `"eventhub_copies": false` in its settings.

## Threats

| Module | On demand | Long-running sessions only |
|---|---|---|
| `azuread_signin` | 34 | `brute_force`, `password_spray`, `impossible_travel`, `high_risk_signin`, `saas_api_from_tor`, `saas_api_from_tor_mobile`, `multi_resource_sso`, `multi_sso_anon_proxy`, `aad_connect_sync_unusual_host`, `disabled_user_signin`, `dormant_account_signin`, `honey_user_signin`, `suspicious_country_signin`, `sso_abnormal_user_agent`, `sso_abnormal_os`, `machine_account_sso`, `sso_spray_ip_rotation`, `pentest_tool_activity`, `first_sso_new_asn`, `unusual_resource_access_by_app`, `app_access_unknown_tenant`, `sp_token_remote_usage`, `mi_token_remote_usage`, `device_code_auth_flow`, `service_account_sso`, `powershell_signin`, `new_device_signin`, `new_country_signin`, `account_lockout_spray`, `graph_enumeration`, `graph_throttling_app`, `graph_throttling_user`, `graph_denied_burst`, `graph_large_responses`, `graph_privileged_app_call` |
| `azuread_audit` | 37 | `mfa_fraud_reported`, `owner_removed_from_application`, `first_powershell_op`, `onprem_sync_collision`, `ca_operation_unusual`, `tap_registered`, `bitlocker_key_retrieval`, `owner_added_to_application`, `sp_app_role_assigned`, `application_uri_modification`, `pim_elevation_request`, `device_registration_policy_mod`, `account_unlock_password_reset`, `app_privilege_escalation`, `app_credential_added`, `security_info_disabled`, `cross_tenant_trust_abuse`, `cross_tenant_sync_outbound`, `delegated_admin_partner_abuse`, `multitenant_org_join`, `cross_tenant_default_weakened`, `user_account_created`, `user_account_deleted`, `short_lived_account`, `multiple_admin_role_removals`, `pim_member_removal`, `sp_created`, `sp_removed`, `auth_method_added`, `group_created_deleted` |
| `azuread_identity_protection` | 0 | 30 correlation-only (see below) |
| `o365_azuread` | 0 | 14: spray, brute force, impossible travel, Tor sign-in, admin role changes, MFA disabled, account create and delete, federation change, PIM role change |

Each on-demand threat, and the detection it triggers, is in
[Detections](../detections.md#identity).

Identity Protection risk detections (`UserRiskEvents`, `ServicePrincipalRiskEvents`) feed no
XSIAM analytic: the one risk-aware Azure analytic, "A possible risky login to Azure", reads the
sign-in record's risk level instead. All 30 `azuread_identity_protection` threats are therefore
correlation-only, covered by two rules from `integrations/entra_risk_correlation_rules.py`:
a medium or high detection still `atRisk`, one rule for users and one for service principals.
They can be fired on demand through the MCP only. 29 were validated end to end on 2026-12-17
(fire, ingest, correlation alert) and carry no `wip_` prefix; `wip_generic_risk` keeps it until
it is seen to alert.

Some detections need more than the records: Identity Analytics, the Cloud Identity Engine and a
baseline (brute force, spray, lockout, impossible travel, and disabled, honey, service, machine
and dormant accounts). Sign-in brute force in this tenant is covered by the Okta and Cisco ASA
correlation rules.

**How often threats fire.** Microsoft feeds fire threats as episodes (one burst or sequence
each) at a steady rate per hour, whatever the module's interval. Each module first sends 500
benign records so a baseline exists.

| Threat level | Episodes per hour, per module | Across all seven feeds |
|---|---|---|
| Benign Traffic Only | 0 | none |
| Realistic | 0.03 | about 5 a day |
| Elevated | 0.15 | about 25 a day |
| High | 0.6 | about 100 a day |
| Extreme | 2.0 | about 340 a day |
| Insane | 6.0 | about 1,000 a day |

## Identity campaigns

`azuread_campaigns` threads one victim or attacker through several datasets, so XSIAM can fold
the steps into one incident. Steps go to the Graph sign-in, Graph audit and O365 feeds, and to
Windows. The Windows steps are skipped when the WEC settings aren't in `.env`.

There are 21 campaigns, including BEC, ransomware, OAuth consent abuse, AiTM token theft,
golden SAML, privilege escalation to Global Admin, MFA tampering, and rogue-tenant cross-tenant
sync.

- **Run one:** on the dashboard, **Threats & Scenarios → Run Attack Scenario**, entries named
  "Identity Campaign — …".
- **Random campaigns:** the **Random identity campaigns** toggle in that panel starts one about
  every 12 hours, never less than 2 hours apart. It is off each time the dashboard starts.
  Change the timing with `random_mean_hours` and `random_min_gap_hours`.

## Format notes

- Each record is posted with its feed's Source-Identifier, which picks the dataset and parser.
  A wrong or missing header still returns HTTP 200, but the record lands unparsed.
- Directory audit `modifiedProperties` old and new values are JSON-encoded strings, and
  `additionalDetails` is a key/value list, as in Graph.
- App-lifecycle records match what the Entra portal writes. Application-targeted operations use
  `type: "Application"`, and the certificate activities use an en dash and a trailing space in
  their names.
- Identity Protection sends `ProvisioningLogs` and `UserRiskEvents` /
  `ServicePrincipalRiskEvents`. It doesn't send `RiskyUsers` or `RiskyServicePrincipals`,
  because XSIAM drops them before they reach the dataset.

## Settings

| Setting | Effect |
|---|---|
| `eventhub_copies` | `false` stops the Event Hub copies for that module |
| `LOGSIM_CIE_IDENTITY_MAP` in `.env`, or `cie_identity_map_path` | An identity map exported from Cloud Identity Engine. With it, ITDR enrichment attaches to Entra users. The default path, used if present, is `state/cie_identity_map.json` |

Behavioral analytics need 14 days to activate and 30 days of training. Correlation and BIOC
rules fire without a baseline.
