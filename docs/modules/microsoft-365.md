# Microsoft 365

Exchange Online, SharePoint and OneDrive, DLP, Copilot and Power BI audit records, in the Office
365 Management Activity API format. These feeds share the [Entra](microsoft-entra.md) modules'
users, transport and threat pacing.

| | |
|---|---|
| Sent by | The tenant's built-in Cribl receiver (`CRIBL_COLLECTOR_URL`, `CRIBL_TOKEN`) |
| Content pack | Office 365 |
| Settings | `o365_exchange_config`, `o365_sharepoint_config`, `o365_dlp_config`, `o365_general_config` in `config.json` |

| Module | What it sends | Dataset |
|---|---|---|
| `o365_exchange` | Exchange admin cmdlets, mailbox actions, MailItemsAccessed | `msft_o365_exchange_online_raw` |
| `o365_sharepoint` | SharePoint and OneDrive file and sharing activity | `msft_o365_sharepoint_online_raw` |
| `o365_dlp` | DLP rule matches | `msft_o365_dlp_raw` |
| `o365_general` | Copilot interactions, Power BI views | `msft_o365_general_raw` |

## What it sends

- **Exchange:** routine mailbox activity (mostly MailItemsAccessed, then send, move, ordinary
  inbox rules and logins) and a little admin work.
- **SharePoint and OneDrive:** document access, edits, previews, uploads, downloads, page views
  and folder operations, mostly in business hours. File paths come from a large corpus with
  popular and rarely used files, so files recur while paths stay varied.
- **DLP:** low-severity, notify-only matches, the routine false positives.
- **General:** Copilot interactions and Power BI report and dashboard views.

## Threats

| Module | On demand | Long-running sessions only |
|---|---|---|
| `o365_exchange` | 31 | `send_as_permission`, `cas_mailbox_changed`, `audit_bypass` |
| `o365_sharepoint` | 11 | `mass_download`, `full_sync_download`, `anonymous_link`, `external_sharing`, `malware_detected`, `malware_suspicious_filename`, `site_collection_admin_added`, `anon_link_used_external`, `external_sharing_unusual_domain`, `mass_file_deletion`, `mass_file_editing`, `mass_file_upload`, `aip_sensitive_file_access`, `sharepoint_enumeration`, `onedrive_enumeration`, `onedrive_folder_creation`, `onenote_enumeration`, `teams_enumeration`, `unusual_m365_storage_access` |
| `o365_dlp` | 0 | 4: blocked outbound mail with PII or card data, a blocked SharePoint share, a burst of matches, sensitive data shared externally |
| `o365_general` | 0 | 2: Power BI mass report export and bulk print |

Each on-demand threat, and the detection it triggers, is in
[Detections](../detections.md#email-and-collaboration).

SharePoint downloads, uploads and enumeration, and Exchange inbox-rule and mailbox-enumeration
threats, also send the Graph API request behind each record. See
[Event Hub copies](microsoft-entra.md#event-hub-copies).

## Format notes

- **Exchange:** admin records carry `Parameters` as `[{Name, Value}]`; mailbox actions carry
  `LogonType` (0 owner, 2 delegate), `MailboxOwnerUPN` and `ClientInfoString`;
  MailItemsAccessed carries `MailAccessType` in `OperationProperties`.
- **SharePoint:** `ObjectId` is the full file URL, with `SiteUrl`, `SourceFileName`,
  `SourceRelativeUrl`, `ItemType`, `EventSource` and `GeoLocation`.
- **DLP:** `PolicyDetails` lists each policy's rules, actions, severity and matched sensitive
  information types, with `ExchangeMetaData` for mail or `SharePointMetaData` for files. This
  feed follows Microsoft's schema; it isn't sampled from a live tenant.
- **Copilot:** `CopilotEventData`, `CopilotLogVersion` and `AppIdentity`.
