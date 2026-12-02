# Proofpoint TAP

Proofpoint Targeted Attack Protection email events, in the TAP SIEM API JSON format. XSIAM
has no published analytics for Proofpoint; its threats are for correlation rules.

| | |
|---|---|
| Dataset | `proofpoint_tap_raw` |
| Sent by | HTTP collector (`HTTP_COLLECTOR_URL`, `PROOFPOINT_KEY`) |
| Settings | `proofpoint_config` in `config.json` |

## What it sends

Normal business mail, delivered (`message-delivered`): realistic subjects, senders from
partner and SaaS domains, about half with a clean attachment, some with CC recipients, and
low spam and phish scores.

| Event type | Meaning |
|---|---|
| `message-delivered` | Delivered to the mailbox: normal mail, or BEC with no payload to block |
| `message-blocked` | Quarantined: phishing, malware, spam or macro documents |
| `click-blocked` | A user clicked a rewritten link and TAP blocked the site |
| `click-permitted` | A user clicked a link TAP allowed, later found to be malicious |

## Threats

None are offered on demand. They run in long-running sessions and in attack scenarios.

| Threat | Weight | What it sends |
|---|---|---|
| `phishing_url` | 20 | A blocked phishing message with a rewritten URL and a suspicious reply-to |
| `malware_attachment` | 18 | A blocked message whose attachment the sandbox detonated as malicious |
| `credential_phishing` | 15 | Fake Microsoft 365, VPN or lockout sign-in lures to 1–5 people |
| `bec_impostor` | 12 | A delivered CEO or CFO impersonation from a lookalike domain, with a high impostor score and a personal reply-to |
| `spam_campaign` | 10 | 5–18 spam messages from one sender address |
| `click_blocked` | 10 | A blocked click from the user's office egress address |
| `malicious_macro` | 8 | A macro-enabled Office document detonated in the sandbox |
| `phishing_campaign` | 7 | One sender, subject and threat sent to 4–10 people |
| `click_permitted` | 5 | A click that reached the phishing page, timed 30–60 minutes ago |
| `qr_code_phishing` | 3 | A QR code in a PNG, caught by the QR scanner rather than URL rewriting |
| `callback_phishing` | 2 | A phone-number lure with no link or attachment |

Attack scenarios also use `CLICK_BLOCKED` and `CLICK_PERMITTED` for a chosen user. The click
comes from that user's office egress address, the same one their Entra and Okta sign-ins and
Zscaler traffic use.

**Generated values.** Senders, subjects and attachments are generated for each message. A
threat's sender domain matches its lure's brand (a Microsoft lure comes from a
Microsoft-looking domain). Malicious attachments cover `.docm`, `.exe`, `.iso`, `.js`,
`.lnk`, `.xlsm` and `.zip`; content types match the extension, and each malware family
matches its delivery format. See [Generated values](../value-cardinality.md).

## Format notes

- `fromAddress` and `replyToAddress` are arrays. On message events, `recipient` is a JSON
  array string; on click events it's a plain string.
- Click events have a different shape: top-level `campaignId`, `threatID` and `threatTime`,
  and no `messageParts` or `threatsInfoMap`.
- `policyRoutes` always starts with `default_inbound`. Messages to executives or finance add
  a second route.
- Each `messageParts` entry carries `filename`, `contentType`, `md5`, `sha256` and
  `sandboxStatus`.

| Field | Data model |
|---|---|
| `fromAddress`, `recipient`, `ccAddresses` | `xdm.email.sender`, `recipients`, `cc` |
| `subject`, `messageID`, `messageTime` | `xdm.email.subject`, `message_id`, `delivery_timestamp` |
| `GUID` | `xdm.event.id`, `xdm.alert.original_alert_id` |
| `sender` | `xdm.email.return_path` |
| `messageParts` | `xdm.email.attachment.filename`, `md5`, `sha256` |
| `threatsInfoMap` | `xdm.alert.description` |
| `senderIP` / `clickIP` | `xdm.intermediate.host.ipv4_addresses` / `xdm.source.host.ipv4_addresses` |
| `userAgent`, `url` | `xdm.source.user_agent`, `xdm.target.url` |

These stay in the raw dataset for hunting: `classification`, `threatID`, `threatURL`,
`threatStatus`, `clickTime`, `impostorScore`, `phishScore`, `malwareScore`, `spamScore`,
`campaignId`, `headerFrom`, `replyToAddress`, `modulesRun` and `completelyRewritten`.
