# Zscaler

Zscaler Internet Access NSS feeds: the web proxy log (`nssweblog`) and the cloud firewall
log (`nssfwlog`), including DLP, sandbox and cloud app control.

| | |
|---|---|
| Datasets | `zscaler_nssweblog_raw`, `zscaler_nssfwlog_raw` |
| Sent by | Syslog (TCP), CEF, port 514 by default; Cribl when syslog isn't set up |
| Settings | `zscaler_config` in `config.json` |

## What it sends

| Event | Share | Feed | What it is |
|---|---|---|---|
| Web browsing | 27% | web | Allowed HTTPS to everyday sites |
| Firewall traffic | 18% | firewall | Allowed outbound TCP |
| Video streaming | 18% | web | YouTube, Teams, Webex, Zoom and similar; large downloads |
| SaaS upload | 9% | web | File sync to OneDrive, Box, Dropbox, Google and SharePoint |
| Software update | 9% | web | Patch and definition downloads |
| DNS | 9% | firewall | Queries to public resolvers |
| Inbound block | 9% | firewall | Internet probes blocked |

## Threats

The 28 threats you can fire on demand, and the detection each one triggers, are in
[Detections](../detections.md#network-and-firewall).

These run only in long-running sessions and are not offered on demand: `web_threat`,
`dlp_threat`, `cloud_app_threat`, `sandbox_threat`, `fw_threat`, `brute_force`,
`ftp_large_exfil`, `large_download`, `vpn_brute_force`, `vpn_impossible_travel`. Why they
have no analytic is in [Firewall and VPN](../detections.md#firewall-and-vpn).

Attack scenarios also use two scenario events: `THREAT_BLOCK` (a user's browser hits a
phishing or malware site after a click, and it's blocked) and `DATA_EXFIL` (a large upload
that DLP blocks, or an allowed large upload when no DLP policy is set).

## Format notes

Each feed is written in the Feed Output Format that the Cortex guide *Ingest logs from
Zscaler Internet Access* tells admins to use (output type Custom, escape character `=`).
XSIAM's Zscaler modeling rule reads exactly these keys.

Upload file names are generated, so they are almost never repeated (see
[Generated values](../value-cardinality.md)).

### Web feed (`nssweblog`)

The web line is built by `_format_nss_weblog_cef` in exactly the Feed Output Format that
the Cortex guide *Ingest logs from Zscaler Internet Access* (Syslog Collector applet)
tells admins to paste (Feed Output Type = Custom, Feed Escape Character `=`). The
Zscaler modeling rule (`demisto/content` → `Packs/Zscaler/ModelingRules/ZscalerModelingRule_2_11`)
reads exactly these keys.

```
<14>%s{mon} %02d{dd} %02d{hh}:%02d{mm}:%02d{ss} zscaler-nss CEF:0|Zscaler|NSSWeblog|5.0|%s{action}|%s{reason}|3|
```

| CEF key | Zscaler field | XDM (modeling rule) |
|---|---|---|
| `act` | `%s{action}` | `xdm.observer.action` |
| `app` | `%s{proto}` | `xdm.network.protocol_layers` |
| `cat` | `%s{urlcat}` | `xdm.network.application_protocol_category` |
| `dhost` | `%s{ehost}` | `xdm.network.http.domain` |
| `dst` / `src` | `%s{sip}` / `%s{cip}` | target / source IPs |
| `in` / `out` | `%d{respsize}` / `%d{reqsize}` | `xdm.target.sent_bytes` / `xdm.source.sent_bytes` |
| `outcome` | `%s{respcode}` | `xdm.network.http.response_code` |
| `request` | `%s{eurl}` (no protocol) | `xdm.network.http.url` |
| `rt` | `%s{mon} %02d{dd} %d{yy} %02d{hh}:%02d{mm}:%02d{ss}` (UTC) | sets `_time`; back-dating works |
| `sourceTranslatedAddress` | `%s{cintip}` | `xdm.source.ipv4` |
| `requestClientApplication` | `%s{ua}` | `xdm.source.user_agent` |
| `requestMethod` | `%s{reqmethod}` | `xdm.network.http.method` |
| `suser` | `%s{login}` | `xdm.source.user.username` |
| `spriv` | `%s{location}` | `xdm.source.zone` |
| `externalId` | `%d{recordid}` | `xdm.session_context_id` |
| `fileType` | `%s{filetype}` (DOWNLOADED file type name, e.g. `RAR Files`) | `xdm.target.process.executable.file_type` |
| `reason` | `%s{reason}` | `xdm.event.outcome_reason` |
| `destinationServiceName` | `%s{appname}` | `xdm.target.interface` |
| `cn1` / `cn1Label=riskscore` | `%d{riskscore}` | `xdm.alert.severity` |
| `cs1` / `cs1Label=dept` | `%s{dept}` | raw only |
| `cs2` / `cs2Label=urlsupercat` | `%s{urlsupercat}` | `xdm.network.http.url_category` |
| `cs3` / `cs3Label=appclass` | `%s{appclass}` | raw only |
| `cs4` / `cs4Label=malwarecat` | `%s{malwarecat}` | `xdm.alert.category` |
| `cs5` / `cs5Label=threatname` | `%s{threatname}` | `xdm.alert.name` |
| `cs6` / `cs6Label=dlpeng` | `%s{dlpeng}` | raw only |
| `ZscalerNSSWeblogURLClass` | `%s{urlclass}` | `xdm.event.type` |
| `ZscalerNSSWeblogDLPDictionaries` | `%s{dlpdict}` | raw only |
| `requestContext` | `%s{ereferer}` | raw only |
| `contenttype` | `%s{contenttype}` | `xdm.network.http.content_type` |
| `unscannabletype` | `%s{unscannabletype}` | raw only |
| `deviceowner` | `%s{deviceowner}` | raw only |
| `devicehostname` | `%s{devicehostname}` | `xdm.source.host.hostname` |

**File names.** The template has no file name. The Zscaler fields are
`%s{filename}` (downloaded file) and `%s{upload_filename}` (uploaded file). They are
appended in labelled slots whose label is the Zscaler field name:

```
flexString1=%s{filename} flexString1Label=filename
flexString2=%s{upload_filename} flexString2Label=upload_filename
```

A file on a POST/PUT is an upload (`flexString2`); otherwise it is a download
(`flexString1`, plus `fileType`). Hunting example:
`dataset = zscaler_nssweblog_raw | filter flexString2Label = "upload_filename" and flexString2 contains "Financial"`.

**Why labelled slots and not the Zscaler names.** Cortex creates a column only for
keys in the CEF dictionary or in its own template. Any other `key=value` is folded
into the value of the key before it, corrupting that field. This happens with `filename=`, `upload_filename=`, `ZscalerNSSWeblogFileName=` and
`ZscalerNSSWeblogUploadFileName=`. The modeling rule maps no file name either. So
nothing outside this table is emitted on the web feed.

Every key is printed on every line, and an empty field reads `None` (as NSS renders a
fixed template). That string therefore also reaches XDM, e.g. `xdm.alert.name = "None"`
on benign events, as it would from a real feed.

### Firewall feed (`nssfwlog`)

Built by `_format_nss_fwlog_cef` in exactly the firewall Feed Output Format from the same
Cortex guide, including its `cs6label` (lower-case l; Cortex still files it under the
`cs6Label` column) and `cs5Label` placed before `cs5`. No opt-in fields: the firewall
reference has no file names.

```
<14>%s{mon} %02d{dd} %02d{hh}:%02d{mm}:%02d{ss} zscaler-nss-fw CEF:0|Zscaler|NSSFWlog|5.7|%s{action}|%s{rulelabel}|3|
```

| CEF key | Zscaler field | XDM (modeling rule) |
|---|---|---|
| `act` | `%s{action}` (`Allowed` / `Blocked`) | `xdm.observer.action` |
| `suser` | `%s{login}` | `xdm.source.user.username` |
| `src` / `spt` | `%s{csip}` / `%d{csport}` | `xdm.source.ipv4` / `xdm.source.port` |
| `dst` / `dpt` | `%s{cdip}` / `%d{cdport}` | `xdm.target.ipv4` / `xdm.target.port` |
| `deviceTranslatedAddress` / `deviceTranslatedPort` | `%s{ssip}` / `%d{ssport}` (Zscaler egress) | raw only |
| `destinationTranslatedAddress` / `destinationTranslatedPort` | `%s{sdip}` / `%d{sdport}` | `xdm.target.host.ipv4_addresses` |
| `sourceTranslatedAddress` / `sourceTranslatedPort` | `%s{tsip}` / `%d{tsport}` (client tunnel IP) | `xdm.source.host.ipv4_addresses` |
| `proto` | `%s{ipproto}` (`TCP`; Cortex stores the raw column as `6`) | `xdm.network.ip_protocol` |
| `tunnelType` / `dnat` / `stateful` | `%s{ttype}` / `%s{dnat}` / `%s{stateful}` | raw only |
| `spriv` | `%s{location}` | `xdm.source.user.groups` |
| `reason` | `%s{rulelabel}` | `xdm.event.outcome_reason` |
| `in` / `out` | `%ld{inbytes}` / `%ld{outbytes}` | `xdm.target.sent_bytes` / `xdm.source.sent_bytes` |
| `rt` | `%s{mon} %02d{dd} %02d{hh}:%02d{mm}:%02d{ss}` (no year; UTC) | sets `_time`; back-dating works |
| `deviceDirection` | literal `1` | raw only |
| `cs1` / `cs1Label=dept` | `%s{dept}` | raw only |
| `cs2` / `cs2Label=nwService` | `%s{nwsvc}` | `xdm.network.rule` (Cortex maps the service here) |
| `cs3` / `cs3Label=nwApp` | `%s{nwapp}` | `xdm.network.application_protocol` |
| `cs4` / `cs4Label=aggregated` | `%s{aggregate}` | raw only |
| `cs6` / `cs6label=threatname` | `%s{threatname}` | `xdm.alert.name` |
| `cn1` / `cn1Label=durationms` | `%d{durationms}` | `xdm.event.duration` |
| `cn2` / `cn2Label=numsessions` | `%d{numsessions}` | raw only |
| `cs5Label=ipCat`, `cs5` | `%s{ipcat}` | `xdm.network.http.url_category` (enum-mapped) |
| `cat` | `%s{threatcat}` | `xdm.alert.category` |
| `destCountry` | `%s{destcountry}` (code, e.g. `USA`) | `xdm.target.location.country` |
| `avgduration` | `%d{avgduration}` | raw only |

The header name is the rule label (`xdm.event.type`). Severity is the template's fixed
`3` (`xdm.alert.severity`). Sessions are not aggregated: `aggregated=No`,
`numsessions=1`, `avgduration=0`. `ttype` is `Z-Tunnel 2.0` for Client Connector users
and `GRE` for site traffic.
