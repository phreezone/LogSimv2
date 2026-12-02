# Zscaler Web Gateway

**Dataset:** `zscaler` (XSIAM parser)
**Transport:** native syslog to the Broker VM Syslog Collector (Cribl fallback); lands in `zscaler_nssweblog_raw` / `zscaler_nssfwlog_raw`
**Format:** CEF (ArcSight Common Event Format)

Simulates Zscaler NSS (Nanolog Streaming Service) feed events covering web proxy, cloud firewall, DLP, sandbox, and network threat detection. Two distinct log streams are generated: `nssweblog` (web proxy events) and `nssfwlog` (cloud firewall events). These correspond to the two Zscaler NSS feed types and produce different CEF structures.

### Log Stream Differences

| Stream | `log_product` in CEF header | `cef_name` | Typical Events |
|---|---|---|---|
| `nssweblog` | `nssweblog` | `Web Traffic` | Web browsing, malware downloads, DLP, sandbox, data exfil, cloud app control |
| `nssfwlog` | `nssfwlog` | `Firewall Traffic` | Outbound/inbound TCP/UDP, port scan, brute force, Tor, DNS C2, RDP, SSH, SMB |

### Web feed (`nssweblog`): the Cortex feed template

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
| `rt` | `%s{mon} %02d{dd} %d{yy} %02d{hh}:%02d{mm}:%02d{ss}` (UTC) | sets `_time`; back-dating works (verified) |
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

**Opt-in: file names.** The template has no file name. The Zscaler fields are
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
into the value of the key before it, corrupting that field. Live tests
showed this for `filename=`, `upload_filename=`, `ZscalerNSSWeblogFileName=` and
`ZscalerNSSWeblogUploadFileName=`. The modeling rule maps no file name either. So
nothing outside this table is emitted on the web feed.

Every key is printed on every line, and an empty field reads `None` (as NSS renders a
fixed template). That string therefore also reaches XDM, e.g. `xdm.alert.name = "None"`
on benign events, as it would from a real feed.

### Firewall feed (`nssfwlog`): the Cortex feed template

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
| `rt` | `%s{mon} %02d{dd} %02d{hh}:%02d{mm}:%02d{ss}` (no year; UTC) | sets `_time`; back-dating works (verified) |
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
and `GRE` for site traffic. Neither of those two values is verified against a tenant.

The per-event tables below list the values each generator SETS. The wire format is
the template above.

---

## Benign Events

Benign events are selected from a pool of 11 lambda functions using `random.choice`. The effective slot distribution is: web 3/11 ≈27%, firewall 2/11 ≈18%, video_streaming 2/11 ≈18%, saas_upload 1/11 ≈9%, software_update 1/11 ≈9%, dns 1/11 ≈9%, inbound_block 1/11 ≈9%.

| Event Type | Log Stream | Description | Key Fields |
|---|---|---|---|
| `benign_web_traffic` (×3) | `nssweblog` | Allowed outbound HTTPS web browsing to a configured destination. URL category from `benign_url_categories`. Risk score 1–20. HTTP GET, response 200. | `act=Allow`, `proto=HTTPS`, `requestMethod=GET`, `responsecode=200`, `reason=Allowed`, `urlclass=Business and Productivity`, `riskscore=1–20`, `bytesin=5000–50000`, `bytesout=500–5000`, `cefSeverity=2` |
| `benign_firewall_traffic` (×2) | `nssfwlog` | Allowed outbound TCP connection to a configured destination. Rule `Allow_Web_Outbound`. | `act=Allow`, `proto=6`, `rulelabel=Allow_Web_Outbound`, `reason=Allowed`, `threatcat=None`, `threatname=None`, `spriv=domain users`, `duration_ms=100–300000`, `bytesin=5000–50000`, `bytesout=500–5000`, `cefSeverity=3` |
| `benign_video_streaming` (×2) | `nssweblog` | Video streaming to YouTube, Google Video, Microsoft Teams, Webex, Zoom, or Netflix. Very large bytesIn (sustained download), small bytesOut (client requests). Content-type is `video/mp4`, `video/webm`, or `application/octet-stream`. | `act=Allow`, `proto=HTTPS`, `requestMethod=GET`, `responsecode=200`, `urlcat=Streaming Media or Web Conferencing`, `urlsupercat=Entertainment`, `contenttype=video/mp4 or video/webm or application/octet-stream`, `bytesin=10MB–500MB`, `bytesout=1000–10000`, `cefSeverity=2` |
| `benign_saas_upload` (×1) | `nssweblog` | Cloud storage sync upload — PUT/POST to OneDrive, Box, Dropbox, Google APIs, or SharePoint. Large bytesOut (client→server file sync), small bytesIn (server acknowledgement). | `act=Allow`, `proto=HTTPS`, `requestMethod=PUT or POST`, `responsecode=200/201/204`, `urlcat=Cloud Storage or Office 365`, `contenttype=application/octet-stream`, `appname=Cloud Storage`, `fileName`, `fileType`, `cn2=filesize` (=bytesOut), `cn3=totalsize`, `bytesin=200–2000`, `bytesout=500KB–50MB`, `cefSeverity=2` |
| `benign_software_update` (×1) | `nssweblog` | Patch or definition download from Windows Update, Microsoft, Avast, or Symantec servers. Very large bytesIn (patch download), small bytesOut (request). `useragent=Microsoft-CryptoAPI`. | `act=Allow`, `proto=HTTPS`, `requestMethod=GET`, `responsecode=200`, `urlcat=Computer and Internet Info`, `contenttype=application/octet-stream`, `appclass=Software Updates`, `bytesin=5MB–200MB`, `bytesout=300–2000`, `cefSeverity=1` |
| `benign_dns_query` (×1) | `nssfwlog` | Benign UDP/53 query to a public DNS resolver (8.8.8.8, 8.8.4.4, 1.1.1.1, 1.0.0.1, 9.9.9.9, 208.67.222.222). Tiny packets. | `act=Allow`, `proto=17`, `destport=53`, `rulelabel=Allow_DNS_Outbound`, `nwsvc=DNS`, `bytesin=64–512`, `bytesout=32–128`, `duration_ms=1–500`, `cefSeverity=1` |
| `benign_inbound_block` (×1) | `nssfwlog` | External probe blocked at perimeter — simulates inbound reconnaissance or unsolicited connection. Ports: 80/443/22/3389/8080/445/25/3306. | `act=Block`, `proto=6`, `src=ext_ip`, `dst=internal_server`, `rulelabel=Block_Inbound_Probe`, `nwsvc=HTTP/HTTPS/SSH/RDP/etc.`, `threatcat=Network Scan`, `threatname=InboundProbe`, `bytesin=0`, `bytesout=40–100`, `duration_ms=0`, `cefSeverity=4` |

---

## Threats

The 28 threats you can fire on demand, and the detection each one triggers, are in
[Detections](../detections.md#network-and-firewall).

These run only in long-running sessions and are not offered on demand: `web_threat`, `dlp_threat`, `cloud_app_threat`, `sandbox_threat`, `fw_threat`, `brute_force`, `ftp_large_exfil`, `large_download`, `vpn_brute_force`, `vpn_impossible_travel`.

Why the background threats have no analytic is in
[Firewall and VPN](../detections.md#firewall-and-vpn).

## Scenario Events

The `scenario_event` parameter in `generate_log` enables coordinated kill-chain simulation:

| `scenario_event` value | Mapped To | Description |
|---|---|---|
| `THREAT_BLOCK` | `_generate_threat_web_traffic` | Kill chain step 3: victim's browser hits a phishing/malware domain after a click. Generates a blocked `nssweblog` web threat event for the specified `src_ip` and `user`. |
| `DATA_EXFIL` | `_generate_dlp_web_traffic` (or `_generate_data_exfil_web_traffic` fallback) | Insider threat step 5: large data upload triggers DLP alert. Generates a blocked DLP event or an allowed large-upload event if DLP config is absent. |

## Generated Upload File Names

`_UPLOAD_FILES` was 20 names with no placeholders, so every upload in a month-long run was
one of twenty and a DLP or file-name-cardinality detector could not tell one exfil from the
next. Names are now composed by `modules/threat_files.py` — ~99% unique per draw. See
[value-cardinality.md](../value-cardinality.md).

Zscaler's C2 **domains** were already generated (`session_utils.rare_domain()`), so
cardinality was never the problem there. They carry no family token, which is correct: no
Zscaler rule matches a domain substring — its rules match category fields, which are a
fixed vocabulary by design.
