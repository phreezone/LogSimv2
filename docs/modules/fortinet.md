# Fortinet FortiGate

**Dataset:** `fortinet_fortigate_raw`
**Transport:** Syslog (TCP)
**Format:** CEF (ArcSight Common Event Format)

Simulates Fortinet FortiGate 7.6.4 CEF syslog events for the XSIAM `fortinet_fortigate_raw` dataset. The `FortiGate_1_3.xif` XIF rule maps CEF extension fields to XDM. The CEF header format is `CEF:0|Fortinet|Fortigate|v7.6.4|{signature}|{log_type}:{subtype} {action}|{severity}|`, where `{signature}` is the last five digits of the log ID (`00013` for forward traffic, `54802` for DNS query), per Fortinet's CEF mapping; the full ID is carried in `FTNTFGTlogid`. Syslog PRI is `<190>` (facility local7 = 23×8=184, plus informational = 6). All events include `devid`, `deviceExternalId`, `dvchost`, `FTNTFGTlogid`, `FTNTFGTlevel`, `FTNTFGTsubtype`, `FTNTFGTvd`, and `FTNTFGTeventtime`.

### XDM Field Mappings (key fields from FortiGate_1_3.xif)

| CEF Extension Field | XDM Field |
|---|---|
| `src/spt/shost/suser` | `xdm.source.*` |
| `dst/dpt/dhost/duser` | `xdm.target.*` |
| `out` / `in` | `xdm.source.sent_bytes` / `xdm.target.sent_bytes` |
| `FTNTFGTsentpkt` / `FTNTFGTrcvdpkt` | `xdm.source/target.sent_packets` |
| `FTNTFGTduration` | `xdm.event.duration` (×1000 ms) |
| `FTNTFGTpolicyname` / `profile` / `applist` | `xdm.network.rule` |
| `FTNTFGTattack` / `virus` / `vulnname` | `xdm.alert.original_threat_name` |
| `FTNTFGTattackid` / `virusid` / `vulnid` / `cveid` | `xdm.alert.original_threat_id` |
| `FTNTFGTviruscat` | `xdm.alert.category` |
| `FTNTFGTCRlevel` / `FTNTFGTseverity` | `xdm.alert.severity` |
| `FTNTFGTlogdesc` | `xdm.alert.subcategory` |
| `FTNTFGTqname` / `qtype` / `qclass` | `xdm.network.dns.*` |
| `FTNTFGThttpmethod` / `FTNTFGThttpcode` | `xdm.network.http.*` |
| `request` + `dhost` + `dpt` | `xdm.network.http.url` / `xdm.target.url` |
| `FTNTFGTcipher` / `FTNTFGTtlsver` | `xdm.network.tls.cipher` / `version` |
| `FTNTFGTfilehash` (32 chars=MD5, 64=SHA256) | `xdm.target.file.md5` / `sha256` |
| `FTNTFGTfiletype` / `fname` / `fsize` | `xdm.target.file.*` |
| `FTNTFGTtunnelip` / `FTNTFGTassignip` | `xdm.intermediate.*` |
| `act` / `FTNTFGTsslaction` / `FTNTFGTutmaction` | `xdm.observer.action` |
| `outcome` / `FTNTFGTresult` | `xdm.event.outcome` |
| `FTNTFGTapp` + `FTNTFGTappid` | `xdm.target.application.name` |
| `FTNTFGTsrccountry/city/region` | `xdm.source.location.*` |
| `FTNTFGTdstcountry/city/region` | `xdm.target.location.*` |
| `dvchost` / `deviceExternalId` | `xdm.observer.name` / `unique_identifier` |
| `externalId` | `xdm.network.session_id` |

---

## Benign Events

Benign events are dispatched from `_generate_benign_log` which reads `event_mix.benign` from `fortinet_config` or falls back to hardcoded weights. All traffic events use `_base_traffic_fields` which populates source/dest MAC, source OS, app identification, policy fields, and geo data.

| Event Type | Log ID | Log Type:Subtype | Description | Key Fields | Default Weight |
|---|---|---|---|---|---|
| `traffic_forward` | `0000000013` | `traffic:forward` | Normal outbound web browsing to a benign egress destination. TCP/443 HTTPS, action=accept. Includes TLS cipher/version, HTTP method (GET), referral URL, user agent, and destination geo. | `act=accept`, `dpt=443`, `app=HTTPS`, `FTNTFGThttpmethod=GET`, `FTNTFGThttpcode=200/301/304`, `FTNTFGTcipher=TLS_*`, `FTNTFGTtlsver=TLSv1.3/1.2`, `FTNTFGTscertcname=*.domain`, `outcome=success`, log_level=notice | 45 |
| `inbound_block` | `0000000014` | `traffic:forward` | External probe denied at perimeter by implicit-deny policy. `FTNTFGTpolicyid=0`, `policyname=implicit-deny`. Includes source geo. | `act=deny`, `src=ext_ip`, `dst=internal_server`, `dpt=22/23/80/443/445/1433/3306/3389/8080/8443`, `proto=6`, `FTNTFGTpolicyid=0`, `FTNTFGTpolicyname=implicit-deny`, `outcome=failed`, `reason=no-policy-match`, includes `FTNTFGTsrccountry/city/region` | 18 |
| `webfilter_allow` | `0201009218` | `utm:webfilter` | Outbound web request inspected and allowed by FortiGuard web filter. `FTNTFGTeventtype=ftgd_allow`. Benign FortiGuard category ID in `cat`. | `act=accept`, `dpt=443`, `app=HTTPS`, `FTNTFGTeventtype=ftgd_allow`, `cat=benign_cat_id`, `FTNTFGTcatdesc=General Interest`, `requestContext=General Interest`, `FTNTFGThttpmethod=GET`, `FTNTFGThttpcode=200`, `outcome=success`, log_level=notice | 11 |
| `dns_query` | `1501054802` | `utm:dns` | Outbound DNS query passing through the DNS filter profile. `FTNTFGTeventtype=dns-query`. Query types: A (70%), AAAA (15%), MX (10%), TXT (5%). | `act=passthrough`, `dpt=53`, `proto=17`, `app=DNS`, `FTNTFGTeventtype=dns-query`, `FTNTFGTqname=domain`, `FTNTFGTqtype=A/AAAA/MX/TXT`, `FTNTFGTqclass=IN`, `FTNTFGTipaddr=resolved_ip`, `outcome=success`, log_level=information | 7 |
| `admin_event` | `0100032001` (success) / `0100032002` (failure) | `event:system` | Admin login success (85%) or failure (15%) via HTTPS. Failure uses `reason=name_invalid`. | Success: `act=login`, `outcome=success`, `FTNTFGTlogdesc=Admin login successful`, `duser=admin`, `FTNTFGTmethod=https`, `sproc=https(src_ip)`, log_level=notice; Failure: `outcome=failed`, `reason=name_invalid`, log_level=alert | 4 |
| `vpn_event` | `0101039426` (up) / `0101039428` (down) | `event:vpn` | SSL VPN tunnel up (90%) or login failed/down (10%). Includes tunnel IP, assigned IP, VPN group, and source geo. | Up: `act=tunnel-up`, `outcome=success`, `FTNTFGTtunneltype=ssl-vpn`, `FTNTFGTxauthuser=user`, `FTNTFGTxauthgroup=VPN_Users`, `FTNTFGTtunnelip=10.212.134.x`, `FTNTFGTassignip=...`, log_level=notice; Down: `act=tunnel-down`, `outcome=failed`, `reason=sslvpn_login_permission_denied`, log_level=warning | 4 |
| `ssl_inspection` | `0002000001` | `utm:ssl` | SSL deep-packet inspection certificate event for an HTTPS session. | `act=accept`, `FTNTFGTsslaction=inspect`, `FTNTFGTcipher`, `FTNTFGTtlsver`, `FTNTFGTscertcname=*.domain`, `FTNTFGTscertissuer`, `FTNTFGTccertissuer`, log_level=information | 2 |
| `ntp_sync` | `0000000013` | `traffic:forward` | NTP time synchronisation — UDP/123 to a public NTP pool server. Very short duration (0–1 s), tiny bytes (48–76 each direction). Logged as a standard traffic forward event with `app=NTP`. | `act=accept`, `dpt=123`, `proto=17`, `app=NTP`, `FTNTFGTapp=NTP`, `FTNTFGTappid=16195`, `FTNTFGTappcat=Network.Service`, `FTNTFGTapprisk=low`, `out=48–76`, `in=48–76`, log_level=notice | 4 |
| `antivirus_allow` | `0211008192` | `utm:antivirus` | FortiAV scan verdict: clean file allowed. Models the normal baseline of AV inspection events (the vast majority are clean). Covers file downloads, email attachments, and web content. | `FTNTFGTeventtype=viruscleaned`, `FTNTFGTvirusname=Clean`, `FTNTFGTvirusstatus=Pass`, `FTNTFGTdtype=File`, `FTNTFGTfiletype=EXE/DLL/ZIP/DOCX/XLSX/PDF/MSI/CAB`, `FTNTFGTfilesize=10KB–50MB`, `FTNTFGTfilename=download.ext`, `FTNTFGTurl=https://domain/download.ext`, log_level=information | 3 |
| `ipsec_vpn` | `0101037127` (Phase-1) / `0101037141` (Phase-2) | `event:vpn` | IPSec VPN IKE negotiation — Phase-1 (40%) or Phase-2 (60%), success (90%) or failure (10%). Distinct from SSL VPN; represents site-to-site tunnels or IPSec remote-access clients using IKE (UDP/500) or NAT-T (UDP/4500). | `FTNTFGTeventtype=ike-negotiate or ipsec-negotiate`, `FTNTFGTtunneltype=ipsec`, `FTNTFGTvpntunnel=Site-to-HQ/Branch-VPN/Azure-IPSec/Remote-Access`, `FTNTFGTremotegw=peer_ip`, `dpt=500 or 4500`, `proto=17`, `act=negotiate`, includes source geo | 2 |

---

## Threats

The 32 threats you can fire on demand, and the detection each one triggers, are in
[Detections](../detections.md#network-and-firewall).

These run only in long-running sessions and are not offered on demand: `ips`, `antivirus`, `webfilter_block`, `waf_attack`, `auth_brute_force`, `app_control_block`, `large_download`, `dns_tunneling`, `ldap_recon`, `external_port_scan`, `dos_anomaly`, `dlp_block`.

Why the background threats have no analytic is in
[Firewall and VPN](../detections.md#firewall-and-vpn).

Threat weights come from `config.json` → `fortinet_config.event_mix.threat`. A non-empty list there
replaces the module's built-in list, so add a new threat to both.

## Generated DGA Domains

`fortinet_config.dga_beacon_domains` held **eight** names, so a "beacon to an algorithmic
domain" detector saw eight labels forever. The C2 base is now generated per source —
see [value-cardinality.md](../value-cardinality.md).

The shape of a real implant is preserved: the DGA **subdomain** varies per beacon while the
**base** stays stable for that source, which is what the recurring-rare-domain detections
key on.
