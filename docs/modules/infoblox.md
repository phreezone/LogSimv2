# Infoblox NIOS

DNS, DHCP and admin audit logs from an Infoblox NIOS grid, plus RPZ and Threat Protect
blocks. XSIAM has no published analytics for Infoblox; its threats are for hunting,
correlation rules and threat intel.

| | |
|---|---|
| Datasets | `infoblox_infoblox_raw` (DNS, DHCP, audit); `infoblox_nios_raw` (RPZ); `infoblox_nios_threat_raw` (Threat Protect) |
| Sent by | Syslog (TCP). DNS/DHCP/audit as raw NIOS on port 1516 (vendor `infoblox`, product `infoblox`); RPZ and Threat Protect as CEF on the default port 514, where the Syslog Collector CEF-parses them by header (`Infoblox`/`NIOS` and `Infoblox`/`NIOS Threat`) |
| Settings | `infoblox_config` in `config.json` |

## What it sends

| Traffic | Share | What it is |
|---|---|---|
| DNS A and AAAA lookups | 55% | Public names answered with the addresses the firewalls then connect to |
| Internal DNS | 18% | `examplecorp.local` names, DCs and member servers |
| Other DNS | 20% | CNAME chains, SRV, PTR, TXT, MX, IPv6 clients, Windows probes (NCSI, WPAD, `_ldap._tcp`), search-suffix NXDOMAINs |
| DHCP | 3% | Renewals, full DISCOVER-to-ACK exchanges, releases, INFORM, expiry, lease queries, NAKs |
| DNS server operations | under 1% | Zone loads, notifies, zone transfers, RPZ reloads, DNSSEC, REFUSED and lame-server lines |
| Admin audit | under 1% | GUI logins and logouts, and WAPI changes from people and automation |

The weights are in `infoblox_config.event_mix.benign`. Benign NXDOMAINs (about 2–6% of DNS)
and TXT lookups give the threat patterns below a normal rate to stand out from.

**DNS answers match the firewall logs.** `modules/resolver.py` holds one name-to-address
table. Infoblox answers from it, and every firewall module takes its destinations from it,
so a lookup and the session after it name the same address:

| Names | Where the address comes from |
|---|---|
| Internal (`examplecorp.local`) | The real internal servers in `config.json` |
| About 28 everyday SaaS domains | Resolved once at startup and kept for the run (cached in `domain_cache/resolver.json`). Offline, a stable address in the domain's own range is used |
| Threat, rare, DGA, dynamic DNS and Tor names | Generated, never resolved |

Clients send DNS to their own grid member, and only the grid's forwarders
(`infoblox_config.forwarders`, default `8.8.8.8` and `8.8.4.4`) reach the internet. Each host keeps one MAC address, the same
one DHCP leases to it and the firewalls log. Threat traffic may still query public
resolvers directly; that stands out because normal clients never do.

## Threats

None are offered on demand. They run in long-running sessions and in attack scenarios
(scenarios 9 to 17 in [Attack scenarios](../attack-scenarios.md) use Infoblox). Weights are
in `infoblox_config.event_mix.threat`.

| Scenario event | Share | What it sends |
|---|---|---|
| `C2_BEACON` | 25 | A query for a known-bad domain, answered NXDOMAIN |
| `DNS_TUNNEL` | 20 | TXT queries with long encoded subdomains, answered SERVFAIL |
| `RPZ_BLOCK` | 18 | A query and the RPZ CEF event that rewrote it |
| `THREAT_PROTECT` | 15 | A Threat Protect CEF drop (malware, phishing, C2, exploit kit, DDoS) |
| `NXDOMAIN_STORM` | 12 | 20–50 DGA-style lookups, all NXDOMAIN, within 30 seconds |
| `ZONE_TRANSFER` | 8 | AXFR or IXFR over TCP from a workstation, refused |
| `FAST_FLUX_DNS` | 7 | One domain answering with a different address each time, TTL 0 |
| `DNS_FLOOD` | 6 | 20–50 queries in seconds across many record types |
| `DNS_REBINDING` | 5 | An external name answering public, then private, TTL 1 |
| `DHCP_STARVATION` | 4 | DISCOVERs from random MACs until the pool runs out |
| `PTR_SWEEP` | 4 | 20–40 sequential reverse lookups, mostly NXDOMAIN |

**Threat domains** mix generated names with the curated lists in `config.json`;
`infoblox_threats.generated_share` (default `0.75`) sets the split, and `0` uses only the
curated names. Each family keeps a literal token in its names (`command-control`,
`credential-stealer`, `exploit-kit`, `malware-distro`, `phishing-login`, `phishing-kit`,
`ransomware-payload`) that correlation rules match on, so don't rename them. Code that needs
to recognise a generated threat domain should use `threat_domains.is_threat()`. See
[Generated values](../value-cardinality.md).

## Format notes

XSIAM's Infoblox parser tells the formats apart by syslog process name:

| Process | PRI | Example |
|---|---|---|
| `named[pid]` query | `<30>` | `client @0x7f… 10.0.20.15#54795 (zoom.us): query: zoom.us IN A +ED (10.1.1.2)` |
| `named[pid]` response | `<30>` | `client 10.0.20.15#54795 UDP: query: zoom.us IN A response: NOERROR -A zoom.us. 300 IN A …` |
| `named[pid]` RPZ (CEF) | `<30>` | `CEF:0\|Infoblox\|NIOS\|…\|RPZ-QNAME\|NXDOMAIN\|7\|… msg="rpz QNAME NXDOMAIN rewrite … via domain.zone" CAT=RPZ` |
| `dhcpd[pid]` | `<30>` | `DHCPACK on 10.0.20.74 to <mac> (host) via 10.0.20.1 TransID … uid 01:<mac>` |
| `httpd:` audit | `<29>` | `[admin]: Login_Allowed - - to=AdminConnector ip=… apparently_via=GUI`, or `Modified(PUT) v2.9/record:a …` |
| `threat-protect-log[pid]` (CEF) | `<26>`–`<28>` | `CEF:0\|Infoblox\|NIOS Threat\|…\|<sid>\|Potential DDoS related domain: x\|7\|… act="DROP" cat=… fqdn=… hit_count=N` |

- **RPZ and Threat Protect CEF go on the default syslog port (514), not the custom Infoblox
  port.** That port's Syslog Collector CEF-parses them by vendor/product header into
  `infoblox_nios_raw` (`Infoblox`/`NIOS`) and `infoblox_nios_threat_raw` (`Infoblox`/`NIOS
  Threat`), so the network fields (`src`, `dst`, `act`, `cat`, `fqdn`, `msg`) populate. The
  custom Infoblox port (1516) is RAW, where DNS/DHCP/audit belong; CEF sent there would land
  as text with no network fields. The same split holds on the Cribl fallback path, which
  routes each CEF line by its header and the raw lines as `infoblox`/`infoblox`.
- A query and its response share one appliance, process ID and source port. Each RPZ verdict
  matches its query the same way. RPZ actions are NXDOMAIN, NODATA and Local-Data; PASSTHRU
  is an allow and isn't used.
- Threat Protect severity follows the rule category (8 critical, 7 major, 6 warning). Each
  category keeps one signature ID, and `hit_count` climbs across the aggregation window.
- DHCP exchanges share one `TransID` and the host's option-61 `uid`, and go through the
  client's own gateway as relay.
- `xdm.observer.name` and `xdm.source.host.hostname` aren't mapped by the parser.
- Audit lines without a process ID are modeled twice by the content pack, and the second
  copy has an empty `xdm.event.type`. This comes from the pack, not from LogSim.
- WAPI object changes model only the admin username.
- The generator emits truncated DNS responses (the `dns_truncated` benign event: a UDP answer
  with the lowercase `t` flag, then a TCP retry carrying the full record). `xdm.network.dns.is_truncated`
  reflects that flag only once the modeling-rule fix submitted upstream (demisto/content) is
  merged and the Infoblox content pack is updated; until then it stays null in the tenant.
