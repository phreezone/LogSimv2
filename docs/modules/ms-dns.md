# Microsoft DNS

Windows DNS Server debug logs — the native single-line packet log a Windows DNS server writes
when debug logging is on. XSIAM has no published analytic for this source; its threats are for
hunting and correlation rules. The benign query/response volume is the baseline those rules
stand out from, and the answers match the rest of the estate.

| | |
|---|---|
| Dataset | `microsoft_dns_raw` |
| Sent by | Cribl (raw body), generic source; vendor `microsoft`, product `dns` |
| Format | **Bare** single-line DNS debug records (standard, not Details); no syslog header |
| Settings | `microsoft_dns_config` in `config.json` |
| Module | `modules/ms_dns.py` |

## Line format

Each query is a client packet the server receives (`Rcv`) paired with the server's response
(`Snd`), sharing one transaction id and context pointer:

```
12/6/2026 8:14:05 AM 0F60 PACKET  000000B9A1C2D3E0 UDP Rcv 192.168.51.76    a1b2   Q [0001   D   NOERROR] A      (3)www(10)examplecorp(5)local(0)
12/6/2026 8:14:05 AM 0F60 PACKET  000000B9A1C2D3E0 UDP Snd 192.168.51.76    a1b2 R Q [8481   ADR NOERROR] A      (3)www(10)examplecorp(5)local(0)
```

- Stamp `M/D/YYYY H:MM:SS AM|PM`; thread id (hex); `PACKET`; context pointer (hex); `UDP`/`TCP`;
  `Rcv`/`Snd`; client IP; xid; `Q` for a query, `R Q` for a response; then
  `[FlagsHex FlagChars Rcode]`, the query type, and the **length-prefixed** question name.
- Flag chars print in fixed DNS-header-bit order **A** (authoritative) **T** (truncated)
  **D** (recursion-desired) **R** (recursion-available). Internal AD-zone answers from a
  recursion-enabled DC are authoritative (`8481 ADR`); recursive public answers are not
  (`8081 DR`); a client query is `0001 D`.
- Rcode: `NOERROR`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`.
- When the server recurses for a public name it logs the **full round-trip** — the client's
  query (Rcv), the server's query to a forwarder (Snd to `forwarders`), the forwarder's answer
  (Rcv), then the answer to the client (Snd) — four lines, the forwarder legs on their own xid.
- `EVENT` records (zone load, server start, zone written to file) appear occasionally as
  operational background.

The debug log is file-collected, so there is no syslog header and no server-identity field on
the line (the file identifies the server). AD-integrated DNS runs on the domain controllers.

## What it sends

Query/response dominated; internal and machine chatter run around the clock, public browsing
follows office hours.

| Family | Weight | What it is |
|---|---|---|
| Internal A/AAAA | 2600 | Workstation, member-server and DC names in `examplecorp.local` (authoritative) |
| Public recursive | 2200 | `benign_domains` resolved via the resolver (non-authoritative, RA) |
| AD SRV | 1500 | `_ldap._tcp.dc._msdcs`, `_kerberos._tcp.<site>._sites`, `_gc._tcp`, … — the constant domain-member locator chatter |
| Windows probes | 700 | NCSI, connecttest, windowsupdate, time.windows.com, settings-win, login.microsoftonline.com |
| Reverse PTR | 500 | `d.c.b.a.in-addr.arpa` for internal IPs |
| Public tail | 300 | CNAME / MX / TXT / NS / SOA |
| Dynamic update (U) | 250 | A client registering its own record — pairs with MS-DHCP's DNS-update events |
| Benign NXDOMAIN | 180 | Typos, `wpad`/`isatap`, stale search suffixes |
| EVENT / SERVFAIL | 40 | Zone loads, server start; the odd recursive failure |

## Names and clients match the rest of the estate

- Client IPs come from the shared device model (`session_utils`), so a lookup and the firewall
  session or Windows logon after it name the same host and address.
- Internal names come from device host names, `server_roles` (`fs01`, `exchange`, `sharepoint`,
  `sql01`, `web01`, …) and the domain controllers — all `examplecorp.local`.
- Public names come from `benign_domains` via `weighted_dns_domain` (per-user affinity), so each
  user has stable favourite domains for "rare / new domain" baselines.
- AD SRV site labels come from `config.sites` (Columbus, Dublin, Chicago, …).

## Threats

Correlation-only, `wip_` prefix until a rule is seen to alert.

| Threat | What it sends |
|---|---|
| `wip_dns_tunneling` | A host exfiltrating over DNS: 20–40 queries to one attacker domain, each with a long base32 subdomain (TXT/A/NULL/CNAME) — far above any benign client's rate |
| `wip_dns_dga` | Malware cycling algorithmic domains for its C2 rendezvous: 15–30 high-entropy names, nearly all `NXDOMAIN` |
| `wip_dns_c2` | A few resolutions of a known-bad C2 domain (`threat_domains`) from an internal host — they resolve |
| `wip_dns_zone_transfer` | An `AXFR` of the AD zone requested from a workstation over TCP — normally `REFUSED` (succeeds if misconfigured) |
| `wip_dns_nxdomain_recon` | Internal name enumeration: a host brute-forcing likely server names (`vpn`, `gitlab`, `owa`, …) under the AD zone — a burst of authoritative `NXDOMAIN` for one zone from one client, distinct from DGA (random public names) |

All five originate from the target's own workstation IP under Bad User focus, so none are
excluded in `modules/bad_user_policy.py`.

## Sources

- NXLog `xm_msdns` field reference and Microsoft "DNS Logging and Diagnostics": the standard
  single-line PACKET format, the thread/context/xid fields, the flag characters (D/R/A/T),
  opcodes (Q/N/U), and the length-prefixed question-name encoding.
- Cortex XSIAM "Ingest Windows DNS debug logs": the Windows DNS Debug parser, vendor=microsoft
  product=dns, and the `microsoft_dns_raw` dataset.
