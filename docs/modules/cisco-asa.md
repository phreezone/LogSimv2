# Cisco ASA

Native Cisco ASA syslog (`%ASA-N-MSGID: ...`): connections, perimeter denies, AnyConnect VPN
sessions and authentication.

| | |
|---|---|
| Dataset | `cisco_asa_raw` |
| Sent by | Syslog (TCP), port 1514 by default |
| Settings | `cisco_asa_config` in `config.json` |

## What it sends

Normal traffic, by share of events:

| Event | Share | Messages |
|---|---|---|
| Office traffic: web, DNS, email, SSH, ping | 50% | `302013`/`302014` TCP, `302015`/`302016` UDP, `302020`/`302021` ICMP |
| Inbound block | 22% | `106023` deny |
| AnyConnect VPN start or end | 9% | `113039`, `113019` |
| NTP | 6% | `302015`/`302016` |
| AAA authentication | 5% | `109001`, then `109005` success or `109006` failure |
| Internal traffic: SMB, RPC, LDAP, SQL, print | 5% | `302013`/`302014`, both interfaces inside |
| DHCP translation | 3% | `305011`, `305012` |

## Threats

The 29 threats you can fire on demand, and the detection each one triggers, are in
[Detections](../detections.md#network-and-firewall).

These run only in long-running sessions and are not offered on demand:
`failed_connections_burst`, `ldap_recon`, `rare_port_connection`, `vpn_data_exfil`. Why they
have no analytic is in [Firewall and VPN](../detections.md#firewall-and-vpn).

Threat weights come from `cisco_asa_config.event_mix.threat`. A non-empty list there replaces
the module's built-in list, so add a new threat to both.

## Format notes

**Timestamps are RFC 5424.** Each line is
`<PRI>YYYY-MM-DDThh:mm:ssZ HOSTNAME : %ASA-N-MSGID: text`, with facility local4. XSIAM's ASA
parsing rule only sets `_time` from an ISO 8601 timestamp; the ASA's default BSD timestamp
leaves `_time` empty, and time-windowed analytics then never fire. A real ASA needs
`logging timestamp rfc5424` (ASA 9.10 and later).

**Only some messages reach the data model.** XSIAM models the connection messages
(`302013`–`302016`) and the AnyConnect messages (`113019`, `113039`, `716001`, `716002`,
`722022`, `722023`, `722033`, `722034`, `722037`, `722051`, `722053`). ICMP `302020`/`302021`
also parse. Denies (`106023`), cut-through auth (`109xxx`), IDS (`4000xx`) and NAT (`305xxx`)
land in the dataset as raw text only, so they can be hunted with XQL but drive no analytic.
This is why:

- VPN impossible travel is built from two successful AnyConnect sessions, not failures.
- `failed_connections_burst` parses, but the parser drops the teardown reason, so XSIAM sees
  successful connections.

**Outbound source order is swapped on purpose.** A real ASA puts the external peer first in
outbound `Built` messages (`for outside:... to inside:...`). XSIAM's parser always reads `for`
as the source, which would make the external peer the actor. LogSim puts the internal host
first. ICMP does the same: the internal host leads `faddr`. Don't change either back.

**VPN usernames are bare** (no `EXAMPLECORP\` prefix). With the prefix, Identity Analytics
merges every VPN user into one identity, and detections such as *A Successful VPN connection
from TOR* stop firing.
