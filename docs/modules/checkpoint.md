# Check Point

Logs from a Check Point R81.10 gateway: firewall traffic, IPS, Identity Awareness, URL
Filtering, Application Control, SmartDefense and VPN.

| | |
|---|---|
| Datasets | `check_point_vpn_1_firewall_1_raw`, `check_point_smartdefense_raw`, `check_point_app_control_raw` |
| Sent by | Syslog (TCP), CEF, port 514 by default |
| Settings | `checkpoint_config` in `config.json` |

## What it sends

Normal traffic, by share of events:

| Event | Share | What it is |
|---|---|---|
| Web browsing | 52% | Users to public sites on 80 and 443 |
| Inbound block | 22% | Internet scan noise dropped or rejected at the perimeter |
| DNS | 10% | Hosts querying 8.8.8.8 |
| SMTP | 5% | The mail server relaying to external mail servers |
| ICMP | 4% | Pings to external hosts |
| NTP | 4% | Time sync to public NTP servers |
| Internal SMB | 3% | Workstations reading from file servers |

Traffic events carry the user (`suser`) and host (`shost`) from LogSim's shared identities,
and the rule name in `cs1`.

## Threats

The 29 threats you can fire on demand, and the detection each one triggers, are in
[Detections](../detections.md#network-and-firewall).

These run only in long-running sessions and are not offered on demand: `ips`,
`auth_brute_force`, `url_block`, `identity`, `smartdefense`, `app_control`,
`ddns_connection`, `large_download`, `dns_tunneling`, `ldap_recon`, `external_port_scan`.
Why they have no analytic is in [Firewall and VPN](../detections.md#firewall-and-vpn).

Threat weights come from `checkpoint_config.event_mix.threat`. A non-empty list there
replaces the module's built-in list, so add a new threat to both.

## Format notes

- **Dataset routing** follows the CEF `device_product`. `VPN-1 & FireWall-1` goes to the
  firewall dataset, `SmartDefense` to `check_point_smartdefense_raw`, and
  `Application Control` to `check_point_app_control_raw`.
- URL Filtering and Identity Awareness events also land in the firewall dataset, because
  they keep the default `device_product`.
- Every event gets `loguid`, `origin`, `rt`, `session_id`, `layer_name`, `layer_uuid` and
  `blade`.
- **C2 domains** are generated, not drawn from a fixed list (see
  [Generated values](../value-cardinality.md)). Each source keeps calling the same domain
  across runs, because that repetition is what the recurring-rare-domain detections look for.
