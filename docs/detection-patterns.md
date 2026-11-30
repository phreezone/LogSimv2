# Detection patterns

Many XSIAM detections fire on a sequence of events, not on one suspicious event. LogSim's
attack generators send the whole sequence.

## Brute force and password spray

Every brute force and password spray ends with a **successful sign-in** after the failures.
XSIAM only raises brute force detections on failures followed by a success.

- **Okta:** `user.session.start` SUCCESS after the failed attempts. SSO brute force ends with
  an SSO SUCCESS.
- **Okta RADIUS:** `auth_via_radius` SUCCESS after 20 to 50 failures.
- **Cisco ASA:** `%ASA-6-109005 Authentication succeeded` after `109006` failures.
- **Check Point:** `act=Log In, auth_status=Successful Login` after the failures.
- **Fortinet:** a tunnel-up event after VPN failures, and an admin login success after
  admin failures.

## Port scan

Every port scan sends 20 to 100 blocked or reset probes, then **1 or 2 successful
connections** to the open ports it found.

- **Cisco ASA:** full TCP sessions (build and teardown) on the open ports.
- **Check Point:** Accept events with TCP FIN and real data transfer.
- **Cisco Firepower:** Allow events with an app name that fits the port (SSH, HTTPS, RDP).
- **Fortinet:** accept events with `policy=allow-internal`.
- **Zscaler:** Allowed events through the cloud firewall.

## RDP lateral movement

RDP lateral movement sends **3 to 8 blocked attempts, then 1 successful connection**.

- **Cisco Firepower:** Block events, then Allow under the `Allow_Internal_Admin` rule.
- **Zscaler:** Blocked events, then Allowed under the `Allow_Internal_Admin` rule.

## Windows

The Windows detections, and what each one needs to fire, are in
[Windows events](modules/windows.md).
