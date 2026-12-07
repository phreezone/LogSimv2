# Apache httpd

Apache HTTP Server 2.4 access and error logs from the public web site, `www.examplecorp.com`.
XSIAM has no published analytics for Apache; its threats are for hunting and correlation
rules.

| | |
|---|---|
| Dataset | `apache_httpd_raw` |
| Sent by | Syslog (TCP), port 1515 by default |
| Settings | `apache_config` in `config.json` |

## What it sends

| Event | What it is |
|---|---|
| Health checks | Load balancers and uptime monitors polling `/health`, `/ping`, `/healthz`; the bulk of a real server's log |
| CORS preflight | `OPTIONS` requests to `/api/...` from a single-page app |
| `HEAD` requests | CDNs, monitors and link checkers |
| Crawlers | Googlebot, bingbot and YandexBot from their real address ranges |
| Routine errors | Startup, shutdown, missing files and permission denials, with real Apache `AH` codes |

The Palo Alto NGFW module sends internet clients to these same servers, so the firewall and
web logs describe the same traffic.

## Threats

None are offered on demand. Each threat is a burst of 15–25 lines from one attacker
address (except credential stuffing):

| Attack | What gives it away |
|---|---|
| `recon_scan` | Many 404s from one address for admin and sensitive paths |
| `directory_traversal` | 403s for `../`, `.env` and backup files |
| `auth_bruteforce` | Many 401s from one address to one protected path |
| `credential_stuffing` | 401s on `/api/auth`, each from a different address |
| `malicious_payload` | Encoded SQL injection, XSS and command injection in the query string |
| `webshell_execution` | A PHP upload, then small POSTs to `/uploads/shell.php` |
| `log4shell_probe` | `${jndi:` in the User-Agent, including obfuscated forms |
| `shellshock_probe` | `() {` in the User-Agent against `/cgi-bin/` |
| `method_probing` | `TRACE`, `CONNECT`, `PROPFIND`, `TRACK`, `DEBUG` |
| `server_error_burst` | Repeated 5xx from POSTs to backend endpoints |
| `critical_error` | Error-log crashes and bind failures at crit or alert level |
| `data_exfiltration` | One signed-in user pulling 500 KB–5 MB at a time from export endpoints |

## Format notes

Each line has a syslog header, `MMM DD HH:MM:SS www.examplecorp.com httpd[pid]:`, which the
Apache content pack's modeling rule uses for the server name and process ID.

**Access log:**

```
Mar 26 14:05:12 www.examplecorp.com httpd[4321]: www.examplecorp.com:443 10.0.10.50 <client_ip> - <user> [26/Mar/2025:14:05:12 +0000] "<METHOD> <url> HTTP/1.1" <status> <bytes> "<referer>" "<user_agent>" <pid> <time_us> on <tls_version> <cipher> <unique_id> <port> <bytes_in> <bytes_out> "www.examplecorp.com" main - -
```

**Error log:**

```
Mar 26 14:05:12 www.examplecorp.com httpd[4321]: [crit] [pid 4321:tid 140712345678] [client 10.0.10.1] [msg "AH00052: child pid 5432 exit signal Segmentation fault (11)"]
```

The `[msg "..."]` wrapper is needed: the modeling rule reads the description from it.

| Field | Data model |
|---|---|
| Client IP | `xdm.source.ipv4` |
| User | `xdm.source.user.username` |
| Method, URL, status | `xdm.network.http.method`, `url`, `response_code` |
| Response bytes | `xdm.target.sent_bytes` |
| User-Agent | `xdm.source.user_agent` |
| TLS version, cipher | `xdm.network.tls.protocol_version`, `cipher` |
| Server name, port | `xdm.observer.name`, `xdm.target.port` |
| Process ID | `xdm.source.process.pid` |
| Error level, message | `xdm.event.log_level`, `xdm.event.description` |
