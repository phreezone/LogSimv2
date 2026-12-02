# Step 3 — Fill in your `.env`

You copied `.env.example` to `.env` in Step 2. This page tells you which parts to fill in.
Everything else can stay blank.

## Where the file lives

| You run with | `.env` goes next to |
|---|---|
| Docker | `docker-compose.yml` |
| Python | `log_simulator.py` |

Both are in the top `LogSimv2` folder, so it is the same place either way.

## Rules for the file

- One setting per line: `NAME=value`.
- No spaces around `=`. Quotes are not needed.
- Leave a setting blank, or put `#` in front of it, to turn it off.
- Restart LogSim after every change ([Docker](2a-run-in-docker.md#everyday-commands),
  [Python](2b-run-with-python.md#everyday-commands)).
- Never commit `.env` or share it. It holds tokens for your tenant.

## The minimum: two lines

These two settings are enough to send **every** module's logs to your tenant:

```bash
CRIBL_COLLECTOR_URL=https://api-<your-tenant>.xdr.<region>.paloaltonetworks.com/logs/v1/integrated/cribl/data
CRIBL_TOKEN=<the token XSIAM generates>
```

[Step 4](4-connect-your-tenant.md#the-quick-route-one-token-for-everything) shows where
to get both values.

## Recommended: protect the dashboard

If anyone else can reach the machine running LogSim, set a password for its API:

```bash
LOGSIM_API_KEY=<any long random string>
```

The dashboard in your browser keeps working without a login. Only outside tools, such as
scripts and the MCP server, need to send this key.

## Everything else is optional

Each other section of `.env` switches one group of modules from the quick route to its
own native connection. Fill one in only when you set that source up in
[Step 4](4-connect-your-tenant.md).

| Section in `.env` | Modules | Set up in Step 4 |
|---|---|---|
| Syslog destination | Firewalls, proxy, DNS, web server, ESXi | [Syslog sources](4-connect-your-tenant.md#syslog-sources) |
| HTTP Event Collector, Okta, Proofpoint | Okta, Proofpoint | [Okta and Proofpoint](4-connect-your-tenant.md#okta-and-proofpoint) |
| Windows Event Log | Windows | [Windows events](4-connect-your-tenant.md#windows-events) |
| AWS | AWS CloudTrail | [AWS](4-connect-your-tenant.md#aws) |
| GCP | Google Cloud audit logs | [Google Cloud](4-connect-your-tenant.md#google-cloud) |

Every setting is described in [`.env.example`](../../.env.example).

**Next:** [Step 4 — Connect your tenant](4-connect-your-tenant.md)
