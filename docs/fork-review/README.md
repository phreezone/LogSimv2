# Fork review: port candidates

A coworker forked LogSim and built about 30 new modules on their own. This folder holds
the review of that fork and the plan for bringing the useful parts into LogSim.

The branch `review/fork-port-candidates` contains documents only. No code from the fork
is in this branch. The plan is to write our own modules and use the fork only as a
reference for wire formats.

## Files

| File | For | What it is |
|---|---|---|
| [PORT-FRAMEWORK.md](PORT-FRAMEWORK.md) | us | The gates a ported module must pass, the order to port in, a plan for each source, and the decisions still open |
| [COWORKER-FEEDBACK.md](COWORKER-FEEDBACK.md) | the coworker | Module-by-module feedback you can send as-is |

## Scope decisions (2026-12-04)

| Module | Decision |
|---|---|
| Linux Auth | **Port.** First in line. |
| Cisco Duo | **Port.** Rebuild it, because it feeds analytics. |
| Windows DHCP | **Port.** Useful for correlation rules and stories. |
| Windows DNS | **Port.** Useful for correlation rules and stories. |
| Cisco Umbrella, Cloud Identity Engine, Defender for Identity, Defender for Office 365, Graph Security Alerts, Microsoft Teams, Idira Vault, Prisma Access, Cloudflare DNS, EDR Agents | Not pursued |
| AWS GuardDuty, AWS Security Hub, Box, GitHub, Salesforce, Slack, Zoom, Kubernetes Runtime, Database Audit, NetFlow, Prisma Browser, Vulnerability Scanners | Left out: template scaffolds (see the feedback doc) |
| `correlation_bindings`, `scenario_orchestrator`, `issue_text`, `ms_identity_intents`, and the fork's `log_simulator.py` transport changes | Not ported |

## How to use this branch

- **To merge it:** the docs can go into `main` as a design record once the four ports have
  their own feature branches.
- **To send feedback:** send [COWORKER-FEEDBACK.md](COWORKER-FEEDBACK.md) on its own. It
  holds no tenant results and nothing internal to this repo's private notes.
- Each port gets its own `feature/port-<source>` branch, cut from `main`, not from this
  branch.
