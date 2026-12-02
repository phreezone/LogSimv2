# Azure Activity log

The Azure Activity log of a mid-size company, as Azure Monitor streams it to an event hub,
plus the resource logs of its Storage, Key Vault and Azure AI services and the audit log of
its AKS clusters. XSIAM files these records in `cloud_audit_logs`, which the Cloud analytics
read.

| | |
|---|---|
| Dataset | `msft_azure_raw` |
| Sent by | The tenant's built-in Cribl receiver (`CRIBL_COLLECTOR_URL`, `CRIBL_TOKEN`), as for [Entra](microsoft-entra.md) |
| Settings | `azure_activity_config` in `config.json` |

## What it sends

**The estate** is fixed, so resources recur as in a real tenant: four subscriptions
(`examplecorp-prod`, `-nonprod`, `-shared-services`, `-data`) under a management-group tree,
named resource groups per workload, and a stable set of resources with Azure-style names such
as `vm-web-prod-01` and `kv-security-prod-02`.

**Callers:**

- **People** from LogSim's shared users, by team (cloud, network, security, data), using the
  Azure Portal or CLI during business hours. A user with a live session acts from that
  session's address, so a change lines up with their Entra sign-in, Windows logon and
  firewall traffic.
- **Automation** around the clock: service principals for deployments, pipelines, backup and
  monitoring, and managed identities for automation jobs and AKS.

**Records:**

| Kind | What it is |
|---|---|
| Activity log | About 40 routine operations run by the team that owns them (deployments, tags, VM restarts, scaling, alert rules, policy assignments), plus a long tail of 3,575 documented operations. All eight categories appear: Administrative, Security, ServiceHealth, ResourceHealth, Alert, Autoscale, Recommendation and Policy |
| Storage | Blob reads, writes and deletes by apps and managed identities, read-heavy, OAuth only |
| Key Vault | Secret and key gets, lists and crypto operations by apps and managed identities |
| Azure AI | Model calls (`ChatCompletions_Create`, `Embeddings_Create`) by application identities |
| AKS audit | Controllers, kubelets and workloads reading and watching, lease renewals, CI rollouts and engineers' read-only `kubectl` |

About 6% of human changes fail (access denied, conflict, not found, locked scope), with
Azure-style error messages.

Benign traffic never includes an operation that an XSIAM analytic alerts on by itself: network
security and firewall changes, Key Vault and storage settings, VM create, stop and run-command,
role assignments, locks, diagnostic settings and similar. Kubernetes secret, RBAC and workload
creation, `exec`, and bulk Key Vault or AI enumeration are left out for the same reason.

## Threats

The 143 threats you can fire on demand cover Activity log operations, AKS, Storage, Key Vault
and Azure AI. Each one, and the detection it triggers, is in
[Detections](../detections.md#cloud). Two run only in long-running sessions:
`wip_storage_shared_key_access` and `wip_storage_sas_access`.

## Format notes

- Records follow Microsoft's Activity log schema for event hubs: upper-case `operationName`,
  `resultType`, `resultSignature` (`Succeeded.OK`, `Failed.Forbidden`), `callerIpAddress`,
  `correlationId`, `identity` and `properties`.
- Each change is a `Started` record followed by `Succeeded` or `Failed` with the same
  `correlationId`.
- `identity.claims` carries the full token claim set (`objectidentifier`, `upn`, `name`,
  `tenantid`, `appid`, `idtyp`). With only `upn`, `name` and `appid`, XSIAM credits the record
  to the app instead of the user.
- The data model leaves `xdm.source.user` empty for these records. The Cloud analytics read the
  identity from `cloud_audit_logs` instead.
- Storage, Key Vault and Azure AI reach `cloud_audit_logs` as `azure_audit_logs`, with resource
  types CloudStorage, KMS and MachineLearning.
- AKS records wrap a JSON `audit.k8s.io/v1` event in `properties.log`. Audit levels follow AKS's
  managed audit policy: secrets and config maps at `Metadata`, reads at `Request`, writes at
  `RequestResponse`. In `cloud_audit_logs` the operation is the request URI and the identity is
  the Kubernetes user.
- Storage threats can use `Account Key` or `SAS Key` authentication; benign traffic uses only
  `OAuth`.
