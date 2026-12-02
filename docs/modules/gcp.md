# GCP Cloud Audit Logs

**Dataset:** `google_cloud_logging_raw`
**Transport:** Google Cloud Pub/Sub (`google-cloud-pubsub` library; `send_pubsub_message()` in log_simulator.py)
**Format:** Single GCP LogEntry JSON per Pub/Sub message (NOT gzip-compressed, unlike AWS)

Simulates Google Cloud Audit Log events for the XSIAM `google_cloud_logging_raw` dataset. The GoogleCloudLogging XIF pack (`GCP_MAP_COMMON_FIELDS` + `GCP_MAP_AUDIT_LOGS` rules) maps LogEntry fields to XDM. Each message is a complete Cloud Audit Log `LogEntry` JSON object published as a single Pub/Sub message. Log routing matches real GCP: operations that create or modify resources land in the Admin Activity log (`cloudaudit.googleapis.com%2Factivity`); read/list operations land in the Data Access log (`cloudaudit.googleapis.com%2Fdata_access`).

- **XIF:** GoogleCloudLogging pack — `GCP_MAP_COMMON_FIELDS` + `GCP_MAP_AUDIT_LOGS`
- **Key XDM fields:** `insertId`, `logName`, `severity`, `resource.labels.project_id`, `resource.type`, `protoPayload.authenticationInfo.principalEmail`, `protoPayload.requestMetadata.callerIp`, `protoPayload.methodName`, `protoPayload.status.code`
- **Identity:** human principals are only users with `gcp_iam_user` set in user_profiles (219 users, mainly IT and DevOps; the value is their email). Everything else is `gcp_config.service_accounts`. A roster where nobody has `gcp_iam_user` falls back to any user.

---

## Benign Events (38 Types)

Normal operational traffic establishing a clean baseline across all major GCP services:

| Service Area | Events Generated |
|---|---|
| **Cloud Storage** | List objects, get object, put/upload object |
| **Compute Engine** | List instances, get instance details, list disk images |
| **IAM** | Get IAM policy, list service accounts |
| **BigQuery** | List datasets, run query job |
| **GKE** | List clusters |
| **Cloud Run** | List services |
| **Pub/Sub** | List topics |
| **Secret Manager** | Access non-sensitive secret versions |
| **Cloud Logging** | List log sinks |
| **Cloud Monitoring** | List metric descriptors |
| **Cloud DNS** | List managed zones |
| **Vertex AI** | List models, run predictions, generate content, list training jobs, batch predict |
| **Cloud SQL** | List instances, connect to instance |
| **Cloud KMS** | List key rings, encrypt data |
| **Artifact Registry** | List repositories |
| **Cloud Build** | List builds |
| **Cloud Armor** | List security policies |
| **Spanner** | List instances |
| **Dataflow** | List jobs |
| **Service Account lifecycle** | Create service account (routine provisioning) |

## Threats

The 60 threats you can fire on demand, and the detection each one triggers, are in
[Detections](../detections.md#cloud).

These run only in long-running sessions and are not offered on demand: `DISABLE_SCC`, `PROJECT_DELETE`, `SQL_INSTANCE_PUBLIC`, `COMPUTE_IMAGE_EXFIL`, `CLOUD_ARMOR_DELETE`, `VPC_PEERING_BACKDOOR`, `VERTEX_TRAINING_MALICIOUS`, `VERTEX_MODEL_ARMOR_DELETE`, `VERTEX_DISABLE_MODEL_LOGGING`, `GKE_PUBLIC_ENDPOINT_ENABLED`, `CLOUDRUN_PUBLIC_DEPLOY`, `ARTIFACT_REGISTRY_PUBLIC`, `CLOUDBUILD_TRIGGER_MODIFY`, `OAUTH_CONSENT_SCREEN_ABUSE`, `BUDGET_ALERT_DELETE`.

## Generated Identifiers

Project IDs, service-account emails and numeric IDs are composed by
`modules/cloud_ids.py` — see [value-cardinality.md](../value-cardinality.md).

- `gcp_config.service_accounts` grows from **5 to 60** at startup. Five service accounts
  for an entire estate was the tightest pool in the project.
- Numeric IDs follow GCP's shapes: 21 digits for a service-account unique ID, 19 for a GCE
  instance ID, never with a leading zero.
- **`roles/iam.serviceAccountUser` was missing** from the admin-role pool entirely. It is
  the classic impersonation-escalation path, and the "IAM Privilege Escalation via
  SetIamPolicy" rule matches it, so that branch of the rule had nothing to match.

Your GCP project ID is read from `.env` and is never generated.
