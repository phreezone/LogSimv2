# Google Cloud

Google Cloud audit logs, published to a Pub/Sub topic that XSIAM pulls from.

| | |
|---|---|
| Dataset | `google_cloud_logging_raw` |
| Sent by | Pub/Sub: one `LogEntry` JSON per message, not compressed |
| Settings | `gcp_config` in `config.json`; project, topic and key in `.env` |

Setup is in [Google Cloud](../setup/4-connect-your-tenant.md#google-cloud).

## What it sends

38 routine operations: Cloud Storage object access, Compute Engine and image listing, IAM
policy reads, BigQuery queries, GKE, Cloud Run, Pub/Sub, Secret Manager, Logging,
Monitoring, Cloud DNS, Vertex AI predictions and content generation, Cloud SQL, KMS,
Artifact Registry, Cloud Build, Cloud Armor, Spanner, Dataflow, and routine service account
creation.

**Who acts.** People are only the users with `gcp_iam_user` set in their profile (about 220,
mostly IT and DevOps); their email is the principal. Everything else is a service account
from `gcp_config.service_accounts`. If no user has `gcp_iam_user`, any user can act.

## Threats

The 60 threats you can fire on demand, and the detection each one triggers, are in
[Detections](../detections.md#cloud).

These run only in long-running sessions and are not offered on demand:
`DISABLE_SCC`, `PROJECT_DELETE`, `SQL_INSTANCE_PUBLIC`, `COMPUTE_IMAGE_EXFIL`, `CLOUD_ARMOR_DELETE`, `VPC_PEERING_BACKDOOR`, `VERTEX_TRAINING_MALICIOUS`, `VERTEX_MODEL_ARMOR_DELETE`, `VERTEX_DISABLE_MODEL_LOGGING`, `GKE_PUBLIC_ENDPOINT_ENABLED`, `CLOUDRUN_PUBLIC_DEPLOY`, `ARTIFACT_REGISTRY_PUBLIC`, `CLOUDBUILD_TRIGGER_MODIFY`, `OAUTH_CONSENT_SCREEN_ABUSE`, `BUDGET_ALERT_DELETE`.

## Format notes

The Google Cloud Logging modeling rule maps `insertId`, `logName`, `severity`,
`resource.labels.project_id`, `resource.type`,
`protoPayload.authenticationInfo.principalEmail`, `protoPayload.requestMetadata.callerIp`,
`protoPayload.methodName` and `protoPayload.status.code`.

**Generated identifiers.** `gcp_config.service_accounts` grows to 60 at startup. Numeric IDs
follow Google's shapes: 21 digits for a service account, 19 for an instance, never starting
with zero. Your project ID comes from `.env` and is never generated. See
[Generated values](../value-cardinality.md).
