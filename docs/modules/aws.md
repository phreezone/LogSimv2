# AWS CloudTrail Module

**Dataset:** `amazon_aws_raw`
**Transport:** AWS S3 (gzip-compressed JSON PUT)
**Format:** CloudTrail JSON array (schema 1.08), gzip-compressed, wrapped in `{"Records":[...]}` envelope

Simulates AWS CloudTrail management and data events for the XSIAM `amazon_aws_raw` dataset. The `AWSCloudTrail.xif` XIF pack filters on `_log_type = "Cloud Audit Log"` and maps `Records[]` array elements to XDM. Each simulated log file is written to S3 using the real CloudTrail path structure (`AWSLogs/<accountId>/CloudTrail/<region>/<YYYY>/<MM>/<DD>/<accountId>_CloudTrail_<region>_<timestamp>_<uuid>.json.gz`), so the XSIAM S3 SQS-based collector picks it up identically to a live CloudTrail stream.

- **Schema:** CloudTrail 1.08 (functionally equivalent to 1.11 for all XDM-mapped fields)
- **Identity types:** `IAMUser`, `AssumedRole`, `Role`, `Root` — drawn from `aws_config.users_and_roles`
- **XIF:** `AWSCloudTrail.xif` — dataset filter `_log_type = "Cloud Audit Log"`

---

## Benign Events

Normal operational traffic establishing a clean baseline across all major AWS service areas.

### Compute & Containers

| Service | Events Generated |
|---|---|
| **EC2** | DescribeInstances, DescribeVPCs, DescribeSubnets, DescribeSecurityGroups, DescribeRouteTables, DescribeNetworkACLs, DescribeKeyPairs, DescribeSnapshots, DescribeVolumes, RunInstances, StopInstances, CreateSnapshot, CreateKeyPair, DeleteKeyPair |
| **ECS** | ListClusters, DescribeClusters, ListTasks, DescribeTasks, ListServices |
| **EKS** | ListClusters, DescribeCluster |
| **ECR** | DescribeRepositories, CreateRepository, DeleteRepository |
| **Lambda** | ListFunctions, Invoke, CreateFunction |

### Storage

| Service | Events Generated |
|---|---|
| **S3** | GetObject, ListBuckets, HeadBucket, GetBucketPolicy, PutObject, CreateBucket, DeleteBucket |

### Database & Analytics

| Service | Events Generated |
|---|---|
| **DynamoDB** | GetItem, Query, Scan, DescribeTable, ListTables, PutItem, UpdateItem, DeleteItem |
| **RDS** | DescribeDBInstances, DescribeDBSnapshots, DownloadDBLogFile, RestoreFromSnapshot |
| **Athena** | *(write path — see benign note below)* |

### Messaging & Eventing

| Service | Events Generated |
|---|---|
| **SQS** | SendMessage, ReceiveMessage, GetQueueAttributes, ListQueues |
| **SNS** | Publish, ListTopics, GetTopicAttributes |

### Identity & Access

| Service | Events Generated |
|---|---|
| **IAM** | ListRoles, ListUsers, GetUser, ListPolicies, GetRole, CreateRole |
| **STS** | GetCallerIdentity, AssumeRole (same-account: service roles — Lambda/ECS/EC2 — assumed only by their `AWSService` principal; deploy/CI roles assumed by people and pipelines) |

### Networking & Infrastructure

| Service | Events Generated |
|---|---|
| **ELB** | DescribeLoadBalancers, DescribeTargetGroups |
| **Route53** | ListHostedZones, ListResourceRecordSets |
| **CloudFormation** | DescribeStacks, CreateStack, DeleteStack |
| **VPC** | CreateFlowLog (low weight — also appears in Suspicious) |

### Security & Observability

| Service | Events Generated |
|---|---|
| **CloudTrail** | DescribeTrails |
| **CloudWatch** | DescribeLogGroups, GetLogEvents |
| **SSM** | GetParameter, GetParametersByPath (non-credential config paths) |
| **Secrets Manager** | GetSecretValue (non-credential app secrets: DB passwords, API keys) |
| **ACM** | ListCertificates, DescribeCertificate, GetCertificate |

### AI & ML

| Service | Events Generated |
|---|---|
| **Bedrock Runtime** | InvokeModel, InvokeModelWithResponseStream (routine AI usage) |
| **Bedrock** | ListFoundationModels |
| **Bedrock Agent Runtime** | Retrieve, RetrieveAndGenerate (RAG queries) |
| **SageMaker** | ListTrainingJobs, DescribeTrainingJob, ListModels, DescribeModel |

---

## Suspicious Events

Context-dependent events that are common in legitimate admin workflows but also appear in attacker playbooks. Included in Insane mode and generate lower-confidence alerts.

| Event | Signal |
|---|---|
| Lambda CreateFunction (unusual runtime) | Old/EOL runtime can indicate evasion or supply-chain staging |
| EBS DetachVolume | Disk detachment outside maintenance windows |
| EC2 ModifyInstanceAttribute (UserData) | Arbitrary code execution on next reboot |
| EC2 ExportToS3 | VM image export — could be legitimate DR or data theft |
| IAM RemoveBillingAdmin | Removing billing visibility — precedes financial abuse |
| EC2 ModifyRouteTable | Route manipulation — legitimate infra change or traffic interception |
| IAM CreateAccessKey | Credential provisioning — legitimate automation or persistence |
| IAM Recon (multi-event list) | Bulk list of users/roles/policies from one identity |
| S3 SetReplication | Cross-region replication — DR or exfiltration |

---

## Threats

The 115 threats you can fire on demand, and the detection each one triggers, are in
[Detections](../detections.md#cloud).

These run only in long-running sessions and are not offered on demand: `ASSUME_ROLE_WITH_SAML`, `DISABLE_SECURITY_HUB`, `DISABLE_MACIE`, `DISABLE_INSPECTOR`, `EVENTBRIDGE_RULE_DELETED`, `GLUE_JOB_EXFIL`, `ATHENA_QUERY_EXFIL`, `VPC_CREATE_FLOW_LOG`, `MODIFY_ROUTE_TABLE`, `IAM_UNUSUAL_ACTIVITY`.

## SCENARIO_FUNCTIONS Reference

The following scenario keys can be passed as `scenario_event` in coordinated simulator scenarios:

| Key | Generator | Trigger |
|---|---|---|
| `TOR_LOGIN` | ConsoleLogin from Tor IP | Identity attacks |
| `PENTEST_LAUNCH` | RunInstances with pentest AMI | Compute abuse |
| `DISABLE_GUARDDUTY` | DeleteDetector | Defense evasion |
| `STOP_CLOUDTRAIL` | StopLogging | Defense evasion |
| `MAKE_S3_PUBLIC` | PutBucketAcl (AllUsers grant) | Data exposure |
| `DISABLE_S3_LOGGING` | PutBucketLogging (disabled) | Defense evasion |
| `ATTACH_ADMIN_POLICY` | AttachUserPolicy/AttachRolePolicy | Privilege escalation |
| `CREATE_SUSPICIOUS_USER` | CreateUser + AddUserToGroup + CreateAccessKey | Persistence |
| `SSM_START_SESSION` | StartSession | Remote access |
| `SSM_SEND_COMMAND` | SendCommand | Remote execution |
| `RDS_SHARE_SNAPSHOT` | ModifyDBSnapshotAttribute | Data exfiltration |
| `LAMBDA_ROLE_REMOTE` | AssumeRole of the Lambda role via CLI from outside AWS + CLI chain | Credential access |
| `BEDROCK_DELETE_LOGGING` | DeleteModelInvocationLoggingConfiguration | Defense evasion |
| `CROSS_ACCOUNT_ASSUME_ROLE` | AssumeRole (cross-account) | Lateral movement |
| `DISABLE_SECURITY_HUB` | DisableSecurityHub | Defense evasion |
| `STOP_CONFIG_RECORDER` | StopConfigurationRecorder | Defense evasion |
| `DELETE_WAF_RULE` | DeleteWebACL / DeleteIPSet | Defense evasion |
| `KB_MODIFICATION` | bedrock-agent KB write ops | AI tampering |
| `BEDROCK_RAG_KB_MODIFICATION` | bedrock-agent KB write ops | AI tampering |
| `CREDENTIAL_FILE_ACCESS` | GetSecretValue / GetParameter (credential path) | Credential theft |
| `BEDROCK_GUARDRAIL_DELETED` | DeleteGuardrail | AI safeguard removal |
| `BEDROCK_DENIAL_OF_WALLET` | InvokeModel ×20–50 burst | DoW attack |
| `SAGEMAKER_DATASET_MODIFICATION` | UpdateFeatureGroup / DeleteFeatureGroup | ML data poisoning |
| `SAGEMAKER_LABEL_MODIFICATION` | CreateLabelingJob (re-label) | Label poisoning |
| `BEDROCK_UNUSUAL_MODEL_ACCESS` | InvokeModel / InvokeModelWithResponseStream | Unusual AI access |
| `BEDROCK_TOR_USAGE` | InvokeModel from Tor IP | Anonymous AI abuse |
| `IAM_PASSROLE` | PassRole to privileged role | Privilege escalation |
| `LAMBDA_UPDATE_CODE` | UpdateFunctionCode20150331v2 | Backdoor injection |
| `DISABLE_MACIE` | DisableMacie | Defense evasion |
| `DISABLE_INSPECTOR` | inspector2:Disable | Defense evasion |
| `ORGANIZATIONS_RECON` | DescribeOrganization + ListAccounts + ListOUs | Reconnaissance |
| `EVENTBRIDGE_RULE_DELETED` | DeleteRule / DisableRule | Defense evasion |
| `GLUE_JOB_EXFIL` | glue:CreateJob (external output) | Data exfiltration |
| `ATHENA_QUERY_EXFIL` | StartQueryExecution (external output) | Data exfiltration |
| `IAM_CROSS_ACCOUNT_ROLE` | CreateRole (foreign trust) | Cross-account access |
| `IAM_TRUST_POLICY_FOREIGN` | UpdateAssumeRolePolicy (foreign principal) | Cross-account access |
| `LAMBDA_CROSS_ACCOUNT_PERMISSION` | AddPermission (foreign or public) | Cross-account access |
| `FAILED_ASSUME_ROLE` | AssumeRole ×5–8 (AccessDenied) | Credential probing |
| `BACKUP_VAULT_POLICY` | PutBackupVaultAccessPolicy | Backup tampering |
| `BACKUP_VAULT_DELETED` | DeleteBackupVault | Backup destruction |
| `BACKUP_STORAGE_ACCESS` | GetObject on backup bucket | Data access |
| `ROUTE53_RESOLVER_LOGGING_DELETED` | DeleteResolverQueryLogConfig | Defense evasion |
| `LOG_ENUMERATION` | DescribeTrails/LogGroups/ConfigRecorders | Reconnaissance |
| `LOGGING_EXTERNAL_KMS` | UpdateTrail + AssociateKmsKey (foreign key) | Logging impairment |
| `LOGGING_BUCKET_DELETION` | DeleteObjects on logging bucket | Defense evasion |
| `DISABLE_ENCRYPTION` | DisableEbsEncryptionByDefault | Defense evasion |
| `KMS_KEY_POLICY_FOREIGN` | PutKeyPolicy (foreign principal) | Data exposure |
| `S3_FOREIGN_BUCKET_POLICY` | PutBucketPolicy (foreign account) | Data exposure |
| `SG_REMOTE_ACCESS_UNKNOWN` | AuthorizeSecurityGroupIngress (/32) | Network exposure |
| `PUBLIC_SNAPSHOT_SHARE` | ModifySnapshotAttribute / ModifyDBSnapshotAttribute | Data exposure |
| `EBS_SNAPSHOT_BLOCK_DOWNLOAD` | ListSnapshotBlocks + GetSnapshotBlock | Data exfiltration |
| `MULTIPLE_SNAPSHOT_EXPORT` | StartExportTask ×3 | Data exfiltration |
| `RDS_SNAPSHOT_EXPORT_UNKNOWN` | StartExportTask (unknown bucket) | Data exfiltration |
| `EBS_SNAPSHOT_DELETION` | DeleteSnapshot ×4–6 | Data destruction |
| `EBS_VOLUME_ATTACH` | AttachVolume | Lateral movement |
| `EBS_SNAPSHOT_CREATED` | CreateSnapshot ×2–3 | Data staging |
| `SECRETS_MASS_DUMP` | GetSecretValue ×6 | Credential theft |
| `SSM_PARAMETERS_DUMP` | GetParameters (decrypt) | Credential theft |
| `RDS_MASTER_PASSWORD_CHANGE` | ModifyDBInstance (master password) | Persistence |
| `MULTI_REGION_COMPUTE` | RunInstances (GPU) ×4 regions | Compute abuse |
| `MULTI_REGION_DISCOVERY` | Describe/List ×4 regions | Reconnaissance |
| `COMPUTE_OUTSIDE_REGION` | Instance-role calls from external IP | Credential abuse |
| `DORMANT_REGION_COMPUTE` | RunInstances in dormant region | Compute abuse |
| `SERIAL_CONSOLE_ACCESS` | SendSerialConsoleSSHPublicKey | Persistence |
| `EC2_USER_DATA_READ` | DescribeInstanceAttribute(userData) | Credential access |
| `SSH_KEY_MODIFICATION` | SendSSHPublicKey + ImportKeyPair | Persistence |
| `USER_DATA_MODIFY_REBOOT` | ModifyInstanceAttribute(userData) + Reboot | Persistence |
| `EC2_BACKDOOR_PUBLIC` | RunInstances + open SSH/RDP | Persistence |
| `TRAFFIC_MIRRORING` | CreateTrafficMirrorFilter/Target/Session | Collection |
| `API_THROTTLING` | DescribeInstances ×12–18 (throttled) | Discovery |
| `BEDROCK_MODEL_SHARE` | RAM CreateResourceShare | AI exfiltration |
| `AI_AGENT_MODIFIED` | UpdateAgent | AI tampering |
| `AI_SAFEGUARDS_MODIFIED` | UpdateGuardrail | AI tampering |
| `ML_ARTIFACT_DESTRUCTION` | SageMaker Delete* | AI destruction |
| `AI_DATASET_DOWNLOAD` | GetObject (dataset shards) | AI exfiltration |
| `ML_MODEL_DOWNLOAD` | GetObject (model shards) | AI exfiltration |
| `SES_SENDING_ENABLED` | UpdateAccountSendingEnabled | Email abuse |
| `SES_ACTIVITY` | VerifyEmailIdentity + SendEmail | Email abuse |
| `SES_PRODUCTION_REQUEST` | PutAccountDetails | Email abuse |
| `SES_PHISHING_CHAIN` | Verify + PutIdentityPolicy + SendEmail | Email abuse |
| `SSM_INVENTORY_ASSOCIATION` | CreateAssociation (inventory doc) | Discovery |
| `TRANSFER_FAMILY_SERVER` | CreateServer + CreateUser | Exfiltration staging |
| `IAM_UNUSUAL_ACTIVITY` | EC2-role CreateUser + admin policy + key | Privilege escalation |
| `UNUSUAL_COUNTRY_API` | Read calls from a novel country | Geo anomaly |
| `IMPOSSIBLE_TRAVEL_CLOUD` | Home then far country in 8 minutes | Geo anomaly |
| `MULTIPLE_UNUSUAL_ACTIVITIES` | 6 uncommon calls in one burst | Behavioural anomaly |
| `MULTIPLE_RISK_INDICATORS` | Anonymizer + novel country + IAM abuse | Risk aggregation |

---

## config.json Reference (`aws_config`)

| Key | Purpose |
|---|---|
| `users_and_roles` | Pool of IAM users and roles used as event identities |
| `aws_account_id` | Source account ID stamped into all events |
| `aws_region` | Default region for all events |
| `ec2_instances` | Instance IDs used in SSM and EC2 events |
| `rds_snapshots` | RDS snapshot identifiers for RDS share scenarios |
| `lambda_function_names` | Lambda functions targeted in Lambda scenarios |
| `lambda_role_names` | IAM roles used in Lambda remote-role scenarios |
| `foreign_account_ids` | External account IDs used in cross-account/exfil scenarios |
| `cross_account_role_names` | Role names used in AssumeRole: the human/CI pool of the benign AssumeRole (service roles are filtered out) and the cross-account threat |
| `dynamodb_tables` | Table names for DynamoDB read/write events |
| `sqs_queues` | Queue names for SQS events |
| `sns_topics` | Topic names for SNS events |
| `ecs_clusters` | ECS cluster names for container monitoring events |
| `acm_certificate_ids` | ACM certificate UUIDs for ACM list/describe events |
| `ssm_config_parameters` | Non-credential SSM parameter paths for benign reads |
| `sensitive_credential_paths` | SSM/Secrets Manager paths for `CREDENTIAL_FILE_ACCESS` |
| `eventbridge_rules` | Rule names targeted in `EVENTBRIDGE_RULE_DELETED` |
| `glue_database_names` | Glue catalog databases for Glue/Athena exfil scenarios |
| `athena_workgroups` | Athena workgroup names for query exfil events |
| `bedrock_knowledge_bases` | Bedrock KB IDs for knowledge base scenarios |
| `bedrock_guardrail_ids` | Guardrail IDs for `BEDROCK_GUARDRAIL_DELETED` |
| `bedrock_model_ids` | Foundation model IDs for Bedrock invocation scenarios |
| `sagemaker_feature_groups` | Feature Store group names for dataset modification |
| `sagemaker_labeling_jobs` | Ground Truth job names for label modification |
| `waf_web_acl_names` | WAF WebACL names for `DELETE_WAF_RULE` |
| `waf_ipset_names` | WAF IP set names for `DELETE_WAF_RULE` |
| `config_recorder_names` | AWS Config recorder names for `STOP_CONFIG_RECORDER` |
| `pentest_ami_ids` | AMI IDs recognised as pentest images |
| `large_instance_types` | Instance types used in cryptomining staging scenarios |
| `unusual_lambda_runtimes` | EOL runtimes used in unusual runtime scenarios |
| `tor_exit_nodes` | List of `{ip, country}` objects — shared with other modules |

## Generated Identifiers

`modules/cloud_ids.py` generates correctly-shaped AWS identifiers and grows the
`aws_config` pools once at startup, before any module reads one. Full rationale in
[value-cardinality.md](../value-cardinality.md).

| Pool | Before | After |
|---|---|---|
| `ec2_snapshots` | 26 | 900 |
| `ebs_volumes` | 26 | 600 |
| `ec2_instances` | 26 | 400 |
| `log_groups` | 26 | 250 |
| `s3_buckets` | 26 | 200 |
| `foreign_account_ids` | 26 | 150 |
| `vpcs` | 26 | **26** (a real estate has few) |

Growing the pools is more faithful than generating per event for anything that persists: a
real account genuinely keeps a stable set of instances that get started, stopped and
snapshotted for months. The defect was never recurrence — it was having 26 of them for
an estate of ~250 users.

Formats are the documented ones, because these get pivoted on: `i-` + **17** hex (AWS left
the 8-hex form behind in 2016), `AKIA` + 16 for a long-lived key, `ASIA` + 16 for STS
temporary credentials, 12-digit accounts, DNS-compliant bucket names.

**Your own account ID never changes** — it is your identity, appears in every ARN, and
is read from `.env`. Only *foreign* account IDs vary, which is the field a cross-account
AssumeRole rule keys on.

Three additions worth knowing:

- **Secret names.** `sensitive_credential_paths` is seeded with the six leaf names the
  "Secret or Parameter Retrieval Targeting Credentials" rule matches —
  `rootCredentials`, `MasterKey`, `SuperUser`, `service_account_key`, `encryption_key`,
  `BreakGlass`. That rule previously had **one** live alternative, and only via a
  case-insensitive match.
- **S3 canned ACLs.** A quarter of `PutBucketAcl` events now use the
  `x-amz-acl: public-read` form instead of the `AllUsers` grant URI, because CloudTrail
  carries one or the other and both are real. The grant-URI form stays dominant
  deliberately: it is the only one the built-in BIOC recognises.
- **Automation principals.** Service-linked roles (`AWSServiceRoleForAmazonEKS`) and
  instance profiles are now in `users_and_roles`, so the four rules that *exclude* AWS's
  own automation finally have something to exclude.
  `sessionContext.sessionIssuer.arn` reports the real
  `role/aws-service-role/<service>.amazonaws.com/<name>` path.

`aws_config.pentest_ami_ids` is deliberately **not** generated over — those ids encode
distro names the Kali-AMI rule matches.
