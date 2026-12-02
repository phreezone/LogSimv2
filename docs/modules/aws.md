# AWS CloudTrail

CloudTrail management and data events, written to an S3 bucket that XSIAM reads.

| | |
|---|---|
| Dataset | `amazon_aws_raw` |
| Sent by | S3: gzip JSON files in the `{"Records":[...]}` CloudTrail format |
| Settings | `aws_config` in `config.json`; AWS keys and bucket in `.env` |

Setup is in [AWS](../setup/4-connect-your-tenant.md#aws).

## What it sends

Routine operations across the main AWS services, from the identities in
`aws_config.users_and_roles` (IAM users, assumed roles, roles, root, and AWS service-linked
roles):

| Area | Services and calls |
|---|---|
| Compute and containers | EC2 describe, run, stop, snapshot and key pairs; ECS; EKS; ECR; Lambda list, invoke and create |
| Storage | S3 get, put, list, bucket create and delete, bucket policy |
| Databases and analytics | DynamoDB, RDS, Athena |
| Messaging | SQS, SNS |
| Identity | IAM reads and role creation; STS `GetCallerIdentity` and `AssumeRole` |
| Networking | ELB, Route 53, CloudFormation, VPC flow logs |
| Security and monitoring | CloudTrail, CloudWatch Logs, SSM parameters, Secrets Manager, ACM |
| AI and ML | Bedrock model calls and RAG queries, SageMaker |

Service roles (Lambda, ECS, EC2) are assumed only by their AWS service. Deploy and CI roles
are assumed by people and pipelines.

At higher threat levels the module also sends events that are normal for admins but also
show up in attacks: unusual Lambda runtimes, EBS detach, EC2 user-data changes, image
export, route table changes, new access keys, bulk IAM listing and S3 replication.

## Threats

The 115 threats you can fire on demand, and the detection each one triggers, are in
[Detections](../detections.md#cloud).

These run only in long-running sessions and are not offered on demand:
`ASSUME_ROLE_WITH_SAML`, `DISABLE_SECURITY_HUB`, `DISABLE_MACIE`, `DISABLE_INSPECTOR`, `EVENTBRIDGE_RULE_DELETED`, `GLUE_JOB_EXFIL`, `ATHENA_QUERY_EXFIL`, `VPC_CREATE_FLOW_LOG`, `MODIFY_ROUTE_TABLE`, `IAM_UNUSUAL_ACTIVITY`.

Attack scenarios call these threats by the same keys, as `scenario_event`.

## Settings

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

## Generated identifiers

`modules/cloud_ids.py` grows the identifier pools once at startup, to sizes that fit an
estate this large: about 400 instances, 600 volumes, 900 snapshots, 250 log groups, 200
buckets and 150 foreign accounts, plus 26 VPCs. They stay the same for the whole run, as a
real account's resources do. See [Generated values](../value-cardinality.md).

- Formats match AWS: `i-` and 17 hex characters, `AKIA` for long-lived keys and `ASIA` for
  temporary ones, 12-digit accounts, DNS-safe bucket names.
- Your own account ID comes from `.env` and never changes. Only foreign account IDs vary.
- `sensitive_credential_paths` includes the secret names credential-theft rules look for
  (`rootCredentials`, `MasterKey`, `SuperUser`, `service_account_key`, `encryption_key`,
  `BreakGlass`).
- `PutBucketAcl` uses both the `AllUsers` grant and the `public-read` canned ACL. The grant
  form is more common, because it's the one the built-in BIOC recognises.
- `pentest_ami_ids` isn't generated: those IDs name the distributions the Kali AMI rule
  matches.
