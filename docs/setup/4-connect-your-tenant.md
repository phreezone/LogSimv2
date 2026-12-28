# Step 4 — Connect your tenant

Start with **the quick route**. It needs one token and sends every module to your
tenant. Once data is arriving you can move any source to its own native connection,
using the sections further down.

- [The quick route: one token for everything](#the-quick-route-one-token-for-everything)
- [Install the content packs](#install-the-content-packs)
- [Syslog sources](#syslog-sources) — firewalls, proxy, DNS, web server, ESXi
- [Okta and Proofpoint](#okta-and-proofpoint)
- [Windows events](#windows-events)
- [AWS](#aws)
- [Google Cloud](#google-cloud)
- [Import the correlation rules](#import-the-correlation-rules) — do this once data is arriving

---

## The quick route: one token for everything

XSIAM has a free built-in Cribl receiver. LogSim posts to it directly, so you do not need
a Cribl Stream instance or a Microsoft tenant.

1. In XSIAM, go to **Settings → Data Sources** and click **Add Data Source**.

   ![TODO: screenshot — Data Sources page with Add Data Source](../images/xsiam-data-sources.png)

2. Search for **Cribl** and click **Connect**.
3. Click **Generate token**. Copy the token now; XSIAM shows it only once.
4. Copy the **API URL**. It ends in `/logs/v1/integrated/cribl/data`.

   ![TODO: screenshot — Cribl integration with token and API URL](../images/xsiam-cribl-token.png)

5. Paste both into `.env`:

   ```bash
   CRIBL_COLLECTOR_URL=<the API URL>
   CRIBL_TOKEN=<the token>
   ```

6. [Install the content packs](#install-the-content-packs) for the modules you run.
7. Restart LogSim, then go to [Step 5](5-check-data-is-flowing.md).
8. Once data is arriving, [import the correlation rules](#import-the-correlation-rules).

---

## Install the content packs

Content packs turn the raw logs into XDM fields that analytics and rules read. Without a
pack, a module's logs still arrive but are not parsed. Do this whichever route you use.

1. Go to **Settings → Configurations → Marketplace → Browse**.
2. Search for each pack below, click it, and click **Install**.
3. When the cart is ready, click **Install**, then **Refresh content**.

| Content pack | Modules |
|---|---|
| Azure Logs | Entra ID sign-ins, directory audit, Identity Protection |
| Office 365 | Exchange Online, SharePoint/OneDrive, DLP, O365 General |
| Microsoft Windows Event Logs | Windows |
| Okta | Okta |
| Proofpoint TAP | Proofpoint |
| Cisco ASA | Cisco ASA |
| Cisco Firepower | Cisco Firepower |
| Check Point Firewall | Check Point |
| FortiGate | Fortinet FortiGate |
| Zscaler Internet Access | Zscaler |
| Apache Web Server | Apache httpd |
| Infoblox NIOS | Infoblox |
| VMware ESXi | VMware ESXi |
| AWS - CloudTrail | AWS |
| Google Cloud Logging | Google Cloud |

Palo Alto NGFW needs no pack; XSIAM parses it natively.

![TODO: screenshot — Marketplace search with a pack selected](../images/xsiam-marketplace.png)

---

## Syslog sources

Covers Cisco ASA, Cisco Firepower, Check Point, Fortinet FortiGate, Palo Alto NGFW,
Zscaler, Apache httpd, Infoblox, VMware ESXi, Linux Auth, Microsoft DHCP and Microsoft DNS.
These need an XSIAM **Broker VM**.

1. In XSIAM, go to **Settings → Data Sources → Add Data Source → Syslog**.
2. Pick your Broker VM and add one listener for each row below.

   | Port | Protocol | Format | Vendor | Product | Used by |
   |---|---|---|---|---|---|
   | 514 | TCP | CEF | *(auto)* | *(auto)* | Check Point, Firepower, FortiGate, Palo Alto NGFW, Zscaler |
   | 1514 | TCP | CISCO | Cisco | ASA | Cisco ASA |
   | 1515 | TCP | RAW | apache | httpd | Apache httpd |
   | 1516 | TCP | RAW | infoblox | infoblox | Infoblox |
   | 1518 | TCP | RAW | VMware | ESXi | VMware ESXi |
   | 1520 | TCP | RAW | linux | linux | Linux Auth |
   | 1521 | TCP | RAW | microsoft | dhcp | Microsoft DHCP |
   | 1522 | TCP | RAW | microsoft | dns | Microsoft DNS |

   Microsoft DHCP and Microsoft DNS use the Cribl receiver by default, even when
   `SYSLOG_HOST` is set. To send them to ports 1521 and 1522, set `"transport": "tcp"` in
   `microsoft_dhcp_config` and `microsoft_dns_config` in `config.json`.

   ![TODO: screenshot — Syslog applet with the listeners added](../images/xsiam-syslog-applet.png)

3. In `.env`, set the Broker VM's IP address or hostname:

   ```bash
   SYSLOG_HOST=<broker-vm-ip>
   ```

4. Restart LogSim.

The machine running LogSim must be able to reach the Broker VM on these ports.

---

## Okta and Proofpoint

These use XSIAM **HTTP collectors**, one per product.

1. In XSIAM, go to **Settings → Data Sources → Add Data Source → Custom - HTTP based
   Collector**.
2. Create one collector for each product, with these values:

   | Collector | Vendor | Product |
   |---|---|---|
   | Okta | `okta` | `sso` |
   | Proofpoint | `proofpoint` | `tap` |

3. Each collector shows an API key once. Copy it, and copy the collector URL.

   ![TODO: screenshot — HTTP collector created, with URL and key](../images/xsiam-http-collector.png)

4. In `.env`:

   ```bash
   HTTP_COLLECTOR_URL=<the collector URL, ending in /logs/v1/event>
   OKTA_KEY=<the Okta collector key>
   PROOFPOINT_KEY=<the Proofpoint collector key>
   ```

5. Restart LogSim.

---

## Windows events

Windows events go to the Broker VM's **Windows Event Collector (WEC)**.

1. In XSIAM, go to **Settings → Configurations → Data Collection → Broker VMs**, open
   your Broker VM and turn on **Windows Event Collector**.
2. On the WEC page:
   - Download the **PFX certificate** and note its password.
   - Copy the **Subscription Manager URL**. It looks like
     `Server=HTTPS://<broker-host>:5986/wsman/SubscriptionManager/WEC,...`

   ![TODO: screenshot — WEC page with certificate download and URL](../images/xsiam-wec.png)

3. Set the subscription to collect **all event IDs** from these channels:
   **Security**, **System**, and **Microsoft-Windows-PowerShell/Operational**.
4. In `.env`, use the URL up to and including `/wsman`:

   ```bash
   WEC_BROKER_URL=https://<broker-host>:5986/wsman
   WEC_PFX_PATH=<path to the .pfx file>
   WEC_PFX_PASSWORD=<the PFX password>
   ```

   On Docker, put the PFX in the `secrets` folder and use the container path. See
   [Files the .env points to](2a-run-in-docker.md#files-the-env-points-to).

5. Restart LogSim.

---

## AWS

LogSim writes CloudTrail files to an S3 bucket. S3 tells an SQS queue about each new file,
and XSIAM reads the queue, then fetches the file.

```
LogSim ──(access key)──▶ S3 bucket ──▶ SQS queue ◀──(assumed role)── XSIAM
```

The CloudFormation template `CloudFormation/S3LogSim.yaml` creates all of it:

| It creates | Used by |
|---|---|
| A private S3 bucket that keeps files for 30 days | LogSim writes, XSIAM reads |
| An SQS queue, told only about files under `AWSLogs/`, plus a dead-letter queue | XSIAM |
| An IAM user with an access key that can only write to the bucket | LogSim |
| An IAM role that XSIAM's AWS account can assume with your External ID | XSIAM |

### 1. Create the stack

1. Generate a UUID to use as the External ID, for example with
   [uuidgenerator.net](https://www.uuidgenerator.net/) or `New-Guid` in PowerShell. Keep it.
2. In the AWS Console, pick the region you want, then go to **CloudFormation → Create stack →
   With new resources (standard)**.
3. Choose **Upload a template file** and upload `CloudFormation/S3LogSim.yaml`.
4. Fill in the parameters:
   - **Stack name**: anything, for example `logsim`.
   - **BucketName**: a globally unique, lower-case name, for example `myorg-logsim-cloudtrail`.
   - **ExternalId**: the UUID from step 1.
   - **LogRetentionDays**: leave at `30`.
5. On the last page, tick **I acknowledge that AWS CloudFormation might create IAM resources
   with custom names**. The stack fails without it.
6. Click **Submit** and wait for `CREATE_COMPLETE`.

### 2. Fill in `.env`

Take these from the stack's **Outputs** tab, except the account ID, which is in the account
menu at the top right of the console:

```bash
S3_BUCKET_NAME=<S3BucketName output>
AWS_ACCESS_KEY_ID=<LogSimulatorAccessKeyId output>
AWS_SECRET_ACCESS_KEY=<LogSimulatorSecretAccessKey output>
AWS_REGION=<the region you created the stack in, for example us-east-1>
AWS_ACCOUNT_ID=<your 12-digit account ID>
```

Restart LogSim. On the **Health** screen the AWS checks should be green. The check writes a small
test file under `logsim-healthcheck/`, which the queue ignores and the bucket deletes after a
day.

### 3. Add the data source in XSIAM

1. In XSIAM, go to **Settings → Data Sources** and click **Add Data Source**. Search for
   **Amazon S3** and click **Connect**.
2. Fill in the form:

   | Field | Value |
   |---|---|
   | Authentication method | **STS AssumeRole** (not the default, Workload Federated Identity) |
   | SQS URL | `SQSQueueURL` output |
   | Name | anything, for example `LogSim CloudTrail` |
   | Role ARN | `XSIAMRoleARN` output |
   | External ID | the UUID from step 1 (also the `XSIAMRoleExternalId` output) |
   | Log Type | **Audit Logs** |
   | Normalize and enrich audit logs | Ticked. Without it the Cloud analytics never see the records |

   ![TODO: screenshot — XSIAM AWS S3 data source form](../images/xsiam-aws-s3.png)

3. Click **Test**, then **Enable**.
4. Start the AWS module. Records reach `amazon_aws_raw` in a few minutes.

**If nothing arrives:** messages piling up in the dead-letter queue (`SQSDeadLetterQueueURL`
output) mean XSIAM received notifications but couldn't read the files. Check the role ARN
and External ID. An empty queue means LogSim isn't writing; check the Health screen.

**To remove it all,** delete the stack. Empty the bucket first, or the delete fails.

To build the same resources without CloudFormation, see
[AWS S3 without CloudFormation](../configuration.md#aws-s3-without-cloudformation).

---

## Google Cloud

LogSim publishes audit-log entries to a Pub/Sub topic, and XSIAM pulls them from a
subscription on that topic.

```
LogSim ──(publisher key)──▶ Pub/Sub topic ──▶ subscription ◀──(subscriber key)── XSIAM
```

The Terraform in `terraform/gcp_pubsub` creates all of it in one project:

| It creates | Used by |
|---|---|
| The Pub/Sub and IAM APIs, turned on | |
| Topic `xsiam-audit-logs` and pull subscription `xsiam-logsim-pull` | |
| Service account `logsim-publisher`, allowed to publish to the topic, with a key | LogSim |
| Service account `xsiam-subscriber`, allowed to read the subscription, with a key | XSIAM |

You need:

- [Terraform](https://developer.hashicorp.com/terraform/install) 1.3 or newer and the
  [gcloud CLI](https://cloud.google.com/sdk/docs/install).
- Owner, or rights to turn on APIs and create service accounts and keys, in the project.
- Service account key creation allowed. Many organizations block it with the policy
  `iam.disableServiceAccountKeyCreation`; if `terraform apply` fails on the keys, ask your
  GCP admin for an exception for this project.

### 1. Create the resources

Sign in once so Terraform can act as you:

```bash
gcloud auth application-default login
```

Then, from the `LogSimv2` folder:

```bash
cd terraform/gcp_pubsub
cp terraform.tfvars.example terraform.tfvars
```

Open `terraform.tfvars` and set `project_id` to your project ID. Then:

```bash
terraform init
terraform apply
```

Type `yes` when asked. It takes a minute or two.

### 2. Fill in `.env`

Print the ready-made `.env` lines and paste them into `.env`, replacing the empty `GCP_*`
lines there:

```bash
terraform output -raw logsim_env_file
```

That gives `GCP_PROJECT_ID`, `GCP_PUBSUB_TOPIC` and `GCP_SERVICE_ACCOUNT_KEY_JSON` (the
publisher key on one line). Then add the project number:

```bash
gcloud projects describe <project-id> --format="value(projectNumber)"
```

```bash
GCP_PROJECT_NUMBER=<the number it prints>
```

Restart LogSim. On the **Health** screen the GCP checks should be green.

On macOS, Linux or Git Bash, `./apply_and_configure.sh` does steps 1 and 2 in one go: it
runs Terraform, writes the `GCP_*` lines into `.env` and saves both keys as files. You still
add `GCP_PROJECT_NUMBER` yourself.

### 3. Add the data source in XSIAM

1. Save the subscriber key to a file:

   ```bash
   terraform output -raw xsiam_sa_key_json > xsiam-subscriber-key.json
   ```

   In Windows PowerShell 5.1 use
   `terraform output -raw xsiam_sa_key_json | Out-File -Encoding ascii xsiam-subscriber-key.json`
   instead, because `>` there writes UTF-16, which XSIAM can't read.
   `apply_and_configure.sh` saves this file for you.
2. In XSIAM, go to **Settings → Data Sources** and click **Add Data Source**. Search for
   **Google Cloud Platform** and click **Connect**.
3. Fill in the form:

   | Field | Value |
   |---|---|
   | Subscription Name | `xsiam-logsim-pull` (the `xsiam_subscription_name` output) |
   | Authentication key | Browse to `xsiam-subscriber-key.json` |
   | Log Type | **Flow or Audit Logs** |
   | Normalize and enrich flow and audit logs | Ticked. Without it the Cloud analytics never see the records |

4. Click **Test**, then **Enable**.
5. Start the GCP module. Records reach `google_cloud_logging_raw` in a few minutes.

The two key files and `terraform.tfvars` hold secrets. Git already ignores them; don't copy
them anywhere else. To remove everything, run `terraform destroy` in the same folder.

To build the same resources without Terraform, see
[Google Cloud Pub/Sub without Terraform](../configuration.md#google-cloud-pubsub-without-terraform).

---

## Import the correlation rules

Content packs parse the logs; they don't add LogSim's detections. Many threats raise an
alert only when LogSim's own correlation rules are in your tenant. The rules are the JSON
files in `XSIAM imports/`, and `integrations/correlation_rules_create.py` adds the ones your
tenant doesn't have yet.

It only adds. It never deletes or changes a rule you already have (matched by name), and the
tenant gives each new rule a new ID.

**Before you start**

- Put `XSIAM_API_BASE`, `XSIAM_API_KEY_ID` and `XSIAM_API_KEY` in `.env`, then restart LogSim.
  The key's role must be allowed to read and create correlation rules.
- Get data arriving first. A rule that reads a dataset your tenant doesn't have yet can be
  rejected.
- Rules that are switched on start raising alerts straight away, visible to everyone using
  the tenant.

**Steps** (with Docker; for a Python install, drop `docker compose exec logsim`)

1. Load the address-to-user lookup, `logsim_ip_identity`, which some rules join:

   ```bash
   docker compose exec logsim python integrations/ip_identity_lookup.py
   ```

2. Do a dry run. It lists what would be created and which datasets are missing, and changes
   nothing:

   ```bash
   docker compose exec logsim python integrations/correlation_rules_create.py
   ```

3. Create the rules. `--disabled` creates them switched off, so you can turn them on in XSIAM
   a few at a time. Leave it out to keep each rule's own setting.

   ```bash
   docker compose exec logsim python integrations/correlation_rules_create.py --apply --disabled
   ```

   To add a single rule, put its exact name at the end:
   `... correlation_rules_create.py --apply "AWS — CloudTrail Logging Disabled"`.

4. Read the summary. A rule that fails is listed with the tenant's reason; fix the cause, for
   example by sending data for a missing dataset, and run the command again. Rules already
   created are skipped.

**Next:** [Step 5 — Check data is flowing](5-check-data-is-flowing.md)
