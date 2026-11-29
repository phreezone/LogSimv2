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
Zscaler, Apache httpd, Infoblox and VMware ESXi. These need an XSIAM **Broker VM**.

1. In XSIAM, go to **Settings → Data Sources → Add Data Source → Syslog**.
2. Pick your Broker VM and add one listener for each row below.

   | Port | Protocol | Format | Vendor | Product | Used by |
   |---|---|---|---|---|---|
   | 514 | TCP | CEF | *(auto)* | *(auto)* | Check Point, Firepower, FortiGate, Palo Alto NGFW, Zscaler |
   | 1514 | TCP | CISCO | Cisco | ASA | Cisco ASA |
   | 1515 | TCP | RAW | apache | httpd | Apache httpd |
   | 1516 | TCP | RAW | infoblox | infoblox | Infoblox |
   | 1518 | TCP | RAW | VMware | ESXi | VMware ESXi |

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

LogSim writes CloudTrail logs to an S3 bucket, and XSIAM reads them from there. A
CloudFormation template creates everything.

1. In the AWS Console, go to **CloudFormation → Create stack → With new resources**.
2. Upload `CloudFormation/S3LogSim.yaml` from this project.
3. Fill in the two parameters:
   - **BucketName**: a globally unique name, for example `myorg-logsim-cloudtrail`.
   - **ExternalId**: any UUID. Keep it; XSIAM needs it too.
4. Create the stack and wait for `CREATE_COMPLETE`.
5. From the stack's **Outputs** tab, copy these into `.env`:

   ```bash
   AWS_ACCOUNT_ID=<your 12-digit account ID>
   AWS_REGION=<the region you deployed in>
   S3_BUCKET_NAME=<S3BucketName>
   AWS_ACCESS_KEY_ID=<LogSimulatorAccessKeyId>
   AWS_SECRET_ACCESS_KEY=<LogSimulatorSecretAccessKey>
   ```

6. In XSIAM, add an **AWS S3** data source with:
   - **SQS Queue URL**: `SQSQueueURL` output
   - **Role ARN**: `XSIAMRoleARN` output
   - **External ID**: the UUID from step 3
   - **Log type**: Audit logs, with **Use for Analytics** checked

   ![TODO: screenshot — XSIAM AWS S3 data source form](../images/xsiam-aws-s3.png)

7. Restart LogSim.

To set this up without CloudFormation, see
[AWS manual setup](../configuration.md#aws-s3-setup--manual-without-cloudformation).

---

## Google Cloud

LogSim publishes audit logs to a Pub/Sub topic, and XSIAM pulls them from there. A
Terraform script creates everything and fills in `.env` for you.

You need [Terraform](https://developer.hashicorp.com/terraform/install) and the
[gcloud CLI](https://cloud.google.com/sdk/docs/install), signed in with
`gcloud auth application-default login`. On Windows, run the script from Git Bash or WSL.

1. Go to the Terraform folder and copy the example settings:

   ```bash
   cd terraform/gcp_pubsub
   cp terraform.tfvars.example terraform.tfvars
   ```

2. Open `terraform.tfvars` and set `project_id` to your GCP project ID.
3. Run the setup script:

   ```bash
   ./apply_and_configure.sh
   ```

   It writes the `GCP_*` settings into `.env`, then prints three values for XSIAM.

4. Add `GCP_PROJECT_NUMBER` to `.env`. Find it with:

   ```bash
   gcloud projects describe <project-id> --format="value(projectNumber)"
   ```

5. In XSIAM, add a **GCP Pub/Sub** data source and paste the **Project ID**,
   **Subscription Name** and **Service Account Key** the script printed.
6. Restart LogSim.

To set this up without Terraform, see
[GCP manual setup](../configuration.md#gcp-pubsub-setup--manual-without-terraform).

**Next:** [Step 5 — Check data is flowing](5-check-data-is-flowing.md)
