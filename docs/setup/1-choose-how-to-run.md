# Step 1 — Choose how to run LogSim

LogSim runs the same way in both options: it generates logs, sends them to your XSIAM
tenant, and gives you a web dashboard at `http://localhost:5000`. Pick one.

| | Container (Docker) | Native Python |
|---|---|---|
| **Best for** | Leaving it running on a server or VM | Running on your own laptop, or changing the code |
| **You install** | Docker Desktop or Docker Engine | Python 3.10 or newer, and Git |
| **Updates** | Pull a new image | `git pull` |
| **Next step** | [Run in Docker](2a-run-in-docker.md) | [Run with Python](2b-run-with-python.md) |

Not sure? Choose **Docker**. It has the fewest moving parts.

## What you need either way

- An XSIAM tenant you can sign in to as an administrator.
- About 15 minutes for the first data source.

You do **not** need a Microsoft tenant, a Cribl Stream instance, an AWS account or a GCP
project to get started. Those are optional extras covered in
[Step 4](4-connect-your-tenant.md).

![TODO: screenshot — the LogSim dashboard first screen](../images/dashboard-first-screen.png)
