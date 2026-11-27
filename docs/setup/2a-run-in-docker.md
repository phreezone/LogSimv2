# Step 2 — Run in Docker

At the end of this page the dashboard is open in your browser. No data is sent to XSIAM
yet; that comes in [Step 4](4-connect-your-tenant.md).

## 1. Install Docker

Install [Docker Desktop](https://docs.docker.com/get-docker/) (Windows, macOS) or Docker
Engine with the Compose plugin (Linux). Check it works:

```bash
docker compose version
```

You should see a version number, for example `Docker Compose version v2.29.1`.

## 2. Get the project

```bash
git clone https://github.com/phreezone/LogSimv2.git
```

```bash
cd LogSimv2
```

## 3. Create your `.env` file

The `.env` file holds your tenant URLs and tokens. It must sit **in the `LogSimv2`
folder, next to `docker-compose.yml`**.

```bash
cp .env.example .env
```

On Windows PowerShell use `Copy-Item .env.example .env` instead.

Leave it as it is for now. You fill it in during [Step 3](3-create-your-env.md).

## 4. Start LogSim

```bash
docker compose up -d --build
```

The first build takes a few minutes. Check it is running:

```bash
docker compose logs logsim
```

Look for this line:

```
--- Dashboard started -> http://localhost:5000 ---
```

## 5. Open the dashboard

Go to **http://localhost:5000**. If Docker runs on another machine, use that machine's
address instead of `localhost`.

![TODO: screenshot — dashboard with all modules stopped](../images/dashboard-modules-stopped.png)

**Next:** [Step 3 — Create your .env](3-create-your-env.md)

---

## Everyday commands

| To | Run |
|---|---|
| Stop LogSim | `docker compose down` |
| Start it again | `docker compose up -d` |
| Apply `.env` changes | `docker compose up -d --force-recreate` |
| Update to the latest code | `git pull` then `docker compose up -d --build` |
| Use the text menu instead of the dashboard | `docker compose attach logsim` (leave with Ctrl+P, Ctrl+Q) |

## Files the `.env` points to

Some settings in `.env` are paths to files, such as the Windows certificate
(`WEC_PFX_PATH`). The container cannot see files on your machine unless you share them.

1. Put the files in a `secrets` folder inside `LogSimv2`.
2. In `docker-compose.yml`, remove the `#` in front of `- ./secrets:/app/secrets:ro`.
3. In `.env`, use the container path, for example `WEC_PFX_PATH=/app/secrets/wec.pfx`.
