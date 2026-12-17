# Step 2 — Run with Python

At the end of this page the dashboard is open in your browser. No data is sent to XSIAM
yet; that comes in [Step 4](4-connect-your-tenant.md).

## 1. Check Python and Git

```bash
python --version
```

You need **3.10 or newer**. On macOS and Linux the command may be `python3`. If it is
missing, install it from [python.org](https://www.python.org/downloads/).

```bash
git --version
```

## 2. Get the project

```bash
git clone https://github.com/phreezone/LogSimv2.git
```

```bash
cd LogSimv2
```

## 3. Create a virtual environment and install

A virtual environment keeps LogSim's packages separate from the rest of your system.

**Windows (PowerShell)**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**macOS / Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Your prompt now starts with `(.venv)`. Run the activate line again each time you open a
new terminal.

## 4. Create your `.env` file

The `.env` file holds your tenant URLs and tokens. It must sit **in the `LogSimv2`
folder, next to `log_simulator.py`**.

**Windows (PowerShell)**

```powershell
Copy-Item .env.example .env
```

**macOS / Linux**

```bash
cp .env.example .env
```

Leave it as it is for now. You fill it in during [Step 3](3-create-your-env.md).

## 5. Start LogSim

Run this from the `LogSimv2` folder:

```bash
python log_simulator.py
```

Look for this line:

```
--- Dashboard started -> http://localhost:5000 ---
```

A text menu then asks you to pick a mode. You can ignore it and use the dashboard.
Leave the terminal open: closing it stops LogSim.

## 6. Open the dashboard

Go to **http://localhost:5000**.

![The dashboard with all modules stopped](../images/dashboard-overview.jpg)

### The new dashboard (preview)

A new dashboard is being built. The first time LogSim starts, it downloads the new
dashboard from the matching GitHub release, in the background. Until the download
finishes, or if it can't reach GitHub, you get the current dashboard. Reload the page
once the terminal says **New dashboard installed**. The current dashboard stays at
**http://localhost:5000/classic**.

| To | Do |
|---|---|
| Install it on a box with no internet | Download `logsim-dashboard-ui-<version>.zip` from the release page and unzip it in the `LogSimv2` folder |
| Stop LogSim trying to download it | Add `LOGSIM_UI_AUTO_DOWNLOAD=0` to `.env` |
| Use the current dashboard at `/` | Add `LOGSIM_CLASSIC_UI=1` to `.env` |
| Update it | Nothing: after you update LogSim to a new release, it downloads the matching one on the next start |

**Next:** [Step 3 — Create your .env](3-create-your-env.md)

---

## Everyday commands

| To | Do |
|---|---|
| Stop LogSim | Press Ctrl+C in its terminal, or type `q` at the menu |
| Apply `.env` changes | Stop LogSim and start it again |
| Update to the latest code | `git pull` then `pip install -r requirements.txt` |
| Use a different port | Add `DASHBOARD_PORT=8080` to `.env` |
