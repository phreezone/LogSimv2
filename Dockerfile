# ── Stage 1: build the dashboard UI (React + TypeScript, source in dashboard/ui) ──────
# Only this stage needs Node. It writes the built files to /static/app (vite outDir
# ../static/app), which the final image copies in. Plain-Python installs get the same
# files from the release download instead.
FROM node:26-slim AS ui
WORKDIR /ui
COPY dashboard/ui/package.json dashboard/ui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY dashboard/ui/ ./
RUN npm run build

# ── Stage 2: LogSim ──────────────────────────────────────────────────────────────────
FROM python:3.15-slim

WORKDIR /app

# Install dependencies first (layer-cached unless requirements.txt changes)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Application code and default config. log_simulator.py imports integrations/
# (native/Cribl transports) at startup, and starts dashboard/app.py (the web UI and
# the API the MCP server drives).
COPY log_simulator.py config.json ./
COPY modules/ ./modules/
COPY integrations/ ./integrations/
COPY dashboard/ ./dashboard/
# Correlation rule exports: the dashboard matches a threat's alert by the rule's alert_name.
COPY ["XSIAM imports/", "./XSIAM imports/"]
COPY --from=ui /static/app/ ./dashboard/static/app/
# The dashboard's docs panel serves the user guides, module pages and setup guides
# (every section in dashboard/app.py _DOCS_SECTIONS and _DOCS_EXTRA).
COPY docs/using/ ./docs/using/
COPY docs/modules/ ./docs/modules/
COPY docs/setup/ ./docs/setup/
COPY docs/transports.md ./docs/

# Dashboard / API. It binds 0.0.0.0 (DASHBOARD_HOST) so the published port works.
ENV DASHBOARD_PORT=5000
EXPOSE 5000


# With a console (docker run -it / compose attach) the interactive menu runs; without
# one LogSim runs headless and is driven from the dashboard.
CMD ["python", "-u", "log_simulator.py"]


# Stop LogSim
# ===========
# docker compose down
# 
# Start it again	
# ==============
# docker compose up -d
# 
# Apply .env changes
# ==================
# docker compose up -d --force-recreate


