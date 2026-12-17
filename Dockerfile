# ── Stage 1: build the dashboard UI (React + TypeScript, source in dashboard/ui) ──────
# Only this stage needs Node. It writes the built files to /static/app (vite outDir
# ../static/app), which the final image copies in. Plain-Python installs get the same
# files from the release download instead.
FROM node:22-slim AS ui
WORKDIR /ui
COPY dashboard/ui/package.json dashboard/ui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY dashboard/ui/ ./
RUN npm run build

# ── Stage 2: LogSim ──────────────────────────────────────────────────────────────────
FROM python:3.11-slim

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
COPY --from=ui /static/app/ ./dashboard/static/app/
# The dashboard's docs panel serves the user guides and module pages.
COPY docs/using/ ./docs/using/
COPY docs/modules/ ./docs/modules/

# Dashboard / API. It binds 0.0.0.0 (DASHBOARD_HOST) so the published port works.
ENV DASHBOARD_PORT=5000
EXPOSE 5000

# With a console (docker run -it / compose attach) the interactive menu runs; without
# one LogSim runs headless and is driven from the dashboard.
CMD ["python", "-u", "log_simulator.py"]
