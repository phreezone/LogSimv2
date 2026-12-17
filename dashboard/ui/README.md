# LogSim dashboard UI

The new dashboard: React and TypeScript, built with Vite into `../static/app/`. Flask
serves that build at `/`; the classic dashboard stays at `/classic`. If the build is
missing, `/` serves the classic dashboard, so LogSim never runs without a UI.

## Work on it

You need Node 20.19 or newer. Start LogSim as usual (the API on port 5000), then:

```bash
cd dashboard/ui
npm install
npm run dev
```

Open http://localhost:5173. The dev server sends `/api` calls to port 5000. If your
dashboard has `LOGSIM_API_KEY` set, put the same key in `dashboard/ui/.env.local` as
`VITE_LOGSIM_API_KEY=...`.

| Command | What it does |
|---|---|
| `npm run build` | Type-checks, then builds into `../static/app/` |
| `npm run typecheck` | Type check only |
| `npm test` | Unit and component tests (Vitest) |

## Layout

| Folder | Holds |
|---|---|
| `src/api` | API client, response types, the stream parser |
| `src/live` | The live connection: one stream per tab, polling if it fails |
| `src/shell` | Sidebar, top bar, search, theme toggle, the list of screens |
| `src/docs` | The docs panel and in-page doc call-outs |
| `src/screens` | One component per screen |
| `src/styles` | Theme tokens (`tokens.css`) and layout |

Every colour is a CSS variable in `tokens.css`, with one set per theme.
