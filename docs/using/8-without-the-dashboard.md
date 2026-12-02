# Run without the dashboard

LogSim also has a menu in the terminal where you started it. On Docker, open it with
`docker compose attach logsim`, and leave it with **Ctrl+P** then **Ctrl+Q**.

| Choice | What it does |
|---|---|
| 1 | Runs the modules you pick, at a threat level you pick, until you stop it |
| 2 | Runs one attack scenario, then returns to the menu |
| 3 | Fires one threat from one module |
| q | Quits LogSim, including the dashboard |

The dashboard keeps working while the menu is open. See [Terminal menu and run modes](../how-to-run.md)
for each choice in detail.
