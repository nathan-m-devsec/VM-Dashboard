# Local development

The dashboard's demo mode uses a fictional Acme inventory and sample integration records. Public advisory feeds can be refreshed from the Collection page.

Open PowerShell in the dashboard folder. With Python 3.14 installed, create the environment and seed the demo once.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.lock
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\start_home.ps1 -Seed
```

Double-click **Launch Dashboard.cmd** in File Explorer. It opens [the dashboard](http://127.0.0.1:8020) in your default browser when the server is ready. If it starts a new server, keep its console window open while you work and press Ctrl+C there to stop it.

The seed contains 600 fictional hosts. Posture, Exposure, and Coverage show the 370 hosts in the UK and Ireland scope. Those views can load the seeded inventory before any refresh. Public feeds populate the advisory and CVE views separately.

For the NemesIIS walkthrough, run **Collect and re-resolve** from the Collection page to collect the public sources, then load the fictional incident from PowerShell. It adds three example servers, triage notes, and sample scanner, patching, coverage, and dependency records to the local demo.

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\start_home.ps1 -LoadIncident
```

If the default port is occupied by another app, run `& '.\Launch Dashboard.cmd' -Port 8021` from PowerShell. The launcher binds to loopback, uses `runtime/home-demo/` for its database and cache, ignores the project's `.env`, and disables integration credential lookup. Manual public-feed refreshes can still make network requests.

Use `git status` to check your changes and `git remote -v` to verify the repository's remote configuration.
