# PhishScan Gold — Group 08

Suspicious Email Header and URL Analyzer | Individual academic project by Nikhil A.
Windows: extract ZIP, open PowerShell in PhishScan, run `py -m pip install -r requirements.txt`, then `py main.py`. Choose 5 for dashboard and open http://127.0.0.1:5058 (do not open index.html directly). Choose 6 then 4 for CLI sample analysis and export. Stop server with Ctrl+C. If old MailTrace is running, stop it first.

Backend uses Python standard-library HTTP server, SQLite and separate analysis modules; no Flask dependency. Local development only. No URLs are visited. Use synthetic/public evidence only. Upload hashes refer to the received copy; CLI hashes original files before and after. Authentication results are unverified claims. Risk thresholds: Low 0–29, Moderate 30–59, High 60–100. Scores are not probabilities. Results and history may contain sensitive data. Output files are overwritten by each scan; history retains scan results.

Individual project: email parsing, detection rules, evidence verification, reporting, backend and CLI. Sample data is fictional. Charts and report are generated in output/.

## Windows desktop build
Double-click build_windows.bat on Windows. Keep the entire dist/PhishScan folder together and launch PhishScan.exe. The launcher starts the local backend and opens your default browser. Close the launcher to stop the server. Packaged reports and history are stored in %LOCALAPPDATA%/PhishScan/output. The old database is not automatically migrated. The original main.py remains available for academic submission. Windows executable build must be performed on Windows.


## Windows logging fix
Rebuild with build_windows.bat after closing the old executable and Python server. HTTP logs are written to the reports folder (backend.log), not stderr. Native Windows build still requires verification.
