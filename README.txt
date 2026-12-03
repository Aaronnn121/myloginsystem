Saint Mary's University Bayombong - Student Portal (Python demo)

LOCAL WINDOWS RUN
Double-click run.bat. It creates a Python virtual environment, installs the
required packages, starts the server, and opens the page in your browser.
Keep the server window open while you use the app.

To run it manually:
1. Open a terminal in this folder.
2. Run: py -3 -m venv .venv
3. Run: .venv\Scripts\python.exe -m pip install -r requirements.txt
4. Run: .venv\Scripts\python.exe app.py
5. Open http://127.0.0.1:5000

RENDER DEPLOYMENT
The render.yaml Blueprint creates the Python web service and PostgreSQL
database. Push this folder's source to GitHub, then in Render choose New >
Blueprint and select the repository. Review the resources and deploy them.
Render supplies DATABASE_URL and generates SMUB_SECRET_KEY automatically.

The configured free PostgreSQL database expires after 30 days. Upgrade it to
a paid plan before expiration if you need to retain account data. Free web
services can sleep when idle. Local accounts are not copied into the hosted
database; register new accounts after deployment.

The hosted app uses PostgreSQL when DATABASE_URL is set and SQLite locally.
The verification code is displayed on screen for this demo; a real service
needs an SMS provider and further production security configuration.
