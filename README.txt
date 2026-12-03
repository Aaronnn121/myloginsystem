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

ADMIN ROLE AND SECURITY ACTIVITY
New accounts are always Students; public registration cannot grant Admin.
To promote the first trusted account, open the Render PostgreSQL database's
SQL console and identify the account:

    SELECT id, name, father, role FROM users ORDER BY id;

Replace 123 with that account's actual id and run this transaction:

    BEGIN;
    UPDATE users SET role = 'admin' WHERE id = 123;
    INSERT INTO security_activity (created_at, event, user_id)
    VALUES (EXTRACT(EPOCH FROM NOW()), 'admin_role_granted', 123);
    COMMIT;

Only Admin accounts can view the security activity page and API. Events include
registration, login/OTP outcomes, lockout, session expiry, logout and denied
admin access. Passwords and OTP codes are never logged. Account identifiers and
client IP addresses are stored only as keyed hashes; hashes are derived using
the app's SMUB_SECRET_KEY. Log entries older than 30 days are removed.
