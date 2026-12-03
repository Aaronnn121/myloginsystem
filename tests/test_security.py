import base64
import hashlib
import hmac
import os
import re
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path


TEST_DIRECTORY = tempfile.TemporaryDirectory()
os.environ.pop("DATABASE_URL", None)
os.environ["SMUB_DATABASE"] = str(Path(TEST_DIRECTORY.name) / "tests.sqlite3")
os.environ["SMUB_SECRET_KEY"] = "security-tests-only-secret"

import app as app_module


PASSWORD = "Strong#Password123"


class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.client = app_module.app.test_client()
        with app_module.connect_db() as db:
            db.execute("DELETE FROM active_sessions")
            db.execute("DELETE FROM otp_challenges")
            db.execute("DELETE FROM login_locks")
            db.execute("DELETE FROM security_activity")
            db.execute("DELETE FROM users")

    def register(self, role="student"):
        response = self.client.post(
            "/api/register",
            json={
                "name": "Alice Example",
                "father": "Bob Example",
                "password": PASSWORD,
                "passwordConfirm": PASSWORD,
                "agree": True,
                "role": role,
            },
        )
        self.assertEqual(response.status_code, 200, response.get_json())

    def authenticate(self):
        response = self.client.post(
            "/api/login",
            json={
                "name": "Alice Example",
                "father": "Bob Example",
                "password": PASSWORD,
            },
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        code = re.search(r"Your code is (\d{6})", response.get_json()["demoMessage"])
        self.assertIsNotNone(code)
        response = self.client.post("/api/verify", json={"code": code.group(1)})
        self.assertEqual(response.status_code, 200, response.get_json())
        return response.get_json()

    def test_registration_hashes_password_and_ignores_client_role(self):
        self.register(role="admin")
        with app_module.connect_db() as db:
            user = db.execute("SELECT * FROM users").fetchone()

        self.assertEqual(user["role"], "student")
        self.assertEqual(user["password_iterations"], app_module.ITERATIONS)
        self.assertNotEqual(
            base64.b64decode(user["password_hash"]).decode("utf-8", errors="ignore"),
            PASSWORD,
        )

    def test_students_cannot_view_admin_logs_and_admins_can(self):
        self.register()
        self.assertEqual(
            self.client.get("/api/admin/audit-logs").status_code, 401
        )

        self.authenticate()
        response = self.client.get("/api/admin/audit-logs")
        self.assertEqual(response.status_code, 403)

        with app_module.connect_db() as db:
            db.execute("UPDATE users SET role = 'admin'")
        self.client.post("/api/logout")
        self.authenticate()
        response = self.client.get("/api/admin/audit-logs")
        self.assertEqual(response.status_code, 200, response.get_json())
        self.assertEqual(response.get_json()["retentionDays"], 30)

    def test_five_bad_password_attempts_still_lock_the_account(self):
        self.register()
        for attempt in range(5):
            response = self.client.post(
                "/api/login",
                json={
                    "name": "Alice Example",
                    "father": "Bob Example",
                    "password": "Wrong#Password123",
                },
            )
            self.assertEqual(response.status_code, 429 if attempt == 4 else 401)

        response = self.client.post(
            "/api/login",
            json={
                "name": "Alice Example",
                "father": "Bob Example",
                "password": PASSWORD,
            },
        )
        self.assertEqual(response.status_code, 429)

    def test_audit_records_only_keyed_account_and_ip_hashes(self):
        self.register()
        with app_module.connect_db() as db:
            event = db.execute(
                "SELECT * FROM security_activity WHERE event = 'account_registered'"
            ).fetchone()

        expected_ip_hash = hmac.new(
            app_module.app.secret_key.encode(),
            b"127.0.0.1",
            hashlib.sha256,
        ).hexdigest()
        self.assertEqual(len(event["account_hash"]), 64)
        self.assertEqual(event["ip_hash"], expected_ip_hash)
        self.assertNotIn("Alice Example", str(dict(event)))
        self.assertNotIn("127.0.0.1", str(dict(event)))
        self.assertNotIn(PASSWORD, str(dict(event)))

    def test_old_audit_events_are_pruned_when_logs_are_read(self):
        self.register()
        with app_module.connect_db() as db:
            db.execute("UPDATE users SET role = 'admin'")
            db.execute(
                """
                INSERT INTO security_activity (created_at, event)
                VALUES (?, 'expired_test_event')
                """,
                (time.time() - 31 * 24 * 60 * 60,),
            )
        self.authenticate()
        response = self.client.get("/api/admin/audit-logs")
        self.assertEqual(response.status_code, 200)
        with app_module.connect_db() as db:
            expired = db.execute(
                "SELECT COUNT(*) AS count FROM security_activity "
                "WHERE event = 'expired_test_event'"
            ).fetchone()
        self.assertEqual(expired["count"], 0)

    def test_legacy_password_hash_upgrades_after_successful_login(self):
        old_database = app_module.DATABASE
        try:
            with tempfile.TemporaryDirectory() as directory:
                app_module.DATABASE = Path(directory) / "legacy.sqlite3"
                salt = os.urandom(16)
                old_hash = app_module.password_hash(
                    PASSWORD, salt, app_module.LEGACY_ITERATIONS
                )
                db = sqlite3.connect(app_module.DATABASE)
                try:
                    db.execute(
                        """
                        CREATE TABLE users (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            name TEXT NOT NULL,
                            father TEXT NOT NULL,
                            name_norm TEXT NOT NULL,
                            father_norm TEXT NOT NULL,
                            salt TEXT NOT NULL,
                            password_hash TEXT NOT NULL,
                            created_at REAL NOT NULL,
                            UNIQUE(name_norm, father_norm)
                        )
                        """
                    )
                    db.execute(
                        """
                        INSERT INTO users
                            (name, father, name_norm, father_norm, salt,
                             password_hash, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            "Alice Example",
                            "Bob Example",
                            "alice example",
                            "bob example",
                            base64.b64encode(salt).decode("ascii"),
                            base64.b64encode(old_hash).decode("ascii"),
                            time.time(),
                        ),
                    )
                    db.commit()
                finally:
                    db.close()

                app_module.initialize_db()
                client = app_module.app.test_client()
                response = client.post(
                    "/api/login",
                    json={
                        "name": "Alice Example",
                        "father": "Bob Example",
                        "password": PASSWORD,
                    },
                )
                self.assertEqual(response.status_code, 200, response.get_json())

                with app_module.connect_db() as db:
                    user = db.execute("SELECT * FROM users").fetchone()
                self.assertEqual(user["password_iterations"], app_module.ITERATIONS)
                self.assertEqual(user["role"], "student")
        finally:
            app_module.DATABASE = old_database


if __name__ == "__main__":
    unittest.main()
