import base64
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
import unicodedata
from datetime import timedelta
from pathlib import Path

from flask import Flask, g, jsonify, request, send_from_directory, session
import psycopg
from psycopg.rows import dict_row


ROOT = Path(__file__).resolve().parent
DATABASE_URL = os.environ.get("DATABASE_URL")
DATABASE = Path(os.environ.get("SMUB_DATABASE", ROOT / "instance" / "smub.sqlite3"))
ITERATIONS = 150_000
MAX_FAILURES = 5
IDLE_SECONDS = 5 * 60
SESSION_SECONDS = 8 * 60 * 60
OTP_SECONDS = 120
PASSWORD_BYTES = 32


class DatabaseConnection:
    def __init__(self, connection, postgres=False):
        self.connection = connection
        self.postgres = postgres

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        try:
            if exc_type is None:
                self.connection.commit()
            else:
                self.connection.rollback()
        finally:
            self.connection.close()
        return False

    def execute(self, query, parameters=()):
        if self.postgres:
            query = query.replace("?", "%s")
        return self.connection.execute(query, parameters)

    def executescript(self, script):
        if not self.postgres:
            return self.connection.executescript(script)
        for statement in script.split(";"):
            if statement.strip():
                self.execute(statement)


def normalize(value):
    return re.sub(r"\s+", " ", unicodedata.normalize("NFKC", value).strip()).lower()


def valid_name(value):
    value = value.strip()
    if not 2 <= len(value) <= 60:
        return False
    if not unicodedata.category(value[0]).startswith("L"):
        return False
    return all(
        unicodedata.category(char).startswith("L")
        or char.isspace()
        or char in ".'’-"
        for char in value
    )


def password_checks(password):
    return (
        len(password) >= 12
        and re.search(r"[a-z]", password)
        and re.search(r"[A-Z]", password)
        and re.search(r"[^A-Za-z0-9\s]", password)
        and re.search(r"\d", password)
    )


def password_hash(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, ITERATIONS, dklen=PASSWORD_BYTES
    )


def connect_db():
    if DATABASE_URL:
        postgres_url = DATABASE_URL
        if postgres_url.startswith("postgres://"):
            postgres_url = "postgresql://" + postgres_url[len("postgres://") :]
        connection = psycopg.connect(postgres_url, row_factory=dict_row)
        return DatabaseConnection(connection, postgres=True)

    DATABASE.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DATABASE, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 10000")
    return DatabaseConnection(connection)


def initialize_db():
    with connect_db() as db:
        id_type = "BIGSERIAL" if db.postgres else "INTEGER"
        user_id_type = "BIGINT" if db.postgres else "INTEGER"
        number_type = "DOUBLE PRECISION" if db.postgres else "REAL"
        db.executescript(
            f"""
            CREATE TABLE IF NOT EXISTS users (
                id {id_type} PRIMARY KEY,
                name TEXT NOT NULL,
                father TEXT NOT NULL,
                name_norm TEXT NOT NULL,
                father_norm TEXT NOT NULL,
                salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                created_at {number_type} NOT NULL,
                UNIQUE(name_norm, father_norm)
            );
            CREATE TABLE IF NOT EXISTS login_locks (
                name_norm TEXT NOT NULL,
                father_norm TEXT NOT NULL,
                failures INTEGER NOT NULL DEFAULT 0,
                level INTEGER NOT NULL DEFAULT 0,
                locked_until {number_type} NOT NULL DEFAULT 0,
                PRIMARY KEY(name_norm, father_norm)
            );
            CREATE TABLE IF NOT EXISTS otp_challenges (
                id TEXT PRIMARY KEY,
                user_id {user_id_type} NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                code_hash TEXT NOT NULL,
                expires_at {number_type} NOT NULL,
                tries INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS active_sessions (
                id TEXT PRIMARY KEY,
                user_id {user_id_type} NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                signed_in_at {number_type} NOT NULL,
                expires_at {number_type} NOT NULL,
                last_activity {number_type} NOT NULL
            );
            """
        )


def make_secret_key():
    configured_key = os.environ.get("SMUB_SECRET_KEY")
    if configured_key:
        return configured_key

    secret_path = ROOT / "instance" / "secret_key"
    secret_path.parent.mkdir(parents=True, exist_ok=True)
    if secret_path.exists():
        return secret_path.read_text(encoding="utf-8").strip()

    generated_key = secrets.token_hex(32)
    try:
        secret_path.write_text(generated_key, encoding="utf-8")
    except FileExistsError:
        return secret_path.read_text(encoding="utf-8").strip()
    return generated_key


def create_app():
    application = Flask(__name__, static_folder=None)
    application.secret_key = make_secret_key()
    application.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "false").lower()
        == "true",
        PERMANENT_SESSION_LIFETIME=timedelta(seconds=SESSION_SECONDS),
    )
    initialize_db()

    @application.before_request
    def load_active_session():
        g.user = None
        g.active_session_id = None
        g.session_expired = False

        active_id = session.get("active_id")
        if not active_id:
            return

        now = time.time()
        with connect_db() as db:
            active = db.execute(
                """
                SELECT s.id, s.signed_in_at, s.expires_at, s.last_activity,
                       u.name, u.father
                FROM active_sessions AS s
                JOIN users AS u ON u.id = s.user_id
                WHERE s.id = ?
                """,
                (active_id,),
            ).fetchone()
            if active is None:
                session.clear()
                return
            if active["expires_at"] <= now or now - active["last_activity"] >= IDLE_SECONDS:
                db.execute("DELETE FROM active_sessions WHERE id = ?", (active_id,))
                session.clear()
                g.session_expired = True
                return

        g.user = {"name": active["name"], "father": active["father"]}
        g.active_session_id = active_id
        g.signed_in_at = active["signed_in_at"]

    @application.get("/")
    def index():
        return send_from_directory(ROOT, "index.html")

    @application.get("/health")
    def health():
        with connect_db() as db:
            db.execute("SELECT 1")
        return jsonify(ok=True)

    @application.get("/css/<path:asset_path>")
    def css(asset_path):
        return send_from_directory(ROOT / "css", asset_path)

    @application.get("/js/<path:asset_path>")
    def javascript(asset_path):
        return send_from_directory(ROOT / "js", asset_path)

    @application.get("/images/<path:asset_path>")
    def images(asset_path):
        return send_from_directory(ROOT / "images", asset_path)

    @application.post("/api/register")
    def register():
        data = request.get_json(silent=True) or {}
        name = data.get("name", "")
        father = data.get("father", "")
        password = data.get("password", "")

        if not all(isinstance(value, str) for value in (name, father, password)):
            return jsonify(message="Fill in all fields."), 400
        if not valid_name(name) or not valid_name(father):
            return jsonify(
                message="Enter valid names using letters, spaces, apostrophes, periods or hyphens only."
            ), 400
        if not password_checks(password):
            return jsonify(message="Your password does not meet all the requirements above."), 400
        first_name = normalize(name).split(" ")[0]
        if len(first_name) > 2 and first_name in normalize(password):
            return jsonify(message="Your password must not contain your name."), 400
        if password != data.get("passwordConfirm"):
            return jsonify(message="Passwords do not match."), 400
        if data.get("agree") is not True:
            return jsonify(message="You must accept the policy to create an account."), 400

        display_name = re.sub(r"\s+", " ", name.strip())
        display_father = re.sub(r"\s+", " ", father.strip())
        salt = secrets.token_bytes(16)
        encoded_salt = base64.b64encode(salt).decode("ascii")
        encoded_hash = base64.b64encode(password_hash(password, salt)).decode("ascii")
        try:
            with connect_db() as db:
                db.execute(
                    """
                    INSERT INTO users
                        (name, father, name_norm, father_norm, salt, password_hash, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        display_name,
                        display_father,
                        normalize(name),
                        normalize(father),
                        encoded_salt,
                        encoded_hash,
                        time.time(),
                    ),
                )
        except (sqlite3.IntegrityError, psycopg.IntegrityError):
            return jsonify(
                message="Unable to create this account. Try logging in or contact the Registrar."
            ), 409

        return jsonify(ok=True)

    @application.post("/api/login")
    def login():
        data = request.get_json(silent=True) or {}
        name = data.get("name", "")
        father = data.get("father", "")
        password = data.get("password", "")
        if not all(isinstance(value, str) for value in (name, father, password)):
            return jsonify(message="Fill in all fields."), 400
        if not name.strip() or not father.strip() or not password:
            return jsonify(message="Fill in all fields."), 400
        if not valid_name(name) or not valid_name(father):
            return jsonify(message="Invalid student name or password."), 400

        name_norm, father_norm = normalize(name), normalize(father)
        now = time.time()
        with connect_db() as db:
            lock = db.execute(
                """
                SELECT failures, level, locked_until FROM login_locks
                WHERE name_norm = ? AND father_norm = ?
                """,
                (name_norm, father_norm),
            ).fetchone()
            if lock and lock["locked_until"] > now:
                return jsonify(
                    message="Too many failed attempts.",
                    lockSeconds=max(1, int(lock["locked_until"] - now + 0.999)),
                ), 429
            user = db.execute(
                "SELECT * FROM users WHERE name_norm = ? AND father_norm = ?",
                (name_norm, father_norm),
            ).fetchone()

        salt = base64.b64decode(user["salt"]) if user else secrets.token_bytes(16)
        derived_hash = password_hash(password, salt)
        password_matches = user is not None and hmac.compare_digest(
            derived_hash, base64.b64decode(user["password_hash"])
        )

        if not password_matches:
            with connect_db() as db:
                lock = db.execute(
                    """
                    SELECT failures, level, locked_until FROM login_locks
                    WHERE name_norm = ? AND father_norm = ?
                    """,
                    (name_norm, father_norm),
                ).fetchone()
                failures = lock["failures"] if lock else 0
                level = lock["level"] if lock else 0
                locked_until = 0
                failures += 1
                if failures >= MAX_FAILURES:
                    level += 1
                    locked_until = now + 30 * (2 ** (level - 1))
                    failures = 0
                db.execute(
                    """
                    INSERT INTO login_locks
                        (name_norm, father_norm, failures, level, locked_until)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(name_norm, father_norm) DO UPDATE SET
                        failures = excluded.failures,
                        level = excluded.level,
                        locked_until = excluded.locked_until
                    """,
                    (name_norm, father_norm, failures, level, locked_until),
                )
            if locked_until > now:
                return jsonify(
                    message="Too many failed attempts.",
                    lockSeconds=max(1, int(locked_until - now + 0.999)),
                ), 429
            return jsonify(message="Invalid student name or password."), 401

        with connect_db() as db:
            db.execute(
                """
                INSERT INTO login_locks
                    (name_norm, father_norm, failures, level, locked_until)
                VALUES (?, ?, 0, 0, 0)
                ON CONFLICT(name_norm, father_norm) DO UPDATE SET
                    failures = 0, level = 0, locked_until = 0
                """,
                (name_norm, father_norm),
            )
            db.execute("DELETE FROM otp_challenges WHERE user_id = ?", (user["id"],))
            code = f"{secrets.randbelow(1_000_000):06d}"
            challenge_id = secrets.token_urlsafe(32)
            db.execute(
                """
                INSERT INTO otp_challenges (id, user_id, code_hash, expires_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    challenge_id,
                    user["id"],
                    hashlib.sha256(code.encode("ascii")).hexdigest(),
                    now + OTP_SECONDS,
                ),
            )

        session.clear()
        session["otp_id"] = challenge_id
        session.permanent = True
        return jsonify(
            otpRequired=True,
            demoMessage=(
                "Demo only: a real system would text this code to your registered phone. "
                f"Your code is {code}"
            ),
        )

    @application.post("/api/verify")
    def verify():
        challenge_id = session.get("otp_id")
        if not challenge_id:
            return jsonify(message="Please log in again.", resetLogin=True), 400

        data = request.get_json(silent=True) or {}
        code = data.get("code", "")
        if not isinstance(code, str):
            return jsonify(message="Enter the 6-digit verification code."), 400

        now = time.time()
        with connect_db() as db:
            challenge = db.execute(
                """
                SELECT c.*, u.name, u.father
                FROM otp_challenges AS c
                JOIN users AS u ON u.id = c.user_id
                WHERE c.id = ?
                """,
                (challenge_id,),
            ).fetchone()
            if challenge is None:
                session.pop("otp_id", None)
                return jsonify(message="Please log in again.", resetLogin=True), 400
            if challenge["expires_at"] <= now:
                db.execute("DELETE FROM otp_challenges WHERE id = ?", (challenge_id,))
                session.pop("otp_id", None)
                return jsonify(
                    message="Code expired. Please log in again.", resetLogin=True
                ), 400

            submitted_hash = hashlib.sha256(code.strip().encode("utf-8")).hexdigest()
            if not hmac.compare_digest(submitted_hash, challenge["code_hash"]):
                tries = challenge["tries"] + 1
                if tries >= 3:
                    db.execute("DELETE FROM otp_challenges WHERE id = ?", (challenge_id,))
                    session.pop("otp_id", None)
                    return jsonify(
                        message="Too many wrong codes. Please log in again.",
                        resetLogin=True,
                    ), 401
                db.execute(
                    "UPDATE otp_challenges SET tries = ? WHERE id = ?",
                    (tries, challenge_id),
                )
                return jsonify(
                    message=f"Incorrect code. {3 - tries} attempt(s) left."
                ), 401

            db.execute("DELETE FROM otp_challenges WHERE id = ?", (challenge_id,))
            active_id = secrets.token_urlsafe(32)
            db.execute(
                """
                INSERT INTO active_sessions
                    (id, user_id, signed_in_at, expires_at, last_activity)
                VALUES (?, ?, ?, ?, ?)
                """,
                (active_id, challenge["user_id"], now, now + SESSION_SECONDS, now),
            )

        session.clear()
        session["active_id"] = active_id
        session.permanent = True
        return jsonify(
            authenticated=True,
            name=challenge["name"],
            father=challenge["father"],
            signedInAt=now * 1000,
        )

    @application.get("/api/session")
    def current_session():
        if g.user is None:
            return jsonify(authenticated=False, expired=g.session_expired)
        return jsonify(
            authenticated=True,
            name=g.user["name"],
            father=g.user["father"],
            signedInAt=g.signed_in_at * 1000,
        )

    @application.post("/api/activity")
    def activity():
        if g.active_session_id is None:
            return jsonify(authenticated=False, expired=g.session_expired), 401
        with connect_db() as db:
            db.execute(
                "UPDATE active_sessions SET last_activity = ? WHERE id = ?",
                (time.time(), g.active_session_id),
            )
        return jsonify(ok=True)

    @application.post("/api/logout")
    def logout():
        if g.active_session_id:
            with connect_db() as db:
                db.execute(
                    "DELETE FROM active_sessions WHERE id = ?",
                    (g.active_session_id,),
                )
        session.clear()
        return jsonify(ok=True)

    return application


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
