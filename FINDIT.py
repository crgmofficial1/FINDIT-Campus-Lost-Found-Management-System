import base64
import hashlib
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import streamlit as st
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError


APP_DIR = Path(__file__).resolve().parent
DATABASE_PATH = APP_DIR / "findit.db"
BACKGROUND_PATH = APP_DIR / "NEMSU.jpg"
CATEGORIES = [
    "Electronics",
    "Identification",
    "Books and Supplies",
    "Clothing and Accessories",
    "Keys",
    "Bags",
    "Other",
]
PAGES = [
    "Home",
    "Report Lost Item",
    "Report Found Item",
    "Browse & Claim Items",
]
STUDENT_PAGES = [*PAGES, "My Activity", "My Account"]
SESSION_LIFETIME = timedelta(hours=8)
PASSWORD_HASHER = PasswordHasher()


@contextmanager
def database():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        yield connection
        connection.commit()
    finally:
        connection.close()


def config_value(key):
    environment_key = {
        "bootstrap_admin_username": "FINDIT_BOOTSTRAP_ADMIN_USERNAME",
        "bootstrap_admin_password": "FINDIT_BOOTSTRAP_ADMIN_PASSWORD",
    }.get(key, key)
    value = os.environ.get(environment_key) or os.environ.get(key)
    if value:
        return value
    try:
        auth_secrets = st.secrets.get("auth", {})
        return (
            auth_secrets.get(key)
            or auth_secrets.get(environment_key)
            or st.secrets.get(key)
            or st.secrets.get(environment_key)
        )
    except st.errors.StreamlitSecretNotFoundError:
        return None


# A session is valid only when its hashed token is active in the database.
def current_user():
    token = st.session_state.get("auth_session_token")
    if not token:
        return None
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with database() as connection:
        user = connection.execute(
            """
            SELECT users.*
            FROM auth_sessions
            JOIN users ON users.id = auth_sessions.user_id
            WHERE auth_sessions.token_hash = ?
              AND auth_sessions.revoked_at IS NULL
              AND auth_sessions.expires_at > ?
              AND users.status = 'Active'
            """,
            (token_hash, int(time.time())),
        ).fetchone()
    if not user:
        st.session_state.pop("auth_session_token", None)
    return user


def require_role(*allowed_roles):
    user = current_user()
    if not user:
        raise PermissionError("Authentication is required.")
    if user["role"] not in allowed_roles:
        raise PermissionError("Your account is not authorized to perform this action.")
    return user


def create_session(user_id):
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    expires_at = int((datetime.now(timezone.utc) + SESSION_LIFETIME).timestamp())
    now = int(time.time())
    with database() as connection:
        connection.execute(
            """
            INSERT INTO auth_sessions (token_hash, user_id, expires_at, last_seen)
            VALUES (?, ?, ?, ?)
            """,
            (token_hash, user_id, expires_at, now),
        )
    st.session_state["auth_session_token"] = token


def record_admin_heartbeat():
    token = st.session_state.get("auth_session_token")
    if not token:
        return
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = int(time.time())
    with database() as connection:
        connection.execute(
            """
            UPDATE auth_sessions
            SET last_seen = ?
            WHERE token_hash = ?
              AND revoked_at IS NULL
              AND expires_at > ?
              AND user_id IN (
                  SELECT id FROM users WHERE role = 'admin' AND status = 'Active'
              )
            """,
            (now, token_hash, now),
        )


def get_admin_activity():
    require_role("admin")
    now = int(time.time())
    stale_before = now - 60
    bootstrap_username = (config_value("bootstrap_admin_username") or "").strip().lower()
    with database() as connection:
        return connection.execute(
            """
            SELECT users.id, users.username,
                users.display_name, users.admin_title,
                MAX(auth_sessions.last_seen) AS last_seen,
                CASE WHEN users.id = (
                    SELECT id FROM users
                    WHERE role = 'admin'
                    ORDER BY id
                    LIMIT 1
                ) OR lower(users.username) = ? THEN 1 ELSE 0 END AS is_protected,
                CASE WHEN EXISTS (
                    SELECT 1
                    FROM auth_sessions AS active_sessions
                    WHERE active_sessions.user_id = users.id
                      AND active_sessions.revoked_at IS NULL
                      AND active_sessions.expires_at > ?
                      AND active_sessions.last_seen >= ?
                ) THEN 1 ELSE 0 END AS is_online
            FROM users
            LEFT JOIN auth_sessions ON auth_sessions.user_id = users.id
            WHERE users.role = 'admin'
            GROUP BY users.id
            ORDER BY lower(users.username)
            """,
            (bootstrap_username, now, stale_before),
        ).fetchall()


def logout():
    token = st.session_state.get("auth_session_token")
    if token:
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with database() as connection:
            connection.execute(
                "UPDATE auth_sessions SET revoked_at = ? WHERE token_hash = ?",
                (int(time.time()), token_hash),
            )
    for key in (
        "auth_session_token",
        "selected_claim_report_id",
        "student_login_id",
        "student_login_password",
        "admin_login_password",
        "student_signup_password",
        "student_signup_confirm",
        "admin_profile_current_password",
        "admin_profile_new_password",
        "admin_profile_confirm_password",
        "admin_password_expanded",
    ):
        st.session_state.pop(key, None)


def initialize_database():
    # Add authentication tables and ownership links without replacing existing reports or claims.
    with database() as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_type TEXT NOT NULL CHECK (report_type IN ('Lost', 'Found')),
                item_name TEXT NOT NULL,
                description TEXT NOT NULL,
                category TEXT NOT NULL,
                report_date TEXT NOT NULL,
                location TEXT NOT NULL,
                contact TEXT NOT NULL,
                image BLOB,
                status TEXT NOT NULL DEFAULT 'Open',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS claims (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_id INTEGER,
                item_name TEXT NOT NULL,
                full_name TEXT NOT NULL,
                student_id TEXT NOT NULL,
                contact TEXT NOT NULL,
                proof TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Pending',
                proof_image BLOB,
                proof_image_name TEXT,
                proof_image_type TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (report_id) REFERENCES reports(id) ON DELETE SET NULL
            )
            """
        )
        claim_columns = {
            column["name"]
            for column in connection.execute("PRAGMA table_info(claims)")
        }
        for column_name, column_type in (
            ("proof_image", "BLOB"),
            ("proof_image_name", "TEXT"),
            ("proof_image_type", "TEXT"),
        ):
            if column_name not in claim_columns:
                connection.execute(f"ALTER TABLE claims ADD COLUMN {column_name} {column_type}")
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                display_name TEXT,
                admin_title TEXT,
                student_id TEXT UNIQUE,
                email TEXT UNIQUE,
                department TEXT,
                year_section TEXT,
                username TEXT UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('student', 'admin')),
                status TEXT NOT NULL CHECK (status IN ('Pending Approval', 'Active', 'Rejected')),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                approved_by INTEGER REFERENCES users(id),
                approved_at TEXT,
                created_by INTEGER REFERENCES users(id)
            )
            """
        )
        user_columns = {
            column["name"]
            for column in connection.execute("PRAGMA table_info(users)")
        }
        if "created_by" not in user_columns:
            connection.execute(
                "ALTER TABLE users ADD COLUMN created_by INTEGER REFERENCES users(id)"
            )
        if "profile_photo" not in user_columns:
            connection.execute("ALTER TABLE users ADD COLUMN profile_photo BLOB")
        if "display_name" not in user_columns:
            connection.execute("ALTER TABLE users ADD COLUMN display_name TEXT")
        if "admin_title" not in user_columns:
            connection.execute("ALTER TABLE users ADD COLUMN admin_title TEXT")
        connection.execute(
            """
            UPDATE users
            SET display_name = CASE
                    WHEN trim(COALESCE(display_name, '')) != '' THEN trim(display_name)
                    WHEN trim(COALESCE(full_name, '')) = ''
                      OR lower(trim(full_name)) = lower(trim(COALESCE(username, '')))
                      OR upper(trim(full_name)) = 'NEMSU_ADMIN'
                    THEN NULL
                    ELSE trim(full_name)
                END,
                admin_title = 'ADMIN'
            WHERE role = 'admin'
              AND (display_name IS NULL OR trim(display_name) = '' OR admin_title IS NULL)
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token_hash TEXT NOT NULL UNIQUE,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                expires_at INTEGER NOT NULL,
                last_seen INTEGER,
                revoked_at INTEGER,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            """
        )
        session_columns = {
            column["name"]
            for column in connection.execute("PRAGMA table_info(auth_sessions)")
        }
        if "last_seen" not in session_columns:
            connection.execute("ALTER TABLE auth_sessions ADD COLUMN last_seen INTEGER")
            connection.execute(
                """
                UPDATE auth_sessions
                SET last_seen = CAST(strftime('%s', created_at) AS INTEGER)
                WHERE last_seen IS NULL
                """
            )
        connection.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS users_student_id_ci ON users(lower(student_id))"
        )
        connection.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS users_email_ci ON users(lower(email))"
        )
        report_columns = {
            column["name"]
            for column in connection.execute("PRAGMA table_info(reports)")
        }
        if "owner_user_id" not in report_columns:
            connection.execute(
                "ALTER TABLE reports ADD COLUMN owner_user_id INTEGER REFERENCES users(id)"
            )
        if "owner_name" not in report_columns:
            connection.execute("ALTER TABLE reports ADD COLUMN owner_name TEXT")
        if "owner_student_id" not in report_columns:
            connection.execute("ALTER TABLE reports ADD COLUMN owner_student_id TEXT")
        if "owner_email" not in report_columns:
            connection.execute("ALTER TABLE reports ADD COLUMN owner_email TEXT")
        claim_columns = {
            column["name"]
            for column in connection.execute("PRAGMA table_info(claims)")
        }
        if "claimant_user_id" not in claim_columns:
            connection.execute(
                "ALTER TABLE claims ADD COLUMN claimant_user_id INTEGER REFERENCES users(id)"
            )
        connection.execute("DELETE FROM auth_sessions WHERE expires_at <= ?", (int(time.time()),))

    bootstrap_admin_account()


def bootstrap_admin_account():
    username = config_value("bootstrap_admin_username")
    password = config_value("bootstrap_admin_password")
    if not username or not password:
        return
    normalized_username = username.strip().lower()
    with database() as connection:
        existing = connection.execute(
            "SELECT id, role FROM users WHERE lower(username) = ?",
            (normalized_username,),
        ).fetchone()
        if existing:
            if existing["role"] != "admin":
                raise RuntimeError("The configured bootstrap admin username belongs to a non-admin account.")
            return
        connection.execute(
            """
            INSERT INTO users
                (full_name, display_name, admin_title, username, email, password_hash, role, status)
            VALUES (?, NULL, 'ADMIN', ?, NULL, ?, 'admin', 'Active')
            """,
            (
                username.strip(),
                normalized_username,
                PASSWORD_HASHER.hash(password),
            ),
        )


def register_student(full_name, student_id, department, year_section, email, password):
    full_name = full_name.strip()
    student_id = student_id.strip().upper()
    department = department.strip()
    year_section = year_section.strip()
    email = (email or "").strip().lower() or None
    if not all((full_name, student_id, department, year_section, password)):
        raise ValueError("Complete all required registration fields.")
    if email and not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        raise ValueError("Enter a valid email address.")
    if len(password) < 10:
        raise ValueError("Password must be at least 10 characters long.")
    password_hash = PASSWORD_HASHER.hash(password)
    with database() as connection:
        try:
            connection.execute(
                """
                INSERT INTO users
                    (full_name, student_id, email, department, year_section,
                     password_hash, role, status)
                VALUES (?, ?, ?, ?, ?, ?, 'student', 'Pending Approval')
                """,
                (
                    full_name,
                    student_id,
                    email,
                    department,
                    year_section,
                    password_hash,
                ),
            )
        except sqlite3.IntegrityError as error:
            raise ValueError("That Student ID Number or email is already registered.") from error


def authenticate_user(identifier, password, role):
    if role not in {"student", "admin"}:
        return "invalid", None
    normalized_identifier = identifier.strip().lower()
    if not normalized_identifier or not password:
        return "invalid", None
    lookup = "student_id" if role == "student" else "username"
    with database() as connection:
        user = connection.execute(
            f"SELECT * FROM users WHERE lower({lookup}) = ? AND role = ?",
            (normalized_identifier, role),
        ).fetchone()
        if role == "admin" and not user:
            user = connection.execute(
                "SELECT * FROM users WHERE lower(email) = ? AND role = 'admin'",
                (normalized_identifier,),
            ).fetchone()
    if not user:
        return "invalid", None
    try:
        PASSWORD_HASHER.verify(user["password_hash"], password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return "invalid", None
    if user["status"] != "Active":
        return user["status"], None
    if PASSWORD_HASHER.check_needs_rehash(user["password_hash"]):
        with database() as connection:
            connection.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (PASSWORD_HASHER.hash(password), user["id"]),
            )
    return "authenticated", user


def approve_student(user_id, status):
    if status not in {"Active", "Rejected"}:
        raise ValueError("Invalid student account status.")
    admin = require_role("admin")
    with database() as connection:
        result = connection.execute(
            """
            UPDATE users
            SET status = ?, approved_by = ?, approved_at = CURRENT_TIMESTAMP
            WHERE id = ? AND role = 'student' AND status = 'Pending Approval'
            """,
            (status, admin["id"], user_id),
        )
        if result.rowcount != 1:
            raise ValueError("This student account is no longer pending approval.")


def create_admin_account(full_name, username, email, password):
    admin = require_role("admin")
    full_name = full_name.strip()
    username = username.strip().lower()
    email = email.strip().lower()
    if not all((full_name, username)):
        raise ValueError("Name and username are required.")
    if not password:
        raise ValueError("Administrator password cannot be empty.")
    if email and not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        raise ValueError("Enter a valid email address.")
    with database() as connection:
        try:
            connection.execute(
                """
                INSERT INTO users
                    (full_name, display_name, admin_title, username, email,
                     password_hash, role, status, created_by)
                VALUES (?, ?, 'ADMIN', ?, ?, ?, 'admin', 'Active', ?)
                """,
                (
                    full_name,
                    full_name,
                    username,
                    email or None,
                    PASSWORD_HASHER.hash(password),
                    admin["id"],
                ),
            )
        except sqlite3.IntegrityError as error:
            raise ValueError("That administrator username or email is already in use.") from error


def update_admin_display_name(user_id, display_name):
    require_role("admin")
    display_name = display_name.strip()
    if not display_name:
        raise ValueError("Administrator name cannot be empty.")
    with database() as connection:
        result = connection.execute(
            """
            UPDATE users SET display_name = ?
            WHERE id = ? AND role = 'admin'
            """,
            (display_name, user_id),
        )
        if result.rowcount != 1:
            raise ValueError("Administrator account was not found.")


def delete_admin_account(user_id):
    admin = require_role("admin")
    if user_id == admin["id"]:
        raise ValueError("You cannot delete your own administrator account.")

    bootstrap_username = (config_value("bootstrap_admin_username") or "").strip().lower()
    with database() as connection:
        target = connection.execute(
            "SELECT id, username FROM users WHERE id = ? AND role = 'admin'",
            (user_id,),
        ).fetchone()
        if not target:
            raise ValueError("Administrator account was not found.")

        primary_admin = connection.execute(
            """
            SELECT id FROM users
            WHERE role = 'admin'
            ORDER BY id
            LIMIT 1
            """
        ).fetchone()
        if (
            (primary_admin and target["id"] == primary_admin["id"])
            or (target["username"] or "").lower() == bootstrap_username
        ):
            raise ValueError("The primary administrator account cannot be deleted.")

        connection.execute("UPDATE users SET created_by = NULL WHERE created_by = ?", (user_id,))
        connection.execute("UPDATE users SET approved_by = NULL WHERE approved_by = ?", (user_id,))
        connection.execute("UPDATE reports SET owner_user_id = NULL WHERE owner_user_id = ?", (user_id,))
        connection.execute("UPDATE claims SET claimant_user_id = NULL WHERE claimant_user_id = ?", (user_id,))
        result = connection.execute(
            "DELETE FROM users WHERE id = ? AND role = 'admin'",
            (user_id,),
        )
        if result.rowcount != 1:
            raise ValueError("Administrator account was not found.")


def update_admin_username(username):
    admin = require_role("admin")
    username = username.strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,31}", username):
        raise ValueError("Username must be 3-32 characters using letters, numbers, dots, underscores, or hyphens.")
    with database() as connection:
        try:
            result = connection.execute(
                "UPDATE users SET username = ? WHERE id = ? AND role = 'admin'",
                (username, admin["id"]),
            )
        except sqlite3.IntegrityError as error:
            raise ValueError("That username is already in use.") from error
        if result.rowcount != 1:
            raise ValueError("Administrator account was not found.")


def update_admin_password(current_password, new_password, confirm_password):
    admin = require_role("admin")
    if not new_password:
        raise ValueError("New password cannot be empty.")
    if new_password != confirm_password:
        raise ValueError("New password and confirmation do not match.")
    try:
        PASSWORD_HASHER.verify(admin["password_hash"], current_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError) as error:
        raise ValueError("Current password is incorrect.") from error

    password_hash = PASSWORD_HASHER.hash(new_password)
    token = st.session_state.get("auth_session_token", "")
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with database() as connection:
        connection.execute(
            "UPDATE users SET password_hash = ? WHERE id = ? AND role = 'admin'",
            (password_hash, admin["id"]),
        )
        connection.execute(
            """
            UPDATE auth_sessions SET revoked_at = ?
            WHERE user_id = ? AND token_hash != ? AND revoked_at IS NULL
            """,
            (int(time.time()), admin["id"], token_hash),
        )


def save_admin_profile_photo(image_data):
    admin = require_role("admin")
    if not image_data or len(image_data) > 5 * 1024 * 1024:
        raise ValueError("Choose an image that is 5 MB or smaller.")
    if not (
        image_data.startswith(b"\x89PNG\r\n\x1a\n")
        or image_data.startswith(b"\xff\xd8\xff")
    ):
        raise ValueError("Upload a valid PNG or JPEG image.")
    with database() as connection:
        connection.execute(
            "UPDATE users SET profile_photo = ? WHERE id = ? AND role = 'admin'",
            (image_data, admin["id"]),
        )


def get_reports(report_type=None, open_only=False):
    require_role("admin")
    query = "SELECT * FROM reports"
    conditions = []
    values = []
    if report_type:
        conditions.append("report_type = ?")
        values.append(report_type)
    if open_only:
        conditions.append("status = 'Open'")
    if conditions:
        query += " WHERE " + " AND ".join(conditions)
    query += " ORDER BY created_at DESC, id DESC"
    with database() as connection:
        return connection.execute(query, values).fetchall()


def get_student_reports():
    student = require_role("student")
    with database() as connection:
        return connection.execute(
            """
            SELECT * FROM reports
            WHERE owner_user_id = ?
            ORDER BY created_at DESC, id DESC
            """,
            (student["id"],),
        ).fetchall()


def get_browse_reports():
    require_role("student", "admin")
    with database() as connection:
        return connection.execute(
            """
            SELECT reports.id, reports.report_type, reports.item_name, reports.description,
                reports.category, reports.report_date, reports.location, reports.image,
                reports.status, reports.created_at,
                CASE
                    WHEN reports.report_type = 'Lost' THEN 'Lost'
                    WHEN reports.status IN ('Claimed', 'Returned')
                        OR EXISTS (
                            SELECT 1 FROM claims
                            WHERE claims.report_id = reports.id
                              AND claims.status = 'Approved'
                        ) THEN 'Claimed'
                    WHEN EXISTS (
                        SELECT 1 FROM claims
                        WHERE claims.report_id = reports.id
                          AND claims.status IN ('Pending Review', 'Pending')
                    ) THEN 'Pending Claim'
                    ELSE 'Found'
                END AS display_status,
                CASE
                    WHEN reports.report_type = 'Found'
                     AND reports.status = 'Open'
                     AND NOT EXISTS (
                        SELECT 1 FROM claims
                        WHERE claims.report_id = reports.id
                          AND claims.status = 'Approved'
                     ) THEN 1
                    ELSE 0
                END AS claim_eligible
            FROM reports
            ORDER BY reports.created_at DESC, reports.id DESC
            """
        ).fetchall()


def get_claims():
    require_role("admin")
    with database() as connection:
        return connection.execute(
            """
            SELECT claims.*, reports.report_type, reports.status AS item_status,
                reports.description AS item_description, reports.image AS item_image
            FROM claims
            LEFT JOIN reports ON claims.report_id = reports.id
            ORDER BY claims.created_at DESC, claims.id DESC
            """
        ).fetchall()


def get_student_claims():
    student = require_role("student")
    with database() as connection:
        return connection.execute(
            """
            SELECT claims.*, reports.report_type
            FROM claims
            LEFT JOIN reports ON reports.id = claims.report_id
            WHERE claims.claimant_user_id = ?
            ORDER BY claims.created_at DESC, claims.id DESC
            """,
            (student["id"],),
        ).fetchall()


def save_report(report_type, item_name, description, category, item_date, location, contact, image):
    student = require_role("student")
    with database() as connection:
        connection.execute(
            """
            INSERT INTO reports
                (report_type, item_name, description, category, report_date, location,
                 contact, image, owner_user_id, owner_name, owner_student_id, owner_email)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report_type,
                item_name.strip(),
                description.strip(),
                category,
                item_date.isoformat(),
                location.strip(),
                contact.strip(),
                image,
                student["id"],
                student["full_name"],
                student["student_id"],
                student["email"],
            ),
        )


def save_claim(report_id, full_name, contact, explanation, proof_image=None, proof_image_name=None, proof_image_type=None):
    student = require_role("student")
    with database() as connection:
        connection.execute("BEGIN IMMEDIATE")
        report = connection.execute(
            "SELECT report_type, status, item_name FROM reports WHERE id = ?",
            (report_id,),
        ).fetchone()
        if not report or report["report_type"] != "Found" or report["status"] != "Open":
            raise ValueError("This item is no longer eligible for claims.")
        approved_claim = connection.execute(
            "SELECT 1 FROM claims WHERE report_id = ? AND status = 'Approved' LIMIT 1",
            (report_id,),
        ).fetchone()
        if approved_claim:
            raise ValueError("This item has already been claimed.")
        duplicate_claim = connection.execute(
            """
            SELECT 1 FROM claims
            WHERE report_id = ?
              AND (
                    claimant_user_id = ?
                    OR (
                        claimant_user_id IS NULL
                        AND lower(trim(full_name)) = lower(trim(?))
                        AND lower(trim(contact)) = lower(trim(?))
                    )
              )
              AND status IN ('Pending Review', 'Pending')
            LIMIT 1
            """,
            (report_id, student["id"], full_name, contact),
        ).fetchone()
        if duplicate_claim:
            raise ValueError("You already have an active claim for this item.")
        connection.execute(
            """
            INSERT INTO claims
                (report_id, item_name, full_name, student_id, contact, proof, status,
                 proof_image, proof_image_name, proof_image_type, claimant_user_id)
            VALUES (?, ?, ?, ?, ?, ?, 'Pending Review', ?, ?, ?, ?)
            """,
            (
                report_id,
                report["item_name"],
                student["full_name"],
                student["student_id"],
                contact.strip(),
                explanation.strip(),
                proof_image,
                proof_image_name,
                proof_image_type,
                student["id"],
            ),
        )


def set_claim_status(claim_id, status):
    require_role("admin")
    if status not in {"Approved", "Rejected"}:
        raise ValueError("Invalid claim review status.")
    with database() as connection:
        claim = connection.execute(
            "SELECT report_id, status FROM claims WHERE id = ?", (claim_id,)
        ).fetchone()
        if not claim or claim["status"] not in {"Pending Review", "Pending"}:
            raise ValueError("This claim is no longer awaiting review.")
        if status == "Approved":
            report = connection.execute(
                "SELECT report_type, status FROM reports WHERE id = ?",
                (claim["report_id"],),
            ).fetchone()
            if not report or report["report_type"] != "Found" or report["status"] != "Open":
                raise ValueError("This item is no longer eligible to be claimed.")
        connection.execute("UPDATE claims SET status = ? WHERE id = ?", (status, claim_id))
        if status == "Approved":
            report_update = connection.execute(
                """
                UPDATE reports SET status = 'Claimed'
                WHERE id = ? AND report_type = 'Found' AND status = 'Open'
                """,
                (claim["report_id"],),
            )
            if report_update.rowcount != 1:
                raise ValueError("This item is no longer eligible to be claimed.")


def set_report_status(report_id, status):
    require_role("admin")
    with database() as connection:
        connection.execute("UPDATE reports SET status = ? WHERE id = ?", (status, report_id))


def delete_report(report_id):
    require_role("admin")
    with database() as connection:
        connection.execute("DELETE FROM reports WHERE id = ?", (report_id,))


def update_student_account(current_password, new_password=None):
    student = require_role("student")
    if new_password and len(new_password) < 10:
        raise ValueError("New password must be at least 10 characters long.")
    try:
        PASSWORD_HASHER.verify(student["password_hash"], current_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError) as error:
        raise ValueError("Current password is incorrect.") from error
    with database() as connection:
        try:
            connection.execute(
                """
                UPDATE users SET password_hash = ?
                WHERE id = ? AND role = 'student'
                """,
                (
                    PASSWORD_HASHER.hash(new_password) if new_password else student["password_hash"],
                    student["id"],
                ),
            )
            if new_password:
                token = st.session_state.get("auth_session_token", "")
                token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
                connection.execute(
                    """
                    UPDATE auth_sessions SET revoked_at = ?
                    WHERE user_id = ? AND token_hash != ? AND revoked_at IS NULL
                    """,
                    (int(time.time()), student["id"], token_hash),
                )
        except sqlite3.IntegrityError as error:
            raise ValueError("That email address is already associated with an account.") from error


def get_pending_students():
    require_role("admin")
    with database() as connection:
        return connection.execute(
            """
            SELECT id, full_name, student_id, department, year_section, email, created_at
            FROM users
            WHERE role = 'student' AND status = 'Pending Approval'
            ORDER BY created_at, id
            """
        ).fetchall()


def get_student_accounts():
    require_role("admin")
    with database() as connection:
        return connection.execute(
            """
            SELECT id, full_name, student_id, department, year_section, email, status, created_at
            FROM users WHERE role = 'student'
            ORDER BY created_at DESC, id DESC
            """
        ).fetchall()


def set_student_account_status(user_id, status):
    if status not in {"Active", "Rejected"}:
        raise ValueError("Invalid student account status.")
    admin = require_role("admin")
    with database() as connection:
        result = connection.execute(
            """
            UPDATE users
            SET status = ?, approved_by = ?, approved_at = CURRENT_TIMESTAMP
            WHERE id = ? AND role = 'student'
            """,
            (status, admin["id"], user_id),
        )
        if result.rowcount != 1:
            raise ValueError("Student account was not found.")


def render_background():
    if not BACKGROUND_PATH.is_file():
        st.error(f"Background image not found: {BACKGROUND_PATH.name}")
        return
    image_data = base64.b64encode(BACKGROUND_PATH.read_bytes()).decode("ascii")
    st.markdown(
        f"""
        <style>
        html, body, .stApp * {{
            font-family: Arial, sans-serif !important;
            font-weight: 700 !important;
        }}
        .stApp, .stApp * {{
            color: #FFFFFF !important;
        }}
        .stApp {{
            background:
                linear-gradient(rgba(10, 25, 45, 0.78), rgba(10, 25, 45, 0.78)),
                url("data:image/jpeg;base64,{image_data}") center / cover fixed;
        }}
        .stApp input,
        .stApp textarea,
        .stApp [data-baseweb="select"] > div,
        .stApp [data-baseweb="input"] > div {{
            background-color: #183456 !important;
            border-color: rgba(255, 255, 255, .3) !important;
        }}
        .stApp input::placeholder,
        .stApp textarea::placeholder {{
            color: rgba(255, 255, 255, .72) !important;
        }}
        .st-key-logout_button {{
            position: sticky;
            bottom: 0;
            z-index: 20;
            padding-top: .5rem;
            background: #102b4e;
        }}
        .st-key-logout_button button {{
            border: 1px solid rgba(255, 255, 255, .18);
        }}
        .st-key-logout_button button:hover {{
            color: #ffd0d0 !important;
            border-color: #d66b75;
        }}
        .st-key-floating_logout_button {{
            display: none;
        }}
        body:has(section[data-testid="stSidebar"][aria-expanded="false"])
        .st-key-floating_logout_button {{
            display: block;
            position: fixed;
            bottom: 1rem;
            left: .5rem;
            z-index: 1000;
        }}
        .st-key-floating_logout_button button {{
            width: 3rem;
            height: 3rem;
            border-radius: 50%;
            background: #142b4a;
            border: 1px solid #d66b75;
        }}
        .st-key-floating_logout_button button [data-testid="stMarkdownContainer"] {{
            display: none;
        }}
        [data-testid="stHeader"] {{ background: rgba(0, 0, 0, 0); }}
        [data-testid="stExpandSidebarButton"] {{
            display: inline-flex !important;
            align-items: center;
            gap: .35rem;
            padding: .3rem .55rem !important;
            border: 1px solid rgba(255, 255, 255, .35) !important;
            border-radius: .4rem !important;
            background: #102b4e !important;
            color: #FFFFFF !important;
        }}
        [data-testid="stExpandSidebarButton"]::after {{
            content: "MENU";
            color: #FFFFFF !important;
            font-family: Arial, sans-serif !important;
            font-size: .75rem;
            font-weight: 700 !important;
            letter-spacing: .04em;
        }}
        [data-testid="stExpandSidebarButton"] svg {{
            color: #FFFFFF !important;
            fill: #FFFFFF !important;
        }}
        [data-testid="stSidebar"] {{
            background: rgba(20, 43, 74, 0.96);
        }}
        [data-testid="stSidebar"] * {{ color: #FFFFFF !important; }}
        .st-key-developer_names [data-testid="stMarkdownContainer"] p {{
            font-size: 0.85rem !important;
        }}
        [data-testid="stMarkdownContainer"], [data-testid="stWidgetLabel"],
        .stTextInput input, .stTextArea textarea, .stSelectbox,
        .stDateInput input, .stFileUploader, button, label {{
            font-weight: 700 !important;
        }}
        [data-testid="stIconMaterial"] {{
            font-family: "Material Symbols Rounded" !important;
            font-weight: 400 !important;
            font-style: normal !important;
            font-feature-settings: "liga" !important;
            -webkit-font-feature-settings: "liga" !important;
        }}
        .main .block-container {{
            background: rgba(85, 91, 98, 0.96);
            border-radius: 12px;
            padding: 2rem;
            margin-top: 1.5rem;
            margin-bottom: 1.5rem;
        }}
        h1, h2, h3 {{ color: #FFFFFF !important; }}
        .st-key-home_headings [data-testid="stMarkdownContainer"] h1 {{
            color: #FFFFFF !important;
            font-size: 3.025rem !important;
        }}
        .st-key-home_headings [data-testid="stMarkdownContainer"] h2 {{
            color: #FFFFFF !important;
            font-size: 2.475rem !important;
        }}
        .st-key-admin_dashboard_title [data-testid="stMarkdownContainer"] h1 {{
            text-align: center;
        }}
        .st-key-admin_profile_panel {{
            box-sizing: border-box;
            min-height: calc(100vh - 7rem);
            padding: 1.25rem;
            background: rgba(20, 43, 74, 0.88);
            border: 1px solid rgba(255, 255, 255, 0.22);
            border-radius: 12px;
            display: flex;
            flex-direction: column;
        }}
        .st-key-admin_profile_panel h2,
        .st-key-admin_profile_panel h3,
        .st-key-admin_profile_panel p,
        .st-key-admin_profile_panel label {{
            color: #FFFFFF !important;
        }}
        .st-key-admin_profile_logout button {{
            width: 100%;
            border: 1px solid rgba(255, 255, 255, .2);
            background: #71323b;
        }}
        .st-key-admin_profile_logout {{
            margin-top: auto;
        }}
        .st-key-admin_profile_avatar [data-testid="stImage"] {{
            display: flex;
            justify-content: center;
        }}
        .st-key-admin_profile_avatar img {{
            width: 8rem;
            height: 8rem;
            object-fit: cover;
            border-radius: 50%;
            border: 3px solid rgba(255, 255, 255, .8);
        }}
        .st-key-admin_profile_default_avatar {{
            display: flex;
            width: 8rem;
            height: 8rem;
            margin: 0 auto;
            align-items: center;
            justify-content: center;
            border: 3px solid rgba(255, 255, 255, .8);
            border-radius: 50%;
            background: rgba(255, 255, 255, .2);
            font-size: 4rem;
        }}
        .st-key-admin_profile_username [data-testid="stMarkdownContainer"] {{
            text-align: center;
            color: #FFFFFF !important;
            font-size: 1.15rem;
        }}
        .st-key-admin_profile_photo_upload [data-testid="stWidgetLabel"],
        .st-key-admin_profile_photo_upload [data-testid="stFileUploaderDropzoneInstructions"] {{
            display: none !important;
        }}
        .st-key-admin_profile_photo_upload [data-testid="stFileUploaderDropzone"] {{
            min-height: 0;
            padding: 0;
            border: 0;
            background: transparent;
        }}
        .st-key-admin_profile_photo_upload [data-testid="stFileUploaderDropzone"] button,
        .st-key-edit_admin_username button,
        .st-key-change_admin_password button {{
            box-sizing: border-box;
            height: 2.75rem;
            min-height: 2.75rem;
            width: 100%;
            padding: 0 .75rem;
            display: flex;
            align-items: center;
            justify-content: center;
            gap: .45rem;
            border: 1px solid rgba(255, 255, 255, .3);
            border-radius: .5rem;
            background: rgba(31, 59, 91, .95);
            color: #FFFFFF !important;
            font-weight: 700 !important;
        }}
        .st-key-admin_profile_photo_upload [data-testid="stFileUploaderDropzone"] button:hover,
        .st-key-edit_admin_username button:hover,
        .st-key-change_admin_password button:hover {{
            border-color: rgba(255, 255, 255, .65);
            background: rgba(42, 75, 111, .98);
            color: #FFFFFF !important;
        }}
        .st-key-admin_profile_photo_upload [data-testid="stFileUploaderDropzone"] button {{
            position: relative;
        }}
        .st-key-admin_profile_photo_upload [data-testid="stFileUploaderDropzone"] button > * {{
            position: absolute;
            opacity: 0;
        }}
        .st-key-admin_profile_photo_upload [data-testid="stFileUploaderDropzone"] button::before {{
            content: "photo_camera";
            font-family: "Material Symbols Rounded";
            font-size: 1.15rem;
            font-weight: 400;
            line-height: 1;
            color: #FFFFFF;
        }}
        .st-key-admin_profile_photo_upload [data-testid="stFileUploaderDropzone"] button::after {{
            content: "Change Profile Photo";
            font-family: Arial, sans-serif;
            font-size: .875rem;
            font-weight: 700;
            line-height: 1;
            color: #FFFFFF;
        }}
        .st-key-edit_admin_username button [data-testid="stIconMaterial"],
        .st-key-change_admin_password button [data-testid="stIconMaterial"] {{
            color: #FFFFFF !important;
        }}
        .st-key-change_password_toggle_closed .st-key-change_admin_password button::after {{
            content: "expand_more";
            position: absolute;
            right: .65rem;
            font-family: "Material Symbols Rounded";
            font-size: 1.15rem;
            font-weight: 400;
            color: #FFFFFF;
        }}
        .st-key-change_password_toggle_open .st-key-change_admin_password button::after {{
            content: "expand_less";
            position: absolute;
            right: .65rem;
            font-family: "Material Symbols Rounded";
            font-size: 1.15rem;
            font-weight: 400;
            color: #FFFFFF;
        }}
        .st-key-home_stats [data-testid="stHorizontalBlock"] {{
            align-items: stretch;
            gap: 1rem;
        }}
        .st-key-home_stats [data-testid="column"] {{
            min-width: 0;
        }}
        .st-key-lost_report_card, .st-key-found_report_card {{
            box-sizing: border-box;
            height: 100%;
            padding: 1rem 1.25rem;
            background: rgba(20, 43, 74, 0.82);
            border: 1px solid rgba(255, 255, 255, 0.24);
            border-radius: 12px;
            color: #FFFFFF;
        }}
        .st-key-lost_report_card [data-testid="stMetricLabel"],
        .st-key-found_report_card [data-testid="stMetricLabel"] {{
            color: #FFFFFF !important;
        }}
        .st-key-lost_report_card [data-testid="stMetricValue"],
        .st-key-found_report_card [data-testid="stMetricValue"] {{
            color: #FFFFFF !important;
            font-size: 2.25rem !important;
            font-weight: 700 !important;
        }}
        .st-key-home_content, .st-key-responsive_page {{
            box-sizing: border-box;
            width: min(64rem, calc(100vw - 22.75rem));
            min-width: 0;
            max-width: 100%;
            --responsive-base-width: min(64rem, calc(100vw - 22.75rem));
            margin-left: calc((100cqi - var(--responsive-base-width)) / 2);
            margin-right: 0;
            transform: scale(1);
            transform-origin: top center;
            transition: transform 300ms ease;
        }}
        .st-key-home_headings [data-testid="stMarkdownContainer"] h1 {{
            max-width: 100%;
            margin-left: auto;
            margin-right: auto;
            text-align: center;
            white-space: normal;
            overflow-wrap: break-word;
        }}
        .st-key-home_content [data-testid="stMarkdownContainer"] p,
        .st-key-home_content [data-testid="stMarkdownContainer"] ul,
        .st-key-responsive_page [data-testid="stMarkdownContainer"] p,
        .st-key-responsive_page [data-testid="stMarkdownContainer"] ul {{
            max-width: 100%;
            overflow-wrap: break-word;
        }}
        @media (max-width: 768px) {{
            .st-key-home_content, .st-key-responsive_page {{
                width: 100%;
                margin-left: auto;
                margin-right: auto;
            }}
            .st-key-admin_profile_panel {{
                min-height: auto;
            }}
        }}
        @media (max-width: 640px) {{
            .st-key-home_stats [data-testid="stHorizontalBlock"] {{
                flex-wrap: wrap;
            }}
            .st-key-home_stats [data-testid="column"] {{
                flex: 1 1 100% !important;
                min-width: 100% !important;
            }}
        }}
        @media (min-width: 769px) {{
            [data-testid="stMainBlockContainer"]:has(.st-key-home_content),
            [data-testid="stMainBlockContainer"]:has(.st-key-responsive_page) {{
                container: home-available-width / inline-size;
            }}
            .stAppViewContainer:has([data-testid="stSidebar"][data-collapsed="false"])
            [data-testid="stMainBlockContainer"]:has(.st-key-home_content),
            .stAppViewContainer:has([data-testid="stSidebar"][data-collapsed="false"])
            [data-testid="stMainBlockContainer"]:has(.st-key-responsive_page) {{
                overflow-x: clip;
            }}
            .stAppViewContainer:has([data-testid="stSidebar"][data-collapsed="false"])
            .st-key-home_content,
            .stAppViewContainer:has([data-testid="stSidebar"][data-collapsed="false"])
            .st-key-responsive_page {{
                max-width: none;
                transform: scale(min(1, calc(100cqi / var(--responsive-base-width))));
            }}
        }}
        div.stButton > button, div.stFormSubmitButton > button {{
            background: #142B4A;
            color: #FFFFFF;
            border: 0;
            font-weight: 700;
        }}
        body:has(.st-key-admin_profile_panel)
        [data-testid="stSidebar"][aria-expanded="true"] {{
            box-sizing: border-box;
            flex: 0 0 270px !important;
            width: 270px !important;
            min-width: 270px !important;
            max-width: 270px !important;
            height: 100vh !important;
            min-height: 100vh !important;
            max-height: 100vh !important;
            overflow-x: hidden !important;
            overflow-y: auto !important;
            overscroll-behavior-y: contain;
        }}
        body:has(.st-key-admin_profile_panel)
        [data-testid="stSidebar"][aria-expanded="true"] > div {{
            box-sizing: border-box;
            width: 270px !important;
            min-width: 270px !important;
            max-width: 270px !important;
            min-height: 100vh !important;
            height: auto !important;
            max-height: none !important;
            overflow: visible !important;
        }}
        body:has(.st-key-admin_profile_panel) [data-testid="stSidebarContent"] {{
            box-sizing: border-box;
            height: 100vh !important;
            min-height: 100vh !important;
            max-height: 100vh !important;
            overflow-x: hidden !important;
            overflow-y: auto !important;
            overscroll-behavior-y: contain;
        }}
        body:has(.st-key-admin_profile_panel) [data-testid="stSidebarUserContent"] {{
            box-sizing: border-box;
            min-height: calc(100vh + .25rem) !important;
            height: auto !important;
            max-height: none !important;
            margin-top: 0 !important;
            padding-top: 0 !important;
            overflow: visible !important;
        }}
        body:has(.st-key-admin_profile_panel) [data-testid="stSidebarUserContent"] h1 {{
            margin-top: 0 !important;
            margin-bottom: .4rem !important;
        }}
        body:has(.st-key-admin_profile_panel) [data-testid="stMain"] {{
            height: 100vh;
            max-height: 100vh;
            overflow-y: auto;
        }}
        body:has(.st-key-admin_profile_panel) [data-testid="stMainBlockContainer"] {{
            min-width: 0;
        }}
        body:has(.st-key-admin_profile_panel) .st-key-admin_profile_panel {{
            min-height: calc(100vh - 5rem);
            height: auto;
            box-sizing: border-box;
            flex: 0 0 auto;
            margin-top: 0 !important;
            overflow: visible !important;
        }}
        body:has(.st-key-admin_profile_panel) .st-key-admin_profile_avatar [data-testid="stImage"] {{
            width: 100%;
            justify-content: center;
        }}
        body:has(.st-key-admin_profile_panel) .st-key-admin_profile_avatar {{
            width: 100% !important;
            display: flex !important;
            justify-content: center !important;
            align-items: center !important;
            text-align: center !important;
            margin: 0 !important;
            padding: 0 !important;
            position: static !important;
        }}
        body:has(.st-key-admin_profile_panel) .st-key-admin_profile_avatar [data-testid="stImage"] {{
            width: 100% !important;
            display: flex !important;
            justify-content: center !important;
            align-items: center !important;
            text-align: center !important;
            margin: 0 auto !important;
            padding: 0 !important;
        }}
        body:has(.st-key-admin_profile_panel) .st-key-admin_profile_avatar [data-testid="stImage"] img {{
            display: block !important;
            width: 8rem !important;
            height: 8rem !important;
            margin: 0 auto !important;
            padding: 0 !important;
            position: static !important;
            border-radius: 50% !important;
            object-fit: cover !important;
        }}
        body:has(.st-key-admin_profile_panel) .st-key-admin_profile_username {{
            width: 100%;
            text-align: center;
        }}
        body:has(.st-key-admin_profile_panel) .st-key-admin_profile_photo_upload [data-testid="stFileUploaderDropzone"] button,
        body:has(.st-key-admin_profile_panel) .st-key-edit_admin_username button,
        body:has(.st-key-admin_profile_panel) .st-key-change_admin_password button,
        body:has(.st-key-admin_profile_panel) .st-key-admin_profile_logout button {{
            box-sizing: border-box !important;
            width: 100% !important;
            height: 2.75rem !important;
            min-height: 2.75rem !important;
            max-height: 2.75rem !important;
            border: 1px solid rgba(255, 255, 255, .3) !important;
            border-radius: .5rem !important;
            font-family: Arial, sans-serif !important;
            font-weight: 700 !important;
        }}
        body:has(.st-key-admin_profile_panel) .st-key-admin_profile_logout,
        body:has(.st-key-admin_profile_panel) .st-key-admin_profile_logout [data-testid="stButton"],
        body:has(.st-key-admin_profile_panel) .st-key-admin_profile_logout [data-testid="stButton"] > div {{
            box-sizing: border-box;
            width: 100% !important;
        }}
        body:has(.st-key-admin_profile_panel) .st-key-admin_profile_photo_upload [data-testid="stFileUploaderDropzone"] button,
        body:has(.st-key-admin_profile_panel) .st-key-edit_admin_username button,
        body:has(.st-key-admin_profile_panel) .st-key-change_admin_password button {{
            background: rgba(31, 59, 91, .95) !important;
            color: #FFFFFF !important;
        }}
        body:has(.st-key-admin_profile_panel) .st-key-admin_profile_logout button {{
            background: #71323b !important;
            color: #FFFFFF !important;
        }}
        body:has(.st-key-admin_profile_panel) .st-key-edit_admin_username button,
        body:has(.st-key-admin_profile_panel) .st-key-change_admin_password button {{
            position: relative;
            display: flex;
            justify-content: center;
            align-items: center;
        }}
        body:has(.st-key-admin_profile_panel) .st-key-edit_admin_username button [data-testid="stIconMaterial"],
        body:has(.st-key-admin_profile_panel) .st-key-change_admin_password button [data-testid="stIconMaterial"],
        body:has(.st-key-admin_profile_panel) .st-key-admin_profile_logout button [data-testid="stIconMaterial"] {{
            position: absolute;
            left: .75rem;
            color: #FFFFFF !important;
        }}
        body:has(.st-key-admin_profile_panel) .st-key-edit_admin_username button [data-testid="stMarkdownContainer"],
        body:has(.st-key-admin_profile_panel) .st-key-change_admin_password button [data-testid="stMarkdownContainer"],
        body:has(.st-key-admin_profile_panel) .st-key-admin_profile_logout button [data-testid="stMarkdownContainer"] {{
            width: 100%;
            text-align: center;
        }}
        body:has(.st-key-admin_profile_panel) .st-key-admin_profile_photo_upload [data-testid="stFileUploaderDropzone"] button::before {{
            content: "photo_camera";
            font-family: "Material Symbols Rounded";
            font-size: 1.15rem;
            font-weight: 400;
            line-height: 1;
            color: #FFFFFF;
        }}
        body:has(.st-key-admin_profile_panel) .st-key-admin_profile_photo_upload [data-testid="stFileUploaderDropzone"] button::after {{
            content: "Change Profile Photo";
            font-family: Arial, sans-serif;
            font-size: .875rem;
            font-weight: 700;
            line-height: 1;
            color: #FFFFFF;
        }}
        .st-key-edit_admin_username button,
        .st-key-change_admin_password button {{
            height: 2.75rem !important;
            min-height: 2.75rem !important;
            width: 100% !important;
            border: 1px solid rgba(255, 255, 255, .3) !important;
            border-radius: .5rem !important;
            background: rgba(31, 59, 91, .95) !important;
            color: #FFFFFF !important;
        }}
        .st-key-edit_admin_username button:hover,
        .st-key-change_admin_password button:hover {{
            border-color: rgba(255, 255, 255, .65) !important;
            background: rgba(42, 75, 111, .98) !important;
        }}
        @media (max-width: 640px) {{
            .main .block-container {{
                margin: .5rem .25rem;
                padding: .85rem;
                border-radius: .6rem;
            }}
            .st-key-home_content,
            .st-key-responsive_page {{
                width: 100%;
                min-width: 0;
                margin-left: auto;
                margin-right: auto;
                transform: none;
            }}
            .st-key-home_headings [data-testid="stMarkdownContainer"] h1 {{
                font-size: 1.8rem !important;
                line-height: 1.2 !important;
            }}
            .st-key-home_headings [data-testid="stMarkdownContainer"] h2 {{
                font-size: 1.4rem !important;
                line-height: 1.25 !important;
            }}
            .st-key-admin_dashboard_title [data-testid="stMarkdownContainer"] h1 {{
                font-size: 1.8rem !important;
                line-height: 1.2 !important;
            }}
            .st-key-responsive_page [data-testid="stMarkdownContainer"] h1 {{
                font-size: 1.55rem !important;
                line-height: 1.25 !important;
            }}
            .st-key-responsive_page [data-testid="stMarkdownContainer"] h2 {{
                font-size: 1.25rem !important;
                line-height: 1.3 !important;
            }}
            .stApp [data-testid="stHorizontalBlock"] {{
                flex-wrap: wrap;
                gap: .75rem;
            }}
            .stApp [data-testid="stHorizontalBlock"] > [data-testid="column"] {{
                flex: 1 1 100% !important;
                width: 100% !important;
                min-width: 100% !important;
            }}
            .stApp input,
            .stApp textarea,
            .stApp select {{
                font-size: 16px !important;
            }}
            .stApp button,
            .stApp [data-testid="stFileUploaderDropzone"] {{
                max-width: 100%;
            }}
            .stApp div.stButton > button,
            .stApp div.stFormSubmitButton > button {{
                min-height: 2.75rem;
                white-space: normal;
            }}
            .stApp [data-testid="stDataFrame"],
            .stApp [data-testid="stTable"] {{
                max-width: 100%;
                overflow-x: auto;
            }}
            .main .block-container [data-testid="stForm"],
            .main .block-container [data-testid="stExpander"],
            .main .block-container [data-testid="stExpanderDetails"],
            .main .block-container [data-testid="stFileUploaderDropzone"] {{
                background: #142B4A !important;
                background-color: #142B4A !important;
                border-color: rgba(255, 255, 255, .24) !important;
                border-radius: .6rem;
            }}
            [class*="st-key-item_report_card_"],
            [class*="st-key-claim_request_item_"],
            [class*="st-key-student_approval_card_"],
            .st-key-student_accounts_expander,
            [class*="st-key-admin_report_expander_"],
            [class*="st-key-admin_claim_expander_"],
            [class*="st-key-claim_form_"] {{
                background: #142B4A !important;
                background-color: #142B4A !important;
                border: 1px solid rgba(255, 255, 255, .24) !important;
                border-radius: .6rem !important;
            }}
            [class*="st-key-item_report_card_"] .stVerticalBlock,
            [class*="st-key-claim_request_item_"] .stVerticalBlock,
            [class*="st-key-student_approval_card_"] .stVerticalBlock,
            [class*="st-key-claim_form_"] [data-testid="stForm"] {{
                background: #142B4A !important;
                background-color: #142B4A !important;
                border-color: rgba(255, 255, 255, .24) !important;
                border-radius: .6rem !important;
            }}
            .st-key-student_accounts_expander .stExpander,
            [class*="st-key-admin_report_expander_"] .stExpander,
            [class*="st-key-admin_claim_expander_"] .stExpander,
            .st-key-student_accounts_expander .stExpander > div,
            [class*="st-key-admin_report_expander_"] .stExpander > div,
            [class*="st-key-admin_claim_expander_"] .stExpander > div,
            .st-key-student_accounts_expander .stExpander [role="button"],
            [class*="st-key-admin_report_expander_"] .stExpander [role="button"],
            [class*="st-key-admin_claim_expander_"] .stExpander [role="button"] {{
                background: #142B4A !important;
                background-color: #142B4A !important;
                border-color: rgba(255, 255, 255, .24) !important;
                border-radius: .6rem !important;
            }}
            .st-key-student_accounts_expander [data-testid="stExpander"],
            [class*="st-key-admin_report_expander_"] [data-testid="stExpander"],
            [class*="st-key-admin_claim_expander_"] [data-testid="stExpander"],
            [class*="st-key-admin_report_expander_"] [data-testid="stExpanderDetails"],
            [class*="st-key-admin_claim_expander_"] [data-testid="stExpanderDetails"] {{
                background: #142B4A !important;
                background-color: #142B4A !important;
                border-color: rgba(255, 255, 255, .24) !important;
            }}
            button[aria-label="Show password"],
            button[aria-label="Hide password"] {{
                background: #142B4A !important;
                border-color: rgba(255, 255, 255, .24) !important;
                color: #FFFFFF !important;
            }}
            button[aria-label="Show password"] svg,
            button[aria-label="Hide password"] svg {{
                fill: #FFFFFF !important;
                color: #FFFFFF !important;
            }}
            .st-key-logout_button button,
            .st-key-admin_profile_logout button,
            .st-key-admin_profile_logout_button button,
            .st-key-floating_logout_button button {{
                background: #142B4A !important;
                border-color: rgba(255, 255, 255, .24) !important;
                color: #FFFFFF !important;
            }}
            .st-key-home_stats [data-testid="stHorizontalBlock"] {{
                flex-wrap: wrap;
            }}
            .st-key-home_stats [data-testid="column"] {{
                flex: 1 1 100% !important;
                min-width: 100% !important;
            }}
            .st-key-floating_logout_button {{
                bottom: .5rem;
                left: .5rem;
            }}
            .st-key-admin_activity_headers {{
                display: none;
            }}
            [class*="st-key-admin_activity_row_"] {{
                margin-bottom: .75rem;
                padding: .6rem;
                border: 1px solid rgba(255, 255, 255, .24);
                border-radius: .6rem;
                background: #142B4A;
            }}
            [class*="st-key-admin_activity_row_"] [data-testid="stHorizontalBlock"] {{
                gap: .35rem;
            }}
            [class*="st-key-admin_activity_row_"] [data-testid="column"] {{
                flex: 1 1 100% !important;
                width: 100% !important;
                min-width: 100% !important;
            }}
            [class*="st-key-admin_activity_row_"] [data-testid="column"]::before {{
                display: block;
                margin-bottom: .1rem;
                color: rgba(255, 255, 255, .72);
                font-size: .68rem;
                font-weight: 700;
                letter-spacing: .04em;
            }}
            [class*="st-key-admin_activity_row_"] [data-testid="column"]:nth-child(1)::before {{
                content: "ADMINISTRATOR";
            }}
            [class*="st-key-admin_activity_row_"] [data-testid="column"]:nth-child(2)::before {{
                content: "USERNAME";
            }}
            [class*="st-key-admin_activity_row_"] [data-testid="column"]:nth-child(3)::before {{
                content: "STATUS";
            }}
            [class*="st-key-admin_activity_row_"] [data-testid="column"]:nth-child(4)::before {{
                content: "LAST ACTIVE";
            }}
            [class*="st-key-admin_activity_row_"] [data-testid="column"]:nth-child(5)::before {{
                content: "ACTION";
            }}
            body:has(.st-key-admin_profile_panel)
            [data-testid="stSidebar"][aria-expanded="true"] {{
                width: min(85vw, 300px) !important;
                min-width: min(85vw, 300px) !important;
                max-width: min(85vw, 300px) !important;
            }}
            body:has(.st-key-admin_profile_panel)
            [data-testid="stSidebar"][aria-expanded="true"] > div {{
                width: min(85vw, 300px) !important;
                min-width: min(85vw, 300px) !important;
                max-width: min(85vw, 300px) !important;
            }}
            body:has(.st-key-admin_profile_panel) [data-testid="stMain"] {{
                height: 100dvh;
                max-height: 100dvh;
            }}
            body:has(.st-key-admin_profile_panel) .st-key-admin_profile_panel {{
                min-height: 0;
                padding: .75rem;
            }}
            body:has(.st-key-admin_profile_panel) .st-key-admin_profile_avatar img,
            body:has(.st-key-admin_profile_panel) .st-key-admin_profile_default_avatar {{
                width: 6rem !important;
                height: 6rem !important;
            }}
        }}
        @media (max-width: 1024px), (pointer: coarse) {{
            :root {{
                --background-color: #142B4A;
                --secondary-background-color: #142B4A;
            }}
            .stApp {{
                --background-color: #142B4A;
                --secondary-background-color: #142B4A;
            }}
            .stApp button,
            .stApp input,
            .stApp textarea,
            .stApp select,
            .stApp [data-baseweb="input"] > div,
            .stApp [data-baseweb="select"] > div,
            .stApp [data-testid="stForm"],
            .stApp [data-testid="stExpander"],
            .stApp [data-testid="stExpanderDetails"],
            .stApp [data-testid="stFileUploaderDropzone"],
            .stApp [data-testid="stDataFrame"],
            .stApp [data-testid="stTable"],
            .stApp [data-testid="stAlert"],
            .stApp [role="tab"],
            [class*="st-key-item_report_card_"],
            [class*="st-key-claim_request_item_"],
            [class*="st-key-student_approval_card_"],
            .st-key-student_accounts_expander,
            [class*="st-key-admin_report_expander_"],
            [class*="st-key-admin_claim_expander_"],
            [class*="st-key-claim_form_"],
            .st-key-logout_button,
            .st-key-admin_profile_logout,
            .st-key-admin_profile_logout_button,
            .st-key-floating_logout_button {{
                background: #142B4A !important;
                background-color: #142B4A !important;
                border-color: rgba(255, 255, 255, .3) !important;
                color: #FFFFFF !important;
            }}
            .stApp [data-testid="stForm"] *,
            .stApp [data-testid="stExpander"] *,
            .stApp [data-testid="stExpanderDetails"] *,
            .stApp [data-testid="stFileUploaderDropzone"] *,
            .stApp [data-testid="stDataFrame"] *,
            .stApp [data-testid="stTable"] *,
            .stApp [data-testid="stAlert"] * {{
                background-color: #142B4A !important;
            }}
            [class*="st-key-item_report_card_"] *,
            [class*="st-key-claim_request_item_"] *,
            [class*="st-key-student_approval_card_"] *,
            .st-key-student_accounts_expander *,
            [class*="st-key-admin_report_expander_"] *,
            [class*="st-key-admin_claim_expander_"] *,
            [class*="st-key-claim_form_"] * {{
                background-color: #142B4A !important;
            }}
            .stApp button[aria-label="Show password"],
            .stApp button[aria-label="Hide password"] {{
                background: #142B4A !important;
                background-color: #142B4A !important;
                color: #FFFFFF !important;
            }}
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_auth_page():
    # Student registrations stay pending until an administrator approves them.
    st.markdown(
        """
        <style>
        .st-key-auth_page {
            max-width: 46rem;
            margin: 4vh auto 0;
            padding: clamp(1.25rem, 4vw, 2.5rem);
            background: rgba(7, 24, 48, 0.96);
            border: 1px solid rgba(255, 255, 255, 0.22);
            border-radius: 16px;
        }
        .st-key-auth_page h1, .st-key-auth_page h2,
        .st-key-auth_page p, .st-key-auth_page label {
            color: #FFFFFF !important;
        }
        .st-key-student_login_box,
        .st-key-create_student_box,
        .st-key-administrator_login_box {
            margin-top: 0.75rem;
            padding: clamp(1rem, 3vw, 1.5rem);
            background: #091B33;
            border: 1px solid rgba(255, 255, 255, 0.28);
            border-radius: 14px;
            box-shadow: 0 10px 24px rgba(4, 18, 38, 0.24);
        }
        .st-key-student_login_box [data-testid="stForm"],
        .st-key-create_student_box [data-testid="stForm"],
        .st-key-administrator_login_box [data-testid="stForm"] {
            background: #091B33;
            border: 0;
            padding: 0;
        }
        .st-key-auth_page [role="tab"] {
            background: #091B33;
            color: #FFFFFF;
        }
        @media (max-width: 640px) {
            .st-key-auth_page { margin: 1rem auto 0; }
        }
        </style>
        """,
        unsafe_allow_html=True,
    )
    with st.container(key="auth_page"):
        st.title("Welcome to FINDIT")
        st.write("Sign in or create an account to report, find, and claim campus belongings.")
        student_login_tab, signup_tab, admin_login_tab = st.tabs(
            ["Student Login", "Create Student Account", "Administrator Login"]
        )

        with student_login_tab:
            with st.container(key="student_login_box"):
                with st.form("student_login_form"):
                    student_id = st.text_input("Student ID Number", key="student_login_id")
                    password = st.text_input("Password", type="password", key="student_login_password")
                    submitted = st.form_submit_button("STUDENT LOGIN")
                if submitted:
                    status, user = authenticate_user(student_id, password, "student")
                    if status == "authenticated":
                        create_session(user["id"])
                        st.session_state.pop("main_navigation", None)
                        st.rerun()
                    if status == "Pending Approval":
                        st.info("Your registration is awaiting administrator approval.")
                    elif status == "Rejected":
                        st.error("This registration was not approved. Contact an administrator for help.")
                    else:
                        st.error("Student ID Number or password is incorrect.")

        with signup_tab:
            with st.container(key="create_student_box"):
                with st.form("student_signup_form"):
                    full_name = st.text_input("Full Name")
                    student_id = st.text_input("Student ID Number")
                    department = st.text_input("Department / Course")
                    year_section = st.text_input("Year and Section")
                    email = st.text_input("Email Address (Optional)")
                    password = st.text_input("Password", type="password", key="student_signup_password")
                    confirm_password = st.text_input(
                        "Confirm Password", type="password", key="student_signup_confirm"
                    )
                    submitted = st.form_submit_button("CREATE STUDENT ACCOUNT")
                if submitted:
                    if password != confirm_password:
                        st.error("Password and confirmation password do not match.")
                    else:
                        try:
                            register_student(
                                full_name,
                                student_id,
                                department,
                                year_section,
                                email,
                                password,
                            )
                        except ValueError as error:
                            st.error(str(error))
                        else:
                            st.success(
                                "Registration submitted. Your account is Pending Approval "
                                "and you can log in after an administrator approves it."
                            )

        with admin_login_tab:
            with st.container(key="administrator_login_box"):
                st.write("Use your authorized administrator username or email.")
                if not (config_value("bootstrap_admin_username") and config_value("bootstrap_admin_password")):
                    st.info(
                        "The initial administrator must first be provisioned through private "
                        "Streamlit secrets or environment variables."
                    )
                with st.form("admin_login_form"):
                    identifier = st.text_input("Administrator Username or Email")
                    password = st.text_input("Password", type="password", key="admin_login_password")
                    submitted = st.form_submit_button("ADMINISTRATOR LOGIN")
                if submitted:
                    status, user = authenticate_user(identifier, password, "admin")
                    if status == "authenticated":
                        create_session(user["id"])
                        st.session_state["clear_admin_login_password"] = True
                        st.session_state.pop("main_navigation", None)
                        st.rerun()
                    st.error("Administrator username/email or password is incorrect.")


def render_student_activity():
    require_role("student")
    st.subheader("My Reports")
    reports = get_student_reports()
    if reports:
        for report in reports:
            render_report_card(report)
    else:
        st.info("You have not submitted any item reports yet.")

    st.subheader("My Claim History")
    claims = get_student_claims()
    if not claims:
        st.info("You have not submitted any claims yet.")
    for claim in claims:
        with st.container(border=True):
            st.markdown(f"### {claim['item_name']} · {claim['status']}")
            st.write(f"**Report type:** {claim['report_type'] or 'Unavailable'}")
            st.write(f"**Submitted:** {claim['created_at']}")
            st.write(f"**Contact:** {claim['contact']}")
            st.write(f"**Ownership explanation:** {claim['proof']}")


def render_student_account():
    student = require_role("student")
    st.write(f"**Full Name:** {student['full_name']}")
    st.write(f"**Student ID Number:** {student['student_id']}")
    st.write(f"**Department / Course:** {student['department']}")
    st.write(f"**Year and Section:** {student['year_section']}")
    with st.form("update_student_account_form"):
        current_password = st.text_input("Current Password", type="password")
        new_password = st.text_input("New Password (leave blank to keep current)", type="password")
        submitted = st.form_submit_button("UPDATE ACCOUNT")
    if submitted:
        try:
            update_student_account(current_password, new_password or None)
        except ValueError as error:
            st.error(str(error))
        else:
            st.success("Account details updated.")
            st.rerun()


def render_report_form(report_type):
    require_role("student")
    direction = "Lost" if report_type == "Lost" else "Found"
    is_lost_report = report_type == "Lost"
    if is_lost_report:
        st.write(
            "Please provide accurate and complete details about your lost item so we can "
            "help you locate and recover it. Select the appropriate category, describe "
            "the item's appearance and unique features, and indicate where and when you "
            "last remember having it. Every detail matters and can help us reunite you "
            "with your belongings. Don't worry, FINDIT is here to help!"
        )
    else:
        st.write(
            "Please provide accurate and complete details about the found item so we can "
            "help return it to its rightful owner. Select the appropriate category, "
            "describe the item's appearance and unique features, and indicate where and "
            "when you found it. Every detail matters and can help us reunite the item "
            "with its owner. Don't worry, FINDIT is here to help!"
        )

    with st.form(f"{report_type.lower()}_report_form"):
        if is_lost_report:
            category = st.selectbox("Category", CATEGORIES)
            item_name = category
            description = st.text_area("Item Description")
        else:
            item_name = st.text_input("Item Name")
            description = st.text_area("Item Description")
            category = st.selectbox("Category", CATEGORIES)
        item_date = st.date_input(f"Date {direction}", value=date.today(), max_value=date.today())
        location = st.text_input(f"Location {direction}")
        contact = st.text_input("Contact Information")
        image_label = "Upload a Picture (Optional)" if is_lost_report else "Browse files"
        image_file = st.file_uploader(image_label, type=["png", "jpg", "jpeg"])
        submitted = st.form_submit_button("SUBMIT REPORT")

    if submitted:
        required_fields = [description.strip(), location.strip(), contact.strip()]
        if not is_lost_report:
            required_fields.append(item_name.strip())
        if not all(required_fields):
            st.error("Please complete all required fields.")
            return
        image_data = image_file.getvalue() if image_file else None
        if image_data and len(image_data) > 5 * 1024 * 1024:
            st.error("The image must be 5 MB or smaller.")
            return
        save_report(report_type, item_name, description, category, item_date, location, contact, image_data)
        st.success(f"{direction} item report submitted successfully.")


def render_report_card(report, show_contact=False, display_status=None, date_reported=False):
    with st.container(border=True, key=f"item_report_card_{report['id']}"):
        left, right = st.columns([3, 1])
        with left:
            st.markdown(f"### {report['item_name']} · {report['report_type']}")
            st.write(report["description"])
            st.write(f"**Category:** {report['category']}")
            report_date = report["created_at"][:10] if date_reported else report["report_date"]
            date_label = "Date Reported" if date_reported else "Date"
            st.write(f"**{date_label}:** {report_date}")
            location_label = "Location Found" if report["report_type"] == "Found" else "Location Lost"
            st.write(f"**{location_label}:** {report['location']}")
            st.write(f"**Status:** {display_status or report['status']}")
            if show_contact:
                st.write(f"**Contact:** {report['contact']}")
        with right:
            if report["image"]:
                st.image(report["image"], use_container_width=True)


def render_browse_claim_page():
    require_role("student")
    st.subheader("Browse Reported Items")
    search_column, category_column, status_column = st.columns([2, 1, 1])
    search = search_column.text_input("Search by item, description, or location")
    category = category_column.selectbox("Filter by category", ["All categories", *CATEGORIES])
    status_filter = status_column.selectbox(
        "Filter by status",
        ["All statuses", "Lost", "Found", "Pending Claim", "Claimed"],
    )
    reports = get_browse_reports()
    filtered_reports = [
        report
        for report in reports
        if (category == "All categories" or report["category"] == category)
        and (status_filter == "All statuses" or report["display_status"] == status_filter)
        and (
            not search.strip()
            or search.casefold()
            in " ".join(
                [report["item_name"], report["description"], report["location"], report["category"]]
            ).casefold()
        )
    ]
    if not filtered_reports:
        st.info("No items match your search and filters.")

    for report in filtered_reports:
        with st.container(key=f"browse_item_{report['id']}"):
            render_report_card(
                report,
                display_status=report["display_status"],
                date_reported=True,
            )
            if report["claim_eligible"]:
                if st.button("CLAIM THIS ITEM", key=f"claim_item_{report['id']}"):
                    st.session_state["selected_claim_report_id"] = report["id"]
                    st.rerun()

    selected_report_id = st.session_state.get("selected_claim_report_id")
    if selected_report_id is None:
        return
    selected_report = next(
        (report for report in reports if report["id"] == selected_report_id),
        None,
    )
    if not selected_report or not selected_report["claim_eligible"]:
        st.session_state["selected_claim_report_id"] = None
        st.warning("This item is no longer eligible for claims.")
        return

    st.subheader("Claim This Item")
    with st.container(
        border=True,
        key=f"claim_request_item_{selected_report_id}",
    ):
        image_column, details_column = st.columns([1, 3])
        with image_column:
            if selected_report["image"]:
                st.image(selected_report["image"], use_container_width=True)
        with details_column:
            st.markdown(f"### {selected_report['item_name']}")
            st.write(selected_report["description"])
            st.write(f"**Category:** {selected_report['category']}")
            st.write(f"**Location Found:** {selected_report['location']}")

    with st.form(f"claim_form_{selected_report_id}"):
        student = require_role("student")
        st.text_input("Full Name", value=student["full_name"], disabled=True)
        contact = st.text_input("Contact Information")
        explanation = st.text_area("Why does this item belong to you?")
        proof_file = st.file_uploader(
            "Proof of Ownership (Optional)",
            type=["png", "jpg", "jpeg", "pdf"],
            key=f"claim_proof_{selected_report_id}",
        )
        submit_claim = st.form_submit_button("SUBMIT CLAIM")

    cancel_claim = st.button("CANCEL CLAIM", key=f"cancel_claim_{selected_report_id}")
    if cancel_claim:
        st.session_state["selected_claim_report_id"] = None
        st.rerun()
    if not submit_claim:
        return
    if not all([full_name.strip(), contact.strip(), explanation.strip()]):
        st.error("Please provide your name, contact information, and ownership explanation.")
        return

    proof_data = proof_file.getvalue() if proof_file else None
    if proof_data and len(proof_data) > 5 * 1024 * 1024:
        st.error("The proof file must be 5 MB or smaller.")
        return
    try:
        save_claim(
            selected_report_id,
            student["full_name"],
            contact,
            explanation,
            proof_data,
            proof_file.name if proof_file else None,
            proof_file.type if proof_file else None,
        )
    except ValueError as error:
        st.error(str(error))
        return
    st.session_state["selected_claim_report_id"] = None
    st.success("Your claim has been submitted successfully and is pending review.")


@st.dialog("Confirm administrator deletion")
def confirm_delete_admin_account(user_id, display_name, username):
    administrator = current_user()
    if not administrator or administrator["role"] != "admin":
        st.error("Your administrator session is no longer authorized.")
        st.stop()

    st.write("Administrator:", display_name or "Name not set")
    st.write("Username:", username)
    st.warning("Are you sure you want to permanently delete this administrator account?")
    cancel, confirm = st.columns(2)
    if cancel.button("Cancel", key=f"cancel_delete_admin_{user_id}"):
        st.session_state.pop("confirming_admin_delete_id", None)
        st.rerun()
    if confirm.button(
        "Confirm Delete",
        key=f"confirm_delete_admin_{user_id}",
        type="primary",
    ):
        try:
            delete_admin_account(user_id)
        except ValueError as error:
            st.error(str(error))
        else:
            st.session_state.pop("confirming_admin_delete_id", None)
            st.session_state.pop("editing_admin_display_name_id", None)
            st.session_state.pop("admin_display_name_error", None)
            st.rerun()


@st.fragment(run_every="15s")
def render_admin_activity():
    admin = current_user()
    if not admin or admin["role"] != "admin":
        if st.session_state.get("auth_session_token"):
            logout()
        st.rerun(scope="app")
    record_admin_heartbeat()
    st.subheader("ADMINISTRATOR ACTIVITY")
    st.markdown(
        """
        <style>
        .st-key-admin_delete_action button {
            background: #B4232F !important;
            border: 1px solid #8F1721 !important;
            color: #FFFFFF !important;
        }
        .st-key-admin_delete_action button:hover {
            background: #8F1721 !important;
            border-color: #74131B !important;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )
    activity = get_admin_activity()
    with st.container(key="admin_activity_headers"):
        headers = st.columns([2.4, 1.5, 1.1, 1.7, .9])
        for column, label in zip(
            headers, ("Administrator", "Username", "Status", "Last Active", "Action")
        ):
            column.markdown(f"**{label}**")

    for administrator in activity:
        with st.container(key=f"admin_activity_row_{administrator['id']}"):
            columns = st.columns([2.4, 1.5, 1.1, 1.7, .9])
            display_name = administrator["display_name"]
            title = administrator["admin_title"] or "ADMIN"
            columns[0].write(f"{title} — {display_name or 'Name not set'}")
            columns[1].write(administrator["username"])
            if administrator["is_online"]:
                columns[2].markdown(
                    '<span style="color:#36B37E;font-weight:700">● ONLINE</span>',
                    unsafe_allow_html=True,
                )
            else:
                columns[2].markdown(
                    '<span style="color:#9AA0A6;font-weight:700">● OFFLINE</span>',
                    unsafe_allow_html=True,
                )
            last_seen = administrator["last_seen"]
            columns[3].write(
                datetime.fromtimestamp(last_seen).astimezone().strftime(
                    "%Y-%m-%d %H:%M:%S"
                )
                if last_seen
                else "—"
            )
            if columns[4].button("✎ Edit", key=f"edit_admin_name_{administrator['id']}"):
                st.session_state["editing_admin_display_name_id"] = administrator["id"]
                st.session_state.pop("admin_display_name_error", None)
                st.rerun(scope="fragment")

        if st.session_state.get("editing_admin_display_name_id") == administrator["id"]:
            with st.form(f"edit_admin_display_name_form_{administrator['id']}"):
                updated_name = st.text_input(
                    "Administrator display name",
                    value=display_name or "",
                    key=f"admin_display_name_input_{administrator['id']}",
                )
                save_name, cancel_edit = st.columns(2)
                save_clicked = save_name.form_submit_button("Save Name")
                cancel_clicked = cancel_edit.form_submit_button("Cancel")
            if cancel_clicked:
                st.session_state.pop("editing_admin_display_name_id", None)
                st.session_state.pop("admin_display_name_error", None)
                st.rerun(scope="fragment")
            if save_clicked:
                try:
                    update_admin_display_name(administrator["id"], updated_name)
                except ValueError as error:
                    st.session_state["admin_display_name_error"] = str(error)
                    st.rerun(scope="fragment")
                else:
                    st.session_state.pop("editing_admin_display_name_id", None)
                    st.session_state.pop("admin_display_name_error", None)
                    st.rerun(scope="fragment")
            cannot_delete_self = administrator["id"] == admin["id"]
            is_protected = administrator["is_protected"]
            delete_reason = (
                "You cannot delete your own account."
                if cannot_delete_self
                else "The primary administrator account cannot be deleted."
                if is_protected
                else None
            )
            with st.container(key="admin_delete_action"):
                if st.button(
                    "🗑 Delete Administrator Account",
                    key=f"delete_admin_account_{administrator['id']}",
                    type="primary",
                    disabled=delete_reason is not None,
                    help=delete_reason,
                ):
                    st.session_state["confirming_admin_delete_id"] = administrator["id"]
                    st.rerun(scope="fragment")
    name_error = st.session_state.pop("admin_display_name_error", None)
    if name_error:
        st.error(name_error)
    confirming_id = st.session_state.get("confirming_admin_delete_id")
    if confirming_id is not None:
        selected_admin = next(
            (item for item in activity if item["id"] == confirming_id),
            None,
        )
        if selected_admin:
            confirm_delete_admin_account(
                selected_admin["id"],
                selected_admin["display_name"],
                selected_admin["username"],
            )
        else:
            st.session_state.pop("confirming_admin_delete_id", None)


def render_admin_page():
    require_role("admin")

    render_admin_activity()

    st.subheader("Student Account Approval")
    pending_students = get_pending_students()
    if not pending_students:
        st.info("There are no student registrations awaiting approval.")
    for student in pending_students:
        with st.container(
            border=True,
            key=f"student_approval_card_{student['id']}",
        ):
            st.markdown(f"**{student['full_name']}** · {student['student_id']}")
            st.write(f"**Department / Course:** {student['department']}")
            st.write(f"**Year and Section:** {student['year_section']}")
            if student["email"]:
                st.write(f"**Email:** {student['email']}")
            approve, reject = st.columns(2)
            if approve.button("APPROVE STUDENT", key=f"approve_student_{student['id']}"):
                try:
                    approve_student(student["id"], "Active")
                except ValueError as error:
                    st.error(str(error))
                else:
                    st.success(f"{student['full_name']} is now approved.")
                    st.rerun()
            if reject.button("REJECT REGISTRATION", key=f"reject_student_{student['id']}"):
                try:
                    approve_student(student["id"], "Rejected")
                except ValueError as error:
                    st.error(str(error))
                else:
                    st.success("Student registration rejected.")
                    st.rerun()

    with st.expander("Student Accounts", key="student_accounts_expander"):
        for student in get_student_accounts():
            columns = st.columns([3, 2, 1, 1])
            columns[0].write(f"**{student['full_name']}** · {student['student_id']}")
            columns[1].write(student["department"] or "—")
            columns[2].write(student["status"])
            if student["status"] in {"Active", "Rejected"} and columns[3].button(
                "REJECT" if student["status"] == "Active" else "APPROVE",
                key=f"toggle_student_{student['id']}",
            ):
                set_student_account_status(
                    student["id"],
                    "Rejected" if student["status"] == "Active" else "Active",
                )
                st.rerun()

    if st.session_state.pop("admin_created_toast", False):
        st.toast("Administrator account created.", icon="✅")

    registration_version = st.session_state.setdefault("admin_registration_version", 0)
    with st.expander("Authorize Administrator", expanded=True):
        with st.form("create_admin_account_form"):
            admin_name = st.text_input(
                "Administrator Full Name",
                key=f"admin_registration_name_{registration_version}",
            )
            admin_username = st.text_input(
                "Administrator Username",
                key=f"admin_registration_username_{registration_version}",
            )
            admin_email = st.text_input(
                "Administrator Email (Optional)",
                key=f"admin_registration_email_{registration_version}",
            )
            admin_password = st.text_input(
                "Password",
                type="password",
                key=f"admin_registration_password_{registration_version}",
            )
            admin_password_confirm = st.text_input(
                "Confirm Password",
                type="password",
                key=f"admin_registration_confirm_{registration_version}",
            )
            create_admin = st.form_submit_button("CREATE ADMINISTRATOR")
        if create_admin:
            if admin_password != admin_password_confirm:
                st.error("Password and confirmation password do not match.")
            else:
                try:
                    create_admin_account(
                        admin_name,
                        admin_username,
                        admin_email,
                        admin_password,
                    )
                except ValueError as error:
                    st.error(str(error))
                else:
                    st.session_state["admin_registration_version"] = registration_version + 1
                    st.session_state["admin_created_toast"] = True
                    st.rerun()

    st.subheader("Reported Items")
    reports = get_reports()
    if not reports:
        st.info("There are no reported items yet.")
    for report in reports:
        with st.expander(
            f"#{report['id']} · {report['item_name']} ({report['status']})",
            key=f"admin_report_expander_{report['id']}",
        ):
            render_report_card(report, show_contact=True)
            action_columns = st.columns(2)
            if report["status"] != "Returned" and action_columns[0].button(
                "MARK AS RETURNED", key=f"returned_{report['id']}"
            ):
                set_report_status(report["id"], "Returned")
                st.success("Item marked as returned.")
                st.rerun()
            if action_columns[1].button("DELETE REPORT", key=f"delete_{report['id']}"):
                delete_report(report["id"])
                st.success("Report deleted.")
                st.rerun()

    st.subheader("Claim Requests")
    claims = get_claims()
    if not claims:
        st.info("There are no claim requests yet.")
    for claim in claims:
        with st.expander(
            f"#{claim['id']} · {claim['item_name']} — {claim['status']}",
            key=f"admin_claim_expander_{claim['id']}",
        ):
            st.write(f"**Claimant:** {claim['full_name']}")
            if claim["student_id"]:
                st.write(f"**Student ID:** {claim['student_id']}")
            st.write(f"**Contact:** {claim['contact']}")
            st.write(f"**Ownership explanation:** {claim['proof']}")
            if claim["item_description"]:
                st.write(f"**Item description:** {claim['item_description']}")
            if claim["report_type"]:
                st.write(f"**Report Type:** {claim['report_type']}")
            if claim["proof_image"]:
                if claim["proof_image_type"] and claim["proof_image_type"].startswith("image/"):
                    st.image(claim["proof_image"], caption=claim["proof_image_name"])
                st.download_button(
                    "DOWNLOAD PROOF",
                    data=claim["proof_image"],
                    file_name=claim["proof_image_name"] or "ownership-proof",
                    mime=claim["proof_image_type"] or "application/octet-stream",
                    key=f"download_claim_proof_{claim['id']}",
                )
            if claim["status"] in {"Pending Review", "Pending"}:
                approve, reject = st.columns(2)
                if approve.button("APPROVE CLAIM", key=f"approve_{claim['id']}"):
                    try:
                        set_claim_status(claim["id"], "Approved")
                    except ValueError as error:
                        st.error(str(error))
                    else:
                        st.success("Claim approved. The item is now marked as claimed.")
                        st.rerun()
                if reject.button("REJECT CLAIM", key=f"reject_{claim['id']}"):
                    try:
                        set_claim_status(claim["id"], "Rejected")
                    except ValueError as error:
                        st.error(str(error))
                    else:
                        st.success("Claim rejected.")
                        st.rerun()


def render_home():
    require_role("student")
    with st.container(key="home_content"):
        reports = get_browse_reports()
        with st.container(key="home_stats"):
            lost_column, found_column = st.columns(2)
            with lost_column:
                with st.container(key="lost_report_card"):
                    st.metric(
                        "Total Lost Reports",
                        sum(report["report_type"] == "Lost" for report in reports),
                    )
            with found_column:
                with st.container(key="found_report_card"):
                    st.metric(
                        "Total Found Reports",
                        sum(report["report_type"] == "Found" for report in reports),
                    )
        with st.container(key="home_headings"):
            st.title("CAMPUS LOST & FOUND MANAGEMENT")
        st.write(
            "Welcome to FINDIT! Don't worry, you're in good hands. Whether you've lost "
            "something valuable or found an item that belongs to someone else, we're "
            "here to help reunite people with their belongings. Your concerns matter "
            "to us, and you can count on FINDIT to make every search and return easier, "
            "safer, and more convenient."
        )
        if reports:
            st.caption("Use the sidebar to report an item, browse listings, or submit a claim.")


def render_admin_home():
    require_role("admin")
    reports = get_reports()
    with st.sidebar:
        st.title("USER PROFILE")
        render_admin_profile()

    with st.container(key="admin_home"):
        with st.container(key="admin_dashboard_title"):
            st.title("MANAGEMENT CENTER")

        with st.container(key="home_stats"):
            lost_column, found_column = st.columns(2)
            with lost_column:
                with st.container(key="lost_report_card"):
                    st.metric(
                        "Total Lost Reports",
                        sum(report["report_type"] == "Lost" for report in reports),
                    )
            with found_column:
                with st.container(key="found_report_card"):
                    st.metric(
                        "Total Found Reports",
                        sum(report["report_type"] == "Found" for report in reports),
                    )

        with st.container(key="responsive_page"):
            render_admin_page()


def render_admin_profile():
    admin = require_role("admin")
    if st.session_state.pop("clear_admin_profile_passwords", False):
        for key in (
            "admin_profile_current_password",
            "admin_profile_new_password",
            "admin_profile_confirm_password",
        ):
            st.session_state.pop(key, None)

    with st.container(key="admin_profile_panel"):
        if admin["profile_photo"]:
            with st.container(key="admin_profile_avatar"):
                st.image(admin["profile_photo"], width=128)
        else:
            st.markdown(
                '<div class="st-key-admin_profile_default_avatar" aria-label="Default profile avatar">👤</div>',
                unsafe_allow_html=True,
            )
        with st.container(key="admin_profile_username"):
            st.markdown(f"**{admin['username']}**")

        upload_generation = st.session_state.setdefault(
            "admin_profile_photo_upload_generation", 0
        )
        with st.container(key="admin_profile_photo_upload"):
            profile_photo = st.file_uploader(
                ":material/photo_camera: Change Profile Photo",
                type=["png", "jpg", "jpeg"],
                key=f"admin_profile_photo_upload_{upload_generation}",
                max_upload_size=5,
            )
        if profile_photo and profile_photo.getvalue() != admin["profile_photo"]:
            try:
                save_admin_profile_photo(profile_photo.getvalue())
            except ValueError as error:
                st.error(str(error))
            else:
                st.session_state["admin_profile_photo_upload_generation"] = (
                    upload_generation + 1
                )
                st.rerun()

        error_message = st.session_state.pop("admin_profile_error", None)
        if error_message:
            st.error(error_message)

        if st.button(
            "Edit Username",
            key="edit_admin_username",
            icon=":material/edit:",
            use_container_width=True,
        ):
            st.session_state["admin_profile_mode"] = "username"
            st.session_state["clear_admin_profile_passwords"] = True
            st.rerun()
        password_expanded = st.session_state.setdefault("admin_password_expanded", False)
        toggle_key = "change_password_toggle_open" if password_expanded else "change_password_toggle_closed"
        with st.container(key=toggle_key):
            if st.button(
                "Change Password",
                key="change_admin_password",
                icon=":material/edit:",
                use_container_width=True,
            ):
                st.session_state["admin_password_expanded"] = not password_expanded
                if password_expanded:
                    for key in (
                        "admin_profile_current_password",
                        "admin_profile_new_password",
                        "admin_profile_confirm_password",
                    ):
                        st.session_state.pop(key, None)
                st.rerun()

        profile_mode = st.session_state.get("admin_profile_mode")
        if profile_mode == "username":
            with st.form("edit_admin_username_form"):
                new_username = st.text_input("New username", value=admin["username"])
                save_username = st.form_submit_button("Save Changes")
            if save_username:
                try:
                    update_admin_username(new_username)
                except ValueError as error:
                    st.error(str(error))
                else:
                    st.session_state["admin_profile_mode"] = None
                    st.rerun()
        if st.session_state.get("admin_password_expanded", False):
            with st.form("change_admin_password_form"):
                current_password = st.text_input(
                    "Current Password",
                    type="password",
                    key="admin_profile_current_password",
                )
                new_password = st.text_input(
                    "New Password",
                    type="password",
                    key="admin_profile_new_password",
                )
                confirm_password = st.text_input(
                    "Confirm New Password",
                    type="password",
                    key="admin_profile_confirm_password",
                )
                save_password = st.form_submit_button("Save Password")
            if save_password:
                try:
                    update_admin_password(current_password, new_password, confirm_password)
                except ValueError as error:
                    st.session_state["admin_profile_error"] = str(error)
                    st.session_state["clear_admin_profile_passwords"] = True
                    st.rerun()
                else:
                    st.session_state["admin_password_expanded"] = False
                    st.session_state["clear_admin_profile_passwords"] = True
                    st.rerun()

        with st.container(key="admin_profile_logout"):
            if st.button(
                "Logout",
                key="admin_profile_logout_button",
                icon=":material/logout:",
                help="Securely end your FINDIT session.",
                use_container_width=True,
            ):
                logout()
                st.rerun()


def main():
    st.set_page_config(
        page_title="FINDIT",
        page_icon="🔎",
        layout="wide",
        initial_sidebar_state="collapsed",
    )
    initialize_database()
    if st.session_state.pop("clear_admin_login_password", False):
        st.session_state.pop("admin_login_password", None)
    render_background()
    user = current_user()
    if not user:
        render_auth_page()
        return

    if user["role"] == "admin":
        render_admin_home()
        return

    with st.sidebar:
        st.title("NEMSU FINDIT")
        page = st.radio(
            "Navigation",
            STUDENT_PAGES,
            label_visibility="collapsed",
            key="main_navigation",
        )
        st.divider()
        st.markdown("### DEVELOPERS")
        with st.container(key="developer_names"):
            st.markdown(
                "Caesar Rian G. Murio  \n"
                "Wendel R. Mabalatan  \n"
                "Isabelle Aparece"
            )
        st.caption("BY: Mechanical Engineering Students")
        st.divider()
        st.markdown(
            '<div style="border-top:1px solid rgba(255,255,255,.2);margin-bottom:.75rem"></div>',
            unsafe_allow_html=True,
        )
        if st.button(
            "Logout",
            key="logout_button",
            icon=":material/logout:",
            help="Securely end your FINDIT session.",
            use_container_width=True,
        ):
            logout()
            st.rerun()

    if st.button(
        "Logout",
        key="floating_logout_button",
        icon=":material/logout:",
        help="Securely end your FINDIT session.",
    ):
        logout()
        st.rerun()

    if page == "Home":
        render_home()
    elif page == "Report Lost Item":
        with st.container(key="responsive_page"):
            st.title("Report Lost Item")
            render_report_form("Lost")
    elif page == "Report Found Item":
        with st.container(key="responsive_page"):
            st.title("Report Found Item")
            render_report_form("Found")
    elif page == "Browse & Claim Items":
        with st.container(key="responsive_page"):
            st.title("Browse & Claim Items")
            render_browse_claim_page()
    elif page == "My Activity":
        with st.container(key="responsive_page"):
            st.title("My Activity")
            render_student_activity()
    elif page == "My Account":
        with st.container(key="responsive_page"):
            st.title("My Account")
            render_student_account()
if __name__ == "__main__":
    main()