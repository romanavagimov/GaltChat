import base64
import json
import os
import re
import secrets
import sqlite3
from datetime import timedelta

from dotenv import load_dotenv
from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import check_password_hash, generate_password_hash

from database import get_db_connection, init_db

load_dotenv()

app = Flask(__name__)

# Application security configuration
IS_PRODUCTION = os.environ.get("PRODUCTION") == "1"

app.secret_key = os.environ.get("SECRET_KEY")

if not app.secret_key:
    if IS_PRODUCTION:
        raise RuntimeError("SECRET_KEY must be configured.")

    app.secret_key = secrets.token_hex(32)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=os.environ.get("PRODUCTION") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=24),
    MAX_CONTENT_LENGTH=32 * 1024,
)

# Rate limiting
limiter = Limiter(key_func=get_remote_address, app=app, storage_uri="memory://")


@app.route("/")
def home():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    return render_template("index.html")


@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:
        return redirect(url_for("home"))

    return render_template("dashboard.html", username=session["username"])


@app.route("/api/register", methods=["POST"])
@limiter.limit("5 per minute")
def register():
    data = request.get_json(silent=True) or {}

    username = data.get("username", "")
    password = data.get("password", "")

    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify({"error": "Invalid input."}), 400

    username = username.strip().lower()

    if not username or not password:
        return jsonify({"error": "All fields are required."}), 400

    if len(username) < 3 or len(username) > 32:
        return jsonify({"error": "Username must be 3-32 characters."}), 400

    if len(password) < 12 or len(password) > 128:
        return jsonify({"error": "Password must be 12-128 characters."}), 400

    password_hash = generate_password_hash(password, method="scrypt")

    conn = get_db_connection()

    try:
        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, password_hash),
        )

        conn.commit()

    except sqlite3.IntegrityError:
        return jsonify({"error": "Username already exists."}), 409

    finally:
        conn.close()

    return jsonify({"message": "Account created successfully."}), 201


@app.route("/api/login", methods=["POST"])
@limiter.limit("10 per minute")
def login():
    data = request.get_json(silent=True) or {}

    username = data.get("username", "")
    password = data.get("password", "")

    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify({"error": "Invalid input."}), 400

    username = username.strip().lower()

    if len(password) > 128:
        return jsonify({"error": "Invalid username or password."}), 401

    conn = get_db_connection()

    user = conn.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()

    conn.close()

    if user is None or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Invalid username or password."}), 401

    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["username"] = user["username"]

    return jsonify({"message": "Login successful."}), 200


@app.route("/api/logout", methods=["POST"])
def logout():
    session.clear()

    return jsonify({"message": "Logged out successfully."}), 200


@app.route("/api/users", methods=["GET"])
def search_users():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    query = request.args.get("q", "").strip().lower()

    if len(query) > 32:
        return jsonify({"error": "Search query too long."}), 400

    conn = get_db_connection()

    users = conn.execute(
        """
        SELECT id, username
        FROM users
        WHERE username LIKE ?
        AND id != ?
        ORDER BY username
        LIMIT 20
    """,
        (f"%{query}%", session["user_id"]),
    ).fetchall()

    conn.close()

    return jsonify([dict(user) for user in users])


@app.route("/api/me", methods=["GET"])
def current_user():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    return jsonify({"id": session["user_id"], "username": session["username"]})


def valid_coordinate(value):
    if not isinstance(value, str):
        return False

    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
        return False

    try:
        return len(base64.urlsafe_b64decode(value + "=")) == 32
    except ValueError:
        return False


@app.route("/api/keys", methods=["POST"])
def register_public_key():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid request."}), 400

    public_key = data.get("public_key")

    if not isinstance(public_key, dict):
        return jsonify({"error": "Invalid public key."}), 400

    if (
        public_key.get("kty") != "EC"
        or public_key.get("crv") != "P-256"
        or not valid_coordinate(public_key.get("x"))
        or not valid_coordinate(public_key.get("y"))
        or "d" in public_key
    ):
        return jsonify({"error": "Invalid public key."}), 400

    clean_key = {
        "kty": "EC",
        "crv": "P-256",
        "x": public_key["x"],
        "y": public_key["y"],
    }

    key_json = json.dumps(clean_key, sort_keys=True)

    conn = get_db_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")

        user = conn.execute(
            "SELECT public_key FROM users WHERE id = ?", (session["user_id"],)
        ).fetchone()

        if user is None:
            return jsonify({"error": "Account not found."}), 404

        existing_key = user["public_key"]

        if existing_key and existing_key != key_json:
            return jsonify(
                {"error": "A different public key is already registered."}
            ), 409

        conn.execute(
            "UPDATE users SET public_key = ? WHERE id = ?",
            (key_json, session["user_id"]),
        )

        conn.commit()

    finally:
        conn.close()

    return jsonify({"message": "Public key registered successfully."}), 200


@app.route("/api/keys/<int:user_id>", methods=["GET"])
def retrieve_public_key(user_id):
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    conn = get_db_connection()

    user = conn.execute(
        "SELECT public_key FROM users WHERE id = ?", (user_id,)
    ).fetchone()

    conn.close()

    if user is None or not user["public_key"]:
        return jsonify({"error": "Public key unavailable."}), 404

    return jsonify({"public_key": json.loads(user["public_key"])})


@app.route("/api/messages", methods=["POST"])
@limiter.limit("60 per minute")
def send_message():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid request."}), 400

    sender_id = session["user_id"]
    recipient_id = data.get("recipient_id")
    ciphertext = data.get("ciphertext")
    nonce = data.get("nonce")

    if (
        type(recipient_id) is not int
        or recipient_id <= 0
        or recipient_id > 2**63 - 1
        or recipient_id == sender_id
    ):
        return jsonify({"error": "Invalid recipient."}), 400

    if not isinstance(ciphertext, str) or not isinstance(nonce, str):
        return jsonify({"error": "Invalid encrypted message."}), 400

    if len(ciphertext) > 11000 or len(nonce) != 16:
        return jsonify({"error": "Invalid message size."}), 400

    try:
        decoded_nonce = base64.b64decode(nonce, validate=True)
        decoded_ciphertext = base64.b64decode(ciphertext, validate=True)

        if len(decoded_nonce) != 12:
            raise ValueError("Invalid nonce.")

        if not 17 <= len(decoded_ciphertext) <= 8016:
            raise ValueError("Invalid ciphertext.")

    except ValueError:
        return jsonify({"error": "Invalid encrypted data."}), 400

    conn = get_db_connection()

    try:
        recipient = conn.execute(
            "SELECT id, public_key FROM users WHERE id = ?", (recipient_id,)
        ).fetchone()

        if recipient is None:
            return jsonify({"error": "Recipient not found."}), 404

        if not recipient["public_key"]:
            return jsonify({"error": "Recipient has not initialized encryption."}), 409

        cursor = conn.execute(
            """
            INSERT INTO messages (
                sender_id,
                recipient_id,
                ciphertext,
                nonce
            )
            VALUES (?, ?, ?, ?)
        """,
            (sender_id, recipient_id, ciphertext, nonce),
        )

        conn.commit()

        return jsonify(
            {"message": "Encrypted message delivered.", "id": cursor.lastrowid}
        ), 201

    finally:
        conn.close()


@app.route("/api/messages/<int:user_id>", methods=["GET"])
def get_messages(user_id):
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    current_user_id = session["user_id"]

    if not 0 < user_id <= 2**63 - 1:
        return jsonify({"error": "Invalid user."}), 400

    conn = get_db_connection()

    try:
        messages = conn.execute(
            """
            SELECT id, sender_id, recipient_id,
                   ciphertext, nonce, created_at
            FROM messages
            WHERE
                (sender_id = ? AND recipient_id = ?)
                OR
                (sender_id = ? AND recipient_id = ?)
            ORDER BY id DESC
            LIMIT 200
        """,
            (current_user_id, user_id, user_id, current_user_id),
        ).fetchall()

        return jsonify([dict(message) for message in reversed(messages)])

    finally:
        conn.close()


@app.route("/api/conversations", methods=["GET"])
def get_conversations():
    if "user_id" not in session:
        return jsonify({"error": "Unauthorized."}), 401

    user_id = session["user_id"]
    conn = get_db_connection()

    try:
        conversations = conn.execute(
            """
            SELECT u.id, u.username,
                   MAX(m.id) AS latest_message_id
            FROM messages AS m
            JOIN users AS u ON u.id = CASE
                WHEN m.sender_id = ? THEN m.recipient_id
                ELSE m.sender_id
            END
            WHERE m.sender_id = ? OR m.recipient_id = ?
            GROUP BY u.id, u.username
            ORDER BY latest_message_id DESC
        """,
            (user_id, user_id, user_id),
        ).fetchall()

        return jsonify([dict(row) for row in conversations])

    finally:
        conn.close()


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "DENY"

    response.headers["Referrer-Policy"] = "no-referrer"

    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"

    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none';"
    )

    response.headers["Cache-Control"] = "no-store"

    return response


@app.errorhandler(429)
def rate_limit_exceeded(error):
    return jsonify({"error": "Too many requests. Please try again later."}), 429


@app.errorhandler(413)
def request_too_large(error):
    return jsonify({"error": "Request is too large."}), 413


@app.before_request
def protect_state_changing_requests():
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return

    origin = request.headers.get("Origin")
    expected_origin = os.environ.get("APP_ORIGIN", request.host_url).rstrip("/")

    if origin != expected_origin:
        return jsonify({"error": "Untrusted request origin."}), 403


if __name__ == "__main__":
    init_db()

    app.run(debug=os.environ.get("PRODUCTION") != "1", port=8000)
