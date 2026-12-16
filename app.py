from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash
from database import get_db_connection, init_db
import sqlite3
import secrets
import os

app = Flask(__name__)

app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)


@app.route("/")

def home():

    if "user_id" in session:

        return redirect(url_for("dashboard"))

    return render_template("index.html")

@app.route("/dashboard")

def dashboard():

    if "user_id" not in session:

        return redirect(url_for("home"))

    return render_template(

        "dashboard.html",

        username=session["username"]

    )


@app.route("/api/register", methods=["POST"])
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
            (username, password_hash)
        )

        conn.commit()

    except sqlite3.IntegrityError:
        return jsonify({"error": "Username already exists."}), 409

    finally:
        conn.close()

    return jsonify({"message": "Account created successfully."}), 201


@app.route("/api/login", methods=["POST"])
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
        "SELECT * FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    conn.close()

    if user is None or not check_password_hash(
        user["password_hash"], password
    ):
        return jsonify({"error": "Invalid username or password."}), 401

    session.clear()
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

    users = conn.execute("""
        SELECT id, username
        FROM users
        WHERE username LIKE ?
        AND id != ?
        ORDER BY username
        LIMIT 20
    """, (f"%{query}%", session["user_id"])).fetchall()

    conn.close()

    return jsonify([dict(user) for user in users])

if __name__ == "__main__":
    init_db()
    app.run(debug=True, port=8000)