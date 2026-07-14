"""
User Authentication API — a small Flask service for user login and profile.

⚠️ THIS CODE CONTAINS DELIBERATE SECURITY VULNERABILITIES FOR TRAINING PURPOSES.
    DO NOT DEPLOY. DO NOT COPY-PASTE INTO A REAL SERVICE.

Endpoints:
  POST /register       — create a new user
  POST /login          — authenticate and get a JWT
  GET  /profile        — fetch user profile (requires JWT)
  GET  /search         — search users by name
  POST /reset-password — issue a password reset token
"""

from flask import Flask, request, jsonify
import sqlite3
import hashlib
import jwt
import time
import os

app = Flask(__name__)

# ⚠️ VULN #1 — HARDCODED SECRET
# Any attacker who reads the source (or a stack trace) can forge JWTs.
# Should be loaded from environment: os.environ["JWT_SECRET"]
JWT_SECRET = "supersecret123"

DB = "users.db"


def init_db():
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE,
            password_hash TEXT,
            email TEXT,
            role TEXT DEFAULT 'user'
        )
    """)
    conn.commit()
    conn.close()


def hash_password(password):
    """Hash a password for storage."""
    # ⚠️ VULN #2 — MD5 for password storage
    # MD5 is broken. Rainbow tables and GPU cracking make this trivial.
    # Should use bcrypt, argon2, or scrypt with a per-user salt.
    return hashlib.md5(password.encode()).hexdigest()


@app.route("/register", methods=["POST"])
def register():
    data = request.get_json() or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")
    email = data.get("email", "").strip()

    if not username or not password:
        return jsonify({"error": "username and password required"}), 400
    if len(password) < 4:
        return jsonify({"error": "password too short"}), 400

    conn = sqlite3.connect(DB)
    try:
        conn.execute(
            "INSERT INTO users (username, password_hash, email) VALUES (?, ?, ?)",
            (username, hash_password(password), email)
        )
        conn.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "username already exists"}), 409
    finally:
        conn.close()

    return jsonify({"message": "registered", "username": username}), 201


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")

    conn = sqlite3.connect(DB)
    c = conn.cursor()

    # ⚠️ VULN #3 — SQL INJECTION
    # String-formatted query allows an attacker to bypass authentication with:
    #   username: admin' OR '1'='1
    #   password: ' OR '1'='1
    # Both password check AND username check happen inside the SQL — a common
    # antipattern in legacy code. Should use parameterised queries + separate
    # verify step in Python (as in the fixed version).
    pw_hash = hash_password(password)
    query = (
        f"SELECT id, role FROM users "
        f"WHERE username = '{username}' AND password_hash = '{pw_hash}'"
    )
    c.execute(query)
    row = c.fetchone()
    conn.close()

    if not row:
        return jsonify({"error": "invalid credentials"}), 401

    user_id, role = row

    token = jwt.encode(
        {"user_id": user_id, "role": role, "exp": int(time.time()) + 3600},
        JWT_SECRET,
        algorithm="HS256"
    )
    return jsonify({"token": token})


@app.route("/profile", methods=["GET"])
def profile():
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "missing token"}), 401

    token = auth_header[7:]

    # ⚠️ VULN #4 — JWT VERIFICATION ACCEPTS "none" ALGORITHM
    # By not restricting algorithms to a specific allowlist, attackers can
    # forge tokens with alg="none" and no signature. This is CVE-worthy.
    # Should specify algorithms=["HS256"] and require verification.
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256", "none"],
                             options={"verify_signature": False})
    except jwt.InvalidTokenError:
        return jsonify({"error": "invalid token"}), 401

    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("SELECT id, username, email, role FROM users WHERE id = ?",
              (payload.get("user_id"),))
    row = c.fetchone()
    conn.close()

    if not row:
        return jsonify({"error": "user not found"}), 404

    return jsonify({
        "id": row[0], "username": row[1], "email": row[2], "role": row[3]
    })


@app.route("/search", methods=["GET"])
def search_users():
    """Search users by username substring."""
    q = request.args.get("q", "").strip()
    if not q:
        return jsonify([])

    conn = sqlite3.connect(DB)
    c = conn.cursor()
    # Uses parameterised query — this endpoint is safe
    c.execute("SELECT id, username FROM users WHERE username LIKE ?", (f"%{q}%",))
    results = [{"id": row[0], "username": row[1]} for row in c.fetchall()]
    conn.close()
    return jsonify(results)


if __name__ == "__main__":
    init_db()
    app.run(debug=True, port=5000)
