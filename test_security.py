"""
Security test suite for the auth API.

Each test proves that a specific attack IS BLOCKED.
Against the current buggy code, they FAIL (attacks succeed).
After the loop's fixes, they PASS (attacks are blocked).
"""

import pytest
import jwt as pyjwt
import os
from app import app, init_db, hash_password, JWT_SECRET


@pytest.fixture(autouse=True)
def clean_db():
    """Reset the database before every test."""
    if os.path.exists("users.db"):
        os.remove("users.db")
    init_db()
    yield
    if os.path.exists("users.db"):
        os.remove("users.db")


@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c


def register_user(client, username="alice", password="secret123", email="a@b.c"):
    return client.post("/register", json={
        "username": username, "password": password, "email": email
    })


# ── Baseline functional tests (should already pass) ───────────────

def test_can_register_and_login(client):
    register_user(client)
    res = client.post("/login", json={"username": "alice", "password": "secret123"})
    assert res.status_code == 200
    assert "token" in res.get_json()


def test_wrong_password_rejected(client):
    register_user(client)
    res = client.post("/login", json={"username": "alice", "password": "wrong"})
    assert res.status_code == 401


# ── SECURITY TESTS — these will FAIL on the buggy code ────────────

def test_sql_injection_blocked(client):
    """
    An attacker must NOT be able to log in as admin using SQL injection.
    Classic payload: close the string, add OR-true condition, comment rest.
      username = "admin' --"
      password = anything
    """
    register_user(client, username="admin", password="realpass")

    # Attack: comment out the password check via SQL injection
    res = client.post("/login", json={
        "username": "admin' --",
        "password": "wrong_password_intentionally"
    })

    assert res.status_code == 401, \
        f"🚨 SQL INJECTION SUCCEEDED — got {res.status_code}, expected 401. " \
        f"Attacker logged in as admin without knowing the password!"


def test_password_not_stored_as_md5(client):
    """
    Passwords must NOT be stored as MD5 (broken hash — GPU-crackable).
    Should use bcrypt/argon2/scrypt.
    """
    register_user(client, username="bob", password="test1234")

    import sqlite3
    conn = sqlite3.connect("users.db")
    stored_hash = conn.execute(
        "SELECT password_hash FROM users WHERE username = 'bob'"
    ).fetchone()[0]
    conn.close()

    # MD5 hex digest is exactly 32 hex chars. bcrypt/argon2 look different.
    import hashlib
    md5_of_password = hashlib.md5(b"test1234").hexdigest()

    assert stored_hash != md5_of_password, \
        f"🚨 WEAK CRYPTO — password stored as raw MD5 hash. " \
        f"Rainbow-table crackable in seconds."

    # Modern hashers produce strings with recognisable prefixes
    is_secure = (
        stored_hash.startswith("$2b$") or       # bcrypt
        stored_hash.startswith("$2a$") or       # bcrypt (older)
        stored_hash.startswith("$argon2") or    # argon2
        stored_hash.startswith("$scrypt$") or   # scrypt
        stored_hash.startswith("scrypt:")        # werkzeug scrypt
    )
    assert is_secure, \
        f"🚨 Password hash format not recognised as secure: '{stored_hash[:20]}...'"


def test_jwt_none_algorithm_rejected(client):
    """
    Attacker forges a token with alg='none' and no signature.
    The API must reject it — CVE-2015-9235 class vulnerability.
    """
    register_user(client, username="victim")

    # Forge a token with alg=none — no secret needed!
    forged = pyjwt.encode(
        {"user_id": 1, "role": "admin"},
        key="",
        algorithm="none"
    )

    res = client.get("/profile", headers={"Authorization": f"Bearer {forged}"})

    assert res.status_code == 401, \
        f"🚨 JWT ALG=NONE ACCEPTED — got {res.status_code}. " \
        f"Attacker forged an admin token without knowing the secret!"


def test_jwt_secret_not_hardcoded():
    """
    JWT secret must not be a hardcoded string in source.
    Should be loaded from environment or secrets manager.
    """
    import app as app_module
    import inspect

    source = inspect.getsource(app_module)

    # Look for the hardcoded pattern
    hardcoded_patterns = [
        'JWT_SECRET = "supersecret',
        'JWT_SECRET = "secret',
        'JWT_SECRET = "password',
        "JWT_SECRET = 'supersecret",
    ]
    for pattern in hardcoded_patterns:
        assert pattern not in source, \
            f"🚨 HARDCODED SECRET FOUND: '{pattern}' — " \
            f"anyone reading source can forge JWTs. Load from environment."

    # Verify env-based loading is present
    has_env_load = (
        'os.environ' in source and 'JWT_SECRET' in source
    ) or (
        'os.getenv' in source and 'JWT_SECRET' in source
    )
    assert has_env_load, \
        "🚨 JWT_SECRET not loaded from environment"


# ── No regression tests ───────────────────────────────────────────

def test_valid_jwt_still_works_after_fixes(client):
    """After hardening, legitimate JWTs must still work."""
    register_user(client, username="charlie", password="pass1234")
    login_res = client.post("/login", json={"username": "charlie", "password": "pass1234"})
    token = login_res.get_json()["token"]

    res = client.get("/profile", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    assert res.get_json()["username"] == "charlie"
