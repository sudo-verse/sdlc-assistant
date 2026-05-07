"""
INTENTIONALLY VULNERABLE Python application for testing security scanners.

⚠️  DO NOT deploy this code. Every function contains deliberate security flaws
that Semgrep and Bandit should detect.

Categories covered:
  - SQL Injection
  - Command Injection
  - Hardcoded Secrets
  - Insecure Deserialization
  - Path Traversal
  - Weak Cryptography
  - Insecure Random
"""

import hashlib
import os
import pickle
import random
import sqlite3
import subprocess


# ---------------------------------------------------------------------------
# 1. SQL Injection — string concatenation in queries
# ---------------------------------------------------------------------------
def get_user(username: str) -> dict | None:
    """Fetch user by username — VULNERABLE to SQL injection."""
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # BAD: direct string interpolation
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    row = cursor.fetchone()
    conn.close()
    return {"id": row[0], "username": row[1]} if row else None


# ---------------------------------------------------------------------------
# 2. Command Injection — unsanitized shell input
# ---------------------------------------------------------------------------
def ping_host(host: str) -> str:
    """Ping a host — VULNERABLE to command injection."""
    # BAD: shell=True with user input
    result = subprocess.run(
        f"ping -c 1 {host}",
        shell=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


# ---------------------------------------------------------------------------
# 3. Hardcoded Secrets
# ---------------------------------------------------------------------------
DATABASE_PASSWORD = "SuperSecret123!"
API_KEY = "sk-proj-AAAAAABBBBBBCCCCCC1234567890"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


def connect_db() -> sqlite3.Connection:
    """Connect to database using hardcoded credentials."""
    return sqlite3.connect(f"mysql://admin:{DATABASE_PASSWORD}@localhost/prod")


# ---------------------------------------------------------------------------
# 4. Insecure Deserialization
# ---------------------------------------------------------------------------
def load_session(data: bytes) -> dict:
    """Load session from bytes — VULNERABLE to insecure deserialization."""
    # BAD: pickle.loads on untrusted data
    return pickle.loads(data)


# ---------------------------------------------------------------------------
# 5. Path Traversal
# ---------------------------------------------------------------------------
def read_file(filename: str) -> str:
    """Read a file from the uploads directory — VULNERABLE to path traversal."""
    # BAD: no sanitization of filename
    filepath = os.path.join("/var/uploads", filename)
    with open(filepath) as f:
        return f.read()


# ---------------------------------------------------------------------------
# 6. Weak Cryptography
# ---------------------------------------------------------------------------
def hash_password(password: str) -> str:
    """Hash a password — VULNERABLE: uses MD5 (broken)."""
    # BAD: MD5 is cryptographically broken
    return hashlib.md5(password.encode()).hexdigest()


def hash_password_sha1(password: str) -> str:
    """Hash a password — VULNERABLE: uses SHA1 (weak)."""
    return hashlib.sha1(password.encode()).hexdigest()


# ---------------------------------------------------------------------------
# 7. Insecure Random — using `random` for security-sensitive operations
# ---------------------------------------------------------------------------
def generate_token() -> str:
    """Generate an auth token — VULNERABLE: uses non-cryptographic random."""
    # BAD: random module is not cryptographically secure
    chars = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(random.choice(chars) for _ in range(32))


def generate_otp() -> str:
    """Generate a one-time password — VULNERABLE."""
    return str(random.randint(100000, 999999))


# ---------------------------------------------------------------------------
# 8. Eval / Exec
# ---------------------------------------------------------------------------
def calculate(expression: str) -> float:
    """Evaluate a math expression — VULNERABLE to code injection."""
    # BAD: eval on user input
    return eval(expression)


# ---------------------------------------------------------------------------
# 9. Debug mode / assert misuse
# ---------------------------------------------------------------------------
DEBUG = True


def check_admin(user: dict) -> None:
    """Verify admin status — VULNERABLE: assert stripped in optimized mode."""
    assert user.get("role") == "admin", "Not an admin!"
