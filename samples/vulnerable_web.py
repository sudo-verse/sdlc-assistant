"""
INTENTIONALLY VULNERABLE Flask web application for testing security scanners.

⚠️  DO NOT deploy this code.

Categories covered:
  - Cross-Site Scripting (XSS)
  - Server-Side Request Forgery (SSRF)
  - Open Redirect
  - Insecure File Upload
  - Missing CSRF Protection
  - Information Disclosure
  - Insecure Cookie Configuration
"""

import os
import traceback
import urllib.request

from flask import Flask, redirect, request, make_response

app = Flask(__name__)

# BAD: Debug mode in production
app.debug = True

# BAD: Hardcoded secret key
app.secret_key = "super-secret-key-123"


# ---------------------------------------------------------------------------
# 1. Reflected XSS
# ---------------------------------------------------------------------------
@app.route("/search")
def search():
    """Search page — VULNERABLE to reflected XSS."""
    query = request.args.get("q", "")
    # BAD: user input directly in HTML without escaping
    return f"<html><body><h1>Results for: {query}</h1></body></html>"


# ---------------------------------------------------------------------------
# 2. Server-Side Request Forgery (SSRF)
# ---------------------------------------------------------------------------
@app.route("/fetch")
def fetch_url():
    """URL fetcher — VULNERABLE to SSRF."""
    url = request.args.get("url", "")
    # BAD: fetching arbitrary URLs from user input
    response = urllib.request.urlopen(url)
    return response.read()


# ---------------------------------------------------------------------------
# 3. Open Redirect
# ---------------------------------------------------------------------------
@app.route("/redirect")
def open_redirect():
    """Redirect — VULNERABLE to open redirect."""
    target = request.args.get("next", "/")
    # BAD: redirecting to unvalidated URL
    return redirect(target)


# ---------------------------------------------------------------------------
# 4. Insecure File Upload
# ---------------------------------------------------------------------------
@app.route("/upload", methods=["POST"])
def upload_file():
    """File upload — VULNERABLE: no validation of file type or content."""
    file = request.files.get("file")
    if file:
        # BAD: saving without validation or sanitization
        file.save(os.path.join("/var/uploads", file.filename))
        return "File uploaded!"
    return "No file provided", 400


# ---------------------------------------------------------------------------
# 5. Information Disclosure — detailed error messages
# ---------------------------------------------------------------------------
@app.errorhandler(500)
def internal_error(error):
    """Error handler — VULNERABLE: leaks stack trace."""
    # BAD: exposing internals to users
    return f"<pre>{traceback.format_exc()}</pre>", 500


# ---------------------------------------------------------------------------
# 6. Insecure Cookie
# ---------------------------------------------------------------------------
@app.route("/login", methods=["POST"])
def login():
    """Login — VULNERABLE: insecure cookie settings."""
    username = request.form.get("username", "")
    resp = make_response(f"Welcome {username}")
    # BAD: no secure, httponly, or samesite flags
    resp.set_cookie("session_id", "abc123", httponly=False, secure=False)
    return resp


# ---------------------------------------------------------------------------
# 7. XML External Entity (XXE) placeholder
# ---------------------------------------------------------------------------
@app.route("/parse-xml", methods=["POST"])
def parse_xml():
    """XML parser — VULNERABLE to XXE if lxml is used unsafely."""
    import xml.etree.ElementTree as ET

    # BAD: parsing untrusted XML
    tree = ET.fromstring(request.data)
    return tree.text or ""


if __name__ == "__main__":
    # BAD: binding to all interfaces
    app.run(host="0.0.0.0", port=5000)
