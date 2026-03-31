"""
Intentionally Vulnerable Web Server
====================================
This server is INTENTIONALLY INSECURE for educational/testing purposes.
It simulates OWASP Top 10 vulnerabilities in a safe, local environment.

⚠  NEVER deploy this server in a production or public environment.
⚠  FOR AUTHORIZED TESTING ONLY — run on localhost only.

Vulnerabilities present (intentional):
  - Reflected XSS (search, profile pages)
  - SQL Injection simulation (search parameter)
  - Missing security headers (no CSP, HSTS, X-Frame-Options, etc.)
  - No CSRF tokens on forms
  - Exposed .env and .git/config paths
  - IDOR on /profile/<id> (no authentication check)
  - Insecure cookies (no Secure/HttpOnly/SameSite flags)
  - Directory listing on /static/
  - Weak authentication (hardcoded credentials)
  - Missing rate limiting on login

Author  : Edward Marez
Course  : CSIS-3385 Database and Web Vulnerability and Security (ACC)
"""

import os
import re
import json
import time
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

# ---------------------------------------------------------------------------
# In-memory "database" — intentionally exposed data patterns
# ---------------------------------------------------------------------------

USERS = {
    "admin":   {"password": "admin123", "id": 1, "role": "admin",   "email": "admin@example.com"},
    "alice":   {"password": "alice123", "id": 2, "role": "user",    "email": "alice@example.com"},
    "bob":     {"password": "bob123",   "id": 3, "role": "user",    "email": "bob@example.com"},
    "charlie": {"password": "charlie",  "id": 4, "role": "user",    "email": "charlie@example.com"},
}

PRODUCTS = [
    {"id": 1, "name": "Widget A",  "description": "A basic widget",      "price": 9.99},
    {"id": 2, "name": "Gadget B",  "description": "A useful gadget",     "price": 24.99},
    {"id": 3, "name": "Doohickey", "description": "Nobody knows what it does", "price": 4.99},
]

COMMENTS = []   # stored comments — XSS demo storage

TEMPLATE_DIR = Path(__file__).parent / "templates"

# Session store (insecure: no expiry, predictable tokens)
SESSIONS: dict = {}

# ---------------------------------------------------------------------------
# SQL injection simulation helpers
# ---------------------------------------------------------------------------

SQLI_ERROR_PATTERNS = [
    re.compile(r"'", re.IGNORECASE),
    re.compile(r"--", re.IGNORECASE),
    re.compile(r"#", re.IGNORECASE),
    re.compile(r"/\*", re.IGNORECASE),
    re.compile(r"\bOR\b", re.IGNORECASE),
    re.compile(r"\bUNION\b", re.IGNORECASE),
    re.compile(r"\bSELECT\b", re.IGNORECASE),
    re.compile(r"\bDROP\b", re.IGNORECASE),
    re.compile(r"\bINSERT\b", re.IGNORECASE),
    re.compile(r"\bSLEEP\b", re.IGNORECASE),
    re.compile(r"\bWAITFOR\b", re.IGNORECASE),
    re.compile(r"=\s*['\"]?[0-9]+['\"]?", re.IGNORECASE),
]

SLEEP_PATTERN = re.compile(r"SLEEP\s*\(\s*(\d+)\s*\)|WAITFOR\s+DELAY\s+'[^']*'", re.IGNORECASE)


def simulate_sqli(query: str) -> dict:
    """
    Simulate SQL injection vulnerability responses.
    Returns a dict describing how the vulnerable query would respond.
    INTENTIONAL: Leaks error information and reflects payloads.
    """
    result = {"vulnerable": False, "type": None, "response": "", "delay": 0}

    if not query:
        return result

    # Time-based: simulate sleep
    sleep_match = SLEEP_PATTERN.search(query)
    if sleep_match:
        delay = 2  # Cap at 2 seconds for demo
        result["vulnerable"] = True
        result["type"] = "time_based"
        result["delay"] = delay
        result["response"] = f"Query executed in {delay}s"
        time.sleep(delay)
        return result

    # UNION-based: return fake data dump
    if re.search(r"\bUNION\b.*\bSELECT\b", query, re.IGNORECASE):
        result["vulnerable"] = True
        result["type"] = "union_based"
        result["response"] = (
            "1 | admin | admin123 | admin@example.com\n"
            "2 | alice | alice123 | alice@example.com\n"
            "3 | bob   | bob123   | bob@example.com"
        )
        return result

    # Error-based: leak fake error message containing DB info
    if "'" in query or '"' in query:
        result["vulnerable"] = True
        result["type"] = "error_based"
        # INTENTIONAL: error leaks DB version
        result["response"] = (
            "You have an error in your SQL syntax; check the manual that corresponds "
            "to your MySQL server version for the right syntax to use near "
            f"'''{query[:20]}''' at line 1 — MySQL 5.7.32"
        )
        return result

    # Boolean: different results for 1=1 vs 1=2
    if re.search(r"1\s*=\s*1", query, re.IGNORECASE):
        result["vulnerable"] = True
        result["type"] = "boolean_blind"
        result["response"] = "Results: Widget A, Gadget B, Doohickey"
        return result

    if re.search(r"1\s*=\s*2", query, re.IGNORECASE):
        result["vulnerable"] = True
        result["type"] = "boolean_blind"
        result["response"] = "Results: (empty)"
        return result

    # Normal search — return matching products (reflects input unsanitised — XSS also possible here)
    matches = [p for p in PRODUCTS if query.lower() in p["name"].lower() or
               query.lower() in p["description"].lower()]
    if matches:
        result["response"] = " | ".join(p["name"] for p in matches)
    else:
        result["response"] = f"No results for: {query}"  # INTENTIONAL: reflected without encoding

    return result


# ---------------------------------------------------------------------------
# Template rendering (minimal — no Jinja2 for server self-containment)
# ---------------------------------------------------------------------------

def render_template(name: str, context: dict = None) -> str:
    """Load and render an HTML template with simple placeholder substitution."""
    context = context or {}
    path = TEMPLATE_DIR / name
    try:
        html = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return f"<h1>Template not found: {name}</h1>"

    for key, value in context.items():
        html = html.replace(f"{{{{ {key} }}}}", str(value))
    return html


def parse_post_body(body: bytes) -> dict:
    """Parse application/x-www-form-urlencoded body."""
    return {
        k: v[0] if len(v) == 1 else v
        for k, v in urllib.parse.parse_qs(body.decode("utf-8", errors="replace")).items()
    }


def parse_qs(query_string: str) -> dict:
    if not query_string:
        return {}
    return {
        k: v[0] if len(v) == 1 else v
        for k, v in urllib.parse.parse_qs(query_string).items()
    }


def html_escape(s: str) -> str:
    """Properly escape HTML — used only where we WANT to be safe (not vuln pages)."""
    return (str(s)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#x27;"))


# ---------------------------------------------------------------------------
# Request handler
# ---------------------------------------------------------------------------

class VulnerableHandler(BaseHTTPRequestHandler):
    """
    HTTP request handler with intentional vulnerabilities.
    Each route is commented with the vulnerability it demonstrates.
    """

    server_version = "Apache/2.4.41"  # INTENTIONAL: version disclosure
    sys_version = ""

    def log_message(self, fmt, *args):
        """Suppress default access log noise during testing."""
        pass

    def send_html(self, content: str, status: int = 200, extra_headers: dict = None):
        """
        Send HTML response — INTENTIONALLY omits security headers:
          - No Content-Security-Policy
          - No X-Frame-Options
          - No X-Content-Type-Options
          - No Referrer-Policy
          - No Permissions-Policy
          - No HSTS (even if HTTPS were used)
        """
        body = content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "Apache/2.4.41 (Ubuntu)")  # Version disclosure
        self.send_header("X-Powered-By", "PHP/7.4.3")         # Tech stack disclosure
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, data: dict, status: int = 200):
        body = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_redirect(self, location: str):
        self.send_response(302)
        self.send_header("Location", location)
        self.end_headers()

    def get_session(self) -> dict:
        """Get session from cookie — INTENTIONAL: no secure/httponly flags on set."""
        cookies = self.headers.get("Cookie", "")
        for part in cookies.split(";"):
            part = part.strip()
            if part.startswith("session="):
                token = part[8:]
                return SESSIONS.get(token, {})
        return {}

    def set_session_cookie(self, token: str):
        """
        Set session cookie — INTENTIONALLY insecure:
          - No Secure flag
          - No HttpOnly flag
          - No SameSite attribute
        """
        return f"session={token}"  # INSECURE: missing Secure; HttpOnly; SameSite

    def parse_path_and_query(self):
        parsed = urllib.parse.urlparse(self.path)
        return parsed.path, parse_qs(parsed.query)

    # ------------------------------------------------------------------
    # GET routes
    # ------------------------------------------------------------------

    def do_GET(self):
        path, params = self.parse_path_and_query()

        routes = {
            "/":             self.route_index,
            "/search":       self.route_search_get,
            "/login":        self.route_login_get,
            "/logout":       self.route_logout,
            "/profile":      self.route_profile,
            "/comments":     self.route_comments_get,
            "/admin":        self.route_admin,
            "/static/":      self.route_static_listing,
            "/.env":         self.route_env_file,
            "/.git/config":  self.route_git_config,
            "/robots.txt":   self.route_robots,
            "/api/users":    self.route_api_users,
        }

        # Profile with ID: /profile/1, /profile/2 — IDOR
        if re.match(r"^/profile/\d+$", path):
            return self.route_profile_id(int(path.split("/")[-1]))

        # Static files with directory listing
        if path.startswith("/static/"):
            return self.route_static_listing()

        handler = routes.get(path)
        if handler:
            handler()
        else:
            self.send_html(render_template("index.html", {"message": "Page not found", "query": ""}), 404)

    def route_index(self):
        session = self.get_session()
        user = session.get("username", "")
        html = render_template("index.html", {
            "username": html_escape(user) if user else "Guest",
            "message": "",
            "query": "",
        })
        self.send_html(html)

    def route_search_get(self):
        path, params = self.parse_path_and_query()
        query = params.get("q", "")

        # INTENTIONAL SQLi + XSS: query is reflected and processed without sanitization
        sqli_result = simulate_sqli(query)
        result_text = sqli_result["response"] if sqli_result["response"] else "Enter a search term above."

        # INTENTIONAL XSS: query reflected into page without encoding
        html = render_template("search.html", {
            "query": query,           # NOT escaped — reflected XSS
            "result": result_text,    # May contain SQLi feedback
            "sqli_type": sqli_result.get("type") or "",
        })
        self.send_html(html)

    def route_login_get(self):
        # INTENTIONAL: No CSRF token in form
        html = render_template("login.html", {"error": "", "username": ""})
        self.send_html(html)

    def route_logout(self):
        cookies = self.headers.get("Cookie", "")
        for part in cookies.split(";"):
            part = part.strip()
            if part.startswith("session="):
                token = part[8:]
                SESSIONS.pop(token, None)
        self.send_redirect("/login")

    def route_profile(self):
        """
        /profile — shows current user's profile.
        /profile/N — IDOR: anyone can view any profile by ID without auth check.
        """
        session = self.get_session()
        if not session:
            return self.send_redirect("/login")
        user = session.get("username", "guest")
        user_data = USERS.get(user, {})
        html = render_template("profile.html", {
            "username": html_escape(user),
            "email": html_escape(user_data.get("email", "")),
            "role": html_escape(user_data.get("role", "user")),
            "id": user_data.get("id", "?"),
        })
        self.send_html(html)

    def route_profile_id(self, user_id: int):
        """
        INTENTIONAL IDOR: /profile/<id> returns any user's data without auth.
        """
        target = next((u for u in USERS.values() if u["id"] == user_id), None)
        if not target:
            self.send_html("<h2>User not found</h2>", 404)
            return
        name = next((k for k, v in USERS.items() if v["id"] == user_id), "unknown")
        # INTENTIONAL: exposes private data without authentication
        html = render_template("profile.html", {
            "username": name,
            "email": target["email"],    # exposed without auth check
            "role": target["role"],
            "id": target["id"],
        })
        self.send_html(html)

    def route_comments_get(self):
        """Stored XSS demo — comments are stored and reflected without sanitization."""
        comments_html = ""
        for c in COMMENTS:
            # INTENTIONAL stored XSS: comment stored and rendered unescaped
            comments_html += f"<div class='comment'><strong>{c['author']}</strong>: {c['text']}</div>\n"
        if not comments_html:
            comments_html = "<p>No comments yet.</p>"
        html = f"""<!DOCTYPE html><html><head><title>Comments</title></head><body>
<h2>Comments (Vulnerable to Stored XSS)</h2>
{comments_html}
<form method="POST" action="/comments">
  <input name="author" placeholder="Your name" required>
  <textarea name="text" placeholder="Your comment" required></textarea>
  <button type="submit">Post</button>
</form>
<a href="/">Home</a>
</body></html>"""
        self.send_html(html)

    def route_admin(self):
        """INTENTIONAL: Admin panel accessible to anyone — broken access control."""
        session = self.get_session()
        # INTENTIONAL: no role check — any authenticated OR unauthenticated user can access
        user_list = json.dumps(
            {k: {"id": v["id"], "email": v["email"], "role": v["role"]} for k, v in USERS.items()},
            indent=2
        )
        html = f"""<!DOCTYPE html><html><head><title>Admin Panel</title></head><body>
<h2>Admin Panel — User Database (No Auth Check)</h2>
<pre>{user_list}</pre>
<p style="color:red">VULNERABILITY: This page is accessible without authentication or role check.</p>
<a href="/">Home</a>
</body></html>"""
        self.send_html(html)

    def route_static_listing(self):
        """INTENTIONAL: Directory listing enabled."""
        files = ["index.html", "style.css", "app.js", "backup_2024.sql", "config.bak"]
        items = "\n".join(f'<li><a href="/static/{f}">{f}</a></li>' for f in files)
        html = f"""<!DOCTYPE html><html><head><title>Index of /static/</title></head><body>
<h2>Index of /static/</h2>
<ul>{items}</ul>
<p style="color:red">VULNERABILITY: Directory listing is enabled — exposes internal files.</p>
</body></html>"""
        self.send_html(html)

    def route_env_file(self):
        """INTENTIONAL: .env file publicly accessible."""
        content = (
            "# Application Environment Configuration\n"
            "APP_ENV=production\n"
            "SECRET_KEY=supersecretkey12345\n"
            "DB_HOST=localhost\n"
            "DB_PORT=3306\n"
            "DB_NAME=webapp_db\n"
            "DB_USER=webapp_user\n"
            "DB_PASSWORD=P@ssw0rd123!\n"
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
            "STRIPE_SECRET_KEY=sk_live_examplekeyhere\n"
            "MAIL_PASSWORD=smtp_password_here\n"
            "DEBUG=True\n"
        )
        body = content.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def route_git_config(self):
        """INTENTIONAL: .git/config file publicly accessible."""
        content = (
            "[core]\n"
            "\trepositoryformatversion = 0\n"
            "\tfilemode = true\n"
            "\tbare = false\n"
            "\tlogallrefupdates = true\n"
            "[remote \"origin\"]\n"
            "\turl = https://github.com/internal/webapp-private.git\n"
            "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
            "[branch \"main\"]\n"
            "\tremote = origin\n"
            "\tmerge = refs/heads/main\n"
            "[user]\n"
            "\tname = Deploy Bot\n"
            "\temail = deploy@example-internal.com\n"
        )
        body = content.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def route_robots(self):
        content = (
            "User-agent: *\n"
            "Disallow: /admin/\n"
            "Disallow: /backup/\n"
            "Disallow: /internal/\n"
            "Disallow: /api/v1/\n"
            "# These are sensitive paths — don't index them!\n"
        )
        body = content.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def route_api_users(self):
        """INTENTIONAL: API endpoint exposes all user data without authentication."""
        data = {k: {"id": v["id"], "email": v["email"], "role": v["role"], "password_hint": v["password"][:3] + "***"}
                for k, v in USERS.items()}
        self.send_json({"users": data, "total": len(data)})

    # ------------------------------------------------------------------
    # POST routes
    # ------------------------------------------------------------------

    def do_POST(self):
        path, _ = self.parse_path_and_query()
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length) if content_length > 0 else b""

        routes = {
            "/login":    lambda: self.route_login_post(body),
            "/search":   lambda: self.route_search_post(body),
            "/comments": lambda: self.route_comments_post(body),
        }
        handler = routes.get(path)
        if handler:
            handler()
        else:
            self.send_html("<h2>Not Found</h2>", 404)

    def route_login_post(self, body: bytes):
        """
        INTENTIONAL auth weaknesses:
          - No CSRF token check
          - No rate limiting
          - Hardcoded weak credentials
          - Predictable session token (just username)
          - No account lockout
        """
        data = parse_post_body(body)
        username = data.get("username", "")
        password = data.get("password", "")

        user = USERS.get(username)
        if user and user["password"] == password:
            # INTENTIONAL: predictable session token
            token = f"sess_{username}_token"
            SESSIONS[token] = {"username": username, "role": user["role"]}
            # INTENTIONAL: cookie set without Secure; HttpOnly; SameSite
            cookie = self.set_session_cookie(token)
            self.send_response(302)
            self.send_header("Location", "/profile")
            self.send_header("Set-Cookie", cookie)  # Insecure cookie
            self.end_headers()
        else:
            html = render_template("login.html", {
                "error": f"Invalid credentials for user: {username}",  # INTENTIONAL: username enumeration
                "username": username,
            })
            self.send_html(html)

    def route_search_post(self, body: bytes):
        data = parse_post_body(body)
        query = data.get("q", "")
        self.send_redirect(f"/search?q={urllib.parse.quote(query)}")

    def route_comments_post(self, body: bytes):
        """INTENTIONAL stored XSS: stores comment content without sanitization."""
        data = parse_post_body(body)
        author = data.get("author", "Anonymous")
        text = data.get("text", "")
        if author or text:
            COMMENTS.append({"author": author, "text": text})  # No sanitization
        self.send_redirect("/comments")


# ---------------------------------------------------------------------------
# Server lifecycle
# ---------------------------------------------------------------------------

class VulnerableServer:
    """Manages the lifecycle of the intentionally vulnerable HTTP server."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8080):
        self.host = host
        self.port = port
        self._server: HTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self, blocking: bool = False):
        """Start the vulnerable server."""
        self._server = HTTPServer((self.host, self.port), VulnerableHandler)
        if blocking:
            print(f"[VulnServer] Listening on http://{self.host}:{self.port}")
            print("[VulnServer] ⚠  FOR TESTING ONLY — intentional vulnerabilities present.")
            try:
                self._server.serve_forever()
            except KeyboardInterrupt:
                pass
        else:
            self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
            self._thread.start()

    def stop(self):
        """Stop the server."""
        if self._server:
            self._server.shutdown()
            self._server = None

    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *_):
        self.stop()


def run_server(host: str = "127.0.0.1", port: int = 8080):
    """Start the server in blocking mode (for direct script execution)."""
    srv = VulnerableServer(host, port)
    srv.start(blocking=True)


if __name__ == "__main__":
    run_server()
