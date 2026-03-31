"""
Tests for the intentionally vulnerable web server.

Tests verify that the server:
  - Starts and responds on the expected port
  - Serves each expected page
  - Exposes expected vulnerabilities (for scanner regression testing)

Author  : Edward Marez
Course  : CSIS-3385 Database and Web Vulnerability and Security (ACC)
"""

import time
import unittest
import urllib.request
import urllib.error

from webvulnscanner.vuln_server import VulnerableServer

BASE = "http://127.0.0.1"
PORT = 18081  # Use non-standard port to avoid conflicts


def get(path: str) -> tuple[int, str, dict]:
    """Helper: GET a path, return (status, body, headers)."""
    url = f"{BASE}:{PORT}{path}"
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status, r.read().decode("utf-8", errors="replace"), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace"), dict(e.headers)


class TestVulnerableServerLifecycle(unittest.TestCase):
    """Test server starts and stops cleanly."""

    @classmethod
    def setUpClass(cls):
        cls.server = VulnerableServer(host="127.0.0.1", port=PORT)
        cls.server.start()
        time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def test_server_responds_on_root(self):
        status, body, _ = get("/")
        self.assertEqual(status, 200)
        self.assertIn("VulnApp", body)

    def test_index_contains_vulnerability_list(self):
        status, body, _ = get("/")
        self.assertIn("Broken Access Control", body)
        self.assertIn("Injection", body)

    def test_search_page_accessible(self):
        status, body, _ = get("/search")
        self.assertEqual(status, 200)

    def test_login_page_accessible(self):
        status, body, _ = get("/login")
        self.assertEqual(status, 200)
        self.assertIn("<form", body)

    def test_env_file_exposed(self):
        """INTENTIONAL vulnerability — .env must be accessible."""
        status, body, _ = get("/.env")
        self.assertEqual(status, 200)
        self.assertIn("DB_PASSWORD", body)
        self.assertIn("SECRET_KEY", body)

    def test_git_config_exposed(self):
        """INTENTIONAL vulnerability — .git/config must be accessible."""
        status, body, _ = get("/.git/config")
        self.assertEqual(status, 200)
        self.assertIn("[core]", body)

    def test_static_directory_listing(self):
        """INTENTIONAL vulnerability — directory listing enabled."""
        status, body, _ = get("/static/")
        self.assertEqual(status, 200)
        self.assertIn("Index of", body)

    def test_admin_panel_no_auth(self):
        """INTENTIONAL vulnerability — admin accessible without auth."""
        status, body, _ = get("/admin")
        self.assertEqual(status, 200)
        self.assertIn("admin", body.lower())

    def test_idor_profile_accessible(self):
        """INTENTIONAL IDOR — /profile/1, /profile/2 accessible without auth."""
        status1, body1, _ = get("/profile/1")
        status2, body2, _ = get("/profile/2")
        self.assertEqual(status1, 200)
        self.assertEqual(status2, 200)
        self.assertIn("admin", body1)
        self.assertIn("alice", body2)

    def test_search_reflects_input(self):
        """INTENTIONAL reflected XSS — input reflected without encoding."""
        status, body, _ = get("/search?q=testinput123")
        self.assertEqual(status, 200)
        self.assertIn("testinput123", body)

    def test_sqli_error_simulation(self):
        """INTENTIONAL SQLi — single quote triggers error message."""
        status, body, _ = get("/search?q='")
        self.assertEqual(status, 200)
        self.assertIn("SQL syntax", body)

    def test_missing_security_headers(self):
        """INTENTIONAL — security headers must be absent."""
        _, _, headers = get("/")
        header_keys = [k.lower() for k in headers.keys()]
        self.assertNotIn("content-security-policy", header_keys)
        self.assertNotIn("x-frame-options", header_keys)
        self.assertNotIn("x-content-type-options", header_keys)

    def test_server_version_disclosure(self):
        """INTENTIONAL — server version must be disclosed in headers."""
        _, _, headers = get("/")
        server_header = headers.get("Server", headers.get("server", ""))
        self.assertIn("Apache", server_header)

    def test_api_users_exposed(self):
        """INTENTIONAL — API user data accessible without authentication."""
        status, body, _ = get("/api/users")
        self.assertEqual(status, 200)
        self.assertIn("admin", body)

    def test_robots_txt(self):
        status, body, _ = get("/robots.txt")
        self.assertEqual(status, 200)
        self.assertIn("Disallow", body)

    def test_login_form_no_csrf_token(self):
        """INTENTIONAL — login form must NOT have a CSRF token."""
        status, body, _ = get("/login")
        import re
        # Should not find any hidden input with csrf in name
        hidden_inputs = re.findall(r'<input[^>]+type\s*=\s*["\']?hidden["\']?[^>]*>', body, re.IGNORECASE)
        csrf_fields = [
            inp for inp in hidden_inputs
            if re.search(r'name\s*=\s*["\']?[^"\'>\s]*csrf', inp, re.IGNORECASE)
        ]
        self.assertEqual(len(csrf_fields), 0, "Login form should NOT have a CSRF token (intentional vulnerability)")


class TestVulnerableServerContext(unittest.TestCase):
    """Test using context manager interface."""

    def test_context_manager(self):
        with VulnerableServer("127.0.0.1", PORT + 1) as srv:
            self.assertEqual(srv.base_url(), f"http://127.0.0.1:{PORT + 1}")
            import urllib.request
            with urllib.request.urlopen(f"http://127.0.0.1:{PORT + 1}/", timeout=3) as r:
                self.assertEqual(r.status, 200)


if __name__ == "__main__":
    unittest.main()
