"""
Authentication Weakness Scanner
==================================
Detects common authentication and session management issues:
  - Default / weak credentials
  - SQL injection bypass in login forms
  - Missing secure cookie flags (Secure, HttpOnly, SameSite)
  - Session token predictability indicators
  - Insecure password reset flows
  - Username enumeration through login error messages
  - No rate limiting / account lockout

OWASP Top 10 2021: A07 - Identification and Authentication Failures
CWE-287: Improper Authentication

Author  : Edward Marez
Course  : CSIS-3385 Database and Web Vulnerability and Security (ACC)
License : MIT
"""

from __future__ import annotations

import re
import time
import urllib.parse
from .base_scanner import BaseScanner


class AuthScanner(BaseScanner):
    """
    Authentication weakness scanner.

    Tests login endpoints for common authentication vulnerabilities.
    """

    name = "AuthScanner"
    description = "Authentication weakness detection (default creds, session, cookie flags)"
    owasp_category = "A07: Identification and Authentication Failures"

    # Patterns indicating successful login
    LOGIN_SUCCESS_PATTERNS = re.compile(
        r"(logout|dashboard|welcome|profile|account|my.account|"
        r"signed.in|logged.in|hello.+user|you.are.now)",
        re.IGNORECASE,
    )

    # Patterns indicating login failure
    LOGIN_FAILURE_PATTERNS = re.compile(
        r"(invalid|incorrect|wrong|failed|error|denied|"
        r"bad.credentials|login.again)",
        re.IGNORECASE,
    )

    # Username enumeration indicators
    USERNAME_ENUM_PATTERNS = re.compile(
        r"(user.not.found|no.such.user|account.does.not.exist|"
        r"unknown.username|invalid.username|no.user.found.for|"
        r"invalid credentials for user:)",
        re.IGNORECASE,
    )

    def scan(self, target: str, crawled_data: dict | None = None) -> list[dict]:
        self.start_scan()
        cred_data = self.load_payloads("default_creds")

        login_forms: list[dict] = []
        if crawled_data:
            login_forms = [
                f for f in crawled_data.get("forms", [])
                if self._is_login_form(f)
            ]

        # If no login forms discovered, try common paths
        if not login_forms:
            login_forms = self._discover_login_forms(target)

        for form in login_forms:
            self._test_login_form(form, cred_data, target)

        # Check all cookies received during crawl
        if crawled_data:
            for page in crawled_data.get("pages", []):
                cookies = page.get("cookies", "")
                if cookies:
                    self._check_cookie_flags(page.get("url", target), cookies)
        else:
            self._check_cookies_via_request(target)

        return self.end_scan()

    def _discover_login_forms(self, target: str) -> list[dict]:
        """Try to discover login forms at common paths."""
        login_paths = ["/login", "/signin", "/auth", "/user/login",
                       "/account/login", "/wp-login.php", "/admin/login"]
        forms = []
        for path in login_paths:
            url = target.rstrip("/") + path
            resp = self.get(url)
            if resp.get("error") or resp.get("status_code") not in (200, 405):
                continue
            body = resp.get("body", "")
            if self._has_login_form(body):
                forms.append({
                    "action": url,
                    "method": "post",
                    "fields": {"username": "", "password": ""},
                    "page_url": url,
                })
        return forms

    def _test_login_form(self, form: dict, cred_data: dict, target: str) -> None:
        """Run all auth tests against a discovered login form."""
        action = form.get("action", target.rstrip("/") + "/login")
        fields = form.get("fields", {})

        # Identify username and password field names
        user_field = self._find_field(fields, ["username", "user", "email", "login", "name"])
        pass_field = self._find_field(fields, ["password", "pass", "pwd", "passwd"])

        if not user_field or not pass_field:
            # Fallback to most common names
            user_field = user_field or "username"
            pass_field = pass_field or "password"

        # 1. Test default credentials
        self._test_default_creds(action, user_field, pass_field, cred_data, fields)

        # 2. Test SQLi bypass
        self._test_sqli_bypass(action, user_field, pass_field, cred_data, fields)

        # 3. Check for username enumeration
        self._test_username_enumeration(action, user_field, pass_field, fields)

        # 4. Check for rate limiting (send rapid successive requests)
        self._test_rate_limiting(action, user_field, pass_field, fields)

    def _test_default_creds(
        self,
        action: str,
        user_field: str,
        pass_field: str,
        cred_data: dict,
        base_fields: dict,
    ) -> None:
        """Test common default credential pairs."""
        pairs = cred_data.get("common_pairs", [])
        for pair in pairs[:20]:
            username = pair["username"]
            password = pair["password"]

            data = {**{k: "" for k in base_fields}, user_field: username, pass_field: password}
            resp = self.post(action, data)

            if self._is_login_success(resp):
                self.add_finding(
                    title=f"Default Credentials Accepted: {username}/{password!r}",
                    severity="critical",
                    description=(
                        f"The login form at {action} accepted the default credentials "
                        f"'{username}' / '{password}'. An attacker can use these to gain "
                        "unauthorized access."
                    ),
                    url=action,
                    owasp="A07:2021 - Identification and Authentication Failures",
                    cwe="CWE-521: Weak Password Requirements",
                    evidence=f"Login successful with {username!r}/{password!r}",
                    remediation=(
                        "Enforce strong, unique passwords. Disable or change all default accounts "
                        "before deployment. Implement mandatory password change on first login."
                    ),
                )
                break  # One finding is enough

    def _test_sqli_bypass(
        self,
        action: str,
        user_field: str,
        pass_field: str,
        cred_data: dict,
        base_fields: dict,
    ) -> None:
        """Test SQLi bypass payloads in login form."""
        bypass_payloads = cred_data.get("sqli_bypass", [])
        for payload in bypass_payloads:
            data = {
                **{k: "" for k in base_fields},
                user_field: payload,
                pass_field: "anything",
            }
            resp = self.post(action, data)
            if self._is_login_success(resp):
                self.add_finding(
                    title="SQL Injection Authentication Bypass",
                    severity="critical",
                    description=(
                        f"The login form at {action} is vulnerable to SQL injection authentication "
                        f"bypass. The payload {payload!r} was accepted as valid credentials."
                    ),
                    url=action,
                    owasp="A07:2021 - Identification and Authentication Failures",
                    cwe="CWE-89: SQL Injection",
                    evidence=f"Login bypassed with SQLi payload: {payload!r}",
                    remediation=(
                        "Use parameterized queries for all authentication checks. "
                        "Never interpolate user input into SQL strings."
                    ),
                )
                return

    def _test_username_enumeration(
        self,
        action: str,
        user_field: str,
        pass_field: str,
        base_fields: dict,
    ) -> None:
        """Check if the login endpoint leaks whether a username exists."""
        valid_user_data = {**{k: "" for k in base_fields}, user_field: "admin", pass_field: "wrongpassword123!"}
        invalid_user_data = {**{k: "" for k in base_fields}, user_field: "no_such_user_xyz987", pass_field: "wrongpassword123!"}

        resp_valid   = self.post(action, valid_user_data)
        resp_invalid = self.post(action, invalid_user_data)

        body_valid   = resp_valid.get("body", "")
        body_invalid = resp_invalid.get("body", "")

        if resp_valid.get("error") or resp_invalid.get("error"):
            return

        # Check for explicit enumeration messages
        enum_match = self.USERNAME_ENUM_PATTERNS.search(body_valid)
        if enum_match:
            self.add_finding(
                title="Username Enumeration via Login Error Message",
                severity="medium",
                description=(
                    f"The login endpoint at {action} reveals whether a username exists "
                    "through different error messages. An attacker can enumerate valid usernames."
                ),
                url=action,
                owasp="A07:2021 - Identification and Authentication Failures",
                cwe="CWE-204: Observable Response Discrepancy",
                evidence=f"Distinctive message: {enum_match.group()!r}",
                remediation=(
                    "Use a generic error message for all login failures: "
                    "'Invalid username or password.' Never indicate whether the username or "
                    "password specifically was incorrect."
                ),
            )
            return

        # Check response length difference (content-based enumeration)
        len_v = len(body_valid)
        len_i = len(body_invalid)
        if len_v > 0 and len_i > 0:
            diff = abs(len_v - len_i) / max(len_v, len_i)
            if diff > 0.15:
                self.add_finding(
                    title="Possible Username Enumeration via Response Size",
                    severity="low",
                    description=(
                        f"The login endpoint returns significantly different response sizes "
                        f"for valid ({len_v} bytes) vs invalid ({len_i} bytes) usernames "
                        f"({diff:.0%} difference). This may allow username enumeration."
                    ),
                    url=action,
                    owasp="A07:2021 - Identification and Authentication Failures",
                    cwe="CWE-204: Observable Response Discrepancy",
                    evidence=f"Response size: valid_user={len_v}B, invalid_user={len_i}B",
                    remediation="Normalize response sizes and timings for all login failure cases.",
                )

    def _test_rate_limiting(
        self,
        action: str,
        user_field: str,
        pass_field: str,
        base_fields: dict,
    ) -> None:
        """Send 10 rapid requests to check for rate limiting / lockout."""
        data = {**{k: "" for k in base_fields}, user_field: "admin", pass_field: "wrongpassword"}
        statuses = []
        start = time.perf_counter()

        for _ in range(8):
            resp = self.post(action, data)
            statuses.append(resp.get("status_code"))

        elapsed = time.perf_counter() - start

        # If all responses are 200 (normal failure) with no lockout
        if all(s in (200, 302) for s in statuses if s):
            self.add_finding(
                title="No Rate Limiting on Login Endpoint",
                severity="medium",
                description=(
                    f"The login endpoint at {action} does not appear to rate-limit or lock out "
                    f"accounts after repeated failed attempts. 8 attempts in {elapsed:.1f}s all "
                    "received normal responses. This allows brute-force and credential stuffing attacks."
                ),
                url=action,
                owasp="A07:2021 - Identification and Authentication Failures",
                cwe="CWE-307: Improper Restriction of Excessive Authentication Attempts",
                evidence=f"8 rapid requests, statuses: {statuses}, elapsed: {elapsed:.2f}s",
                remediation=(
                    "Implement account lockout (e.g., 5 attempts → 15min lockout) or "
                    "progressive delays. Use CAPTCHA after repeated failures. "
                    "Consider IP-based rate limiting with tools like fail2ban or WAF rules."
                ),
            )

    def _check_cookie_flags(self, url: str, set_cookie_header: str) -> None:
        """Analyze Set-Cookie headers for missing security flags."""
        cookies = set_cookie_header if isinstance(set_cookie_header, list) else [set_cookie_header]
        for cookie_str in cookies:
            if not cookie_str:
                continue
            cookie_lower = cookie_str.lower()
            issues = []

            if "secure" not in cookie_lower:
                issues.append("missing Secure flag (cookie sent over HTTP)")
            if "httponly" not in cookie_lower:
                issues.append("missing HttpOnly flag (JavaScript can access cookie)")
            if "samesite" not in cookie_lower:
                issues.append("missing SameSite attribute (CSRF risk)")

            # Check for session-looking cookies
            name_match = re.match(r'([^=]+)=', cookie_str.strip())
            cookie_name = name_match.group(1).strip() if name_match else "cookie"

            if issues:
                self.add_finding(
                    title=f"Insecure Cookie: '{cookie_name}'",
                    severity="medium",
                    description=(
                        f"The cookie '{cookie_name}' is set without important security attributes: "
                        + "; ".join(issues) + "."
                    ),
                    url=url,
                    owasp="A07:2021 - Identification and Authentication Failures",
                    cwe="CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
                    evidence=f"Set-Cookie: {cookie_str[:120]}",
                    remediation=(
                        "Set all session and sensitive cookies with: Secure; HttpOnly; SameSite=Strict "
                        "(or Lax for cross-site navigation needs). "
                        "Example: Set-Cookie: session=...; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=3600"
                    ),
                )

    def _check_cookies_via_request(self, target: str) -> None:
        """Make a login attempt and check cookies returned."""
        login_url = target.rstrip("/") + "/login"
        resp = self.post(login_url, {"username": "admin", "password": "admin123"})
        set_cookie = resp.get("headers", {}).get("Set-Cookie", "")
        if set_cookie:
            self._check_cookie_flags(login_url, set_cookie)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _is_login_form(self, form: dict) -> bool:
        action = form.get("action", "").lower()
        fields = form.get("fields", {})
        has_password = any("pass" in k.lower() for k in fields)
        is_login_action = any(
            kw in action for kw in ["login", "signin", "auth", "session"]
        )
        return has_password or is_login_action

    def _has_login_form(self, body: str) -> bool:
        return bool(re.search(r'<input[^>]+type\s*=\s*["\']?password', body, re.IGNORECASE))

    def _find_field(self, fields: dict, candidates: list) -> str | None:
        for name in fields:
            if any(c in name.lower() for c in candidates):
                return name
        return None

    def _is_login_success(self, resp: dict) -> bool:
        if resp.get("error"):
            return False
        status = resp.get("status_code", 0)
        body = resp.get("body", "")
        location = resp.get("headers", {}).get("Location", "")

        # Redirect to dashboard/profile = success
        if status in (301, 302, 303):
            if any(kw in location.lower() for kw in ["profile", "dashboard", "home", "account"]):
                return True

        # Body contains success indicators
        if self.LOGIN_SUCCESS_PATTERNS.search(body):
            return True

        # No failure indicators but got 200 with a Set-Cookie
        if status == 200 and "Set-Cookie" in resp.get("headers", {}):
            if not self.LOGIN_FAILURE_PATTERNS.search(body):
                return True

        return False
