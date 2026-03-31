"""
CSRF (Cross-Site Request Forgery) Detector
============================================
Detects forms that lack CSRF protection tokens.

Detection methods:
  - Identifies all HTML forms on crawled pages
  - Checks for absence of CSRF token fields (hidden inputs)
  - Verifies token field names match known CSRF patterns
  - Flags state-changing forms (POST) without tokens as vulnerable

OWASP Top 10 2021: A01 - Broken Access Control
CWE-352: Cross-Site Request Forgery

Author  : Edward Marez
Course  : CSIS-3385 Database and Web Vulnerability and Security (ACC)
License : MIT
"""

from __future__ import annotations

import re
from .base_scanner import BaseScanner


class CSRFScanner(BaseScanner):
    """
    CSRF vulnerability scanner.

    Examines HTML forms for missing or weak CSRF token protection.
    """

    name = "CSRFScanner"
    description = "CSRF token absence detection in state-changing forms"
    owasp_category = "A01: Broken Access Control"

    # Patterns that indicate a CSRF token field is present
    CSRF_TOKEN_NAMES = re.compile(
        r"(csrf|_token|authenticity_token|__requestverificationtoken|"
        r"nonce|xsrf|anti.?forgery|sync.?token)",
        re.IGNORECASE,
    )

    # Form action patterns that indicate state-changing actions
    STATE_CHANGING_PATTERNS = re.compile(
        r"(login|logout|password|signup|register|update|delete|"
        r"transfer|payment|order|admin|settings|profile|comment|post|submit)",
        re.IGNORECASE,
    )

    def scan(self, target: str, crawled_data: dict | None = None) -> list[dict]:
        self.start_scan()

        pages_to_check: list[tuple[str, str]] = []  # (url, body)

        if crawled_data:
            for page in crawled_data.get("pages", []):
                pages_to_check.append((page.get("url", ""), page.get("body", "")))
        else:
            # Fetch target pages directly
            for path in ["/", "/login", "/register", "/profile", "/settings"]:
                url = target.rstrip("/") + path
                resp = self.get(url)
                if not resp.get("error") and resp.get("body"):
                    pages_to_check.append((url, resp["body"]))

        for url, body in pages_to_check:
            self._analyze_forms(url, body)

        return self.end_scan()

    def _analyze_forms(self, url: str, body: str) -> None:
        """Extract all forms from page HTML and check each for CSRF protection."""
        # Simple regex-based form extraction (sufficient for test server)
        form_pattern = re.compile(
            r"<form\b([^>]*)>(.*?)</form>",
            re.IGNORECASE | re.DOTALL,
        )
        for form_match in form_pattern.finditer(body):
            form_attrs = form_match.group(1)
            form_body  = form_match.group(2)
            self._check_form(url, form_attrs, form_body)

    def _check_form(self, page_url: str, form_attrs: str, form_body: str) -> None:
        """Check a single form for CSRF protection."""
        # Determine method (default GET for HTML forms, but GET forms are less critical)
        method_match = re.search(r'method\s*=\s*["\']?(\w+)', form_attrs, re.IGNORECASE)
        method = method_match.group(1).upper() if method_match else "GET"

        # Determine action
        action_match = re.search(r'action\s*=\s*["\']([^"\']*)["\']', form_attrs, re.IGNORECASE)
        action = action_match.group(1) if action_match else page_url

        # Gather all hidden inputs
        hidden_inputs = re.findall(
            r'<input[^>]+type\s*=\s*["\']?hidden["\']?[^>]*>',
            form_body,
            re.IGNORECASE,
        )

        # Check hidden input names for CSRF token patterns
        has_csrf_token = False
        token_field_name = None
        for inp in hidden_inputs:
            name_match = re.search(r'name\s*=\s*["\']?([^"\'>\s]+)', inp, re.IGNORECASE)
            if name_match:
                field_name = name_match.group(1)
                if self.CSRF_TOKEN_NAMES.search(field_name):
                    has_csrf_token = True
                    token_field_name = field_name
                    break

        # Also check for meta tags with CSRF info (some frameworks)
        if not has_csrf_token:
            meta_pattern = re.compile(
                r'<meta[^>]+name\s*=\s*["\']?csrf[^>]*>',
                re.IGNORECASE,
            )
            # Meta tags are page-level; this is form-level check, so skip for now

        # Determine severity: POST forms without CSRF tokens are most critical
        is_state_changing = method == "POST" or self.STATE_CHANGING_PATTERNS.search(action)

        if not has_csrf_token:
            if method == "POST" and is_state_changing:
                severity = "high"
                title = f"CSRF: No token in POST form (action: {action or page_url!r})"
                description = (
                    f"A state-changing POST form at {page_url} (action: {action}) "
                    "does not include a CSRF token. An attacker could trick an "
                    "authenticated user's browser into submitting this form silently "
                    "from a third-party website."
                )
            elif method == "POST":
                severity = "medium"
                title = f"CSRF: POST form lacks CSRF token at {page_url}"
                description = (
                    f"A POST form at {page_url} (action: {action}) has no CSRF token."
                )
            else:
                # GET forms are less critical (no side effects expected per HTTP spec)
                severity = "low"
                title = f"CSRF: GET form without token at {page_url}"
                description = (
                    f"A GET form at {page_url} lacks CSRF protection. "
                    "While GET requests should be idempotent, this may still be exploitable "
                    "if the server performs state changes on GET."
                )

            # Extract form summary for evidence
            fields_found = re.findall(r'name\s*=\s*["\']?([^"\'>\s]+)', form_body, re.IGNORECASE)
            evidence = (
                f"Method: {method} | Action: {action} | "
                f"Fields: {fields_found[:6]} | No CSRF token found"
            )

            self.add_finding(
                title=title,
                severity=severity,
                description=description,
                url=page_url,
                owasp="A01:2021 - Broken Access Control",
                cwe="CWE-352: Cross-Site Request Forgery (CSRF)",
                evidence=evidence,
                remediation=(
                    "Implement synchronizer token pattern: generate a unique, unpredictable CSRF "
                    "token per session, include it as a hidden field in every state-changing form, "
                    "and validate it server-side on every POST/PUT/DELETE/PATCH request. "
                    "Alternatively use the Double Submit Cookie pattern or SameSite cookie attribute."
                ),
            )
        else:
            # Token present — note it for info
            self._log(f"CSRF token found (field: {token_field_name}) on form at {page_url}")
