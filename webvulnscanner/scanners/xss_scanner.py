"""
Cross-Site Scripting (XSS) Scanner
=====================================
Detects:
  - Reflected XSS: payload echoed back in response without encoding
  - Stored XSS: payload stored and later reflected
  - DOM-based XSS indicators: URL fragment-based sinks in JavaScript

OWASP Top 10 2021: A03 - Injection
CWE-79: Improper Neutralization of Input During Web Page Generation

Author  : Edward Marez
Course  : CSIS-3385 Database and Web Vulnerability and Security (ACC)
License : MIT
"""

from __future__ import annotations

import re
import urllib.parse
from .base_scanner import BaseScanner
from ..utils import add_param, extract_params


class XSSScanner(BaseScanner):
    """
    XSS vulnerability scanner.

    Uses a unique probe string injected via various payload vectors to detect
    reflected XSS, and checks stored endpoints for payload persistence.
    """

    name = "XSSScanner"
    description = "Cross-site scripting detection (reflected, stored, DOM indicators)"
    owasp_category = "A03: Injection"

    # Unique probe marker embedded in payloads for reliable detection
    PROBE_MARKER = "WVST_XSS_9z3m"

    # Payloads that include the probe marker for detection
    PROBE_PAYLOADS = [
        f"<script>alert('{PROBE_MARKER}')</script>",
        f"<img src=x onerror=alert('{PROBE_MARKER}')>",
        f"<svg onload=alert('{PROBE_MARKER}')>",
        f"\">{PROBE_MARKER}<script>alert(1)</script>",
        f"'{PROBE_MARKER}<script>alert(1)</script>",
        f"</title>{PROBE_MARKER}<script>alert(1)</script>",
        f"<body onload=alert('{PROBE_MARKER}')>",
        f"javascript:alert('{PROBE_MARKER}')",
    ]

    # DOM sink patterns that suggest client-side XSS risk
    DOM_SINK_PATTERNS = [
        re.compile(r"document\.write\s*\(", re.IGNORECASE),
        re.compile(r"innerHTML\s*=", re.IGNORECASE),
        re.compile(r"outerHTML\s*=", re.IGNORECASE),
        re.compile(r"\.html\s*\(", re.IGNORECASE),
        re.compile(r"eval\s*\(", re.IGNORECASE),
        re.compile(r"window\.location\s*=", re.IGNORECASE),
        re.compile(r"location\.href\s*=", re.IGNORECASE),
        re.compile(r"location\.replace\s*\(", re.IGNORECASE),
        re.compile(r"setTimeout\s*\(\s*[\"']", re.IGNORECASE),
        re.compile(r"setInterval\s*\(\s*[\"']", re.IGNORECASE),
    ]

    # Source patterns (DOM XSS — tainted user-controlled data)
    DOM_SOURCE_PATTERNS = [
        re.compile(r"location\.hash", re.IGNORECASE),
        re.compile(r"location\.search", re.IGNORECASE),
        re.compile(r"document\.referrer", re.IGNORECASE),
        re.compile(r"window\.name", re.IGNORECASE),
        re.compile(r"URLSearchParams", re.IGNORECASE),
    ]

    def scan(self, target: str, crawled_data: dict | None = None) -> list[dict]:
        self.start_scan()
        payload_data = self.load_payloads("xss_payloads")

        all_payloads = (
            payload_data.get("basic_script", [])[:5]
            + payload_data.get("event_handlers", [])[:5]
            + payload_data.get("encoded", [])[:3]
            + self.PROBE_PAYLOADS
        )

        urls_to_test: list[str] = []
        forms_to_test: list[dict] = []

        if crawled_data:
            urls_to_test = crawled_data.get("urls_with_params", [])
            forms_to_test = crawled_data.get("forms", [])
            # Also check all pages for DOM sinks
            for page in crawled_data.get("pages", []):
                self._check_dom_sinks(page.get("url", ""), page.get("body", ""))
        else:
            urls_to_test = [target + "/search?q=test"]

        # Reflected XSS via URL parameters
        for url in urls_to_test:
            params = extract_params(url)
            for param in params:
                self._test_reflected_url(url, param, all_payloads)

        # Reflected + Stored XSS via forms
        for form in forms_to_test:
            self._test_form_xss(form, all_payloads, payload_data, stored_check_urls=urls_to_test)

        return self.end_scan()

    def _test_reflected_url(self, url: str, param: str, payloads: list) -> None:
        """Test a URL parameter for reflected XSS."""
        for payload in payloads:
            test_url = add_param(url, param, payload)
            resp = self.get(test_url)
            if resp.get("error"):
                continue

            reflected = self._check_reflected(resp["body"], payload)
            if reflected:
                self.add_finding(
                    title=f"Reflected XSS in URL parameter '{param}'",
                    severity="high",
                    description=(
                        f"The application reflects user-supplied input from parameter '{param}' "
                        "into the HTML response without proper HTML encoding. An attacker can "
                        "craft a malicious URL that executes arbitrary JavaScript in the victim's browser."
                    ),
                    url=test_url,
                    owasp="A03:2021 - Injection",
                    cwe="CWE-79: Improper Neutralization of Input During Web Page Generation",
                    evidence=f"Payload: {payload!r} | Reflected: {reflected!r}",
                    remediation=(
                        "Apply context-aware output encoding for all user-supplied data rendered in HTML. "
                        "Use a templating engine with auto-escaping enabled. "
                        "Implement a Content-Security-Policy header to restrict inline script execution."
                    ),
                )
                break  # One finding per param is enough

    def _test_form_xss(
        self,
        form: dict,
        payloads: list,
        payload_data: dict,
        stored_check_urls: list,
    ) -> None:
        """Test form fields for reflected and stored XSS."""
        action = form.get("action", "")
        method = form.get("method", "get").lower()
        fields = form.get("fields", {})

        if not action or not fields:
            return

        for field_name in fields:
            for payload in payloads[:8]:
                inject_data = {k: "test_value" for k in fields}
                inject_data[field_name] = payload

                if method == "post":
                    resp = self.post(action, inject_data)
                else:
                    test_url = action + "?" + urllib.parse.urlencode(inject_data)
                    resp = self.get(test_url)

                if resp.get("error"):
                    continue

                # Check for reflected XSS
                reflected = self._check_reflected(resp["body"], payload)
                if reflected:
                    self.add_finding(
                        title=f"Reflected XSS in form field '{field_name}'",
                        severity="high",
                        description=(
                            f"Form field '{field_name}' at {action} reflects unsanitized input "
                            "in the server response."
                        ),
                        url=action,
                        owasp="A03:2021 - Injection",
                        cwe="CWE-79: Improper Neutralization of Input During Web Page Generation",
                        evidence=f"Field: {field_name}, Payload: {payload!r}",
                        remediation=(
                            "HTML-encode all user input before rendering in responses. "
                            "Use Content-Security-Policy and validate/sanitize all inputs server-side."
                        ),
                    )
                    break

                # Check for stored XSS — probe marker persists across requests
                if self.PROBE_MARKER in payload:
                    for check_url in stored_check_urls[:3]:
                        check_resp = self.get(check_url)
                        if not check_resp.get("error") and self.PROBE_MARKER in check_resp.get("body", ""):
                            self.add_finding(
                                title=f"Stored XSS via form field '{field_name}'",
                                severity="critical",
                                description=(
                                    f"The XSS probe payload injected into '{field_name}' was found "
                                    f"persisted and rendered at {check_url}. This is a stored "
                                    "(persistent) XSS vulnerability."
                                ),
                                url=check_url,
                                owasp="A03:2021 - Injection",
                                cwe="CWE-79: Improper Neutralization of Input During Web Page Generation",
                                evidence=f"Probe marker {self.PROBE_MARKER!r} found in stored response",
                                remediation=(
                                    "Sanitize all stored user input using a library like DOMPurify (client-side) "
                                    "or Bleach (server-side). Apply HTML encoding on output. "
                                    "Use a strict Content-Security-Policy."
                                ),
                            )
                            return

    def _check_reflected(self, body: str, payload: str) -> str | None:
        """
        Check if the payload (or a recognizable portion) appears unencoded in the response.
        Returns the matching snippet or None.
        """
        # Check for probe marker
        if self.PROBE_MARKER in payload and self.PROBE_MARKER in body:
            idx = body.find(self.PROBE_MARKER)
            return body[max(0, idx - 10): idx + len(self.PROBE_MARKER) + 20]

        # Check for unencoded < or > tags from script/event payloads
        if "<script" in payload.lower():
            if "<script" in body.lower():
                idx = body.lower().find("<script")
                return body[idx: idx + 60]

        if "onerror=" in payload.lower() and "onerror=" in body.lower():
            idx = body.lower().find("onerror=")
            return body[idx: idx + 60]

        if "onload=" in payload.lower() and "onload=" in body.lower():
            idx = body.lower().find("onload=")
            return body[idx: idx + 60]

        return None

    def _check_dom_sinks(self, url: str, body: str) -> None:
        """Check a page's JavaScript for dangerous DOM sinks combined with user sources."""
        if not body:
            return

        has_source = any(p.search(body) for p in self.DOM_SOURCE_PATTERNS)
        if not has_source:
            return

        for sink_pattern in self.DOM_SINK_PATTERNS:
            m = sink_pattern.search(body)
            if m:
                self.add_finding(
                    title="Potential DOM-based XSS Sink Detected",
                    severity="medium",
                    description=(
                        f"The page at {url} contains JavaScript that reads from a user-controlled "
                        f"source (e.g., location.hash, location.search) and passes data to a "
                        f"dangerous DOM sink ({m.group()!r}). This may allow DOM-based XSS."
                    ),
                    url=url,
                    owasp="A03:2021 - Injection",
                    cwe="CWE-79: Improper Neutralization of Input During Web Page Generation",
                    evidence=f"Sink: {m.group()!r} found on page with user-controlled source",
                    remediation=(
                        "Avoid passing user-controlled data to dangerous DOM sinks. "
                        "Use textContent instead of innerHTML. Sanitize with DOMPurify before "
                        "assigning to innerHTML. Implement a strict Content-Security-Policy."
                    ),
                )
                break  # One DOM finding per page
