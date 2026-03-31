"""
HTTP Security Header Analyzer
================================
Checks for missing or misconfigured HTTP security headers:
  - Content-Security-Policy (CSP)
  - X-Frame-Options
  - HTTP Strict Transport Security (HSTS)
  - X-Content-Type-Options
  - Referrer-Policy
  - Permissions-Policy
  - X-XSS-Protection (legacy but common)
  - Cache-Control for sensitive pages
  - Server / X-Powered-By (information disclosure)
  - Access-Control-Allow-Origin (overly permissive CORS)

OWASP Top 10 2021: A05 - Security Misconfiguration
CWE-693: Protection Mechanism Failure

Author  : Edward Marez
Course  : CSIS-3385 Database and Web Vulnerability and Security (ACC)
License : MIT
"""

from __future__ import annotations

import re
from .base_scanner import BaseScanner


class HeaderScanner(BaseScanner):
    """
    HTTP security header analyzer.

    Fetches the target URL and analyzes response headers for security
    misconfigurations. Also checks a set of sub-pages when crawl data is available.
    """

    name = "HeaderScanner"
    description = "HTTP security header analysis (CSP, HSTS, X-Frame-Options, etc.)"
    owasp_category = "A05: Security Misconfiguration"

    # Header checks: (header_name_lower, severity, title, description, cwe, remediation)
    REQUIRED_HEADERS = [
        {
            "name": "content-security-policy",
            "severity": "high",
            "title": "Missing Content-Security-Policy Header",
            "description": (
                "The Content-Security-Policy (CSP) header is missing. CSP provides a powerful "
                "defense against XSS by specifying which sources of content are trusted. "
                "Without CSP, injected scripts can execute freely."
            ),
            "cwe": "CWE-693: Protection Mechanism Failure",
            "remediation": (
                "Add: Content-Security-Policy: default-src 'self'; script-src 'self'; "
                "object-src 'none'; base-uri 'self'; frame-ancestors 'none'. "
                "Start with report-only mode to test before enforcing."
            ),
        },
        {
            "name": "x-frame-options",
            "severity": "medium",
            "title": "Missing X-Frame-Options Header",
            "description": (
                "The X-Frame-Options header is not set. Without this header, the site can be "
                "embedded in an iframe by any third-party site, enabling clickjacking attacks."
            ),
            "cwe": "CWE-1021: Improper Restriction of Rendered UI Layers",
            "remediation": (
                "Add: X-Frame-Options: DENY (or SAMEORIGIN if framing is needed within same site). "
                "Alternatively, use CSP frame-ancestors directive."
            ),
        },
        {
            "name": "x-content-type-options",
            "severity": "low",
            "title": "Missing X-Content-Type-Options Header",
            "description": (
                "The X-Content-Type-Options: nosniff header is absent. Without it, browsers may "
                "MIME-sniff responses and interpret files as a different content type, potentially "
                "enabling content injection attacks."
            ),
            "cwe": "CWE-693: Protection Mechanism Failure",
            "remediation": "Add: X-Content-Type-Options: nosniff",
        },
        {
            "name": "referrer-policy",
            "severity": "low",
            "title": "Missing Referrer-Policy Header",
            "description": (
                "No Referrer-Policy header is set. The browser may send the full URL (including "
                "query strings with sensitive data) in the Referer header to third parties."
            ),
            "cwe": "CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
            "remediation": "Add: Referrer-Policy: strict-origin-when-cross-origin",
        },
        {
            "name": "permissions-policy",
            "severity": "low",
            "title": "Missing Permissions-Policy Header",
            "description": (
                "The Permissions-Policy header (formerly Feature-Policy) is absent. "
                "This header controls which browser features and APIs the site can use, "
                "limiting the attack surface of feature abuse."
            ),
            "cwe": "CWE-693: Protection Mechanism Failure",
            "remediation": (
                "Add: Permissions-Policy: camera=(), microphone=(), geolocation=(), "
                "payment=(), usb=(), interest-cohort=()"
            ),
        },
    ]

    # HSTS check (only meaningful for HTTPS)
    HSTS_MIN_AGE = 31536000  # 1 year

    # Information disclosure headers to flag
    DISCLOSURE_HEADERS = ["server", "x-powered-by", "x-aspnet-version",
                          "x-aspnetmvc-version", "x-generator"]

    # Overly permissive CORS values
    PERMISSIVE_CORS = ["*", "null"]

    def scan(self, target: str, crawled_data: dict | None = None) -> list[dict]:
        self.start_scan()

        urls_to_check = [target]
        if crawled_data:
            urls_to_check += crawled_data.get("urls", [])[:5]

        checked_urls: set = set()
        for url in urls_to_check:
            if url in checked_urls:
                continue
            checked_urls.add(url)

            resp = self.get(url)
            if resp.get("error"):
                self._log(f"Could not reach {url}: {resp['error']}", "warning")
                continue

            headers = {k.lower(): v for k, v in resp.get("headers", {}).items()}
            self._check_security_headers(url, headers, target.startswith("https://"))
            self._check_information_disclosure(url, headers)
            self._check_cors(url, headers)
            self._check_cache_control(url, headers)

        return self.end_scan()

    def _check_security_headers(self, url: str, headers: dict, is_https: bool) -> None:
        """Check for presence of required security headers."""
        for spec in self.REQUIRED_HEADERS:
            header_name = spec["name"]
            if header_name not in headers:
                self.add_finding(
                    title=spec["title"],
                    severity=spec["severity"],
                    description=spec["description"],
                    url=url,
                    owasp="A05:2021 - Security Misconfiguration",
                    cwe=spec["cwe"],
                    evidence=f"Header '{header_name}' is absent from the response",
                    remediation=spec["remediation"],
                )
            else:
                # Additional value checks for CSP
                if header_name == "content-security-policy":
                    self._check_csp_quality(url, headers[header_name])

        # HSTS check (only for HTTPS targets)
        if is_https:
            if "strict-transport-security" not in headers:
                self.add_finding(
                    title="Missing HTTP Strict Transport Security (HSTS) Header",
                    severity="medium",
                    description=(
                        "The Strict-Transport-Security header is absent. Without HSTS, "
                        "users are vulnerable to SSL stripping attacks and can be downgraded "
                        "to HTTP by a man-in-the-middle attacker."
                    ),
                    url=url,
                    owasp="A02:2021 - Cryptographic Failures",
                    cwe="CWE-319: Cleartext Transmission of Sensitive Information",
                    evidence="Strict-Transport-Security header absent",
                    remediation=(
                        "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload. "
                        "Ensure HTTPS is enforced on all endpoints before enabling HSTS."
                    ),
                )
            else:
                self._check_hsts_quality(url, headers["strict-transport-security"])

    def _check_csp_quality(self, url: str, csp_value: str) -> None:
        """Check CSP header for weak configurations."""
        issues = []

        if "unsafe-inline" in csp_value:
            issues.append("'unsafe-inline' allows inline scripts — negates XSS protection")
        if "unsafe-eval" in csp_value:
            issues.append("'unsafe-eval' allows eval() — weakens protection")
        if "default-src *" in csp_value or "script-src *" in csp_value:
            issues.append("Wildcard (*) source allows any origin")
        if "default-src" not in csp_value and "script-src" not in csp_value:
            issues.append("No script-src or default-src directive found")

        if issues:
            self.add_finding(
                title="Weak Content-Security-Policy Configuration",
                severity="medium",
                description=(
                    "A Content-Security-Policy header is present but contains insecure directives "
                    "that significantly weaken its protection against XSS."
                ),
                url=url,
                owasp="A05:2021 - Security Misconfiguration",
                cwe="CWE-693: Protection Mechanism Failure",
                evidence=f"CSP value: {csp_value!r} | Issues: {'; '.join(issues)}",
                remediation=(
                    "Remove 'unsafe-inline' and 'unsafe-eval'. Use nonces or hashes for "
                    "inline scripts. Use specific allowed origins rather than wildcards."
                ),
            )

    def _check_hsts_quality(self, url: str, hsts_value: str) -> None:
        """Check HSTS max-age value."""
        match = re.search(r"max-age\s*=\s*(\d+)", hsts_value, re.IGNORECASE)
        if match:
            age = int(match.group(1))
            if age < self.HSTS_MIN_AGE:
                self.add_finding(
                    title="Short HSTS max-age Value",
                    severity="low",
                    description=(
                        f"The HSTS max-age is set to {age} seconds, which is below the "
                        f"recommended minimum of {self.HSTS_MIN_AGE} seconds (1 year)."
                    ),
                    url=url,
                    owasp="A02:2021 - Cryptographic Failures",
                    cwe="CWE-319: Cleartext Transmission of Sensitive Information",
                    evidence=f"Strict-Transport-Security: {hsts_value}",
                    remediation=f"Set max-age to at least {self.HSTS_MIN_AGE} seconds.",
                )

    def _check_information_disclosure(self, url: str, headers: dict) -> None:
        """Flag headers that disclose technology stack information."""
        for header in self.DISCLOSURE_HEADERS:
            if header in headers:
                self.add_finding(
                    title=f"Server Information Disclosure via '{header}' Header",
                    severity="low",
                    description=(
                        f"The '{header}' response header reveals technology stack information: "
                        f"{headers[header]!r}. This helps attackers tailor exploits."
                    ),
                    url=url,
                    owasp="A05:2021 - Security Misconfiguration",
                    cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                    evidence=f"{header}: {headers[header]}",
                    remediation=(
                        f"Remove or suppress the '{header}' header in your web server configuration. "
                        "For Apache: ServerTokens Prod; ServerSignature Off. "
                        "For Nginx: server_tokens off; "
                        "For Express: app.disable('x-powered-by')."
                    ),
                )

    def _check_cors(self, url: str, headers: dict) -> None:
        """Check for overly permissive CORS configuration."""
        acao = headers.get("access-control-allow-origin", "")
        if acao in self.PERMISSIVE_CORS:
            acac = headers.get("access-control-allow-credentials", "false").lower()
            severity = "high" if acac == "true" else "medium"
            self.add_finding(
                title="Overly Permissive CORS Policy",
                severity=severity,
                description=(
                    f"The server sets Access-Control-Allow-Origin: {acao!r}, allowing any "
                    "origin to make cross-origin requests. "
                    + ("Combined with Allow-Credentials: true, this allows cross-origin authenticated "
                       "requests — a critical vulnerability." if acac == "true" else "")
                ),
                url=url,
                owasp="A05:2021 - Security Misconfiguration",
                cwe="CWE-942: Permissive Cross-domain Policy",
                evidence=f"Access-Control-Allow-Origin: {acao}, Allow-Credentials: {acac}",
                remediation=(
                    "Restrict Access-Control-Allow-Origin to specific trusted origins. "
                    "Never combine wildcard (*) with Access-Control-Allow-Credentials: true."
                ),
            )

    def _check_cache_control(self, url: str, headers: dict) -> None:
        """Check cache control for sensitive pages."""
        cache = headers.get("cache-control", "")
        pragma = headers.get("pragma", "")

        sensitive_paths = ["/login", "/profile", "/account", "/admin", "/settings", "/dashboard"]
        is_sensitive = any(p in url for p in sensitive_paths)

        if is_sensitive and "no-store" not in cache and "no-cache" not in cache:
            self.add_finding(
                title="Sensitive Page May Be Cached",
                severity="low",
                description=(
                    "A potentially sensitive page does not set Cache-Control: no-store. "
                    "The browser or intermediary caches may store and expose private data."
                ),
                url=url,
                owasp="A02:2021 - Cryptographic Failures",
                cwe="CWE-524: Use of Cache Containing Sensitive Information",
                evidence=f"Cache-Control: {cache!r} (missing no-store/no-cache)",
                remediation=(
                    "Set Cache-Control: no-store, no-cache, must-revalidate, private "
                    "on all pages serving authenticated or sensitive content."
                ),
            )
