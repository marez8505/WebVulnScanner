"""
SQL Injection Scanner
======================
Detects SQL injection vulnerabilities using:
  - Error-based detection (database error messages in response)
  - Boolean-based blind (response length/content differential)
  - UNION-based (column count probing, data extraction indicators)
  - Time-based blind (response delay measurement)

OWASP Top 10 2021: A03 - Injection
CWE-89: Improper Neutralization of Special Elements used in an SQL Command

Author  : Edward Marez
Course  : CSIS-3385 Database and Web Vulnerability and Security (ACC)
License : MIT
"""

from __future__ import annotations

import re
import time
import urllib.parse
from typing import Sequence

from .base_scanner import BaseScanner
from ..utils import add_param, extract_params


class SQLiScanner(BaseScanner):
    """
    SQL Injection vulnerability scanner.

    Tests URL query parameters, POST form fields, and common HTTP headers
    against a comprehensive set of SQLi payloads including:
      * Error-based
      * Boolean-based blind
      * UNION-based
      * Time-based blind
      * Evasion techniques
    """

    name = "SQLiScanner"
    description = "SQL Injection detection (error-based, boolean, UNION, time-based)"
    owasp_category = "A03: Injection"

    # Headers commonly injected in SQLi attacks
    INJECTABLE_HEADERS = ["X-Forwarded-For", "User-Agent", "Referer", "X-Custom-IP"]

    # Minimum response size change to indicate boolean blind success (bytes)
    BOOL_DIFF_THRESHOLD = 0.1

    # Time-based: minimum seconds difference to flag as time-based SQLi
    TIME_THRESHOLD = 1.8

    def scan(self, target: str, crawled_data: dict | None = None) -> list[dict]:
        self.start_scan()
        payload_data = self.load_payloads("sqli_payloads")
        error_sigs = payload_data.get("error_signatures", [])

        urls_to_test: list[str] = []
        forms_to_test: list[dict] = []

        if crawled_data:
            urls_to_test = crawled_data.get("urls_with_params", [])
            forms_to_test = crawled_data.get("forms", [])
        else:
            # Basic discovery: try the target URL itself
            urls_to_test = [target]

        # Test URL parameters
        for url in urls_to_test:
            self._test_url_params(url, payload_data, error_sigs)

        # Test forms
        for form in forms_to_test:
            self._test_form(form, payload_data, error_sigs)

        # Test common headers
        self._test_headers(target, payload_data, error_sigs)

        return self.end_scan()

    def _test_url_params(self, url: str, payload_data: dict, error_sigs: list) -> None:
        """Test each query parameter in the URL for SQLi."""
        params = extract_params(url)
        if not params:
            return

        for param_name in params:
            baseline = self.get(url)
            if baseline.get("error"):
                continue

            # Error-based
            for payload in payload_data.get("error_based", [])[:15]:
                test_url = add_param(url, param_name, payload)
                resp = self.get(test_url)
                if resp.get("error"):
                    continue
                match = self._check_error_based(resp["body"], error_sigs)
                if match:
                    self._report_sqli(
                        url=test_url,
                        param=param_name,
                        payload=payload,
                        sqli_type="error-based",
                        evidence=match,
                    )
                    break  # One finding per param per type

            # Boolean-based blind
            self._test_boolean_blind(url, param_name, payload_data, baseline)

            # UNION-based
            self._test_union(url, param_name, payload_data, error_sigs)

            # Time-based blind
            self._test_time_based(url, param_name, payload_data)

    def _test_form(self, form: dict, payload_data: dict, error_sigs: list) -> None:
        """Test a discovered form's fields for SQLi."""
        action = form.get("action", "")
        method = form.get("method", "get").lower()
        fields = form.get("fields", {})

        if not action or not fields:
            return

        for field_name in fields:
            baseline_data = {k: "test" for k in fields}
            if method == "post":
                baseline = self.post(action, baseline_data)
            else:
                test_url = action + "?" + urllib.parse.urlencode(baseline_data)
                baseline = self.get(test_url)

            if baseline.get("error"):
                continue

            for payload in payload_data.get("error_based", [])[:10]:
                inject_data = {**baseline_data, field_name: payload}
                if method == "post":
                    resp = self.post(action, inject_data)
                else:
                    test_url = action + "?" + urllib.parse.urlencode(inject_data)
                    resp = self.get(test_url)

                if resp.get("error"):
                    continue

                match = self._check_error_based(resp["body"], error_sigs)
                if match:
                    self._report_sqli(
                        url=action,
                        param=field_name,
                        payload=payload,
                        sqli_type="error-based (form POST)",
                        evidence=match,
                    )
                    break

    def _test_headers(self, target: str, payload_data: dict, error_sigs: list) -> None:
        """Test injectable HTTP headers for SQLi."""
        payloads = payload_data.get("error_based", [])[:5]
        for header in self.INJECTABLE_HEADERS:
            for payload in payloads:
                resp = self.get(target, headers={header: payload})
                if resp.get("error"):
                    continue
                match = self._check_error_based(resp["body"], error_sigs)
                if match:
                    self._report_sqli(
                        url=target,
                        param=f"Header: {header}",
                        payload=payload,
                        sqli_type="error-based (HTTP header)",
                        evidence=match,
                    )
                    break

    def _test_boolean_blind(self, url: str, param: str, payload_data: dict, baseline: dict) -> None:
        """Test for boolean-based blind SQLi by comparing true/false responses."""
        true_payloads  = ["' AND 1=1--", "1 AND 1=1", "' AND 'a'='a"]
        false_payloads = ["' AND 1=2--", "1 AND 1=2", "' AND 'a'='b"]

        for true_p, false_p in zip(true_payloads, false_payloads):
            true_url  = add_param(url, param, true_p)
            false_url = add_param(url, param, false_p)

            resp_true  = self.get(true_url)
            resp_false = self.get(false_url)

            if resp_true.get("error") or resp_false.get("error"):
                continue

            len_base  = len(baseline.get("body", ""))
            len_true  = len(resp_true.get("body", ""))
            len_false = len(resp_false.get("body", ""))

            # True response should be similar to baseline; false should differ
            if len_true > 0 and len_false > 0:
                diff = abs(len_true - len_false) / max(len_true, len_false, 1)
                if diff > self.BOOL_DIFF_THRESHOLD:
                    self._report_sqli(
                        url=true_url,
                        param=param,
                        payload=true_p,
                        sqli_type="boolean-blind",
                        evidence=(
                            f"TRUE response length: {len_true}, "
                            f"FALSE response length: {len_false} "
                            f"(diff: {diff:.0%})"
                        ),
                        severity="high",
                    )
                    return

    def _test_union(self, url: str, param: str, payload_data: dict, error_sigs: list) -> None:
        """Test for UNION-based SQLi."""
        for payload in payload_data.get("union_based", [])[:8]:
            test_url = add_param(url, param, payload)
            resp = self.get(test_url)
            if resp.get("error"):
                continue
            body = resp["body"]
            # Look for data dump patterns or error signatures
            union_indicators = [
                "NULL", "1 |", "| 2", "username", "password",
                "table_name", "@@version", "database()"
            ]
            match = self.body_contains_any(body, union_indicators)
            if match:
                err_match = self._check_error_based(body, error_sigs)
                if err_match or match:
                    self._report_sqli(
                        url=test_url,
                        param=param,
                        payload=payload,
                        sqli_type="UNION-based",
                        evidence=f"Indicator found: {match}",
                        severity="critical",
                    )
                    return

    def _test_time_based(self, url: str, param: str, payload_data: dict) -> None:
        """Test for time-based blind SQLi using response delay."""
        time_payloads = payload_data.get("time_based", [])[:4]
        for payload in time_payloads:
            test_url = add_param(url, param, payload)
            resp = self.get(test_url)
            if resp.get("error"):
                continue
            elapsed = resp.get("elapsed", 0)
            if elapsed >= self.TIME_THRESHOLD:
                self._report_sqli(
                    url=test_url,
                    param=param,
                    payload=payload,
                    sqli_type="time-based blind",
                    evidence=f"Response delayed {elapsed:.2f}s (threshold: {self.TIME_THRESHOLD}s)",
                    severity="high",
                )
                return

    def _check_error_based(self, body: str, error_sigs: list) -> str | None:
        """Return matching error signature if found in response body."""
        body_lower = body.lower()
        for sig in error_sigs:
            if sig.lower() in body_lower:
                # Find context around the match
                idx = body_lower.find(sig.lower())
                snippet = body[max(0, idx - 20): idx + len(sig) + 60]
                return snippet.strip()
        return None

    def _report_sqli(
        self,
        url: str,
        param: str,
        payload: str,
        sqli_type: str,
        evidence: str,
        severity: str = "high",
    ) -> None:
        self.add_finding(
            title=f"SQL Injection ({sqli_type}) in parameter '{param}'",
            severity=severity,
            description=(
                f"A SQL injection vulnerability was detected in the '{param}' parameter "
                f"using {sqli_type} technique. The server returned a response indicating "
                "that unsanitized input is being directly interpolated into a SQL query."
            ),
            url=url,
            owasp="A03:2021 - Injection",
            cwe="CWE-89: Improper Neutralization of Special Elements in SQL Command",
            evidence=f"Payload: {payload!r} | Response: {evidence}",
            remediation=(
                "Use parameterized queries (prepared statements) for all database interactions. "
                "Never concatenate user input into SQL strings. Implement input validation "
                "and apply principle of least privilege to database accounts."
            ),
        )
