"""
IDOR (Insecure Direct Object Reference) Scanner
==================================================
Detects broken access control via direct object reference manipulation:
  - Numeric ID cycling on resource endpoints (/user/1, /user/2, ...)
  - UUID/hash enumeration in API paths
  - Parameter-based object references (?id=, ?user=, ?order=)
  - Horizontal privilege escalation indicators

OWASP Top 10 2021: A01 - Broken Access Control
CWE-639: Authorization Bypass Through User-Controlled Key

Author  : Edward Marez
Course  : CSIS-3385 Database and Web Vulnerability and Security (ACC)
License : MIT
"""

from __future__ import annotations

import re
import urllib.parse
from .base_scanner import BaseScanner
from ..utils import extract_params, add_param


class IDORScanner(BaseScanner):
    """
    IDOR vulnerability scanner.

    Tests endpoints with ID parameters by cycling through values and
    checking for unauthorized access to other users' data.
    """

    name = "IDORScanner"
    description = "Insecure Direct Object Reference detection"
    owasp_category = "A01: Broken Access Control"

    # URL path patterns that commonly expose IDOR vulnerabilities
    ID_PATH_PATTERNS = [
        re.compile(r"/(\w+)/(\d+)"),                        # /resource/123
        re.compile(r"/(\w+)/(\d+)/(\w+)"),                  # /resource/123/detail
        re.compile(r"/api/v\d+/(\w+)/(\d+)"),               # /api/v1/users/42
    ]

    # Query parameters that reference objects by ID
    ID_PARAMS = [
        "id", "user_id", "userId", "account_id", "order_id",
        "invoice_id", "profile_id", "record_id", "doc_id",
        "file_id", "message_id", "post_id", "item_id",
        "uid", "pid", "rid", "oid",
    ]

    # Patterns in responses that suggest personal/private data was returned
    SENSITIVE_DATA_PATTERNS = [
        re.compile(r"email\s*[=:]\s*\S+@\S+", re.IGNORECASE),
        re.compile(r'"email"\s*:\s*"[^"]+@[^"]+"', re.IGNORECASE),
        re.compile(r"password", re.IGNORECASE),
        re.compile(r'"role"\s*:\s*"(admin|superuser|root)"', re.IGNORECASE),
        re.compile(r"credit.?card", re.IGNORECASE),
        re.compile(r"social.?security", re.IGNORECASE),
        re.compile(r"phone\s*[=:]\s*\+?[\d\s\-()]+", re.IGNORECASE),
    ]

    def scan(self, target: str, crawled_data: dict | None = None) -> list[dict]:
        self.start_scan()

        urls_to_test: list[str] = []
        if crawled_data:
            urls_to_test = crawled_data.get("urls", [])
        else:
            urls_to_test = [target]

        # Test path-based IDs
        self._test_path_ids(target, urls_to_test)

        # Test query parameter IDs
        self._test_param_ids(urls_to_test)

        return self.end_scan()

    def _test_path_ids(self, target: str, urls: list) -> None:
        """
        Find URLs with numeric path segments and test ID cycling.
        Also test common IDOR-prone endpoints on the target.
        """
        # Check standard test endpoints on built-in server
        common_endpoints = ["/profile/", "/user/", "/account/", "/order/", "/api/user/", "/api/v1/user/"]
        for endpoint in common_endpoints:
            base_url = target.rstrip("/") + endpoint
            self._probe_id_range(base_url)

        # Check discovered URLs for ID patterns
        for url in urls:
            parsed = urllib.parse.urlparse(url)
            for pattern in self.ID_PATH_PATTERNS:
                m = pattern.search(parsed.path)
                if m:
                    # Found a URL with a numeric segment — test neighbors
                    current_id = int(m.group(m.lastindex))
                    base_path = parsed.path[: m.start(m.lastindex)]
                    self._test_id_range(
                        target=f"{parsed.scheme}://{parsed.netloc}",
                        base_path=base_path,
                        current_id=current_id,
                        original_url=url,
                    )
                    break

    def _probe_id_range(self, base_url: str) -> None:
        """Probe IDs 1-5 on a given endpoint base URL."""
        responses = {}
        for id_val in range(1, 6):
            url = f"{base_url}{id_val}"
            resp = self.get(url)
            if not resp.get("error") and resp.get("status_code") == 200:
                responses[id_val] = resp

        if len(responses) >= 2:
            # Multiple IDs accessible — IDOR likely
            ids_accessible = list(responses.keys())
            sample_url = f"{base_url}{ids_accessible[0]}"

            # Check if sensitive data is visible
            evidence_parts = [f"IDs accessible: {ids_accessible}"]
            for id_val, resp in list(responses.items())[:2]:
                sens = self._check_sensitive_data(resp.get("body", ""))
                if sens:
                    evidence_parts.append(f"ID {id_val}: {sens}")

            self.add_finding(
                title=f"IDOR: Multiple Resource IDs Accessible at {base_url}N",
                severity="high",
                description=(
                    f"The endpoint {base_url}N allows access to multiple resource IDs "
                    f"without authentication checks. IDs {ids_accessible} all return HTTP 200. "
                    "This pattern indicates Insecure Direct Object Reference."
                ),
                url=sample_url,
                owasp="A01:2021 - Broken Access Control",
                cwe="CWE-639: Authorization Bypass Through User-Controlled Key",
                evidence=" | ".join(evidence_parts),
                remediation=(
                    "Implement server-side authorization for every resource access. "
                    "Verify the requesting user owns or has permission to access the requested object. "
                    "Use indirect object references (UUID/tokens) instead of sequential integers. "
                    "Never rely on the client to enforce access control."
                ),
            )

    def _test_id_range(
        self,
        target: str,
        base_path: str,
        current_id: int,
        original_url: str,
    ) -> None:
        """Test neighboring IDs around a discovered ID."""
        ids_to_test = list(range(max(1, current_id - 1), current_id + 3))

        baseline_resp = self.get(original_url)
        if baseline_resp.get("error"):
            return

        # Baseline: get response for current authenticated ID
        baseline_len = len(baseline_resp.get("body", ""))

        accessible_ids = []
        for test_id in ids_to_test:
            if test_id == current_id:
                continue
            url = f"{target}{base_path}{test_id}"
            resp = self.get(url)
            if resp.get("error"):
                continue
            status = resp.get("status_code", 0)
            if status == 200:
                test_len = len(resp.get("body", ""))
                # Similar length response indicates same data type returned
                if test_len > 50:
                    accessible_ids.append(test_id)

        if accessible_ids:
            self.add_finding(
                title=f"IDOR: Unauthorized Access to IDs {accessible_ids} at {base_path}",
                severity="high",
                description=(
                    f"While accessing {original_url}, testing neighboring IDs "
                    f"revealed {accessible_ids} are also accessible. "
                    "This indicates missing authorization checks on the resource endpoint."
                ),
                url=original_url,
                owasp="A01:2021 - Broken Access Control",
                cwe="CWE-639: Authorization Bypass Through User-Controlled Key",
                evidence=f"Current ID: {current_id}, Accessible neighbors: {accessible_ids}",
                remediation=(
                    "Enforce authorization on every object access. Check that the authenticated "
                    "user has permission for the specific resource ID requested. "
                    "Use non-sequential, hard-to-guess identifiers (UUID v4)."
                ),
            )

    def _test_param_ids(self, urls: list) -> None:
        """Test query parameters that look like object references."""
        for url in urls:
            params = extract_params(url)
            for param, value in params.items():
                if param.lower() in self.ID_PARAMS or (value.isdigit() and len(value) <= 6):
                    if value.isdigit():
                        current = int(value)
                        test_ids = [str(current + 1), str(current + 2), str(1), str(0)]
                        self._test_param_id_cycle(url, param, current, test_ids)

    def _test_param_id_cycle(
        self,
        url: str,
        param: str,
        current_id: int,
        test_ids: list,
    ) -> None:
        """Cycle through IDs in a query parameter and compare responses."""
        baseline = self.get(url)
        if baseline.get("error"):
            return

        accessible = []
        for test_id in test_ids:
            if test_id == str(current_id):
                continue
            test_url = add_param(url, param, test_id)
            resp = self.get(test_url)
            if resp.get("error"):
                continue
            if resp.get("status_code") == 200:
                body = resp.get("body", "")
                if len(body) > 50:
                    accessible.append((test_id, body[:80]))

        if accessible:
            self.add_finding(
                title=f"IDOR via URL Parameter '{param}'",
                severity="high",
                description=(
                    f"The URL parameter '{param}' at {url} allows access to other users' "
                    f"resources by changing the ID value. Test IDs {[a[0] for a in accessible]} "
                    "all returned valid responses."
                ),
                url=url,
                owasp="A01:2021 - Broken Access Control",
                cwe="CWE-639: Authorization Bypass Through User-Controlled Key",
                evidence=f"Accessible IDs: {[a[0] for a in accessible]}",
                remediation=(
                    "Verify server-side that the authenticated session user has rights to the "
                    "requested object. Never trust client-supplied IDs without authorization checks."
                ),
            )

    def _check_sensitive_data(self, body: str) -> str | None:
        """Check response body for indicators of sensitive data."""
        for pattern in self.SENSITIVE_DATA_PATTERNS:
            m = pattern.search(body)
            if m:
                return m.group()[:80]
        return None
