"""
Directory / Path Traversal Scanner
=====================================
Detects path traversal vulnerabilities where user-supplied input can be used
to read files outside the intended web root directory.

Detection methods:
  - Sends traversal payloads in URL parameters known to accept file paths
  - Checks for indicators of successful traversal (e.g., /etc/passwd content)
  - Tests both URL parameters and common path-accepting endpoints

OWASP Top 10 2021: A01 - Broken Access Control
CWE-22: Improper Limitation of a Pathname to a Restricted Directory

Author  : Edward Marez
Course  : CSIS-3385 Database and Web Vulnerability and Security (ACC)
License : MIT
"""

from __future__ import annotations

import re
import urllib.parse
from .base_scanner import BaseScanner
from ..utils import add_param, extract_params


class TraversalScanner(BaseScanner):
    """
    Directory traversal / path traversal vulnerability scanner.

    Probes parameters that commonly accept file names or paths.
    """

    name = "TraversalScanner"
    description = "Directory/path traversal detection (../../etc/passwd patterns)"
    owasp_category = "A01: Broken Access Control"

    # Parameters commonly used for file inclusion or path resolution
    FILE_PARAMS = [
        "file", "page", "path", "filename", "doc", "document", "dir",
        "folder", "location", "template", "view", "include", "load",
        "read", "download", "fetch", "src", "source", "url", "q",
    ]

    def scan(self, target: str, crawled_data: dict | None = None) -> list[dict]:
        self.start_scan()
        payload_data = self.load_payloads("traversal_payloads")
        indicators = payload_data.get("indicators", [])

        unix_payloads = payload_data.get("unix_traversals", [])
        null_byte     = payload_data.get("null_byte", [])
        double_enc    = payload_data.get("double_encoded", [])

        all_payloads = unix_payloads + null_byte + double_enc

        urls_to_test: list[str] = []
        if crawled_data:
            urls_to_test = crawled_data.get("urls_with_params", [])
        else:
            # Synthesize test URLs with common file parameters
            base = target.rstrip("/")
            urls_to_test = [f"{base}/?{p}=index" for p in self.FILE_PARAMS[:5]]

        # Test discovered URLs
        for url in urls_to_test:
            params = extract_params(url)
            for param in params:
                found = self._test_param(url, param, all_payloads, indicators)
                if found:
                    break

        # Also try appending traversal to common path endpoints
        self._test_path_endpoints(target, all_payloads, indicators)

        return self.end_scan()

    def _test_param(
        self,
        url: str,
        param: str,
        payloads: list,
        indicators: list,
    ) -> bool:
        """
        Test a single parameter for path traversal.
        Returns True if a vulnerability was found.
        """
        for payload in payloads:
            test_url = add_param(url, param, payload)
            resp = self.get(test_url)
            if resp.get("error"):
                continue

            match = self._check_indicators(resp["body"], indicators)
            if match:
                self.add_finding(
                    title=f"Path Traversal in parameter '{param}'",
                    severity="high",
                    description=(
                        f"The parameter '{param}' appears vulnerable to directory traversal. "
                        "The server returned content indicative of reading a file outside "
                        "the web root (e.g., /etc/passwd or win.ini content)."
                    ),
                    url=test_url,
                    owasp="A01:2021 - Broken Access Control",
                    cwe="CWE-22: Improper Limitation of a Pathname to a Restricted Directory",
                    evidence=f"Payload: {payload!r} | Match: {match!r}",
                    remediation=(
                        "Validate and canonicalize all file paths. Use a whitelist of allowed "
                        "files/directories. Never pass user-controlled input directly to file "
                        "system operations. Use os.path.realpath() and verify the resolved path "
                        "starts with the expected base directory."
                    ),
                )
                return True
        return False

    def _test_path_endpoints(self, target: str, payloads: list, indicators: list) -> None:
        """Test common path-based endpoints (e.g., /download?file=, /view?path=)."""
        base = target.rstrip("/")
        endpoints = [
            ("/download", "file"),
            ("/view",     "page"),
            ("/read",     "path"),
            ("/load",     "doc"),
            ("/template", "name"),
        ]
        for endpoint, param in endpoints:
            for payload in payloads[:8]:
                test_url = f"{base}{endpoint}?{param}={urllib.parse.quote(payload)}"
                resp = self.get(test_url)
                if resp.get("error") or resp.get("status_code", 404) == 404:
                    continue
                match = self._check_indicators(resp["body"], indicators)
                if match:
                    self.add_finding(
                        title=f"Path Traversal at {endpoint} endpoint",
                        severity="high",
                        description=(
                            f"The endpoint {endpoint} with parameter '{param}' appears to "
                            "allow directory traversal."
                        ),
                        url=test_url,
                        owasp="A01:2021 - Broken Access Control",
                        cwe="CWE-22: Improper Limitation of a Pathname to a Restricted Directory",
                        evidence=f"Payload: {payload!r} | Match: {match!r}",
                        remediation=(
                            "Validate all path inputs. Canonicalize paths and verify they remain "
                            "within the expected base directory before serving files."
                        ),
                    )
                    break

    def _check_indicators(self, body: str, indicators: list) -> str | None:
        """Check if the response contains traversal success indicators."""
        for indicator in indicators:
            if indicator in body:
                idx = body.find(indicator)
                return body[max(0, idx - 10): idx + len(indicator) + 30].strip()
        return None
