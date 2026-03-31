"""
Abstract base scanner for WebVulnScanner.

All scanner modules inherit from BaseScanner, which provides:
  - Standardized finding schema
  - Common HTTP request methods
  - Payload loading
  - Progress/logging helpers

Author  : Edward Marez
Course  : CSIS-3385 Database and Web Vulnerability and Security (ACC)
License : MIT
"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from typing import Sequence

from ..utils import (
    http_get,
    http_post,
    load_payloads,
    make_finding,
    print_finding,
    truncate,
)


class BaseScanner(ABC):
    """
    Abstract base class for all vulnerability scanners.

    Subclasses must implement:
      - name        (class attribute: scanner name)
      - description (class attribute: brief description)
      - scan(target, options) -> list[dict]

    Each finding returned by scan() must be a dict produced by make_finding().
    """

    name: str = "BaseScanner"
    description: str = "Abstract base scanner"

    # OWASP category that this scanner primarily maps to
    owasp_category: str = "A00: Unknown"

    def __init__(self, verbose: bool = False, timeout: int = 10):
        self.verbose = verbose
        self.timeout = timeout
        self._findings: list[dict] = []
        self._requests_made: int = 0
        self._start_time: float = 0.0

    # ------------------------------------------------------------------
    # Abstract interface
    # ------------------------------------------------------------------

    @abstractmethod
    def scan(self, target: str, crawled_data: dict | None = None) -> list[dict]:
        """
        Run the scan against target.

        Args:
            target: Base URL to scan (e.g., http://localhost:8080)
            crawled_data: Optional crawler output containing discovered
                          URLs, forms, parameters, etc.

        Returns:
            List of finding dicts (use make_finding() to create them).
        """
        raise NotImplementedError

    # ------------------------------------------------------------------
    # HTTP convenience wrappers
    # ------------------------------------------------------------------

    def get(self, url: str, headers: dict | None = None) -> dict:
        """GET request with timeout tracking."""
        self._requests_made += 1
        return http_get(url, headers=headers, timeout=self.timeout)

    def post(self, url: str, data: dict, headers: dict | None = None) -> dict:
        """POST request with timeout tracking."""
        self._requests_made += 1
        return http_post(url, data=data, headers=headers, timeout=self.timeout)

    # ------------------------------------------------------------------
    # Payload loading
    # ------------------------------------------------------------------

    def load_payloads(self, name: str) -> dict:
        """Load a payload file by name."""
        return load_payloads(name)

    # ------------------------------------------------------------------
    # Finding creation helpers
    # ------------------------------------------------------------------

    def add_finding(
        self,
        title: str,
        severity: str,
        description: str,
        url: str,
        owasp: str,
        cwe: str,
        evidence: str = "",
        remediation: str = "",
    ) -> dict:
        """Create a finding, store it internally, and return it."""
        finding = make_finding(
            title=title,
            severity=severity,
            description=description,
            url=url,
            owasp=owasp,
            cwe=cwe,
            evidence=truncate(evidence, 300),
            remediation=remediation,
            scanner=self.name,
        )
        self._findings.append(finding)
        if self.verbose:
            print_finding(finding)
        return finding

    # ------------------------------------------------------------------
    # Lifecycle helpers
    # ------------------------------------------------------------------

    def start_scan(self):
        """Call at beginning of scan() to reset state."""
        self._findings = []
        self._requests_made = 0
        self._start_time = time.perf_counter()
        self._log(f"Starting {self.name}...")

    def end_scan(self) -> list[dict]:
        """Call at end of scan() to log stats and return findings."""
        elapsed = round(time.perf_counter() - self._start_time, 2)
        self._log(
            f"{self.name} complete: {len(self._findings)} finding(s), "
            f"{self._requests_made} request(s), {elapsed}s"
        )
        return list(self._findings)

    # ------------------------------------------------------------------
    # Logging
    # ------------------------------------------------------------------

    def _log(self, message: str, level: str = "info"):
        if self.verbose or level in ("warning", "error"):
            prefix = {"info": "[*]", "warning": "[!]", "error": "[✗]"}.get(level, "[*]")
            print(f"  {prefix} [{self.name}] {message}")

    def _debug(self, message: str):
        if self.verbose:
            print(f"      [~] {message}")

    # ------------------------------------------------------------------
    # Response body search helpers
    # ------------------------------------------------------------------

    def body_contains_any(self, body: str, patterns: Sequence[str]) -> str | None:
        """Return the first matching pattern found in body, or None."""
        body_lower = body.lower()
        for p in patterns:
            if p.lower() in body_lower:
                return p
        return None

    def response_diff(self, resp_a: dict, resp_b: dict) -> float:
        """Return simple similarity score between two responses (0=identical, 1=totally different)."""
        len_a = len(resp_a.get("body", ""))
        len_b = len(resp_b.get("body", ""))
        if len_a == 0 and len_b == 0:
            return 0.0
        max_len = max(len_a, len_b, 1)
        return abs(len_a - len_b) / max_len
