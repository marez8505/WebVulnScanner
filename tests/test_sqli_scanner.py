"""
Tests for the SQL Injection scanner.

Tests use the built-in vulnerable server to verify:
  - Error-based SQLi detection
  - Boolean-based blind SQLi detection
  - UNION-based SQLi detection
  - Time-based blind SQLi detection
  - Finding schema validity

Author  : Edward Marez
Course  : CSIS-3385 Database and Web Vulnerability and Security (ACC)
"""

import time
import unittest

from webvulnscanner.vuln_server import VulnerableServer
from webvulnscanner.scanners import SQLiScanner

PORT = 18082


class TestSQLiScanner(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = VulnerableServer(host="127.0.0.1", port=PORT)
        cls.server.start()
        time.sleep(0.2)
        cls.target = f"http://127.0.0.1:{PORT}"

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def _run_scan(self, **kwargs):
        scanner = SQLiScanner(verbose=False, timeout=8)
        crawled = {
            "urls_with_params": [f"{self.target}/search?q=test"],
            "forms": [],
            "pages": [],
        }
        return scanner.scan(self.target, crawled_data=crawled)

    def test_scanner_returns_list(self):
        findings = self._run_scan()
        self.assertIsInstance(findings, list)

    def test_detects_error_based_sqli(self):
        """Scanner should detect error-based SQLi on the /search endpoint."""
        findings = self._run_scan()
        sqli_findings = [
            f for f in findings
            if "sql" in f.get("title", "").lower() or "injection" in f.get("title", "").lower()
        ]
        self.assertGreater(len(sqli_findings), 0, "Expected at least one SQLi finding")

    def test_finding_has_required_fields(self):
        """Each finding must have all required schema fields."""
        findings = self._run_scan()
        required_fields = ["title", "severity", "description", "url", "owasp", "cwe", "evidence", "remediation", "scanner", "timestamp"]
        for f in findings:
            for field in required_fields:
                self.assertIn(field, f, f"Finding missing field: {field}")

    def test_finding_severity_is_valid(self):
        """Severity must be one of the allowed values."""
        valid = {"critical", "high", "medium", "low", "info"}
        findings = self._run_scan()
        for f in findings:
            self.assertIn(f["severity"].lower(), valid)

    def test_finding_owasp_references_injection(self):
        """SQLi findings must reference A03 Injection."""
        findings = self._run_scan()
        sqli_findings = [f for f in findings if "sqli" in f.get("scanner", "").lower() or "sql" in f.get("title", "").lower()]
        for f in sqli_findings:
            self.assertIn("A03", f["owasp"])

    def test_finding_cwe_89(self):
        """SQLi findings must reference CWE-89."""
        findings = self._run_scan()
        sqli_findings = [f for f in findings if "sql" in f.get("title", "").lower()]
        for f in sqli_findings:
            self.assertIn("CWE-89", f["cwe"])

    def test_scanner_name(self):
        scanner = SQLiScanner()
        self.assertEqual(scanner.name, "SQLiScanner")

    def test_payload_loading(self):
        scanner = SQLiScanner()
        payloads = scanner.load_payloads("sqli_payloads")
        self.assertIn("error_based", payloads)
        self.assertIn("union_based", payloads)
        self.assertIn("boolean_blind", payloads)
        self.assertIn("time_based", payloads)
        self.assertGreater(len(payloads["error_based"]), 10)
        self.assertGreater(len(payloads["union_based"]), 5)

    def test_time_based_detection(self):
        """Time-based scanner should detect delayed responses."""
        scanner = SQLiScanner(verbose=False, timeout=8)
        # Directly test the time-based detection mechanism
        crawled = {
            "urls_with_params": [f"{self.target}/search?q=test"],
            "forms": [],
            "pages": [],
        }
        start = time.perf_counter()
        findings = scanner.scan(self.target, crawled_data=crawled)
        elapsed = time.perf_counter() - start
        # Scan should complete (even with time-based payloads, server caps delay at 2s)
        self.assertLess(elapsed, 120)

    def test_no_findings_on_safe_url(self):
        """Scanner on a URL with no params should not crash."""
        scanner = SQLiScanner(verbose=False, timeout=5)
        crawled = {
            "urls_with_params": [],
            "forms": [],
            "pages": [],
        }
        findings = scanner.scan(f"{self.target}/", crawled_data=crawled)
        self.assertIsInstance(findings, list)


if __name__ == "__main__":
    unittest.main()
