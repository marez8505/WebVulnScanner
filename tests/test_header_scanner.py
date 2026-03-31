"""
Tests for the HTTP Security Header scanner.

Author  : Edward Marez
Course  : CSIS-3385 Database and Web Vulnerability and Security (ACC)
"""

import time
import unittest

from webvulnscanner.vuln_server import VulnerableServer
from webvulnscanner.scanners import HeaderScanner

PORT = 18084


class TestHeaderScanner(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = VulnerableServer(host="127.0.0.1", port=PORT)
        cls.server.start()
        time.sleep(0.2)
        cls.target = f"http://127.0.0.1:{PORT}"

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def _run_scan(self):
        scanner = HeaderScanner(verbose=False, timeout=5)
        return scanner.scan(self.target)

    def test_scanner_returns_list(self):
        findings = self._run_scan()
        self.assertIsInstance(findings, list)

    def test_detects_missing_csp(self):
        """Should flag missing Content-Security-Policy."""
        findings = self._run_scan()
        csp_findings = [f for f in findings if "content-security-policy" in f.get("title", "").lower()]
        self.assertGreater(len(csp_findings), 0, "Expected CSP finding")

    def test_detects_missing_x_frame_options(self):
        findings = self._run_scan()
        xfo = [f for f in findings if "frame" in f.get("title", "").lower()]
        self.assertGreater(len(xfo), 0, "Expected X-Frame-Options finding")

    def test_detects_missing_x_content_type_options(self):
        findings = self._run_scan()
        xcto = [f for f in findings if "content-type" in f.get("title", "").lower()]
        self.assertGreater(len(xcto), 0, "Expected X-Content-Type-Options finding")

    def test_detects_server_version_disclosure(self):
        """Vulnerable server discloses Apache version — should be flagged."""
        findings = self._run_scan()
        disclosure = [f for f in findings if "disclosure" in f.get("title", "").lower() or "server" in f.get("title", "").lower()]
        self.assertGreater(len(disclosure), 0, "Expected server header disclosure finding")

    def test_all_findings_have_owasp_a05(self):
        """Security misconfiguration findings should map to A05."""
        findings = self._run_scan()
        misc_findings = [f for f in findings if "A05" in f.get("owasp", "")]
        self.assertGreater(len(misc_findings), 0)

    def test_finding_schema_complete(self):
        findings = self._run_scan()
        required = ["title", "severity", "description", "url", "owasp", "cwe", "evidence", "remediation"]
        for f in findings:
            for field in required:
                self.assertIn(field, f, f"Finding missing: {field}")

    def test_severity_values_valid(self):
        findings = self._run_scan()
        valid = {"critical", "high", "medium", "low", "info"}
        for f in findings:
            self.assertIn(f["severity"].lower(), valid)

    def test_scanner_name(self):
        scanner = HeaderScanner()
        self.assertEqual(scanner.name, "HeaderScanner")

    def test_csp_quality_check(self):
        """CSP checker should flag unsafe-inline."""
        scanner = HeaderScanner(verbose=False)
        scanner._check_csp_quality(
            "http://example.com",
            "default-src 'self'; script-src 'unsafe-inline'"
        )
        self.assertTrue(
            any("unsafe-inline" in f["evidence"] for f in scanner._findings),
            "Expected unsafe-inline to be flagged"
        )

    def test_cors_wildcard_flagged(self):
        """Wildcard CORS origin should be flagged as medium or high."""
        scanner = HeaderScanner(verbose=False)
        scanner._check_cors(
            "http://example.com",
            {"access-control-allow-origin": "*", "access-control-allow-credentials": "false"}
        )
        cors_findings = [f for f in scanner._findings if "CORS" in f.get("title", "")]
        self.assertGreater(len(cors_findings), 0)
        self.assertIn(cors_findings[0]["severity"], ["medium", "high"])

    def test_cors_wildcard_with_credentials_is_high(self):
        """Wildcard CORS + credentials = high severity."""
        scanner = HeaderScanner(verbose=False)
        scanner._check_cors(
            "http://example.com",
            {"access-control-allow-origin": "*", "access-control-allow-credentials": "true"}
        )
        cors_findings = [f for f in scanner._findings if "CORS" in f.get("title", "")]
        self.assertGreater(len(cors_findings), 0)
        self.assertEqual(cors_findings[0]["severity"], "high")

    def test_multiple_findings_detected(self):
        """The intentionally vulnerable server should trigger multiple header findings."""
        findings = self._run_scan()
        self.assertGreaterEqual(len(findings), 4, "Expected at least 4 header findings on vuln server")


class TestHeaderScannerHTTPS(unittest.TestCase):
    """Test HSTS check (simulated — no real HTTPS server in tests)."""

    def test_hsts_check_for_http_is_skipped(self):
        """HSTS check should only run for HTTPS targets."""
        scanner = HeaderScanner(verbose=False, timeout=5)
        scanner._check_security_headers(
            "http://example.com",
            {},  # No headers
            is_https=False,  # HTTP target — no HSTS check
        )
        hsts_findings = [f for f in scanner._findings if "HSTS" in f.get("title", "")]
        # HSTS not checked for HTTP — should be 0
        self.assertEqual(len(hsts_findings), 0)

    def test_hsts_check_for_https_flags_missing(self):
        """Missing HSTS on HTTPS target should be flagged."""
        scanner = HeaderScanner(verbose=False, timeout=5)
        scanner._check_security_headers(
            "https://example.com",
            {},  # No HSTS header
            is_https=True,
        )
        hsts_findings = [f for f in scanner._findings if "HSTS" in f.get("title", "") or "Strict-Transport" in f.get("title", "")]
        self.assertGreater(len(hsts_findings), 0, "Expected HSTS missing to be flagged for HTTPS")


if __name__ == "__main__":
    unittest.main()
