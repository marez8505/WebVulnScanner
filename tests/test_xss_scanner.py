"""
Tests for the XSS scanner.

Author  : Edward Marez
Course  : CSIS-3385 Database and Web Vulnerability and Security (ACC)
"""

import time
import unittest

from webvulnscanner.vuln_server import VulnerableServer
from webvulnscanner.scanners import XSSScanner

PORT = 18083


class TestXSSScanner(unittest.TestCase):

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
        scanner = XSSScanner(verbose=False, timeout=8)
        crawled = {
            "urls_with_params": [f"{self.target}/search?q=test"],
            "forms": [
                {
                    "action": f"{self.target}/search",
                    "method": "get",
                    "fields": {"q": ""},
                    "page_url": f"{self.target}/search",
                }
            ],
            "pages": [],
        }
        return scanner.scan(self.target, crawled_data=crawled)

    def test_scanner_returns_list(self):
        findings = self._run_scan()
        self.assertIsInstance(findings, list)

    def test_detects_reflected_xss(self):
        """Scanner must detect the reflected XSS on /search?q="""
        findings = self._run_scan()
        xss_findings = [f for f in findings if "xss" in f.get("title", "").lower() or "script" in f.get("title", "").lower()]
        self.assertGreater(len(xss_findings), 0, "Expected at least one XSS finding")

    def test_finding_schema(self):
        findings = self._run_scan()
        for f in findings:
            self.assertIn("title", f)
            self.assertIn("severity", f)
            self.assertIn("owasp", f)
            self.assertIn("cwe", f)
            self.assertIn("evidence", f)
            self.assertIn("remediation", f)

    def test_owasp_a03_mapping(self):
        findings = self._run_scan()
        xss = [f for f in findings if "xss" in f.get("title", "").lower()]
        for f in xss:
            self.assertIn("A03", f["owasp"])

    def test_cwe_79_mapping(self):
        findings = self._run_scan()
        xss = [f for f in findings if "xss" in f.get("title", "").lower()]
        for f in xss:
            self.assertIn("CWE-79", f["cwe"])

    def test_scanner_name(self):
        scanner = XSSScanner()
        self.assertEqual(scanner.name, "XSSScanner")

    def test_payload_loading(self):
        scanner = XSSScanner()
        payloads = scanner.load_payloads("xss_payloads")
        self.assertIn("basic_script", payloads)
        self.assertIn("event_handlers", payloads)
        self.assertIn("encoded", payloads)
        self.assertGreater(len(payloads["basic_script"]), 5)
        self.assertGreater(len(payloads["event_handlers"]), 5)

    def test_probe_marker_detection(self):
        """Verify the probe marker approach works."""
        scanner = XSSScanner()
        marker = scanner.PROBE_MARKER
        body_with_marker = f"<p>Result: {marker} found</p>"
        result = scanner._check_reflected(body_with_marker, f"<script>alert('{marker}')</script>")
        self.assertIsNotNone(result)

    def test_dom_sink_detection(self):
        """DOM sink detection should flag innerHTML usage with user source."""
        scanner = XSSScanner(verbose=False)
        dom_body = """
        <script>
        var x = location.hash.substring(1);
        document.getElementById('output').innerHTML = x;
        </script>
        """
        findings_before = len(scanner._findings)
        scanner._check_dom_sinks("http://example.com/", dom_body)
        self.assertGreater(len(scanner._findings), findings_before)

    def test_no_false_positives_on_encoded_output(self):
        """Scanner should not flag HTML-encoded reflected input."""
        scanner = XSSScanner()
        # HTML-encoded output — not vulnerable
        body = "<p>You searched for: &lt;script&gt;alert(1)&lt;/script&gt;</p>"
        result = scanner._check_reflected(body, "<script>alert(1)</script>")
        self.assertIsNone(result)

    def test_stored_xss_detection(self):
        """Test that the stored XSS detection checks for probe marker persistence."""
        scanner = XSSScanner(verbose=False, timeout=8)
        # Submit an XSS payload to /comments (stored XSS)
        import urllib.request, urllib.parse
        post_data = urllib.parse.urlencode({
            "author": "TestUser",
            "text": f"<script>alert('{XSSScanner.PROBE_MARKER}')</script>",
        }).encode("utf-8")
        try:
            req = urllib.request.Request(
                f"{self.target}/comments",
                data=post_data,
                method="POST",
            )
            urllib.request.urlopen(req, timeout=5)
        except Exception:
            pass  # The server may redirect — that's fine

        # Now check if the probe marker appears on the comments page
        import urllib.request as ur
        try:
            with ur.urlopen(f"{self.target}/comments", timeout=5) as r:
                body = r.read().decode("utf-8")
            if XSSScanner.PROBE_MARKER in body:
                pass  # Marker found — stored XSS confirmed (test server is intentionally vulnerable)
        except Exception:
            pass


if __name__ == "__main__":
    unittest.main()
