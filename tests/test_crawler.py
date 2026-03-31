"""
Tests for the web crawler.

Author  : Edward Marez
Course  : CSIS-3385 Database and Web Vulnerability and Security (ACC)
"""

import time
import unittest

from webvulnscanner.vuln_server import VulnerableServer
from webvulnscanner.crawler import Crawler
from webvulnscanner.utils import normalize_url, get_base_url, url_in_scope, extract_params, add_param

PORT = 18085


class TestCrawler(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.server = VulnerableServer(host="127.0.0.1", port=PORT)
        cls.server.start()
        time.sleep(0.2)
        cls.target = f"http://127.0.0.1:{PORT}"

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def test_crawl_returns_dict(self):
        crawler = Crawler(max_depth=1, max_pages=10, timeout=5)
        result = crawler.crawl(self.target)
        self.assertIsInstance(result, dict)

    def test_crawl_result_keys(self):
        crawler = Crawler(max_depth=1, max_pages=10, timeout=5)
        result = crawler.crawl(self.target)
        required_keys = ["pages", "urls", "urls_with_params", "forms", "js_files", "api_endpoints"]
        for k in required_keys:
            self.assertIn(k, result)

    def test_discovers_pages(self):
        crawler = Crawler(max_depth=1, max_pages=20, timeout=5)
        result = crawler.crawl(self.target)
        self.assertGreater(len(result["pages"]), 0)

    def test_discovers_forms(self):
        crawler = Crawler(max_depth=2, max_pages=20, timeout=5)
        result = crawler.crawl(self.target)
        self.assertGreater(len(result["forms"]), 0, "Expected at least one form")

    def test_discovers_urls_with_params(self):
        """Crawler should discover /search?q=test style URLs."""
        crawler = Crawler(max_depth=2, max_pages=30, timeout=5)
        result = crawler.crawl(self.target)
        param_urls = result["urls_with_params"]
        self.assertGreater(len(param_urls), 0, "Expected parameterized URLs")

    def test_stays_in_scope(self):
        """Crawler must not leave the target domain."""
        crawler = Crawler(max_depth=2, max_pages=30, timeout=5)
        result = crawler.crawl(self.target)
        for url in result["urls"]:
            self.assertTrue(
                url.startswith(self.target),
                f"URL out of scope: {url}"
            )

    def test_form_fields_extracted(self):
        """Forms should include field names."""
        crawler = Crawler(max_depth=2, max_pages=30, timeout=5)
        result = crawler.crawl(self.target)
        for form in result["forms"]:
            self.assertIn("action", form)
            self.assertIn("method", form)
            self.assertIn("fields", form)
            self.assertIsInstance(form["fields"], dict)

    def test_max_pages_respected(self):
        """Crawler should stop at max_pages limit."""
        crawler = Crawler(max_depth=5, max_pages=3, timeout=5)
        result = crawler.crawl(self.target)
        self.assertLessEqual(len(result["pages"]), 3)

    def test_no_duplicate_urls(self):
        crawler = Crawler(max_depth=2, max_pages=50, timeout=5)
        result = crawler.crawl(self.target)
        self.assertEqual(len(result["urls"]), len(set(result["urls"])))

    def test_page_data_structure(self):
        crawler = Crawler(max_depth=1, max_pages=5, timeout=5)
        result = crawler.crawl(self.target)
        for page in result["pages"]:
            self.assertIn("url", page)
            self.assertIn("body", page)
            self.assertIn("status_code", page)
            self.assertIn("headers", page)


class TestCrawlerUtils(unittest.TestCase):
    """Unit tests for crawler utility functions."""

    def test_normalize_url_absolute(self):
        result = normalize_url("http://example.com/page")
        self.assertEqual(result, "http://example.com/page")

    def test_normalize_url_relative(self):
        result = normalize_url("/about", "http://example.com/page")
        self.assertEqual(result, "http://example.com/about")

    def test_normalize_url_relative_path(self):
        result = normalize_url("../contact", "http://example.com/pages/about")
        self.assertEqual(result, "http://example.com/contact")

    def test_normalize_url_protocol_relative(self):
        result = normalize_url("//cdn.example.com/script.js", "https://example.com/")
        self.assertEqual(result, "https://cdn.example.com/script.js")

    def test_get_base_url(self):
        self.assertEqual(get_base_url("http://example.com/page?q=1"), "http://example.com")
        self.assertEqual(get_base_url("https://example.com:8443/path"), "https://example.com:8443")

    def test_url_in_scope_same_host(self):
        self.assertTrue(url_in_scope("http://example.com/page", "http://example.com/"))
        self.assertTrue(url_in_scope("http://example.com:8080/a", "http://example.com:8080/b"))

    def test_url_in_scope_different_host(self):
        self.assertFalse(url_in_scope("http://other.com/", "http://example.com/"))
        self.assertFalse(url_in_scope("http://example.com:8080/", "http://example.com:9090/"))

    def test_extract_params(self):
        params = extract_params("http://example.com/search?q=hello&page=2")
        self.assertEqual(params["q"], "hello")
        self.assertEqual(params["page"], "2")

    def test_extract_params_empty(self):
        params = extract_params("http://example.com/page")
        self.assertEqual(params, {})

    def test_add_param_new(self):
        url = add_param("http://example.com/search?existing=yes", "q", "test")
        self.assertIn("q=test", url)
        self.assertIn("existing=yes", url)

    def test_add_param_replace(self):
        url = add_param("http://example.com/search?q=old", "q", "new")
        self.assertIn("q=new", url)
        self.assertNotIn("q=old", url)

    def test_clean_url_strips_fragments(self):
        crawler = Crawler()
        result = crawler._clean_url("http://example.com/page#section")
        self.assertEqual(result, "http://example.com/page")

    def test_clean_url_ignores_images(self):
        crawler = Crawler()
        result = crawler._clean_url("http://example.com/logo.png")
        self.assertEqual(result, "")

    def test_clean_url_ignores_css(self):
        crawler = Crawler()
        result = crawler._clean_url("http://example.com/style.css")
        self.assertEqual(result, "")

    def test_extract_forms_finds_form(self):
        crawler = Crawler()
        html = """
        <html><body>
        <form method="post" action="/login">
          <input type="text" name="username">
          <input type="password" name="password">
          <input type="submit" value="Login">
        </form>
        </body></html>
        """
        forms = crawler._extract_forms("http://example.com/login", html, "http://example.com")
        self.assertEqual(len(forms), 1)
        self.assertEqual(forms[0]["method"], "post")
        self.assertIn("username", forms[0]["fields"])
        self.assertIn("password", forms[0]["fields"])


if __name__ == "__main__":
    unittest.main()
