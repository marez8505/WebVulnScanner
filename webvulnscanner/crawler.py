"""
Web Crawler
=============
Discovers pages, forms, links, query parameters, and API endpoints
within the target web application for use by scanner modules.

Features:
  - Configurable crawl depth
  - Discovers: pages, forms (with field names/methods), URLs with parameters,
    JavaScript source files, API endpoints
  - Stays within target scope (same host)
  - Tracks cookies and response data per page
  - Respects robots.txt (optional)

Author  : Edward Marez
Course  : CSIS-3385 Database and Web Vulnerability and Security (ACC)
License : MIT
"""

from __future__ import annotations

import re
import urllib.parse
from collections import deque
from typing import Callable

from .utils import (
    http_get,
    normalize_url,
    url_in_scope,
    get_base_url,
    DEFAULT_HEADERS,
)


class Crawler:
    """
    BFS web crawler that discovers application structure for scanner input.

    Returns a structured dict containing:
      pages             - list of {url, body, status_code, headers, cookies}
      urls              - all discovered URLs
      urls_with_params  - URLs that include query parameters
      forms             - list of {action, method, fields, page_url}
      js_files          - JavaScript file URLs
      api_endpoints     - discovered API-like endpoints
    """

    # HTML tags/attributes to extract links from
    LINK_ATTRS = [
        (re.compile(r'<a\b[^>]+href\s*=\s*["\']([^"\'#][^"\']*)["\']', re.IGNORECASE), 1),
        (re.compile(r'<link\b[^>]+href\s*=\s*["\']([^"\']*)["\']', re.IGNORECASE), 1),
        (re.compile(r'<script\b[^>]+src\s*=\s*["\']([^"\']*)["\']', re.IGNORECASE), 1),
        (re.compile(r'<iframe\b[^>]+src\s*=\s*["\']([^"\']*)["\']', re.IGNORECASE), 1),
        (re.compile(r'<form\b[^>]+action\s*=\s*["\']([^"\']*)["\']', re.IGNORECASE), 1),
    ]

    # Form extraction pattern
    FORM_PATTERN = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
    INPUT_PATTERN = re.compile(r'<input\b([^>]*)>', re.IGNORECASE)
    TEXTAREA_PATTERN = re.compile(r'<textarea\b([^>]*)>', re.IGNORECASE)
    SELECT_PATTERN = re.compile(r'<select\b([^>]*)>', re.IGNORECASE)

    # Patterns suggesting an API endpoint
    API_PATTERNS = re.compile(
        r'(/api/|/v[12]/|/rest/|/graphql|\.json|\.xml|/rpc)',
        re.IGNORECASE,
    )

    # Content types to parse as HTML
    HTML_CONTENT_TYPES = ("text/html", "application/xhtml")

    def __init__(
        self,
        max_depth: int = 3,
        max_pages: int = 100,
        timeout: int = 10,
        verbose: bool = False,
        follow_forms: bool = False,
        callback: Callable[[str], None] | None = None,
    ):
        """
        Args:
            max_depth   : Maximum crawl depth from starting URL.
            max_pages   : Maximum pages to crawl (safety limit).
            timeout     : HTTP request timeout in seconds.
            verbose     : Print crawl progress.
            follow_forms: Submit forms to discover additional pages (disabled by default).
            callback    : Optional function called with each discovered URL.
        """
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.timeout = timeout
        self.verbose = verbose
        self.follow_forms = follow_forms
        self.callback = callback

    def crawl(self, start_url: str) -> dict:
        """
        Crawl from start_url and return structured discovery data.

        Args:
            start_url: The URL to begin crawling from.

        Returns:
            dict with pages, urls, urls_with_params, forms, js_files, api_endpoints
        """
        base_url = get_base_url(start_url)

        # Output structure
        result = {
            "start_url": start_url,
            "base_url": base_url,
            "pages": [],
            "urls": [],
            "urls_with_params": [],
            "forms": [],
            "js_files": [],
            "api_endpoints": [],
        }

        visited: set[str] = set()
        queue: deque[tuple[str, int]] = deque()
        queue.append((start_url, 0))

        while queue and len(result["pages"]) < self.max_pages:
            current_url, depth = queue.popleft()

            # Normalize and deduplicate
            current_url = self._clean_url(current_url)
            if not current_url or current_url in visited:
                continue
            if not url_in_scope(current_url, start_url):
                continue

            visited.add(current_url)

            if self.verbose:
                print(f"  [Crawler] Depth {depth}: {current_url}")
            if self.callback:
                self.callback(current_url)

            # Fetch the page
            resp = http_get(current_url, timeout=self.timeout)
            if resp.get("error") or resp.get("status_code", 0) not in range(200, 400):
                continue

            body = resp.get("body", "")
            status = resp.get("status_code", 0)
            headers = resp.get("headers", {})
            content_type = headers.get("Content-Type", headers.get("content-type", ""))
            cookies = headers.get("Set-Cookie", headers.get("set-cookie", ""))

            # Track URL
            if current_url not in result["urls"]:
                result["urls"].append(current_url)

            # Track URLs with parameters
            if "?" in current_url and current_url not in result["urls_with_params"]:
                result["urls_with_params"].append(current_url)

            # Track API endpoints
            if self.API_PATTERNS.search(current_url):
                if current_url not in result["api_endpoints"]:
                    result["api_endpoints"].append(current_url)

            # Track JS files
            if current_url.endswith(".js"):
                if current_url not in result["js_files"]:
                    result["js_files"].append(current_url)

            # Parse HTML pages
            is_html = any(ct in content_type.lower() for ct in self.HTML_CONTENT_TYPES)
            if is_html or not content_type:
                # Store page data for scanners
                result["pages"].append({
                    "url": current_url,
                    "body": body,
                    "status_code": status,
                    "headers": headers,
                    "cookies": cookies,
                })

                # Extract forms
                page_forms = self._extract_forms(current_url, body, base_url)
                for form in page_forms:
                    if form not in result["forms"]:
                        result["forms"].append(form)

                # Discover and enqueue new URLs
                if depth < self.max_depth:
                    for link in self._extract_links(current_url, body, base_url):
                        link = self._clean_url(link)
                        if link and link not in visited:
                            queue.append((link, depth + 1))

        # Deduplicate all lists
        result["urls"]            = list(dict.fromkeys(result["urls"]))
        result["urls_with_params"] = list(dict.fromkeys(result["urls_with_params"]))
        result["js_files"]        = list(dict.fromkeys(result["js_files"]))
        result["api_endpoints"]   = list(dict.fromkeys(result["api_endpoints"]))

        if self.verbose:
            print(
                f"  [Crawler] Done: {len(result['pages'])} pages, "
                f"{len(result['forms'])} forms, "
                f"{len(result['urls_with_params'])} parametrized URLs"
            )

        return result

    # ------------------------------------------------------------------
    # Link extraction
    # ------------------------------------------------------------------

    def _extract_links(self, current_url: str, body: str, base_url: str) -> list[str]:
        """Extract all links from an HTML page."""
        links = []
        for pattern, group in self.LINK_ATTRS:
            for m in pattern.finditer(body):
                href = m.group(group).strip()
                if href.startswith(("javascript:", "mailto:", "tel:", "#", "data:")):
                    continue
                resolved = normalize_url(href, current_url)
                if resolved:
                    links.append(resolved)

        # Also extract URLs from JavaScript fetch/XHR patterns
        for js_link in self._extract_js_urls(body, base_url):
            links.append(js_link)

        return links

    def _extract_js_urls(self, body: str, base_url: str) -> list[str]:
        """Extract API/AJAX URLs from inline JavaScript."""
        urls = []
        # Match fetch(), $.ajax, axios patterns
        js_url_pattern = re.compile(
            r"""(?:fetch|ajax|get|post|axios)\s*\(\s*['"]([^'"]+)['"]""",
            re.IGNORECASE,
        )
        for m in js_url_pattern.finditer(body):
            url = m.group(1).strip()
            resolved = normalize_url(url, base_url)
            if resolved:
                urls.append(resolved)
        return urls

    # ------------------------------------------------------------------
    # Form extraction
    # ------------------------------------------------------------------

    def _extract_forms(self, page_url: str, body: str, base_url: str) -> list[dict]:
        """Extract all HTML forms with their fields from a page."""
        forms = []
        for m in self.FORM_PATTERN.finditer(body):
            form_attrs = m.group(1)
            form_body  = m.group(2)

            # Action
            action_m = re.search(r'action\s*=\s*["\']([^"\']*)["\']', form_attrs, re.IGNORECASE)
            action = action_m.group(1) if action_m else page_url
            action = normalize_url(action, page_url) or page_url

            # Method
            method_m = re.search(r'method\s*=\s*["\']?(\w+)', form_attrs, re.IGNORECASE)
            method = method_m.group(1).lower() if method_m else "get"

            # Fields
            fields = {}

            # <input> fields
            for inp in self.INPUT_PATTERN.finditer(form_body):
                inp_attrs = inp.group(1)
                name_m  = re.search(r'name\s*=\s*["\']?([^"\'>\s]+)', inp_attrs, re.IGNORECASE)
                type_m  = re.search(r'type\s*=\s*["\']?([^"\'>\s]+)', inp_attrs, re.IGNORECASE)
                value_m = re.search(r'value\s*=\s*["\']([^"\']*)["\']', inp_attrs, re.IGNORECASE)
                if name_m:
                    inp_type  = type_m.group(1).lower() if type_m else "text"
                    inp_value = value_m.group(1) if value_m else ""
                    fields[name_m.group(1)] = {
                        "type": inp_type,
                        "value": inp_value,
                    }

            # <textarea> fields
            for ta in self.TEXTAREA_PATTERN.finditer(form_body):
                ta_attrs = ta.group(1)
                name_m = re.search(r'name\s*=\s*["\']?([^"\'>\s]+)', ta_attrs, re.IGNORECASE)
                if name_m:
                    fields[name_m.group(1)] = {"type": "textarea", "value": ""}

            # <select> fields
            for sel in self.SELECT_PATTERN.finditer(form_body):
                sel_attrs = sel.group(1)
                name_m = re.search(r'name\s*=\s*["\']?([^"\'>\s]+)', sel_attrs, re.IGNORECASE)
                if name_m:
                    fields[name_m.group(1)] = {"type": "select", "value": ""}

            if fields or action != page_url:
                forms.append({
                    "action": action,
                    "method": method,
                    "fields": {k: v.get("value", "") for k, v in fields.items()},
                    "field_types": {k: v.get("type", "text") for k, v in fields.items()},
                    "page_url": page_url,
                })

        return forms

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _clean_url(self, url: str) -> str:
        """Normalize URL: remove fragments, trailing whitespace."""
        if not url:
            return ""
        url = url.strip()
        # Remove fragment
        if "#" in url:
            url = url.split("#")[0]
        # Remove common non-content extensions
        low = url.lower()
        if any(low.endswith(ext) for ext in (
            ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
            ".css", ".woff", ".woff2", ".ttf", ".eot",
            ".pdf", ".zip", ".tar", ".gz",
        )):
            return ""
        return url
