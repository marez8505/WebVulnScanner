"""
Utility functions for WebVulnScanner.

Author  : Edward Marez
Course  : CSIS-3385 Database and Web Vulnerability and Security (ACC)
License : MIT
"""

from __future__ import annotations

import re
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any
from datetime import datetime, timezone


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

DEFAULT_TIMEOUT = 10
DEFAULT_HEADERS = {
    "User-Agent": (
        "WebVulnScanner/1.0 (Educational Security Scanner; "
        "https://github.com/edwardmarez/WebVulnScanner; "
        "AUTHORIZED TESTING ONLY)"
    ),
}


def http_get(
    url: str,
    headers: dict | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    allow_redirects: bool = True,
) -> dict:
    """
    Perform an HTTP GET request using the standard library only.

    Returns a dict with keys:
      url, status_code, headers, body, error
    """
    merged = {**DEFAULT_HEADERS, **(headers or {})}
    req = urllib.request.Request(url, headers=merged, method="GET")
    return _do_request(req, timeout, allow_redirects)


def http_post(
    url: str,
    data: dict | str | bytes,
    headers: dict | None = None,
    timeout: int = DEFAULT_TIMEOUT,
) -> dict:
    """
    Perform an HTTP POST request.

    Returns the same dict shape as http_get.
    """
    if isinstance(data, dict):
        body = urllib.parse.urlencode(data).encode("utf-8")
        content_type = "application/x-www-form-urlencoded"
    elif isinstance(data, str):
        body = data.encode("utf-8")
        content_type = "text/plain"
    else:
        body = data
        content_type = "application/octet-stream"

    merged = {
        **DEFAULT_HEADERS,
        "Content-Type": content_type,
        **(headers or {}),
    }
    req = urllib.request.Request(url, data=body, headers=merged, method="POST")
    return _do_request(req, timeout, allow_redirects=False)


def _do_request(
    req: urllib.request.Request,
    timeout: int,
    allow_redirects: bool,
) -> dict:
    """Internal request executor."""
    result = {
        "url": req.full_url,
        "status_code": None,
        "headers": {},
        "body": "",
        "error": None,
        "elapsed": 0.0,
    }
    import time
    start = time.perf_counter()
    try:
        if not allow_redirects:
            # Disable automatic redirect following
            opener = urllib.request.build_opener(NoRedirectHandler())
            response = opener.open(req, timeout=timeout)
        else:
            response = urllib.request.urlopen(req, timeout=timeout)

        result["status_code"] = response.status
        result["headers"] = dict(response.headers)
        raw = response.read()
        try:
            result["body"] = raw.decode("utf-8", errors="replace")
        except Exception:
            result["body"] = raw.decode("latin-1", errors="replace")
    except urllib.error.HTTPError as e:
        result["status_code"] = e.code
        result["headers"] = dict(e.headers) if e.headers else {}
        try:
            result["body"] = e.read().decode("utf-8", errors="replace")
        except Exception:
            result["body"] = ""
        result["error"] = f"HTTP {e.code}: {e.reason}"
    except urllib.error.URLError as e:
        result["error"] = str(e.reason)
    except socket.timeout:
        result["error"] = "Connection timed out"
    except Exception as e:
        result["error"] = str(e)
    finally:
        result["elapsed"] = round(time.perf_counter() - start, 3)
    return result


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disable automatic HTTP redirect following."""
    def http_error_302(self, req, fp, code, msg, headers):
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)
    http_error_301 = http_error_302
    http_error_303 = http_error_302
    http_error_307 = http_error_302
    http_error_308 = http_error_302


# ---------------------------------------------------------------------------
# URL helpers
# ---------------------------------------------------------------------------

def normalize_url(url: str, base: str = "") -> str:
    """Normalize a URL, resolving relative paths against a base URL."""
    if not url:
        return ""
    if url.startswith("//"):
        parsed = urllib.parse.urlparse(base)
        return f"{parsed.scheme}:{url}"
    if url.startswith(("http://", "https://")):
        return url
    if base:
        return urllib.parse.urljoin(base, url)
    return url


def get_base_url(url: str) -> str:
    """Return scheme://host (no path)."""
    p = urllib.parse.urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def add_param(url: str, param: str, value: str) -> str:
    """Inject or replace a query parameter in a URL."""
    p = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(p.query, keep_blank_values=True)
    qs[param] = [value]
    new_query = urllib.parse.urlencode(qs, doseq=True)
    return p._replace(query=new_query).geturl()


def url_in_scope(url: str, base: str) -> bool:
    """Return True if the URL is within the same host/port as base."""
    u = urllib.parse.urlparse(url)
    b = urllib.parse.urlparse(base)
    return u.netloc == b.netloc


def extract_params(url: str) -> dict:
    """Return query parameters from a URL as a dict of {name: value}."""
    parsed = urllib.parse.urlparse(url)
    return {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}


# ---------------------------------------------------------------------------
# Payload loading
# ---------------------------------------------------------------------------

PAYLOADS_DIR = Path(__file__).parent / "payloads"


def load_payloads(name: str) -> dict:
    """Load a payload JSON file by name (without .json extension)."""
    path = PAYLOADS_DIR / f"{name}.json"
    if not path.exists():
        return {}
    with path.open(encoding="utf-8") as f:
        return json.load(f)


# ---------------------------------------------------------------------------
# Finding / severity helpers
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def severity_rank(severity: str) -> int:
    return SEVERITY_ORDER.get(severity.lower(), 99)


def sort_findings(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: severity_rank(f.get("severity", "info")))


def make_finding(
    title: str,
    severity: str,
    description: str,
    url: str,
    owasp: str,
    cwe: str,
    evidence: str = "",
    remediation: str = "",
    scanner: str = "",
) -> dict:
    """Construct a standardised vulnerability finding dict."""
    return {
        "title": title,
        "severity": severity,
        "description": description,
        "url": url,
        "owasp": owasp,
        "cwe": cwe,
        "evidence": evidence,
        "remediation": remediation,
        "scanner": scanner,
        "timestamp": datetime.now(tz=timezone.utc).isoformat(),
    }


# ---------------------------------------------------------------------------
# Printing / console output helpers
# ---------------------------------------------------------------------------

SEVERITY_COLORS = {
    "critical": "\033[1;91m",
    "high":     "\033[1;31m",
    "medium":   "\033[1;33m",
    "low":      "\033[1;34m",
    "info":     "\033[1;36m",
}
RESET = "\033[0m"


def colored(text: str, color_code: str) -> str:
    """Return ANSI-colored text."""
    return f"{color_code}{text}{RESET}"


def print_finding(finding: dict, use_color: bool = True) -> None:
    sev = finding.get("severity", "info").upper()
    color = SEVERITY_COLORS.get(finding.get("severity", "info").lower(), "")
    tag = colored(f"[{sev}]", color) if use_color else f"[{sev}]"
    print(f"  {tag} {finding['title']}")
    print(f"       URL  : {finding.get('url', 'N/A')}")
    print(f"       OWASP: {finding.get('owasp', 'N/A')}")
    print(f"       CWE  : {finding.get('cwe', 'N/A')}")
    if finding.get("evidence"):
        ev = str(finding["evidence"])[:120]
        print(f"       Evidence: {ev}")
    print()


def print_banner():
    banner = r"""
 __        __   _    __     __      _         _____
 \ \      / /__| |__\ \   / /     | |_ __   / ____|
  \ \ /\ / / _ \ '_ \\ \ / /  _  | | '_ \ | |
   \ V  V /  __/ |_) |\ V /  | |_| | | | || |____
    \_/\_/ \___|_.__/  \_/    \___/|_| |_| \_____|
  Scanner v1.0 — OWASP Top 10 Web Vulnerability Scanner
  Author: Edward Marez | CSIS-3385 ACC | MIT License
"""
    print(banner)
    print("  ⚠  AUTHORIZED TESTING ONLY — Never scan without explicit written permission.")
    print("  ⚠  Use the built-in demo server for safe, self-contained testing.\n")


# ---------------------------------------------------------------------------
# Misc
# ---------------------------------------------------------------------------

def is_binary(data: bytes) -> bool:
    """Return True if data appears to be binary (non-text) content."""
    try:
        data[:512].decode("utf-8")
        return False
    except UnicodeDecodeError:
        return True


def truncate(text: str, max_len: int = 200) -> str:
    """Truncate a string to max_len characters."""
    if len(text) <= max_len:
        return text
    return text[:max_len] + "..."


def sanitize_for_html(text: str) -> str:
    """Escape HTML special characters for safe display in reports."""
    return (str(text)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#x27;"))
