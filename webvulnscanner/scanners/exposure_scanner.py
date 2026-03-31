"""
Sensitive Data Exposure Scanner
==================================
Checks for accidentally exposed sensitive files and data:
  - .git/config, .svn/entries (version control leakage)
  - .env, .env.local, .env.production (credential files)
  - Backup files (.bak, .old, .sql, .zip)
  - Admin panels without authentication
  - robots.txt for hidden path hints
  - Log files and debug output
  - Configuration files

OWASP Top 10 2021: A02 - Cryptographic Failures / A05 - Security Misconfiguration
CWE-538: Insertion of Sensitive Information into Externally-Accessible File or Directory

Author  : Edward Marez
Course  : CSIS-3385 Database and Web Vulnerability and Security (ACC)
License : MIT
"""

from __future__ import annotations

import re
from .base_scanner import BaseScanner


class ExposureScanner(BaseScanner):
    """
    Sensitive file and data exposure scanner.

    Probes for common sensitive paths that should not be publicly accessible.
    """

    name = "ExposureScanner"
    description = "Sensitive file/data exposure detection (.git, .env, backups, config)"
    owasp_category = "A02: Cryptographic Failures"

    # Categories of paths to check, with their severity and detection patterns
    PATH_CATEGORIES = [
        {
            "category": "Version Control",
            "severity": "critical",
            "owasp": "A02:2021 - Cryptographic Failures",
            "cwe": "CWE-538: Insertion of Sensitive Information into Externally-Accessible File or Directory",
            "paths": ["git_svn"],
            "indicators": ["[core]", "[remote", "[branch", "gitdir", "HEAD", "ref:"],
            "remediation": (
                "Block access to .git and .svn directories via web server configuration. "
                "For Apache: Deny from all. For Nginx: location ~ /\\.(git|svn) { deny all; }. "
                "Ensure version control metadata is never deployed to the web root."
            ),
        },
        {
            "category": "Environment / Secrets",
            "severity": "critical",
            "owasp": "A02:2021 - Cryptographic Failures",
            "cwe": "CWE-312: Cleartext Storage of Sensitive Information",
            "paths": ["env_config"],
            "indicators": ["DB_PASSWORD", "SECRET_KEY", "API_KEY", "DATABASE_URL",
                           "AWS_SECRET", "PASSWORD=", "SECRET=", "TOKEN=",
                           "define(", "DB_HOST", "<?php"],
            "remediation": (
                "Never deploy .env files or configuration files to the web root. "
                "Use environment variables injected at deployment. "
                "Add .env to .gitignore and block via web server rules."
            ),
        },
        {
            "category": "Backup Files",
            "severity": "high",
            "owasp": "A02:2021 - Cryptographic Failures",
            "cwe": "CWE-530: Exposure of Backup File to an Unauthorized Control Sphere",
            "paths": ["backup_files"],
            "indicators": ["INSERT INTO", "CREATE TABLE", "DROP TABLE", "--", "PK\x03\x04"],
            "remediation": (
                "Remove all backup, archive, and export files from the web root. "
                "Store backups in a non-web-accessible directory or separate storage service."
            ),
        },
        {
            "category": "Admin Panels",
            "severity": "high",
            "owasp": "A01:2021 - Broken Access Control",
            "cwe": "CWE-285: Improper Authorization",
            "paths": ["admin_panels"],
            "indicators": ["admin", "dashboard", "login", "password", "WordPress", "phpMyAdmin"],
            "remediation": (
                "Restrict admin panel access by IP allowlist, VPN, or strong authentication. "
                "Do not expose admin interfaces to the public internet."
            ),
        },
        {
            "category": "Log Files",
            "severity": "medium",
            "owasp": "A09:2021 - Security Logging and Monitoring Failures",
            "cwe": "CWE-532: Insertion of Sensitive Information into Log File",
            "paths": ["log_files"],
            "indicators": ["ERROR", "Exception", "stack trace", "Warning:", "GET /", "POST /"],
            "remediation": (
                "Block public access to log directories and files. "
                "Rotate and archive logs to non-web-accessible storage."
            ),
        },
        {
            "category": "API Endpoints",
            "severity": "medium",
            "owasp": "A05:2021 - Security Misconfiguration",
            "cwe": "CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
            "paths": ["api_endpoints"],
            "indicators": ["swagger", "openapi", "api", "endpoints", "paths", "components"],
            "remediation": (
                "Restrict Swagger/OpenAPI docs to authenticated users in production. "
                "Do not expose internal API documentation publicly."
            ),
        },
    ]

    def scan(self, target: str, crawled_data: dict | None = None) -> list[dict]:
        self.start_scan()
        path_data = self.load_payloads("sensitive_paths")
        base = target.rstrip("/")

        for cat in self.PATH_CATEGORIES:
            for path_key in cat["paths"]:
                paths = path_data.get(path_key, [])
                for path in paths:
                    url = f"{base}/{path.lstrip('/')}"
                    self._probe_path(url, cat)

        # Also parse robots.txt for interesting disallowed paths
        self._check_robots_txt(base, path_data)

        return self.end_scan()

    def _probe_path(self, url: str, cat: dict) -> None:
        """Probe a single path and check for sensitive content."""
        resp = self.get(url)
        if resp.get("error"):
            return

        status = resp.get("status_code", 0)
        body = resp.get("body", "")

        # Must get a 200 (or 403 for existence proof) to flag
        if status not in (200, 206):
            if status == 403:
                # 403 = exists but forbidden — still an info finding
                self.add_finding(
                    title=f"Sensitive Path Exists (Forbidden): {url.split('/')[-1]}",
                    severity="info",
                    description=(
                        f"The path {url!r} returned HTTP 403 (Forbidden), indicating it exists "
                        f"but access is currently blocked. Verify this is intentional and consider "
                        "if the path itself should be hidden."
                    ),
                    url=url,
                    owasp=cat["owasp"],
                    cwe=cat["cwe"],
                    evidence=f"HTTP 403 at {url}",
                    remediation=cat["remediation"],
                )
            return

        # Check for indicator content
        match = self._find_indicator(body, cat["indicators"])
        if match or len(body) > 10:
            # For very small responses, still flag (e.g., empty .env file)
            sev = cat["severity"] if match else "low"
            filename = url.split("/")[-1] or url.split("/")[-2]
            self.add_finding(
                title=f"{cat['category']} Exposed: {filename}",
                severity=sev,
                description=(
                    f"A {cat['category'].lower()} file at {url!r} is publicly accessible. "
                    "This may expose credentials, configuration data, or source code metadata."
                ),
                url=url,
                owasp=cat["owasp"],
                cwe=cat["cwe"],
                evidence=f"HTTP {status} | Content snippet: {match or body[:100]!r}",
                remediation=cat["remediation"],
            )

    def _check_robots_txt(self, base: str, path_data: dict) -> None:
        """Fetch robots.txt and flag Disallow paths as potential sensitive areas."""
        resp = self.get(f"{base}/robots.txt")
        if resp.get("error") or resp.get("status_code") != 200:
            return

        body = resp.get("body", "")
        disallowed = re.findall(r"Disallow:\s*(/[^\n\r]*)", body, re.IGNORECASE)

        if disallowed:
            self.add_finding(
                title="robots.txt Reveals Sensitive Paths",
                severity="info",
                description=(
                    "The robots.txt file lists directories that are disallowed for indexing. "
                    "These paths may reveal the existence of admin panels, backup directories, "
                    "or other sensitive areas. Attackers routinely check robots.txt."
                ),
                url=f"{base}/robots.txt",
                owasp="A05:2021 - Security Misconfiguration",
                cwe="CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
                evidence=f"Disallowed paths: {disallowed}",
                remediation=(
                    "Consider whether listing sensitive paths in robots.txt is appropriate. "
                    "robots.txt is public — it does not prevent access, only indexing."
                ),
            )

            # Probe each disallowed path
            for path in disallowed[:10]:
                probe_url = base + path.rstrip()
                probe = self.get(probe_url)
                if probe.get("status_code") == 200 and probe.get("body"):
                    self.add_finding(
                        title=f"Disallowed Path Accessible: {path}",
                        severity="medium",
                        description=(
                            f"The path {path!r} listed in robots.txt is publicly accessible "
                            "(HTTP 200). Verify this path does not expose sensitive content."
                        ),
                        url=probe_url,
                        owasp="A01:2021 - Broken Access Control",
                        cwe="CWE-284: Improper Access Control",
                        evidence=f"HTTP 200 on robots.txt-disallowed path {path}",
                        remediation=(
                            "Apply authentication or IP restrictions to sensitive directories. "
                            "Remove the path from robots.txt if it should not exist publicly."
                        ),
                    )

    def _find_indicator(self, body: str, indicators: list) -> str | None:
        """Return first indicator found in body, with surrounding context."""
        for ind in indicators:
            if ind in body:
                idx = body.find(ind)
                return body[max(0, idx - 5): idx + len(ind) + 50]
        return None
