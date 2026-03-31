"""
Vulnerability Assessment Report Generator
==========================================
Generates professional HTML and JSON reports from scan findings.

HTML report features:
  - Executive summary with severity breakdown
  - OWASP Top 10 mapping overview
  - Detailed per-finding sections with CWE, evidence, remediation
  - Color-coded severity badges
  - Sortable/filterable findings table

JSON report:
  - Full machine-readable findings data
  - Metadata (scan time, target, scanner versions)
  - OWASP category groupings

Author  : Edward Marez
Course  : CSIS-3385 Database and Web Vulnerability and Security (ACC)
License : MIT
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from jinja2 import Environment, BaseLoader
    JINJA2_AVAILABLE = True
except ImportError:
    JINJA2_AVAILABLE = False

from .utils import sanitize_for_html, sort_findings, severity_rank


# ---------------------------------------------------------------------------
# OWASP Top 10 2021 reference data
# ---------------------------------------------------------------------------

OWASP_TOP10 = {
    "A01:2021": {
        "title": "Broken Access Control",
        "description": (
            "Access control enforces policy such that users cannot act outside their intended permissions. "
            "Failures typically lead to unauthorized information disclosure, modification, or destruction "
            "of all data, or performing a business function outside the user's limits."
        ),
        "cwe_examples": ["CWE-22", "CWE-285", "CWE-352", "CWE-639"],
    },
    "A02:2021": {
        "title": "Cryptographic Failures",
        "description": (
            "Failures related to cryptography (or lack thereof) often lead to exposure of sensitive data. "
            "Common issues include weak algorithms, poor key management, and data transmitted in cleartext."
        ),
        "cwe_examples": ["CWE-312", "CWE-319", "CWE-326", "CWE-295"],
    },
    "A03:2021": {
        "title": "Injection",
        "description": (
            "Injection flaws occur when untrusted data is sent to an interpreter as part of a command or query. "
            "SQL, NoSQL, OS command, and LDAP injection are common. Reflected, stored, and DOM-based XSS are included."
        ),
        "cwe_examples": ["CWE-79", "CWE-89", "CWE-77"],
    },
    "A04:2021": {
        "title": "Insecure Design",
        "description": (
            "Insecure design refers to missing or ineffective control designs. "
            "It focuses on risks related to design and architectural flaws."
        ),
        "cwe_examples": ["CWE-73", "CWE-183"],
    },
    "A05:2021": {
        "title": "Security Misconfiguration",
        "description": (
            "The most commonly seen issue. Includes missing security hardening, unnecessary features enabled, "
            "default accounts unchanged, overly informative error messages, and missing security headers."
        ),
        "cwe_examples": ["CWE-16", "CWE-611", "CWE-693"],
    },
    "A06:2021": {
        "title": "Vulnerable and Outdated Components",
        "description": (
            "Using components with known vulnerabilities (libraries, frameworks, software) "
            "may undermine defenses and enable various attacks."
        ),
        "cwe_examples": ["CWE-1035", "CWE-937"],
    },
    "A07:2021": {
        "title": "Identification and Authentication Failures",
        "description": (
            "Confirmation of the user's identity, authentication, and session management is critical. "
            "Failures include weak passwords, insecure session handling, and missing MFA."
        ),
        "cwe_examples": ["CWE-287", "CWE-307", "CWE-521", "CWE-614"],
    },
    "A08:2021": {
        "title": "Software and Data Integrity Failures",
        "description": (
            "Failures relating to code and infrastructure that does not protect against integrity violations. "
            "Includes insecure deserialization and CI/CD pipeline integrity."
        ),
        "cwe_examples": ["CWE-494", "CWE-829"],
    },
    "A09:2021": {
        "title": "Security Logging and Monitoring Failures",
        "description": (
            "Insufficient logging and monitoring, combined with missing or ineffective incident response, "
            "allows attackers to persist and pivot to more systems."
        ),
        "cwe_examples": ["CWE-117", "CWE-223", "CWE-532"],
    },
    "A10:2021": {
        "title": "Server-Side Request Forgery",
        "description": (
            "SSRF flaws occur whenever a web application fetches a remote resource without validating "
            "the user-supplied URL. Attackers can coerce the server to make requests to unexpected destinations."
        ),
        "cwe_examples": ["CWE-918"],
    },
}

SEVERITY_COLORS = {
    "critical": "#dc2626",
    "high":     "#ea580c",
    "medium":   "#ca8a04",
    "low":      "#2563eb",
    "info":     "#6b7280",
}

SEVERITY_BG_COLORS = {
    "critical": "#fee2e2",
    "high":     "#ffedd5",
    "medium":   "#fef9c3",
    "low":      "#dbeafe",
    "info":     "#f3f4f6",
}


# ---------------------------------------------------------------------------
# Report Generator
# ---------------------------------------------------------------------------

class ReportGenerator:
    """Generates HTML and JSON vulnerability assessment reports."""

    def __init__(self, findings: list[dict], metadata: dict | None = None):
        """
        Args:
            findings : List of finding dicts (from scanners).
            metadata : Additional scan metadata (target, duration, etc.).
        """
        self.findings = sort_findings(findings)
        self.metadata = metadata or {}

    def generate_json(self, output_path: str | None = None) -> str:
        """
        Generate a JSON report.

        Returns the JSON string. If output_path is given, also writes to file.
        """
        report = self._build_report_data()
        json_str = json.dumps(report, indent=2, default=str)
        if output_path:
            Path(output_path).write_text(json_str, encoding="utf-8")
        return json_str

    def generate_html(self, output_path: str | None = None) -> str:
        """
        Generate an HTML report.

        Returns the HTML string. If output_path is given, also writes to file.
        """
        report_data = self._build_report_data()
        html = self._render_html(report_data)
        if output_path:
            Path(output_path).write_text(html, encoding="utf-8")
        return html

    # ------------------------------------------------------------------
    # Data preparation
    # ------------------------------------------------------------------

    def _build_report_data(self) -> dict:
        """Build the complete report data structure."""
        now = datetime.now(tz=timezone.utc)

        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        owasp_groups: dict[str, list] = {k: [] for k in OWASP_TOP10}
        unknown_group: list = []

        for finding in self.findings:
            sev = finding.get("severity", "info").lower()
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

            # Group by OWASP category
            owasp_ref = finding.get("owasp", "")
            matched = False
            for key in OWASP_TOP10:
                if key.lower() in owasp_ref.lower() or key.split(":")[0].lower() in owasp_ref.lower():
                    owasp_groups[key].append(finding)
                    matched = True
                    break
            if not matched:
                unknown_group.append(finding)

        risk_score = self._calculate_risk_score(severity_counts)

        return {
            "metadata": {
                "title": "WebVulnScanner — Vulnerability Assessment Report",
                "author": "Edward Marez",
                "course": "CSIS-3385 Database and Web Vulnerability and Security (ACC)",
                "tool": "WebVulnScanner v1.0",
                "generated_at": now.isoformat(),
                "target": self.metadata.get("target", "N/A"),
                "scan_duration": self.metadata.get("duration", "N/A"),
                "scanners_run": self.metadata.get("scanners", []),
                "pages_crawled": self.metadata.get("pages_crawled", 0),
                "total_requests": self.metadata.get("total_requests", 0),
                "disclaimer": (
                    "AUTHORIZED TESTING ONLY. This report was generated against an intentionally "
                    "vulnerable test server for educational purposes. Never scan systems without "
                    "explicit written permission."
                ),
            },
            "summary": {
                "total_findings": len(self.findings),
                "severity_counts": severity_counts,
                "risk_score": risk_score,
                "risk_level": self._risk_level(risk_score),
            },
            "owasp_coverage": {
                key: {
                    "info": OWASP_TOP10[key],
                    "findings_count": len(owasp_groups[key]),
                    "findings": owasp_groups[key],
                }
                for key in OWASP_TOP10
            },
            "findings": self.findings,
        }

    def _calculate_risk_score(self, counts: dict) -> int:
        """Calculate a 0-100 risk score from severity counts."""
        weights = {"critical": 40, "high": 15, "medium": 5, "low": 1, "info": 0}
        raw = sum(counts.get(s, 0) * w for s, w in weights.items())
        return min(100, raw)

    def _risk_level(self, score: int) -> str:
        if score >= 75:
            return "CRITICAL"
        if score >= 50:
            return "HIGH"
        if score >= 25:
            return "MEDIUM"
        if score > 0:
            return "LOW"
        return "INFORMATIONAL"

    # ------------------------------------------------------------------
    # HTML rendering
    # ------------------------------------------------------------------

    def _render_html(self, data: dict) -> str:
        """Render the HTML report."""
        if JINJA2_AVAILABLE:
            return self._render_jinja2(data)
        return self._render_fallback(data)

    def _render_jinja2(self, data: dict) -> str:
        """Render using Jinja2 templating."""
        env = Environment(loader=BaseLoader(), autoescape=True)
        template = env.from_string(HTML_TEMPLATE)
        return template.render(
            data=data,
            owasp=OWASP_TOP10,
            sev_colors=SEVERITY_COLORS,
            sev_bg=SEVERITY_BG_COLORS,
        )

    def _render_fallback(self, data: dict) -> str:
        """Render using simple string formatting (no Jinja2 dependency)."""
        meta = data["metadata"]
        summary = data["summary"]
        findings = data["findings"]
        counts = summary["severity_counts"]

        # Build findings HTML
        findings_html = ""
        for i, f in enumerate(findings, 1):
            sev = f.get("severity", "info").lower()
            color = SEVERITY_COLORS.get(sev, "#6b7280")
            bg    = SEVERITY_BG_COLORS.get(sev, "#f3f4f6")
            findings_html += f"""
            <div class="finding" id="finding-{i}" style="border-left:4px solid {color};margin:16px 0;padding:16px;background:{bg};border-radius:4px;">
              <div style="display:flex;align-items:center;gap:12px;margin-bottom:8px;">
                <span style="background:{color};color:white;padding:2px 10px;border-radius:12px;font-size:0.8em;font-weight:bold;text-transform:uppercase;">{sanitize_for_html(sev)}</span>
                <strong style="font-size:1.05em;">{sanitize_for_html(f.get('title',''))}</strong>
              </div>
              <p style="margin:4px 0;color:#374151;">{sanitize_for_html(f.get('description',''))}</p>
              <table style="width:100%;border-collapse:collapse;margin-top:8px;font-size:0.9em;">
                <tr><td style="padding:3px 8px;width:120px;color:#6b7280;font-weight:bold;">URL</td><td style="padding:3px 8px;font-family:monospace;word-break:break-all;">{sanitize_for_html(f.get('url',''))}</td></tr>
                <tr><td style="padding:3px 8px;color:#6b7280;font-weight:bold;">OWASP</td><td style="padding:3px 8px;">{sanitize_for_html(f.get('owasp',''))}</td></tr>
                <tr><td style="padding:3px 8px;color:#6b7280;font-weight:bold;">CWE</td><td style="padding:3px 8px;">{sanitize_for_html(f.get('cwe',''))}</td></tr>
                <tr><td style="padding:3px 8px;color:#6b7280;font-weight:bold;">Scanner</td><td style="padding:3px 8px;">{sanitize_for_html(f.get('scanner',''))}</td></tr>
                <tr><td style="padding:3px 8px;color:#6b7280;font-weight:bold;">Evidence</td><td style="padding:3px 8px;font-family:monospace;word-break:break-all;">{sanitize_for_html(f.get('evidence',''))}</td></tr>
                <tr><td style="padding:3px 8px;color:#6b7280;font-weight:bold;">Remediation</td><td style="padding:3px 8px;">{sanitize_for_html(f.get('remediation',''))}</td></tr>
              </table>
            </div>"""

        # OWASP summary table
        owasp_rows = ""
        for key, info in OWASP_TOP10.items():
            count = len(data["owasp_coverage"][key]["findings"])
            badge_color = "#dc2626" if count > 0 else "#16a34a"
            owasp_rows += f"""
              <tr>
                <td style="padding:8px 12px;font-weight:bold;white-space:nowrap;">{sanitize_for_html(key)}</td>
                <td style="padding:8px 12px;">{sanitize_for_html(info['title'])}</td>
                <td style="padding:8px 12px;text-align:center;">
                  <span style="background:{badge_color};color:white;padding:2px 8px;border-radius:10px;font-weight:bold;">{count}</span>
                </td>
              </tr>"""

        risk_color = SEVERITY_COLORS.get(summary["risk_level"].lower(), "#6b7280")

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>WebVulnScanner — Vulnerability Report</title>
  <style>
    *, *::before, *::after {{ box-sizing: border-box; }}
    body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; margin: 0; background: #f8fafc; color: #1e293b; line-height: 1.6; }}
    .container {{ max-width: 1100px; margin: 0 auto; padding: 32px 24px; }}
    .header {{ background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%); color: white; padding: 40px; border-radius: 12px; margin-bottom: 32px; }}
    .header h1 {{ margin: 0 0 8px; font-size: 2em; }}
    .header .meta {{ opacity: 0.75; font-size: 0.9em; }}
    .disclaimer {{ background: #fef3c7; border: 2px solid #f59e0b; padding: 14px 18px; border-radius: 8px; margin-bottom: 24px; font-size: 0.9em; }}
    .card {{ background: white; border-radius: 10px; padding: 24px; box-shadow: 0 1px 4px rgba(0,0,0,0.08); margin-bottom: 24px; }}
    h2 {{ color: #1e293b; font-size: 1.3em; margin: 0 0 16px; border-bottom: 2px solid #e2e8f0; padding-bottom: 8px; }}
    h3 {{ color: #334155; margin: 0 0 12px; }}
    .summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 16px; }}
    .sev-card {{ text-align: center; padding: 20px 12px; border-radius: 8px; }}
    .sev-card .num {{ font-size: 2.5em; font-weight: bold; line-height: 1; }}
    .sev-card .label {{ font-size: 0.8em; text-transform: uppercase; letter-spacing: 1px; margin-top: 4px; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th {{ background: #f1f5f9; padding: 10px 12px; text-align: left; font-size: 0.85em; text-transform: uppercase; letter-spacing: 0.5px; color: #64748b; }}
    td {{ padding: 8px 12px; border-bottom: 1px solid #f1f5f9; }}
    tr:hover td {{ background: #f8fafc; }}
    .risk-badge {{ display: inline-block; padding: 6px 16px; border-radius: 20px; font-weight: bold; font-size: 1.1em; color: white; background: {risk_color}; }}
    footer {{ text-align: center; color: #94a3b8; font-size: 0.85em; margin-top: 40px; padding: 20px; }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>🔍 Vulnerability Assessment Report</h1>
      <div class="meta">
        <strong>Target:</strong> {sanitize_for_html(meta['target'])} &nbsp;|&nbsp;
        <strong>Generated:</strong> {sanitize_for_html(meta['generated_at'])} &nbsp;|&nbsp;
        <strong>Tool:</strong> {sanitize_for_html(meta['tool'])}
      </div>
      <div class="meta" style="margin-top:4px;">
        <strong>Author:</strong> {sanitize_for_html(meta['author'])} &nbsp;|&nbsp;
        <strong>Course:</strong> {sanitize_for_html(meta['course'])}
      </div>
    </div>

    <div class="disclaimer">
      ⚠ <strong>AUTHORIZED TESTING ONLY.</strong> {sanitize_for_html(meta['disclaimer'])}
    </div>

    <div class="card">
      <h2>Executive Summary</h2>
      <p>Overall Risk Level: <span class="risk-badge">{sanitize_for_html(summary['risk_level'])}</span> &nbsp; (Score: {summary['risk_score']}/100)</p>
      <p>Total findings: <strong>{summary['total_findings']}</strong></p>
      <div class="summary-grid">
        <div class="sev-card" style="background:{SEVERITY_BG_COLORS['critical']};color:{SEVERITY_COLORS['critical']}">
          <div class="num">{counts.get('critical',0)}</div><div class="label">Critical</div>
        </div>
        <div class="sev-card" style="background:{SEVERITY_BG_COLORS['high']};color:{SEVERITY_COLORS['high']}">
          <div class="num">{counts.get('high',0)}</div><div class="label">High</div>
        </div>
        <div class="sev-card" style="background:{SEVERITY_BG_COLORS['medium']};color:{SEVERITY_COLORS['medium']}">
          <div class="num">{counts.get('medium',0)}</div><div class="label">Medium</div>
        </div>
        <div class="sev-card" style="background:{SEVERITY_BG_COLORS['low']};color:{SEVERITY_COLORS['low']}">
          <div class="num">{counts.get('low',0)}</div><div class="label">Low</div>
        </div>
        <div class="sev-card" style="background:{SEVERITY_BG_COLORS['info']};color:{SEVERITY_COLORS['info']}">
          <div class="num">{counts.get('info',0)}</div><div class="label">Info</div>
        </div>
      </div>
    </div>

    <div class="card">
      <h2>OWASP Top 10 2021 Coverage</h2>
      <table>
        <thead><tr><th>Category</th><th>Title</th><th>Findings</th></tr></thead>
        <tbody>{owasp_rows}</tbody>
      </table>
    </div>

    <div class="card">
      <h2>Detailed Findings ({len(findings)} total)</h2>
      {findings_html if findings_html else '<p style="color:#6b7280;">No vulnerabilities detected.</p>'}
    </div>

    <footer>
      Generated by WebVulnScanner v1.0 &nbsp;|&nbsp; Author: Edward Marez &nbsp;|&nbsp;
      CSIS-3385 Database and Web Vulnerability and Security (ACC) &nbsp;|&nbsp; MIT License
    </footer>
  </div>
</body>
</html>"""
        return html


# ---------------------------------------------------------------------------
# Jinja2 HTML template (used when Jinja2 is available)
# ---------------------------------------------------------------------------

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>WebVulnScanner Report</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; margin:0; background:#f8fafc; color:#1e293b; line-height:1.6; }
    .container { max-width:1100px; margin:0 auto; padding:32px 24px; }
    .header { background:linear-gradient(135deg,#1e293b,#0f172a); color:white; padding:40px; border-radius:12px; margin-bottom:32px; }
    .header h1 { margin:0 0 8px; font-size:2em; }
    .disclaimer { background:#fef3c7; border:2px solid #f59e0b; padding:14px 18px; border-radius:8px; margin-bottom:24px; font-size:0.9em; }
    .card { background:white; border-radius:10px; padding:24px; box-shadow:0 1px 4px rgba(0,0,0,.08); margin-bottom:24px; }
    h2 { color:#1e293b; font-size:1.3em; margin:0 0 16px; border-bottom:2px solid #e2e8f0; padding-bottom:8px; }
    .summary-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:16px; }
    .sev-card { text-align:center; padding:20px 12px; border-radius:8px; }
    .sev-card .num { font-size:2.5em; font-weight:bold; line-height:1; }
    table { width:100%; border-collapse:collapse; }
    th { background:#f1f5f9; padding:10px 12px; text-align:left; font-size:.85em; text-transform:uppercase; color:#64748b; }
    td { padding:8px 12px; border-bottom:1px solid #f1f5f9; }
    .finding { margin:16px 0; padding:16px; border-radius:6px; }
    .badge { display:inline-block; padding:2px 10px; border-radius:12px; font-size:.8em; font-weight:bold; text-transform:uppercase; color:white; }
    footer { text-align:center; color:#94a3b8; font-size:.85em; margin-top:40px; padding:20px; }
  </style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>Vulnerability Assessment Report</h1>
    <div style="opacity:.75;font-size:.9em;">
      <strong>Target:</strong> {{ data.metadata.target }} |
      <strong>Generated:</strong> {{ data.metadata.generated_at }} |
      <strong>Author:</strong> {{ data.metadata.author }}
    </div>
  </div>

  <div class="disclaimer">
    ⚠ <strong>AUTHORIZED TESTING ONLY.</strong> {{ data.metadata.disclaimer }}
  </div>

  <div class="card">
    <h2>Executive Summary</h2>
    <p>Total findings: <strong>{{ data.summary.total_findings }}</strong> |
       Risk Score: <strong>{{ data.summary.risk_score }}/100</strong> |
       Risk Level: <strong>{{ data.summary.risk_level }}</strong></p>
    <div class="summary-grid">
      {% for sev in ['critical','high','medium','low','info'] %}
      <div class="sev-card" style="background:{{ sev_bg[sev] }};color:{{ sev_colors[sev] }}">
        <div class="num">{{ data.summary.severity_counts.get(sev, 0) }}</div>
        <div style="font-size:.8em;text-transform:uppercase;letter-spacing:1px;">{{ sev }}</div>
      </div>
      {% endfor %}
    </div>
  </div>

  <div class="card">
    <h2>OWASP Top 10 2021 Coverage</h2>
    <table>
      <thead><tr><th>Category</th><th>Title</th><th>Findings</th></tr></thead>
      <tbody>
        {% for key, cov in data.owasp_coverage.items() %}
        <tr>
          <td><strong>{{ key }}</strong></td>
          <td>{{ cov.info.title }}</td>
          <td>
            <span style="background:{% if cov.findings_count > 0 %}#dc2626{% else %}#16a34a{% endif %};
                         color:white;padding:2px 8px;border-radius:10px;font-weight:bold;">
              {{ cov.findings_count }}
            </span>
          </td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
  </div>

  <div class="card">
    <h2>Detailed Findings ({{ data.findings|length }} total)</h2>
    {% if data.findings %}
      {% for f in data.findings %}
      <div class="finding" style="border-left:4px solid {{ sev_colors.get(f.severity,'#6b7280') }};
           background:{{ sev_bg.get(f.severity,'#f3f4f6') }};">
        <div style="display:flex;align-items:center;gap:12px;margin-bottom:8px;">
          <span class="badge" style="background:{{ sev_colors.get(f.severity,'#6b7280') }}">{{ f.severity }}</span>
          <strong>{{ f.title }}</strong>
        </div>
        <p>{{ f.description }}</p>
        <table style="font-size:.9em;">
          <tr><td style="color:#6b7280;width:110px;"><strong>URL</strong></td><td style="font-family:monospace;word-break:break-all;">{{ f.url }}</td></tr>
          <tr><td style="color:#6b7280;"><strong>OWASP</strong></td><td>{{ f.owasp }}</td></tr>
          <tr><td style="color:#6b7280;"><strong>CWE</strong></td><td>{{ f.cwe }}</td></tr>
          <tr><td style="color:#6b7280;"><strong>Scanner</strong></td><td>{{ f.scanner }}</td></tr>
          <tr><td style="color:#6b7280;"><strong>Evidence</strong></td><td style="font-family:monospace;">{{ f.evidence }}</td></tr>
          <tr><td style="color:#6b7280;"><strong>Fix</strong></td><td>{{ f.remediation }}</td></tr>
        </table>
      </div>
      {% endfor %}
    {% else %}
      <p style="color:#6b7280;">No vulnerabilities detected.</p>
    {% endif %}
  </div>

  <footer>
    Generated by WebVulnScanner v1.0 | Author: Edward Marez |
    CSIS-3385 Database and Web Vulnerability and Security (ACC) | MIT License
  </footer>
</div>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Convenience functions
# ---------------------------------------------------------------------------

def save_report(
    findings: list[dict],
    output_dir: str = ".",
    formats: list[str] | None = None,
    metadata: dict | None = None,
) -> dict[str, str]:
    """
    Save reports in one or more formats.

    Args:
        findings   : List of finding dicts.
        output_dir : Directory to write reports to.
        formats    : List of format strings ('html', 'json'). Default: both.
        metadata   : Scan metadata dict.

    Returns:
        Dict mapping format → output file path.
    """
    formats = formats or ["html", "json"]
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    gen = ReportGenerator(findings, metadata)
    paths = {}

    if "json" in formats:
        path = os.path.join(output_dir, f"scan_report_{timestamp}.json")
        gen.generate_json(path)
        paths["json"] = path

    if "html" in formats:
        path = os.path.join(output_dir, f"scan_report_{timestamp}.html")
        gen.generate_html(path)
        paths["html"] = path

    return paths
