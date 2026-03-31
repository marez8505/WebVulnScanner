"""
WebVulnScanner — CLI Entry Point
==================================
Command-line interface for all scanner operations.

Commands:
  scan    — Run vulnerability scanners against a target URL
  crawl   — Crawl a target and display discovered structure
  headers — Analyze security headers of a target
  ssl     — Analyze SSL/TLS configuration of a target
  report  — Generate report from existing JSON scan results
  demo    — Start built-in vulnerable server and run a full demonstration scan

Usage:
  python -m webvulnscanner scan   --target http://localhost:8080 --all
  python -m webvulnscanner scan   --target http://localhost:8080 --scanners sqli,xss,headers
  python -m webvulnscanner crawl  --target http://localhost:8080 --depth 3
  python -m webvulnscanner headers --target http://example.com
  python -m webvulnscanner ssl    --target https://example.com
  python -m webvulnscanner report --input scan_results.json --format html
  python -m webvulnscanner demo

Author  : Edward Marez
Course  : CSIS-3385 Database and Web Vulnerability and Security (ACC)
License : MIT

⚠  AUTHORIZED TESTING ONLY — Never scan systems without explicit written permission.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime

from . import __version__, DISCLAIMER
from .utils import print_banner, print_finding, sort_findings, SEVERITY_COLORS, RESET
from .crawler import Crawler
from .report_generator import ReportGenerator, save_report
from .scanners import (
    SQLiScanner,
    XSSScanner,
    TraversalScanner,
    CSRFScanner,
    HeaderScanner,
    ExposureScanner,
    AuthScanner,
    IDORScanner,
    SSLScanner,
)

# ---------------------------------------------------------------------------
# Scanner registry
# ---------------------------------------------------------------------------

SCANNER_REGISTRY = {
    "sqli":      SQLiScanner,
    "xss":       XSSScanner,
    "traversal": TraversalScanner,
    "csrf":      CSRFScanner,
    "headers":   HeaderScanner,
    "exposure":  ExposureScanner,
    "auth":      AuthScanner,
    "idor":      IDORScanner,
    "ssl":       SSLScanner,
}

SCANNER_DESCRIPTIONS = {
    "sqli":      "SQL Injection (error-based, boolean, UNION, time-based)",
    "xss":       "Cross-Site Scripting (reflected, stored, DOM indicators)",
    "traversal": "Directory/Path Traversal (../../etc/passwd patterns)",
    "csrf":      "CSRF Token Detection (state-changing forms)",
    "headers":   "HTTP Security Header Analysis (CSP, HSTS, X-Frame-Options, etc.)",
    "exposure":  "Sensitive File Exposure (.git, .env, backups, configs)",
    "auth":      "Authentication Weaknesses (default creds, session, cookies)",
    "idor":      "Insecure Direct Object Reference (parameter/path cycling)",
    "ssl":       "SSL/TLS Configuration Analysis (cert, ciphers, protocol versions)",
}


# ---------------------------------------------------------------------------
# CLI helpers
# ---------------------------------------------------------------------------

def cprint(text: str, color: str = "", bold: bool = False) -> None:
    """Print colored text to stdout."""
    prefix = "\033[1m" if bold else ""
    suffix = RESET if (color or bold) else ""
    print(f"{prefix}{color}{text}{suffix}")


def print_section(title: str) -> None:
    width = 72
    cprint(f"\n{'='*width}", bold=True)
    cprint(f"  {title}", bold=True)
    cprint(f"{'='*width}", bold=True)


def print_findings_summary(findings: list[dict]) -> None:
    """Print a compact findings summary table."""
    if not findings:
        cprint("  No vulnerabilities detected.", SEVERITY_COLORS["info"])
        return

    sorted_f = sort_findings(findings)
    print()
    print(f"  {'#':<4} {'Severity':<12} {'Scanner':<18} {'Title'}")
    print(f"  {'-'*4} {'-'*12} {'-'*18} {'-'*40}")
    for i, f in enumerate(sorted_f, 1):
        sev = f.get("severity", "info")
        color = SEVERITY_COLORS.get(sev.lower(), "")
        sev_display = f"{color}{sev.upper():<12}{RESET}"
        scanner = f.get("scanner", "")[:16]
        title = f.get("title", "")[:52]
        print(f"  {i:<4} {sev_display} {scanner:<18} {title}")
    print()


def validate_target(target: str) -> str:
    """Ensure target has a scheme."""
    if not target.startswith(("http://", "https://")):
        target = "http://" + target
    return target.rstrip("/")


# ---------------------------------------------------------------------------
# Command: scan
# ---------------------------------------------------------------------------

def cmd_scan(args: argparse.Namespace) -> int:
    """Run vulnerability scanners against the target."""
    target = validate_target(args.target)

    # Determine which scanners to run
    if args.all:
        scanner_names = list(SCANNER_REGISTRY.keys())
    elif args.scanners:
        scanner_names = [s.strip().lower() for s in args.scanners.split(",")]
        unknown = [n for n in scanner_names if n not in SCANNER_REGISTRY]
        if unknown:
            cprint(f"  [!] Unknown scanners: {unknown}. Available: {list(SCANNER_REGISTRY.keys())}", "\033[31m")
            return 1
    else:
        # Default: run all except SSL (which needs HTTPS)
        scanner_names = ["headers", "exposure", "csrf", "xss", "sqli", "traversal", "auth", "idor"]

    print_banner()
    print_section(f"SCAN: {target}")
    print(f"  Scanners   : {', '.join(scanner_names)}")
    print(f"  Crawl depth: {args.depth}")
    print(f"  Verbose    : {args.verbose}")
    print()

    all_findings: list[dict] = []
    scan_start = time.perf_counter()

    # Step 1: Crawl
    cprint("  [*] Phase 1: Crawling target...", bold=True)
    crawler = Crawler(max_depth=args.depth, verbose=args.verbose, timeout=args.timeout)
    crawled = crawler.crawl(target)
    cprint(
        f"      Discovered: {len(crawled['pages'])} pages, "
        f"{len(crawled['forms'])} forms, "
        f"{len(crawled['urls_with_params'])} parametrized URLs",
    )

    # Step 2: Run scanners
    cprint("  [*] Phase 2: Running scanners...", bold=True)
    for name in scanner_names:
        cls = SCANNER_REGISTRY[name]
        scanner = cls(verbose=args.verbose, timeout=args.timeout)
        cprint(f"      [{name.upper()}] {SCANNER_DESCRIPTIONS[name]}")
        try:
            findings = scanner.scan(target, crawled_data=crawled)
            all_findings.extend(findings)
            n = len(findings)
            if n:
                color = SEVERITY_COLORS.get("high", "") if n > 0 else ""
                cprint(f"             → {n} finding(s)", color)
            else:
                cprint(f"             → No issues found", SEVERITY_COLORS["info"])
        except Exception as e:
            cprint(f"  [!] {name} scanner error: {e}", "\033[31m")
            if args.verbose:
                import traceback
                traceback.print_exc()

    scan_duration = round(time.perf_counter() - scan_start, 2)

    # Step 3: Display results
    print_section("RESULTS")
    print_findings_summary(all_findings)

    if args.verbose:
        cprint("  Detailed Findings:", bold=True)
        for f in sort_findings(all_findings):
            print_finding(f)

    # Step 4: Generate reports
    output_dir = args.output or "."
    metadata = {
        "target": target,
        "duration": f"{scan_duration}s",
        "scanners": scanner_names,
        "pages_crawled": len(crawled["pages"]),
        "total_requests": sum(
            1 for _ in crawled["urls"]
        ),
    }

    formats = []
    if args.json or args.all_formats:
        formats.append("json")
    if args.html or args.all_formats:
        formats.append("html")
    if not formats:
        formats = ["json", "html"]

    report_paths = save_report(all_findings, output_dir=output_dir, formats=formats, metadata=metadata)

    print_section("REPORT")
    for fmt, path in report_paths.items():
        cprint(f"  {fmt.upper()} report: {path}", bold=True)

    # Summary line
    counts = {}
    for f in all_findings:
        sev = f.get("severity", "info").lower()
        counts[sev] = counts.get(sev, 0) + 1
    summary_parts = [f"{v} {k}" for k, v in sorted(counts.items(), key=lambda x: ["critical","high","medium","low","info"].index(x[0]) if x[0] in ["critical","high","medium","low","info"] else 99)]
    cprint(f"\n  Total: {len(all_findings)} finding(s) — {', '.join(summary_parts)}", bold=True)
    cprint(f"  Scan completed in {scan_duration}s\n", SEVERITY_COLORS["info"])

    return 0


# ---------------------------------------------------------------------------
# Command: crawl
# ---------------------------------------------------------------------------

def cmd_crawl(args: argparse.Namespace) -> int:
    """Crawl a target and display discovered structure."""
    target = validate_target(args.target)
    print_banner()
    print_section(f"CRAWL: {target}")
    print(f"  Depth: {args.depth} | Max pages: {args.max_pages}")
    print()

    crawler = Crawler(
        max_depth=args.depth,
        max_pages=args.max_pages,
        verbose=True,
        timeout=args.timeout,
    )
    result = crawler.crawl(target)

    print_section("CRAWL RESULTS")
    print(f"  Pages crawled    : {len(result['pages'])}")
    print(f"  Total URLs       : {len(result['urls'])}")
    print(f"  Parameterized URLs: {len(result['urls_with_params'])}")
    print(f"  Forms found      : {len(result['forms'])}")
    print(f"  JS files         : {len(result['js_files'])}")
    print(f"  API endpoints    : {len(result['api_endpoints'])}")

    if result["urls_with_params"]:
        print("\n  URLs with parameters:")
        for u in result["urls_with_params"]:
            print(f"    {u}")

    if result["forms"]:
        print("\n  Forms found:")
        for f in result["forms"]:
            print(f"    [{f['method'].upper()}] {f['action']} — fields: {list(f['fields'].keys())}")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fp:
            json.dump(result, fp, indent=2)
        cprint(f"\n  Results saved to: {args.output}", bold=True)
    print()
    return 0


# ---------------------------------------------------------------------------
# Command: headers
# ---------------------------------------------------------------------------

def cmd_headers(args: argparse.Namespace) -> int:
    """Analyze HTTP security headers of a target."""
    target = validate_target(args.target)
    print_banner()
    print_section(f"HEADER ANALYSIS: {target}")

    scanner = HeaderScanner(verbose=True, timeout=args.timeout)
    findings = scanner.scan(target)

    print_section("RESULTS")
    if findings:
        print_findings_summary(findings)
        for f in findings:
            print_finding(f)
    else:
        cprint("  All checked security headers are present and configured correctly.", SEVERITY_COLORS["info"])

    if args.output:
        report_paths = save_report(
            findings,
            output_dir=os.path.dirname(args.output) or ".",
            formats=["html"],
            metadata={"target": target},
        )
        cprint(f"\n  Report saved to: {list(report_paths.values())[0]}", bold=True)
    return 0


# ---------------------------------------------------------------------------
# Command: ssl
# ---------------------------------------------------------------------------

def cmd_ssl(args: argparse.Namespace) -> int:
    """Analyze SSL/TLS configuration of a target."""
    target = validate_target(args.target)
    if not target.startswith("https://") and not args.force:
        cprint(
            "  [!] Target does not use HTTPS. "
            "Use --force to run SSL analysis on an HTTP URL anyway.",
            "\033[33m",
        )
        # Still run — SSL scanner handles HTTP targets
    print_banner()
    print_section(f"SSL/TLS ANALYSIS: {target}")

    scanner = SSLScanner(verbose=True, timeout=args.timeout)
    findings = scanner.scan(target)

    print_section("RESULTS")
    if findings:
        print_findings_summary(findings)
        for f in findings:
            print_finding(f)
    else:
        cprint("  No SSL/TLS issues detected.", SEVERITY_COLORS["info"])

    return 0


# ---------------------------------------------------------------------------
# Command: report
# ---------------------------------------------------------------------------

def cmd_report(args: argparse.Namespace) -> int:
    """Generate a report from existing JSON scan results."""
    if not os.path.exists(args.input):
        cprint(f"  [!] Input file not found: {args.input}", "\033[31m")
        return 1

    with open(args.input, "r", encoding="utf-8") as fp:
        data = json.load(fp)

    # Support both flat findings list and full report JSON
    if isinstance(data, list):
        findings = data
        metadata = {}
    elif "findings" in data:
        findings = data["findings"]
        metadata = data.get("metadata", {})
    else:
        cprint("  [!] Unrecognized JSON format. Expected list of findings or scan report.", "\033[31m")
        return 1

    fmt = args.format.lower()
    formats = ["html", "json"] if fmt == "all" else [fmt]
    output_dir = args.output or "."

    gen = ReportGenerator(findings, metadata)
    paths = {}

    if "html" in formats:
        path = os.path.join(output_dir, "report.html")
        gen.generate_html(path)
        paths["html"] = path
    if "json" in formats:
        path = os.path.join(output_dir, "report.json")
        gen.generate_json(path)
        paths["json"] = path

    for fmt_name, path in paths.items():
        cprint(f"  {fmt_name.upper()} report written: {path}", bold=True)
    return 0


# ---------------------------------------------------------------------------
# Command: demo
# ---------------------------------------------------------------------------

def cmd_demo(args: argparse.Namespace) -> int:
    """
    Full demonstration:
    1. Start the built-in vulnerable server
    2. Run all scanners against it
    3. Generate an HTML report
    4. Print summary
    """
    from .vuln_server import VulnerableServer

    port = args.port
    host = "127.0.0.1"
    target = f"http://{host}:{port}"

    print_banner()
    print_section("DEMO MODE — Built-in Vulnerable Server")
    cprint(
        "  Starting intentionally vulnerable test server...\n"
        "  All scanning is against localhost only — no real systems targeted.",
        bold=True,
    )
    print()

    with VulnerableServer(host=host, port=port) as srv:
        cprint(f"  [✓] Vulnerable server running at {srv.base_url()}", "\033[32m")
        time.sleep(0.3)  # Let server initialize

        # Run all scanners
        demo_args = argparse.Namespace(
            target=target,
            all=True,
            scanners=None,
            depth=2,
            verbose=args.verbose,
            timeout=args.timeout,
            output=args.output or ".",
            json=False,
            html=True,
            all_formats=True,
        )
        result = cmd_scan(demo_args)

    cprint("\n  [✓] Demo complete. Open the HTML report to view all findings.", "\033[32m")
    return result


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="webvulnscanner",
        description=(
            "WebVulnScanner v{} — OWASP Top 10 Web Vulnerability Scanner\n"
            "Author: Edward Marez | CSIS-3385 ACC\n\n"
            "⚠  {}".format(__version__, DISCLAIMER)
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  python -m webvulnscanner demo
  python -m webvulnscanner scan --target http://localhost:8080 --all
  python -m webvulnscanner scan --target http://localhost:8080 --scanners sqli,xss,headers
  python -m webvulnscanner crawl --target http://localhost:8080 --depth 3
  python -m webvulnscanner headers --target http://example.com
  python -m webvulnscanner ssl --target https://example.com
  python -m webvulnscanner report --input scan_results.json --format html
""",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", title="commands")

    # ---------- scan ----------
    sp_scan = sub.add_parser("scan", help="Run vulnerability scanners against a target")
    sp_scan.add_argument("--target", required=True, help="Target URL (e.g. http://localhost:8080)")
    sp_scan.add_argument("--all", action="store_true", help="Run all scanners")
    sp_scan.add_argument("--scanners", help=f"Comma-separated scanner names: {','.join(SCANNER_REGISTRY.keys())}")
    sp_scan.add_argument("--depth", type=int, default=2, help="Crawl depth (default: 2)")
    sp_scan.add_argument("--timeout", type=int, default=10, help="Request timeout in seconds")
    sp_scan.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    sp_scan.add_argument("--output", "-o", default=".", help="Output directory for reports")
    sp_scan.add_argument("--json", action="store_true", help="Output JSON report")
    sp_scan.add_argument("--html", action="store_true", help="Output HTML report")
    sp_scan.add_argument("--all-formats", action="store_true", help="Output all report formats")

    # ---------- crawl ----------
    sp_crawl = sub.add_parser("crawl", help="Crawl target and display discovered structure")
    sp_crawl.add_argument("--target", required=True, help="Target URL")
    sp_crawl.add_argument("--depth", type=int, default=3, help="Crawl depth (default: 3)")
    sp_crawl.add_argument("--max-pages", type=int, default=100)
    sp_crawl.add_argument("--timeout", type=int, default=10)
    sp_crawl.add_argument("--output", "-o", help="Save crawl data to JSON file")

    # ---------- headers ----------
    sp_headers = sub.add_parser("headers", help="Analyze HTTP security headers")
    sp_headers.add_argument("--target", required=True, help="Target URL")
    sp_headers.add_argument("--timeout", type=int, default=10)
    sp_headers.add_argument("--output", "-o", help="Save report to directory")
    sp_headers.add_argument("--verbose", "-v", action="store_true")

    # ---------- ssl ----------
    sp_ssl = sub.add_parser("ssl", help="Analyze SSL/TLS configuration")
    sp_ssl.add_argument("--target", required=True, help="Target URL (https:// recommended)")
    sp_ssl.add_argument("--timeout", type=int, default=10)
    sp_ssl.add_argument("--force", action="store_true", help="Run even on HTTP targets")
    sp_ssl.add_argument("--verbose", "-v", action="store_true")

    # ---------- report ----------
    sp_report = sub.add_parser("report", help="Generate report from JSON scan results")
    sp_report.add_argument("--input", required=True, help="Input JSON scan results file")
    sp_report.add_argument("--format", default="html", choices=["html", "json", "all"])
    sp_report.add_argument("--output", "-o", default=".", help="Output directory")

    # ---------- demo ----------
    sp_demo = sub.add_parser("demo", help="Start vulnerable server and run full demo scan")
    sp_demo.add_argument("--port", type=int, default=8080, help="Port for vulnerable server (default: 8080)")
    sp_demo.add_argument("--verbose", "-v", action="store_true")
    sp_demo.add_argument("--timeout", type=int, default=10)
    sp_demo.add_argument("--output", "-o", default=".", help="Output directory for reports")

    return parser


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 0

    commands = {
        "scan":    cmd_scan,
        "crawl":   cmd_crawl,
        "headers": cmd_headers,
        "ssl":     cmd_ssl,
        "report":  cmd_report,
        "demo":    cmd_demo,
    }

    handler = commands.get(args.command)
    if not handler:
        parser.print_help()
        return 1

    try:
        return handler(args) or 0
    except KeyboardInterrupt:
        print("\n  [!] Interrupted by user.")
        return 130
    except Exception as e:
        cprint(f"\n  [!] Unexpected error: {e}", "\033[31m")
        import traceback
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
