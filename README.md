# WebVulnScanner

**A professional Python web application vulnerability scanner covering the OWASP Top 10.**

> **Author:** Edward Marez  
> **Course:** CSIS-3385 Database and Web Vulnerability and Security (ACC)  
> **License:** MIT  
> **Version:** 1.0.0

---

> ⚠️ **AUTHORIZED TESTING ONLY.**  
> This tool includes a **built-in intentionally vulnerable server** for safe, legal, self-contained testing.  
> **Never scan systems without explicit written permission.**

---

## Overview

WebVulnScanner is a fully self-contained web vulnerability assessment toolkit built in pure Python (stdlib only — no external HTTP dependencies). It covers all ten OWASP Top 10 2021 vulnerability categories and includes:

- **9 scanner modules** each targeting a specific vulnerability class
- **A built-in vulnerable web server** (`vuln_server`) with intentional weaknesses for safe demonstration
- **A BFS web crawler** that discovers pages, forms, parameters, and API endpoints
- **HTML and JSON report generation** with OWASP Top 10 and CWE ID mappings
- **A complete CLI** with `scan`, `crawl`, `headers`, `ssl`, `report`, and `demo` commands

---

## Quick Start

### Prerequisites

- Python 3.8+
- `jinja2` (optional, for enhanced HTML reports — falls back to built-in rendering if not installed)

```bash
pip install -r requirements.txt
```

### One-Command Demo

The fastest way to see everything working:

```bash
python -m webvulnscanner demo
```

This command:
1. Starts the built-in vulnerable server on `http://127.0.0.1:8080`
2. Crawls all pages and discovers forms, parameters, and endpoints
3. Runs all 9 scanners
4. Generates an HTML vulnerability report in the current directory
5. Prints a color-coded findings summary

---

## CLI Reference

```bash
# Full scan with all scanners
python -m webvulnscanner scan --target http://localhost:8080 --all

# Scan with specific scanners
python -m webvulnscanner scan --target http://localhost:8080 --scanners sqli,xss,headers

# Crawl only (discover structure)
python -m webvulnscanner crawl --target http://localhost:8080 --depth 3

# Security header analysis only
python -m webvulnscanner headers --target http://example.com

# SSL/TLS analysis
python -m webvulnscanner ssl --target https://example.com

# Generate report from saved JSON results
python -m webvulnscanner report --input scan_results.json --format html

# Full demo (start vuln server + scan + report)
python -m webvulnscanner demo --port 8080 --output ./reports/
```

### Global Scan Options

| Option | Description |
|--------|-------------|
| `--target` | Target URL (required) |
| `--all` | Run all available scanners |
| `--scanners sqli,xss,...` | Comma-separated list of scanners |
| `--depth N` | Crawl depth (default: 2) |
| `--timeout N` | Request timeout in seconds (default: 10) |
| `--verbose` / `-v` | Verbose output per-scanner |
| `--output` / `-o` | Report output directory |
| `--html` | Generate HTML report |
| `--json` | Generate JSON report |

---

## File Structure

```
WebVulnScanner/
├── webvulnscanner/
│   ├── __init__.py              # Package metadata and DISCLAIMER
│   ├── __main__.py              # python -m webvulnscanner entry point
│   ├── main.py                  # CLI: scan, crawl, headers, ssl, report, demo
│   ├── crawler.py               # BFS web crawler
│   ├── report_generator.py      # HTML + JSON report generation
│   ├── utils.py                 # HTTP helpers, URL utilities, finding schema
│   ├── scanners/
│   │   ├── base_scanner.py      # Abstract base class for all scanners
│   │   ├── sqli_scanner.py      # SQL Injection
│   │   ├── xss_scanner.py       # Cross-Site Scripting
│   │   ├── traversal_scanner.py # Directory Traversal
│   │   ├── csrf_scanner.py      # CSRF Token Detection
│   │   ├── header_scanner.py    # HTTP Security Headers
│   │   ├── exposure_scanner.py  # Sensitive File Exposure
│   │   ├── auth_scanner.py      # Authentication Weaknesses
│   │   ├── idor_scanner.py      # Insecure Direct Object Reference
│   │   └── ssl_scanner.py       # SSL/TLS Analysis
│   ├── payloads/
│   │   ├── sqli_payloads.json   # 50+ SQL injection payloads
│   │   ├── xss_payloads.json    # 50+ XSS payloads
│   │   ├── traversal_payloads.json
│   │   ├── sensitive_paths.json
│   │   └── default_creds.json
│   └── vuln_server/
│       ├── server.py            # Built-in vulnerable HTTP server
│       ├── templates/           # HTML templates (index, login, search, profile)
│       └── README.md
├── tests/
│   ├── test_vuln_server.py
│   ├── test_sqli_scanner.py
│   ├── test_xss_scanner.py
│   ├── test_header_scanner.py
│   └── test_crawler.py
├── requirements.txt
├── setup.py
├── LICENSE
└── README.md
```

---

## Scanner Modules

### 1. SQL Injection Scanner (`sqli`)

**OWASP A03:2021 — Injection | CWE-89**

Detects SQL injection vulnerabilities using four techniques:

| Technique | How It Works |
|-----------|-------------|
| **Error-based** | Injects payloads that trigger DB error messages (e.g., unbalanced quotes). Checks response for 20+ known DB error signatures (MySQL, PostgreSQL, MSSQL, SQLite, Oracle). |
| **Boolean-blind** | Sends `AND 1=1` (true) vs `AND 1=2` (false) payloads. A significant response-length difference indicates the backend processes the condition. |
| **UNION-based** | Injects `UNION SELECT` payloads with increasing column counts. Checks for data leakage indicators in the response. |
| **Time-based blind** | Injects `SLEEP(N)` / `WAITFOR DELAY` payloads. If the response is delayed ≥1.8s, the backend is executing the injected SQL. |

Tests: URL query parameters, POST form fields, and injectable HTTP headers (X-Forwarded-For, User-Agent, Referer).

**Remediation:** Use parameterized queries (prepared statements). Never concatenate user input into SQL strings.

---

### 2. XSS Scanner (`xss`)

**OWASP A03:2021 — Injection | CWE-79**

Detects Cross-Site Scripting vulnerabilities:

| Type | Detection Method |
|------|-----------------|
| **Reflected XSS** | Sends unique probe payloads (`<script>`, `<img onerror>`, `<svg onload>`, encoded variants). Checks if the marker appears **unencoded** in the response body. |
| **Stored XSS** | Injects a probe marker via POST forms. Then fetches the stored-content page and checks for the probe's persistence. |
| **DOM-based indicators** | Analyzes inline JavaScript for dangerous sink functions (`innerHTML =`, `document.write()`, `eval()`, `location.href =`) combined with user-controllable sources (`location.hash`, `location.search`, `document.referrer`). |

**Remediation:** Apply context-aware HTML output encoding. Enable auto-escaping in templating engines. Implement a strict Content-Security-Policy.

---

### 3. Directory Traversal Scanner (`traversal`)

**OWASP A01:2021 — Broken Access Control | CWE-22**

Tests for path traversal vulnerabilities:

- Injects `../../../../etc/passwd` style payloads into file-accepting parameters
- Tests URL-encoded, double-encoded, and null-byte variants
- Tests both Unix (`/etc/passwd`) and Windows (`C:\Windows\win.ini`) targets
- Checks response for traversal success indicators (`root:x:`, `[boot loader]`)

**Remediation:** Canonicalize paths with `os.path.realpath()` and verify the resolved path starts with the expected base directory.

---

### 4. CSRF Scanner (`csrf`)

**OWASP A01:2021 — Broken Access Control | CWE-352**

Checks HTML forms for missing CSRF protection:

- Extracts all `<form>` elements from crawled pages
- Checks for CSRF token hidden fields (matches `csrf`, `_token`, `authenticity_token`, `nonce`, `xsrf`, `__requestverificationtoken`)
- Flags POST forms (state-changing) as **high** severity
- Flags GET forms with state-changing action names as **low** severity

**Remediation:** Implement the Synchronizer Token Pattern — generate a per-session unpredictable token, embed it in every state-changing form as a hidden field, and validate server-side.

---

### 5. Security Header Scanner (`headers`)

**OWASP A05:2021 — Security Misconfiguration | CWE-693**

Analyzes HTTP response headers for security misconfigurations:

| Header | Severity | Issue |
|--------|----------|-------|
| Content-Security-Policy | High | Missing → XSS amplified |
| X-Frame-Options | Medium | Missing → Clickjacking |
| X-Content-Type-Options: nosniff | Low | Missing → MIME sniffing |
| Referrer-Policy | Low | Missing → URL leakage |
| Permissions-Policy | Low | Missing → Feature abuse |
| Strict-Transport-Security | Medium | Missing (HTTPS) → SSL stripping |
| Server / X-Powered-By | Low | Tech stack disclosure |
| CORS `*` wildcard | Medium/High | Cross-origin data leakage |

Also analyzes CSP value quality (flags `unsafe-inline`, `unsafe-eval`, wildcard sources).

---

### 6. Sensitive Data Exposure Scanner (`exposure`)

**OWASP A02:2021 — Cryptographic Failures | CWE-538**

Probes for publicly accessible sensitive files:

| Category | Examples | Severity |
|----------|---------|---------|
| Version control | `.git/config`, `.svn/entries` | Critical |
| Environment/secrets | `.env`, `config.yml`, `wp-config.php` | Critical |
| Backup files | `backup.sql`, `database.zip`, `*.bak` | High |
| Admin panels | `/phpmyadmin/`, `/wp-admin/` | High |
| Log files | `error.log`, `access.log` | Medium |
| API docs | `swagger.json`, `/graphql` | Medium |

Also parses `robots.txt` for `Disallow:` paths and probes each for accessibility.

---

### 7. Authentication Weakness Scanner (`auth`)

**OWASP A07:2021 — Identification and Authentication Failures | CWE-287**

Tests login endpoints for:

| Check | Detection Method |
|-------|-----------------|
| Default credentials | Tests 30 common pairs (admin/admin, admin/password, root/root, etc.) |
| SQLi authentication bypass | Tests `admin'--`, `' OR 1=1--` and similar bypass payloads |
| Username enumeration | Compares error messages and response sizes for valid vs. invalid usernames |
| No rate limiting | Sends 8 rapid login attempts and checks if all receive normal responses |
| Insecure cookies | Analyzes `Set-Cookie` headers for missing `Secure`, `HttpOnly`, `SameSite` flags |

---

### 8. IDOR Scanner (`idor`)

**OWASP A01:2021 — Broken Access Control | CWE-639**

Detects Insecure Direct Object Reference vulnerabilities:

- **Path-based:** Tests common endpoints (`/profile/N`, `/user/N`, `/api/user/N`) by cycling IDs 1–5
- **Parameter-based:** Finds URL parameters that look like object references (`id=`, `user_id=`, `profile_id=`, etc.) and cycles values
- Flags endpoints where multiple IDs return HTTP 200 responses, indicating missing authorization checks
- Checks responses for sensitive data patterns (email addresses, passwords, role disclosures)

**Remediation:** Verify server-side authorization on every object access. Use UUID v4 identifiers instead of sequential integers.

---

### 9. SSL/TLS Analyzer (`ssl`)

**OWASP A02:2021 — Cryptographic Failures | CWE-295**

Analyzes SSL/TLS configuration:

- **Certificate validity:** Expiration check (flags ≤30 days as medium, ≤7 days as high, expired as critical)
- **Certificate verification:** Flags self-signed or untrusted CA certificates
- **Protocol versions:** Tests whether deprecated TLS 1.0 and TLS 1.1 are accepted (RFC 8996 deprecated)
- **Cipher strength:** Flags weak ciphers (RC4, DES, 3DES, NULL, EXPORT, anon, MD5)
- **HTTP→HTTPS redirect:** Verifies HTTP traffic is upgraded to HTTPS with a 301/302 redirect

---

## Built-in Vulnerable Server

The `vuln_server` module provides a self-contained intentionally vulnerable HTTP server built on Python's `http.server` stdlib module. It is the key feature that makes WebVulnScanner **fully self-contained and demonstrable without targeting any real system**.

### Intentional Vulnerabilities

| Route | Vulnerability | OWASP |
|-------|-------------|-------|
| `/search?q=<payload>` | Reflected XSS — input echoed without HTML encoding | A03 |
| `/search?q=<sqli>` | SQL Injection simulation (error/boolean/UNION/time) | A03 |
| `/comments` POST | Stored XSS — comment stored and rendered unescaped | A03 |
| `/login` POST | No CSRF token; no rate limit; username enumeration | A07 |
| `Set-Cookie` | No `Secure`; `HttpOnly`; `SameSite` flags | A07 |
| `/login` defaults | `admin` / `admin123` accepted | A07 |
| All responses | No CSP, X-Frame-Options, X-Content-Type-Options, HSTS | A05 |
| All responses | `Server: Apache/2.4.41`, `X-Powered-By: PHP/7.4.3` | A05 |
| `/.env` | Exposed `.env` file with DB credentials and API keys | A02 |
| `/.git/config` | Exposed git configuration file | A02 |
| `/static/` | Directory listing enabled | A05 |
| `/admin` | Admin panel accessible without any authentication | A01 |
| `/profile/<id>` | IDOR — any profile accessible by changing the ID | A01 |
| `/api/users` | Unauthenticated API endpoint exposes user data | A01 |

### Starting the Server Standalone

```bash
# Via CLI (blocking)
python -c "from webvulnscanner.vuln_server import run_server; run_server()"

# Or as part of the demo
python -m webvulnscanner demo
```

---

## Payload Libraries

### SQL Injection (`sqli_payloads.json`)
- **Error-based:** 25 payloads targeting MySQL, PostgreSQL, MSSQL, Oracle, SQLite
- **UNION-based:** 14 payloads for data extraction
- **Boolean-blind:** 14 payloads for differential analysis
- **Time-based:** 14 `SLEEP()`/`WAITFOR DELAY` payloads
- **Evasion:** 14 comment-based, case-variation, and encoding evasions
- **Error signatures:** 18 DB error string patterns for detection

### XSS (`xss_payloads.json`)
- **Basic script:** 11 `<script>alert()` variants
- **Event handlers:** 19 payloads (`onerror`, `onload`, `onfocus`, `onmouseover`, etc.)
- **Encoded:** 9 HTML entity, URL, and Unicode encoded payloads
- **SVG-based:** 7 SVG injection payloads
- **Polyglot:** 9 multi-context breaking payloads
- **DOM-based:** 6 fragment/search/parameter payloads
- **Filter bypass:** 9 mixed-case and obfuscated payloads

### Directory Traversal (`traversal_payloads.json`)
- Unix traversal sequences (plain, URL-encoded, double-encoded, null-byte)
- Windows traversal sequences
- Target file paths for both Linux and Windows

---

## OWASP Top 10 2021 Mapping

| OWASP Category | Scanners |
|---------------|---------|
| A01: Broken Access Control | `csrf`, `idor`, `traversal`, `exposure` |
| A02: Cryptographic Failures | `ssl`, `exposure`, `headers` |
| A03: Injection | `sqli`, `xss` |
| A04: Insecure Design | *(structural review — not automated)* |
| A05: Security Misconfiguration | `headers`, `exposure` |
| A06: Vulnerable Components | *(version disclosure via `headers`)* |
| A07: Auth Failures | `auth`, `csrf` |
| A08: Software & Data Integrity | *(CI/CD — not automated)* |
| A09: Security Logging Failures | `exposure` (log file access) |
| A10: SSRF | *(URL parameter flagging via `idor`)* |

---

## CWE Reference

| CWE | Title | Scanner |
|-----|-------|---------|
| CWE-22 | Path Traversal | `traversal` |
| CWE-79 | Cross-site Scripting | `xss` |
| CWE-89 | SQL Injection | `sqli` |
| CWE-200 | Sensitive Information Exposure | `exposure`, `headers` |
| CWE-204 | Observable Response Discrepancy | `auth` |
| CWE-285 | Improper Authorization | `exposure` |
| CWE-287 | Improper Authentication | `auth` |
| CWE-295 | Certificate Validation | `ssl` |
| CWE-307 | Excessive Auth Attempts | `auth` |
| CWE-312 | Cleartext Storage | `exposure` |
| CWE-319 | Cleartext Transmission | `ssl`, `headers` |
| CWE-326 | Inadequate Encryption | `ssl` |
| CWE-352 | CSRF | `csrf` |
| CWE-521 | Weak Password Requirements | `auth` |
| CWE-532 | Log File Exposure | `exposure` |
| CWE-538 | Externally-Accessible File | `exposure` |
| CWE-614 | Insecure Cookie | `auth` |
| CWE-639 | IDOR | `idor` |
| CWE-693 | Protection Mechanism Failure | `headers` |
| CWE-942 | Permissive CORS Policy | `headers` |

---

## Sample Demo Output

```
 __        __   _    __     __      _         _____
 \ \      / /__| |__\ \   / /     | |_ __   / ____|
  \ \ /\ / / _ \ '_ \\ \ / /  _  | | '_ \ | |
   \ V  V /  __/ |_) |\ V /  | |_| | | | || |____
    \_/\_/ \___|_.__/  \_/    \___/|_| |_| \_____|
  Scanner v1.0 — OWASP Top 10 Web Vulnerability Scanner
  Author: Edward Marez | CSIS-3385 ACC | MIT License

  ⚠  AUTHORIZED TESTING ONLY — Never scan without explicit written permission.

========================================================================
  SCAN: http://127.0.0.1:8080
========================================================================
  Scanners   : sqli, xss, traversal, csrf, headers, exposure, auth, idor, ssl
  Crawl depth: 2
  Verbose    : False

  [*] Phase 1: Crawling target...
      Discovered: 8 pages, 4 forms, 3 parametrized URLs
  [*] Phase 2: Running scanners...
      [SQLI] SQL Injection detection (error-based, boolean, UNION, time-based)
             → 3 finding(s)
      [XSS] Cross-site scripting detection (reflected, stored, DOM indicators)
             → 2 finding(s)
      [HEADERS] HTTP security header analysis (CSP, HSTS, X-Frame-Options, etc.)
             → 7 finding(s)
      [EXPOSURE] Sensitive file/data exposure detection
             → 4 finding(s)
      [AUTH] Authentication weakness detection
             → 3 finding(s)
      [IDOR] Insecure Direct Object Reference detection
             → 1 finding(s)
      [CSRF] CSRF token absence detection
             → 2 finding(s)

========================================================================
  RESULTS
========================================================================

  #    Severity     Scanner            Title
  ---- ------------ ------------------ ----------------------------------------
  1    CRITICAL     SQLiScanner        SQL Injection (UNION-based) in 'q'
  2    CRITICAL     AuthScanner        Default Credentials Accepted: admin/admin123
  3    CRITICAL     SQLiScanner        SQL Injection (error-based) in 'q'
  4    HIGH         XSSScanner         Reflected XSS in URL parameter 'q'
  5    HIGH         AuthScanner        No Rate Limiting on Login Endpoint
  6    HIGH         ExposureScanner    Environment/Secrets Exposed: .env
  7    HIGH         ExposureScanner    Version Control Exposed: .git/config
  8    HIGH         IDORScanner        IDOR: Multiple Resource IDs Accessible
  9    HIGH         CSRFScanner        CSRF: No token in POST form (action: /login)
  10   MEDIUM       HeaderScanner      Missing X-Frame-Options Header
  11   MEDIUM       AuthScanner        No Rate Limiting on Login Endpoint
  ...

  HTML report: ./scan_report_20260331_140000.html
  JSON report: ./scan_report_20260331_140000.json

  Total: 22 finding(s) — 3 critical, 8 high, 7 medium, 3 low, 1 info
  Scan completed in 14.3s
```

---

## Running the Tests

```bash
# Run all tests
python -m pytest tests/ -v

# Or with unittest directly
python -m unittest discover tests/

# Run a specific test module
python -m unittest tests.test_sqli_scanner -v
```

All tests use the built-in vulnerable server (started on unique ports per module) — no external network access required.

---

## Development

### Architecture

```
CLI (main.py)
    │
    ├── Crawler (crawler.py)           ← discovers attack surface
    │       └── crawled_data dict
    │
    ├── Scanners (scanners/*.py)       ← each scanner extends BaseScanner
    │       ├── receives crawled_data
    │       └── returns list[finding]
    │
    └── ReportGenerator                ← aggregates findings → HTML/JSON
```

### Adding a New Scanner

1. Create `webvulnscanner/scanners/my_scanner.py`
2. Extend `BaseScanner` and implement `scan(target, crawled_data)`
3. Use `self.add_finding(...)` to record vulnerabilities
4. Register in `webvulnscanner/scanners/__init__.py`
5. Add to `SCANNER_REGISTRY` in `main.py`

### Finding Schema

Every finding is a dict with these fields:

```python
{
    "title":       str,   # Short descriptive title
    "severity":    str,   # "critical" | "high" | "medium" | "low" | "info"
    "description": str,   # Full explanation of the vulnerability
    "url":         str,   # Affected URL
    "owasp":       str,   # e.g. "A03:2021 - Injection"
    "cwe":         str,   # e.g. "CWE-89: SQL Injection"
    "evidence":    str,   # Payload used + response snippet
    "remediation": str,   # Specific remediation advice
    "scanner":     str,   # Scanner module name
    "timestamp":   str,   # ISO 8601 UTC timestamp
}
```

---

## Ethical Use Policy

This tool is built for:

1. **Educational use** — coursework, CTF, security research
2. **Authorized penetration testing** — with written permission from the system owner
3. **Self-assessment** — testing your own applications

**It is illegal and unethical to scan systems without authorization.** The built-in vulnerable server exists precisely so you can demonstrate all capabilities without touching any third-party system.

---

## License

MIT License — Copyright (c) 2026 Edward Marez

See [LICENSE](LICENSE) for the full text.
