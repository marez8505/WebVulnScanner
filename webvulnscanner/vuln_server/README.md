# Intentionally Vulnerable Web Server

> ⚠ **WARNING**: This server is INTENTIONALLY INSECURE.
> Run on `localhost` only. Never expose to the internet.

## Purpose

This server provides a safe, self-contained target for WebVulnScanner so you can demonstrate and test all scanner modules without targeting real systems.

## Intentional Vulnerabilities

| Route | Vulnerability | OWASP Category |
|-------|--------------|----------------|
| `/search?q=<payload>` | Reflected XSS — input echoed without encoding | A03 Injection |
| `/search?q=<payload>` | SQL Injection (simulated) — error/boolean/UNION/time-based | A03 Injection |
| `/comments` (POST) | Stored XSS — comment stored and rendered without sanitization | A03 Injection |
| `/login` (POST) | No CSRF token | A01 Broken Access Control |
| `/login` (POST) | No rate limiting; username enumeration | A07 Auth Failures |
| `/login` (POST) | Weak default credentials (admin/admin123) | A07 Auth Failures |
| `Set-Cookie` | No `Secure`, `HttpOnly`, or `SameSite` flags | A07 Auth Failures |
| All responses | No `Content-Security-Policy` header | A05 Misconfiguration |
| All responses | No `X-Frame-Options` header | A05 Misconfiguration |
| All responses | No `X-Content-Type-Options` header | A05 Misconfiguration |
| All responses | No `Referrer-Policy` header | A05 Misconfiguration |
| All responses | No `HSTS` header | A02 Crypto Failures |
| All responses | `Server` and `X-Powered-By` header disclosure | A05 Misconfiguration |
| `/.env` | Sensitive file exposed (DB creds, API keys) | A02 Crypto Failures |
| `/.git/config` | Git config exposed (repo URL, user info) | A02 Crypto Failures |
| `/static/` | Directory listing enabled | A05 Misconfiguration |
| `/admin` | Admin panel accessible without authentication | A01 Broken Access Control |
| `/profile/<id>` | IDOR — view any user profile without authentication | A01 Broken Access Control |
| `/api/users` | Unauthenticated API endpoint exposes user data | A01 Broken Access Control |

## Running the Server

```bash
# Start the server
python -m webvulnscanner demo

# Or start standalone (blocks)
python -m webvulnscanner.vuln_server.server
```

The server starts on `http://127.0.0.1:8080` by default.
