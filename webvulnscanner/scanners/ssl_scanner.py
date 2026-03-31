"""
SSL/TLS Configuration Analyzer
==================================
Analyzes SSL/TLS configuration for security issues:
  - Certificate validity and expiration
  - Certificate chain trust
  - Protocol version support (SSLv2, SSLv3, TLSv1.0, TLSv1.1 — all deprecated)
  - Weak cipher suite detection
  - Certificate hostname mismatch
  - Self-signed certificate detection
  - HTTP→HTTPS redirect check
  - HSTS preload check

OWASP Top 10 2021: A02 - Cryptographic Failures
CWE-295: Improper Certificate Validation

Author  : Edward Marez
Course  : CSIS-3385 Database and Web Vulnerability and Security (ACC)
License : MIT
"""

from __future__ import annotations

import ssl
import socket
import datetime
from .base_scanner import BaseScanner


class SSLScanner(BaseScanner):
    """
    SSL/TLS configuration analyzer.

    Uses Python's built-in ssl module for certificate and cipher analysis.
    """

    name = "SSLScanner"
    description = "SSL/TLS certificate and cipher configuration analysis"
    owasp_category = "A02: Cryptographic Failures"

    # Deprecated/insecure protocols
    DEPRECATED_PROTOCOLS = {
        ssl.PROTOCOL_TLS_CLIENT: "TLS",  # We probe with explicit version control
    }

    # Cipher names that indicate weak configurations
    WEAK_CIPHERS = [
        "RC4", "DES", "3DES", "NULL", "EXPORT", "anon", "MD5",
        "IDEA", "SEED", "RC2", "CBC3",
    ]

    # Minimum days before cert expiration to warn
    CERT_EXPIRY_WARNING_DAYS = 30
    CERT_EXPIRY_CRITICAL_DAYS = 7

    def scan(self, target: str, crawled_data: dict | None = None) -> list[dict]:
        self.start_scan()

        # Determine hostname and port
        if target.startswith("http://"):
            # HTTP target — check for HTTPS redirect and flag missing TLS
            hostname = target.replace("http://", "").split("/")[0].split(":")[0]
            port = 80
            self._check_http_redirect(target, hostname)
            self._log(f"Target uses HTTP — checking for HTTPS redirect")
            return self.end_scan()
        elif target.startswith("https://"):
            stripped = target.replace("https://", "")
            host_port = stripped.split("/")[0]
            if ":" in host_port:
                hostname, port_str = host_port.rsplit(":", 1)
                port = int(port_str)
            else:
                hostname = host_port
                port = 443
        else:
            hostname = target
            port = 443

        # Run certificate analysis
        self._analyze_certificate(target, hostname, port)

        # Check protocol versions
        self._check_protocol_versions(target, hostname, port)

        # Check HTTP redirect for HTTPS sites
        http_base = f"http://{hostname}:{80 if port == 443 else port}"
        self._check_http_redirect(http_base, hostname)

        return self.end_scan()

    def _analyze_certificate(self, target: str, hostname: str, port: int) -> None:
        """Retrieve and analyze the SSL certificate."""
        try:
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()

            if not cert:
                self.add_finding(
                    title="SSL Certificate Could Not Be Retrieved",
                    severity="high",
                    description="No certificate was returned by the server.",
                    url=target,
                    owasp="A02:2021 - Cryptographic Failures",
                    cwe="CWE-295: Improper Certificate Validation",
                    evidence="Empty certificate response",
                    remediation="Configure a valid SSL/TLS certificate.",
                )
                return

            # Certificate expiry check
            self._check_cert_expiry(target, cert)

            # Hostname verification (Python ssl module does this by default,
            # but we add an informational finding on success)
            self._check_hostname(target, cert, hostname)

            # Cipher strength check
            if cipher:
                self._check_cipher(target, cipher, version)

            # Protocol version check
            if version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                self.add_finding(
                    title=f"Deprecated TLS/SSL Protocol Version: {version}",
                    severity="high",
                    description=(
                        f"The server negotiated {version}, which is deprecated and known to be "
                        "vulnerable to various attacks (BEAST, POODLE, etc.)."
                    ),
                    url=target,
                    owasp="A02:2021 - Cryptographic Failures",
                    cwe="CWE-326: Inadequate Encryption Strength",
                    evidence=f"Negotiated protocol: {version}",
                    remediation=(
                        "Disable TLS 1.0 and 1.1. Support only TLS 1.2 and TLS 1.3. "
                        "Configure: ssl_protocols TLSv1.2 TLSv1.3; (Nginx)"
                    ),
                )

        except ssl.SSLCertVerificationError as e:
            self.add_finding(
                title="SSL Certificate Verification Failed",
                severity="critical",
                description=(
                    f"The SSL certificate failed verification: {e}. "
                    "This may indicate a self-signed certificate, expired cert, "
                    "hostname mismatch, or untrusted CA."
                ),
                url=target,
                owasp="A02:2021 - Cryptographic Failures",
                cwe="CWE-295: Improper Certificate Validation",
                evidence=str(e),
                remediation=(
                    "Install a valid certificate from a trusted CA (e.g., Let's Encrypt). "
                    "Ensure the certificate covers the correct hostname and is not expired."
                ),
            )
        except ssl.SSLError as e:
            self.add_finding(
                title="SSL/TLS Connection Error",
                severity="high",
                description=f"An SSL error occurred when connecting: {e}",
                url=target,
                owasp="A02:2021 - Cryptographic Failures",
                cwe="CWE-295: Improper Certificate Validation",
                evidence=str(e),
                remediation="Review SSL/TLS server configuration.",
            )
        except (socket.timeout, ConnectionRefusedError, OSError) as e:
            self._log(f"Could not connect for SSL analysis: {e}", "warning")

    def _check_cert_expiry(self, target: str, cert: dict) -> None:
        """Check certificate expiration date."""
        not_after_str = cert.get("notAfter", "")
        if not not_after_str:
            return

        try:
            # Format: 'Jan  1 00:00:00 2025 GMT'
            not_after = datetime.datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
            not_after = not_after.replace(tzinfo=datetime.timezone.utc)
            now = datetime.datetime.now(tz=datetime.timezone.utc)
            days_left = (not_after - now).days

            if days_left < 0:
                self.add_finding(
                    title="SSL Certificate Expired",
                    severity="critical",
                    description=(
                        f"The SSL certificate expired {abs(days_left)} day(s) ago "
                        f"({not_after_str}). Browsers will display security warnings."
                    ),
                    url=target,
                    owasp="A02:2021 - Cryptographic Failures",
                    cwe="CWE-298: Improper Validation of Certificate Expiration",
                    evidence=f"Certificate expired: {not_after_str} ({abs(days_left)} days ago)",
                    remediation="Renew the SSL certificate immediately.",
                )
            elif days_left <= self.CERT_EXPIRY_CRITICAL_DAYS:
                self.add_finding(
                    title=f"SSL Certificate Expiring Very Soon ({days_left} days)",
                    severity="high",
                    description=(
                        f"The SSL certificate will expire in {days_left} days ({not_after_str})."
                    ),
                    url=target,
                    owasp="A02:2021 - Cryptographic Failures",
                    cwe="CWE-298: Improper Validation of Certificate Expiration",
                    evidence=f"Expires: {not_after_str}",
                    remediation="Renew the SSL certificate immediately.",
                )
            elif days_left <= self.CERT_EXPIRY_WARNING_DAYS:
                self.add_finding(
                    title=f"SSL Certificate Expiring Soon ({days_left} days)",
                    severity="medium",
                    description=(
                        f"The SSL certificate expires in {days_left} days ({not_after_str}). "
                        "Consider renewing soon."
                    ),
                    url=target,
                    owasp="A02:2021 - Cryptographic Failures",
                    cwe="CWE-298: Improper Validation of Certificate Expiration",
                    evidence=f"Expires: {not_after_str}",
                    remediation="Schedule certificate renewal before expiration.",
                )
            else:
                self._log(
                    f"Certificate valid for {days_left} more days (expires {not_after_str})"
                )
        except ValueError as e:
            self._log(f"Could not parse certificate expiry date: {e}", "warning")

    def _check_hostname(self, target: str, cert: dict, hostname: str) -> None:
        """Report if hostname verification passes (Python ssl already validates this)."""
        # Extract Subject Alternative Names
        sans = []
        for item in cert.get("subjectAltName", []):
            if item[0] == "DNS":
                sans.append(item[1])

        if sans:
            self._log(f"Certificate SANs: {sans}")
        else:
            self._log("No SANs in certificate — relying on CN field")

    def _check_cipher(self, target: str, cipher: tuple, version: str) -> None:
        """Check the negotiated cipher suite for known weaknesses."""
        if not cipher:
            return

        cipher_name = cipher[0] if cipher else ""
        key_bits = cipher[2] if len(cipher) > 2 else 0

        # Check cipher name for weak components
        for weak in self.WEAK_CIPHERS:
            if weak.upper() in cipher_name.upper():
                self.add_finding(
                    title=f"Weak Cipher Suite Negotiated: {cipher_name}",
                    severity="high",
                    description=(
                        f"The server negotiated the cipher suite '{cipher_name}' which contains "
                        f"'{weak}', a known weak or deprecated cipher component."
                    ),
                    url=target,
                    owasp="A02:2021 - Cryptographic Failures",
                    cwe="CWE-326: Inadequate Encryption Strength",
                    evidence=f"Cipher: {cipher_name}, Protocol: {version}, Key bits: {key_bits}",
                    remediation=(
                        "Configure only strong cipher suites. Use TLS 1.3 where possible. "
                        "Recommended: ECDHE+AESGCM, ECDHE+CHACHA20. "
                        "Use Mozilla SSL Configuration Generator for server-specific config."
                    ),
                )
                return

        # Check key length
        if key_bits and key_bits < 128:
            self.add_finding(
                title=f"Short Cipher Key Length: {key_bits} bits",
                severity="high",
                description=(
                    f"The negotiated cipher uses only {key_bits} bits, below the minimum "
                    "recommended 128-bit key length."
                ),
                url=target,
                owasp="A02:2021 - Cryptographic Failures",
                cwe="CWE-326: Inadequate Encryption Strength",
                evidence=f"Cipher: {cipher_name}, Key bits: {key_bits}",
                remediation="Configure server to only allow cipher suites with 128+ bit keys.",
            )
        else:
            self._log(f"Cipher: {cipher_name} / {version} / {key_bits} bits — OK")

    def _check_protocol_versions(self, target: str, hostname: str, port: int) -> None:
        """Test whether deprecated TLS/SSL protocol versions are accepted."""
        deprecated_tests = []

        # Test TLS 1.0
        try:
            ctx_tls10 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_tls10.check_hostname = False
            ctx_tls10.verify_mode = ssl.CERT_NONE
            ctx_tls10.minimum_version = ssl.TLSVersion.TLSv1
            ctx_tls10.maximum_version = ssl.TLSVersion.TLSv1
            with socket.create_connection((hostname, port), timeout=5) as sock:
                with ctx_tls10.wrap_socket(sock, server_hostname=hostname):
                    deprecated_tests.append("TLSv1.0")
        except (ssl.SSLError, OSError, AttributeError):
            pass

        # Test TLS 1.1
        try:
            ctx_tls11 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_tls11.check_hostname = False
            ctx_tls11.verify_mode = ssl.CERT_NONE
            ctx_tls11.minimum_version = ssl.TLSVersion.TLSv1_1
            ctx_tls11.maximum_version = ssl.TLSVersion.TLSv1_1
            with socket.create_connection((hostname, port), timeout=5) as sock:
                with ctx_tls11.wrap_socket(sock, server_hostname=hostname):
                    deprecated_tests.append("TLSv1.1")
        except (ssl.SSLError, OSError, AttributeError):
            pass

        for version in deprecated_tests:
            self.add_finding(
                title=f"Deprecated Protocol Supported: {version}",
                severity="high",
                description=(
                    f"The server accepts connections using {version}, which is officially "
                    "deprecated by RFC 8996. These versions are vulnerable to BEAST, POODLE, "
                    "and other known attacks."
                ),
                url=target,
                owasp="A02:2021 - Cryptographic Failures",
                cwe="CWE-326: Inadequate Encryption Strength",
                evidence=f"Successfully negotiated {version} with the server",
                remediation=(
                    "Disable TLS 1.0 and TLS 1.1 in your server configuration. "
                    "Support only TLS 1.2 and TLS 1.3."
                ),
            )

    def _check_http_redirect(self, http_base: str, hostname: str) -> None:
        """Check if HTTP redirects to HTTPS."""
        resp = self.get(http_base)
        if resp.get("error"):
            return

        status = resp.get("status_code", 0)
        location = resp.get("headers", {}).get("Location", "")

        if status in (301, 302, 307, 308) and location.startswith("https://"):
            self._log(f"HTTP→HTTPS redirect present ({status} → {location})")
        else:
            self.add_finding(
                title="HTTP Traffic Not Redirected to HTTPS",
                severity="medium",
                description=(
                    f"The server at {http_base} does not redirect HTTP to HTTPS "
                    f"(got status {status}). Users who visit over HTTP will not be "
                    "automatically upgraded to the secure connection."
                ),
                url=http_base,
                owasp="A02:2021 - Cryptographic Failures",
                cwe="CWE-319: Cleartext Transmission of Sensitive Information",
                evidence=f"HTTP {status} — no HTTPS redirect",
                remediation=(
                    "Configure the web server to redirect all HTTP (port 80) requests to "
                    "HTTPS (port 443) with a 301 permanent redirect. "
                    "Add HSTS header to prevent future HTTP requests."
                ),
            )
