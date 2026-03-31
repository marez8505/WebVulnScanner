"""
Scanner modules for WebVulnScanner.
Each scanner tests for a specific OWASP Top 10 vulnerability class.
"""

from .sqli_scanner import SQLiScanner
from .xss_scanner import XSSScanner
from .traversal_scanner import TraversalScanner
from .csrf_scanner import CSRFScanner
from .header_scanner import HeaderScanner
from .exposure_scanner import ExposureScanner
from .auth_scanner import AuthScanner
from .idor_scanner import IDORScanner
from .ssl_scanner import SSLScanner

__all__ = [
    "SQLiScanner",
    "XSSScanner",
    "TraversalScanner",
    "CSRFScanner",
    "HeaderScanner",
    "ExposureScanner",
    "AuthScanner",
    "IDORScanner",
    "SSLScanner",
]
