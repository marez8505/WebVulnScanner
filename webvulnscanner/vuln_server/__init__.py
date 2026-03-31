"""
Built-in intentionally vulnerable web server for safe, self-contained testing.

This server INTENTIONALLY contains security vulnerabilities for educational purposes.
It is designed to be run on localhost only, never exposed to the internet.

⚠  DO NOT deploy this server in any production or publicly accessible environment.
"""

from .server import VulnerableServer, run_server

__all__ = ["VulnerableServer", "run_server"]
