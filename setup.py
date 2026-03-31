"""
WebVulnScanner — Web Application Vulnerability Scanner
Author: Edward Marez
Course: CSIS-3385 Database and Web Vulnerability and Security (ACC)
License: MIT

DISCLAIMER: FOR AUTHORIZED TESTING ONLY.
This tool includes a built-in vulnerable server for safe, legal testing.
Never scan systems without explicit written permission.
"""

from setuptools import setup, find_packages

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

setup(
    name="webvulnscanner",
    version="1.0.0",
    author="Edward Marez",
    author_email="emarez@example.com",
    description=(
        "A professional web application vulnerability scanner covering OWASP Top 10, "
        "with a built-in vulnerable test server. For authorized testing only."
    ),
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/edwardmarez/WebVulnScanner",
    packages=find_packages(),
    package_data={
        "webvulnscanner": [
            "payloads/*.json",
            "vuln_server/templates/*.html",
        ],
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Topic :: Security",
        "Topic :: Internet :: WWW/HTTP",
        "Development Status :: 4 - Beta",
        "Environment :: Console",
    ],
    python_requires=">=3.8",
    install_requires=[
        "jinja2>=3.1.0",
    ],
    entry_points={
        "console_scripts": [
            "webvulnscanner=webvulnscanner.main:main",
        ],
    },
)
