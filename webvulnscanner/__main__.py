"""
Allows running WebVulnScanner as:
  python -m webvulnscanner <command> [options]
"""
import sys
from .main import main

sys.exit(main())
