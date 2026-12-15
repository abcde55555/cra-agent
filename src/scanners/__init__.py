"""Scanner module — vulnerability detection tools.

This module contains all scanner implementations that detect different
types of vulnerabilities in code and dependencies.

Available Scanners:
- DependencyScanner: Scans dependencies for known CVEs (pip-audit, osv-scanner)
- SASTScanner: Static analysis for code vulnerabilities (semgrep)
- SecretsScanner: Detects hardcoded secrets (gitleaks)

TrivyScanner and BanditScanner used to be listed here. Neither was ever
constructed — `KNOWN_SCANNERS` in `src/agents/scanner_agent.py` has only the
three above, and nothing imported them — so they were removed with their
modules rather than kept as an inventory of tools the project does not run.
"""

from src.scanners.base_scanner import BaseScanner
from src.scanners.dependency_scanner import DependencyScanner
from src.scanners.sast_scanner import SASTScanner
from src.scanners.secrets_scanner import SecretsScanner
from src.scanners.suppression_store import SuppressionStore

__all__ = [
    "BaseScanner",
    "DependencyScanner",
    "SASTScanner",
    "SecretsScanner",
    "SuppressionStore",
]
