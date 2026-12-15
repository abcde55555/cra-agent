"""Dependency scanner — detects known CVEs in project dependencies.

Uses pip-audit and/or osv-scanner to identify vulnerabilities in
third-party packages.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
from pathlib import Path
from typing import Any

from src.core.models import FileChange, Finding, Severity
from src.integrations.osv_client import OSVClient
from src.scanners.base_scanner import BaseScanner
from src.utils.logger import get_logger

logger = get_logger(__name__)


# File patterns that indicate dependency files
DEPENDENCY_FILE_PATTERNS = {
    "requirements*.txt",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "Pipfile",
    "Pipfile.lock",
    "poetry.lock",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "go.mod",
    "go.sum",
    "Gemfile",
    "Gemfile.lock",
    "Cargo.toml",
    "Cargo.lock",
}


class DependencyScanner(BaseScanner):
    """Scans dependencies for known CVEs and security advisories.

    Supports multiple package managers:
    - Python: pip-audit, safety
    - Node.js: npm audit
    - Go: govulncheck
    - Ruby: bundler-audit
    """

    def __init__(
        self,
        repo_path: Path,
        severity_threshold: Severity = Severity.MEDIUM,
        pip_audit_path: str = "pip-audit",
        osv_client: Any | None = None,
    ) -> None:
        """Initialize the dependency scanner.

        Args:
            repo_path: Path to the git repository.
            severity_threshold: Minimum severity to report.
            pip_audit_path: Path to pip-audit executable.
            osv_client: Client used to look up published severities. A default
                one is used when omitted.
        """
        super().__init__(repo_path, severity_threshold)
        self.pip_audit_path = pip_audit_path
        self.osv_client = osv_client if osv_client is not None else OSVClient()

    def name(self) -> str:
        """Return scanner identifier."""
        return "dependency"

    def is_applicable(self, files: list[FileChange]) -> bool:
        """Check if any changed files are dependency files."""
        for file_change in files:
            file_name = Path(file_change.file_path).name
            for pattern in DEPENDENCY_FILE_PATTERNS:
                if pattern.replace("*", "") in file_name:
                    return True
        return False

    async def scan(self, files: list[FileChange]) -> list[Finding]:
        """Scan dependencies for vulnerabilities.

        Args:
            files: List of file changes (should include dependency files).

        Returns:
            List of vulnerability findings.
        """
        findings: list[Finding] = []

        # Detect which package manager to use
        dep_files = self._get_dependency_files(files)

        for dep_file in dep_files:
            file_findings = await self._scan_file(dep_file)
            findings.extend(file_findings)

        if findings:
            await self._apply_published_severities(findings)

        return findings

    async def _apply_published_severities(self, findings: list[Finding]) -> None:
        """Replace guessed severities with the advisory's own CVSS.

        pip-audit reports no severity, so `_estimate_severity` guesses from
        words in the advisory text and falls through to LOW. Under the default
        MEDIUM threshold that drops findings silently — including, in a check
        here, a HIGH denial-of-service advisory whose text said neither "rce"
        nor "dos".

        The published vector is looked up instead. Both the reported identifier
        and its aliases are offered, because the reported one is usually a
        `PYSEC-…` entry that carries no severity while its CVE alias does. A
        finding whose vector cannot be resolved keeps the guess: wrong is worse
        than absent, but absent would mean dropping it.

        Args:
            findings: Findings to adjust in place.
        """
        # Every identifier that might carry an answer, per finding, in the order
        # they should be tried.
        candidates: dict[str, list[str]] = {}
        for finding in findings:
            if not finding.vuln_id:
                continue
            aliases = [str(a) for a in (finding.metadata.get("aliases") or []) if a]
            candidates[finding.id] = [finding.vuln_id, *aliases]

        wanted = [vuln_id for ids in candidates.values() for vuln_id in ids]
        try:
            resolved = await self.osv_client.fetch_severities(wanted)
        except Exception as e:
            # Enrichment is an improvement, not a requirement: a scan that found
            # something must still report it when OSV is unreachable.
            logger.warning("Could not resolve published severities", error=str(e))
            return

        if not resolved:
            return

        updated = 0
        for finding in findings:
            for vuln_id in candidates.get(finding.id, []):
                severity = resolved.get(vuln_id)
                if severity is not None:
                    if severity != finding.severity:
                        updated += 1
                    finding.severity = severity
                    break

        logger.info(
            "Applied published severities",
            findings=len(findings),
            changed=updated,
            resolved_ids=len(resolved),
        )

    def _get_dependency_files(self, files: list[FileChange]) -> list[FileChange]:
        """Filter to only dependency-related files."""
        dep_files = []
        for file_change in files:
            file_name = Path(file_change.file_path).name
            for pattern in DEPENDENCY_FILE_PATTERNS:
                if pattern.replace("*", "") in file_name:
                    dep_files.append(file_change)
                    break
        return dep_files

    async def _scan_file(self, file_change: FileChange) -> list[Finding]:
        """Scan a single dependency file.

        Args:
            file_change: The dependency file to scan.

        Returns:
            List of findings for this file.
        """
        file_path = Path(file_change.file_path)
        file_name = file_path.name

        # Route to appropriate scanner based on file type
        if file_name in ("requirements.txt", "requirements-dev.txt", "Pipfile.lock"):
            return await self._scan_python_deps(file_change)
        elif file_name in ("package.json", "package-lock.json"):
            return await self._scan_node_deps(file_change)
        elif file_name in ("go.mod", "go.sum"):
            return await self._scan_go_deps(file_change)
        else:
            logger.debug("Unsupported dependency file", file=file_name)
            return []

    async def _scan_python_deps(self, file_change: FileChange) -> list[Finding]:
        """Scan Python dependencies using pip-audit.

        Args:
            file_change: The requirements file.

        Returns:
            List of findings.
        """
        findings: list[Finding] = []

        try:
            # Run pip-audit on the requirements file
            full_path = self.repo_path / file_change.file_path
            cmd = [
                self.pip_audit_path,
                "--requirement",
                str(full_path),
                "--format",
                "json",
                "--desc",
                # pip-audit draws a progress spinner while it resolves, and the
                # spinner goes to *stdout* — the same stream as the JSON report.
                # Left on, `json.loads` below raises on the leading escape
                # sequences, the broad `except` below logs "pip-audit failed",
                # and the scan returns no findings at all. Measured on pip-audit
                # 2.10.1: 51597 bytes of spinner-wrapped output that will not
                # parse, against 20 findings from the same command with this
                # flag. Every dependency scan was silently finding nothing.
                "--progress-spinner",
                "off",
            ]

            result = await asyncio.to_thread(
                subprocess.run,
                cmd,
                capture_output=True,
                text=True,
                timeout=120,
            )

            # pip-audit exits 1 when it finds vulnerabilities and 0 when the
            # tree is clean, so a non-zero exit is the *success* path here —
            # gate on the JSON payload instead. A genuine failure (e.g. an
            # unresolvable requirements file) yields no JSON on stdout.
            if result.stdout:
                audit_data = json.loads(result.stdout)
                findings = self._parse_pip_audit_output(audit_data, file_change)
            else:
                self.last_error = (
                    f"dependency: pip-audit produced no output for {file_change.file_path} (exit {result.returncode})"
                )
                logger.error(
                    "pip-audit produced no output",
                    file=file_change.file_path,
                    returncode=result.returncode,
                    stderr=(result.stderr or "")[-500:],
                )

        except subprocess.TimeoutExpired:
            self.last_error = f"dependency: pip-audit timed out for {file_change.file_path}"
            logger.error("pip-audit timeout", file=file_change.file_path)
        except Exception as e:
            self.last_error = f"dependency: {type(e).__name__}: {e} ({file_change.file_path})"
            logger.error("pip-audit failed", file=file_change.file_path, error=str(e))

        return findings

    def _parse_pip_audit_output(
        self,
        audit_data: dict,
        file_change: FileChange,
    ) -> list[Finding]:
        """Parse pip-audit JSON output into Finding objects.

        Args:
            audit_data: Parsed JSON from pip-audit.
            file_change: The file that was scanned.

        Returns:
            List of findings.
        """
        findings: list[Finding] = []

        dependencies = audit_data.get("dependencies", [])
        for dep in dependencies:
            package_name = dep.get("name", "unknown")
            package_version = dep.get("version", "unknown")
            vulns = dep.get("vulns", [])

            # pip-audit lists every advisory twice with byte-identical fields,
            # so reporting its output verbatim doubles the finding count and
            # sends each vulnerability through triage and ticketing twice.
            seen_vuln_ids: set[str] = set()

            for vuln in vulns:
                vuln_id = vuln.get("id", "")
                if vuln_id in seen_vuln_ids:
                    continue
                seen_vuln_ids.add(vuln_id)

                description = vuln.get("description", "")
                fix_versions = vuln.get("fix_versions", [])

                # Determine severity (pip-audit doesn't always provide this)
                severity = self._estimate_severity(vuln_id, description)

                finding = Finding(
                    id=Finding.generate_id(
                        scanner=self.name(),
                        vuln_id=vuln_id,
                        file_path=file_change.file_path,
                        line_start=0,
                        commit_hash=file_change.file_path,  # placeholder
                    ),
                    scanner=self.name(),
                    vuln_id=vuln_id,
                    title=f"Vulnerable dependency: {package_name}@{package_version}",
                    description=description,
                    severity=severity,
                    file_path=file_change.file_path,
                    line_start=0,
                    line_end=0,
                    code_snippet=f"{package_name}=={package_version}",
                    metadata={
                        "package": package_name,
                        "version": package_version,
                        "fix_versions": fix_versions,
                        # Kept because the reported id is usually a PYSEC entry,
                        # which carries no severity; the CVE or GHSA alias
                        # usually does, and that is what gets looked up.
                        "aliases": [str(a) for a in (vuln.get("aliases") or []) if a],
                    },
                    commit_hash="",  # Will be set by caller
                )
                findings.append(finding)

        return findings

    async def _scan_node_deps(self, file_change: FileChange) -> list[Finding]:
        """Scan Node.js dependencies using npm audit.

        Args:
            file_change: The package.json file.

        Returns:
            List of findings.
        """
        # TODO: Implement npm audit integration
        logger.debug("Node.js dependency scanning not yet implemented")
        return []

    async def _scan_go_deps(self, file_change: FileChange) -> list[Finding]:
        """Scan Go dependencies using govulncheck.

        Args:
            file_change: The go.mod file.

        Returns:
            List of findings.
        """
        # TODO: Implement govulncheck integration
        logger.debug("Go dependency scanning not yet implemented")
        return []

    def _estimate_severity(self, vuln_id: str, description: str) -> Severity:
        """Guess a severity from the advisory text.

        A fallback for advisories whose published CVSS could not be resolved —
        `_apply_published_severities` replaces this wherever it can. It reads
        words, so it is only as good as the wording: an advisory that describes
        a denial of service as "resource exhaustion" matches nothing here.

        Because of that, the unmatched case is MEDIUM rather than LOW. LOW sat
        below the default threshold, so every advisory whose text this did not
        recognise was dropped without appearing anywhere — the outcome being
        "we did not check" dressed up as "nothing wrong". MEDIUM at least
        surfaces it for a human.

        Args:
            vuln_id: CVE identifier.
            description: Vulnerability description.

        Returns:
            Estimated severity level.
        """
        desc_lower = description.lower()

        if any(kw in desc_lower for kw in ["remote code execution", "rce", "arbitrary code"]):
            return Severity.CRITICAL
        elif any(kw in desc_lower for kw in ["sql injection", "command injection", "ssrf"]):
            return Severity.HIGH
        elif any(kw in desc_lower for kw in ["xss", "cross-site scripting", "dos", "denial of service"]):
            return Severity.MEDIUM
        else:
            # Unrecognised, not harmless.
            return Severity.MEDIUM
