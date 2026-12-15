"""Scanner Agent — coordinates all vulnerability scanners.

This agent runs all configured scanners on commit diffs and aggregates
the findings into a unified list.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from src.core.diff_analyzer import DiffAnalyzer
from src.core.models import FileChange, Finding, Severity
from src.scanners.dependency_scanner import DependencyScanner
from src.scanners.sast_scanner import SASTScanner
from src.scanners.secrets_scanner import SecretsScanner
from src.scanners.suppression_store import SuppressionStore
from src.utils.logger import get_logger

# Scanner categories the code implements. Named here so callers can validate
# against them rather than passing a name nothing recognises.
KNOWN_SCANNERS = ("dependency", "sast", "secrets")

logger = get_logger(__name__)


@dataclass
class ScannerConfig:
    """How the scanners are configured for a run.

    Exists because these values reach the scanners through three layers
    (settings → orchestrator → ScannerAgent), and each layer previously dropped
    them: the scanners accept a threshold, rulesets and tool paths, but were
    constructed with none of them, so `.env` had no effect and looked like the
    scanner had simply found nothing.
    """

    enabled: list[str] = field(default_factory=lambda: list(KNOWN_SCANNERS))
    severity_threshold: Severity | None = None
    tool_paths: dict[str, str] = field(default_factory=dict)
    semgrep_rulesets: list[str] = field(default_factory=list)

    @classmethod
    def from_settings(cls, settings: Any) -> ScannerConfig:
        """Build from application settings.

        Args:
            settings: Application settings.

        Returns:
            The configured scanners.
        """
        try:
            threshold = Severity(settings.severity_threshold)
        except ValueError:
            logger.warning(
                "Unrecognised severity threshold, using each scanner's default",
                value=settings.severity_threshold,
                valid=[s.value for s in Severity],
            )
            threshold = None

        return cls(
            enabled=list(settings.scanner_list) or list(KNOWN_SCANNERS),
            severity_threshold=threshold,
            tool_paths={
                "dependency": cls._resolve_tool_path(settings.pip_audit_path),
                "sast": cls._resolve_tool_path(settings.semgrep_path),
                "secrets": cls._resolve_tool_path(settings.gitleaks_path),
            },
            semgrep_rulesets=[s.strip() for s in settings.semgrep_rulesets.split(",") if s.strip()],
        )

    @staticmethod
    def _resolve_tool_path(configured: str, project_root: Path | None = None) -> str:
        """Resolve a scanner CLI from PATH or this checkout's virtualenv."""
        resolved = shutil.which(configured)
        if resolved:
            return resolved
        root = project_root or Path(__file__).resolve().parents[2]
        candidate = root / ".venv" / "bin" / configured
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
        return configured

    def with_repository(self, repo_scanners: list[str] | None) -> ScannerConfig:
        """Narrow the enabled scanners to one repository's choice.

        `config/repos.yaml` carries a scanner list per repository, and that list
        had no effect: the run always used the global setting. A repository's
        own choice now wins, with the global value as its default.

        Args:
            repo_scanners: Scanner names from the repository's configuration, or
                None/empty to keep the global set.

        Returns:
            A configuration for that repository.
        """
        if not repo_scanners:
            return self

        valid = [name for name in repo_scanners if name in KNOWN_SCANNERS]
        if not valid:
            # The file may name scanners by tool (bandit, semgrep, trivy); the
            # watchlist translates those, so reaching here means it named
            # something unknown. Keep the global set rather than running none.
            logger.warning(
                "Repository scanner list has no usable names, keeping the global set",
                configured=repo_scanners,
                available=list(KNOWN_SCANNERS),
            )
            return self

        return replace(self, enabled=valid)


class ScannerAgent:
    """Coordinates all vulnerability scanners.

    Responsibilities:
    - Initialize and configure all scanners
    - Run scanners on commit diffs
    - Aggregate findings from all scanners
    - Apply initial filtering (severity threshold)
    """

    def __init__(
        self,
        repo_path: Path,
        suppression_store: SuppressionStore,
        enabled_scanners: list[str] | None = None,
        severity_threshold: Severity | None = None,
        tool_paths: dict[str, str] | None = None,
        semgrep_rulesets: list[str] | None = None,
        apply_suppressions: bool = True,
    ) -> None:
        """Initialize the scanner agent.

        Args:
            repo_path: Path to the git repository.
            suppression_store: Suppression rules store.
            enabled_scanners: Scanner names to enable. Defaults to all three
                the code implements.
            severity_threshold: Minimum severity each scanner reports.
                Defaults to each scanner's own.
            tool_paths: Executable per scanner, e.g. {"sast": "/usr/bin/semgrep"}.
                Use this when a tool is not on PATH.
            semgrep_rulesets: Semgrep rulesets to run.
            apply_suppressions: Drop findings covered by a suppression rule.
                On by default, because a rule that does not take effect is worse
                than none — the caller believes the vulnerability is accepted
                while it keeps being reported. Set it False only where the
                caller filters explicitly and needs both the raw and the kept
                findings, as the orchestrator does for its graph node.
        """
        self.repo_path = repo_path
        self.suppression_store = suppression_store
        self.apply_suppressions = apply_suppressions
        self.errors: list[str] = []
        self.diff_analyzer = DiffAnalyzer(repo_path)

        # Initialize scanners
        self.scanners = self._initialize_scanners(
            enabled_scanners,
            severity_threshold=severity_threshold,
            tool_paths=tool_paths or {},
            semgrep_rulesets=semgrep_rulesets,
        )

        logger.info(
            "Scanner agent initialized",
            scanners=[s.name() for s in self.scanners],
            severity_threshold=severity_threshold.value if severity_threshold else "per-scanner",
        )

    def _initialize_scanners(
        self,
        enabled: list[str] | None,
        *,
        severity_threshold: Severity | None,
        tool_paths: dict[str, str],
        semgrep_rulesets: list[str] | None,
    ) -> list:
        """Initialize configured scanners.

        Args:
            enabled: Scanner names to enable.
            severity_threshold: Minimum severity, or None for each scanner's own
                default.
            tool_paths: Executable per scanner name.
            semgrep_rulesets: Semgrep rulesets to run.

        Returns:
            List of initialized scanner instances.
        """
        if enabled is None:
            enabled = list(KNOWN_SCANNERS)

        # Only pass what the caller actually set, so a scanner keeps its own
        # default where nothing was configured — the secrets scanner's default
        # threshold is HIGH while the others are MEDIUM.
        common: dict[str, object] = {}
        if severity_threshold is not None:
            common["severity_threshold"] = severity_threshold

        scanners = []

        if "dependency" in enabled:
            scanners.append(
                DependencyScanner(
                    repo_path=self.repo_path,
                    pip_audit_path=tool_paths.get("dependency", "pip-audit"),
                    **common,
                )
            )

        if "sast" in enabled:
            sast_kwargs: dict[str, object] = {"semgrep_path": tool_paths.get("sast", "semgrep")}
            if semgrep_rulesets:
                sast_kwargs["rulesets"] = semgrep_rulesets
            scanners.append(SASTScanner(repo_path=self.repo_path, **sast_kwargs, **common))

        if "secrets" in enabled:
            scanners.append(
                SecretsScanner(
                    repo_path=self.repo_path,
                    gitleaks_path=tool_paths.get("secrets", "gitleaks"),
                    **common,
                )
            )

        unknown = [name for name in enabled if name not in KNOWN_SCANNERS]
        if unknown:
            # Naming a scanner that does not exist used to be silent, which
            # reads as "that scanner ran and found nothing".
            logger.warning(
                "Ignoring unknown scanner names",
                unknown=unknown,
                available=list(KNOWN_SCANNERS),
            )

        return scanners

    async def scan_commit(
        self,
        commit_info: dict[str, Any],
        changed_files: list[dict[str, Any]],
    ) -> list[Finding]:
        """Scan a commit for vulnerabilities.

        Args:
            commit_info: Commit information dict.
            changed_files: List of file change dicts.

        Returns:
            List of findings from all scanners.
        """
        commit_hash = commit_info.get("hash", "")
        logger.info("Scanning commit", commit=commit_hash[:7])
        self.errors = []

        # Convert dicts to FileChange objects
        file_changes = [FileChange(**f) for f in changed_files]

        # Run all scanners concurrently
        all_findings: list[Finding] = []

        for scanner in self.scanners:
            try:
                findings = await scanner.run(file_changes)

                for finding in findings:
                    finding.commit_hash = commit_hash
                    repository = commit_info.get("repository")
                    if repository:
                        finding.metadata["repository"] = repository

                all_findings.extend(findings)
                if scanner.last_error:
                    self.errors.append(scanner.last_error)

                logger.info(
                    "Scanner completed",
                    scanner=scanner.name(),
                    findings=len(findings),
                )

            except Exception as e:
                message = f"{scanner.name()}: {type(e).__name__}: {e}"
                self.errors.append(message)
                logger.error(
                    "Scanner failed",
                    scanner=scanner.name(),
                    error=str(e),
                )

        self._assign_unique_ids(all_findings, commit_hash)

        if self.apply_suppressions and all_findings:
            kept = self.suppression_store.filter_findings(all_findings)
            if len(kept) != len(all_findings):
                logger.info(
                    "Dropped suppressed findings",
                    commit=commit_hash[:7],
                    suppressed=len(all_findings) - len(kept),
                    remaining=len(kept),
                )
            all_findings = kept

        logger.info(
            "Scan completed",
            commit=commit_hash[:7],
            total_findings=len(all_findings),
        )

        return all_findings

    @staticmethod
    def _assign_unique_ids(findings: list[Finding], commit_hash: str | None = None) -> None:
        """Stamp stable IDs and disambiguate multiple occurrences at one line.

        Only scanner rule identifiers and source columns are used as
        occurrence hints. Secret values and code snippets never enter IDs.
        """
        groups: dict[str, list[Finding]] = {}
        for finding in findings:
            if commit_hash is not None:
                finding.commit_hash = commit_hash
            base_id = Finding.generate_id(
                scanner=finding.scanner,
                vuln_id=finding.vuln_id,
                file_path=finding.file_path,
                line_start=finding.line_start,
                commit_hash=finding.commit_hash,
            )
            groups.setdefault(base_id, []).append(finding)

        for base_id, occurrences in groups.items():
            if len(occurrences) == 1:
                occurrences[0].id = base_id
                continue

            duplicate_counts: dict[str, int] = {}
            for finding in occurrences:
                metadata = finding.metadata or {}
                rule_id = metadata.get("rule_id") or metadata.get("check_id") or ""
                start_column = (
                    metadata.get("start_column") or metadata.get("start_col") or metadata.get("StartColumn") or 0
                )
                end_column = metadata.get("end_column") or metadata.get("end_col") or metadata.get("EndColumn") or 0
                discriminator = f"{rule_id}:{start_column}:{end_column}"
                ordinal = duplicate_counts.get(discriminator, 0)
                duplicate_counts[discriminator] = ordinal + 1
                finding.id = Finding.generate_id(
                    scanner=finding.scanner,
                    vuln_id=finding.vuln_id,
                    file_path=finding.file_path,
                    line_start=finding.line_start,
                    commit_hash=finding.commit_hash,
                    occurrence_id=f"{discriminator}:{ordinal}",
                )

    async def scan_files(self, file_paths: list[str]) -> list[Finding]:
        """Scan specific files (not tied to a commit).

        Args:
            file_paths: List of file paths to scan.

        Returns:
            List of findings.
        """
        # Create FileChange objects for the files
        file_changes = []
        for file_path in file_paths:
            full_path = self.repo_path / file_path
            if full_path.exists():
                file_content = full_path.read_text()
                file_changes.append(
                    FileChange(
                        file_path=file_path,
                        change_type="modified",
                        file_content=file_content,
                        file_extension=full_path.suffix.lower(),
                    )
                )

        # Run scanners
        self.errors = []
        all_findings: list[Finding] = []
        for scanner in self.scanners:
            try:
                findings = await scanner.run(file_changes)
                all_findings.extend(findings)
                if scanner.last_error:
                    self.errors.append(scanner.last_error)
            except Exception as error:
                message = f"{scanner.name()}: {type(error).__name__}: {error}"
                self.errors.append(message)
                logger.error("Scanner failed during file verification", scanner=scanner.name(), error=str(error))

        self._assign_unique_ids(all_findings)
        return all_findings
