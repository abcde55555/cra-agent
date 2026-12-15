"""Repository scanning service — clone a repository and scan its latest commit.

Used by the dashboard so a repository can be checked from the panel without
waiting for the agent's polling loop. This runs the scanners only: it does not
call the LLM, create tickets or open pull requests, so it returns in seconds
and is safe to run while someone waits.

What it does record, when it is given a metrics store, is the scan and the
findings it produced. The agent writes those through the orchestrator; a panel
scan has no orchestrator, so it writes the same tables itself. Without that a
panel scan existed only in the page that ran it — invisible on 扫描记录 and
漏洞发现, and absent from every count on 总览.

The full pipeline (triage, Jira tickets, fixes and pull requests) belongs to
the agent, which has every client wired and can take minutes per finding.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from src.agents.orchestrator import SUPPRESSION_REASON
from src.agents.scanner_agent import ScannerAgent
from src.analytics.metrics_store import MetricsStore
from src.analytics.models import FindingMetrics, ScanMetrics, SeverityDistribution
from src.core.diff_analyzer import DiffAnalyzer
from src.core.git_monitor import GitMonitor
from src.scanners.suppression_store import SuppressionStore
from src.utils.logger import get_logger

logger = get_logger(__name__)


@dataclass
class ScanOutcome:
    """What a scan produced."""

    repo: str
    branch: str
    commit_hash: str = ""
    commit_message: str = ""
    files_scanned: int = 0
    findings: list[dict[str, Any]] = field(default_factory=list)
    # Findings a suppression rule covered. Not shown by the panel, which lists
    # what needs attention, but recorded so the database matches a pipeline run
    # over the same commit.
    suppressed_count: int = 0
    # The scan row this run wrote, when a metrics store was supplied.
    scan_id: str = ""
    error: str = ""

    @property
    def ok(self) -> bool:
        """Whether the scan completed without error."""
        return not self.error

    @property
    def severity_counts(self) -> dict[str, int]:
        """Findings per severity."""
        counts: dict[str, int] = {}
        for finding in self.findings:
            severity = finding.get("severity", "unknown")
            counts[severity] = counts.get(severity, 0) + 1
        return counts


class RepoScanner:
    """Clones repositories and scans them."""

    def __init__(
        self,
        workspace: Path,
        suppression_db: Path,
        github_client: Any | None = None,
        scanner_config: Any | None = None,
        metrics_store: MetricsStore | None = None,
    ) -> None:
        """Initialize the scanner.

        Args:
            workspace: Directory repositories are cloned into.
            suppression_db: Suppression store used to filter known findings.
            github_client: GitHub App client, used to clone with an
                installation token so private repositories work.
            scanner_config: Which scanners run and how. Defaults are used when
                omitted.
            metrics_store: Where to record the run. When omitted nothing is
                recorded and the outcome is the only copy of the result.
        """
        self.workspace = Path(workspace)
        self.suppression_db = Path(suppression_db)
        self.github_client = github_client
        self.scanner_config = scanner_config
        self.metrics_store = metrics_store

    def _clone_url(self, owner: str, repo: str) -> str:
        """Build a clone URL, authenticated when the GitHub App allows it.

        An installation token lets private repositories clone; without one the
        public URL is still worth trying.
        """
        token = self._installation_token()
        if token:
            return f"https://x-access-token:{token}@github.com/{owner}/{repo}.git"
        return f"https://github.com/{owner}/{repo}.git"

    def _installation_token(self) -> str:
        """Return a GitHub App installation token, or "" when unavailable."""
        if self.github_client is None:
            return ""
        try:
            import asyncio

            return asyncio.run(self.github_client._get_installation_token())
        except Exception as e:
            logger.warning("No installation token, cloning anonymously", error=str(e))
            return ""

    def _git(self, args: list[str], cwd: Path | None = None, attempts: int = 3) -> None:
        """Run a git command, retrying transient TLS failures.

        TLS handshakes to GitHub fail intermittently on some networks
        ("GnuTLS, handshake failed"), which would otherwise surface as a failed
        scan. These commands are safe to repeat.

        Args:
            args: git arguments, without the leading "git".
            cwd: Directory to run in.
            attempts: How many times to try before giving up.

        Raises:
            RuntimeError: When every attempt fails.
        """
        import shutil
        import subprocess
        import time

        git_path = shutil.which("git") or "git"

        for attempt in range(1, attempts + 1):
            result = subprocess.run(
                [git_path, *args],
                cwd=cwd,
                capture_output=True,
                text=True,
            )
            if result.returncode == 0:
                return

            stderr = (result.stderr or "").strip()
            if attempt == attempts:
                raise RuntimeError(f"git {' '.join(args[:2])} failed: {stderr}")

            logger.warning(
                "git command failed, retrying",
                args=" ".join(args[:3]),
                attempt=attempt,
                error=stderr.splitlines()[-1] if stderr else "",
            )
            time.sleep(2 * attempt)

    def ensure_cloned(self, owner: str, repo: str, branch: str) -> Path:
        """Clone the repository, or update it when already present.

        Args:
            owner: Repository owner.
            repo: Repository name.
            branch: Branch to check out.

        Returns:
            Path to the local clone.

        Raises:
            RuntimeError: When git fails.
        """
        repo_path = self.workspace / repo

        if repo_path.exists():
            self._git(["fetch", "origin", branch], cwd=repo_path)
            self._git(["checkout", branch], cwd=repo_path)
            self._git(["reset", "--hard", f"origin/{branch}"], cwd=repo_path)
            return repo_path

        self.workspace.mkdir(parents=True, exist_ok=True)
        self._git(
            [
                "clone",
                "--branch",
                branch,
                "--depth",
                "50",
                self._clone_url(owner, repo),
                str(repo_path),
            ]
        )
        return repo_path

    def scan(self, repo_name: str, branch: str = "") -> ScanOutcome:
        """Scan a repository's latest commit.

        Args:
            repo_name: "owner/repo".
            branch: Branch to scan; the repository default when empty.

        Returns:
            The scan outcome, with the error set when the scan could not run.
        """
        if repo_name.count("/") != 1:
            return ScanOutcome(repo=repo_name, branch=branch, error="Expected 'owner/repo'")

        owner, repo = repo_name.split("/", 1)
        branch = branch or "main"
        outcome = ScanOutcome(repo=repo_name, branch=branch)
        # Naive UTC, matching the convention the rest of the store writes in.
        started_at = datetime.now(UTC).replace(tzinfo=None)

        try:
            repo_path = self.ensure_cloned(owner, repo, branch)
        except RuntimeError as e:
            outcome.error = str(e)
            logger.error("Cannot scan repository", repo=repo_name, error=str(e))
            return outcome

        try:
            monitor = GitMonitor(repo_path=repo_path, branches=[branch])
            monitor.initialize()
            ref = monitor.repo.refs[branch]
            head = ref.commit

            outcome.commit_hash = head.hexsha
            outcome.commit_message = head.message.strip().splitlines()[0] if head.message else ""

            changes = DiffAnalyzer(repo_path).analyze_commit(head.hexsha)
            outcome.files_scanned = len(changes)

            if not changes:
                # Nothing to check. Recorded as a skip so the database holds the
                # fact that this commit was looked at and had nothing to scan,
                # rather than leaving the run indistinguishable from one that
                # never happened.
                self._record(outcome, [], set(), started_at, skip_reason="这个提交没有改动文件")
                return outcome

            import asyncio

            suppressions = SuppressionStore(db_path=self.suppression_db)
            cfg = self.scanner_config
            agent = ScannerAgent(
                repo_path=repo_path,
                suppression_store=suppressions,
                enabled_scanners=cfg.enabled if cfg else None,
                severity_threshold=cfg.severity_threshold if cfg else None,
                tool_paths=cfg.tool_paths if cfg else None,
                semgrep_rulesets=cfg.semgrep_rulesets if cfg else None,
                # Filtering happens here rather than inside the scanner so the
                # suppressed findings are still available to record. The
                # orchestrator makes the same split for the same reason.
                apply_suppressions=False,
            )
            all_findings = asyncio.run(
                agent.scan_commit(
                    commit_info={
                        "hash": head.hexsha,
                        "short_hash": head.hexsha[:7],
                        "author": str(head.author),
                        "author_email": head.author.email,
                        "message": head.message.strip(),
                        "timestamp": head.committed_datetime.isoformat(),
                        "branch": branch,
                        "parent_hash": head.parents[0].hexsha if head.parents else None,
                        "repository": repo_name,
                    },
                    changed_files=[c.model_dump() for c in changes],
                )
            )

            kept = suppressions.filter_findings(all_findings)
            kept_ids = {f.id for f in kept}
            suppressed_ids = {f.id for f in all_findings if f.id not in kept_ids}

            outcome.findings = [f.model_dump() for f in kept]
            outcome.suppressed_count = len(suppressed_ids)
            if agent.errors:
                outcome.error = "; ".join(agent.errors)

            self._record(outcome, all_findings, suppressed_ids, started_at, errors=agent.errors)

        except Exception as e:
            outcome.error = f"{type(e).__name__}: {e}"
            logger.error("Scan failed", repo=repo_name, error=str(e))

        return outcome

    def _record(
        self,
        outcome: ScanOutcome,
        findings: list[Any],
        suppressed_ids: set[str],
        started_at: datetime,
        skip_reason: str | None = None,
        errors: list[str] | None = None,
    ) -> None:
        """Write the run and its findings to the metrics database.

        Failures are logged and swallowed: the scan has already happened and its
        result is still worth showing, so a database problem must not turn a
        completed scan into an error.

        Args:
            outcome: The scan outcome, updated with the scan id it was given.
            findings: Every finding the scanners returned, suppressed included.
            suppressed_ids: Ids of the findings a suppression rule covered.
            started_at: When the scan began.
            skip_reason: Set when no scanner ran, which records a skip rather
                than a run.
        """
        if self.metrics_store is None:
            return

        try:
            scan_id = str(uuid4())
            completed_at = datetime.now(UTC).replace(tzinfo=None)

            distribution = SeverityDistribution()
            for finding in findings:
                name = str(getattr(finding.severity, "value", finding.severity))
                if hasattr(distribution, name):
                    setattr(distribution, name, getattr(distribution, name) + 1)

            self.metrics_store.record_scan(
                ScanMetrics(
                    scan_id=scan_id,
                    commit_hash=outcome.commit_hash,
                    branch=outcome.branch,
                    started_at=started_at,
                    completed_at=completed_at,
                    duration_seconds=(completed_at - started_at).total_seconds(),
                    files_scanned=outcome.files_scanned,
                    findings_count=len(findings),
                    suppressed_count=len(suppressed_ids),
                    severity_distribution=distribution,
                    scanners_used=sorted({f.scanner for f in findings if f.scanner}),
                    errors=errors or [],
                    skip_reason=skip_reason,
                )
            )

            for finding in findings:
                is_suppressed = finding.id in suppressed_ids
                self.metrics_store.record_finding_if_absent(
                    FindingMetrics(
                        finding_id=finding.id,
                        vuln_id=finding.vuln_id,
                        repository=str((finding.metadata or {}).get("repository", "")),
                        scanner=finding.scanner,
                        severity=str(getattr(finding.severity, "value", finding.severity)),
                        file_path=finding.file_path,
                        detected_at=finding.timestamp,
                        suppressed=is_suppressed,
                        suppression_reason=SUPPRESSION_REASON if is_suppressed else None,
                    ),
                    scan_id=scan_id,
                )

            outcome.scan_id = scan_id
            logger.info(
                "Recorded panel scan",
                repo=outcome.repo,
                commit=outcome.commit_hash[:7],
                findings=len(findings),
                suppressed=len(suppressed_ids),
            )
        except Exception as e:
            logger.error("Failed to record panel scan", repo=outcome.repo, error=str(e))
