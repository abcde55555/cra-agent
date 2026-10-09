"""Pipeline service — run the full agent workflow for a repository commit.

The scanners, the LLM triage, Jira ticketing and the fixer with its pull
requests, wired from settings. `RepoScanner` deliberately stops after the
scanners; this runs everything.

Safe to repeat. Finding ids are derived from the scanner, vulnerability, file,
line and commit, so re-scanning a commit yields the same ids, and tickets are
looked up by finding before being created. Re-running therefore fills in what
failed earlier rather than duplicating what already exists.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.agents.orchestrator import CRAOrchestrator
from src.agents.scanner_agent import ScannerConfig
from src.analytics.metrics_store import MetricsStore
from src.core.diff_analyzer import DiffAnalyzer
from src.core.git_monitor import GitMonitor
from src.core.models import ActionType
from src.integrations.git_client import GitClient
from src.integrations.jira_client import JiraClient
from src.integrations.llm_client import LLMClient
from src.scanners.suppression_store import SuppressionStore
from src.utils.logger import get_logger

logger = get_logger(__name__)


@dataclass
class PipelineOutcome:
    """What a pipeline run produced."""

    repo: str = ""
    commit_hash: str = ""
    findings: int = 0
    triaged: int = 0
    tickets: int = 0
    tickets_failed: int = 0
    fixes: int = 0
    # Fixes that produced a pull request. A fix can be written and committed and
    # still fail to open one — a push that does not go through, typically — so
    # the two are counted apart rather than reported as one number that reads
    # more successful than the run was.
    fixes_failed: int = 0
    # Set when the commit was read but had nothing for the scanners to look at,
    # which is not the same as a run that found nothing. The GitHub polling
    # callback reads this to decide whether to report a result at all.
    skip_reason: str = ""
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """Whether the run completed without error."""
        return not self.errors

    @property
    def was_skipped(self) -> bool:
        """Whether nothing was checked."""
        return bool(self.skip_reason)


class PipelineRunner:
    """Runs the full workflow against a local repository."""

    def __init__(self, settings: Any) -> None:
        """Initialize the runner.

        Args:
            settings: Application settings.
        """
        self.settings = settings

    def _build(self, repo_path: Path, scanner_config: ScannerConfig | None = None) -> CRAOrchestrator:
        """Assemble the orchestrator for a repository.

        Args:
            repo_path: Path to the local clone.
            scanner_config: Scanner configuration for this repository. Falls
                back to the global settings.
        """
        s = self.settings

        api_key = s.openai_api_key if s.llm_provider == "openai" else s.anthropic_api_key
        llm = LLMClient(
            provider=s.llm_provider,
            model=s.llm_model,
            api_key=api_key,
            base_url=s.openai_base_url if s.llm_provider == "openai" else None,
            temperature=s.llm_temperature,
            max_tokens=s.llm_max_tokens,
            session_id=s.llm_session_id,
        )

        github_client = None
        if s.github_enabled:
            from src.integrations.github_client import GitHubClient

            github_client = GitHubClient(
                app_id=s.github_app_id,
                private_key=s.github_private_key,
                installation_id=s.github_installation_id,
                api_url=s.github_api_url,
            )

        return CRAOrchestrator(
            repo_path=repo_path,
            llm_client=llm,
            jira_client=JiraClient(
                base_url=s.jira_base_url,
                email=s.jira_email,
                api_token=s.jira_api_token,
            ),
            git_client=GitClient(repo_path=repo_path, github_client=github_client),
            suppression_store=SuppressionStore(db_path=Path(s.suppression_db_path)),
            metrics_store=MetricsStore(db_path=Path(s.metrics_db_path)),
            jira_project_key=s.jira_project_key,
            jira_issue_type=s.jira_issue_type,
            jira_labels=s.jira_label_list,
            jira_component=s.jira_component,
            scanner_config=scanner_config or ScannerConfig.from_settings(s),
            fixer_branch_prefix=s.fixer_branch_prefix,
        )

    def run_commit(
        self,
        repo_path: Path,
        commit_hash: str,
        branch: str = "",
        scanner_config: ScannerConfig | None = None,
    ) -> PipelineOutcome:
        """Run the workflow against one commit, from synchronous code.

        A convenience wrapper over `run_commit_async` for callers that are not
        already inside an event loop — the dashboard, mainly. Async callers must
        use that one directly: `asyncio.run` raises when a loop is already
        running, which is what the GitHub polling callback would have hit.

        Args:
            repo_path: Path to the local clone.
            commit_hash: Commit to process.
            branch: Branch name to record; detected when empty.
            scanner_config: Scanner configuration for this repository.

        Returns:
            The run's outcome, with errors set when it could not complete.
        """
        import asyncio

        return asyncio.run(self.run_commit_async(repo_path, commit_hash, branch, scanner_config))

    async def run_commit_async(
        self,
        repo_path: Path,
        commit_hash: str,
        branch: str = "",
        scanner_config: ScannerConfig | None = None,
    ) -> PipelineOutcome:
        """Run the workflow against one commit of a local repository.

        Args:
            repo_path: Path to the local clone.
            commit_hash: Commit to process.
            branch: Branch name to record; detected when empty.
            scanner_config: Scanner configuration for this repository.

        Returns:
            The run's outcome, with errors set when it could not complete.
        """
        outcome = PipelineOutcome(commit_hash=commit_hash)
        repo_path = Path(repo_path)

        try:
            repo = GitMonitor(repo_path=repo_path, branches=[]).repo
            commit = repo.commit(commit_hash)
        except Exception as e:
            outcome.errors.append(f"cannot read commit {commit_hash}: {e}")
            logger.error("Cannot read commit", commit=commit_hash, error=str(e))
            return outcome

        if not branch:
            try:
                branch = repo.active_branch.name
            except TypeError:
                branch = ""

        try:
            changes = DiffAnalyzer(repo_path).analyze_commit(commit_hash)
        except Exception as e:
            outcome.errors.append(f"cannot analyze commit: {e}")
            return outcome

        if not changes:
            logger.info("Commit has no changed files", commit=commit_hash[:7])
            outcome.skip_reason = "no changed files"
            return outcome

        commit_info = {
            "hash": commit.hexsha,
            "short_hash": commit.hexsha[:7],
            "author": str(commit.author),
            "author_email": commit.author.email,
            "message": commit.message.strip(),
            "timestamp": commit.committed_datetime.isoformat(),
            "branch": branch,
            "parent_hash": commit.parents[0].hexsha if commit.parents else None,
        }

        try:
            orchestrator = self._build(repo_path, scanner_config)
            state = await orchestrator.run(
                commit_info=commit_info,
                changed_files=[c.model_dump() for c in changes],
            )
        except Exception as e:
            outcome.errors.append(f"pipeline failed: {type(e).__name__}: {e}")
            logger.error("Pipeline failed", commit=commit_hash[:7], error=str(e))
            return outcome

        tickets = state.get("jira_tickets", [])
        outcome.findings = len(state.get("raw_findings", []))
        outcome.triaged = len(state.get("triaged_findings", []))
        outcome.tickets = sum(1 for t in tickets if t.get("key") not in ("", "FAILED"))
        outcome.tickets_failed = sum(1 for t in tickets if t.get("key") == "FAILED")
        # Only fix actions that succeeded. The previous count was every action
        # in the list, so a fix whose push failed was reported as a completed
        # one — visible here as "已修复/PR 1" on a run whose own log said it had
        # opened no pull request. `update_finding_fix` in the metrics store
        # already distinguishes the two, and this now agrees with it.
        fix_actions = [a for a in state.get("actions", []) if a.get("action_type") == ActionType.FIX.value]
        outcome.fixes = sum(1 for a in fix_actions if a.get("success"))
        outcome.fixes_failed = sum(1 for a in fix_actions if not a.get("success"))
        outcome.errors = list(state.get("errors", []))

        logger.info(
            "Pipeline finished",
            commit=commit_hash[:7],
            findings=outcome.findings,
            tickets=outcome.tickets,
            tickets_failed=outcome.tickets_failed,
        )
        return outcome
