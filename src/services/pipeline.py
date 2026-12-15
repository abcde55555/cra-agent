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

import asyncio
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from git import Repo

from src.agents.orchestrator import CRAOrchestrator
from src.agents.scanner_agent import ScannerConfig
from src.analytics.metrics_store import MetricsStore
from src.core.diff_analyzer import DiffAnalyzer
from src.core.git_monitor import GitMonitor
from src.core.models import ActionType, FileChange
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

    def _build(
        self,
        repo_path: Path,
        scanner_config: ScannerConfig | None = None,
        *,
        base_branch: str = "main",
        auto_fix_enabled: bool = True,
        jira_project_key: str | None = None,
    ) -> CRAOrchestrator:
        """Assemble the orchestrator for a repository.

        Args:
            repo_path: Path to the local clone.
            scanner_config: Scanner configuration for this repository. Falls
                back to the global settings.
            base_branch: Branch from which fixes are created.
            auto_fix_enabled: Allow automatic fixes in this run.
            jira_project_key: Repository-specific Jira project override.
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
            git_client=GitClient(repo_path=repo_path, github_client=github_client, default_branch=base_branch),
            suppression_store=SuppressionStore(db_path=Path(s.suppression_db_path)),
            metrics_store=MetricsStore(db_path=Path(s.metrics_db_path)),
            jira_project_key=jira_project_key or s.jira_project_key,
            jira_issue_type=s.jira_issue_type,
            jira_labels=s.jira_label_list,
            jira_component=s.jira_component,
            scanner_config=scanner_config or ScannerConfig.from_settings(s),
            fixer_branch_prefix=s.fixer_branch_prefix,
            auto_fix_enabled=auto_fix_enabled,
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
            "repository": self._repository_slug(repo),
        }

        return await self.run_changes_async(
            repo_path,
            commit_info,
            changes,
            scanner_config,
            base_branch=branch or "main",
        )

    async def run_changes_async(
        self,
        repo_path: Path,
        commit_info: dict[str, Any],
        changes: list[FileChange],
        scanner_config: ScannerConfig | None = None,
        *,
        base_branch: str = "main",
        auto_fix_enabled: bool = True,
        jira_project_key: str | None = None,
        close_after_run: bool = True,
        snapshot: bool = True,
    ) -> PipelineOutcome:
        """Run the workflow on supplied changes, including an entire PR diff.

        By default, scanning and fixing happen in a disposable checkout at
        commit_info['hash']. Webhook callers that already provide an isolated
        checkout can set snapshot=False. They supply GitHub's file list rather
        than re-analysing only the final commit of a multi-commit PR.
        """
        commit_hash = commit_info["hash"]
        outcome = PipelineOutcome(commit_hash=commit_hash)
        orchestrator = None
        temp_dir: tempfile.TemporaryDirectory[str] | None = None
        try:
            scan_path = Path(repo_path)
            effective_base = base_branch
            if snapshot:
                temp_dir = tempfile.TemporaryDirectory(prefix="cra-agent-scan-")
                scan_path, effective_base = await asyncio.to_thread(
                    self._checkout_snapshot,
                    Path(repo_path),
                    commit_hash,
                    Path(temp_dir.name),
                    base_branch,
                )
            orchestrator = self._build(
                scan_path,
                scanner_config,
                base_branch=effective_base,
                auto_fix_enabled=auto_fix_enabled,
                jira_project_key=jira_project_key,
            )
            state = await orchestrator.run(
                commit_info=commit_info,
                changed_files=[c.model_dump() for c in changes],
            )
        except Exception as e:
            outcome.errors.append(f"pipeline failed: {type(e).__name__}: {e}")
            logger.error("Pipeline failed", commit=commit_hash[:7], error=str(e))
            return outcome
        finally:
            if close_after_run and orchestrator is not None:
                try:
                    await orchestrator.close()
                except Exception as error:
                    logger.warning("Cannot close pipeline clients", error=str(error))
            if temp_dir is not None:
                temp_dir.cleanup()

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

    @staticmethod
    def _checkout_snapshot(
        source_path: Path,
        commit_hash: str,
        destination: Path,
        base_branch: str,
    ) -> tuple[Path, str]:
        """Clone local Git objects cheaply and check out exactly one commit."""
        source = Repo(source_path)
        remote_url = next((remote.url for remote in source.remotes if remote.name == "origin"), None)
        clone = Repo.clone_from(
            str(source_path),
            str(destination / "repo"),
            no_checkout=True,
            multi_options=["--shared"],
        )
        if remote_url:
            clone.remotes.origin.set_url(remote_url)
        commit = clone.commit(commit_hash)
        # The temporary branch has the scanned commit as its tip, while its
        # name stays the real target branch so the eventual PR targets the
        # right branch on GitHub. Only this disposable clone is changed.
        available_branches = {branch.name for branch in clone.branches}
        if base_branch in available_branches:
            # A no-checkout clone still has HEAD attached to its default
            # branch. Detach first so Git allows us to move that branch to
            # the requested commit in this disposable clone.
            clone.git.checkout("--detach", commit.hexsha)
            clone.git.branch("-f", base_branch, commit.hexsha)
            clone.git.checkout(base_branch)
        else:
            clone.git.checkout("-b", base_branch, commit.hexsha)
        return Path(clone.working_tree_dir), base_branch

    @staticmethod
    def _repository_slug(repo: Repo) -> str:
        try:
            url = next(remote.url for remote in repo.remotes if remote.name == "origin")
        except StopIteration:
            return Path(repo.working_tree_dir or "unknown").name
        match = re.search(r"github\.com[:/]([^/]+)/([^/]+?)(?:\.git)?$", url)
        return f"{match.group(1)}/{match.group(2)}" if match else Path(repo.working_tree_dir or "unknown").name
