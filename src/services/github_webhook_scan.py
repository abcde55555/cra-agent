"""Run GitHub webhook scans on authenticated, isolated commit checkouts."""

from __future__ import annotations

import asyncio
import base64
import os
import re
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING, Any

from src.agents.scanner_agent import ScannerAgent, ScannerConfig
from src.core.models import ChangeType, CommitInfo, FileChange
from src.core.watchlist import Watchlist
from src.scanners.suppression_store import SuppressionStore
from src.services.pipeline import PipelineRunner

if TYPE_CHECKING:
    from config.settings import Settings
    from src.integrations.github_client import GitHubClient


class GitHubWebhookScanner:
    """Adapt push/PR events to the existing scan, triage and ticket workflow."""

    def __init__(self, settings: Settings, github_client: GitHubClient) -> None:
        """Create the webhook adapter with application settings and GitHub API access."""
        self.settings = settings
        self.github_client = github_client

    async def __call__(
        self,
        *,
        owner: str,
        repo: str,
        commit_info: CommitInfo,
        file_changes: list[FileChange],
        pull_request_number: int | None = None,
    ) -> dict[str, Any]:
        """Scan the event SHA; PRs are assessed and ticketed without auto-fix."""
        if not re.fullmatch(r"[0-9a-fA-F]{40}", commit_info.hash):
            raise ValueError("Webhook commit must be a full SHA")
        if commit_info.branch.startswith(self.settings.fixer_branch_prefix):
            return {"skipped": True, "reason": "agent_fix_branch"}
        name = f"{owner}/{repo}"
        config = ScannerConfig.from_settings(self.settings)
        monitored = next((r for r in Watchlist(self.settings.github_repos_config).load() if r.name == name), None)
        if monitored is None:
            return {"skipped": True, "reason": "repository_not_monitored"}
        project_key = None
        if not monitored.enabled:
            return {"skipped": True, "reason": "repository_disabled"}
        config = config.with_repository(monitored.scanners)
        project_key = monitored.jira_project_key or None

        # Use the authenticated API's canonical URL, never a URL from the
        # webhook payload. Credentials are passed only to git's environment.
        repository = await self.github_client.get_repo(owner, repo)
        clone_url = repository["clone_url"]
        token = await self.github_client._get_installation_token()
        workspace = Path("./repos/webhook")
        workspace.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(prefix="scan-", dir=workspace) as directory:
            repo_path = Path(directory).resolve()
            await asyncio.to_thread(self._checkout, repo_path, clone_url, token, commit_info, pull_request_number)
            changes = [f for f in file_changes if f.change_type != ChangeType.DELETED]
            for change in changes:
                if not (repo_path / change.file_path).resolve().is_relative_to(repo_path):
                    raise ValueError("Changed file resolves outside the scan workspace")

            probe = ScannerAgent(
                repo_path=repo_path,
                suppression_store=SuppressionStore(self.settings.suppression_db_path),
                enabled_scanners=config.enabled,
                tool_paths=config.tool_paths,
                severity_threshold=config.severity_threshold,
                semgrep_rulesets=config.semgrep_rulesets,
            )
            applicable = [s for s in probe.scanners if s.is_applicable(changes)]
            for scanner in applicable:
                tool = config.tool_paths[scanner.name()]
                if not shutil.which(tool):
                    raise RuntimeError(f"{scanner.name()}: {tool} not found")
            if not applicable:
                return {"skipped": True, "reason": "no applicable scanner"}

            outcome = await PipelineRunner(self.settings).run_changes_async(
                repo_path,
                commit_info.model_dump(),
                changes,
                config,
                base_branch=commit_info.branch,
                auto_fix_enabled=pull_request_number is None,
                jira_project_key=project_key,
                close_after_run=True,
                snapshot=False,
            )
            if outcome.errors:
                raise RuntimeError("; ".join(outcome.errors))
            return {
                "status": "partial" if outcome.tickets_failed or outcome.fixes_failed else "completed",
                "findings_count": outcome.findings,
                "tickets": outcome.tickets,
                "tickets_failed": outcome.tickets_failed,
                "fixes": outcome.fixes,
                "fixes_failed": outcome.fixes_failed,
            }

    @staticmethod
    def _checkout(path: Path, clone_url: str, token: str, commit: CommitInfo, pr_number: int | None) -> None:
        """Fetch the event commit without sharing a mutable checkout or token."""
        git = shutil.which("git") or "git"
        env = os.environ.copy()
        # Scope the header to this URL and disable credential persistence.
        authorization = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        env.update(
            GIT_TERMINAL_PROMPT="0",
            GIT_CONFIG_COUNT="2",
            GIT_CONFIG_KEY_0=f"http.{clone_url}.extraHeader",
            GIT_CONFIG_VALUE_0=f"Authorization: Basic {authorization}",
            GIT_CONFIG_KEY_1="credential.helper",
            GIT_CONFIG_VALUE_1="",
        )

        def run(*args: str) -> None:
            result = subprocess.run(
                [git, "-c", "core.hooksPath=/dev/null", *args],
                cwd=path,
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
            )
            if result.returncode:
                # Git errors can include transport credentials; keep them out
                # of HTTP responses and logs.
                raise RuntimeError(f"git {args[0]} failed (exit {result.returncode})")

        run("init")
        run("remote", "add", "origin", clone_url)
        if pr_number is not None:
            run("fetch", "--depth=50", "origin", f"refs/pull/{pr_number}/head")
        run("fetch", "--depth=2", "origin", commit.hash)
        run("checkout", "-b", commit.branch, commit.hash)
