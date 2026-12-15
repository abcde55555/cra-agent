"""CRA-AGENT main entry point.

This module initializes and runs the CRA compliance agent:
1. Loads configuration
2. Initializes all components (scanners, agents, integrations)
3. Starts the git monitor polling loop (local or GitHub API)
4. Runs the webhook server (optional)
5. Processes commits through the agent workflow

Modes:
- Local mode: Monitors local git repositories
- GitHub mode: Polls GitHub API for new commits (no webhooks needed)
"""

from __future__ import annotations

import argparse
import asyncio
import shutil
import signal
import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from config.settings import get_settings
from src.agents.orchestrator import CRAOrchestrator
from src.agents.scanner_agent import ScannerAgent, ScannerConfig
from src.analytics.metrics_store import MetricsStore
from src.analytics.models import ScanMetrics
from src.core.diff_analyzer import DiffAnalyzer
from src.core.git_monitor import GitMonitor
from src.core.github_poller import GitHubPoller
from src.core.models import ChangeType, FileChange
from src.core.watchlist import MonitoredRepo
from src.integrations.git_client import GitClient
from src.integrations.github_client import GitHubClient
from src.integrations.jira_client import JiraClient
from src.integrations.llm_client import LLMClient
from src.scanners.suppression_store import SuppressionStore
from src.services.pipeline import PipelineRunner
from src.utils.logger import get_logger, setup_logging

logger = get_logger(__name__)


class CRAAgent:
    """Main CRA compliance agent.

    Orchestrates the entire vulnerability management workflow:
    - Monitors git repositories for new commits
    - Scans commits for vulnerabilities
    - Triages and creates Jira tickets
    - Responds to Jira webhook updates
    """

    def __init__(self) -> None:
        """Initialize the CRA agent with all components."""
        self.settings = get_settings()

        # Setup logging
        setup_logging(
            level=self.settings.log_level,
            json_output=self.settings.app_env == "production",
        )

        logger.info("Initializing CRA-AGENT", env=self.settings.app_env)

        # Initialize suppression store
        self.suppression_store = SuppressionStore(db_path=self.settings.suppression_db_path)

        # Initialize integrations
        self.llm_client = LLMClient(
            provider=self.settings.llm_provider,
            model=self.settings.llm_model,
            api_key=self._get_llm_api_key(),
            base_url=self.settings.openai_base_url if self.settings.llm_provider == "openai" else None,
            temperature=self.settings.llm_temperature,
            max_tokens=self.settings.llm_max_tokens,
            session_id=self.settings.llm_session_id,
        )

        self.jira_client = JiraClient(
            base_url=self.settings.jira_base_url,
            email=self.settings.jira_email,
            api_token=self.settings.jira_api_token,
        )

        # Git client, authenticated with a GitHub App when one is configured so
        # the fixer can push branches and open pull requests.
        github_client = None
        if self.settings.github_enabled:
            github_client = GitHubClient(
                app_id=self.settings.github_app_id,
                private_key=self.settings.github_private_key,
                installation_id=self.settings.github_installation_id,
                api_url=self.settings.github_api_url,
            )
            logger.info("GitHub App configured: fixer can open pull requests")

        self.git_client = GitClient(
            repo_path=self.settings.git_repo_path,
            github_client=github_client,
        )

        # Initialize git monitor
        self.git_monitor = GitMonitor(
            repo_path=self.settings.git_repo_path,
            branches=self.settings.git_branch_list,
            poll_interval_seconds=self.settings.git_poll_interval_seconds,
        )

        # Initialize diff analyzer
        self.diff_analyzer = DiffAnalyzer(repo_path=self.settings.git_repo_path)

        # Initialize metrics store (the dashboard's only data source)
        self.metrics_store = MetricsStore(db_path=Path(self.settings.metrics_db_path))

        # Initialize orchestrator
        self.orchestrator = CRAOrchestrator(
            repo_path=self.settings.git_repo_path,
            llm_client=self.llm_client,
            jira_client=self.jira_client,
            git_client=self.git_client,
            suppression_store=self.suppression_store,
            metrics_store=self.metrics_store,
            jira_project_key=self.settings.jira_project_key,
            jira_issue_type=self.settings.jira_issue_type,
            jira_labels=self.settings.jira_label_list,
            jira_component=self.settings.jira_component,
            fixer_branch_prefix=self.settings.fixer_branch_prefix,
            scanner_config=ScannerConfig.from_settings(self.settings),
        )

        self._running = False

        logger.info("CRA-AGENT initialized successfully")

    def _get_llm_api_key(self) -> str:
        """Get the appropriate API key based on LLM provider."""
        if self.settings.llm_provider == "openai":
            return self.settings.openai_api_key
        elif self.settings.llm_provider == "anthropic":
            return self.settings.anthropic_api_key
        return ""

    async def process_commit(self, branch: str, commit_info: dict) -> None:
        """Process a single commit through the agent workflow.

        Args:
            branch: Branch name.
            commit_info: Commit information dict.
        """
        commit_hash = commit_info.get("hash", "")
        logger.info("Processing commit", branch=branch, commit=commit_hash[:7])

        try:
            # Analyze commit to get file changes
            file_changes = self.diff_analyzer.analyze_commit(commit_hash)

            if not file_changes:
                logger.info("No file changes in commit", commit=commit_hash[:7])
                return

            # Serialize file changes for orchestrator
            changed_files = [fc.model_dump() for fc in file_changes]

            # Run the orchestrator workflow
            result = await self.orchestrator.run(
                commit_info=commit_info,
                changed_files=changed_files,
            )

            # Log results
            findings_count = len(result.get("triaged_findings", []))
            tickets_count = len(result.get("jira_tickets", []))

            logger.info(
                "Commit processed",
                commit=commit_hash[:7],
                findings=findings_count,
                tickets=tickets_count,
            )

        except Exception as e:
            logger.error("Failed to process commit", commit=commit_hash[:7], error=str(e))

    async def run_polling_loop(self) -> None:
        """Run the git polling loop and process commits."""
        self._running = True
        logger.info("Starting git polling loop")

        async for branch, commit_info in self.git_monitor.poll_loop():
            if not self._running:
                break

            await self.process_commit(branch, commit_info.model_dump())

    async def run_webhook_server(self) -> None:
        """Run the webhook server."""
        import uvicorn

        from src.webhook.server import build_app

        app = build_app(self.settings)

        config = uvicorn.Config(
            app,
            host=self.settings.webhook_host,
            port=self.settings.webhook_port,
            log_level=self.settings.log_level.lower(),
        )

        server = uvicorn.Server(config)
        await server.serve()

    async def run(self) -> None:
        """Run the CRA agent (polling + webhook server)."""
        logger.info("Starting CRA-AGENT")

        # Setup signal handlers for graceful shutdown
        loop = asyncio.get_event_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, self._handle_shutdown)

        # Run polling loop and webhook server concurrently
        tasks = [
            asyncio.create_task(self.run_polling_loop()),
            asyncio.create_task(self.run_webhook_server()),
        ]

        try:
            await asyncio.gather(*tasks)
        except asyncio.CancelledError:
            logger.info("Tasks cancelled")
        finally:
            await self.shutdown()

    def _handle_shutdown(self) -> None:
        """Handle shutdown signal."""
        logger.info("Shutdown signal received")
        self._running = False
        self.git_monitor.stop()

    async def shutdown(self) -> None:
        """Gracefully shutdown the agent."""
        logger.info("Shutting down CRA-AGENT")

        self._running = False
        self.git_monitor.stop()

        # The orchestrator owns Jira, LLM, GitHub, and the selected finding sink.
        await self.orchestrator.close()

        logger.info("CRA-AGENT shutdown complete")


class GitHubPollingAgent:
    """GitHub API polling agent - no webhooks needed.

    This agent polls GitHub API for new commits in configured repositories.
    No incoming connections or ngrok required - everything stays local.
    """

    def __init__(self) -> None:
        """Initialize the GitHub polling agent."""
        self.settings = get_settings()

        # Setup logging
        setup_logging(
            level=self.settings.log_level,
            json_output=self.settings.app_env == "production",
        )

        logger.info("Initializing GitHub Polling Agent", env=self.settings.app_env)

        # Check if GitHub is configured
        if not self.settings.github_enabled:
            logger.error(
                "GitHub not configured. Please set GITHUB_APP_ID and GITHUB_PRIVATE_KEY_PATH in your .env file."
            )
            sys.exit(1)

        # Initialize suppression store
        self.suppression_store = SuppressionStore(db_path=self.settings.suppression_db_path)

        # Initialize LLM client
        self.llm_client = LLMClient(
            provider=self.settings.llm_provider,
            model=self.settings.llm_model,
            api_key=self._get_llm_api_key(),
            base_url=self.settings.openai_base_url if self.settings.llm_provider == "openai" else None,
            temperature=self.settings.llm_temperature,
            max_tokens=self.settings.llm_max_tokens,
            session_id=self.settings.llm_session_id,
        )

        # Initialize Jira client
        self.jira_client = JiraClient(
            base_url=self.settings.jira_base_url,
            email=self.settings.jira_email,
            api_token=self.settings.jira_api_token,
        )

        # Initialize GitHub client
        self.github_client = GitHubClient(
            app_id=self.settings.github_app_id,
            private_key=self.settings.github_private_key,
            installation_id=self.settings.github_installation_id,
            api_url=self.settings.github_api_url,
        )

        # Initialize GitHub poller
        self.github_poller = GitHubPoller(
            github_client=self.github_client,
            repos_config_path=self.settings.github_repos_config,
            poll_interval_seconds=self.settings.git_poll_interval_seconds,
            scan_callback=self._handle_new_commit,
            cursor_db_path=self.settings.metrics_db_path,
        )

        self._running = False
        logger.info("GitHub Polling Agent initialized successfully")

    def _get_llm_api_key(self) -> str:
        """Get the appropriate API key based on LLM provider."""
        if self.settings.llm_provider == "openai":
            return self.settings.openai_api_key
        elif self.settings.llm_provider == "anthropic":
            return self.settings.anthropic_api_key
        return ""

    def _file_changes(self, files: list[dict[str, Any]]) -> list[FileChange]:
        """Convert GitHub's commit file list into FileChange objects."""
        change_types = {
            "added": ChangeType.ADDED,
            "modified": ChangeType.MODIFIED,
            "removed": ChangeType.DELETED,
        }
        return [
            FileChange(
                file_path=f.get("filename", ""),
                change_type=change_types.get(f.get("status", "modified"), ChangeType.MODIFIED),
                file_extension=Path(f.get("filename", "")).suffix,
            )
            for f in files
        ]

    def _nothing_to_scan(
        self,
        file_changes: list[FileChange],
        scanner_config: ScannerConfig,
        repo_config: dict[str, Any],
    ) -> tuple[str, list[str]]:
        """Decide whether this commit has anything for the scanners to look at.

        Returns why there is nothing to check (empty when there is something),
        along with the configuration failures that would make a result
        untrustworthy. Both are needed before the pipeline runs, because they
        decide what the commit status says and the pipeline itself cannot tell
        "found nothing" from "did not run".

        A scanner that raises is caught inside `ScannerAgent` and returns no
        findings, which is indistinguishable from a clean file, so what can be
        checked from outside is checked here — a missing executable is the usual
        reason a scanner appears to "find nothing".

        Args:
            file_changes: The commit's changed files.
            scanner_config: Resolved scanner configuration.
            repo_config: The repository's entry from repos.yaml.

        Returns:
            Why nothing was scanned, and any configuration errors.
        """
        agent = ScannerAgent(
            repo_path=Path("."),
            suppression_store=self.suppression_store,
            enabled_scanners=scanner_config.enabled,
            severity_threshold=scanner_config.severity_threshold,
            tool_paths=scanner_config.tool_paths,
            semgrep_rulesets=scanner_config.semgrep_rulesets,
        )

        if not file_changes:
            return "no changed files to scan", []
        if not agent.scanners:
            configured = repo_config.get("scanners") or "none"
            return "", [f"no scanner enabled (configured: {configured})"]

        applicable = [s for s in agent.scanners if s.is_applicable(file_changes)]
        if not applicable:
            return "no scanner applies to the changed files", []

        errors = []
        for scanner in applicable:
            tool = scanner_config.tool_paths.get(scanner.name(), "")
            if tool and not shutil.which(tool):
                errors.append(f"{scanner.name()}: {tool} not found")
        return "", errors

    async def _handle_new_commit(
        self,
        owner: str,
        repo: str,
        branch: str,
        commit: dict,
        repo_config: dict,
    ) -> bool:
        """Handle a new commit detected by the poller.

        Runs the pipeline every other mode runs — scan, triage, Jira tickets,
        fixer — through `PipelineRunner`. This method used to stop after
        scanning: it reported a commit status and returned, so nothing found by
        GitHub polling was ever assessed, ticketed or fixed. That also left the
        dashboard's 补建工单 with nothing to do, because no finding was ever
        recorded in a state that needed a ticket.

        The pre-scan checks stay because they decide the commit status, which
        the pipeline does not: a commit with nothing to scan gets no status at
        all rather than a green check claiming a pass it never performed.

        Args:
            owner: Repository owner.
            repo: Repository name.
            branch: Branch name.
            commit: Commit data from GitHub API.
            repo_config: Repository configuration.
        """
        commit_sha = commit.get("sha", "")
        author = commit.get("commit", {}).get("author", {}).get("name", "")
        repo_name = f"{owner}/{repo}"
        scan_id = str(uuid.uuid4())
        scan_start = datetime.utcnow()

        logger.info(
            "New commit detected",
            repo=repo_name,
            branch=branch,
            commit=commit_sha[:7],
            author=author,
        )

        metrics_store = MetricsStore(db_path=Path(self.settings.metrics_db_path))

        try:
            repos_dir = Path("./repos")
            repos_dir.mkdir(exist_ok=True)

            repo_path = self.github_client.clone_repo(
                owner=owner,
                repo=repo,
                target_dir=repos_dir,
                branch=branch,
            )

            files = await self.github_client.get_commit_diff(owner=owner, repo=repo, sha=commit_sha)
            file_changes = self._file_changes(files)

            # The repository's own scanner list wins over the global one, as it
            # does for a scan started from the panel.
            scanner_config = ScannerConfig.from_settings(self.settings).with_repository(
                MonitoredRepo.from_yaml(repo_config).scanners
            )

            skip_reason, config_errors = self._nothing_to_scan(file_changes, scanner_config, repo_config)

            # Nothing was checked, so nothing is reported on the commit. GitHub's
            # four commit states (error/failure/pending/success) all assert a
            # result, so omitting the status is the only way to say "not
            # checked". Reporting this as "error" marked every docs-only commit
            # with a red cross, and a badge that is red for no reason stops
            # being read — after which a real finding goes unnoticed too. The
            # reason is still recorded, so the dashboard can tell "found nothing"
            # apart from "did not run".
            if skip_reason:
                metrics_store.record_scan(
                    ScanMetrics(
                        scan_id=scan_id,
                        commit_hash=commit_sha,
                        branch=branch,
                        started_at=scan_start,
                        completed_at=datetime.utcnow(),
                        duration_seconds=(datetime.utcnow() - scan_start).total_seconds(),
                        files_scanned=len(file_changes),
                        findings_count=0,
                        scanners_used=[],
                        skip_reason=skip_reason,
                    )
                )
                logger.info("Nothing to scan", commit=commit_sha[:7], files=len(file_changes), reason=skip_reason)
                return True

            # Something is about to be checked, so the badge can show progress.
            await self.github_client.set_commit_status(
                owner=owner,
                repo=repo,
                sha=commit_sha,
                state="pending",
                description="CRA-AGENT scan in progress...",
                context="cra-agent/security",
            )

            outcome = await PipelineRunner(self.settings).run_commit_async(
                repo_path=repo_path,
                commit_hash=commit_sha,
                branch=branch,
                scanner_config=scanner_config,
            )

            # The pipeline records the scan and its findings itself, so nothing
            # is recorded here on the way out. This method only reports what the
            # run produced.
            fatal = config_errors or outcome.errors
            if fatal:
                state, description = "error", f"Scan failed: {fatal[0]}"
            elif outcome.findings == 0:
                state, description = "success", f"No issues found in {len(file_changes)} files"
            else:
                state = "failure"
                description = f"Found {outcome.findings} issues in {len(file_changes)} files"
                if outcome.tickets or outcome.fixes:
                    description += f", {outcome.tickets} tickets, {outcome.fixes} fixes"

            logger.info(
                "Commit processed",
                commit=commit_sha[:7],
                findings=outcome.findings,
                triaged=outcome.triaged,
                tickets=outcome.tickets,
                fixes=outcome.fixes,
                errors=len(outcome.errors),
            )

            await self.github_client.set_commit_status(
                owner=owner,
                repo=repo,
                sha=commit_sha,
                state=state,
                description=description[:140],
                context="cra-agent/security",
            )
            return not fatal

        except Exception as e:
            logger.error("Failed to process commit", commit=commit_sha[:7], error=str(e))

            metrics_store.record_scan(
                ScanMetrics(
                    scan_id=scan_id,
                    commit_hash=commit_sha,
                    branch=branch,
                    started_at=scan_start,
                    completed_at=datetime.utcnow(),
                    duration_seconds=(datetime.utcnow() - scan_start).total_seconds(),
                    files_scanned=0,
                    findings_count=0,
                    scanners_used=[],
                    errors=[str(e)],
                )
            )

            await self.github_client.set_commit_status(
                owner=owner,
                repo=repo,
                sha=commit_sha,
                state="error",
                description=f"Scan error: {str(e)[:100]}",
                context="cra-agent/security",
            )
            return False

    async def run(self) -> None:
        """Run the GitHub polling agent."""
        logger.info("Starting GitHub Polling Agent")
        logger.info("No webhooks or ngrok needed - everything stays local!")

        # Setup signal handlers
        loop = asyncio.get_event_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, self._handle_shutdown)

        self._running = True

        try:
            await self.github_poller.start()
        except asyncio.CancelledError:
            logger.info("Polling cancelled")
        finally:
            await self.shutdown()

    def _handle_shutdown(self) -> None:
        """Handle shutdown signal."""
        logger.info("Shutdown signal received")
        self._running = False
        self.github_poller.stop()

    async def shutdown(self) -> None:
        """Gracefully shutdown the agent."""
        logger.info("Shutting down GitHub Polling Agent")
        self._running = False
        self.github_poller.stop()
        await self.github_client.close()
        await self.jira_client.close()
        await self.llm_client.close()
        logger.info("Shutdown complete")


def run_once(commit: str, repo_path: Path, branch: str) -> int:
    """Run the whole pipeline against one commit and report what it produced.

    The pipeline could previously only be reached from the dashboard's 补建工单
    button, which runs it for commits already in the database and missing
    tickets — so there was no way to run it once, from the command line, over a
    commit of your choosing. That made the workflow hard to try and hard to
    debug: the interesting question is usually "what does this commit actually
    produce end to end".

    Args:
        commit: Commit hash, or any revision git resolves.
        repo_path: Local clone to read the commit from.
        branch: Branch name to record; detected when empty.

    Returns:
        Process exit code — 0 when the run completed, 1 when it errored.
    """
    setup_logging(level=get_settings().log_level, json_output=False)

    runner = PipelineRunner(get_settings())
    outcome = runner.run_commit(repo_path=repo_path, commit_hash=commit, branch=branch)

    if outcome.errors:
        print(f"\n✗ 流水线失败 —— 提交 {outcome.commit_hash[:7] or commit}")
        for error in outcome.errors:
            print(f"    · {error}")
        return 1

    if outcome.was_skipped:
        print(f"\n○ 未处理 —— 提交 {outcome.commit_hash[:7]}：{outcome.skip_reason}")
        return 0

    print(f"\n✓ 流水线完成 —— 提交 {outcome.commit_hash[:7]}")
    print(f"    发现问题    {outcome.findings}")
    print(f"    已评估      {outcome.triaged}")
    print(
        f"    已建工单    {outcome.tickets}" + (f"（失败 {outcome.tickets_failed}）" if outcome.tickets_failed else "")
    )
    fixes = f"{outcome.fixes}" + (f"（失败 {outcome.fixes_failed}）" if outcome.fixes_failed else "")
    print(f"    已开 PR     {fixes}")
    if outcome.findings == 0:
        print("\n    这个提交没有发现问题。")
    return 0


def main() -> None:
    """Main entry point with mode selection."""
    parser = argparse.ArgumentParser(description="CRA-AGENT - Cyber Resilience Act Compliance Agent")
    parser.add_argument(
        "--mode",
        choices=["local", "github", "webhook"],
        default="local",
        help="Run mode: local (git repos), github (API polling), webhook (server)",
    )
    parser.add_argument(
        "--once",
        metavar="COMMIT",
        help="Run the full pipeline against one commit and exit, instead of starting a mode",
    )
    parser.add_argument(
        "--repo",
        metavar="PATH",
        help="Local clone to read --once's commit from (default: GIT_REPO_PATH)",
    )
    parser.add_argument(
        "--branch",
        metavar="NAME",
        default="",
        help="Branch name to record for --once (default: the clone's checked-out branch)",
    )
    args = parser.parse_args()

    if args.once:
        settings = get_settings()
        sys.exit(run_once(args.once, Path(args.repo or settings.git_repo_path), args.branch))

    if args.mode == "webhook":
        import uvicorn

        from src.webhook.server import build_app

        settings = get_settings()
        uvicorn.run(build_app(settings), host=settings.webhook_host, port=settings.webhook_port)
        return

    if args.mode == "github":
        # GitHub API polling mode - no webhooks needed
        agent = GitHubPollingAgent()
    else:
        # Local git monitoring mode
        agent = CRAAgent()

    try:
        asyncio.run(agent.run())
    except KeyboardInterrupt:
        logger.info("Interrupted by user")
        sys.exit(0)


if __name__ == "__main__":
    main()
