"""GitHub webhook handler — processes GitHub push and PR events.

Handles:
- Push events: Triggers scan on new commits
- Pull request events: Scans PR changes
- Webhook signature verification
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from src.core.diff_analyzer import EXTENSION_TO_LANGUAGE
from src.core.models import ChangeType, CommitInfo, FileChange
from src.utils.logger import get_logger

if TYPE_CHECKING:
    from src.integrations.github_client import GitHubClient

logger = get_logger(__name__)


class GitHubWebhookHandler:
    """Handler for GitHub webhook events.

    Processes:
    - push events → trigger scan workflow
    - pull_request events → scan PR changes
    """

    def __init__(
        self,
        github_client: GitHubClient,
        webhook_secret: str = "",
        scan_callback: Any = None,
    ) -> None:
        """Initialize the GitHub webhook handler.

        Args:
            github_client: GitHub API client.
            webhook_secret: Webhook secret for signature verification.
            scan_callback: Async function accepting owner, repo, commit_info,
                file_changes and optional pull_request_number.
        """
        self.github_client = github_client
        self.webhook_secret = webhook_secret
        self.scan_callback = scan_callback

        logger.info("GitHub webhook handler initialized")

    def verify_signature(self, payload: bytes, signature: str) -> bool:
        """Verify GitHub webhook signature.

        Args:
            payload: Raw request body.
            signature: X-Hub-Signature-256 header.

        Returns:
            True if signature is valid.
        """
        if not self.webhook_secret:
            logger.warning("No webhook secret configured, skipping verification")
            return True

        return self.github_client.verify_webhook_signature(payload, signature, self.webhook_secret)

    async def handle_event(
        self,
        event_type: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Route webhook event to appropriate handler.

        Args:
            event_type: GitHub event type (X-GitHub-Event header).
            payload: Parsed webhook payload.

        Returns:
            Result dictionary.
        """
        logger.info("Processing GitHub webhook", event_type=event_type)

        handlers = {
            "push": self._handle_push,
            "pull_request": self._handle_pull_request,
            "ping": self._handle_ping,
            "installation": self._handle_installation,
        }

        handler = handlers.get(event_type)
        if handler:
            return await handler(payload)

        logger.debug("Ignoring unhandled event type", event_type=event_type)
        return {"status": "ignored", "reason": f"Unhandled event: {event_type}"}

    async def _handle_ping(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Handle ping event (webhook test).

        Args:
            payload: Webhook payload.

        Returns:
            Result dictionary.
        """
        zen = payload.get("zen", "")
        logger.info("GitHub ping received", zen=zen)
        return {"status": "ok", "zen": zen}

    async def _handle_installation(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Handle installation events (app installed/removed).

        Args:
            payload: Webhook payload.

        Returns:
            Result dictionary.
        """
        action = payload.get("action", "")
        installation = payload.get("installation", {})
        installation_id = installation.get("id", "")

        logger.info(
            "GitHub App installation event",
            action=action,
            installation_id=installation_id,
        )

        if action == "created":
            # App was installed on new repos
            repositories = payload.get("repositories", [])
            logger.info(
                "App installed on repositories",
                count=len(repositories),
                repos=[r.get("full_name") for r in repositories],
            )

        return {"status": "ok", "action": action}

    async def _scan(
        self,
        owner: str,
        repo: str,
        commit_info: CommitInfo,
        files: list[dict[str, Any]],
        pull_request_number: int | None = None,
    ) -> dict[str, Any]:
        """Invoke the scan callback and publish its result on the event SHA."""
        if self.scan_callback is None:
            return {"status": "error", "error": "GitHub scan callback is not configured"}

        sha = commit_info.hash
        try:
            await self.github_client.set_commit_status(
                owner=owner,
                repo=repo,
                sha=sha,
                state="pending",
                description="CRA-AGENT scan in progress...",
                context="cra-agent/security",
            )
            changes = [
                FileChange(
                    file_path=f["filename"],
                    change_type={
                        "added": ChangeType.ADDED,
                        "removed": ChangeType.DELETED,
                        "renamed": ChangeType.RENAMED,
                    }.get(f.get("status", "modified"), ChangeType.MODIFIED),
                    old_path=f.get("previous_filename"),
                    file_extension=Path(f["filename"]).suffix.lower(),
                    language=EXTENSION_TO_LANGUAGE.get(Path(f["filename"]).suffix.lower(), "unknown"),
                )
                for f in files
            ]
            result = await self.scan_callback(
                owner=owner,
                repo=repo,
                commit_info=commit_info.model_copy(update={"repository": f"{owner}/{repo}"}),
                file_changes=changes,
                pull_request_number=pull_request_number,
            )
            if result.get("errors"):
                raise RuntimeError("; ".join(result["errors"]))
            if result.get("skipped"):
                await self.github_client.set_commit_status(
                    owner=owner,
                    repo=repo,
                    sha=sha,
                    state="error",
                    description=f"Not scanned: {result.get('reason', 'skipped')}"[:140],
                    context="cra-agent/security",
                )
                return {"status": "skipped", "reason": result.get("reason", "skipped")}
            count = result["findings_count"]
            await self.github_client.set_commit_status(
                owner=owner,
                repo=repo,
                sha=sha,
                state="failure" if count else "success",
                description=f"Found {count} issues" if count else "No issues found",
                context="cra-agent/security",
            )
            if pull_request_number is not None and count:
                await self.github_client.create_issue_comment(
                    owner=owner,
                    repo=repo,
                    issue_number=pull_request_number,
                    body=f"## CRA-AGENT Security Scan Results\n\n"
                    f"Commit `{sha[:7]}`: found **{count}** potential issues.\n\n"
                    f"Created/reused {result.get('tickets', 0)} Jira tickets.",
                )
            return {"status": "scanned", "findings": count, **result}
        except Exception as error:
            return await self._scan_error(owner, repo, sha, error)

    async def _scan_error(self, owner: str, repo: str, sha: str, error: Exception) -> dict[str, Any]:
        """Clear pending after preparation or pipeline failures."""
        logger.error("GitHub scan failed", commit=sha[:7], error=str(error))
        try:
            await self.github_client.set_commit_status(
                owner=owner,
                repo=repo,
                sha=sha,
                state="error",
                description=f"Scan error: {str(error)}"[:140],
                context="cra-agent/security",
            )
        except Exception as status_error:
            logger.error("Cannot publish scan error", commit=sha[:7], error=str(status_error))
        return {"status": "error", "error": str(error)}

    async def _handle_push(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Scan pushed commits using authoritative GitHub file lists."""
        ref = payload.get("ref", "")
        if payload.get("deleted") or payload.get("after") == "0" * 40:
            return {"status": "skipped", "reason": "branch_deleted"}
        if not ref.startswith("refs/heads/"):
            return {"status": "ignored", "reason": "not_a_branch"}
        if self.scan_callback is None:
            return {"status": "error", "error": "GitHub scan callback is not configured"}
        branch = ref.removeprefix("refs/heads/")
        repository = payload["repository"]
        owner = repository["owner"]["login"]
        repo = repository["name"]
        commits = payload.get("commits") or []
        if not commits and payload.get("after"):
            commits = [{"id": payload["after"]}]
        results = []
        for pushed in commits:
            sha = pushed["id"]
            try:
                commit = await self.github_client.get_commit(owner, repo, sha)
                author = commit.get("commit", {}).get("author") or {}
                info = CommitInfo(
                    hash=sha,
                    short_hash=sha[:7],
                    branch=branch,
                    message=commit.get("commit", {}).get("message", ""),
                    author=author.get("name", ""),
                    author_email=author.get("email", ""),
                    timestamp=datetime.fromisoformat(author.get("date") or datetime.now(UTC).isoformat()),
                )
                files = await self.github_client.get_commit_files(owner, repo, sha)
                result = await self._scan(owner, repo, info, files)
            except Exception as error:
                result = await self._scan_error(owner, repo, sha, error)
            results.append({"commit": sha[:7], **result})
        return {
            "status": "processed",
            "repo": repository.get("full_name", f"{owner}/{repo}"),
            "branch": branch,
            "commits_scanned": sum(r["status"] == "scanned" for r in results),
            "results": results,
        }

    async def _handle_pull_request(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Scan all PR changes, including earlier commits and fork branches."""
        action = payload.get("action", "")
        if action not in ("opened", "synchronize", "reopened"):
            return {"status": "ignored", "reason": f"action_{action}"}
        if self.scan_callback is None:
            return {"status": "error", "error": "GitHub scan callback is not configured"}
        pr = payload["pull_request"]
        repository = payload["repository"]
        owner = repository["owner"]["login"]
        repo = repository["name"]
        sha = pr["head"]["sha"]
        number = pr["number"]
        try:
            current = await self.github_client.get_pull_request(owner, repo, number)
            if current["head"]["sha"] != sha:
                return {"status": "skipped", "reason": "superseded_pr_head", "pr_number": number}
            files = await self.github_client.get_pull_request_files(owner, repo, number)
            # Files belong to the current PR; detect movement during pagination
            # rather than stamp a newer diff with the older event SHA.
            current = await self.github_client.get_pull_request(owner, repo, number)
            if current["head"]["sha"] != sha:
                return {"status": "skipped", "reason": "superseded_pr_head", "pr_number": number}
            info = CommitInfo(
                hash=sha,
                short_hash=sha[:7],
                branch=pr["head"]["ref"],
                message=f"PR #{number}: {pr.get('title', '')}",
                author=pr.get("user", {}).get("login", ""),
                author_email="",
                timestamp=datetime.now(UTC),
            )
            result = await self._scan(owner, repo, info, files, number)
            return {"pr_number": number, **result}
        except Exception as error:
            return await self._scan_error(owner, repo, sha, error)
