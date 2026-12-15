"""Exercise the default app wiring, event statuses and isolated Git checkout."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from git import Repo

from config.settings import Settings
from src.agents.orchestrator import CRAOrchestrator
from src.core.models import CommitInfo, FileChange
from src.core.watchlist import MonitoredRepo, Watchlist
from src.integrations.github_client import GitHubClient
from src.services.github_webhook_scan import GitHubWebhookScanner
from src.services.pipeline import PipelineOutcome, PipelineRunner
from src.webhook.github_handler import GitHubWebhookHandler


@pytest.fixture
def github() -> MagicMock:
    client = MagicMock(spec=GitHubClient)
    client.get_commit = AsyncMock(return_value={"commit": {"author": {"name": "author"}, "message": "change"}})
    client.get_commit_files = AsyncMock(return_value=[{"filename": "app.py", "status": "added"}])
    client.get_pull_request = AsyncMock(return_value={"head": {"sha": "a" * 40}})
    client.get_pull_request_files = AsyncMock(
        return_value=[
            {"filename": "earlier.py", "status": "modified"},
            {"filename": "app.py", "status": "added"},
        ]
    )
    client.get_repo = AsyncMock()
    client._get_installation_token = AsyncMock(return_value="test-token")
    client.set_commit_status = AsyncMock()
    client.create_issue_comment = AsyncMock()
    client.verify_webhook_signature.side_effect = lambda body, signature, secret: GitHubClient.verify_webhook_signature(
        client, body, signature, secret
    )
    return client


def push(sha: str = "a" * 40) -> dict[str, Any]:
    """A push without file arrays, as delivered by GitHub Apps."""
    return {
        "ref": "refs/heads/main",
        "after": sha,
        "repository": {"owner": {"login": "org"}, "name": "repo", "full_name": "org/repo"},
        "commits": [{"id": sha}],
    }


def pull_request(action: str = "opened") -> dict[str, Any]:
    """A PR from a fork whose branch does not exist in the base repository."""
    return {
        "action": action,
        "repository": push()["repository"],
        "pull_request": {
            "number": 7,
            "title": "change",
            "head": {"sha": "a" * 40, "ref": "fork-feature", "repo": {"full_name": "fork/repo"}},
        },
    }


@pytest.mark.parametrize("count,state", [(0, "success"), (2, "failure")])
async def test_push_scans_without_payload_file_arrays(github: MagicMock, count: int, state: str) -> None:
    callback = AsyncMock(return_value={"findings_count": count})
    handler = GitHubWebhookHandler(github, scan_callback=callback)
    result = await handler.handle_event("push", push())
    assert result["commits_scanned"] == 1
    github.get_commit_files.assert_awaited_once_with("org", "repo", "a" * 40)
    args = callback.await_args.kwargs
    assert args["commit_info"].hash == "a" * 40
    assert args["file_changes"][0].change_type == "added"
    assert [c.kwargs["state"] for c in github.set_commit_status.await_args_list] == ["pending", state]


@pytest.mark.parametrize("action", ["opened", "synchronize", "reopened"])
async def test_pr_scans_entire_pr_and_passes_fork_ref(github: MagicMock, action: str) -> None:
    callback = AsyncMock(return_value={"findings_count": 2, "tickets": 2})
    handler = GitHubWebhookHandler(github, scan_callback=callback)
    result = await handler.handle_event("pull_request", pull_request(action))
    assert result["status"] == "scanned"
    github.get_commit_files.assert_not_awaited()
    args = callback.await_args.kwargs
    assert args["pull_request_number"] == 7
    assert args["commit_info"].branch == "fork-feature"
    assert [f.file_path for f in args["file_changes"]] == ["earlier.py", "app.py"]
    github.create_issue_comment.assert_awaited_once()


@pytest.mark.parametrize("failure", [RuntimeError("scan failed"), {"errors": ["scanner timed out"]}])
async def test_failed_pipeline_publishes_error(github: MagicMock, failure: Any) -> None:
    callback = AsyncMock()
    if isinstance(failure, Exception):
        callback.side_effect = failure
    else:
        callback.return_value = failure
    result = await GitHubWebhookHandler(github, scan_callback=callback).handle_event("push", push())
    assert result["commits_scanned"] == 0
    assert result["results"][0]["status"] == "error"
    assert [c.kwargs["state"] for c in github.set_commit_status.await_args_list] == ["pending", "error"]


async def test_pr_that_moves_during_file_pagination_is_not_scanned(github: MagicMock) -> None:
    github.get_pull_request.side_effect = [{"head": {"sha": "a" * 40}}, {"head": {"sha": "b" * 40}}]
    callback = AsyncMock()
    result = await GitHubWebhookHandler(github, scan_callback=callback).handle_event("pull_request", pull_request())
    assert result["reason"] == "superseded_pr_head"
    callback.assert_not_awaited()
    github.set_commit_status.assert_not_awaited()


@pytest.mark.parametrize(
    "event,payload",
    [
        ("push", {**push(), "deleted": True}),
        ("push", {**push(), "ref": "refs/tags/v1"}),
        ("pull_request", pull_request("closed")),
    ],
)
async def test_non_scan_events_do_not_leave_pending(github: MagicMock, event: str, payload: dict[str, Any]) -> None:
    callback = AsyncMock()
    await GitHubWebhookHandler(github, scan_callback=callback).handle_event(event, payload)
    callback.assert_not_awaited()
    github.set_commit_status.assert_not_awaited()


async def test_missing_callback_is_an_explicit_error(github: MagicMock) -> None:
    result = await GitHubWebhookHandler(github).handle_event("push", push())
    assert result["status"] == "error"
    github.set_commit_status.assert_not_awaited()


@pytest.mark.parametrize("event", ["push", "pull_request"])
async def test_default_build_app_runs_pipeline_after_acknowledging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, github: MagicMock, event: str
) -> None:
    from src.webhook.server import build_app

    monkeypatch.chdir(tmp_path)
    key = tmp_path / "app.pem"
    key.write_text("test key")
    settings = Settings(
        _env_file=None,
        github_app_id="123",
        github_private_key_path=key,
        github_installation_id="456",
        github_webhook_secret="test-secret",
        github_repos_config=tmp_path / "repos.yaml",
        metrics_db_path=tmp_path / "metrics.db",
        suppression_db_path=tmp_path / "suppressions.db",
        scanners_enabled="sast",
        semgrep_path=sys.executable,
    )
    Watchlist(settings.github_repos_config).save([MonitoredRepo(name="org/repo", scanners=["sast"])])
    source = tmp_path / "source"
    source.mkdir()
    repository = Repo.init(source, initial_branch="main")
    (source / "app.py").write_text("old content\n")
    (source / "earlier.py").write_text("earlier PR change\n")
    repository.index.add(["app.py", "earlier.py"])
    old_sha = repository.index.commit("old").hexsha
    (source / "app.py").write_text("new content\n")
    repository.index.add(["app.py"])
    repository.index.commit("new")
    if event == "pull_request":
        repository.git.update_ref("refs/pull/7/head", old_sha)
    github.get_repo.return_value = {"clone_url": str(source)}
    github.get_pull_request.return_value = {"head": {"sha": old_sha}}
    monkeypatch.setattr("src.integrations.github_client.GitHubClient", lambda **kwargs: github)
    messages: list[dict[str, Any]] = []
    workspaces: list[Path] = []
    app = build_app(settings)
    pipeline_started = asyncio.Event()

    async def run_pipeline(
        self: Any, path: Path, info: dict[str, Any], changes: Any, config: Any, **kwargs: Any
    ) -> Any:
        # The final response must already have been sent when scan work starts.
        assert any(m["type"] == "http.response.body" and not m.get("more_body") for m in messages)
        assert info["hash"] == old_sha
        assert Repo(path).head.commit.hexsha == old_sha
        assert (path / "app.py").read_text() == "old content\n"
        assert all((path / change.file_path).exists() for change in changes)
        assert kwargs["auto_fix_enabled"] == (event == "push")
        assert len(changes) == (1 if event == "push" else 2)
        workspaces.append(path)
        pipeline_started.set()
        return PipelineOutcome(commit_hash=old_sha, findings=1, tickets=1)

    monkeypatch.setattr(PipelineRunner, "run_changes_async", run_pipeline)
    payload = push(old_sha) if event == "push" else pull_request()
    if event == "pull_request":
        payload["pull_request"]["head"]["sha"] = old_sha
    body = json.dumps(payload).encode()
    signature = "sha256=" + hmac.new(b"test-secret", body, hashlib.sha256).hexdigest()
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/webhook/github",
        "raw_path": b"/webhook/github",
        "query_string": b"",
        "headers": [
            (b"content-type", b"application/json"),
            (b"x-github-event", event.encode()),
            (b"x-github-delivery", b"test-delivery"),
            (b"x-hub-signature-256", signature.encode()),
        ],
        "server": ("test", 80),
        "client": ("test", 1),
    }

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        messages.append(message)

    async with app.router.lifespan_context(app):
        await app(scope, receive, send)
        await asyncio.wait_for(pipeline_started.wait(), timeout=5)
    assert messages[0]["status"] == 202
    assert len(workspaces) == 1
    assert not workspaces[0].exists()
    assert github.set_commit_status.await_args.kwargs["state"] == "failure"
    assert "test-token" not in (source / ".git/config").read_text()


@pytest.mark.asyncio
async def test_partial_scan_job_is_completed_without_replaying_pipeline() -> None:
    from src.webhook.server import _run_job_worker

    completed = asyncio.Event()
    stop = asyncio.Event()

    class Queue:
        def __init__(self) -> None:
            self.pending = {"id": "job-1", "event_type": "push", "payload": {}, "attempts": 1}
            self.completed: list[tuple[str, dict[str, Any]]] = []
            self.failed: list[tuple[str, str]] = []

        def claim(self) -> dict[str, Any] | None:
            job, self.pending = self.pending, None
            return job

        def complete(self, job_id: str, result: dict[str, Any]) -> None:
            self.completed.append((job_id, result))
            completed.set()

        def fail(self, job_id: str, _attempts: int, error: str) -> None:
            self.failed.append((job_id, error))

        def heartbeat(self, _job_id: str) -> None:
            pass

    queue = Queue()
    handler = MagicMock()
    handler.handle_event = AsyncMock(return_value={"status": "partial", "tickets_failed": 1})
    worker = asyncio.create_task(_run_job_worker(queue, handler, stop))
    await asyncio.wait_for(completed.wait(), timeout=2)
    stop.set()
    await worker

    assert queue.failed == []
    assert queue.completed[0][1]["tickets_failed"] == 1
    handler.handle_event.assert_awaited_once()


@pytest.mark.asyncio
async def test_unmonitored_repository_is_not_cloned_or_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, github: MagicMock
) -> None:
    from src.services.github_webhook_scan import GitHubWebhookScanner

    monkeypatch.chdir(tmp_path)
    settings = Settings(
        _env_file=None,
        scanners_enabled="sast",
        github_repos_config=tmp_path / "repos.yaml",
    )
    result = await GitHubWebhookScanner(settings, github)(
        owner="org",
        repo="unlisted",
        commit_info=CommitInfo(
            hash="a" * 40,
            short_hash="a" * 7,
            branch="main",
            message="change",
            author="",
            author_email="",
            timestamp=datetime.now(UTC),
        ),
        file_changes=[],
    )

    assert result == {"skipped": True, "reason": "repository_not_monitored"}
    github.get_repo.assert_not_awaited()


def test_github_app_is_not_enabled_without_installation_id(tmp_path: Path) -> None:
    private_key = tmp_path / "app.pem"
    private_key.write_text("test key")
    settings = Settings(
        _env_file=None,
        github_app_id="123",
        github_private_key_path=private_key,
        github_installation_id="",
    )

    assert settings.github_enabled is False


async def test_signature_failure_does_not_start_scan(tmp_path: Path, github: MagicMock) -> None:
    from src.scanners.suppression_store import SuppressionStore
    from src.webhook.server import create_app

    callback = AsyncMock()
    app = create_app(
        MagicMock(),
        MagicMock(),
        MagicMock(),
        SuppressionStore(tmp_path / "s.db"),
        github_client=github,
        github_webhook_secret="test-secret",
        scan_callback=callback,
        github_background_scans=True,
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/webhook/github", json=push(), headers={"X-GitHub-Event": "push"})
    assert response.status_code == 401
    callback.assert_not_awaited()


@pytest.mark.parametrize("callback,secret", [(None, "test-secret"), (AsyncMock(), "")])
async def test_unconfigured_automatic_scan_is_rejected(
    tmp_path: Path, github: MagicMock, callback: Any, secret: str
) -> None:
    from src.scanners.suppression_store import SuppressionStore
    from src.webhook.server import create_app

    app = create_app(
        MagicMock(),
        MagicMock(),
        MagicMock(),
        SuppressionStore(tmp_path / "s.db"),
        github_client=github,
        github_webhook_secret=secret,
        scan_callback=callback,
        github_background_scans=True,
    )
    body = json.dumps(push()).encode()
    headers = {"X-GitHub-Event": "push"}
    if secret:
        headers["X-Hub-Signature-256"] = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/webhook/github", content=body, headers=headers)
    assert response.status_code == 503
    github.get_commit.assert_not_awaited()


def test_cli_webhook_mode_starts_only_the_webhook_server(monkeypatch: pytest.MonkeyPatch) -> None:
    from src import main

    settings = MagicMock(webhook_host="127.0.0.1", webhook_port=8080)
    app = MagicMock()
    run = MagicMock()
    agent = MagicMock(side_effect=AssertionError("Webhook mode must not construct a polling agent"))
    monkeypatch.setattr(sys, "argv", ["cra-agent", "--mode", "webhook"])
    monkeypatch.setattr(main, "get_settings", lambda: settings)
    monkeypatch.setattr(main, "CRAAgent", agent)
    monkeypatch.setattr("src.webhook.server.build_app", lambda value: app)
    monkeypatch.setattr("uvicorn.run", run)
    main.main()
    run.assert_called_once_with(app, host="127.0.0.1", port=8080)
    agent.assert_not_called()


async def test_file_lists_are_paginated() -> None:
    pages: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        pages.append(request.url.params["page"])
        batch = [{"filename": f"file-{i}.py"} for i in range(100 if len(pages) == 1 else 1)]
        return httpx.Response(200, json=batch)

    client = GitHubClient(app_id="1", private_key="unused", installation_id="1")
    client._get_installation_token = AsyncMock(return_value="test-token")
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond), base_url="https://api.github.com") as http:
        client._client = http
        files = await client.get_pull_request_files("org", "repo", 7)
    assert len(files) == 101
    assert pages == ["1", "2"]


async def test_long_running_client_uses_refreshed_token() -> None:
    client = GitHubClient(app_id="1", private_key="unused", installation_id="1")
    client._get_installation_token = AsyncMock(side_effect=["old-token", "new-token"])
    first = await client.client
    assert first.headers["Authorization"] == "Bearer old-token"
    second = await client.client
    assert second is first
    assert second.headers["Authorization"] == "Bearer new-token"
    await client.close()


def test_pr_policy_prevents_auto_fix(sample_triaged_finding: Any) -> None:
    workflow = object.__new__(CRAOrchestrator)
    workflow.auto_fix_enabled = False
    assert workflow._should_fix_condition({"triaged_findings": [sample_triaged_finding.model_dump()]}) == "end"


async def test_missing_scanner_tool_fails_before_pipeline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, github: MagicMock
) -> None:
    monkeypatch.chdir(tmp_path)
    settings = Settings(
        _env_file=None,
        scanners_enabled="sast",
        semgrep_path="missing-tool-123",
        suppression_db_path=tmp_path / "s.db",
        github_repos_config=tmp_path / "repos.yaml",
    )
    Watchlist(settings.github_repos_config).save([MonitoredRepo(name="org/repo", scanners=["sast"])])
    github.get_repo.return_value = {"clone_url": "https://github.com/org/repo.git"}
    monkeypatch.setattr(GitHubWebhookScanner, "_checkout", lambda *args: None)
    pipeline = AsyncMock()
    monkeypatch.setattr(PipelineRunner, "run_changes_async", pipeline)
    with pytest.raises(RuntimeError, match="not found"):
        await GitHubWebhookScanner(settings, github)(
            owner="org",
            repo="repo",
            commit_info=CommitInfo(
                hash="a" * 40,
                short_hash="a" * 7,
                branch="main",
                message="change",
                author="",
                author_email="",
                timestamp="2026-10-10T00:00:00Z",
            ),
            file_changes=[FileChange(file_path="app.py", change_type="added", file_extension=".py")],
        )
    pipeline.assert_not_awaited()
