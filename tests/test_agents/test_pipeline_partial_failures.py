"""The pipeline distinguishes completed scans from failed ticket operations."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from config.settings import Settings
from src.services.pipeline import PipelineRunner


class FailedTicketOrchestrator:
    async def run(self, **_kwargs: Any) -> dict[str, Any]:
        return {
            "raw_findings": [{}],
            "triaged_findings": [{}],
            "jira_tickets": [{"key": "FAILED"}],
            "actions": [],
            "errors": [],
        }


@pytest.mark.asyncio
async def test_jira_failure_is_reported_without_retrying_the_whole_pipeline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(PipelineRunner, "_build", lambda *_args, **_kwargs: FailedTicketOrchestrator())
    runner = PipelineRunner(Settings(_env_file=None))

    outcome = await runner.run_changes_async(
        tmp_path,
        {"hash": "a" * 40},
        [],
        close_after_run=False,
        snapshot=False,
    )

    assert outcome.tickets_failed == 1
    assert outcome.errors == []
