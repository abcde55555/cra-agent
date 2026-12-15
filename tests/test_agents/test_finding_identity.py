"""Regression coverage for finding identity and Jira batch deduplication."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest

from src.agents.jira_agent import JiraAgent
from src.agents.scanner_agent import ScannerAgent
from src.core.finding_identity import finding_fingerprint
from src.core.models import (
    Exploitability,
    FileChange,
    Finding,
    RecommendedAction,
    Severity,
    TriagedFinding,
    TriageResult,
)
from src.scanners.secrets_scanner import SecretsScanner


class StaticScanner:
    """Return deterministic same-line findings without invoking a CLI tool."""

    def __init__(self, findings: list[Finding]) -> None:
        self.findings = findings
        self.last_error = None

    def name(self) -> str:
        return "secrets"

    async def run(self, _files: list[Any]) -> list[Finding]:
        return [finding.model_copy(deep=True) for finding in self.findings]


def _finding(*, finding_id: str, start_column: int) -> Finding:
    return Finding(
        id=finding_id,
        scanner="secrets",
        vuln_id="generic-secret",
        title="Hardcoded secret",
        description="Secret detected",
        severity=Severity.HIGH,
        file_path="config.json",
        line_start=1,
        line_end=1,
        code_snippet='{"token":"[REDACTED]"}',
        metadata={"rule_id": "generic-secret", "start_column": start_column, "end_column": start_column + 8},
        commit_hash="placeholder",
    )


@pytest.mark.asyncio
async def test_scanner_assigns_distinct_stable_ids_to_same_line_occurrences(tmp_path: Path) -> None:
    agent = ScannerAgent(
        repo_path=tmp_path,
        suppression_store=None,  # type: ignore[arg-type]
        enabled_scanners=[],
        apply_suppressions=False,
    )
    agent.scanners = [
        StaticScanner([_finding(finding_id="same", start_column=4), _finding(finding_id="same", start_column=32)])
    ]

    first_scan = await agent.scan_commit({"hash": "a" * 40}, [])
    second_scan = await agent.scan_commit({"hash": "a" * 40}, [])

    assert len({finding.id for finding in first_scan}) == 2
    assert [finding.id for finding in first_scan] == [finding.id for finding in second_scan]
    assert all("[REDACTED]" not in finding.id for finding in first_scan)


def test_gitleaks_occurrence_columns_distinguish_ids_without_persisting_secrets(tmp_path: Path) -> None:
    file_path = tmp_path / "config.json"
    file_path.write_text("{}")
    scanner = SecretsScanner(tmp_path)
    findings = scanner._parse_gitleaks_output(
        [
            {
                "RuleID": "generic-secret",
                "Description": "Generic Secret",
                "File": str(file_path),
                "StartLine": 1,
                "EndLine": 1,
                "StartColumn": 4,
                "EndColumn": 20,
                "Secret": "test-secret-alpha",
                "Match": '"alpha":"test-secret-alpha"',
            },
            {
                "RuleID": "generic-secret",
                "Description": "Generic Secret",
                "File": str(file_path),
                "StartLine": 1,
                "EndLine": 1,
                "StartColumn": 30,
                "EndColumn": 46,
                "Secret": "test-secret-beta",
                "Match": '"beta":"test-secret-beta"',
            },
        ],
        [FileChange(file_path="config.json", change_type="modified")],
    )

    assert len({finding.id for finding in findings}) == 2
    serialized = " ".join(finding.model_dump_json() for finding in findings)
    assert "test-secret-alpha" not in serialized
    assert "test-secret-beta" not in serialized


def _triaged_finding(finding_id: str) -> TriagedFinding:
    return TriagedFinding(
        id=finding_id,
        scanner="secrets",
        vuln_id="generic-secret",
        title="Hardcoded secret",
        description="Secret detected",
        severity=Severity.HIGH,
        file_path="config.json",
        line_start=1,
        line_end=1,
        code_snippet='{"token":"[REDACTED]"}',
        metadata={"repository": "org/repo", "rule_id": "generic-secret"},
        commit_hash="a" * 40,
        triage=TriageResult(
            severity=Severity.HIGH,
            exploitability=Exploitability.LIKELY,
            recommended_action=RecommendedAction.FIX_SOON,
            reasoning="Test triage",
        ),
    )


@pytest.mark.asyncio
async def test_jira_batch_creates_one_ticket_per_fingerprint(mock_jira_client: Any) -> None:
    mock_jira_client.base_url = "https://jira.example.com"
    mock_jira_client.search_issues = AsyncMock(return_value=[])
    mock_jira_client.create_issue = AsyncMock(
        return_value={
            "key": "CRA-123",
            "url": "https://jira.example.com/browse/CRA-123",
            "status": "Open",
        }
    )
    agent = JiraAgent(mock_jira_client)

    tickets = await agent.create_tickets([_triaged_finding("finding-1"), _triaged_finding("finding-2")])

    mock_jira_client.create_issue.assert_awaited_once()
    mock_jira_client.search_issues.assert_awaited_once()
    assert [ticket.key for ticket in tickets] == ["CRA-123", "CRA-123"]
    assert [ticket.finding_id for ticket in tickets] == ["finding-1", "finding-2"]


def test_dependency_fingerprint_distinguishes_packages() -> None:
    first = _triaged_finding("first").model_copy(update={"scanner": "dependency", "metadata": {"package": "alpha"}})
    second = _triaged_finding("second").model_copy(update={"scanner": "dependency", "metadata": {"package": "beta"}})

    assert finding_fingerprint(first) != finding_fingerprint(second)


@pytest.mark.asyncio
async def test_jira_batch_keeps_distinct_dependency_packages(mock_jira_client: Any) -> None:
    mock_jira_client.base_url = "https://jira.example.com"
    mock_jira_client.search_issues = AsyncMock(return_value=[])
    mock_jira_client.create_issue = AsyncMock(
        side_effect=[
            {"key": "CRA-123", "url": "https://jira.example.com/browse/CRA-123", "status": "Open"},
            {"key": "CRA-124", "url": "https://jira.example.com/browse/CRA-124", "status": "Open"},
        ]
    )
    first = _triaged_finding("finding-1").model_copy(update={"scanner": "dependency", "metadata": {"package": "alpha"}})
    second = _triaged_finding("finding-2").model_copy(update={"scanner": "dependency", "metadata": {"package": "beta"}})

    tickets = await JiraAgent(mock_jira_client).create_tickets([first, second])

    assert mock_jira_client.create_issue.await_count == 2
    assert [ticket.key for ticket in tickets] == ["CRA-123", "CRA-124"]
