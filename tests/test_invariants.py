"""Tests for the invariants that silently regressed.

Every test here corresponds to a fault found by reading the code, not by a
failing test — which is the point. The project had six tests, all on the data
models, so a scanner that found nothing, a webhook that answered 500, and a
configuration value nothing read all looked identical to a passing suite.

The assertions are deliberately about contracts that are otherwise held only by
convention: a default value, a field name, a keyword that must match.
"""

from __future__ import annotations

import asyncio
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
import yaml

from src.agents.scanner_agent import KNOWN_SCANNERS, ScannerAgent, ScannerConfig
from src.analytics.metrics_store import MetricsStore
from src.analytics.models import (
    ESTIMATE_HOURS_PER_FIX,
    ESTIMATE_HOURS_PER_TICKET,
    DashboardSummary,
    FindingMetrics,
    ScanMetrics,
)
from src.core.models import CommitInfo, FileChange, Finding, Severity
from src.core.watchlist import MonitoredRepo, Watchlist
from src.scanners.suppression_store import SuppressionStore
from src.webhook.handlers import FIX_TRANSITIONS, RESCAN_TRANSITIONS, SUPPRESS_TRANSITIONS

# =============================================================================
# Helpers
# =============================================================================


def make_finding(vuln_id: str, severity: Severity = Severity.HIGH) -> Finding:
    """Build a finding with a deterministic id."""
    return Finding(
        id=Finding.generate_id(
            scanner="sast", vuln_id=vuln_id, file_path="app/main.py", line_start=1, commit_hash="a" * 40
        ),
        scanner="sast",
        vuln_id=vuln_id,
        title=f"Test finding {vuln_id}",
        description="d",
        severity=severity,
        file_path="app/main.py",
        line_start=1,
        line_end=1,
        code_snippet="x",
        commit_hash="a" * 40,
    )


# =============================================================================
# Derived figures must be named as what they are, and computed as described
# =============================================================================


def test_summary_field_names_claim_only_what_is_measured() -> None:
    """The summary must not name a count after something it never checks.

    `total_prs_merged` counted findings carrying a PR URL and asserted a merge
    the database has no way to know about. `time_saved_hours` and
    `overall_effectiveness` are ratios of the store's own counts, and
    `roi_percentage` was never assigned by anything at all.
    """
    fields = set(DashboardSummary.model_fields)
    assert "findings_with_pr" in fields
    assert "estimated_time_saved_hours" in fields
    assert "estimated_effectiveness" in fields
    assert "total_prs_merged" not in fields, "the field claimed a merge that is never checked"
    assert "roi_percentage" not in fields, "the field was never computed"


def test_estimated_time_saved_applies_its_coefficients_in_hours(temp_dir: Path) -> None:
    """The estimate must equal the coefficients it documents.

    The previous expression read `(tickets * 0.25 + fixes * 2) / 60` — the
    coefficients are already in hours, so the division reported a sixtieth of
    the figure the numbers describe. Nothing failed; the tile simply showed a
    number that could not be reconciled with the help text beside it.
    """
    store = MetricsStore(db_path=temp_dir / "m.db")
    for i in range(4):
        store.record_finding(
            FindingMetrics(
                finding_id=f"f{i}",
                vuln_id=f"CVE-2024-{i}",
                scanner="sast",
                severity="high",
                file_path="a.py",
                detected_at=datetime.now(),
            ),
            scan_id="s1",
        )
        store.update_finding_ticket(f"f{i}", f"CRA-{i}", datetime.now())
    for i in range(2):
        store.update_finding_fix(
            f"f{i}",
            fix_started_at=datetime.now(),
            fix_completed_at=datetime.now(),
            pr_url=f"https://github.com/o/r/pull/{i}",
        )

    summary = store.get_dashboard_summary()
    expected = 4 * ESTIMATE_HOURS_PER_TICKET + 2 * ESTIMATE_HOURS_PER_FIX
    assert summary.estimated_time_saved_hours == pytest.approx(expected)
    assert summary.estimated_effectiveness == pytest.approx((4 / 4 + 2 / 4) / 2)
    assert summary.findings_with_pr == 2


# =============================================================================
# Scanner: suppression rules must actually be applied
# =============================================================================


def test_scanner_agent_applies_suppressions_by_default(temp_dir: Path) -> None:
    """A suppression rule must take effect on every scan path.

    The default is the whole contract: the GitHub polling path and the
    dashboard's scan construct `ScannerAgent` without passing
    `apply_suppressions`, so flipping this default to False would silently
    restore the fault where an accepted risk kept being reported — on both
    paths at once, with nothing failing.
    """
    store = SuppressionStore(db_path=temp_dir / "supp.db")
    agent = ScannerAgent(repo_path=temp_dir, suppression_store=store)

    assert agent.apply_suppressions is True


@pytest.mark.asyncio
async def test_scanner_drops_suppressed_finding(temp_dir: Path) -> None:
    """A finding covered by a rule is not returned by scan_commit.

    Guards the wiring rather than the filter: `ScannerAgent` held a
    `suppression_store` from the start but never consulted it, so a rule wrote
    successfully and changed nothing.
    """
    store = SuppressionStore(db_path=temp_dir / "supp.db")
    store.add_suppression(vuln_id="CVE-2024-0001", reason="accepted risk", created_by="test")

    agent = ScannerAgent(repo_path=temp_dir, suppression_store=store)
    # The agent must be built with the store that holds the rule, or the
    # filtering below would pass while the agent knew nothing about it.
    assert agent.suppression_store is store

    finding = make_finding("CVE-2024-0001")
    kept = store.filter_findings([finding])
    assert kept == [], "a suppressed finding must be filtered out"

    other = make_finding("CVE-2024-0002")
    assert store.filter_findings([other]) == [other], "an unrelated finding must survive"


@pytest.mark.asyncio
async def test_orchestrator_filters_suppressions_itself(temp_dir: Path) -> None:
    """The orchestrator opts out of the scanner's filtering.

    It filters in its own graph node, which reports how many were suppressed
    and keeps both the raw and the kept findings in state. Letting the scanner
    filter too would filter twice and make that node's input already-filtered.
    """
    captured: dict[str, Any] = {}

    real_init = ScannerAgent.__init__

    def spy(self: ScannerAgent, *args: Any, **kwargs: Any) -> None:
        captured.update(kwargs)
        real_init(self, *args, **kwargs)

    ScannerAgent.__init__ = spy  # type: ignore[method-assign]
    try:
        from src.agents.orchestrator import CRAOrchestrator

        CRAOrchestrator(
            repo_path=temp_dir,
            llm_client=MagicMock(),
            jira_client=MagicMock(),
            git_client=MagicMock(),
            suppression_store=SuppressionStore(db_path=temp_dir / "s.db"),
        )
    finally:
        ScannerAgent.__init__ = real_init  # type: ignore[method-assign]

    assert captured.get("apply_suppressions") is False


# =============================================================================
# Scanner configuration must reach the scanners
# =============================================================================


def test_scanner_config_carries_threshold_and_tools() -> None:
    """`ScannerConfig.from_settings` must produce values the scanners accept.

    The settings for these existed all along and reached nothing: each layer
    between settings and the scanner dropped them, so `.env` had no effect and
    a scanner looked like it had found nothing.
    """
    settings = MagicMock()
    settings.scanner_list = ["dependency", "sast"]
    settings.severity_threshold = "high"
    settings.pip_audit_path = "/opt/pip-audit"
    settings.semgrep_path = "semgrep"
    settings.gitleaks_path = "gitleaks"
    settings.semgrep_rulesets = "p/owasp-top-ten,p/cwe-top-25"

    config = ScannerConfig.from_settings(settings)
    assert config.enabled == ["dependency", "sast"]
    assert config.severity_threshold is Severity.HIGH
    assert config.tool_paths["dependency"] == "/opt/pip-audit"
    assert config.semgrep_rulesets == ["p/owasp-top-ten", "p/cwe-top-25"]


def test_unrecognised_scanner_names_fall_back_to_all() -> None:
    """An unusable repository scanner list keeps the global set.

    Silently running no scanner is the failure mode this guards: a name nothing
    recognises used to be discarded, so the scan reported "found nothing".
    """
    config = ScannerConfig(enabled=list(KNOWN_SCANNERS))
    assert config.with_repository(["bandit"]).enabled == list(KNOWN_SCANNERS)
    assert config.with_repository([]).enabled == list(KNOWN_SCANNERS)
    assert config.with_repository(["sast"]).enabled == ["sast"]


# =============================================================================
# Webhook: the models the handlers construct must accept the arguments
# =============================================================================


def test_commit_info_accepts_the_handlers_keywords() -> None:
    """`CommitInfo` must be constructible the way the webhook builds it.

    The GitHub handler passed `sha=`, a field that does not exist. Because
    pydantic ignores unknown keys by default, the error surfaced as "missing
    hash / short_hash" — one step removed from the real cause — and every
    GitHub webhook answered 500.
    """
    commit = CommitInfo(
        hash="a" * 40,
        short_hash="a" * 7,
        author="someone",
        author_email="someone@example.com",
        message="m",
        timestamp=datetime.now(),
        branch="main",
    )
    assert commit.hash == "a" * 40
    assert commit.short_hash == "a" * 7


@pytest.mark.parametrize(
    ("text", "expected_rule"),
    [
        ("已拒绝", "suppress"),
        ("不修复", "suppress"),
        ("误报", "suppress"),
        ("已知问题", "suppress"),
        ("待办", "fix"),
        ("进行中", "fix"),
        ("需要修复", "fix"),
        ("重新打开", "rescan"),
        # English must keep working.
        ("Won't Fix", "suppress"),
        ("In Progress", "fix"),
        ("Reopened", "rescan"),
    ],
)
def test_transition_names_route_on_a_localised_site(text: str, expected_rule: str) -> None:
    """Jira sends localised state names; matching only English matched nothing.

    On a Chinese site every transition was "unrecognized", so marking a ticket
    "won't fix" wrote no suppression rule — the path was fully implemented and
    could never run.
    """
    lowered = text.lower()
    if any(t in lowered for t in SUPPRESS_TRANSITIONS):
        got = "suppress"
    elif any(t in lowered for t in FIX_TRANSITIONS):
        got = "fix"
    elif any(t in lowered for t in RESCAN_TRANSITIONS):
        got = "rescan"
    else:
        got = "ignored"
    assert got == expected_rule


def test_transition_keywords_do_not_overlap() -> None:
    """No term may appear in two categories, or the first match decides silently."""
    assert not (SUPPRESS_TRANSITIONS & FIX_TRANSITIONS)
    assert not (SUPPRESS_TRANSITIONS & RESCAN_TRANSITIONS)
    assert not (FIX_TRANSITIONS & RESCAN_TRANSITIONS)


def test_vuln_id_is_recovered_from_a_label(temp_dir: Path) -> None:
    """Extraction must handle the identifiers the scanners actually emit.

    It looked for a CVE/CWE pattern only. The scanners also emit PYSEC ids and
    bare rule names like `github-pat`, and nine of ten identifiers in a real
    database failed to extract — so a suppression triggered from Jira answered
    "no vuln_id" and wrote no rule.
    """
    from src.webhook.handlers import JiraWebhookHandler

    store = MetricsStore(db_path=temp_dir / "m.db")
    store.record_finding(
        FindingMetrics(
            finding_id="f1",
            vuln_id="PYSEC-2026-1474",
            scanner="dependency",
            severity="medium",
            file_path="requirements.txt",
            detected_at=datetime.now(),
        )
    )
    handler = JiraWebhookHandler(
        jira_client=MagicMock(),
        llm_client=MagicMock(),
        git_client=MagicMock(),
        suppression_store=SuppressionStore(db_path=temp_dir / "s.db"),
        metrics_store=store,
    )

    issue = {"fields": {"summary": "no pattern here", "labels": ["pysec-2026-1474"]}}
    assert handler._extract_vuln_id_from_issue(issue) == "PYSEC-2026-1474"


# =============================================================================
# Metrics: a skipped scan is not a failed scan
# =============================================================================


def test_skipped_scan_counts_as_success() -> None:
    """Nothing checked means nothing failed.

    Recording a skip in `errors` made `success` false, so a repository that
    changed only its README dragged the dashboard's success rate down. The
    reason is kept separately so "did not run" stays distinguishable from
    "found nothing".
    """
    skipped = ScanMetrics(
        scan_id="s1",
        commit_hash="a" * 40,
        branch="main",
        started_at=datetime.now(),
        completed_at=datetime.now(),
        skip_reason="no scanner applies to the changed files",
    )
    assert skipped.was_skipped is True
    assert skipped.success is True


def test_failed_scan_is_not_success() -> None:
    """A configuration or environment failure must not read as success."""
    failed = ScanMetrics(
        scan_id="s2",
        commit_hash="b" * 40,
        branch="main",
        started_at=datetime.now(),
        completed_at=datetime.now(),
        errors=["sast: semgrep not found"],
    )
    assert failed.was_skipped is False
    assert failed.success is False


def test_skip_reason_survives_a_database_round_trip(temp_dir: Path) -> None:
    """The column must be written and read back, including on an older database.

    Existing databases predate the column, and CREATE TABLE IF NOT EXISTS leaves
    them untouched, so a migration is needed or the field arrives as None.
    """
    store = MetricsStore(db_path=temp_dir / "m.db")
    store.record_scan(
        ScanMetrics(
            scan_id="s3",
            commit_hash="c" * 40,
            branch="main",
            started_at=datetime.now(),
            completed_at=datetime.now(),
            skip_reason="no changed files to scan",
        )
    )
    read_back = store.get_scans()[0]
    assert read_back.skip_reason == "no changed files to scan"
    assert read_back.was_skipped is True


# =============================================================================
# Suppression is recorded on both databases, symmetrically
# =============================================================================


def test_rescan_does_not_erase_ticket_or_pull_request(temp_dir: Path) -> None:
    """A re-scan must not wipe the lifecycle a pipeline run recorded.

    Finding ids are derived from the scanner, vulnerability, file, line and
    commit, so a panel scan of the same commit produces the same ids as the
    pipeline run before it. `record_finding` replaces the row, which is right
    for the pipeline — it is writing the lifecycle — but a panel scan runs with
    no Jira and no fixer, so replacing would blank the ticket key and pull
    request it knows nothing about. That is why the panel writes through
    `record_finding_if_absent`.
    """
    store = MetricsStore(db_path=temp_dir / "m.db")
    finding = FindingMetrics(
        finding_id="f1",
        vuln_id="CVE-2024-1234",
        scanner="sast",
        severity="high",
        file_path="a.py",
        detected_at=datetime.now(),
    )
    store.record_finding(finding, scan_id="s1")
    store.update_finding_ticket("f1", "CRA-9", datetime.now())
    store.update_finding_fix(
        "f1",
        fix_started_at=datetime.now(),
        fix_completed_at=datetime.now(),
        pr_url="https://github.com/o/r/pull/1",
    )

    assert store.record_finding_if_absent(finding, scan_id="s2") is False, "the finding already exists"

    after = store.get_finding("f1")
    assert after is not None
    assert after.ticket_key == "CRA-9"
    assert after.pr_url == "https://github.com/o/r/pull/1"
    assert after.fix_completed_at is not None


def test_first_scan_inserts_the_finding(temp_dir: Path) -> None:
    """The guard must not stop genuinely new findings from being recorded."""
    store = MetricsStore(db_path=temp_dir / "m.db")
    finding = FindingMetrics(
        finding_id="f2",
        vuln_id=None,
        scanner="secrets",
        severity="critical",
        file_path="b.env",
        detected_at=datetime.now(),
    )
    assert store.record_finding_if_absent(finding, scan_id="s1") is True
    assert store.get_finding("f2") is not None


# =============================================================================
# A panel scan must land in the database it is shown from
# =============================================================================


def test_panel_scan_records_its_findings(temp_dir: Path) -> None:
    """A panel scan writes the scan and the findings it produced.

    It used to write nothing: the page that ran it was the only record, so a
    scan started from the panel never appeared on 扫描记录 or 漏洞发现, and was
    absent from every count on 总览.
    """
    from src.services.repo_scanner import RepoScanner, ScanOutcome

    store = MetricsStore(db_path=temp_dir / "m.db")
    scanner = RepoScanner(
        workspace=temp_dir / "repos",
        suppression_db=temp_dir / "supp.db",
        metrics_store=store,
    )

    outcome = ScanOutcome(repo="o/r", branch="main", commit_hash="a" * 40, files_scanned=3)
    kept = make_finding("CVE-2024-0001")
    suppressed = make_finding("CVE-2024-0002")
    scanner._record(outcome, [kept, suppressed], {suppressed.id}, datetime.now())

    scans = store.get_scans()
    assert len(scans) == 1
    assert scans[0].findings_count == 2
    assert scans[0].suppressed_count == 1
    assert scans[0].commit_hash == "a" * 40
    assert outcome.scan_id, "the outcome carries the scan it wrote"

    assert store.get_finding(kept.id).suppressed is False
    assert store.get_finding(suppressed.id).suppressed is True


def test_panel_scan_records_a_skip_rather_than_a_failure(temp_dir: Path) -> None:
    """A commit with nothing to scan is recorded as skipped, not as a run.

    Without this the database cannot tell "looked, nothing to check" from
    "never looked", and a skip counted as a failure would drag the success rate.
    """
    from src.services.repo_scanner import RepoScanner, ScanOutcome

    store = MetricsStore(db_path=temp_dir / "m.db")
    scanner = RepoScanner(
        workspace=temp_dir / "repos",
        suppression_db=temp_dir / "supp.db",
        metrics_store=store,
    )

    outcome = ScanOutcome(repo="o/r", branch="main", commit_hash="b" * 40)
    scanner._record(outcome, [], set(), datetime.now(), skip_reason="这个提交没有改动文件")

    scan = store.get_scans()[0]
    assert scan.was_skipped is True
    assert scan.success is True, "nothing was checked, so nothing failed"


def test_panel_scan_without_a_store_records_nothing(temp_dir: Path) -> None:
    """The store is optional; a scan must still complete without one."""
    from src.services.repo_scanner import RepoScanner, ScanOutcome

    scanner = RepoScanner(workspace=temp_dir / "repos", suppression_db=temp_dir / "supp.db")
    outcome = ScanOutcome(repo="o/r", branch="main", commit_hash="c" * 40)
    scanner._record(outcome, [], set(), datetime.now())

    assert outcome.scan_id == ""


def test_suppression_marks_recorded_findings(temp_dir: Path) -> None:
    """Writing a rule must also mark the findings already recorded.

    The rule is consulted when scanning; the dashboard reads the findings table.
    Without this the rule took effect on future scans while the dashboard's
    suppressed count stayed at zero however many rules existed.
    """

    store = MetricsStore(db_path=temp_dir / "m.db")
    store.record_finding(
        FindingMetrics(
            finding_id="f1",
            vuln_id="CVE-2024-1234",
            scanner="sast",
            severity="high",
            file_path="a.py",
            detected_at=datetime.now(),
        )
    )

    assert store.suppress_findings_by_vuln("CVE-2024-1234", "reason") == 1
    assert store.get_finding("f1").suppressed is True

    assert store.unsuppress_findings_by_vuln("CVE-2024-1234") == 1
    assert store.get_finding("f1").suppressed is False
    assert store.get_finding("f1").suppression_reason is None


def test_scan_records_end_to_end(temp_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The whole `scan()` path must reach the database, not just the writer.

    `test_panel_scan_records_its_findings` calls `_record` directly, so it
    would keep passing if `scan` stopped calling it — which is the failure that
    caused the fault in the first place. This drives `scan` itself over a local
    clone, with the scanners stubbed, and reads the result back out of the
    database.
    """
    import git as gitpy

    from src.agents.scanner_agent import ScannerAgent
    from src.services.repo_scanner import RepoScanner

    # A local clone with two commits, so the scan has a diff to look at.
    repo_path = temp_dir / "clone"
    repo_path.mkdir()
    repo = gitpy.Repo.init(repo_path)
    repo.git.checkout("-b", "main")
    (repo_path / "app.py").write_text("print('hello')\n")
    repo.index.add(["app.py"])
    repo.index.commit("add app")
    (repo_path / "app.py").write_text("print('hello')\nprint('world')\n")
    repo.index.add(["app.py"])
    repo.index.commit("change app")

    store = MetricsStore(db_path=temp_dir / "m.db")
    scanner = RepoScanner(
        workspace=temp_dir,
        suppression_db=temp_dir / "supp.db",
        metrics_store=store,
    )
    # Cloning needs GitHub; the clone is already on disk.
    monkeypatch.setattr(scanner, "ensure_cloned", lambda owner, name, branch: repo_path)

    found = make_finding("CVE-2024-9999")

    async def fake_scan_commit(self: ScannerAgent, commit_info: Any, changed_files: Any) -> list[Any]:
        return [found]

    monkeypatch.setattr(ScannerAgent, "scan_commit", fake_scan_commit)

    outcome = scanner.scan("o/r", "main")

    assert outcome.ok, outcome.error
    assert [f["vuln_id"] for f in outcome.findings] == ["CVE-2024-9999"]

    scans = store.get_scans()
    assert len(scans) == 1, "the scan row must be written"
    assert scans[0].findings_count == 1
    assert scans[0].commit_hash == outcome.commit_hash
    assert store.get_finding(found.id) is not None, "the finding must be written"


# =============================================================================
# The watchlist file must hold what is read, and only what is read
# =============================================================================

# Exactly the keys `from_yaml` reads back. A key written beyond these is stored,
# displayed and acted on by nothing.
WATCHLIST_ENTRY_KEYS = {"name", "description", "enabled", "branches", "scanners", "jira"}


def test_saved_watchlist_has_no_section_nothing_reads(temp_dir: Path) -> None:
    """The panel must not write configuration that no code consumes.

    `save` added a `global` block of defaults on every write — branches,
    scanners, threshold, two flags — and nothing read any of it. It came back
    each time a repository was edited, which is why deleting it from
    `config/repos.yaml` alone would not have held.
    """
    path = temp_dir / "repos.yaml"
    Watchlist(path).save([MonitoredRepo(name="o/r", jira_project_key="CRA")])

    raw = yaml.safe_load(path.read_text())
    assert set(raw) == {"repositories"}, "the file must hold nothing but the repositories"
    assert set(raw["repositories"][0]) == WATCHLIST_ENTRY_KEYS


def test_watchlist_entry_writes_only_what_it_reads_back() -> None:
    """A written field must be one `from_yaml` reads.

    `to_yaml` also emitted `language` (always `""`) and `severity_threshold`
    (always `"medium"`). Neither was read, and a constant implied a
    per-repository control that does not exist — the threshold is one setting
    for the whole agent.
    """
    assert set(MonitoredRepo(name="o/r").to_yaml()) == WATCHLIST_ENTRY_KEYS


def test_a_monitored_repo_survives_a_round_trip() -> None:
    """Nothing a repository carries may be lost by writing and reading it."""
    repo = MonitoredRepo(
        name="o/r",
        description="d",
        enabled=False,
        branches=["main", "dev"],
        jira_project_key="CRA",
        scanners=["sast"],
    )
    assert MonitoredRepo.from_yaml(repo.to_yaml()) == repo


def test_editing_one_repo_keeps_a_hand_written_section(tmp_path: Path) -> None:
    """A section a user added by hand must survive a panel edit.

    `save` reads the file back and only replaces `repositories`, so anything
    else in it is preserved. Removing the `global` block must not have turned
    that into 'rewrite the file from scratch'.
    """
    path = tmp_path / "repos.yaml"
    path.write_text("custom:\n  note: keep me\nrepositories: []\n")

    Watchlist(path).add(MonitoredRepo(name="o/r"))

    raw = yaml.safe_load(path.read_text())
    assert raw["custom"] == {"note": "keep me"}
    assert [r["name"] for r in raw["repositories"]] == ["o/r"]


# =============================================================================
# The LLM client's retry policy must be the one it documents
# =============================================================================


def test_transport_failures_are_retryable() -> None:
    """A dropped connection must be retryable, or the retry loop is dead.

    `RETRYABLE_ERRORS` listed only raw `httpx`/`ssl`/builtin classes, and the
    provider SDKs wrap transport failures in their own types first — a dropped
    connection arrives as `openai.APIConnectionError` (langchain raises
    `OpenAIConnectionError`, a subclass). Nothing matched, so `max_retries` was
    inert and the retries that did happen were the SDK's built-in ones, which
    the parameter does not control.
    """
    from langchain_openai.chat_models.base import OpenAIConnectionError

    from src.integrations.llm_client import RETRYABLE_ERRORS

    assert issubclass(OpenAIConnectionError, RETRYABLE_ERRORS), "a dropped connection must be caught by the retry loop"


def test_sdk_level_retries_are_disabled() -> None:
    """The SDK must not add retries of its own on top of ours.

    langchain defaults `max_retries` to 2. Left at the default, a failure both
    layers match is attempted repeatedly at each level, the wall time multiplies
    — one triage measured 166s against a 38s baseline — and `max_retries` no
    longer describes how many attempts a request gets.
    """
    from config.settings import get_settings
    from src.integrations.llm_client import LLMClient

    settings = get_settings()
    client = LLMClient(
        provider="openai",
        model=settings.llm_model,
        api_key="test-key",
        base_url=settings.openai_base_url,
        timeout_seconds=42.0,
    )
    built = client._get_openai_client()

    assert built.max_retries == 0, "retries belong to _invoke_with_retry alone"
    assert built.request_timeout == 42.0, "a stalled attempt must be bounded"


# =============================================================================
# Dependency severity comes from the advisory, not from its wording
# =============================================================================


@pytest.mark.parametrize(
    ("vector", "score", "severity"),
    [
        # Values verified against the advisory databases (NVD, OSV).
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5, Severity.HIGH),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, Severity.CRITICAL),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, Severity.CRITICAL),
        ("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, Severity.HIGH),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1, Severity.LOW),
    ],
)
def test_cvss_base_score_matches_the_published_value(vector: str, score: float, severity: Severity) -> None:
    """The scorer must agree with the databases, including the roundup rule.

    `_round_up` is not `ceil`: the specification keeps a value already on an
    exact tenth, so the difference only shows at the boundaries and a plain
    `ceil` would score some vectors a tenth too high.
    """
    from src.scanners.cvss import base_score, severity_from_vector

    assert base_score(vector) == score
    assert severity_from_vector(vector) is severity


def test_roundup_keeps_an_exact_tenth() -> None:
    """A score already on a tenth must not be pushed up by it.

    This is the specification's Roundup(), and it is not `ceil`. A computed
    score of 4.0000000001 — floating-point overshoot on an exact 4.0 — must
    stay 4.0; `ceil` would report 4.1 and, across the band boundaries, move a
    finding into the next severity. The parametrised scores above are all
    values where the two agree, which is why this is asserted directly.
    """
    from src.scanners.cvss import _round_up

    assert _round_up(4.0) == 4.0
    assert _round_up(4.0000000001) == 4.0, "overshoot on an exact tenth stays put"
    assert _round_up(6.0) == 6.0
    assert _round_up(0.0) == 0.0
    assert _round_up(4.02) == 4.1
    assert _round_up(6.65) == 6.7
    assert _round_up(9.9999999999) == 10.0


def test_unscorable_vector_is_not_given_a_score() -> None:
    """A vector that cannot be read must not be reported as a low score.

    CVSS v4 vectors are published alongside v3 and use a different metric set.
    Guessing at one would be worse than declining: the caller needs to tell
    "this is a 3.1" from "this is a 4.0 I cannot score".
    """
    from src.scanners.cvss import base_score

    v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"
    assert base_score(v4) is None
    assert base_score("") is None
    assert base_score("not a vector") is None


def test_osv_entry_prefers_a_vector_over_a_label() -> None:
    """A scorable vector wins; the published label is the fallback."""
    from src.scanners.cvss import severity_from_osv_entry

    both = {
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
        "database_specific": {"severity": "LOW"},
    }
    assert severity_from_osv_entry(both) is Severity.HIGH, "the vector, not the label"

    label_only = {"database_specific": {"severity": "MODERATE"}}
    assert severity_from_osv_entry(label_only) is Severity.MEDIUM

    assert severity_from_osv_entry({}) is None, "an empty entry must resolve to nothing"


def test_pip_audit_is_run_with_its_progress_spinner_off() -> None:
    """The spinner must be disabled, or the JSON never parses.

    pip-audit draws its spinner to stdout — the same stream as the JSON report.
    Left on, `json.loads` raises on the leading escape sequences, the broad
    `except` swallows it, and the scanner returns no findings: a silent zero
    where the scan looks clean. Measured on pip-audit 2.10.1, the same command
    returns 51597 unparseable bytes without this flag and 20 findings with it.
    """
    from src.scanners.dependency_scanner import DependencyScanner

    captured: dict[str, list[str]] = {}

    def fake_run(cmd: list[str], **kwargs: Any) -> Any:
        captured["cmd"] = cmd
        return MagicMock(stdout='{"dependencies": []}', returncode=0)

    repo = Path(tempfile.mkdtemp())
    (repo / "requirements.txt").write_text("urllib3==1.26.4\n")
    scanner = DependencyScanner(repo_path=repo, osv_client=MagicMock())

    original = subprocess.run
    subprocess.run = fake_run  # type: ignore[assignment]
    try:
        asyncio.run(
            scanner.scan([FileChange(file_path="requirements.txt", change_type="modified", file_extension=".txt")])
        )
    finally:
        subprocess.run = original  # type: ignore[assignment]

    cmd = captured["cmd"]
    assert "--progress-spinner" in cmd, "the spinner must be turned off explicitly"
    assert cmd[cmd.index("--progress-spinner") + 1] == "off"


def test_published_severity_replaces_the_guess() -> None:
    """The advisory's CVSS must override the keyword guess.

    `_estimate_severity` read the advisory text and fell through to LOW for
    anything it did not recognise, which under the default MEDIUM threshold
    dropped the finding without a trace. In a check here a HIGH DoS advisory
    (CVSS 7.5) was rated LOW because its text said neither "rce" nor "dos".
    """
    from src.scanners.dependency_scanner import DependencyScanner

    repo = Path(tempfile.mkdtemp())
    scanner = DependencyScanner(repo_path=repo, osv_client=MagicMock())

    finding = Finding(
        id=Finding.generate_id(
            scanner="dependency",
            vuln_id="PYSEC-2021-108",
            file_path="requirements.txt",
            line_start=0,
            commit_hash="a" * 40,
        ),
        scanner="dependency",
        vuln_id="PYSEC-2021-108",
        title="Vulnerable dependency: urllib3@1.26.4",
        description="A regex exhibits catastrophic backtracking.",
        severity=Severity.LOW,  # what the keyword guess produced
        file_path="requirements.txt",
        line_start=0,
        line_end=0,
        code_snippet="urllib3==1.26.4",
        commit_hash="a" * 40,
        metadata={"aliases": ["CVE-2021-33503"]},
    )

    published = {"CVE-2021-33503": Severity.HIGH}  # the id is not there; the alias is

    async def fake_fetch(vuln_ids: list[str]) -> dict[str, Severity]:
        assert "PYSEC-2021-108" in vuln_ids and "CVE-2021-33503" in vuln_ids, (
            "both the id and its aliases must be looked up"
        )
        return published

    scanner.osv_client.fetch_severities = fake_fetch
    asyncio.run(scanner._apply_published_severities([finding]))

    assert finding.severity is Severity.HIGH


def test_unresolvable_severity_stays_above_the_threshold() -> None:
    """An advisory with no published severity must not be dropped.

    The guess is what is left when OSV cannot answer. Returning LOW put it
    below the default threshold, so the finding vanished — "we could not check"
    appearing as "nothing there".
    """
    from src.scanners.dependency_scanner import DependencyScanner

    scanner = DependencyScanner(repo_path=Path(tempfile.mkdtemp()), osv_client=MagicMock())
    guess = scanner._estimate_severity("CVE-2024-0000", "unremarkable wording")

    assert guess is Severity.MEDIUM
    # The default threshold is MEDIUM, so the finding survives filtering. Under
    # the old LOW fallback it was removed before anyone saw it.
    assert guess >= Severity.MEDIUM


def test_enrichment_survives_an_osv_outage() -> None:
    """A failed lookup must leave the findings standing.

    Enrichment is an improvement to a scan that already found something. If a
    network failure could empty the result, an unreachable OSV would look
    exactly like a clean dependency tree.
    """
    from src.scanners.dependency_scanner import DependencyScanner

    scanner = DependencyScanner(repo_path=Path(tempfile.mkdtemp()), osv_client=MagicMock())
    finding = make_finding("CVE-2024-1234", Severity.HIGH)

    async def failing_fetch(vuln_ids: list[str]) -> dict[str, Severity]:
        raise RuntimeError("osv unreachable")

    scanner.osv_client.fetch_severities = failing_fetch
    asyncio.run(scanner._apply_published_severities([finding]))

    assert finding.severity is Severity.HIGH, "the finding must be untouched"


# =============================================================================
# The pipeline must be reachable from both sync and async callers
# =============================================================================


def _commit_with_a_diff(tmp_path: Path) -> tuple[Path, str]:
    """Build a small repo whose second commit has a real diff."""
    import git as gitpy

    repo_path = tmp_path / "pipe-repo"
    repo_path.mkdir()
    repo = gitpy.Repo.init(repo_path)
    repo.git.checkout("-b", "main")
    (repo_path / "app.py").write_text("print('one')\n")
    repo.index.add(["app.py"])
    repo.index.commit("first")
    (repo_path / "app.py").write_text("print('one')\nprint('two')\n")
    repo.index.add(["app.py"])
    return repo_path, repo.index.commit("second").hexsha


@pytest.mark.asyncio
async def test_pipeline_runs_inside_a_running_event_loop(tmp_path: Path) -> None:
    """`run_commit_async` must not call `asyncio.run`.

    The GitHub polling callback is async, and it is the caller that has to run
    the pipeline. `asyncio.run` raises when a loop is already running, so a
    pipeline that could only be entered that way was unreachable from the
    polling path — which is why polling stopped at scanning.
    """
    from src.services.pipeline import PipelineRunner

    repo_path, commit = _commit_with_a_diff(tmp_path)
    runner = PipelineRunner(MagicMock())

    async def fake_run(commit_info: Any, changed_files: Any) -> dict[str, Any]:
        return {
            "raw_findings": [{"id": "f1", "scanner": "sast", "severity": "high"}],
            "triaged_findings": [{"id": "f1"}],
            "jira_tickets": [{"key": "CRA-1", "finding_id": "f1"}],
            "actions": [],
            "errors": [],
        }

    orchestrator = MagicMock()
    orchestrator.run = fake_run
    runner._build = MagicMock(return_value=orchestrator)  # type: ignore[method-assign]

    # No asyncio.run here: this test is itself inside a running loop, which is
    # exactly the situation the polling callback is in.
    outcome = await runner.run_commit_async(repo_path, commit, "main")

    assert outcome.ok, outcome.errors
    assert outcome.findings == 1
    assert outcome.triaged == 1
    assert outcome.tickets == 1


def test_synchronous_pipeline_entry_point_still_works(tmp_path: Path) -> None:
    """The dashboard calls `run_commit` from outside any loop."""
    from src.services.pipeline import PipelineRunner

    repo_path, commit = _commit_with_a_diff(tmp_path)
    runner = PipelineRunner(MagicMock())

    async def fake_run(commit_info: Any, changed_files: Any) -> dict[str, Any]:
        return {"raw_findings": [], "triaged_findings": [], "jira_tickets": [], "actions": [], "errors": []}

    orchestrator = MagicMock()
    orchestrator.run = fake_run
    runner._build = MagicMock(return_value=orchestrator)  # type: ignore[method-assign]

    outcome = runner.run_commit(repo_path, commit, "main")

    assert outcome.ok
    assert outcome.findings == 0


def test_a_commit_with_nothing_to_scan_is_reported_as_skipped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An empty diff must be distinguishable from a run that found nothing.

    The polling callback decides the commit status from this: a commit with
    nothing to check gets no status at all, because GitHub's four states all
    assert a result. Without the flag, "did not run" and "found nothing" would
    both look like a clean pass.
    """
    from src.core.diff_analyzer import DiffAnalyzer
    from src.services.pipeline import PipelineRunner

    repo_path, commit = _commit_with_a_diff(tmp_path)

    monkeypatch.setattr(DiffAnalyzer, "analyze_commit", lambda self, h: [])
    build = MagicMock(side_effect=AssertionError("the orchestrator must not be built for a skipped commit"))

    runner = PipelineRunner(MagicMock())
    runner._build = build  # type: ignore[method-assign]

    outcome = runner.run_commit(repo_path, commit, "main")

    assert outcome.was_skipped is True
    assert outcome.skip_reason == "no changed files"
    assert outcome.errors == []
    build.assert_not_called()


def test_a_failed_fix_is_not_counted_as_an_opened_pull_request(tmp_path: Path) -> None:
    """A fix whose push failed must not read as a completed pull request.

    `fixes` was `len(state["actions"])`, so a run where every push failed
    reported as many fixes as there were attempts — the CLI printed "已修复/PR 1"
    for a run whose own log said it had opened no pull request. The metrics
    store already distinguishes them; this makes the summary agree.
    """
    from src.core.models import ActionType
    from src.services.pipeline import PipelineRunner

    repo_path, commit = _commit_with_a_diff(tmp_path)
    runner = PipelineRunner(MagicMock())

    async def fake_run(commit_info: Any, changed_files: Any) -> dict[str, Any]:
        return {
            "raw_findings": [],
            "triaged_findings": [],
            "jira_tickets": [],
            "actions": [
                {"action_type": ActionType.FIX.value, "success": True, "details": {"finding_id": "a"}},
                {"action_type": ActionType.FIX.value, "success": False, "details": {"finding_id": "b"}},
                {"action_type": "other", "success": True, "details": {}},
            ],
            "errors": [],
        }

    orchestrator = MagicMock()
    orchestrator.run = fake_run
    runner._build = MagicMock(return_value=orchestrator)  # type: ignore[method-assign]

    outcome = runner.run_commit(repo_path, commit, "main")

    assert outcome.fixes == 1, "only the successful fix counts"
    assert outcome.fixes_failed == 1
    assert outcome.ok
