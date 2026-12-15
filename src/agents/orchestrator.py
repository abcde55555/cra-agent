"""CRA Orchestrator — LangGraph state machine for agent coordination.

This module defines the main workflow that coordinates all agents:
1. Scanner Agent: Scans commit diffs for vulnerabilities
2. Suppression Filter: Removes known/ignored vulnerabilities
3. Triage Agent: Classifies and prioritizes findings
4. Jira Agent: Creates tickets with recommendations
5. Fixer Agent: (Optional) Auto-fixes critical vulnerabilities
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from langgraph.graph import END, StateGraph

from src.agents.fixer_agent import FixerAgent
from src.agents.jira_agent import JiraAgent
from src.agents.scanner_agent import ScannerAgent, ScannerConfig
from src.agents.triage_agent import TriageAgent
from src.analytics.models import FindingMetrics, ScanMetrics, SeverityDistribution
from src.core.models import ActionType, AgentState
from src.scanners.suppression_store import SuppressionStore
from src.utils.logger import get_logger

if TYPE_CHECKING:
    from pathlib import Path

    from src.analytics.metrics_store import MetricsStore
    from src.integrations.git_client import GitClient
    from src.integrations.jira_client import JiraClient
    from src.integrations.llm_client import LLMClient

logger = get_logger(__name__)

# JiraAgent returns a ticket with this key instead of raising when creation
# fails, so it must not be recorded as a real ticket.
FAILED_TICKET_KEY = "FAILED"

SUPPRESSION_REASON = "Suppressed by matching suppression rule"


def _severity_value(value: Any) -> str:
    """Render a severity as the plain string the metrics store expects.

    State may carry it as a Severity member, a plain string, or nothing at all.

    Args:
        value: Severity from a finding.

    Returns:
        Severity value, or an empty string when absent.
    """
    return str(getattr(value, "value", value) or "")


def _parse_timestamp(value: Any) -> datetime | None:
    """Coerce a state value into a datetime.

    State carries datetimes as datetime objects (Pydantic model dumps) and as
    ISO strings (the scan timestamps this module writes), so handle both.

    Args:
        value: Candidate value.

    Returns:
        A datetime, or None when the value cannot be interpreted.
    """
    if isinstance(value, datetime):
        return value
    if isinstance(value, str) and value:
        try:
            return datetime.fromisoformat(value)
        except ValueError:
            return None
    return None


class CRAOrchestrator:
    """Orchestrates the CRA compliance workflow using LangGraph.

    The workflow follows this state machine:

    START
      ↓
    [scan_commit] → Scanner Agent runs all scanners
      ↓
    [filter_suppressed] → Remove known/ignored findings
      ├─ no findings → END
      └─ findings ↓
    [triage_findings] → Triage Agent classifies findings
      ↓
    [create_jira_tickets] → Jira Agent creates tickets
      ├─ nothing to auto-fix → END
      └─ fixable ↓
    [auto_fix] → Fixer Agent generates fixes
      ↓
    END

    Note: the branch conditions live inside the conditional edges on
    ``filter_suppressed`` and ``create_jira_tickets`` — they are not
    separate graph nodes.
    """

    def __init__(
        self,
        repo_path: Path,
        llm_client: LLMClient,
        jira_client: JiraClient,
        git_client: GitClient,
        suppression_store: SuppressionStore,
        metrics_store: MetricsStore | None = None,
        jira_project_key: str = "CRA",
        jira_issue_type: str = "Bug",
        jira_labels: list[str] | None = None,
        jira_component: str = "Security",
        scanner_config: ScannerConfig | None = None,
        fixer_branch_prefix: str = "cra-agent/fix-",
        auto_fix_enabled: bool = True,
    ) -> None:
        """Initialize the orchestrator.

        Args:
            repo_path: Path to the git repository.
            llm_client: LLM client for agent reasoning.
            jira_client: Jira API client.
            git_client: Git operations client.
            suppression_store: Suppression rules store.
            metrics_store: Optional metrics store. When given, each run is
                recorded so the dashboard can display it; without it the
                dashboard has nothing to read.
            jira_project_key: Jira project key to file tickets under. Must
                exist on the configured Jira site.
            jira_issue_type: Issue type for created tickets, e.g. "Bug".
            jira_labels: Labels applied to created tickets.
            jira_component: Component for created tickets. Jira rejects a
                component the project does not define, so pass "" to omit it.
            scanner_config: Which scanners run and how they are configured.
                Defaults are used when omitted, which is what the settings
                fall back to as well.
            fixer_branch_prefix: Prefix for branches the fixer creates. Comes
                from settings; FixerAgent has its own default that used to win
                silently because nothing passed this through.
            auto_fix_enabled: Whether this workflow may write and push fixes.
        """
        self.repo_path = repo_path
        self.llm_client = llm_client
        self.jira_client = jira_client
        self.git_client = git_client
        self.suppression_store = suppression_store
        self.metrics_store = metrics_store
        self.auto_fix_enabled = auto_fix_enabled

        # Initialize agents
        self.scanner_agent = ScannerAgent(
            repo_path=repo_path,
            suppression_store=suppression_store,
            enabled_scanners=scanner_config.enabled if scanner_config else None,
            severity_threshold=scanner_config.severity_threshold if scanner_config else None,
            tool_paths=scanner_config.tool_paths if scanner_config else None,
            semgrep_rulesets=scanner_config.semgrep_rulesets if scanner_config else None,
            # Filtering happens in the filter_suppressed node below, which
            # reports the suppressed count and keeps both sets in state. Letting
            # the scanner drop them too would filter twice and make that node's
            # "raw" input already-filtered.
            apply_suppressions=False,
        )
        self.triage_agent = TriageAgent(llm_client=llm_client)
        self.jira_agent = JiraAgent(
            jira_client=jira_client,
            project_key=jira_project_key,
            issue_type=jira_issue_type,
            default_labels=jira_labels,
            component=jira_component,
        )
        self.fixer_agent = FixerAgent(
            repo_path=repo_path,
            llm_client=llm_client,
            git_client=git_client,
            scanner_agent=self.scanner_agent,
            branch_prefix=fixer_branch_prefix,
        )

        # Build the state graph
        self.graph = self._build_graph()

    def _build_graph(self) -> StateGraph:
        """Build the LangGraph state machine.

        Returns:
            Compiled StateGraph.
        """
        # Create the graph with AgentState schema
        workflow = StateGraph(AgentState)

        # Add nodes (agent steps)
        workflow.add_node("scan_commit", self._scan_commit_node)
        workflow.add_node("filter_suppressed", self._filter_suppressed_node)
        workflow.add_node("triage_findings", self._triage_findings_node)
        workflow.add_node("create_jira_tickets", self._create_jira_tickets_node)
        workflow.add_node("auto_fix", self._auto_fix_node)

        # Define edges (transitions)
        workflow.set_entry_point("scan_commit")

        workflow.add_edge("scan_commit", "filter_suppressed")
        workflow.add_conditional_edges(
            "filter_suppressed",
            self._should_triage_condition,
            {
                "triage": "triage_findings",
                "end": END,
            },
        )

        workflow.add_edge("triage_findings", "create_jira_tickets")
        workflow.add_conditional_edges(
            "create_jira_tickets",
            self._should_fix_condition,
            {
                "fix": "auto_fix",
                "end": END,
            },
        )

        workflow.add_edge("auto_fix", END)

        # Compile the graph
        return workflow.compile()

    # -------------------------------------------------------------------------
    # Node implementations
    # -------------------------------------------------------------------------

    async def _scan_commit_node(self, state: AgentState) -> dict[str, Any]:
        """Run all scanners on the commit.

        Args:
            state: Current agent state.

        Returns:
            Updated state with raw findings.
        """
        logger.info("Scanning commit", commit=state["commit_info"].get("hash", "")[:7])

        # Run scanner agent
        raw_findings = await self.scanner_agent.scan_commit(
            commit_info=state["commit_info"],
            changed_files=state["changed_files"],
        )

        return {
            "raw_findings": [f.model_dump() for f in raw_findings],
            "errors": list(self.scanner_agent.errors),
            "scan_started_at": datetime.utcnow().isoformat(),
        }

    async def _filter_suppressed_node(self, state: AgentState) -> dict[str, Any]:
        """Filter out suppressed findings.

        Args:
            state: Current agent state.

        Returns:
            Updated state with filtered findings.
        """
        from src.core.models import Finding

        raw_findings = [Finding(**f) for f in state["raw_findings"]]
        filtered_findings = self.suppression_store.filter_findings(raw_findings)

        logger.info(
            "Filtered findings",
            total=len(raw_findings),
            suppressed=len(raw_findings) - len(filtered_findings),
            remaining=len(filtered_findings),
        )

        return {
            "filtered_findings": [f.model_dump() for f in filtered_findings],
        }

    async def _triage_findings_node(self, state: AgentState) -> dict[str, Any]:
        """Run triage agent on filtered findings.

        Args:
            state: Current agent state.

        Returns:
            Updated state with triaged findings.
        """
        from src.core.models import Finding

        filtered_findings = [Finding(**f) for f in state["filtered_findings"]]

        logger.info("Triaging findings", count=len(filtered_findings))

        triaged_findings = await self.triage_agent.triage_findings(filtered_findings)

        return {
            "triaged_findings": [f.model_dump() for f in triaged_findings],
        }

    async def _create_jira_tickets_node(self, state: AgentState) -> dict[str, Any]:
        """Create Jira tickets for triaged findings.

        Args:
            state: Current agent state.

        Returns:
            Updated state with Jira tickets.
        """
        from src.core.models import TriagedFinding

        triaged_findings = [TriagedFinding(**f) for f in state["triaged_findings"]]

        logger.info("Creating Jira tickets", count=len(triaged_findings))

        jira_tickets = await self.jira_agent.create_tickets(triaged_findings)

        return {
            "jira_tickets": [t.model_dump() for t in jira_tickets],
        }

    async def _auto_fix_node(self, state: AgentState) -> dict[str, Any]:
        """Auto-fix critical vulnerabilities.

        Args:
            state: Current agent state.

        Returns:
            Updated state with fix actions.
        """
        from src.core.models import JiraTicket, TriagedFinding

        triaged_findings = [TriagedFinding(**f) for f in state["triaged_findings"]]
        jira_tickets = [JiraTicket(**t) for t in state["jira_tickets"]]

        # Filter to findings that need auto-fix
        fixable_findings = [f for f in triaged_findings if f.triage.recommended_action.value == "fix_now"]

        logger.info("Auto-fixing findings", count=len(fixable_findings))

        actions = await self.fixer_agent.fix_findings(fixable_findings, jira_tickets)

        return {
            "actions": [a.model_dump() for a in actions],
            "scan_completed_at": datetime.utcnow().isoformat(),
        }

    # -------------------------------------------------------------------------
    # Conditional edge functions
    # -------------------------------------------------------------------------

    def _should_triage_condition(self, state: AgentState) -> str:
        """Determine if we should proceed to triage.

        Args:
            state: Current agent state.

        Returns:
            "triage" if there are findings, "end" otherwise.
        """
        if state.get("errors"):
            logger.error("Scanner errors make this run incomplete; skipping triage and auto-fix")
            return "end"
        filtered_findings = state.get("filtered_findings", [])
        if not filtered_findings:
            logger.info("No findings to triage, ending workflow")
            return "end"
        return "triage"

    def _should_fix_condition(self, state: AgentState) -> str:
        """Determine if we should proceed to auto-fix.

        Args:
            state: Current agent state.

        Returns:
            "fix" if there are fixable findings, "end" otherwise.
        """
        if not self.auto_fix_enabled:
            return "end"

        from src.core.models import TriagedFinding

        triaged_findings = [TriagedFinding(**f) for f in state.get("triaged_findings", [])]

        # Check if any findings need auto-fix
        fixable = [f for f in triaged_findings if f.triage.recommended_action.value == "fix_now"]

        if not fixable:
            logger.info("No findings need auto-fix, ending workflow")
            return "end"
        return "fix"

    # -------------------------------------------------------------------------
    # Metrics persistence
    # -------------------------------------------------------------------------

    def _severity_distribution(
        self,
        raw_findings: list[dict[str, Any]],
        triaged: dict[str, dict[str, Any]],
    ) -> SeverityDistribution:
        """Count findings per severity.

        Prefers the triage verdict where there is one, since triage may
        reclassify what a scanner reported.

        Args:
            raw_findings: Raw findings from the scan.
            triaged: Triaged findings keyed by finding id.

        Returns:
            Populated severity distribution.
        """
        distribution = SeverityDistribution()
        for finding in raw_findings:
            effective = triaged.get(finding.get("id", ""), finding)
            severity = effective.get("severity")
            name = getattr(severity, "value", severity)
            if isinstance(name, str) and hasattr(distribution, name):
                setattr(distribution, name, getattr(distribution, name) + 1)
        return distribution

    def _record_metrics(self, state: AgentState) -> None:
        """Persist a completed run so the dashboard can display it.

        The dashboard reads only from the metrics store, so work that is not
        recorded here is invisible to it however successful the run was.
        Findings are written before ticket and fix updates because
        record_finding replaces the whole row.

        Args:
            state: Final workflow state.
        """
        if self.metrics_store is None:
            return

        try:
            now = datetime.utcnow()
            commit_info = state.get("commit_info") or {}
            raw_findings = state.get("raw_findings") or []
            filtered_findings = state.get("filtered_findings") or []
            triaged = {t.get("id"): t for t in (state.get("triaged_findings") or [])}
            tickets = state.get("jira_tickets") or []
            actions = state.get("actions") or []
            ticket_errors = [
                str(ticket.get("error") or "ticket creation failed")
                for ticket in tickets
                if ticket.get("key") == FAILED_TICKET_KEY
            ]

            started_at = _parse_timestamp(state.get("scan_started_at")) or now
            completed_at = _parse_timestamp(state.get("scan_completed_at")) or now

            kept_ids = {f.get("id") for f in filtered_findings}
            suppressed_ids = {f.get("id") for f in raw_findings if f.get("id") not in kept_ids}

            scan_id = str(uuid4())
            self.metrics_store.record_scan(
                ScanMetrics(
                    scan_id=scan_id,
                    commit_hash=commit_info.get("hash", ""),
                    branch=commit_info.get("branch", ""),
                    started_at=started_at,
                    completed_at=completed_at,
                    duration_seconds=(completed_at - started_at).total_seconds(),
                    files_scanned=len(state.get("changed_files") or []),
                    findings_count=len(raw_findings),
                    suppressed_count=len(suppressed_ids),
                    severity_distribution=self._severity_distribution(raw_findings, triaged),
                    scanners_used=sorted({f.get("scanner") for f in raw_findings if f.get("scanner")}),
                    errors=[*list(state.get("errors") or []), *ticket_errors],
                )
            )

            for finding in raw_findings:
                finding_id = finding.get("id")
                if not finding_id:
                    continue
                is_suppressed = finding_id in suppressed_ids
                effective = triaged.get(finding_id, finding)
                self.metrics_store.record_finding(
                    FindingMetrics(
                        finding_id=finding_id,
                        vuln_id=finding.get("vuln_id"),
                        repository=str((finding.get("metadata") or {}).get("repository", "")),
                        scanner=finding.get("scanner", ""),
                        severity=_severity_value(effective.get("severity")),
                        file_path=finding.get("file_path", ""),
                        detected_at=_parse_timestamp(finding.get("timestamp")) or started_at,
                        triaged_at=completed_at if finding_id in triaged else None,
                        suppressed=is_suppressed,
                        suppression_reason=SUPPRESSION_REASON if is_suppressed else None,
                    ),
                    scan_id=scan_id,
                )

            recorded_tickets = 0
            ticket_by_finding: dict[str, dict[str, Any]] = {}
            for ticket in tickets:
                key = ticket.get("key", "")
                if not key or key == FAILED_TICKET_KEY or not ticket.get("finding_id"):
                    continue
                # The list is Jira-first in dual-write mode; keep the historic
                # Jira key as the dashboard's canonical ticket reference.
                ticket_by_finding.setdefault(ticket["finding_id"], ticket)
            for finding_id, ticket in ticket_by_finding.items():
                self.metrics_store.update_finding_ticket(
                    finding_id=finding_id,
                    ticket_key=ticket.get("key", ""),
                    ticket_created_at=_parse_timestamp(ticket.get("created_at")) or now,
                )
                recorded_tickets += 1

            recorded_fixes = 0
            failed_fixes = 0
            for action in actions:
                if action.get("action_type") != ActionType.FIX.value:
                    continue
                details = action.get("details") or {}
                finding_id = details.get("finding_id")
                if not finding_id:
                    continue
                when = _parse_timestamp(action.get("timestamp")) or now
                succeeded = bool(action.get("success"))
                self.metrics_store.update_finding_fix(
                    finding_id=finding_id,
                    fix_started_at=when,
                    fix_completed_at=when if succeeded else None,
                    pr_url=details.get("pr_url"),
                )
                # Counted apart because they mean different things. A fix whose
                # push failed leaves `fix_completed_at` NULL in the database,
                # so a single "fixes" figure that included it disagreed with the
                # rows it had just written.
                if succeeded:
                    recorded_fixes += 1
                else:
                    failed_fixes += 1

            logger.info(
                "Recorded run in metrics store",
                scan_id=scan_id,
                findings=len(raw_findings),
                suppressed=len(suppressed_ids),
                tickets=recorded_tickets,
                fixes=recorded_fixes,
                fixes_failed=failed_fixes,
            )

        except Exception as e:
            # Reporting must never fail a run that already did its work.
            logger.error("Failed to record metrics", error=str(e))

    # -------------------------------------------------------------------------
    # Public API
    # -------------------------------------------------------------------------

    async def close(self) -> None:
        """Release clients owned by a short-lived pipeline run."""
        await self.jira_client.close()
        await self.llm_client.close()
        if self.git_client.github_client is not None:
            await self.git_client.github_client.close()

    async def run(self, commit_info: dict[str, Any], changed_files: list[dict[str, Any]]) -> AgentState:
        """Run the full CRA compliance workflow.

        Args:
            commit_info: Commit information.
            changed_files: List of file changes.

        Returns:
            Final agent state with all results.
        """
        # Initialize state
        initial_state: AgentState = {
            "commit_info": commit_info,
            "changed_files": changed_files,
            "raw_findings": [],
            "filtered_findings": [],
            "triaged_findings": [],
            "jira_tickets": [],
            "actions": [],
            "errors": [],
            "scan_started_at": "",
            "scan_completed_at": None,
        }

        logger.info(
            "Starting CRA workflow",
            commit=commit_info.get("hash", "")[:7],
            files=len(changed_files),
        )

        # Run the graph
        final_state = await self.graph.ainvoke(initial_state)

        # Record the run for the dashboard. Done here rather than in a node so
        # it happens exactly once no matter which branch the graph ended on.
        self._record_metrics(final_state)

        logger.info(
            "CRA workflow completed",
            commit=commit_info.get("hash", "")[:7],
            findings=len(final_state.get("triaged_findings", [])),
            tickets=len(final_state.get("jira_tickets", [])),
        )

        return final_state
