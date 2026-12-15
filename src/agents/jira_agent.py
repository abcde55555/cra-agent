"""Jira Agent — creates and manages Jira tickets for vulnerabilities.

This agent:
- Creates Jira tickets for triaged findings
- Attaches scan evidence and context
- Sets appropriate priority, labels, and components
- Updates tickets based on agent actions
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from src.core.finding_identity import finding_fingerprint
from src.core.models import JiraTicket, TriagedFinding
from src.utils.http import describe_error
from src.utils.logger import get_logger

if TYPE_CHECKING:
    from src.integrations.jira_client import JiraClient

logger = get_logger(__name__)

# Label prefix tying a ticket to a stable finding fingerprint. Shared with the
# webhook handler; finding IDs remain commit-scoped in the metrics database.
FINDING_LABEL_PREFIX = "cra-finding-"


class JiraAgent:
    """Creates and manages Jira tickets for vulnerability findings.

    Responsibilities:
    - Create tickets with structured descriptions
    - Attach scan evidence (JSON + human-readable)
    - Set priority, labels, and components
    - Update tickets with fix status
    """

    def __init__(
        self,
        jira_client: JiraClient,
        project_key: str = "CRA",
        issue_type: str = "Bug",
        default_labels: list[str] | None = None,
        component: str = "Security",
    ) -> None:
        """Initialize the Jira agent.

        Args:
            jira_client: Jira API client.
            project_key: Jira project key.
            issue_type: Default issue type.
            default_labels: Default labels to apply.
            component: Default component.
        """
        self.jira_client = jira_client
        self.project_key = project_key
        self.issue_type = issue_type
        self.default_labels = default_labels or ["cra-agent", "security", "vulnerability"]
        self.component = component
        logger.info("Jira agent initialized", project=project_key)

    async def create_ticket(self, finding: TriagedFinding) -> JiraTicket:
        """Create a Jira ticket for a single finding.

        Re-running a commit must not file the same finding twice: finding ids
        are derived from the scanner, vulnerability, file, line and commit, so
        a re-scan produces identical ids. Each ticket carries a label naming
        its finding, and an existing ticket for that finding is reused instead
        of duplicated.

        Args:
            finding: The triaged finding to create a ticket for.

        Returns:
            Created JiraTicket object.
        """
        logger.info(
            "Creating Jira ticket",
            finding_id=finding.id,
            vuln_id=finding.vuln_id,
            severity=finding.triage.severity.value,
        )

        # Build ticket content
        summary = self._build_summary(finding)
        description = self._build_description(finding)
        priority = self._map_severity_to_priority(finding.triage.severity.value)
        labels = self._build_labels(finding)

        existing = await self._find_existing_ticket(finding)
        if existing:
            logger.info(
                "Ticket already exists for this finding, reusing it",
                key=existing.get("key"),
                finding_id=finding.id,
            )
            key = existing.get("key", "")
            return JiraTicket(
                key=key,
                finding_id=finding.id,
                title=summary,
                status=(existing.get("fields", {}).get("status") or {}).get("name", "Open"),
                url=f"{self.jira_client.base_url}/browse/{key}",
                priority=priority,
                labels=labels,
            )

        try:
            # Create the issue
            issue = await self.jira_client.create_issue(
                project_key=self.project_key,
                issue_type=self.issue_type,
                summary=summary,
                description=description,
                priority=priority,
                labels=labels,
                component=self.component,
            )

            # Attach evidence
            await self._attach_evidence(issue["key"], finding)

            ticket = JiraTicket(
                key=issue["key"],
                finding_id=finding.id,
                title=summary,
                status=issue.get("status", "Open"),
                url=issue["url"],
                priority=priority,
                labels=labels,
            )

            logger.info(
                "Jira ticket created",
                key=ticket.key,
                url=ticket.url,
            )

            return ticket

        except Exception as e:
            logger.error(
                "Failed to create Jira ticket",
                finding_id=finding.id,
                error=describe_error(e),
            )
            # Return a placeholder ticket
            return JiraTicket(
                key="FAILED",
                finding_id=finding.id,
                title=summary,
                status="Error",
                url="",
                priority=priority,
                labels=labels,
            )

    async def create_tickets(self, findings: list[TriagedFinding]) -> list[JiraTicket]:
        """Create Jira tickets for multiple findings.

        Args:
            findings: List of triaged findings.

        Returns:
            List of created JiraTicket objects.
        """
        logger.info("Creating Jira tickets", count=len(findings))

        tickets: list[JiraTicket] = []
        tickets_by_fingerprint: dict[str, JiraTicket] = {}
        deduplicated = 0

        for finding in findings:
            fingerprint = finding_fingerprint(finding)
            existing = tickets_by_fingerprint.get(fingerprint)
            if existing:
                ticket = existing.model_copy(update={"finding_id": finding.id})
                deduplicated += 1
            else:
                ticket = await self.create_ticket(finding)
                tickets_by_fingerprint[fingerprint] = ticket
            tickets.append(ticket)

        successful = sum(1 for t in tickets if t.key != "FAILED")
        logger.info(
            "Ticket creation completed",
            total=len(tickets),
            unique_findings=len(tickets_by_fingerprint),
            deduplicated=deduplicated,
            successful=successful,
            failed=len(tickets) - successful,
        )

        return tickets

    async def update_ticket(
        self,
        ticket_key: str,
        comment: str | None = None,
        status: str | None = None,
        labels: list[str] | None = None,
    ) -> bool:
        """Update an existing Jira ticket.

        Args:
            ticket_key: Jira issue key.
            comment: Comment to add.
            status: New status to transition to.
            labels: Labels to add.

        Returns:
            True if update succeeded.
        """
        logger.info("Updating Jira ticket", key=ticket_key)

        try:
            if comment:
                await self.jira_client.add_comment(ticket_key, comment)

            if status:
                await self.jira_client.transition_issue(ticket_key, status)

            if labels:
                await self.jira_client.add_labels(ticket_key, labels)

            logger.info("Jira ticket updated", key=ticket_key)
            return True

        except Exception as e:
            logger.error("Failed to update Jira ticket", key=ticket_key, error=str(e))
            return False

    def _build_summary(self, finding: TriagedFinding) -> str:
        """Build ticket summary.

        Args:
            finding: The finding.

        Returns:
            Ticket summary string.
        """
        vuln_id = finding.vuln_id or finding.id[:8]
        return f"[{finding.triage.severity.value.upper()}] {vuln_id}: {finding.title[:80]}"

    def _build_description(self, finding: TriagedFinding) -> str:
        """Build ticket description in Jira markup.

        Args:
            finding: The finding.

        Returns:
            Formatted description string.
        """
        lines = [
            f"h2. Vulnerability: {finding.vuln_id or finding.id}",
            "",
            f"*Severity*: {finding.triage.severity.value}",
            f"*Exploitability*: {finding.triage.exploitability.value}",
            f"*Scanner*: {finding.scanner}",
            f"*Repository*: {finding.metadata.get('repository', '')}",
            # Inline monospace is {{...}} in Jira wiki markup. {code} is the
            # *block* macro, and using it inline leaves the markers visible as
            # literal text — visible in CRA-12, filed before this was fixed.
            f"*File*: {{{{{finding.file_path}}}}}",
            f"*Lines*: {finding.line_start}-{finding.line_end}",
            "",
            "h3. Description",
            finding.description,
            "",
            "h3. Code Snippet",
            "{code}",
            finding.code_snippet or "N/A",
            "{code}",
            "",
            "h3. Triage Assessment",
            f"*Recommended Action*: {finding.triage.recommended_action.value}",
            f"*Reasoning*: {finding.triage.reasoning}",
            "",
        ]

        if finding.triage.fix_suggestion:
            lines.extend(
                [
                    "h3. Suggested Fix",
                    finding.triage.fix_suggestion,
                    "",
                ]
            )

        if finding.cra_mapping:
            lines.extend(
                [
                    "h3. CRA Compliance Mapping",
                    ", ".join(finding.cra_mapping),
                    "",
                ]
            )

        lines.extend(
            [
                "----",
                "_Created by CRA-AGENT_",
            ]
        )

        return "\n".join(lines)

    def _map_severity_to_priority(self, severity: str) -> str:
        """Map severity level to Jira priority.

        Args:
            severity: Severity level string.

        Returns:
            Jira priority string.
        """
        priority_map = {
            "critical": "Highest",
            "high": "High",
            "medium": "Medium",
            "low": "Low",
            "info": "Lowest",
        }
        return priority_map.get(severity, "Medium")

    @staticmethod
    def finding_label(finding: TriagedFinding) -> str:
        """Return the label that ties a ticket to its finding.

        Args:
            finding: The finding.

        Returns:
            A label Jira accepts (no whitespace).
        """
        return f"{FINDING_LABEL_PREFIX}{finding_fingerprint(finding)}"

    async def _find_existing_ticket(self, finding: TriagedFinding) -> dict[str, Any] | None:
        """Look for a ticket already filed for this finding.

        Args:
            finding: The finding to look up.

        Returns:
            The existing issue, or None when there is none or Jira cannot be
            searched (in which case creating a ticket is the safer default).
        """
        jql = f'project = "{self.project_key}" AND labels = "{self.finding_label(finding)}"'
        try:
            issues = await self.jira_client.search_issues(jql, max_results=1)
        except Exception as e:
            logger.warning(
                "Could not check for an existing ticket, creating a new one",
                finding_id=finding.id,
                error=str(e),
            )
            return None
        return issues[0] if issues else None

    def _build_labels(self, finding: TriagedFinding) -> list[str]:
        """Build labels for the ticket.

        Jira rejects a label containing whitespace, so a vuln_id is only used
        verbatim when it already is a bare identifier. Otherwise the leading
        identifier is kept (a CWE id, say) and the rest of the description is
        dropped — it is already in the ticket description.

        Args:
            finding: The finding.

        Returns:
            List of labels.
        """
        labels = list(self.default_labels)
        labels.append(f"severity-{finding.triage.severity.value}")
        labels.append(f"scanner-{finding.scanner}")
        # Ties the ticket to its finding so a re-run can find it again.
        labels.append(self.finding_label(finding))

        if finding.vuln_id:
            label = self._as_label(finding.vuln_id)
            if label:
                labels.append(label)

        # Add CRA mapping labels
        for cra in finding.cra_mapping:
            if cra != "none":
                labels.append(f"cra-{cra}")

        return labels

    @staticmethod
    def _as_label(value: str) -> str:
        """Turn a vulnerability identifier into a usable Jira label.

        Args:
            value: Raw identifier, e.g. "CVE-2024-1234" or a CWE description.

        Returns:
            A label, or "" when nothing usable remains.
        """
        cleaned = value.strip().lower()

        if not any(char.isspace() for char in cleaned):
            return cleaned

        # A description rather than an identifier: keep the leading token,
        # which is the identifier part for the shape the scanners emit
        # ("CWE-78: Improper Neutralization of ...").
        head = cleaned.split(":", 1)[0].strip()
        return head if head and not any(char.isspace() for char in head) else ""

    async def _attach_evidence(self, ticket_key: str, finding: TriagedFinding) -> None:
        """Attach scan evidence to a ticket.

        Args:
            ticket_key: Jira issue key.
            finding: The finding with evidence.
        """
        try:
            # Attach JSON evidence

            evidence = finding.model_dump_json(indent=2)
            await self.jira_client.attach_file(
                ticket_key,
                filename=f"finding-{finding.id}.json",
                content=evidence,
            )

            logger.debug("Attached evidence", ticket=ticket_key, finding_id=finding.id)

        except Exception as e:
            logger.warning("Failed to attach evidence", ticket=ticket_key, error=str(e))
