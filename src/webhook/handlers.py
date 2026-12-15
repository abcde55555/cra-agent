"""Jira webhook event handlers.

Processes Jira webhook events and routes them to appropriate actions:
- Issue transitions (Ignore → suppress, Fix Required → fix)
- Comments (parse commands)
- Status changes
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from src.agents.jira_agent import FINDING_LABEL_PREFIX
from src.core.models import JiraWebhookEvent
from src.utils.logger import get_logger

if TYPE_CHECKING:
    from src.analytics.metrics_store import MetricsStore
    from src.integrations.git_client import GitClient
    from src.integrations.jira_client import JiraClient
    from src.integrations.llm_client import LLMClient
    from src.scanners.suppression_store import SuppressionStore

logger = get_logger(__name__)


# Transition names that trigger suppression.
#
# Jira localises workflow state names, so a site running in Chinese sends
# 已完成 / 已拒绝 rather than "Done" / "Rejected" and an English-only list
# matches nothing — the webhook fired, nothing happened, and the log said
# "unrecognized transition". Each entry is checked as a substring of the
# transition name, so both spellings are listed. Matching is lowercase, which
# only affects the Latin entries.
SUPPRESS_TRANSITIONS = {
    # English
    "won't fix",
    "wont fix",
    "ignore",
    "known issue",
    "duplicate",
    "rejected",
    "false positive",
    "accepted risk",
    # 中文（Jira 中文站点的常见状态名）
    "不修复",
    "不予修复",
    "忽略",
    "已知问题",
    "重复",
    "已拒绝",
    "拒绝",
    "误报",
    "已接受风险",
    "接受风险",
    "不会修复",
}

# Transition names that trigger fix workflow
FIX_TRANSITIONS = {
    # English
    "fix required",
    "to do",
    "in progress",
    "start fix",
    # 中文
    "需要修复",
    "待办",
    "进行中",
    "开始修复",
    "处理中",
}

# Transition names that trigger re-scan
RESCAN_TRANSITIONS = {
    # English
    "reopened",
    "reopen",
    # 中文
    "重新打开",
    "重开",
    "已重新打开",
}


class JiraWebhookHandler:
    """Handles Jira webhook events and routes to appropriate actions.

    Responsibilities:
    - Parse webhook payloads
    - Route transitions to suppress/fix/rescan actions
    - Update suppression store based on Jira decisions
    - Trigger fix workflows
    """

    def __init__(
        self,
        jira_client: JiraClient,
        llm_client: LLMClient,
        git_client: GitClient,
        suppression_store: SuppressionStore,
        metrics_store: MetricsStore | None = None,
    ) -> None:
        """Initialize the webhook handler.

        Args:
            jira_client: Jira API client.
            llm_client: LLM client.
            git_client: Git operations client.
            suppression_store: Suppression rules store.
            metrics_store: Optional finding records. Given one, a suppression is
                also reflected on the findings already recorded, so the
                dashboard's suppressed count matches the rules that exist.
        """
        self.jira_client = jira_client
        self.llm_client = llm_client
        self.git_client = git_client
        self.suppression_store = suppression_store
        self.metrics_store = metrics_store

        logger.info("Jira webhook handler initialized")

    async def handle_event(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Handle a Jira webhook event.

        Args:
            payload: Raw webhook payload.

        Returns:
            Result dict with action taken.
        """
        # Parse the webhook event
        event = self._parse_event(payload)

        logger.info(
            "Processing webhook event",
            webhook_event=event.webhook_event,
            issue_key=event.issue_key,
            transition=event.transition_name,
        )

        # Route based on event type
        if event.webhook_event == "jira:issue_updated":
            return await self._handle_issue_updated(event)
        elif event.webhook_event == "comment_created":
            return await self._handle_comment_created(event)
        elif event.webhook_event == "jira:issue_created":
            return await self._handle_issue_created(event)
        else:
            logger.debug("Ignoring webhook event", webhook_event=event.webhook_event)
            return {"action": "ignored", "reason": "unsupported event type"}

    def _parse_event(self, payload: dict[str, Any]) -> JiraWebhookEvent:
        """Parse webhook payload into JiraWebhookEvent.

        Args:
            payload: Raw webhook payload.

        Returns:
            Parsed JiraWebhookEvent.
        """
        webhook_event = payload.get("webhookEvent", "")

        # Extract issue information
        issue = payload.get("issue", {})
        issue_key = issue.get("key", "")
        issue_id = issue.get("id", "")

        # Extract transition information
        transition_name = None
        changelog = payload.get("changelog", {})
        items = changelog.get("items", [])

        for item in items:
            if item.get("field") == "status":
                transition_name = item.get("toString", "")
                break

        # Extract comment information
        comment_body = None
        comment = payload.get("comment", {})
        if comment:
            comment_body = comment.get("body", "")

        # Extract user information
        user = payload.get("user", {})
        user_name = user.get("displayName", "")
        user_email = user.get("emailAddress", "")

        return JiraWebhookEvent(
            webhook_event=webhook_event,
            issue_key=issue_key,
            issue_id=issue_id,
            transition_name=transition_name,
            comment_body=comment_body,
            user_name=user_name,
            user_email=user_email,
            changelog_items=items,
            raw_payload=payload,
        )

    async def _handle_issue_updated(self, event: JiraWebhookEvent) -> dict[str, Any]:
        """Handle issue update events.

        Routes to suppress/fix/rescan based on transition.

        Args:
            event: Parsed webhook event.

        Returns:
            Result dict.
        """
        if not event.transition_name:
            return {"action": "ignored", "reason": "no transition"}

        transition_lower = event.transition_name.lower()

        # Check for suppress transitions
        if any(t in transition_lower for t in SUPPRESS_TRANSITIONS):
            return await self._handle_suppress(event)

        # Check for fix transitions
        if any(t in transition_lower for t in FIX_TRANSITIONS):
            return await self._handle_fix(event)

        # Check for rescan transitions
        if any(t in transition_lower for t in RESCAN_TRANSITIONS):
            return await self._handle_rescan(event)

        return {"action": "ignored", "reason": "unrecognized transition"}

    async def _handle_suppress(self, event: JiraWebhookEvent) -> dict[str, Any]:
        """Handle suppression transition.

        Adds a suppression rule for the vulnerability.

        Args:
            event: Parsed webhook event.

        Returns:
            Result dict.
        """
        logger.info(
            "Processing suppress transition",
            issue_key=event.issue_key,
            transition=event.transition_name,
        )

        # Get issue details to extract vulnerability ID
        try:
            issue = await self.jira_client.get_issue(event.issue_key)
            vuln_id = self._extract_vuln_id_from_issue(issue)
            repository = self._extract_repository_from_issue(issue)

            if not vuln_id:
                logger.warning("Could not extract vuln_id from issue", issue_key=event.issue_key)
                return {"action": "suppress", "status": "failed", "reason": "no vuln_id"}

            # Add suppression
            suppression = self.suppression_store.add_suppression(
                vuln_id=vuln_id,
                reason=f"Suppressed via Jira: {event.transition_name}",
                jira_issue_key=event.issue_key,
                created_by=event.user_name or "jira-webhook",
                repository=repository,
            )

            # Reflect it on the findings already recorded. The suppression store
            # is consulted when scanning, so a rule only affects future scans;
            # without this the findings in the dashboard kept reporting as
            # unsuppressed and its count stayed at zero however many rules
            # existed.
            marked = 0
            if self.metrics_store is not None:
                marked = self.metrics_store.suppress_findings_by_vuln(
                    vuln_id,
                    f"Suppressed via Jira {event.issue_key}",
                    repository=repository,
                )
                logger.info("Marked recorded findings as suppressed", vuln_id=vuln_id, findings=marked)

            # Add comment to Jira confirming suppression
            await self.jira_client.add_comment(
                event.issue_key,
                f"CRA-AGENT: Suppression rule added for {vuln_id}. Future scans will ignore this vulnerability.",
            )

            logger.info(
                "Suppression added via webhook",
                vuln_id=vuln_id,
                issue_key=event.issue_key,
            )

            return {
                "action": "suppress",
                "status": "success",
                "vuln_id": vuln_id,
                "suppression_id": suppression.id,
                "findings_marked": marked,
            }

        except Exception as e:
            logger.error("Suppress handling failed", error=str(e))
            return {"action": "suppress", "status": "error", "error": str(e)}

    async def _handle_fix(self, event: JiraWebhookEvent) -> dict[str, Any]:
        """Handle fix transition.

        KNOWN GAP — no automated fix path is wired for webhook-triggered fixes.
        A complete implementation would: locate the original finding, run
        ``FixerAgent`` on it, open a pull request, and write the PR link back to
        the ticket. None of that exists here, so this handler only identifies
        the vulnerability and records that the transition happened.

        It deliberately posts no Jira comment. It used to comment "Fix workflow
        initiated … A pull request will be created shortly", which was visible
        to the customer and promised a pull request that nothing would ever
        open. Until the pipeline above exists, any comment would be either
        false or noise — FIX_TRANSITIONS includes everyday states like
        "to do" / "in progress" / 待办 / 进行中, so it would also fire on
        ordinary workflow edits.

        Args:
            event: Parsed webhook event.

        Returns:
            Result dict. ``status`` is ``"not_implemented"`` rather than
            ``"initiated"``, so callers are not told work has started when it
            has not.
        """
        logger.info(
            "Processing fix transition",
            issue_key=event.issue_key,
            transition=event.transition_name,
        )

        try:
            # Get issue details
            issue = await self.jira_client.get_issue(event.issue_key)
            vuln_id = self._extract_vuln_id_from_issue(issue)

            if not vuln_id:
                return {"action": "fix", "status": "failed", "reason": "no vuln_id"}

            # No comment is written to the issue; see the docstring. The
            # transition is recorded in the log only.
            logger.warning(
                "Fix transition acknowledged but no automated fix workflow exists",
                vuln_id=vuln_id,
                issue_key=event.issue_key,
                transition=event.transition_name,
            )

            return {
                "action": "fix",
                "status": "not_implemented",
                "reason": "no automated fix workflow is wired for webhook-triggered fixes",
                "vuln_id": vuln_id,
                "issue_key": event.issue_key,
            }

        except Exception as e:
            logger.error("Fix handling failed", error=str(e))
            return {"action": "fix", "status": "error", "error": str(e)}

    async def _handle_rescan(self, event: JiraWebhookEvent) -> dict[str, Any]:
        """Handle rescan transition.

        Triggers a re-scan for the vulnerability.

        Undoes what ``_handle_suppress`` did: removes this ticket's rule from
        the suppression store and, when nothing else still suppresses the
        vulnerability, clears the mark from the recorded findings. Missing that
        second half left the findings marked suppressed — the rule was gone so a
        scan reported the vulnerability again, while the dashboard still showed
        it as suppressed and its suppressed count never dropped.

        Args:
            event: Parsed webhook event.

        Returns:
            Result dict, including how many findings were un-marked and how many
            suppression rules are still in force afterwards.
        """
        logger.info(
            "Processing rescan transition",
            issue_key=event.issue_key,
            transition=event.transition_name,
        )

        try:
            issue = await self.jira_client.get_issue(event.issue_key)
            vuln_id = self._extract_vuln_id_from_issue(issue)

            # Remove any existing suppressions for this vuln
            suppressions = self.suppression_store.get_suppressions_for_vuln(vuln_id or "")
            for suppression in suppressions:
                if suppression.jira_issue_key == event.issue_key:
                    self.suppression_store.remove_suppression(suppression.id)

            # Clear the mark from the findings already recorded — the mirror of
            # the suppress_findings_by_vuln call in _handle_suppress. The
            # suppression store is consulted when scanning, so removing the rule
            # only changes future scans; without this the findings in the
            # dashboard stayed marked suppressed and its count never fell.
            #
            # Only when no rule is left. One vulnerability can be suppressed by
            # several tickets, and reopening one of them does not lift the
            # suppression the others still ask for. Clearing unconditionally
            # made the dashboard report "not suppressed" while scans went on
            # suppressing it — the same asymmetry as the bug above, pointing the
            # other way. The read is taken after the removals above so it sees
            # what actually remains.
            remaining = self.suppression_store.get_suppressions_for_vuln(vuln_id or "")

            cleared = 0
            if self.metrics_store is not None and not remaining:
                cleared = self.metrics_store.unsuppress_findings_by_vuln(vuln_id or "")
                logger.info("Cleared suppressed mark from recorded findings", vuln_id=vuln_id, findings=cleared)
            elif remaining:
                logger.info(
                    "Suppression kept: other tickets still suppress this vulnerability",
                    vuln_id=vuln_id,
                    remaining=len(remaining),
                )

            # Say what actually happened. Claiming the suppression is gone and
            # the vulnerability will be re-scanned would be false whenever
            # another ticket still suppresses it — and this comment is visible
            # in the customer's Jira.
            if remaining:
                comment = (
                    f"CRA-AGENT: Suppression lifted for {event.issue_key} on {vuln_id}, but "
                    f"{len(remaining)} other ticket(s) still suppress this vulnerability, so "
                    f"scans will keep ignoring it."
                )
            else:
                comment = (
                    f"CRA-AGENT: Suppression removed for {vuln_id}. Vulnerability will be re-scanned on next commit."
                )

            await self.jira_client.add_comment(event.issue_key, comment)

            return {
                "action": "rescan",
                "status": "success",
                "vuln_id": vuln_id,
                "findings_cleared": cleared,
                "suppressions_remaining": len(remaining),
            }

        except Exception as e:
            logger.error("Rescan handling failed", error=str(e))
            return {"action": "rescan", "status": "error", "error": str(e)}

    async def _handle_comment_created(self, event: JiraWebhookEvent) -> dict[str, Any]:
        """Handle comment created events.

        Parses commands from comments (e.g., @cra-agent suppress).

        Args:
            event: Parsed webhook event.

        Returns:
            Result dict.
        """
        if not event.comment_body:
            return {"action": "ignored", "reason": "no comment body"}

        comment_lower = event.comment_body.lower()

        # Check for @cra-agent commands
        if "@cra-agent" not in comment_lower:
            return {"action": "ignored", "reason": "no command"}

        # Parse command
        if "suppress" in comment_lower:
            return await self._handle_suppress(event)
        elif "fix" in comment_lower:
            return await self._handle_fix(event)
        elif "rescan" in comment_lower:
            return await self._handle_rescan(event)

        return {"action": "ignored", "reason": "unrecognized command"}

    async def _handle_issue_created(self, event: JiraWebhookEvent) -> dict[str, Any]:
        """Handle issue created events.

        Currently just logs the creation.

        Args:
            event: Parsed webhook event.

        Returns:
            Result dict.
        """
        logger.info("Issue created", issue_key=event.issue_key)
        return {"action": "logged", "issue_key": event.issue_key}

    def _extract_vuln_id_from_issue(self, issue: dict[str, Any]) -> str | None:
        """Extract the vulnerability ID a Jira issue was filed for.

        The agent labels each ticket with the vulnerability it came from, so
        the labels are the authoritative source and are matched against the
        vulnerability IDs actually recorded. Parsing the summary is a fallback
        for issues created by hand.

        Matching on the labels rather than a pattern in the text matters: only
        CVE and CWE identifiers follow a recognisable format. The scanner set
        also produces PYSEC identifiers and bare rule names like `github-pat`,
        and a pattern looking for "CVE-"/"CWE-" returned nothing for nine of
        the ten identifiers in a real database — so a ticket marked "won't fix"
        answered "no vuln_id" and no suppression rule was written.

        Args:
            issue: Jira issue data.

        Returns:
            Vulnerability ID as the scanners record it, or None.
        """
        import re

        fields = issue.get("fields", {})
        labels = [str(label) for label in (fields.get("labels") or [])]

        # Legacy tickets carried the commit-scoped finding ID in this label.
        # New tickets carry a stable fingerprint, so use their vuln label or
        # description below instead of treating that fingerprint as a DB key.
        for label in labels:
            if label.startswith(FINDING_LABEL_PREFIX):
                finding_id = label[len(FINDING_LABEL_PREFIX) :]
                if self.metrics_store is not None:
                    finding = self.metrics_store.get_finding(finding_id)
                    if finding and finding.vuln_id:
                        return finding.vuln_id

        # Otherwise match the labels against the identifiers already recorded.
        # Covers tickets filed before the finding label existed.
        if self.metrics_store is not None:
            known = {
                (f.vuln_id or "").lower(): f.vuln_id for f in self.metrics_store.get_findings(limit=10000) if f.vuln_id
            }
            for label in labels:
                if label.lower() in known:
                    return known[label.lower()]

        # Fall back to the identifier patterns, for a ticket nobody's agent made.
        for text in (fields.get("summary", ""), fields.get("description", "")):
            if isinstance(text, str) and text:
                match = re.search(r"(CVE-\d{4}-\d+|CWE-\d+|PYSEC-\d{4}-\d+|GHSA-[\w-]+)", text)
                if match:
                    return match.group(1)

        return None

    @staticmethod
    def _extract_repository_from_issue(issue: dict[str, Any]) -> str | None:
        """Read the repository slug embedded in an agent-created ticket."""
        import re

        def flatten(value: Any) -> str:
            if isinstance(value, str):
                return value
            if isinstance(value, dict):
                return " ".join(flatten(item) for item in value.values())
            if isinstance(value, list):
                return " ".join(flatten(item) for item in value)
            return ""

        description = flatten((issue.get("fields") or {}).get("description"))
        match = re.search(r"\*?Repository\*?:\s*([\w.-]+/[\w.-]+)", description)
        return match.group(1) if match else None
