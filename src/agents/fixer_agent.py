"""Fixer Agent — auto-generates and applies vulnerability fixes.

This agent uses LLM to:
- Generate code fixes for vulnerabilities
- Create git branches for fixes
- Apply patches to the codebase
- Open pull requests with fix descriptions
"""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import TYPE_CHECKING

from src.core.diff_analyzer import EXTENSION_TO_LANGUAGE
from src.core.models import Action, ActionType, JiraTicket, TriagedFinding
from src.utils.logger import get_logger

if TYPE_CHECKING:
    from pathlib import Path

    from src.agents.scanner_agent import ScannerAgent
    from src.integrations.git_client import GitClient
    from src.integrations.llm_client import LLMClient

logger = get_logger(__name__)


FIX_PROMPT_TEMPLATE = """You are a security expert fixing a vulnerability in code.

## Vulnerability Details
- **Type**: {vuln_type}
- **Severity**: {severity}
- **File**: {file_path}
- **Lines**: {line_start}-{line_end}
- **Description**: {description}
- **Fix Suggestion**: {fix_suggestion}

## Current Code
```{language}
{code_snippet}
```

## Your Task
Provide a JSON response with the fixed code:

```json
{{
  "fixed_code": "The complete fixed code block",
  "explanation": "Explanation of what was changed and why",
  "confidence": 0.0-1.0
}}
```

Respond ONLY with the JSON object, no additional text.
"""


class FixerAgent:
    """Auto-generates and applies vulnerability fixes.

    Uses LLM to generate code fixes, creates branches, applies patches,
    and opens pull requests.
    """

    def __init__(
        self,
        repo_path: Path,
        llm_client: LLMClient,
        git_client: GitClient,
        scanner_agent: ScannerAgent | None = None,
        branch_prefix: str = "cra-agent/fix-",
    ) -> None:
        """Initialize the fixer agent.

        Args:
            repo_path: Path to the git repository.
            llm_client: LLM client for code generation.
            git_client: Git operations client.
            branch_prefix: Prefix for fix branches.
        """
        self.repo_path = repo_path
        self.llm_client = llm_client
        self.git_client = git_client
        self.scanner_agent = scanner_agent
        self.branch_prefix = branch_prefix
        logger.info("Fixer agent initialized")

    async def fix_finding(
        self,
        finding: TriagedFinding,
        jira_ticket: JiraTicket | None = None,
    ) -> Action:
        """Generate and apply a fix for a single finding.

        Args:
            finding: The triaged finding to fix.
            jira_ticket: Associated Jira ticket (optional).

        Returns:
            Action describing the fix attempt.
        """
        logger.info(
            "Fixing finding",
            finding_id=finding.id,
            vuln_id=finding.vuln_id,
            file=finding.file_path,
        )

        branch_name = f"{self.branch_prefix}{finding.id[:8]}"
        patch_applied = False
        try:
            # Generate fix using LLM
            fix_result = await self._generate_fix(finding)

            if not fix_result.get("fixed_code"):
                return Action(
                    action_type=ActionType.FIX,
                    description=f"Failed to generate fix for {finding.id}",
                    details={"finding_id": finding.id, "error": "No fix generated"},
                    success=False,
                    error="LLM did not generate a fix",
                )

            # Create branch and apply fix
            await self.git_client.create_branch(branch_name)

            # Apply the fix. apply_fix reports whether it replaced anything, so
            # a no-op must stop here — committing and opening a pull request
            # without a change would produce an empty diff.
            applied = await self.git_client.apply_fix(
                file_path=finding.file_path,
                old_code=self._code_at_location(finding),
                new_code=fix_result["fixed_code"],
            )
            if not applied:
                return Action(
                    action_type=ActionType.FIX,
                    description=f"Failed to apply fix for {finding.id}",
                    details={"finding_id": finding.id, "error": "Fix did not apply", "branch": branch_name},
                    success=False,
                    error="The generated fix did not match the code at the finding's location",
                )
            patch_applied = True

            # A syntactically tidy patch is not proof that it resolved the
            # issue. Re-run the configured scanners against the changed file
            # before any commit or network write.
            if self.scanner_agent:
                remaining = await self.scanner_agent.scan_files([finding.file_path])
                verification_failed = bool(self.scanner_agent.errors)
                same_finding = any(
                    item.scanner == finding.scanner
                    and item.file_path == finding.file_path
                    and (
                        item.vuln_id == finding.vuln_id
                        if finding.vuln_id
                        else item.title.strip().lower() == finding.title.strip().lower()
                    )
                    for item in remaining
                )
                if verification_failed or same_finding:
                    await self.git_client.discard_fix(self.git_client.default_branch, [finding.file_path])
                    patch_applied = False
                    reason = (
                        "; ".join(self.scanner_agent.errors)
                        if verification_failed
                        else "the original finding is still present after the change"
                    )
                    return Action(
                        action_type=ActionType.FIX,
                        description=f"Fix verification failed for {finding.id}",
                        details={"finding_id": finding.id, "branch": branch_name},
                        success=False,
                        error=reason,
                    )

            # Commit the fix
            commit_message = f"fix: {finding.title}\n\nFixes: {finding.vuln_id or finding.id}"
            if jira_ticket:
                commit_message += f"\nJira: {jira_ticket.key}"

            await self.git_client.commit(commit_message, paths=[finding.file_path])

            # Push the branch and open a pull request. Both can fail without
            # the local edit having failed, so the action's success reflects
            # whether the change actually reached a pull request — reporting
            # success here would hide a lost fix behind a green result.
            pr_url = await self.git_client.create_pull_request(
                branch_name=branch_name,
                title=f"Fix: {finding.title}",
                body=self._build_pr_description(finding, fix_result, jira_ticket),
            )

            details = {
                "finding_id": finding.id,
                "branch": branch_name,
                "pr_url": pr_url,
                "explanation": fix_result.get("explanation", ""),
            }

            if not pr_url:
                logger.error(
                    "Fix applied locally but no pull request was opened",
                    finding_id=finding.id,
                    branch=branch_name,
                )
                return Action(
                    action_type=ActionType.FIX,
                    description=f"Applied a fix for {finding.id} but opened no pull request",
                    details=details,
                    success=False,
                    error="The branch was not pushed, so no pull request was opened",
                )

            logger.info(
                "Fix applied successfully",
                finding_id=finding.id,
                branch=branch_name,
                pr_url=pr_url,
            )

            return Action(
                action_type=ActionType.FIX,
                description=f"Fixed {finding.vuln_id or finding.id} in {finding.file_path}",
                details=details,
                success=True,
            )

        except Exception as e:
            if patch_applied:
                try:
                    await self.git_client.discard_fix(self.git_client.default_branch, [finding.file_path])
                except Exception as cleanup_error:
                    logger.error("Could not discard unverified fix", finding_id=finding.id, error=str(cleanup_error))
            logger.error("Fix failed", finding_id=finding.id, error=str(e))
            return Action(
                action_type=ActionType.FIX,
                description=f"Failed to fix {finding.id}",
                details={"finding_id": finding.id},
                success=False,
                error=str(e),
            )

    async def fix_findings(
        self,
        findings: list[TriagedFinding],
        jira_tickets: list[JiraTicket],
    ) -> list[Action]:
        """Fix multiple findings.

        Args:
            findings: List of triaged findings to fix.
            jira_tickets: List of associated Jira tickets.

        Returns:
            List of actions describing fix attempts.
        """
        logger.info("Fixing findings", count=len(findings))

        # Create ticket lookup
        ticket_lookup = {t.finding_id: t for t in jira_tickets}

        actions: list[Action] = []

        for finding in findings:
            ticket = ticket_lookup.get(finding.id)
            action = await self.fix_finding(finding, ticket)
            actions.append(action)

        successful = sum(1 for a in actions if a.success)
        logger.info(
            "Fix batch completed",
            total=len(actions),
            successful=successful,
            failed=len(actions) - successful,
        )

        return actions

    async def _generate_fix(self, finding: TriagedFinding) -> dict:
        """Generate a fix using LLM.

        Args:
            finding: The finding to fix.

        Returns:
            Dict with fixed_code and explanation.
        """
        prompt = FIX_PROMPT_TEMPLATE.format(
            vuln_type=finding.scanner,
            severity=finding.triage.severity.value,
            file_path=finding.file_path,
            line_start=finding.line_start,
            line_end=finding.line_end,
            description=finding.description,
            fix_suggestion=finding.triage.fix_suggestion or "Use best practices",
            language=self._language_for(finding.file_path),
            code_snippet=finding.code_snippet or "# Code not available",
        )

        try:
            response = await self.llm_client.generate_json(prompt)
            return response
        except Exception as e:
            logger.error("LLM fix generation failed", error=str(e))
            return {}

    def _language_for(self, file_path: str) -> str:
        """Derive a language name from a file path for the fix prompt.

        Findings carry a file path but no extension field, so this reads the
        suffix and looks it up in the same map the diff analyzer uses.

        Args:
            file_path: Path of the file the finding is in.

        Returns:
            Language name, or "text" when the extension is unknown.
        """
        suffix = PurePosixPath(file_path).suffix.lower()
        return EXTENSION_TO_LANGUAGE.get(suffix, "text")

    def _code_at_location(self, finding: TriagedFinding) -> str:
        """Return the file's actual code at the finding's location.

        `code_snippet` cannot be used as the replacement target: the secrets
        scanner masks the secret inside it, so it never matches the file, and
        other scanners may truncate it. Reading the line range from the working
        tree gives the text that is really there.

        Args:
            finding: The finding to locate.

        Returns:
            The code at the finding's line range, or its snippet when the
            location is unknown.
        """
        if finding.line_start < 1:
            return finding.code_snippet

        try:
            lines = (self.repo_path / finding.file_path).read_text().splitlines()
        except OSError as e:
            logger.warning(
                "Cannot read file for fix, falling back to the finding's snippet",
                file=finding.file_path,
                error=str(e),
            )
            return finding.code_snippet

        end = max(finding.line_end, finding.line_start)
        selected = lines[finding.line_start - 1 : end]

        if not selected:
            logger.warning(
                "Finding location is outside the file, falling back to its snippet",
                file=finding.file_path,
                line=finding.line_start,
                file_lines=len(lines),
            )
            return finding.code_snippet

        return "\n".join(selected)

    def _build_pr_description(
        self,
        finding: TriagedFinding,
        fix_result: dict,
        jira_ticket: JiraTicket | None,
    ) -> str:
        """Build pull request description.

        Args:
            finding: The finding being fixed.
            fix_result: The fix result from LLM.
            jira_ticket: Associated Jira ticket.

        Returns:
            PR description markdown.
        """
        lines = [
            f"# Fix: {finding.title}",
            "",
            f"**Vulnerability**: {finding.vuln_id or finding.id}",
            f"**Severity**: {finding.triage.severity.value}",
            f"**File**: `{finding.file_path}`",
            "",
            "## Description",
            finding.description,
            "",
            "## Fix Applied",
            fix_result.get("explanation", "No explanation provided"),
            "",
        ]

        if jira_ticket:
            lines.extend(
                [
                    "## Related Ticket",
                    f"[{jira_ticket.key}]({jira_ticket.url})",
                    "",
                ]
            )

        lines.extend(
            [
                "## CRA Compliance",
                f"This fix addresses CRA requirements: {', '.join(finding.cra_mapping)}",
                "",
                "---",
                "*Automated fix generated by CRA-AGENT*",
            ]
        )

        return "\n".join(lines)
