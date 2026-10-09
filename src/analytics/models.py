"""Analytics data models for metrics tracking.

These models record what the agent did: which commits were scanned, which
findings came out, and what happened to each one. The few summary figures
that are estimates rather than measurements say so in their names.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

# Coefficients behind `DashboardSummary.estimated_time_saved_hours`.
#
# They are hand-picked, not measured: nothing in this system records how long a
# ticket or a fix actually took, so these stand in for a baseline that was never
# captured. In hours, so the sum needs no further conversion.
ESTIMATE_HOURS_PER_TICKET = 0.25
ESTIMATE_HOURS_PER_FIX = 2.0


class SeverityDistribution(BaseModel):
    """Distribution of findings by severity."""

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0

    @property
    def total(self) -> int:
        """Total findings count."""
        return self.critical + self.high + self.medium + self.low + self.info


class ScanMetrics(BaseModel):
    """Metrics for a single scan operation."""

    scan_id: str = Field(description="Unique scan identifier")
    commit_hash: str = Field(description="Commit that was scanned")
    branch: str = Field(description="Branch name")
    started_at: datetime = Field(description="Scan start time")
    completed_at: datetime | None = Field(default=None, description="Scan completion time")
    duration_seconds: float | None = Field(default=None, description="Scan duration")
    files_scanned: int = Field(default=0, description="Number of files scanned")
    findings_count: int = Field(default=0, description="Total findings detected")
    suppressed_count: int = Field(default=0, description="Findings suppressed")
    severity_distribution: SeverityDistribution = Field(default_factory=SeverityDistribution)
    scanners_used: list[str] = Field(default_factory=list, description="Scanners that ran")
    errors: list[str] = Field(default_factory=list, description="Errors during scan")
    # Set when the scan was skipped because there was nothing to check — a
    # commit that touched only documentation, say. Distinct from `errors`: a
    # repository that changed its README has not failed a security check, so
    # recording a reason here leaves `success` alone and keeps the dashboard's
    # success rate about scans that ran. Absent (`None`) means the scan ran.
    skip_reason: str | None = Field(default=None, description="Why the scan was skipped")

    @property
    def success(self) -> bool:
        """Check if scan completed successfully.

        A skipped scan counts as successful: nothing was checked, so nothing
        failed. `skip_reason` says why there was nothing to do.
        """
        return self.completed_at is not None and len(self.errors) == 0

    @property
    def was_skipped(self) -> bool:
        """Whether the scan was skipped rather than run."""
        return self.skip_reason is not None


class FindingMetrics(BaseModel):
    """Metrics for individual findings lifecycle."""

    finding_id: str = Field(description="Finding identifier")
    vuln_id: str | None = Field(default=None, description="CVE/CWE identifier")
    scanner: str = Field(description="Scanner that detected it")
    severity: str = Field(description="Severity level")
    file_path: str = Field(description="File where found")
    detected_at: datetime = Field(description="When detected")
    triaged_at: datetime | None = Field(default=None, description="When triaged")
    ticket_created_at: datetime | None = Field(default=None, description="When Jira ticket created")
    ticket_key: str | None = Field(default=None, description="Jira ticket key")
    fix_started_at: datetime | None = Field(default=None, description="When fix started")
    fix_completed_at: datetime | None = Field(default=None, description="When fix completed")
    pr_url: str | None = Field(default=None, description="Pull request URL")
    suppressed: bool = Field(default=False, description="Whether suppressed")
    suppression_reason: str | None = Field(default=None, description="Why suppressed")
    time_to_triage_seconds: float | None = Field(default=None)
    time_to_ticket_seconds: float | None = Field(default=None)
    time_to_fix_seconds: float | None = Field(default=None)


class CommitMetrics(BaseModel):
    """Metrics for commit-level analysis."""

    commit_hash: str = Field(description="Commit hash")
    branch: str = Field(description="Branch name")
    author: str = Field(description="Commit author")
    committed_at: datetime = Field(description="Commit timestamp")
    scanned_at: datetime | None = Field(default=None, description="When scanned")
    files_changed: int = Field(default=0, description="Files changed in commit")
    lines_added: int = Field(default=0, description="Lines added")
    lines_removed: int = Field(default=0, description="Lines removed")
    findings_introduced: int = Field(default=0, description="New findings from this commit")
    findings_fixed: int = Field(default=0, description="Findings fixed in this commit")


class DashboardSummary(BaseModel):
    """Summary data for dashboard display."""

    # Current status
    agent_status: str = Field(default="running", description="Agent status")
    last_scan_at: datetime | None = Field(default=None, description="Last scan time")
    active_suppressions: int = Field(default=0, description="Active suppression rules")

    # Today's metrics
    scans_today: int = Field(default=0)
    findings_today: int = Field(default=0)
    tickets_today: int = Field(default=0)
    fixes_today: int = Field(default=0)

    # This week's metrics
    scans_this_week: int = Field(default=0)
    findings_this_week: int = Field(default=0)
    tickets_this_week: int = Field(default=0)
    fixes_this_week: int = Field(default=0)

    # All-time metrics
    total_scans: int = Field(default=0)
    total_findings: int = Field(default=0)
    total_tickets: int = Field(default=0)
    total_fixes: int = Field(default=0)

    # Findings carrying a recorded PR URL. Deliberately not called a merge
    # count: nothing asks GitHub whether a pull request was merged, and when no
    # GitHub App is configured the stored URL can be a compare link rather than
    # a pull request at all.
    findings_with_pr: int = Field(default=0)

    # Derived, not measured. Both are computed from the counts above with fixed
    # coefficients — see ESTIMATE_HOURS_PER_TICKET / ESTIMATE_HOURS_PER_FIX —
    # so they track the agent's own bookkeeping and nothing outside it.
    #
    # `estimated_effectiveness` is the mean of the ticketed and fixed fractions.
    # `roi_percentage` used to sit here and was never computed by anything, so
    # it read as zero everywhere; it is gone rather than filled in with a figure
    # no one could justify.
    estimated_effectiveness: float = Field(default=0.0)
    estimated_time_saved_hours: float = Field(default=0.0)

    # Recent activity
    recent_findings: list[dict[str, Any]] = Field(default_factory=list)
    recent_tickets: list[dict[str, Any]] = Field(default_factory=list)
    recent_fixes: list[dict[str, Any]] = Field(default_factory=list)
