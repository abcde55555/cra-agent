"""Finding filters — one set of controls shared by both findings lists.

The Findings page and the console's findings tab show the same records and
previously offered different, partial filters. This holds the controls and the
predicate so both behave the same and neither drifts.

Filtering is applied in Python over rows already fetched, rather than by
widening the SQL: the store's query supports severity and suppression only,
and the lists are small enough (hundreds of rows) that pushing the rest into
SQLite would add query surface for no measurable gain.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Any

import streamlit as st

# Ordered most severe first, which is also the order results are shown in.
SEVERITIES = ("critical", "high", "medium", "low", "info")

SEVERITY_COLOR = {
    "critical": "red",
    "high": "orange",
    "medium": "yellow",
    "low": "blue",
    "info": "gray",
}

# Ticket/lifecycle states, as a reader would describe them.
STATUSES = {
    "全部": lambda f: True,
    "已建工单": lambda f: bool(f.ticket_key),
    "未建工单": lambda f: not f.ticket_key and not f.suppressed,
    "已修复": lambda f: bool(f.fix_completed_at),
    "已抑制": lambda f: bool(f.suppressed),
    "有 PR": lambda f: bool(f.pr_url),
}

SORTS = {
    "严重度": lambda f: SEVERITIES.index(f.severity) if f.severity in SEVERITIES else len(SEVERITIES),
    "最近发现": lambda f: f.detected_at or datetime.min,
    "最早发现": lambda f: f.detected_at or datetime.max,
    "文件路径": lambda f: f.file_path or "",
}


@dataclass
class FindingFilters:
    """A set of choices describing which findings to show."""

    query: str = ""
    severities: list[str] = field(default_factory=list)
    scanners: list[str] = field(default_factory=list)
    status: str = "全部"
    days: int | None = None
    sort: str = "严重度"

    def matches(self, finding: Any) -> bool:
        """Whether one finding passes every filter.

        Args:
            finding: A FindingMetrics row.

        Returns:
            True when the finding should be shown.
        """
        if self.severities and finding.severity not in self.severities:
            return False
        if self.scanners and finding.scanner not in self.scanners:
            return False

        status_test = STATUSES.get(self.status)
        if status_test and not status_test(finding):
            return False

        if self.days:
            detected = finding.detected_at
            if detected and detected < datetime.now() - timedelta(days=self.days):
                return False

        if self.query:
            needle = self.query.strip().lower()
            haystack = " ".join(
                str(part or "") for part in (finding.vuln_id, finding.file_path, finding.scanner, finding.ticket_key)
            ).lower()
            if needle not in haystack:
                return False

        return True

    def apply(self, findings: list[Any]) -> list[Any]:
        """Filter and sort findings.

        Args:
            findings: Rows to filter.

        Returns:
            The matching rows, in the requested order.
        """
        rows = [f for f in findings if self.matches(f)]
        key = SORTS.get(self.sort, SORTS["严重度"])
        reverse = self.sort != "最早发现"
        return sorted(rows, key=key, reverse=reverse)


def render_finding_filters(
    findings: list[Any],
    *,
    key_prefix: str,
    show_days: bool = True,
) -> FindingFilters:
    """Draw the filter controls and return the reader's choices.

    Options come from the data, so a scanner or severity that has no rows is
    not offered — a filter that can only ever return nothing is noise.

    Args:
        findings: All rows, used to derive the available options.
        key_prefix: Prefix for widget keys, so two lists on one page do not
            collide.
        show_days: Whether to offer the date range.

    Returns:
        The selected filters.
    """
    available_severities = [s for s in SEVERITIES if any(f.severity == s for f in findings)]
    available_scanners = sorted({f.scanner for f in findings if f.scanner})

    # Search and the status selector are the two controls worth reaching for
    # first, so they lead. The rest collapse into an expander.
    query = st.text_input(
        "搜索",
        placeholder="漏洞编号、文件路径、扫描器或工单号，如 CWE-78 或 app/main.py",
        key=f"{key_prefix}_query",
    )

    status = st.segmented_control(
        "状态",
        list(STATUSES),
        default="全部",
        key=f"{key_prefix}_status",
        width="stretch",
    )

    # Initialised here rather than inside the expander: the values must exist
    # even if the block below changes shape.
    severities: list[str] = list(available_severities)
    scanners: list[str] = list(available_scanners)
    sort = "严重度"
    days: int | None = None

    active = 0
    with st.expander("更多筛选", expanded=False):
        cols = st.columns([2, 2, 1])
        with cols[0]:
            severities = list(
                st.pills(
                    "严重度",
                    available_severities,
                    selection_mode="multi",
                    default=available_severities,
                    format_func=str.upper,
                    key=f"{key_prefix}_sev",
                )
                or []
            )
        with cols[1]:
            scanners = list(
                st.pills(
                    "扫描器",
                    available_scanners,
                    selection_mode="multi",
                    default=available_scanners,
                    key=f"{key_prefix}_scanner",
                )
                or []
            )
        with cols[2]:
            sort = st.selectbox("排序", list(SORTS), key=f"{key_prefix}_sort") or "严重度"

        if show_days:
            span = st.date_input(
                "时间范围",
                value=(date.today() - timedelta(days=365), date.today()),
                key=f"{key_prefix}_days",
            )
            if isinstance(span, tuple) and len(span) == 2:
                days = max(1, (span[1] - span[0]).days)

        if len(severities) < len(available_severities):
            active += 1
        if len(scanners) < len(available_scanners):
            active += 1
        if days is not None and days < 365:
            active += 1

    filters = FindingFilters(
        query=query or "",
        severities=severities,
        scanners=scanners,
        status=status or "全部",
        days=days,
        sort=sort,
    )

    matched = filters.apply(findings)
    summary = f"匹配 {len(matched)} / {len(findings)} 条"
    if active:
        summary += f"　·　{active} 项筛选已生效"
    st.caption(summary)

    return filters


def severity_badge(severity: str) -> str:
    """Render a severity as a theme-coloured inline badge."""
    color = SEVERITY_COLOR.get((severity or "").lower(), "gray")
    return f":{color}-badge[{(severity or 'unknown').upper()}]"
