"""CRA-AGENT Dashboard — Streamlit UI for the scan results.

Pages: 总览, 控制台, 扫描记录, 漏洞发现, EUVD 同步, 设置. Everything shown is
read from the metrics database or the configuration; nothing is generated
locally to fill a panel. The header used to advertise an EUVD auto-refresh every
four hours and a "premium" theme, neither of which existed.

Run with: streamlit run src/dashboard/app.py
"""

from __future__ import annotations

import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import altair as alt
import pandas as pd
import streamlit as st

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from src.analytics.metrics_store import MetricsStore
from src.dashboard.filters import render_finding_filters, severity_badge

# Page config
st.set_page_config(
    page_title="CRA-AGENT | 合规看板",
    page_icon=":material/shield:",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Navigation entries: (icon, label, key). Dispatch is by key, so renaming a
# label cannot silently break routing the way matching on the rendered string
# does. Material Symbols rather than emoji — the icon set is what Streamlit
# itself uses, so the navigation reads as part of the app instead of pasted on.
#
# There is no GitHub page. It listed the same repositories as 控制台 →
# 监控目标 (read straight from the same config/repos.yaml, without the editing
# the console offers) and offered the same scans as 控制台 → 操作, so the only
# thing it added was the question of which of the two to use. GitHub App status
# moved to 设置; cloning moved to 操作.
PAGES: list[tuple[str, str, str]] = [
    (":material/insights:", "总览", "overview"),
    (":material/tune:", "控制台", "console"),
    (":material/history:", "扫描记录", "scans"),
    (":material/bug_report:", "漏洞发现", "findings"),
    (":material/public:", "EUVD 同步", "euvd"),
    (":material/settings:", "设置", "settings"),
]


@st.cache_resource
def get_metrics_store() -> MetricsStore:
    """Get or create metrics store instance."""
    db_path = Path(os.getenv("METRICS_DB_PATH", "./data/metrics.db"))
    return MetricsStore(db_path)


# =============================================================================
# Charts
# =============================================================================

# Severity colors for charts, chosen mid-tone so they stay legible on both the
# light and the dark ground. Markdown badges elsewhere use Streamlit's named
# colors, which follow the theme; an Altair scale cannot.
SEVERITY_COLORS = {
    "critical": "#d92d20",
    "high": "#e26a0d",
    "medium": "#c2900a",
    "low": "#2e90fa",
    "info": "#667085",
}


def ticket_url(key: str | None) -> str:
    """Build a Jira browse URL for a ticket key, or "" when there is none."""
    if not key or key == "FAILED":
        return ""
    from config.settings import get_settings

    base = get_settings().jira_base_url.rstrip("/")
    return f"{base}/browse/{key}" if base else ""


def format_time(value: Any) -> str:
    """Render a stored timestamp readably, or the raw value if unparseable.

    Timestamps come back from SQLite as ISO strings and were previously shown
    verbatim, microseconds and all.
    """
    if not value:
        return "未知"
    text = str(value)
    try:
        return datetime.fromisoformat(text).strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return text[:16]


def bar_chart(
    data: dict[str, int],
    *,
    height: int = 200,
    severity: bool = False,
) -> None:
    """Draw a horizontal bar chart with the value beside each bar.

    Horizontal because every one of these charts labels its categories —
    "Critical", "Tickets", "Manual Fixes" — and those read along the y axis
    instead of rotated under a vertical one. Values are printed directly, so
    the reader does not have to estimate from an axis.

    Colors come from the theme: no scale range is set, so Streamlit supplies
    its categorical palette. `severity=True` orders the categories critical →
    info, and the theme's palette is defined in that order, so the most severe
    bar takes the alarm color rather than whichever happened to be first.

    Args:
        data: Category to value. Insertion order is kept unless severity.
        height: Chart height in pixels.
        severity: Treat keys as severity levels and order them by severity.
    """
    if not data:
        st.caption("暂无数据。")
        return

    order = list(data)
    if severity:
        order = [k for k in ("critical", "high", "medium", "low", "info") if k in data]

    rows = [{"category": k, "value": data[k]} for k in order]
    frame = pd.DataFrame(rows)

    base = alt.Chart(frame).encode(
        y=alt.Y("category:N", sort=order, title=None, axis=alt.Axis(labelPadding=6)),
        x=alt.X("value:Q", title=None, axis=alt.Axis(grid=True, tickCount=5, format="d")),
    )

    bars = base.mark_bar(size=16, cornerRadiusEnd=3, tooltip=True)
    if severity:
        # Colour carries the severity ranking here, so the theme's palette is
        # applied per category — it is defined in severity order, putting the
        # alarm colour on the most severe bar.
        bars = bars.encode(
            color=alt.Color(
                "category:N",
                scale=alt.Scale(
                    domain=order,
                    range=[SEVERITY_COLORS.get(c, "#667085") for c in order],
                ),
                legend=None,
            )
        )
    # Without an explicit colour Altair uses a single themed fill. Colouring
    # ordinary categories from the same palette would paint "scans" red, which
    # reads as a warning where there is none.

    # Value labels sit just past the bar end. Padding the x domain keeps the
    # longest label from being clipped by the plot edge.
    top = frame["value"].max() if len(frame) else 0
    labels = base.mark_text(align="left", dx=5, fontSize=11, color="#5c6670").encode(
        x=alt.X("value:Q", scale=alt.Scale(domain=[0, (top or 1) * 1.18])),
        text=alt.Text("value:Q", format="d"),
    )

    st.altair_chart((bars + labels).properties(height=height), width="stretch")


def render_sidebar() -> str:
    """Render premium sidebar navigation."""
    # Native markdown rather than an HTML block: Material icon shortcodes are
    # only expanded in markdown, so ":material/shield:" inside raw HTML renders
    # as literal text.
    st.sidebar.markdown("## :material/shield: CRA-AGENT")
    st.sidebar.caption("CRA 合规自动化")
    st.sidebar.space("small")

    selected = st.sidebar.radio(
        "导航",
        [f"{icon} {label}" for icon, label, _ in PAGES],
        index=0,
        label_visibility="collapsed",
    )
    page = next(key for icon, label, key in PAGES if f"{icon} {label}" == selected)

    st.sidebar.markdown("---")

    metrics_store = get_metrics_store()
    summary = metrics_store.get_dashboard_summary()

    # No ONLINE/OFFLINE lamp: the dashboard reads the database and cannot see
    # whether the agent process is alive, so the badge was a claim it had no
    # basis for — it read "ONLINE" from a hardcoded field and would have done
    # so with the agent stopped. Report the last scan instead, which is a fact
    # this process actually has, and let the reader judge its freshness.
    if summary.last_scan_at:
        # Stored timestamps are naive UTC (written with utcnow), so compare in
        # the same terms without the deprecated call.
        age = datetime.now(UTC).replace(tzinfo=None) - summary.last_scan_at
        if age < timedelta(minutes=5):
            freshness = "刚刚"
        elif age < timedelta(hours=1):
            freshness = f"{int(age.total_seconds() // 60)} 分钟前"
        elif age < timedelta(days=1):
            freshness = f"{int(age.total_seconds() // 3600)} 小时前"
        else:
            freshness = f"{age.days} 天前"
        last_scan = f"{summary.last_scan_at.strftime('%Y-%m-%d %H:%M')}（{freshness}）"
    else:
        last_scan = "从未"

    st.sidebar.markdown(f"**上次扫描**\n\n{last_scan}")

    st.sidebar.markdown("### 概览")
    st.sidebar.metric("扫描", summary.total_scans)
    st.sidebar.metric("发现问题", summary.total_findings)
    st.sidebar.metric("已建工单", summary.total_tickets)
    st.sidebar.metric("已修复", summary.total_fixes)

    st.sidebar.caption("数据来自扫描数据库；Agent 是否在运行请在终端确认。")

    return page


def render_overview() -> None:
    """Render the overview dashboard."""
    st.title("总览")
    st.caption("漏洞发现、处置与修复的实时状态。")

    metrics_store = get_metrics_store()
    summary = metrics_store.get_dashboard_summary()

    # A horizontal container rather than five fixed columns: it wraps to fewer
    # per row on a narrow window instead of squeezing every card.
    with st.container(horizontal=True):
        st.metric("发现问题", summary.total_findings, border=True)
        # The next three are derived numbers, not measurements, and each is
        # labelled or explained as such — the store computes them from counts
        # it holds and nothing verifies them against the outside world.
        st.metric(
            "处置有效率（估算）",
            f"{summary.estimated_effectiveness * 100:.0f}%",
            border=True,
            help="「已建工单比例」与「已修复比例」两项的平均值，用于粗略反映处置进展，不是实测指标。",
        )
        st.metric(
            "节省工时（估算）",
            f"{summary.estimated_time_saved_hours:.1f}h",
            border=True,
            help="按每个工单 0.25 小时、每次修复 2 小时折算的固定系数估算，不是记录下来的实际工时。",
        )
        st.metric(
            "已提交 PR",
            summary.findings_with_pr,
            border=True,
            # The field counts findings carrying a pr_url, and nothing ever asks
            # GitHub whether the pull request was merged — the merged-PR label
            # claimed a fact the database does not hold.
            help="记录了 PR 链接的问题数量，不代表这些 PR 已合并（看板不查询合并状态）。"
            "未配置 GitHub App 时，记录下来的可能是 compare 链接而非真正的 PR。",
        )

    st.caption(f"其中今日新增 {summary.findings_today} 条，本周 {summary.findings_this_week} 条。")

    st.subheader("活动")
    col1, col2 = st.columns(2)

    with col1:
        st.markdown("**今日**")
        bar_chart(
            {
                "扫描": summary.scans_today,
                "发现": summary.findings_today,
                "建单": summary.tickets_today,
                "修复": summary.fixes_today,
            },
            height=170,
        )

    with col2:
        st.markdown("**本周**")
        bar_chart(
            {
                "扫描": summary.scans_this_week,
                "发现": summary.findings_this_week,
                "建单": summary.tickets_this_week,
                "修复": summary.fixes_this_week,
            },
            height=170,
        )

    st.markdown("---")

    st.markdown("### 最近漏洞")
    if summary.recent_findings:
        for finding in summary.recent_findings[:5]:
            severity = finding.get("severity", "unknown").lower()
            with st.container(border=True):
                st.markdown(
                    f"{severity_badge(severity)} `{finding.get('vuln_id', 'N/A')}`"
                    f"　<small>{finding.get('file', 'N/A')}</small>",
                    unsafe_allow_html=True,
                )
                st.caption(f"发现于 {format_time(finding.get('detected_at'))}")
    else:
        st.info("最近没有发现问题。")

    col1, col2 = st.columns(2)
    with col1:
        st.markdown("#### 最近工单")
        if summary.recent_tickets:
            for ticket in summary.recent_tickets[:5]:
                with st.expander(f"{ticket.get('ticket_key', 'N/A')}"):
                    st.markdown(f"**Severity:** {ticket.get('severity', 'N/A')}")
                    st.markdown(f"**Created:** {ticket.get('created_at', 'N/A')}")
        else:
            st.info("No recent tickets")

    with col2:
        st.markdown("#### 最近修复")
        if summary.recent_fixes:
            for fix in summary.recent_fixes[:5]:
                with st.expander(f"修复：{fix.get('finding_id', 'N/A')[:8]}"):
                    st.markdown(f"**PR:** {fix.get('pr_url', 'N/A')}")
                    st.markdown(f"**Completed:** {fix.get('completed_at', 'N/A')}")
        else:
            st.info("No recent fixes")


def render_scans() -> None:
    """Render premium scans page."""
    st.title("扫描记录")
    st.caption("全部安全扫描及其结果。")

    metrics_store = get_metrics_store()

    col1, col2 = st.columns(2)
    with col1:
        start_date = st.date_input("Start Date", value=datetime.now() - timedelta(days=30))
    with col2:
        end_date = st.date_input("End Date", value=datetime.now())

    scans = metrics_store.get_scans(
        start_date=datetime.combine(start_date, datetime.min.time()),
        end_date=datetime.combine(end_date, datetime.max.time()),
        limit=100,
    )

    if not scans:
        st.info("No scans found in the selected date range.")
        return

    col1, col2, col3, col4 = st.columns(4)

    total_scans = len(scans)
    successful_scans = sum(1 for s in scans if s.success)
    total_findings = sum(s.findings_count for s in scans)
    avg_duration = sum(s.duration_seconds or 0 for s in scans) / len(scans) if scans else 0

    with col1:
        st.metric("扫描次数", total_scans, border=True)
    with col2:
        st.metric("成功率", f"{successful_scans / total_scans * 100:.0f}%", border=True)
    with col3:
        st.metric("问题总数", total_findings, border=True)
    with col4:
        st.metric("平均耗时", f"{avg_duration:.1f}s", border=True)

    st.markdown("---")
    st.markdown("### 扫描历史")

    scan_data = []
    for scan in scans:
        scan_data.append(
            {
                "Scan ID": scan.scan_id[:8],
                "Commit": scan.commit_hash[:7],
                "Branch": scan.branch,
                "Started": scan.started_at.strftime("%Y-%m-%d %H:%M"),
                "Duration": f"{scan.duration_seconds:.1f}s" if scan.duration_seconds else "N/A",
                "Files": scan.files_scanned,
                "Findings": scan.findings_count,
                "状态": "成功" if scan.success else "失败",
            }
        )

    st.dataframe(scan_data, width="stretch", hide_index=True)

    st.markdown("### 严重度分布")

    severity_data = {
        "critical": sum(s.severity_distribution.critical for s in scans),
        "high": sum(s.severity_distribution.high for s in scans),
        "medium": sum(s.severity_distribution.medium for s in scans),
        "low": sum(s.severity_distribution.low for s in scans),
        "info": sum(s.severity_distribution.info for s in scans),
    }

    bar_chart(severity_data, severity=True, height=190)

    st.markdown("#### Breakdown")
    total = sum(severity_data.values()) or 1
    for label, count in severity_data.items():
        st.markdown(f"**{label}:** {count} ({count / total * 100:.0f}%)")


def render_findings() -> None:
    """Render premium findings page with highlighted vulnerabilities."""
    st.title("漏洞发现")
    st.caption("检测到的全部漏洞及其详情。")

    metrics_store = get_metrics_store()

    # Every finding is fetched once and filtered in the UI, so the counts above
    # the list describe the whole set rather than a pre-filtered slice.
    everything = metrics_store.get_findings(limit=10000)

    if not everything:
        st.info("还没有任何记录。跑一次流水线后，检测到的问题会出现在这里。")
        return

    filters = render_finding_filters(everything, key_prefix="findings")
    findings = filters.apply(everything)[:200]

    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric("匹配问题", len(findings), border=True)
    with col2:
        ticketed = sum(1 for f in findings if f.ticket_key)
        denom = len(findings) or 1
        st.metric("已建工单", ticketed, f"{ticketed / denom * 100:.0f}% 覆盖", delta_color="off", border=True)
    with col3:
        fixed = sum(1 for f in findings if f.fix_completed_at)
        st.metric("已修复", fixed, f"{fixed / denom * 100:.0f}% 覆盖", delta_color="off", border=True)
    with col4:
        suppressed_count = sum(1 for f in findings if f.suppressed)
        st.metric("已抑制", suppressed_count, border=True)

    if not findings:
        st.info("当前筛选条件下没有结果，试试放宽「更多筛选」里的条件。")
        return

    st.markdown("---")
    st.markdown("### 命中的漏洞")
    st.caption("仓库中检测到的漏洞。")

    for finding in findings[:20]:
        with st.container(border=True):
            cols = st.columns([3, 1])
            with cols[0]:
                st.markdown(
                    f"{severity_badge(finding.severity)} `{finding.vuln_id or 'N/A'}`"
                    f"　<small>{finding.file_path}</small>" + ("　:orange-badge[已抑制]" if finding.suppressed else ""),
                    unsafe_allow_html=True,
                )
            with cols[1]:
                st.caption(
                    (f"[{finding.ticket_key}]({ticket_url(finding.ticket_key)})" if finding.ticket_key else "未建单")
                    + "　·　"
                    + ("已修复" if finding.fix_completed_at else "待处理")
                )

    if len(findings) > 20:
        st.caption(f"Showing 20 of {len(findings)} findings. Use filters to narrow results.")

    st.markdown("### 问题清单")
    finding_data = []
    for finding in findings:
        finding_data.append(
            {
                "ID": finding.finding_id[:8],
                "Vuln ID": finding.vuln_id or "N/A",
                "Scanner": finding.scanner,
                "严重度": finding.severity.upper(),
                "File": finding.file_path,
                "Detected": finding.detected_at.strftime("%Y-%m-%d"),
                "Ticket": finding.ticket_key or "-",
                "Fixed": "是" if finding.fix_completed_at else "否",
                # "是/否" under the column heading, matching the Fixed column:
                # the previous pair read "已抑制" or "是", so a finding that was
                # *not* suppressed claimed to be.
                "Suppressed": "是" if finding.suppressed else "否",
            }
        )

    st.dataframe(finding_data, width="stretch", hide_index=True)

    st.markdown("### 按扫描器分布")
    scanner_counts: dict[str, int] = {}
    for finding in findings:
        scanner_counts[finding.scanner] = scanner_counts.get(finding.scanner, 0) + 1

    bar_chart(scanner_counts, height=160)


def render_euvd() -> None:
    """Render the EUVD page.

    Reports the configuration and the reporting deadlines, which are real, and
    states plainly that no feed is connected. The page used to show a Top 10 of
    vulnerabilities and a sync counter, both generated locally — random counts
    and invented CVE identifiers. In a security tool those read as findings
    somebody might act on or file a ticket for, so they are gone rather than
    labelled: fabricated data on a page like this is worse than an empty page.
    """
    st.title("EUVD 同步")
    st.caption("欧盟漏洞数据库（ENISA EUVD）的接入状态与 CRA 上报时限。")

    from config.settings import get_settings

    settings = get_settings()

    # Whether the client is wired up at all. It exists in the codebase but
    # nothing calls it, and its endpoints are placeholders, so the honest
    # answer is that no feed is connected.
    client_wired = False
    endpoints_are_placeholders = "enisa.europa.eu" in settings.euvd_base_url

    st.warning(
        # The space after the bold run matters: CommonMark will not close a
        # "**" that is followed by a word character, and every CJK character
        # counts as one, so "**文本。**下一句" renders its asterisks literally.
        "**尚未接入 EUVD 数据源。** 本页不显示漏洞列表，因为当前没有真实数据可显示。\n\n"
        "代码里已有 EUVD 上报客户端（`src/integrations/eu_vd_client.py`，含 CSAF 2.0 格式生成），"
        "但没有任何地方调用它，且其端点仍是占位地址。接入需要 ENISA 的正式接口地址与账号。"
    )

    st.markdown("#### 当前配置")
    # There is no 自动同步 / 同步间隔 tile here. Both were read out of .env and
    # acted on by nothing — the scheduler that consumed them was never started —
    # so they read as a running job while no sync ever happened. The settings and
    # that scheduler are both gone now; the remaining tiles are the ones with a
    # fact behind them.
    with st.container(horizontal=True):
        st.metric("接入状态", "未接入" if not client_wired else "已接入", border=True)
        st.metric("上报开关", "试运行" if settings.euvd_dry_run else "真实上报", border=True)

    st.markdown("#### 接口地址")
    st.markdown(
        f"- 当前配置：`{settings.euvd_base_url}`" + ("　:orange-badge[占位地址]" if endpoints_are_placeholders else "")
    )
    st.caption("该地址来自 `EUVD_BASE_URL`。代码注释标注为占位值，接入时需替换为 ENISA 提供的正式地址。")

    st.markdown("#### CRA 上报时限")
    st.caption("以下时限来自 `.env`，是配置值而非从 EUVD 读取。")
    with st.container(horizontal=True):
        st.metric("被主动利用的漏洞", f"{settings.cra_report_exploited_within_hours} 小时", border=True)
        st.metric("上报机构", settings.cra_reporting_authority, border=True)
        st.metric("SBOM 格式", settings.cra_sbom_format, border=True)

    st.markdown("#### 接入后这里会显示什么")
    st.markdown(
        "\n".join(
            [
                "- 已同步的漏洞条目及其来源",
                "- 与本次扫描结果匹配的已知漏洞",
                "- 需要按 CRA 时限上报的条目及剩余时间",
            ]
        )
    )


def render_github_app() -> None:
    """Show whether the GitHub App is configured, and how.

    This is what the deleted GitHub page had that nothing else did. It reports
    the credentials it can see; it does not call GitHub, so 控制台 → 监控目标
    (which does list the App's repositories) remains the place to check that the
    App actually works.
    """
    from config.settings import get_settings

    settings = get_settings()

    st.markdown("### GitHub App")
    if not settings.github_enabled:
        st.warning(
            "GitHub App 未配置。私有仓库克隆、提交状态回写与 PR 读取都需要它。"
            "在 `.env` 里设置 `GITHUB_APP_ID`、`GITHUB_INSTALLATION_ID` 与 `GITHUB_PRIVATE_KEY_PATH`，"
            "重启后生效。"
        )
        return

    col1, col2 = st.columns(2)
    with col1:
        st.markdown(f"**App ID：** `{settings.github_app_id}`")
        st.markdown(f"**Installation ID：** `{settings.github_installation_id}`")
    with col2:
        st.markdown(f"**私钥路径：** `{settings.github_private_key_path}`")
        st.markdown(f"**密钥文件：** {'存在' if settings.github_private_key_path.exists() else '不存在'}")


def render_settings() -> None:
    """Render the settings page."""
    st.title("设置")
    st.caption("Configure your CRA-AGENT dashboard")

    st.markdown("### 数据库信息")

    metrics_store = get_metrics_store()

    col1, col2 = st.columns(2)

    with col1, st.container(border=True):
        st.markdown("**数据库路径**")
        st.code(str(metrics_store.db_path), language=None)
        st.caption("状态：" + ("存在" if metrics_store.db_path.exists() else "未找到"))

    with col2:
        summary = metrics_store.get_dashboard_summary()
        with st.container(border=True):
            st.markdown("**记录数**")
            with st.container(horizontal=True):
                st.metric("扫描", summary.total_scans, border=False)
                st.metric("问题", summary.total_findings, border=False)
                st.metric("工单", summary.total_tickets, border=False)

    st.markdown("---")
    st.markdown("### 配置")

    st.dataframe(
        [
            {"变量": "METRICS_DB_PATH", "说明": "看板数据库路径", "默认": "./data/metrics.db"},
            {"变量": "SUPPRESSION_DB_PATH", "说明": "抑制规则数据库路径", "默认": "./data/suppressions.db"},
            {"变量": "GIT_REPO_PATH", "说明": "被监控仓库路径", "默认": "./target-repo"},
            {"变量": "SCANNERS_ENABLED", "说明": "启用的扫描器", "默认": "dependency,sast,secrets"},
            {"变量": "SEVERITY_THRESHOLD", "说明": "上报的严重度门槛", "默认": "medium"},
            {"变量": "LLM_PROVIDER", "说明": "LLM 提供方", "默认": "openai"},
            {"变量": "LLM_SESSION_ID", "说明": "会话标识（部分网关要求）", "默认": "自动生成"},
            {"变量": "JIRA_PROJECT_KEY", "说明": "工单建到哪个项目", "默认": "CRA"},
            {"变量": "JIRA_ISSUE_TYPE", "说明": "工单类型（随站点语言）", "默认": "Bug"},
            {"变量": "JIRA_COMPONENT", "说明": "组件，留空则不带", "默认": "Security"},
            {"变量": "EUVD_BASE_URL", "说明": "EUVD 接口地址（当前为占位值）", "默认": "enisa 占位地址"},
        ],
        width="stretch",
        hide_index=True,
    )

    st.markdown("---")
    render_github_app()

    st.markdown("---")
    st.markdown("### 操作")

    if st.button(":material/refresh: 刷新数据"):
        st.cache_resource.clear()
        st.rerun()

    st.markdown("#### 导出")
    st.caption("导出当前数据库里的问题清单，可用于归档或交给他人复核。")

    findings = metrics_store.get_findings(limit=10000)
    if not findings:
        st.caption("暂无数据可导出。")
    else:
        frame = pd.DataFrame(
            [
                {
                    "finding_id": f.finding_id,
                    "vuln_id": f.vuln_id or "",
                    "scanner": f.scanner,
                    "severity": f.severity,
                    "file_path": f.file_path,
                    "detected_at": f.detected_at.isoformat() if f.detected_at else "",
                    "ticket_key": f.ticket_key or "",
                    "pr_url": f.pr_url or "",
                    "suppressed": f.suppressed,
                }
                for f in findings
            ]
        )

        cols = st.columns(2)
        with cols[0]:
            st.download_button(
                ":material/download: 下载 CSV",
                data=frame.to_csv(index=False).encode("utf-8-sig"),
                file_name="cra-findings.csv",
                mime="text/csv",
                width="stretch",
            )
        with cols[1]:
            st.download_button(
                ":material/download: 下载 JSON",
                data=frame.to_json(orient="records", force_ascii=False, indent=2).encode("utf-8"),
                file_name="cra-findings.json",
                mime="application/json",
                width="stretch",
            )


def main() -> None:
    """Main dashboard entry point."""
    page = render_sidebar()

    if page == "console":
        from src.dashboard.console import render_console

        render_console()
    elif page == "overview":
        render_overview()
    elif page == "scans":
        render_scans()
    elif page == "findings":
        render_findings()
    elif page == "euvd":
        render_euvd()
    elif page == "settings":
        render_settings()


if __name__ == "__main__":
    main()
