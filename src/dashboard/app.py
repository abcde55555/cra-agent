"""CRA-AGENT Dashboard — Premium Streamlit UI for metrics visualization.

Features:
- EUVD auto-refresh every 4 hours with manual trigger
- Highlighted vulnerability matches (dark red bg, white text)
- Premium UI inspired by Datadog/ManageEngine, Upwind-styled sidebar

Run with: streamlit run src/dashboard/app.py
"""

from __future__ import annotations

import os
import subprocess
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
from src.dashboard.filters import SEVERITIES, render_finding_filters, severity_badge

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
PAGES: list[tuple[str, str, str]] = [
    (":material/insights:", "总览", "overview"),
    (":material/tune:", "控制台", "console"),
    (":material/history:", "扫描记录", "scans"),
    (":material/bug_report:", "漏洞发现", "findings"),
    (":material/public:", "EUVD 同步", "euvd"),
    (":material/code:", "GitHub", "github"),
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
    with st.container(horizontal=True):
        st.metric("接入状态", "未接入" if not client_wired else "已接入", border=True)
        st.metric("上报开关", "试运行" if settings.euvd_dry_run else "真实上报", border=True)
        # These two are values read out of .env, and nothing acts on them: no
        # scheduler is started anywhere in the codebase, so no periodic sync
        # happens at any interval. They were shown as status ("已开启"), which
        # read as a running job — say instead what they are.
        st.metric(
            "自动同步",
            "已配置开启（未生效）" if settings.euvd_auto_sync else "已配置关闭",
            border=True,
        )
        st.metric("同步间隔", f"{settings.euvd_refresh_interval_hours} 小时（未生效）", border=True)
    st.caption(
        "「自动同步」与「同步间隔」是 `.env` 里的配置值。当前代码里没有任何地方启动定时任务，因此不会按该间隔自动同步。"
    )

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


def run_panel_scan(repo_name: str, branch: str, scanners: list[str] | None = None) -> None:
    """Clone one repository, scan its latest commit, and report the result.

    This is the service the 控制台 → 操作 section already used, so the button
    behind this does what its label says. What it replaces ran a subprocess
    that listed a commit and cloned the repository, never invoked a scanner,
    and then announced that a scan had been triggered.

    Scanning is all it does — no LLM triage, no Jira ticket, no pull request —
    and it writes nothing to the metrics database, so what is shown here is the
    only record of the run. The full pipeline belongs to the agent.

    Args:
        repo_name: "owner/repo".
        branch: Branch to scan.
        scanners: Scanner names from `config/repos.yaml` for this repository;
            the global set from settings is used when empty.
    """
    from config.settings import get_settings
    from src.agents.scanner_agent import ScannerConfig
    from src.dashboard.console import github_client
    from src.services.repo_scanner import RepoScanner

    settings = get_settings()
    # The repository's own scanner list wins over the global one, so a scan
    # started here runs what the 控制台 shows for the same repository.
    scanner_config = ScannerConfig.from_settings(settings).with_repository(scanners)
    scanner = RepoScanner(
        workspace=Path("./repos"),
        suppression_db=Path(settings.suppression_db_path),
        github_client=github_client(),
        scanner_config=scanner_config,
    )

    st.caption(f"将使用扫描器：{'、'.join(scanner_config.enabled)}")
    with st.spinner(f"正在克隆并扫描 {repo_name}（{branch}）…"):
        outcome = scanner.scan(repo_name, branch)

    if not outcome.ok:
        st.error(f"{repo_name} 扫描失败：{outcome.error}")
        return

    st.success(
        f"{repo_name} 扫描完成 —— 提交 `{outcome.commit_hash[:7]}`"
        f"（{outcome.commit_message[:60]}），检查了 {outcome.files_scanned} 个改动文件。"
    )
    if not outcome.findings:
        st.info("这个提交没有发现问题。")
    else:
        counts = outcome.severity_counts
        summary = "　".join(f"{severity_badge(s)} **{counts[s]}**" for s in SEVERITIES if s in counts)
        st.markdown(f"**发现 {len(outcome.findings)} 个问题**　{summary}")
        for finding in outcome.findings:
            with st.expander(f"{finding.get('vuln_id') or finding['scanner']} — {finding['title'][:70]}"):
                st.markdown(f"**位置**　`{finding['file_path']}:{finding['line_start']}`")
                st.markdown(f"**扫描器**　{finding['scanner']}")
                st.markdown(f"**描述**　{finding['description'][:400]}")

    st.caption("只运行了扫描器，结果不写入数据库。要建工单、开 PR，请到「控制台 → 操作」跑完整流水线。")


def render_github() -> None:
    """Render GitHub integration page."""
    st.title("GitHub 集成")
    st.caption("Manage repositories and trigger security scans")

    from config.settings import get_settings

    settings = get_settings()

    if not settings.github_enabled:
        st.warning("GitHub App 未配置。请在 .env 里设置 GITHUB_APP_ID 与 GITHUB_PRIVATE_KEY_PATH。")
        st.markdown(
            """
        ### Setup Instructions

        1. **Create a GitHub App** at https://github.com/settings/apps/new
           - UNCHECK "Active" for webhooks (we use polling!)
           - Set permissions: Contents (Read), Metadata (Read), Pull requests (Read/Write), Commit statuses (Read/Write)

        2. **Generate a private key** and move it to your project

        3. **Update your .env** with the App ID and Installation ID

        4. **Restart the agent**
        """
        )
        return

    st.success("GitHub App 已配置。")

    import yaml

    repos_config_path = Path("./config/repos.yaml")

    if not repos_config_path.exists():
        st.error(f"找不到仓库配置：{repos_config_path}")
        return

    with open(repos_config_path) as f:
        repos_config = yaml.safe_load(f)

    repositories = repos_config.get("repositories", [])

    if not repositories:
        st.warning("No repositories configured. Edit `config/repos.yaml` to add repositories.")
        return

    st.markdown("---")
    st.markdown("### 已配置的仓库")

    repos_dir = Path("./repos")
    cloned_repos = [d.name for d in repos_dir.iterdir() if d.is_dir()] if repos_dir.exists() else []

    for i, repo in enumerate(repositories):
        repo_name = repo.get("name", "")
        enabled = repo.get("enabled", True)
        branches = repo.get("branches", ["main"])
        language = repo.get("language", "unknown")
        scanners = repo.get("scanners", [])

        repo_short_name = repo_name.split("/")[-1] if "/" in repo_name else repo_name
        is_cloned = repo_short_name in cloned_repos

        with st.expander(f"{repo_name}　{'已启用' if enabled else '已停用'}　{'已克隆' if is_cloned else '未克隆'}"):
            col1, col2 = st.columns([3, 1])

            with col1:
                st.markdown(f"**Description:** {repo.get('description', 'N/A')}")
                st.markdown(f"**Language:** {language}")
                st.markdown(f"**Branches:** {', '.join(branches)}")
                st.markdown(f"**Scanners:** {', '.join(scanners)}")
                st.markdown(f"**Enabled:** {'Yes' if enabled else 'No'}")
                st.markdown(f"**Cloned Locally:** {'Yes' if is_cloned else 'No'}")

            with col2:
                scan_clicked = st.button(":material/search: 立即扫描", key=f"scan_{i}")

                if not is_cloned:
                    if st.button(":material/download: 克隆", key=f"clone_{i}"):
                        with st.spinner(f"Cloning {repo_name}..."):
                            clone_cmd = [
                                "git",
                                "clone",
                                f"https://github.com/{repo_name}.git",
                                str(repos_dir / repo_short_name),
                            ]
                            result = subprocess.run(clone_cmd, capture_output=True, text=True)

                            if result.returncode == 0:
                                st.success(f"已克隆 {repo_name}")
                                st.rerun()
                            else:
                                st.error(f"克隆失败：{result.stderr}")

            # A scan reports a list of findings, which needs the width of the
            # row rather than the button's narrow column.
            if scan_clicked:
                run_panel_scan(repo_name, branches[0] if branches else "main", scanners)

    st.markdown("---")
    st.markdown("### 快捷操作")

    col1, col2, col3 = st.columns(3)

    with col1:
        if st.button(":material/refresh: 刷新仓库列表"):
            st.cache_resource.clear()
            st.rerun()

    with col2:
        if st.button("克隆全部仓库"):
            repos_dir.mkdir(exist_ok=True)

            # Per-repository reporting: git exits non-zero for a missing
            # repository, a bad credential or no network, and the previous
            # version discarded the exit code and then announced that every
            # repository had been cloned.
            cloned: list[str] = []
            failed: list[tuple[str, str]] = []
            skipped: list[str] = []

            progress = st.progress(0.0, text="准备克隆…")
            todo = [r for r in repositories if r.get("name")]
            for done, repo in enumerate(todo, start=1):
                repo_name = repo.get("name", "")
                repo_short_name = repo_name.split("/")[-1] if "/" in repo_name else repo_name
                progress.progress(done / len(todo), text=f"克隆 {repo_name}…")

                if repo_short_name in cloned_repos:
                    skipped.append(repo_name)
                    continue

                clone_cmd = [
                    "git",
                    "clone",
                    f"https://github.com/{repo_name}.git",
                    str(repos_dir / repo_short_name),
                ]
                result = subprocess.run(clone_cmd, capture_output=True, text=True)

                if result.returncode == 0:
                    cloned.append(repo_name)
                else:
                    # git writes the reason to stderr; keep the last line, which
                    # is the error itself rather than the progress above it.
                    reason = (result.stderr or "").strip().splitlines()
                    failed.append((repo_name, reason[-1] if reason else "git 未返回错误信息"))
            progress.empty()

            if cloned:
                st.success(f"已克隆 {len(cloned)} 个仓库：" + "、".join(f"`{n}`" for n in cloned))
            if skipped:
                st.caption(f"{len(skipped)} 个仓库本地已存在，跳过：" + "、".join(f"`{n}`" for n in skipped))
            for repo_name, reason in failed:
                st.error(f"`{repo_name}` 克隆失败：{reason}")
            if not cloned and not failed:
                st.info("没有需要克隆的仓库。")
            if cloned:
                # No st.rerun() here: it would drop the list above before it
                # could be read, and with several repositories the interesting
                # part is often the one that failed. The 已克隆 states update on
                # the next interaction.
                st.caption("上方的「已克隆」状态会在下次刷新后更新。")

    with col3:
        if st.button(":material/search: 扫描全部仓库", type="primary"):
            enabled = [r for r in repositories if r.get("enabled", True)]
            if not enabled:
                st.info("没有启用的仓库。先在 `config/repos.yaml` 里启用一个。")
            else:
                # One scan after another in this page, not the polling agent:
                # the previous version started scripts/run_github_polling.py —
                # a process that runs until stopped — and, because of a `break`
                # in the loop, did it once and reported that every repository
                # had been scanned. A scan keeps whichever branch the
                # repository lists first.
                st.caption(
                    f"将依次扫描 {len(enabled)} 个仓库的最近提交，可能需要一段时间。"
                    "完整流水线（评估 + 建单 + 修复）不在这里跑。"
                )
                for repo in enabled:
                    repo_name = repo.get("name", "")
                    branches = repo.get("branches") or ["main"]
                    st.markdown(f"#### `{repo_name}`")
                    run_panel_scan(repo_name, branches[0], repo.get("scanners") or None)

    st.markdown("---")
    st.markdown("### GitHub App 状态")

    col1, col2 = st.columns(2)

    with col1:
        st.markdown(f"**App ID:** `{settings.github_app_id}`")
        st.markdown(f"**Installation ID:** `{settings.github_installation_id}`")

    with col2:
        st.markdown(f"**Private Key Path:** `{settings.github_private_key_path}`")
        st.markdown(f"**密钥文件：** {'存在' if settings.github_private_key_path.exists() else '不存在'}")


def render_settings() -> None:
    """Render premium settings page."""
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
    elif page == "github":
        render_github()
    elif page == "settings":
        render_settings()


if __name__ == "__main__":
    main()
