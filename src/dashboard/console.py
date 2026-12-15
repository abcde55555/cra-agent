"""Control panel — manage what is monitored and where results go.

One page for the things that previously meant editing configuration files by
hand: which repositories are watched, which Jira project each one files
under, and what those runs produced — findings, tickets and pull requests.

Reads and writes config/repos.yaml through Watchlist; talks to Jira and
GitHub with the credentials already in the environment.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any

import streamlit as st

from src.agents.scanner_agent import ScannerConfig
from src.core.watchlist import MonitoredRepo, Watchlist
from src.dashboard.filters import render_finding_filters
from src.dashboard.filters import severity_badge as severity_text
from src.utils.logger import get_logger

logger = get_logger(__name__)

# Scanner categories the agent implements, for the add-repository form.
SCANNER_CHOICES = ("dependency", "sast", "secrets")

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


# =============================================================================
# Clients
# =============================================================================
#
# Clients are built per operation rather than cached. Each call runs its own
# event loop via asyncio.run, and an httpx.AsyncClient keeps a connection pool
# bound to the loop that created it — a cached client would be reused from a
# loop that has since closed and fail with "Event loop is closed".


@st.cache_resource(show_spinner=False)
def _watchlist() -> Watchlist:
    """Return the watchlist store."""
    from config.settings import get_settings

    return Watchlist(get_settings().github_repos_config)


def _jira_client() -> Any:
    """Return a Jira client, or None when Jira is not configured."""
    from config.settings import get_settings
    from src.integrations.jira_client import JiraClient

    settings = get_settings()
    if not settings.jira_api_token or "your-org" in settings.jira_base_url:
        return None
    return JiraClient(
        base_url=settings.jira_base_url,
        email=settings.jira_email,
        api_token=settings.jira_api_token,
    )


def github_client() -> Any:
    """Return a GitHub App client, or None when the App is not configured."""
    from config.settings import get_settings
    from src.integrations.github_client import GitHubClient

    settings = get_settings()
    if not settings.github_enabled:
        return None
    return GitHubClient(
        app_id=settings.github_app_id,
        private_key=settings.github_private_key,
        installation_id=settings.github_installation_id,
        api_url=settings.github_api_url,
    )


def _metrics_store() -> Any:
    """Return the metrics store."""
    from config.settings import get_settings
    from src.analytics.metrics_store import MetricsStore

    return MetricsStore(db_path=Path(get_settings().metrics_db_path))


@st.cache_resource(show_spinner=False)
def _console_executor() -> ThreadPoolExecutor:
    """Run scans outside Streamlit's request thread so the panel stays usable."""
    return ThreadPoolExecutor(max_workers=2, thread_name_prefix="cra-console")


def _show_task_status(key: str, label: str) -> Any | None:
    future: Future | None = st.session_state.get(key)
    if future is None:
        return None
    if not future.done():
        st.info(f"{label}仍在后台执行；可以继续浏览其他页面，之后点刷新查看结果。")
        st.button("刷新任务状态", key=f"{key}_refresh")
        return None
    try:
        result = future.result()
    except Exception as error:
        st.error(f"{label}失败：{error}")
    else:
        st.session_state.pop(key, None)
        return result
    st.session_state.pop(key, None)
    return None


def _session(client: Any, work: Any) -> Any:
    """Run `work(client)` on a fresh event loop, then close the client.

    A page often needs several calls in a row (list projects, then read the
    account), and each call needs its own loop while the client belongs to a
    single one. Passing the work as a coroutine function keeps both inside one
    loop and closes the client afterwards, so a closed client is never reused.

    Args:
        client: Client to hand to `work`, or None when it is not configured.
        work: Coroutine function taking the client.

    Returns:
        The coroutine's result, or None on failure.
    """
    if client is None:
        return None

    async def run() -> Any:
        return await work(client)

    try:
        return asyncio.run(run())
    except Exception as e:
        st.error(f"调用失败：{type(e).__name__}: {e}")
        return None
    finally:
        closer = getattr(client, "close", None)
        if closer is not None:
            try:
                asyncio.run(closer())
            except Exception as e:
                logger.debug("Closing client failed", error=str(e))


def _run_repo_scan(repo_name: str, branch: str) -> Any:
    """Create thread-local clients and run one dashboard scan."""
    from config.settings import get_settings
    from src.services.repo_scanner import RepoScanner

    settings = get_settings()
    scanner_config = ScannerConfig.from_settings(settings)
    configured = next((repo for repo in _watchlist().load() if repo.name == repo_name), None)
    scanner_config = scanner_config.with_repository(configured.scanners if configured else None)
    client = github_client()
    scanner = RepoScanner(
        workspace=Path("./repos"),
        suppression_db=Path(settings.suppression_db_path),
        github_client=client,
        scanner_config=scanner_config,
        metrics_store=_metrics_store(),
    )
    try:
        return scanner.scan(repo_name, branch)
    finally:
        if client is not None:
            asyncio.run(client.close())


def _run_backfill(repo_path: Path, entries: list[dict[str, str]]) -> list[tuple[str, Any]]:
    """Run the selected historical pipelines in a worker thread."""
    from config.settings import get_settings
    from src.services.pipeline import PipelineRunner

    runner = PipelineRunner(get_settings())
    return [(entry["commit"], runner.run_commit(repo_path, entry["commit"], entry["branch"])) for entry in entries]


def _jira_configured() -> bool:
    """Whether Jira credentials are present, without building a client.

    Constructing a client to answer this would fetch nothing useful and, since
    clients are short-lived here, cost an extra construction on every render.
    """
    from config.settings import get_settings

    settings = get_settings()
    return bool(settings.jira_api_token) and "your-org" not in settings.jira_base_url


def _github_configured() -> bool:
    """Whether a GitHub App is configured, without building a client."""
    from config.settings import get_settings

    return get_settings().github_enabled


def _jira_session(work: Any) -> Any:
    """Run `work` against a Jira client, or report that Jira is unconfigured."""
    if not _jira_configured():
        st.warning("Jira 未配置：请在 `.env` 中填好 `JIRA_BASE_URL`、`JIRA_EMAIL`、`JIRA_API_TOKEN`。")
        return None
    return _session(_jira_client(), work)


def _github_session(work: Any) -> Any:
    """Run `work` against a GitHub App client, or None when unconfigured."""
    if not _github_configured():
        return None
    return _session(github_client(), work)


def format_time(value: Any) -> str:
    """Render a stored timestamp readably, or the raw value if unparseable."""
    if not value:
        return "未知"
    text = str(value)
    try:
        return datetime.fromisoformat(text).strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return text[:16]


def _ticket_url(key: str) -> str:
    """Build a Jira browse URL for an issue key."""
    from config.settings import get_settings

    if not key or key == "FAILED":
        return ""
    base = get_settings().jira_base_url.rstrip("/")
    return f"{base}/browse/{key}" if base else ""


def _unticketed_commits() -> list[dict[str, Any]]:
    """Find commits whose findings did not all get tickets.

    Tickets can fail on a transient Jira outage or a bug, and the run records
    the finding either way. Those commits are worth reprocessing, which is safe
    because tickets are looked up by finding before being created.

    Returns:
        One entry per commit: {"commit", "branch", "missing", "total"}.
    """
    import sqlite3

    from config.settings import get_settings

    db = Path(get_settings().metrics_db_path)
    if not db.exists():
        return []

    try:
        with sqlite3.connect(db) as conn:
            rows = conn.execute(
                """
                SELECT s.commit_hash,
                       s.branch,
                       SUM(CASE WHEN f.ticket_key IS NULL AND f.suppressed = 0 THEN 1 ELSE 0 END),
                       COUNT(*)
                FROM findings f
                JOIN scans s ON f.scan_id = s.scan_id
                GROUP BY s.commit_hash, s.branch
                HAVING SUM(CASE WHEN f.ticket_key IS NULL AND f.suppressed = 0 THEN 1 ELSE 0 END) > 0
                """
            ).fetchall()
    except sqlite3.Error as e:
        logger.error("Cannot read findings", error=str(e))
        return []

    return [{"commit": r[0] or "", "branch": r[1] or "", "missing": r[2], "total": r[3]} for r in rows if r[0]]


# =============================================================================
# Tab 1 — monitored repositories
# =============================================================================


def _render_monitored_repos() -> None:
    """List monitored repositories and let them be changed."""
    watchlist = _watchlist()
    repos = watchlist.load()
    projects: list[dict[str, Any]] = []
    if _jira_configured():
        with st.spinner("读取 Jira 项目列表…"):
            projects = _jira_session(lambda c: c.list_projects()) or []
    project_keys = [p["key"] for p in projects]

    st.markdown("#### 正在监控的仓库")
    st.caption(f"配置存储于 `{watchlist.path}`，可纳入版本管理；每行可单独停用或删除。")

    if not repos:
        st.info("还没有配置任何监控仓库。用下面的表单添加第一个。")
    else:
        header = st.columns([3, 1.2, 1.6, 2.2, 0.9, 0.9])
        for col, label in zip(header, ("仓库", "状态", "Jira 项目", "扫描器", "启用", "操作"), strict=True):
            col.markdown(f"**{label}**")

        for repo in repos:
            cols = st.columns([3, 1.2, 1.6, 2.2, 0.9, 0.9])
            cols[0].markdown(f"`{repo.name}`  \n<small>{repo.description or '—'}</small>", unsafe_allow_html=True)
            cols[1].markdown("启用" if repo.enabled else "停用")

            current = repo.jira_project_key
            if project_keys:
                index = project_keys.index(current) + 1 if current in project_keys else 0
                picked = cols[2].selectbox(
                    "Jira 项目",
                    ["（未指定）", *project_keys],
                    index=index,
                    key=f"proj_{repo.name}",
                    label_visibility="collapsed",
                )
                new_key = "" if picked == "（未指定）" else picked
                if new_key != current:
                    watchlist.update(repo.name, jira_project_key=new_key)
                    st.rerun()
            else:
                cols[2].markdown(f"`{current}`" if current else "<small>未指定</small>", unsafe_allow_html=True)

            # Multi-select rather than a separate form: which scanners a
            # repository needs is a per-repository decision, and it is already
            # stored in repos.yaml — it just had no effect until now.
            configured = repo.scanners or list(SCANNER_CHOICES)
            chosen = cols[3].multiselect(
                "扫描器",
                SCANNER_CHOICES,
                default=[s for s in configured if s in SCANNER_CHOICES],
                key=f"scan_{repo.name}",
                label_visibility="collapsed",
                placeholder="选择扫描器",
            )
            if sorted(chosen) != sorted(configured):
                watchlist.update(repo.name, scanners=list(chosen))
                st.rerun()

            if cols[4].button("停用" if repo.enabled else "启用", key=f"tog_{repo.name}"):
                watchlist.update(repo.name, enabled=not repo.enabled)
                st.rerun()

            if cols[5].button("删除", key=f"del_{repo.name}"):
                watchlist.remove(repo.name)
                st.rerun()

    st.markdown("---")
    st.markdown("#### 添加监控仓库")

    available: list[dict[str, Any]] = []
    if _github_configured():
        with st.spinner("读取 GitHub App 可访问的仓库…"):
            available = _github_session(lambda c: c.list_installation_repositories()) or []

    known = {r.name for r in repos}
    candidates = [r for r in available if r["full_name"] not in known]

    with st.form("add_repo"):
        if candidates:
            options = ["（手动输入）"] + [r["full_name"] for r in candidates]
            chosen = st.selectbox(
                "从 GitHub App 可访问的仓库中选择",
                options,
                help="只列出尚未监控的仓库。",
            )
        else:
            chosen = "（手动输入）"
            if not _github_configured():
                st.caption("GitHub App 未配置，只能手动输入仓库名。")
            elif available:
                st.caption("GitHub App 可访问的仓库都已在监控列表中。")

        manual = st.text_input("或手动输入 owner/repo", placeholder="例如 acme/payments-api")

        form_cols = st.columns([1.4, 1.4, 1])
        project_pick = form_cols[0].selectbox("Jira 项目", ["（未指定）", *project_keys])
        branch_input = form_cols[1].text_input("分支", value="main")
        scanners = form_cols[2].multiselect("扫描器", SCANNER_CHOICES, default=list(SCANNER_CHOICES))

        description = st.text_input("描述（可选）", placeholder="这个仓库是做什么的")

        submitted = st.form_submit_button("添加到监控", type="primary")

    if submitted:
        name = manual.strip() or (chosen if chosen != "（手动输入）" else "")
        candidate = MonitoredRepo(
            name=name,
            description=description.strip(),
            enabled=True,
            branches=[b.strip() for b in branch_input.split(",") if b.strip()] or ["main"],
            jira_project_key="" if project_pick == "（未指定）" else project_pick,
            scanners=list(scanners),
        )
        if not candidate.is_valid_name:
            st.error("仓库名要写成 `owner/repo` 的形式，例如 `acme/payments-api`。")
        else:
            watchlist.add(candidate)
            st.success(f"已添加 `{candidate.name}`。")
            st.rerun()


# =============================================================================
# Tab 2 — Jira projects
# =============================================================================


def _render_jira_projects() -> None:
    """List and create Jira projects, and show what files where."""
    if not _jira_configured():
        st.warning("Jira 未配置：请在 `.env` 中填好 `JIRA_BASE_URL`、`JIRA_EMAIL`、`JIRA_API_TOKEN`。")
        return

    watchlist = _watchlist()
    repos = watchlist.load()

    async def fetch_projects(client: Any) -> tuple[list[dict[str, Any]], dict[str, str]]:
        return await client.list_projects(), await client.current_account()

    with st.spinner("读取 Jira 项目…"):
        fetched = _jira_session(fetch_projects)
    projects, account = fetched if fetched else ([], {})

    account_label = account.get("display_name") or account.get("email") or account.get("account_id") or "未知"

    st.markdown("#### 站点上的 Jira 项目")
    st.caption(f"当前账号：{account_label}　·　共 {len(projects)} 个项目")

    if projects:
        usage: dict[str, list[str]] = {}
        for repo in repos:
            if repo.jira_project_key:
                usage.setdefault(repo.jira_project_key, []).append(repo.name)

        for project in projects:
            bound = usage.get(project["key"], [])
            with st.expander(f"`{project['key']}` — {project['name']}", expanded=bool(bound)):
                cols = st.columns([1, 1, 2])
                cols[0].markdown(f"**类型**  \n{project['type'] or '—'}")
                # The number is how many repositories file under this project,
                # not how many issues it holds — the previous label said 工单数
                # ("ticket count") over a count of repositories.
                cols[1].markdown(f"**绑定仓库数**  \n{len(bound)} 个")
                if bound:
                    cols[2].markdown("**绑定仓库**  \n" + "  \n".join(f"`{n}`" for n in bound))
                else:
                    cols[2].markdown("<small>没有仓库把工单建在这里</small>", unsafe_allow_html=True)

                if cols[1].button("查看工单", key=f"view_{project['key']}"):
                    from config.settings import get_settings

                    url = f"{get_settings().jira_base_url.rstrip('/')}/issues/?jql=project%3D{project['key']}"
                    st.markdown(f"[在 Jira 中打开 {project['key']} 的工单列表]({url})")
    else:
        st.info("没有读取到项目。可能是凭据无权限，或站点上还没有项目。")

    st.markdown("---")
    st.markdown("#### 新建 Jira 项目")

    with st.form("create_project"):
        cols = st.columns([1, 2])
        key = cols[0].text_input("项目 Key", placeholder="CRA", max_chars=10)
        name = cols[1].text_input("项目名称", placeholder="CRA 合规")
        st.caption("Key 会出现在工单号里（如 `CRA-1`），创建后不可更改。")

        if st.form_submit_button("创建项目", type="primary"):
            key = key.strip().upper()
            if not key or not name.strip():
                st.error("Key 和名称都要填写。")
            elif not key.replace("_", "").isalnum():
                st.error("Key 只能用字母、数字和下划线。")
            else:
                with st.spinner(f"创建项目 {key}…"):
                    created = _jira_session(lambda c: c.create_project(key, name.strip()))
                if created:
                    st.success(f"已创建项目 `{created['key']}`。")
                    st.markdown(f"[在 Jira 中打开]({created['url']})")
                    # No cache is cleared here: _jira_client is a plain factory
                    # with no @st.cache_resource, so the .clear() that used to
                    # sit on this line raised AttributeError — right after the
                    # project had been created successfully. The project list is
                    # fetched fresh on every render anyway, so there is nothing
                    # stale to drop.
                else:
                    st.warning("创建失败。Key 可能已被占用，或当前账号没有创建项目的权限。")


# =============================================================================
# Tab 3 — findings, tickets and pull requests
# =============================================================================


def _render_results() -> None:
    """Show what the runs produced, in one table with links out."""
    store = _metrics_store()

    with st.spinner("读取数据…"):
        findings = store.get_findings(limit=500) or []

    if not findings:
        st.info("还没有任何结果。跑一次流水线后，问题、工单和 PR 会出现在这里：\n\n```bash\npython -m src.main\n```")
        return

    open_prs: list[dict[str, Any]] = []
    if _github_configured():
        for repo in _watchlist().load():
            if not repo.enabled:
                continue
            with st.spinner(f"读取 {repo.name} 的 PR…"):
                prs = _github_session(lambda c, o=repo.owner, r=repo.repo: c.open_pull_requests(o, r)) or []
            for pr in prs:
                pr["repo"] = repo.name
                open_prs.append(pr)

    total = len(findings)
    with_ticket = sum(1 for f in findings if f.ticket_key)
    fixed = sum(1 for f in findings if f.fix_completed_at)
    suppressed = sum(1 for f in findings if f.suppressed)

    tiles = st.columns(5)
    for col, (label, value) in zip(
        tiles,
        (
            ("发现问题", total),
            ("已建工单", with_ticket),
            ("已修复", fixed),
            ("已抑制", suppressed),
            ("进行中 PR", len(open_prs)),
        ),
        strict=True,
    ):
        col.metric(label, value)

    if total > with_ticket:
        st.caption(
            f"{total - with_ticket} 条问题没有工单。建单可能因 Jira 瞬时故障失败，"
            "到「操作」页的「补建工单」重跑即可 —— 已有的不会重复建。"
        )

    st.markdown("---")

    filters = render_finding_filters(findings, key_prefix="console")
    rows = filters.apply(findings)[:200]

    st.markdown("#### 问题清单")
    st.caption("展开任意一条可以单独处理它：建工单、抑制、或从抑制中恢复。")

    if not rows:
        st.info("当前筛选条件下没有结果。")
        return

    for row in rows:
        _render_finding_row(row)

    if open_prs:
        st.markdown("---")
        st.markdown("#### 进行中的 Pull Request")
        for pr in open_prs:
            st.markdown(f"- [`{pr['repo']}` #{pr['number']}]({pr['url']}) — {pr['title']}")


def _render_finding_row(row: Any) -> None:
    """Render one finding with the actions that apply to it.

    Actions live per row rather than as a bulk operation: the reasons to act
    are specific to a finding — this one is a false positive, that one deserves
    a ticket even though the run did not file one — and a bulk control would
    make it easy to apply the wrong one to everything.

    Args:
        row: A FindingMetrics.
    """
    ticket_url = _ticket_url(row.ticket_key or "")
    status_bits = []
    if row.ticket_key:
        # Keep the key as plain text in the expander label; Jira navigation is
        # available as a button inside the expanded finding details.
        status_bits.append(row.ticket_key)
    elif row.suppressed:
        status_bits.append("已抑制")
    else:
        status_bits.append("未建单")
    if row.pr_url:
        status_bits.append(f"[PR]({row.pr_url})")
    elif row.fix_completed_at:
        status_bits.append("已修复")

    label = (
        f"{row.severity.upper()} · {row.vuln_id or row.finding_id[:8]} · "
        f"{row.file_path or '—'} · {' · '.join(status_bits)}"
    )

    has_ticket_link = bool(row.ticket_key and ticket_url)
    with st.expander(label, expanded=False):
        cols = st.columns([2, 1])
        with cols[0]:
            st.markdown(f"**扫描器**　{row.scanner}")
            st.markdown(f"**发现时间**　{format_time(row.detected_at)}")
            if row.suppression_reason:
                st.markdown(f"**抑制原因**　{row.suppression_reason}")
            if row.fix_started_at:
                st.markdown(f"**修复开始**　{format_time(row.fix_started_at)}")

        with cols[1]:
            if has_ticket_link:
                st.link_button(
                    f"打开 {row.ticket_key}",
                    ticket_url,
                    key=f"jira_issue_{row.finding_id}",
                    help=f"在 Jira 中打开 {row.ticket_key}",
                    width="stretch",
                )
            _render_finding_actions(row)


def _render_finding_actions(row: Any) -> None:
    """Render the buttons that act on one finding.

    Args:
        row: A FindingMetrics.
    """
    # Ticketing needs the original triaged finding, which the metrics store does
    # not keep — it records the outcome, not the assessment. Re-running the
    # pipeline is what produces a ticket for a finding, so point at that rather
    # than offering a button that could not work offline.
    if not row.ticket_key and not row.suppressed:
        st.caption("没有工单。到「操作」页用「补建工单」重跑该提交即可。")

    if row.suppressed:
        if st.button("取消抑制", key=f"unsup_{row.finding_id}", width="stretch"):
            _unsuppress_finding(row)
    else:
        if st.button("标记为抑制", key=f"sup_{row.finding_id}", width="stretch"):
            _suppress_finding(row)


def _suppress_finding(row: Any) -> None:
    """Add a suppression rule for a finding and mark it suppressed."""
    store = _metrics_store()
    reason = f"Suppressed from the dashboard by {row.vuln_id or row.finding_id[:8]}"

    if row.vuln_id:
        # The rule is keyed by vulnerability, so it also covers future scans.
        _watch_suppression_store().add_suppression(
            vuln_id=row.vuln_id,
            reason=reason,
            created_by="dashboard",
            repository=row.repository or None,
        )

    marked = store.suppress_findings_by_vuln(row.vuln_id, reason, row.repository or None) if row.vuln_id else 0
    if not marked:
        # A finding with no vulnerability ID cannot be covered by a rule; mark
        # just this record so the panel reflects the decision.
        store.suppress_finding(row.finding_id, reason)
        marked = 1

    st.toast(f"已抑制（影响 {marked} 条记录）")
    st.rerun()


def _unsuppress_finding(row: Any) -> None:
    """Remove the suppression covering a finding."""
    store = _metrics_store()
    rules = _watch_suppression_store()

    if row.vuln_id:
        existing_rules = rules.get_suppressions_for_vuln(row.vuln_id)
        includes_global_rule = any(existing.repository is None for existing in existing_rules)
        for existing in existing_rules:
            if existing.repository is None or existing.repository == (row.repository or ""):
                rules.remove_suppression(existing.id)
        store.unsuppress_findings_by_vuln(row.vuln_id, None if includes_global_rule else row.repository or None)
    else:
        store.unsuppress_finding(row.finding_id)

    st.toast("已取消抑制")
    st.rerun()


@st.cache_resource(show_spinner=False)
def _watch_suppression_store() -> Any:
    """Return the suppression rules store.

    Separate from the metrics store: rules are consulted when scanning, while
    the metrics database records what happened.
    """
    from config.settings import get_settings
    from src.scanners.suppression_store import SuppressionStore

    return SuppressionStore(db_path=Path(get_settings().suppression_db_path))


# =============================================================================
# Tab 4 — actions
# =============================================================================


def _render_actions() -> None:
    """Run things from the panel."""
    watchlist = _watchlist()
    repos = watchlist.load()

    st.markdown("#### 立即扫描")
    st.caption(
        "只运行扫描器，不调用大模型、不建工单、不开 PR，通常几秒到几十秒返回。"
        "扫描结果会写入数据库，可在「问题 / 工单 / PR」里看到。"
        "完整流水线（评估 + 建单 + 修复）请用下面的命令跑。"
    )

    if not repos:
        st.info("先在「监控目标」里加一个仓库。")
        return

    names = [r.name for r in repos if r.enabled] or [r.name for r in repos]
    picked = st.selectbox("仓库", names, key="scan_repo")
    target = next((r for r in repos if r.name == picked), None)
    branch = st.selectbox("分支", (target.branches if target else ["main"]), key="scan_branch")

    if st.button("开始扫描", type="primary"):
        st.session_state["console_scan_future"] = _console_executor().submit(_run_repo_scan, picked, branch)
    outcome = _show_task_status("console_scan_future", f"{picked} 扫描")
    if outcome is not None:
        if not outcome.ok:
            st.error(f"扫描失败：{outcome.error}")
        else:
            st.success(
                f"扫描完成 —— 提交 `{outcome.commit_hash[:7]}`"
                f"（{outcome.commit_message[:60]}），检查了 {outcome.files_scanned} 个改动文件。"
            )
            if not outcome.findings:
                st.info("这个提交没有发现问题。")
            else:
                counts = outcome.severity_counts
                summary = "　".join(f"{severity_text(s)} **{counts[s]}**" for s in SEVERITY_ORDER if s in counts)
                st.markdown(f"**发现 {len(outcome.findings)} 个问题**　{summary}")
                for finding in outcome.findings:
                    with st.expander(f"{finding.get('vuln_id') or finding['scanner']} — {finding['title'][:70]}"):
                        st.markdown(f"**位置**　`{finding['file_path']}:{finding['line_start']}`")
                        st.markdown(f"**扫描器**　{finding['scanner']}")
                        st.markdown(f"**描述**　{finding['description'][:400]}")
                        if finding.get("code_snippet"):
                            st.code(finding["code_snippet"], language="text")

            # Suppressed findings are recorded but not listed above, so say how
            # many there were — otherwise a run that found three issues and
            # suppressed two looks the same as one that found one.
            if outcome.suppressed_count:
                st.caption(f"另有 {outcome.suppressed_count} 个问题命中抑制规则，未在此列出，但已记入数据库。")
        if outcome.scan_id:
            st.caption("结果已写入数据库，可在「问题 / 工单 / PR」里查看。")

    st.markdown("---")
    _render_clone_repos()

    st.markdown("---")
    _render_backfill()

    st.markdown("---")
    st.markdown("#### 运行完整流水线")
    st.caption(
        "完整流水线由 Agent 执行：扫描 → 大模型评估 → 建 Jira 工单 → 自动修复并开 PR。"
        "每个问题的大模型评估约需 30–60 秒，因此不在面板里同步执行。"
    )
    st.code(
        "# 本地轮询模式（读取 .env 里的 GIT_REPO_PATH）\n"
        "python -m src.main\n\n"
        "# GitHub App 轮询模式（按 repos.yaml 监控多个仓库）\n"
        "python -m src.main --mode github",
        language="bash",
    )
    st.caption("运行状态见终端输出；结果会写入仪表盘的数据库，刷新本页即可看到。")


def _render_clone_repos() -> None:
    """Clone the monitored repositories into the local workspace.

    Scanning clones on demand, so this is not required to scan. It is here
    because 补建工单 needs the commits to exist in a local clone before it can
    re-run them, and pulling them all down once beats discovering that
    repository by repository.

    This replaces the GitHub page's version, which shelled out to a bare
    `git clone` over the public URL. `RepoScanner.ensure_cloned` does the same
    work with the App's installation token, so private repositories clone too.
    """
    repos = _watchlist().load()
    st.markdown("#### 克隆仓库")
    st.caption("把监控中的仓库克隆到本地工作区 `./repos`。已存在的会更新到所选分支的最新提交。")

    if not repos:
        st.info("先在「监控目标」里加一个仓库。")
        return

    targets = [r for r in repos if r.enabled] or list(repos)
    if st.button("克隆全部仓库"):
        from config.settings import get_settings
        from src.services.repo_scanner import RepoScanner

        settings = get_settings()
        scanner = RepoScanner(
            workspace=Path("./repos"),
            suppression_db=Path(settings.suppression_db_path),
            github_client=github_client(),
        )

        cloned: list[str] = []
        failed: list[tuple[str, str]] = []

        progress = st.progress(0.0, text="准备克隆…")
        for done, repo in enumerate(targets, start=1):
            progress.progress(done / len(targets), text=f"克隆 {repo.name}…")
            branch = repo.branches[0] if repo.branches else "main"
            try:
                scanner.ensure_cloned(repo.owner, repo.repo, branch)
                cloned.append(repo.name)
            except RuntimeError as e:
                # ensure_cloned raises with git's own last stderr line, which is
                # the reason (missing repository, bad credentials, no network).
                failed.append((repo.name, str(e)))
        progress.empty()

        if cloned:
            st.success(f"已更新 {len(cloned)} 个仓库：" + "、".join(f"`{n}`" for n in cloned))
        for name, reason in failed:
            st.error(f"`{name}` 克隆失败：{reason}")
        if not cloned and not failed:
            st.info("没有需要克隆的仓库。")


def _render_backfill() -> None:
    """Reprocess commits whose findings did not all get tickets.

    Ticket creation can fail on a transient Jira outage, and the run records
    the finding either way. Reprocessing is safe: finding ids are deterministic
    per commit, and a ticket is looked up by finding before being created, so
    what already exists is reused and only what is missing is added.
    """
    st.markdown("#### 补建工单")
    pending = _unticketed_commits()

    if not pending:
        st.caption("所有问题都有对应工单，无需补建。")
        return

    for entry in pending:
        st.markdown(
            f"`{entry['commit'][:7]}`（分支 `{entry['branch'] or '未知'}`）"
            f" —— {entry['total']} 条问题中 **{entry['missing']} 条没有工单**"
        )
    st.caption(
        "重跑该提交会重新扫描、评估并建单。已建过的不再重复，只补缺失的。"
        "每个问题的大模型评估约 30–60 秒，因此整轮可能需要数分钟。"
    )

    from config.settings import get_settings

    settings = get_settings()

    # Where the commit might live locally: clones made by the panel, plus the
    # repository the agent polls.
    candidates: list[tuple[str, Path]] = []
    for repo in _watchlist().load():
        clone = Path("./repos") / repo.repo
        if (clone / ".git").exists():
            candidates.append((f"{repo.name}（面板克隆）", clone))
    polled = Path(settings.git_repo_path)
    if (polled / ".git").exists():
        candidates.append((f"{polled}（Agent 轮询）", polled))

    if not candidates:
        st.warning(
            "本地找不到任何仓库。先用上面的「开始扫描」克隆一个，或确认 `.env` 里的 `GIT_REPO_PATH` 指向有效的仓库。"
        )
        return

    labels = [label for label, _ in candidates]
    picked = st.selectbox("在哪个本地仓库里找这些提交", labels, key="backfill_repo")
    repo_path = dict(candidates)[picked]

    import git as gitpy

    try:
        repo = gitpy.Repo(repo_path)
        present = []
        for entry in pending:
            try:
                repo.commit(entry["commit"])
                present.append(entry)
            except Exception:
                st.caption(f"`{entry['commit'][:7]}` 不在 `{repo_path}` 里，跳过。")
    except Exception as e:
        st.error(f"无法读取仓库 {repo_path}：{e}")
        return

    if not present:
        st.warning(
            f"这些提交都不在 `{repo_path}` 里。补建需要能读到该提交的本地仓库 —— "
            "如果它来自别的仓库，请把那个仓库克隆到 `./repos/` 后重试。"
        )
        return

    if st.button(f"重跑 {len(present)} 个提交并补建工单", type="primary", key="backfill_run"):
        st.session_state["console_backfill_future"] = _console_executor().submit(_run_backfill, repo_path, present)
    results = _show_task_status("console_backfill_future", "补建工单")
    if results is not None:
        for commit, outcome in results:
            if not outcome.ok:
                st.error(f"`{commit[:7]}` 失败：{'；'.join(outcome.errors)[:300]}")
                continue

            st.success(
                f"`{commit[:7]}` 完成 —— 问题 {outcome.findings} 条，"
                f"评估 {outcome.triaged} 条，工单 {outcome.tickets} 个"
                + (f"，失败 {outcome.tickets_failed} 个" if outcome.tickets_failed else "")
            )

        st.caption("完成。刷新本页查看最新工单状态。")


# =============================================================================
# Entry point
# =============================================================================


def render_console() -> None:
    """Render the control panel page.

    The sections are chosen with a segmented control rather than st.tabs, and
    only the chosen one is rendered. st.tabs runs the body of *every* tab on
    each rerun, so selecting one ran all four — and each of these reaches into
    Jira, GitHub or the database. That work showed up as the previous section
    lingering, greyed, for several seconds before being replaced.

    The entries carry a key, and dispatch is by key rather than by the rendered
    label, so renaming a label cannot silently break routing.
    """
    st.markdown("## 控制台")
    st.caption("在一个地方管理监控目标、Jira 项目，并查看问题、工单和 PR。")

    sections: list[tuple[str, str]] = [
        (":material/track_changes: 监控目标", "repos"),
        (":material/folder_managed: Jira 项目", "jira"),
        (":material/assignment: 问题 / 工单 / PR", "results"),
        (":material/bolt: 操作", "actions"),
    ]
    labels = [label for label, _ in sections]

    picked = st.segmented_control(
        "分区",
        labels,
        default=labels[0],
        key="console_section",
        label_visibility="collapsed",
        width="stretch",
    )
    # Clicking the active segment clears it; fall back to the first section
    # rather than rendering nothing.
    section = next((key for label, key in sections if label == picked), "repos")

    if section == "repos":
        _render_monitored_repos()
    elif section == "jira":
        _render_jira_projects()
    elif section == "results":
        _render_results()
    elif section == "actions":
        _render_actions()
