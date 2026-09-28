"""Preflight check — verify everything CRA-AGENT needs before a run.

Each check reports what it found and how to fix it, so a failing run can be
diagnosed from one command instead of reading the agent's logs.

Usage:
    python scripts/check_setup.py           # checks everything
    python scripts/check_setup.py --offline # skip the network checks
"""

from __future__ import annotations

import argparse
import asyncio
import shutil
import sys
from pathlib import Path

# Allow running as a plain script from the repository root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from config.settings import Settings, get_settings  # noqa: E402
from src.integrations.jira_client import JiraClient  # noqa: E402
from src.integrations.llm_client import LLMClient  # noqa: E402

LABEL_OK = "  ok   "
LABEL_FAIL = "  FAIL "
LABEL_WARN = "  warn "


class Report:
    """Collects check outcomes and decides the exit status."""

    def __init__(self) -> None:
        self.failures = 0
        self.warnings = 0

    def ok(self, label: str, detail: str = "") -> None:
        print(f"{LABEL_OK} {label}" + (f" — {detail}" if detail else ""))

    def fail(self, label: str, detail: str) -> None:
        self.failures += 1
        print(f"{LABEL_FAIL} {label} — {detail}")

    def warn(self, label: str, detail: str) -> None:
        self.warnings += 1
        print(f"{LABEL_WARN} {label} — {detail}")


def check_scanners(report: Report, settings: Settings) -> None:
    """Check that the external scanner binaries are on PATH."""
    print("\nScanner binaries")
    for label, configured in (
        ("semgrep", settings.semgrep_path),
        ("pip-audit", settings.pip_audit_path),
        ("gitleaks", settings.gitleaks_path),
    ):
        found = shutil.which(configured)
        if found:
            report.ok(label, found)
        else:
            report.fail(
                label,
                f"not found (looked for {configured!r}); install it or set {label.upper().replace('-', '_')}_PATH",
            )


def check_repository(report: Report, settings: Settings) -> None:
    """Check the monitored repository exists and carries the tracked branches."""
    print("\nMonitored repository")
    import git

    path = Path(settings.git_repo_path)
    try:
        repo = git.Repo(path)
    except Exception as e:
        report.fail(
            "repository",
            f"cannot open {path}: {e}. Set GIT_REPO_PATH to a git repository "
            f"(target-repo/ is a placeholder and is gitignored)",
        )
        return

    report.ok("repository", str(path.resolve()))

    branches = settings.git_branch_list
    missing = [b for b in branches if b not in [r.name for r in repo.refs]]
    if missing:
        report.warn(
            "branches",
            f"configured but absent, will be skipped: {missing} (present: {[r.name for r in repo.refs]})",
        )
    else:
        report.ok("branches", ", ".join(branches))

    if not repo.remotes:
        report.warn(
            "remote",
            "no git remote configured; the fixer cannot push branches or open pull requests",
        )
    else:
        report.ok("remote", ", ".join(r.name for r in repo.remotes))


def check_databases(report: Report, settings: Settings) -> None:
    """Check the SQLite databases can be created where configured."""
    print("\nLocal databases")
    for label, path in (
        ("suppression store", Path(settings.suppression_db_path)),
        ("metrics store", Path(settings.metrics_db_path)),
    ):
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch(exist_ok=True)
            report.ok(label, str(path))
        except OSError as e:
            report.fail(label, f"cannot write {path}: {e}")


async def check_llm(report: Report, settings: Settings) -> None:
    """Check the LLM endpoint answers."""
    print("\nLLM")
    provider = settings.llm_provider
    api_key = settings.openai_api_key if provider == "openai" else settings.anthropic_api_key
    if not api_key or api_key.startswith(("sk-your", "your-")):
        report.fail("api key", f"{provider.upper()}_API_KEY is unset or still the placeholder")
        return

    client = LLMClient(
        provider=provider,
        model=settings.llm_model,
        api_key=api_key,
        base_url=settings.openai_base_url if provider == "openai" else None,
        temperature=settings.llm_temperature,
        max_tokens=settings.llm_max_tokens,
        session_id=settings.llm_session_id,
    )
    report.ok("endpoint", f"{provider} / {settings.llm_model} @ {client.base_url or 'default'}")

    try:
        reply = await client.generate("Reply with the single word: READY")
    except Exception as e:
        report.fail(
            "request",
            f"{type(e).__name__}: {e}. Check the key, the model name, and whether this "
            f"gateway needs an extra header (see LLM_SESSION_ID)",
        )
        return

    if reply.strip():
        report.ok("request", f"model replied {reply.strip()[:40]!r}")
    else:
        report.warn(
            "request",
            "model returned empty content — reasoning models spend tokens before answering, so raise LLM_MAX_TOKENS",
        )


async def check_jira(report: Report, settings: Settings) -> None:
    """Check Jira credentials and that the configured project accepts tickets."""
    print("\nJira")
    if "your-org" in settings.jira_base_url or not settings.jira_api_token:
        report.fail(
            "credentials",
            "JIRA_BASE_URL is still the placeholder or JIRA_API_TOKEN is unset; tickets will fail to create",
        )
        return

    client = JiraClient(
        base_url=settings.jira_base_url,
        email=settings.jira_email,
        api_token=settings.jira_api_token,
    )
    report.ok("site", settings.jira_base_url)

    try:
        who = await client.client.get("/rest/api/3/myself")
        who.raise_for_status()
        report.ok("authentication", f"as {who.json().get('displayName', '?')}")
    except Exception as e:
        report.fail(
            "authentication",
            f"{type(e).__name__}: {e}. Jira Cloud needs the account email plus an API "
            f"token from https://id.atlassian.com/manage-profile/security/api-tokens",
        )
        await client.close()
        return

    try:
        project = await client.client.get(f"/rest/api/3/project/{settings.jira_project_key}")
        if project.status_code == 404:
            report.fail(
                "project",
                f"{settings.jira_project_key!r} not found; set JIRA_PROJECT_KEY to a project "
                f"key that exists on this site",
            )
            await client.close()
            return
        project.raise_for_status()
        report.ok("project", f"{project.json().get('key')} — {project.json().get('name')}")

        meta = await client.client.get(f"/rest/api/3/issue/createmeta/{settings.jira_project_key}/issuetypes")
        if meta.status_code == 200:
            types = [t.get("name") for t in meta.json().get("issueTypes", [])]
            if settings.jira_issue_type in types:
                report.ok("issue type", settings.jira_issue_type)
            else:
                report.fail(
                    "issue type",
                    f"{settings.jira_issue_type!r} is not available in this project; "
                    f"choose one of {types} via JIRA_ISSUE_TYPE",
                )

        priorities = await client.client.get("/rest/api/3/priority")
        if priorities.status_code == 200:
            names = [p.get("name") for p in priorities.json()]
            expected = {"Highest", "High", "Medium", "Low", "Lowest"}
            absent = sorted(expected - set(names))
            if absent:
                report.warn(
                    "priorities",
                    f"the site has no {absent}; tickets using them will be rejected",
                )
            else:
                report.ok("priorities", "standard set present")

        if settings.jira_component:
            components = await client.client.get(f"/rest/api/3/project/{settings.jira_project_key}/components")
            if components.status_code == 200:
                names = [c.get("name") for c in components.json()]
                if settings.jira_component in names:
                    report.ok("component", settings.jira_component)
                else:
                    report.warn(
                        "component",
                        f"{settings.jira_component!r} is not defined in this project "
                        f"(has {names or 'none'}); set JIRA_COMPONENT= to file tickets "
                        f"without a component",
                    )
    except Exception as e:
        report.fail("project lookup", f"{type(e).__name__}: {e}")
    finally:
        await client.close()


async def main() -> int:
    parser = argparse.ArgumentParser(description="Check the CRA-AGENT setup")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="skip the checks that call the LLM and Jira",
    )
    args = parser.parse_args()

    settings = get_settings()
    report = Report()

    check_scanners(report, settings)
    check_repository(report, settings)
    check_databases(report, settings)

    if args.offline:
        print("\nLLM\n  skip   --offline")
        print("\nJira\n  skip   --offline")
    else:
        await check_llm(report, settings)
        await check_jira(report, settings)

    print()
    if report.failures:
        print(f"{report.failures} check(s) failed, {report.warnings} warning(s)")
        return 1
    print(f"all checks passed ({report.warnings} warning(s))")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
