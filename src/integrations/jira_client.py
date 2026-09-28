"""Jira API client — async HTTP client for Jira Cloud/Server.

Provides methods for:
- Creating and updating issues
- Adding comments and attachments
- Transitioning issues
- Searching issues
"""

from __future__ import annotations

import base64
import re
import ssl
from typing import Any

import httpx

from src.utils.http import describe_error, proxy_from_environment
from src.utils.logger import get_logger

logger = get_logger(__name__)


# =============================================================================
# Atlassian Document Format
# =============================================================================
# The v3 API rejects a plain string for description and comment bodies:
#   "该字段值不是有效的 Atlassian 文档格式 (ADF) 内容。"
# Rich text must be sent as an ADF document. These helpers build one from the
# text the agents already produce, which is written in Jira wiki markup.

_HEADING_RE = re.compile(r"^h([1-6])\.\s*(.*)$")
_CODE_FENCE = "{code}"
_LIST_RE = re.compile(r"^([*#-]+)\s+(.*)$")


def _adf_text(text: str, marks: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Build an ADF text node."""
    node: dict[str, Any] = {"type": "text", "text": text}
    if marks:
        node["marks"] = marks
    return node


def _inline_to_adf(text: str) -> list[dict[str, Any]]:
    """Convert one line of Jira wiki markup into ADF inline nodes.

    Handles the constructs the agents emit: *bold*, _italic_ and {{monospace}}.
    Text without markup becomes a single text node.

    Args:
        text: A single line.

    Returns:
        ADF inline nodes.
    """
    nodes: list[dict[str, Any]] = []
    pattern = re.compile(r"(\*[^*\n]+\*|_[^_\n]+_|\{\{[^}\n]+\}\})")
    position = 0

    for match in pattern.finditer(text):
        if match.start() > position:
            nodes.append(_adf_text(text[position : match.start()]))

        token = match.group(0)
        if token.startswith("*"):
            nodes.append(_adf_text(token[1:-1], [{"type": "strong"}]))
        elif token.startswith("_"):
            nodes.append(_adf_text(token[1:-1], [{"type": "em"}]))
        else:
            nodes.append(_adf_text(token[2:-2], [{"type": "code"}]))
        position = match.end()

    if position < len(text):
        nodes.append(_adf_text(text[position:]))

    return nodes or [_adf_text("")]


def text_to_adf(text: str) -> dict[str, Any]:
    """Convert Jira wiki markup into an ADF document.

    Supports the subset the agents produce — headings, code blocks, bullet and
    numbered lists, horizontal rules, and inline bold/italic/monospace — and
    falls back to plain paragraphs for everything else, so no content is lost
    if the markup is not recognised.

    Args:
        text: Text in Jira wiki markup, or plain text.

    Returns:
        An ADF document suitable for a description or comment body.
    """
    content: list[dict[str, Any]] = []
    paragraph: list[str] = []
    code_lines: list[str] = []
    in_code = False

    def flush_paragraph() -> None:
        if paragraph:
            content.append(
                {
                    "type": "paragraph",
                    "content": _inline_to_adf("\n".join(paragraph)),
                }
            )
            paragraph.clear()

    for line in text.splitlines():
        stripped = line.strip()

        if stripped == _CODE_FENCE:
            if in_code:
                content.append(
                    {
                        "type": "codeBlock",
                        "attrs": {"language": "text"},
                        "content": [_adf_text("\n".join(code_lines))] if code_lines else [],
                    }
                )
                code_lines.clear()
            else:
                flush_paragraph()
            in_code = not in_code
            continue

        if in_code:
            code_lines.append(line)
            continue

        if not stripped:
            flush_paragraph()
            continue

        if set(stripped) == {"-"} and len(stripped) >= 4:
            flush_paragraph()
            content.append({"type": "rule"})
            continue

        heading = _HEADING_RE.match(stripped)
        if heading:
            flush_paragraph()
            content.append(
                {
                    "type": "heading",
                    "attrs": {"level": int(heading.group(1))},
                    "content": _inline_to_adf(heading.group(2)),
                }
            )
            continue

        paragraph.append(stripped)

    # An unterminated code fence still contributes its content.
    if code_lines:
        content.append(
            {
                "type": "codeBlock",
                "attrs": {"language": "text"},
                "content": [_adf_text("\n".join(code_lines))],
            }
        )
    flush_paragraph()

    if not content:
        content = [{"type": "paragraph", "content": [_adf_text("")]}]

    return {"type": "doc", "version": 1, "content": content}


def _as_adf(value: Any) -> Any:
    """Return an ADF document, converting plain text when needed.

    Args:
        value: A string, an existing ADF document, or None.

    Returns:
        An ADF document, or the value unchanged when it is not text.
    """
    if isinstance(value, str):
        return text_to_adf(value)
    return value


class _RetryingAsyncClient(httpx.AsyncClient):
    """AsyncClient that retries transient transport failures.

    Jira and the proxy in front of it drop connections often enough that a
    single attempt loses the work — one run lost a ticket to "Server
    disconnected without sending a response". Retries are limited to requests
    that are safe to repeat: idempotent methods, which HTTP allows to be
    replayed, plus POST only when the connection could not be established at
    all, so a request that may already have been applied is never sent twice.
    """

    # Set by JiraClient after construction; class-level so send() always finds
    # it regardless of how the client was built.
    max_attempts: int = 3

    async def send(self, request: httpx.Request, **kwargs: Any) -> httpx.Response:
        from tenacity import AsyncRetrying, retry_if_exception, stop_after_attempt, wait_exponential

        idempotent = request.method in ("GET", "HEAD", "PUT", "DELETE", "OPTIONS")

        def is_retryable(exc: BaseException) -> bool:
            if not isinstance(exc, (httpx.HTTPError, ssl.SSLError, ConnectionError, TimeoutError)):
                return False
            if isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout)):
                # Never reached the server, so replaying cannot duplicate work.
                return True
            # A request that may already have been applied is only retried when
            # HTTP allows it to be replayed.
            return idempotent

        async for attempt in AsyncRetrying(
            stop=stop_after_attempt(self.max_attempts),
            wait=wait_exponential(multiplier=1, min=2, max=30),
            retry=retry_if_exception(is_retryable),
            reraise=True,
            before_sleep=lambda info: logger.warning(
                "Retrying Jira request",
                method=request.method,
                url=str(request.url),
                attempt=info.attempt_number,
                error=str(info.outcome.exception()) if info.outcome else "",
            ),
        ):
            with attempt:
                return await super().send(request, **kwargs)

        raise RuntimeError("unreachable: AsyncRetrying either returns or raises")


class JiraClient:
    """Async Jira REST API client.

    Supports both Jira Cloud and Jira Server with basic authentication.
    """

    def __init__(
        self,
        base_url: str,
        email: str,
        api_token: str,
        timeout: float = 30.0,
        max_attempts: int = 3,
    ) -> None:
        """Initialize the Jira client.

        Args:
            base_url: Jira instance URL (e.g., https://org.atlassian.net).
            email: User email for authentication.
            api_token: API token for authentication.
            timeout: Request timeout in seconds.
            max_attempts: Attempts per request before giving up, for transient
                transport failures only.
        """
        self.base_url = base_url.rstrip("/")
        self.email = email
        self.api_token = api_token
        self.timeout = timeout

        # Build auth header
        auth_string = f"{email}:{api_token}"
        auth_bytes = base64.b64encode(auth_string.encode()).decode()
        self._auth_header = f"Basic {auth_bytes}"

        self._max_attempts = max_attempts
        self._client: httpx.AsyncClient | None = None

        logger.info("Jira client initialized", base_url=base_url)

    @property
    def client(self) -> httpx.AsyncClient:
        """Get or create HTTP client."""
        if self._client is None:
            # Resolve the proxy explicitly rather than letting httpx read the
            # environment. httpx's own env handling fails on some proxy
            # configurations that curl and other clients accept, and it
            # surfaces as a bare ConnectError('') that says nothing about the
            # cause. Passing the proxy we resolved makes the failure legible.
            proxy = proxy_from_environment()
            if proxy:
                logger.info("Using proxy for Jira", proxy=proxy)

            self._client = _RetryingAsyncClient(
                base_url=self.base_url,
                headers={
                    "Authorization": self._auth_header,
                    # No default Content-Type: a client-level "application/json"
                    # overrides the multipart boundary httpx sets for file
                    # uploads, and Jira rejects those with 415. httpx adds the
                    # JSON header by itself wherever a request passes json=.
                    "Accept": "application/json",
                },
                timeout=self.timeout,
                proxy=proxy,
                trust_env=not proxy,
            )
            self._client.max_attempts = self._max_attempts
        return self._client

    async def close(self) -> None:
        """Close the HTTP client."""
        if self._client:
            await self._client.aclose()
            self._client = None

    async def create_issue(
        self,
        project_key: str,
        issue_type: str,
        summary: str,
        description: str,
        priority: str = "Medium",
        labels: list[str] | None = None,
        component: str | None = None,
        custom_fields: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Create a new Jira issue.

        Args:
            project_key: Project key (e.g., "CRA").
            issue_type: Issue type (e.g., "Bug", "Task"). Must match a type the
                project defines, in the site's own language.
            summary: Issue summary.
            description: Issue description, in Jira wiki markup or plain text.
                Converted to ADF, which the v3 API requires.
            priority: Priority level, or "" to omit it. Jira rejects a priority
                the issue type does not offer, which is common on next-gen
                projects.
            labels: List of labels.
            component: Component name, or None to omit it. Jira rejects a
                component the project does not define.
            custom_fields: Additional custom fields.

        Returns:
            Dict with issue key and URL.
        """
        fields: dict[str, Any] = {
            "project": {"key": project_key},
            "issuetype": {"name": issue_type},
            "summary": summary,
            # v3 requires an ADF document here; a plain string is rejected.
            "description": _as_adf(description),
        }

        if priority:
            fields["priority"] = {"name": priority}

        if labels:
            # Jira rejects a label containing whitespace, which also fails the
            # whole ticket. Drop those rather than lose the issue over a label.
            usable = [label for label in labels if label and not any(c.isspace() for c in label)]
            if len(usable) != len(labels):
                logger.warning(
                    "Dropped labels Jira cannot accept",
                    dropped=[label for label in labels if label not in usable],
                )
            if usable:
                fields["labels"] = usable

        if component:
            fields["components"] = [{"name": component}]

        if custom_fields:
            fields.update(custom_fields)

        payload = {"fields": fields}

        try:
            response = await self.client.post("/rest/api/3/issue", json=payload)
            response.raise_for_status()

            data = response.json()
            issue_key = data["key"]
            issue_url = f"{self.base_url}/browse/{issue_key}"

            logger.info("Created Jira issue", key=issue_key, url=issue_url)

            return {
                "key": issue_key,
                "id": data["id"],
                "url": issue_url,
                "status": "Open",
            }

        except httpx.HTTPStatusError as e:
            logger.error(
                "Failed to create Jira issue",
                status=e.response.status_code,
                error=e.response.text,
            )
            raise
        except httpx.HTTPError as e:
            # A transport failure (proxy, TLS, dropped connection) never gets a
            # response, so it must be reported here too — otherwise it surfaces
            # further up with no detail at all.
            logger.error(
                "Failed to reach Jira while creating an issue",
                project=project_key,
                error=describe_error(e),
            )
            raise

    async def add_comment(self, issue_key: str, comment: str) -> dict[str, Any]:
        """Add a comment to an issue.

        Args:
            issue_key: Issue key.
            comment: Comment text, in Jira wiki markup or plain text. Converted
                to ADF, which the v3 API requires; an ADF text node cannot
                carry newlines, so multi-line comments need real paragraphs.

        Returns:
            Comment data.
        """
        payload = {"body": text_to_adf(comment)}

        try:
            response = await self.client.post(
                f"/rest/api/3/issue/{issue_key}/comment",
                json=payload,
            )
            response.raise_for_status()

            logger.debug("Added comment", issue=issue_key)
            return response.json()

        except httpx.HTTPStatusError as e:
            logger.error("Failed to add comment", issue=issue_key, error=str(e))
            raise

    async def transition_issue(self, issue_key: str, transition_name: str) -> bool:
        """Transition an issue to a new status.

        Args:
            issue_key: Issue key.
            transition_name: Target status name.

        Returns:
            True if transition succeeded.
        """
        # First, get available transitions
        try:
            response = await self.client.get(f"/rest/api/3/issue/{issue_key}/transitions")
            response.raise_for_status()
            transitions = response.json().get("transitions", [])

            # Find matching transition
            transition_id = None
            for t in transitions:
                if t["name"].lower() == transition_name.lower():
                    transition_id = t["id"]
                    break

            if not transition_id:
                logger.warning(
                    "Transition not found",
                    issue=issue_key,
                    transition=transition_name,
                )
                return False

            # Execute transition
            payload = {"transition": {"id": transition_id}}
            response = await self.client.post(
                f"/rest/api/3/issue/{issue_key}/transitions",
                json=payload,
            )
            response.raise_for_status()

            logger.info("Transitioned issue", issue=issue_key, transition=transition_name)
            return True

        except httpx.HTTPStatusError as e:
            logger.error("Failed to transition issue", issue=issue_key, error=str(e))
            return False

    async def add_labels(self, issue_key: str, labels: list[str]) -> bool:
        """Add labels to an issue.

        Args:
            issue_key: Issue key.
            labels: Labels to add.

        Returns:
            True if labels were added.
        """
        payload = {"update": {"labels": [{"add": label} for label in labels]}}

        try:
            response = await self.client.put(
                f"/rest/api/3/issue/{issue_key}",
                json=payload,
            )
            response.raise_for_status()

            logger.debug("Added labels", issue=issue_key, labels=labels)
            return True

        except httpx.HTTPStatusError as e:
            logger.error("Failed to add labels", issue=issue_key, error=str(e))
            return False

    async def attach_file(
        self,
        issue_key: str,
        filename: str,
        content: str | bytes,
    ) -> dict[str, Any]:
        """Attach a file to an issue.

        Args:
            issue_key: Issue key.
            filename: Attachment filename.
            content: File content (string or bytes).

        Returns:
            Attachment data.
        """
        if isinstance(content, str):
            content = content.encode()

        try:
            response = await self.client.post(
                f"/rest/api/3/issue/{issue_key}/attachments",
                headers={"X-Atlassian-Token": "no-check"},
                files={"file": (filename, content)},
            )
            response.raise_for_status()

            logger.debug("Attached file", issue=issue_key, filename=filename)
            return response.json()

        except httpx.HTTPStatusError as e:
            logger.error("Failed to attach file", issue=issue_key, error=str(e))
            raise

    async def get_issue(self, issue_key: str) -> dict[str, Any]:
        """Get issue details.

        Args:
            issue_key: Issue key.

        Returns:
            Issue data.
        """
        try:
            response = await self.client.get(f"/rest/api/3/issue/{issue_key}")
            response.raise_for_status()
            return response.json()

        except httpx.HTTPStatusError as e:
            logger.error("Failed to get issue", issue=issue_key, error=str(e))
            raise

    async def search_issues(
        self,
        jql: str,
        max_results: int = 50,
        fields: str = "key,summary,status",
    ) -> list[dict[str, Any]]:
        """Search for issues using JQL.

        Uses the /search/jql endpoint. Atlassian removed the older
        POST /rest/api/3/search, which now answers 410 Gone, so a client still
        calling it fails outright.

        Args:
            jql: JQL query string.
            max_results: Maximum results to return.
            fields: Comma-separated fields to return.

        Returns:
            List of issue data.
        """
        try:
            response = await self.client.get(
                "/rest/api/3/search/jql",
                params={"jql": jql, "maxResults": max_results, "fields": fields},
            )
            response.raise_for_status()
            return response.json().get("issues", [])
        except httpx.HTTPError as e:
            logger.error("Failed to search issues", jql=jql, error=describe_error(e))
            raise

    # -------------------------------------------------------------------------
    # Projects
    # -------------------------------------------------------------------------

    async def current_account(self) -> dict[str, str]:
        """Return the authenticated account.

        Returns:
            {"account_id", "display_name", "email"}, with empty values when the
            account cannot be read.
        """
        try:
            response = await self.client.get("/rest/api/3/myself")
            response.raise_for_status()
            data = response.json()
            return {
                "account_id": data.get("accountId", ""),
                "display_name": data.get("displayName", ""),
                "email": data.get("emailAddress", ""),
            }
        except httpx.HTTPError as e:
            logger.error("Failed to read the current Jira account", error=describe_error(e))
            return {"account_id": "", "display_name": "", "email": ""}

    async def current_account_id(self) -> str:
        """Return the authenticated account's id.

        Needed as the lead when creating a project, which Jira requires.

        Returns:
            The account id, or "" when it cannot be determined.
        """
        return (await self.current_account()).get("account_id", "")

    async def list_projects(self) -> list[dict[str, Any]]:
        """List the projects visible to the authenticated account.

        Returns:
            Projects as {"key", "name", "type"}, sorted by key.
        """
        try:
            response = await self.client.get("/rest/api/3/project/search", params={"maxResults": 100})
            response.raise_for_status()
            values = response.json().get("values", [])
            return sorted(
                (
                    {
                        "key": p.get("key", ""),
                        "name": p.get("name", ""),
                        "type": p.get("projectTypeKey", ""),
                    }
                    for p in values
                ),
                key=lambda p: p["key"],
            )
        except httpx.HTTPError as e:
            logger.error("Failed to list Jira projects", error=describe_error(e))
            return []

    async def list_issue_types(self, project_key: str) -> list[dict[str, Any]]:
        """List the issue types a project accepts.

        The names are localised, so the caller has to pick one the site
        actually uses rather than assuming "Bug".

        Args:
            project_key: Project key.

        Returns:
            Issue types as {"id", "name", "subtask"}.
        """
        try:
            response = await self.client.get(f"/rest/api/3/issue/createmeta/{project_key}/issuetypes")
            response.raise_for_status()
            return [
                {
                    "id": t.get("id", ""),
                    "name": t.get("name", ""),
                    "subtask": bool(t.get("subtask")),
                }
                for t in response.json().get("issueTypes", [])
            ]
        except httpx.HTTPError as e:
            logger.error("Failed to list issue types", project=project_key, error=describe_error(e))
            return []

    async def create_project(
        self,
        key: str,
        name: str,
        template: str = "com.pyxis.greenhopper.jira:gh-simplified-kanban-classic",
    ) -> dict[str, Any]:
        """Create a software project.

        Args:
            key: Project key, e.g. "CRA". Must be unused and uppercase.
            name: Project name.
            template: Jira project template id; the default is a simplified
                kanban board.

        Returns:
            The created project as {"key", "id", "url"}.

        Raises:
            httpx.HTTPStatusError: When Jira rejects the request, e.g. because
                the key is taken or the account may not create projects.
        """
        lead = await self.current_account_id()
        payload: dict[str, Any] = {
            "key": key,
            "name": name,
            "projectTypeKey": "software",
            "projectTemplateKey": template,
        }
        if lead:
            payload["leadAccountId"] = lead

        response = await self.client.post("/rest/api/3/project", json=payload)
        if response.status_code >= 400:
            logger.error(
                "Failed to create Jira project",
                key=key,
                status=response.status_code,
                error=response.text,
            )
        response.raise_for_status()

        data = response.json()
        logger.info("Created Jira project", key=data.get("key"), name=name)
        return {
            "key": data.get("key", key),
            "id": str(data.get("id", "")),
            "url": f"{self.base_url}/jira/software/projects/{data.get('key', key)}/boards",
        }

    async def delete_project(self, key: str) -> bool:
        """Delete a project.

        Args:
            key: Project key.

        Returns:
            True when the project was deleted.
        """
        try:
            response = await self.client.delete(f"/rest/api/3/project/{key}")
            response.raise_for_status()
            logger.info("Deleted Jira project", key=key)
            return True
        except httpx.HTTPError as e:
            logger.error("Failed to delete Jira project", key=key, error=describe_error(e))
            return False
