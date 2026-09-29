"""FastAPI webhook server for receiving Jira and GitHub events.

Provides endpoints for:
- Jira webhook events (issue updates, transitions)
- GitHub webhook events (push, pull_request)
- Health checks
- Metrics
"""

from __future__ import annotations

import hashlib
import hmac
from typing import TYPE_CHECKING, Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from src.utils.logger import get_logger
from src.webhook.github_handler import GitHubWebhookHandler
from src.webhook.handlers import JiraWebhookHandler

if TYPE_CHECKING:
    from config.settings import Settings
    from src.analytics.metrics_store import MetricsStore
    from src.integrations.git_client import GitClient
    from src.integrations.github_client import GitHubClient
    from src.integrations.jira_client import JiraClient
    from src.integrations.llm_client import LLMClient
    from src.scanners.suppression_store import SuppressionStore

logger = get_logger(__name__)


def create_app(
    jira_client: JiraClient,
    llm_client: LLMClient,
    git_client: GitClient,
    suppression_store: SuppressionStore,
    metrics_store: MetricsStore | None = None,
    github_client: GitHubClient | None = None,
    webhook_secret: str = "",
    github_webhook_secret: str = "",
    verify_jira_signature: bool = False,
    scan_callback: Any = None,
) -> FastAPI:
    """Create the FastAPI application.

    Args:
        jira_client: Jira API client.
        llm_client: LLM client.
        git_client: Git operations client.
        suppression_store: Suppression rules store.
        metrics_store: Optional finding records, so a Jira suppression is also
            reflected on the findings already recorded.
        github_client: GitHub API client (optional).
        webhook_secret: Secret for Jira webhook signature validation.
        github_webhook_secret: Secret for GitHub webhook signature validation.
        verify_jira_signature: Reject Jira webhooks whose signature does not
            match. Only enable once the Jira webhook is registered to send
            X-Hub-Signature, since Jira's default webhooks do not sign.
        scan_callback: Async function to call when scan is needed.

    Returns:
        Configured FastAPI application.
    """
    app = FastAPI(
        title="CRA-AGENT Webhook Server",
        description="Webhook server for CRA compliance agent",
        version="0.1.0",
    )

    # Initialize Jira webhook handler
    webhook_handler = JiraWebhookHandler(
        jira_client=jira_client,
        llm_client=llm_client,
        git_client=git_client,
        suppression_store=suppression_store,
        metrics_store=metrics_store,
    )

    # Initialize GitHub webhook handler if client provided
    github_handler: GitHubWebhookHandler | None = None
    if github_client:
        github_handler = GitHubWebhookHandler(
            github_client=github_client,
            webhook_secret=github_webhook_secret,
            scan_callback=scan_callback,
        )

    # -------------------------------------------------------------------------
    # Index
    # -------------------------------------------------------------------------

    @app.get("/", response_class=HTMLResponse)
    async def index() -> str:
        """Landing page listing the available endpoints.

        Without this, opening the server in a browser returns 404 and looks
        like the server failed to start, when it is running normally.
        """
        github_state = "enabled" if github_client else "not configured"
        rows = "".join(
            f'<tr><td><code>{method}</code></td><td><a href="{path}"><code>{path}</code></a></td><td>{desc}</td></tr>'
            for method, path, desc in (
                ("GET", "/health", "Liveness probe"),
                ("GET", "/ready", "Readiness probe"),
                ("GET", "/metrics", "Suppression statistics"),
                ("POST", "/webhook/jira", "Jira issue and comment events"),
                ("POST", "/webhook/github", f"GitHub push and PR events ({github_state})"),
                ("POST", "/trigger/scan", "Request a scan"),
                ("POST", "/trigger/suppress", "Add a suppression rule"),
                ("GET", "/docs", "Interactive API documentation"),
            )
        )
        return (
            "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
            "<title>CRA-AGENT Webhook Server</title><style>"
            "body{font-family:-apple-system,Segoe UI,sans-serif;max-width:720px;"
            "margin:48px auto;padding:0 20px;color:#1f2937}"
            "h1{font-size:1.4rem;margin-bottom:4px}"
            "p.sub{color:#6b7280;margin-top:0}"
            "table{border-collapse:collapse;width:100%;margin-top:20px}"
            "th,td{text-align:left;padding:8px 12px;border-bottom:1px solid #e5e7eb}"
            "th{font-size:.75rem;text-transform:uppercase;letter-spacing:.05em;color:#6b7280}"
            "code{background:#f3f4f6;padding:1px 5px;border-radius:3px;font-size:.85em}"
            "</style></head><body>"
            "<h1>CRA-AGENT Webhook Server</h1>"
            "<p class='sub'>The server is running. These endpoints accept machine "
            "calls; only the GET routes render in a browser.</p>"
            f"<table><thead><tr><th>Method</th><th>Path</th><th>Purpose</th></tr>"
            f"</thead><tbody>{rows}</tbody></table>"
            "</body></html>"
        )

    # -------------------------------------------------------------------------
    # Health check endpoints
    # -------------------------------------------------------------------------

    @app.get("/health")
    async def health_check() -> dict[str, str]:
        """Health check endpoint."""
        return {"status": "healthy", "service": "cra-agent-webhook"}

    @app.get("/ready")
    async def readiness_check() -> dict[str, str]:
        """Readiness check endpoint."""
        return {"status": "ready"}

    # -------------------------------------------------------------------------
    # Jira webhook endpoint
    # -------------------------------------------------------------------------

    @app.post("/webhook/jira")
    async def jira_webhook(request: Request) -> JSONResponse:
        """Receive Jira webhook events.

        Handles:
        - jira:issue_updated
        - jira:issue_created
        - comment_created
        """
        try:
            # Validate webhook signature when asked to. Off by default because
            # a Jira webhook that does not sign its payload would otherwise be
            # rejected outright.
            if verify_jira_signature:
                signature = request.headers.get("X-Hub-Signature", "")
                if not await _validate_signature(request, signature, webhook_secret):
                    raise HTTPException(status_code=401, detail="Invalid signature")

            # Parse webhook payload
            payload = await request.json()
            webhook_event = payload.get("webhookEvent", "")

            # Not `event=`: structlog's logging methods take their message as a
            # parameter named `event`, so passing `event=` as a keyword
            # collides with it and raises TypeError — which made this endpoint
            # answer 500 to every webhook, Jira or GitHub.
            logger.info("Received Jira webhook", webhook_event=webhook_event)

            # Route to appropriate handler
            result = await webhook_handler.handle_event(payload)

            return JSONResponse(
                status_code=200,
                content={"status": "processed", "result": result},
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Webhook processing failed", error=str(e))
            return JSONResponse(
                status_code=500,
                content={"status": "error", "error": str(e)},
            )

    # -------------------------------------------------------------------------
    # GitHub webhook endpoint
    # -------------------------------------------------------------------------

    @app.post("/webhook/github")
    async def github_webhook(request: Request) -> JSONResponse:
        """Receive GitHub webhook events.

        Handles:
        - push (new commits)
        - pull_request (PR opened/updated)
        - ping (webhook test)
        - installation (app installed)
        """
        if not github_handler:
            return JSONResponse(
                status_code=503,
                content={"status": "error", "error": "GitHub integration not configured"},
            )

        try:
            # Get event type from header
            event_type = request.headers.get("X-GitHub-Event", "")
            delivery_id = request.headers.get("X-GitHub-Delivery", "")

            # Verify webhook signature if secret configured
            if github_webhook_secret:
                signature = request.headers.get("X-Hub-Signature-256", "")
                body = await request.body()
                if not github_handler.verify_signature(body, signature):
                    raise HTTPException(status_code=401, detail="Invalid signature")

            # Parse webhook payload
            payload = await request.json()

            logger.info(
                "Received GitHub webhook",
                webhook_event=event_type,
                delivery=delivery_id[:8] if delivery_id else "",
            )

            # Route to appropriate handler
            result = await github_handler.handle_event(event_type, payload)

            return JSONResponse(
                status_code=200,
                content={"status": "processed", "result": result},
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("GitHub webhook processing failed", error=str(e))
            return JSONResponse(
                status_code=500,
                content={"status": "error", "error": str(e)},
            )

    # -------------------------------------------------------------------------
    # Manual trigger endpoints
    # -------------------------------------------------------------------------

    @app.post("/trigger/scan")
    async def trigger_scan(request: Request) -> JSONResponse:
        """Reject a manual scan request, pointing at where scans can be started.

        This endpoint does not scan and has no scan to hand off to. It used to
        answer "202 accepted" with a "Manual scan triggered" log line while
        doing nothing at all — a 202 tells the caller the work was queued, so
        every caller was told a lie and no scan ever ran.

        It cannot simply be implemented here: running a scan needs a scan
        callback (the scanner service passes one to `create_app` via
        `scan_callback`, main.py:317) and this server's own `build_app()` wires
        none up, and the request body names a commit but no repository to
        scan. Reporting the gap honestly is the smaller and safer change;
        answering 501 says "this is not implemented" instead of pretending.

        Request body (still validated, so callers get a precise error):
        {
            "commit_hash": "abc123...",
            "branch": "main"
        }
        """
        try:
            payload = await request.json()
            commit_hash = payload.get("commit_hash")
            branch = payload.get("branch", "main")

            if not commit_hash:
                raise HTTPException(status_code=400, detail="commit_hash required")

            logger.warning(
                "Manual scan requested but not implemented",
                commit=commit_hash[:7],
                branch=branch,
            )

            return JSONResponse(
                status_code=501,
                content={
                    "status": "not_implemented",
                    "commit": commit_hash[:7],
                    "detail": (
                        "POST /trigger/scan does not run a scan. Start one from the "
                        "dashboard's 控制台 → 操作 section, or run `python -m src.main`."
                    ),
                },
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Manual scan trigger failed", error=str(e))
            return JSONResponse(
                status_code=500,
                content={"status": "error", "error": str(e)},
            )

    @app.post("/trigger/suppress")
    async def trigger_suppress(request: Request) -> JSONResponse:
        """Manually add a suppression rule.

        Request body:
        {
            "vuln_id": "CVE-2024-1234",
            "reason": "False positive",
            "jira_issue_key": "CRA-123"
        }
        """
        try:
            payload = await request.json()
            vuln_id = payload.get("vuln_id")
            reason = payload.get("reason", "Manual suppression")
            jira_key = payload.get("jira_issue_key")

            if not vuln_id:
                raise HTTPException(status_code=400, detail="vuln_id required")

            suppression = suppression_store.add_suppression(
                vuln_id=vuln_id,
                reason=reason,
                jira_issue_key=jira_key,
                created_by="manual",
            )

            logger.info("Manual suppression added", vuln_id=vuln_id)

            return JSONResponse(
                status_code=201,
                content={"status": "created", "suppression_id": suppression.id},
            )

        except HTTPException:
            raise
        except Exception as e:
            logger.error("Manual suppression failed", error=str(e))
            return JSONResponse(
                status_code=500,
                content={"status": "error", "error": str(e)},
            )

    # -------------------------------------------------------------------------
    # Metrics endpoint
    # -------------------------------------------------------------------------

    @app.get("/metrics")
    async def get_metrics() -> JSONResponse:
        """Get agent metrics."""
        suppressions = suppression_store.get_all_suppressions()

        metrics = {
            "total_suppressions": len(suppressions),
            "active_suppressions": sum(1 for s in suppressions if not s.is_expired),
            "expired_suppressions": sum(1 for s in suppressions if s.is_expired),
        }

        return JSONResponse(status_code=200, content=metrics)

    return app


async def _validate_signature(request: Request, signature: str, secret: str) -> bool:
    """Validate a Jira webhook signature.

    Jira signs the raw request body with HMAC-SHA256 when a webhook secret is
    configured, sending the hex digest in X-Hub-Signature as "sha256=<digest>"
    (a bare digest is accepted too). Verified in constant time, over the raw
    bytes rather than the parsed payload, so re-serialising cannot change the
    result.

    Args:
        request: FastAPI request, read for its raw body.
        signature: X-Hub-Signature header value.
        secret: Webhook secret.

    Returns:
        True if the signature matches.
    """
    if not secret:
        # Callers only reach here with a secret configured; treat an empty one
        # as "cannot verify" rather than "verified".
        logger.warning("Jira webhook secret is empty, rejecting request")
        return False

    if not signature:
        logger.warning("Jira webhook request carried no signature")
        return False

    digest = signature.split("=", 1)[1] if "=" in signature else signature
    expected = hmac.new(secret.encode(), await request.body(), hashlib.sha256).hexdigest()

    if not hmac.compare_digest(expected, digest.strip().lower()):
        logger.warning("Jira webhook signature mismatch")
        return False

    return True


def build_app(settings: Settings | None = None) -> FastAPI:
    """Build the webhook app from configuration.

    `create_app` needs clients assembled from settings; this does that, so the
    server can be started the way the documentation, run.sh and docker-compose
    all describe:

        uvicorn src.webhook.server:app --port 8080

    Args:
        settings: Settings to use. Loaded from the environment when omitted.

    Returns:
        Configured FastAPI application.
    """
    from config.settings import get_settings
    from src.analytics.metrics_store import MetricsStore
    from src.integrations.git_client import GitClient
    from src.integrations.jira_client import JiraClient
    from src.integrations.llm_client import LLMClient
    from src.scanners.suppression_store import SuppressionStore

    settings = settings or get_settings()

    api_key = settings.openai_api_key if settings.llm_provider == "openai" else settings.anthropic_api_key

    github_client = None
    if settings.github_enabled:
        from src.integrations.github_client import GitHubClient

        github_client = GitHubClient(
            app_id=settings.github_app_id,
            private_key=settings.github_private_key,
            installation_id=settings.github_installation_id,
            api_url=settings.github_api_url,
        )
        logger.info("GitHub client enabled for webhook handling")

    return create_app(
        jira_client=JiraClient(
            base_url=settings.jira_base_url,
            email=settings.jira_email,
            api_token=settings.jira_api_token,
        ),
        llm_client=LLMClient(
            provider=settings.llm_provider,
            model=settings.llm_model,
            api_key=api_key,
            base_url=settings.openai_base_url if settings.llm_provider == "openai" else None,
            temperature=settings.llm_temperature,
            max_tokens=settings.llm_max_tokens,
            session_id=settings.llm_session_id,
        ),
        git_client=GitClient(repo_path=settings.git_repo_path, github_client=github_client),
        metrics_store=MetricsStore(db_path=settings.metrics_db_path),
        suppression_store=SuppressionStore(db_path=settings.suppression_db_path),
        github_client=github_client,
        webhook_secret=settings.jira_webhook_secret,
        github_webhook_secret=settings.github_webhook_secret,
        verify_jira_signature=settings.jira_webhook_verify_signature,
    )


# Module-level application, so `uvicorn src.webhook.server:app` works as the
# README, run.sh and docker-compose all document. Use build_app() to inject
# different settings or clients.
app = build_app()
