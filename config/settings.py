"""Application settings loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """CRA-AGENT application settings.

    All settings are loaded from environment variables with the prefix
    defined in model_config.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # -------------------------------------------------------------------------
    # General
    # -------------------------------------------------------------------------
    app_env: Literal["development", "staging", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    # -------------------------------------------------------------------------
    # Git Repository
    # -------------------------------------------------------------------------
    git_repo_path: Path = Path("./target-repo")
    git_branches: str = "main,develop"
    git_poll_interval_seconds: int = 60

    @property
    def git_branch_list(self) -> list[str]:
        """Parse comma-separated branch list."""
        return [b.strip() for b in self.git_branches.split(",") if b.strip()]

    # -------------------------------------------------------------------------
    # LLM Provider
    # -------------------------------------------------------------------------
    llm_provider: Literal["openai", "anthropic"] = "openai"
    llm_model: str = "gpt-4o"
    llm_temperature: float = 0.1
    llm_max_tokens: int = 4096
    # Stable per-conversation id for gateways that route and cache by session
    # (e.g. OpenCode Go, which rejects requests without it). Generated when blank.
    llm_session_id: str = ""
    openai_api_key: str = ""
    openai_base_url: str = "https://api.openai.com/v1"
    anthropic_api_key: str = ""
    # -------------------------------------------------------------------------
    # Jira Integration
    # -------------------------------------------------------------------------
    jira_base_url: str = ""
    jira_project_key: str = "CRA"
    jira_email: str = ""
    jira_api_token: str = ""
    jira_webhook_secret: str = ""
    # Jira Cloud only sends an HMAC signature (X-Hub-Signature) if the webhook
    # was registered that way; its default webhooks carry no signature. With
    # this enabled a Jira webhook that does not sign its payload is rejected
    # with 401, so leave it off until the Jira webhook is configured to sign.
    jira_webhook_verify_signature: bool = False
    jira_issue_type: str = "Bug"
    jira_labels: str = "cra-agent,security,vulnerability"
    jira_component: str = "Security"

    @property
    def jira_label_list(self) -> list[str]:
        """Parse comma-separated label list."""
        return [label.strip() for label in self.jira_labels.split(",") if label.strip()]

    # -------------------------------------------------------------------------
    # Scanner Configuration
    # -------------------------------------------------------------------------
    scanners_enabled: str = "dependency,sast,secrets"
    semgrep_path: str = "semgrep"
    pip_audit_path: str = "pip-audit"
    gitleaks_path: str = "gitleaks"
    # Comma-separated semgrep rulesets. These reach the scanner; before, the
    # rulesets were fixed in code and the value here was ignored.
    semgrep_rulesets: str = "p/owasp-top-ten,p/cwe-top-25"
    severity_threshold: Literal["critical", "high", "medium", "low", "info"] = "medium"

    @property
    def scanner_list(self) -> list[str]:
        """Parse comma-separated scanner list."""
        return [s.strip() for s in self.scanners_enabled.split(",") if s.strip()]

    # -------------------------------------------------------------------------
    # Suppression Store
    # -------------------------------------------------------------------------
    suppression_db_path: Path = Path("./data/suppressions.db")

    # -------------------------------------------------------------------------
    # Metrics Store (the dashboard's data source)
    # -------------------------------------------------------------------------
    metrics_db_path: Path = Path("./data/metrics.db")

    # -------------------------------------------------------------------------
    # Webhook Server
    # -------------------------------------------------------------------------
    webhook_host: str = "0.0.0.0"  # noqa: S104 — container default, override via WEBHOOK_HOST
    webhook_port: int = 8080

    # -------------------------------------------------------------------------
    # Fixer Agent
    # -------------------------------------------------------------------------
    fixer_branch_prefix: str = "cra-agent/fix-"

    # -------------------------------------------------------------------------
    # CRA Compliance
    # -------------------------------------------------------------------------
    cra_sbom_format: Literal["cyclonedx", "spdx"] = "cyclonedx"
    cra_reporting_authority: str = "BSI"
    cra_report_exploited_within_hours: int = 24

    # -------------------------------------------------------------------------
    # EU Vulnerability Database (EUVD)
    # -------------------------------------------------------------------------
    # Connection settings for the EUVD reporting client
    # (src/integrations/eu_vd_client.py). Nothing calls that client yet — it is
    # the integration point that gets wired up once ENISA supplies a real
    # endpoint — so these describe how it would connect, not a running feed.
    #
    # EUVD_AUTO_SYNC and EUVD_REFRESH_INTERVAL_HOURS used to sit here. The only
    # reader was src/services/euvd_scheduler.py, which nothing started, so the
    # values looked like a running schedule while no sync ever happened. Both
    # went with the scheduler.
    euvd_api_key: str = ""
    euvd_base_url: str = "https://eu-vd.enisa.europa.eu/api/v1"
    euvd_organization_id: str = "CRA-AGENT-001"
    euvd_dry_run: bool = True

    # -------------------------------------------------------------------------
    # GitHub App Integration
    # -------------------------------------------------------------------------
    github_app_id: str = ""
    github_installation_id: str = ""
    github_webhook_secret: str = ""
    github_private_key_path: Path = Path("./cra-agent.private-key.pem")
    github_api_url: str = "https://api.github.com"
    github_repos_config: Path = Path("./config/repos.yaml")

    @property
    def github_enabled(self) -> bool:
        """Check if GitHub integration is configured."""
        return bool(self.github_app_id and self.github_private_key_path.exists())

    @property
    def github_private_key(self) -> str:
        """Read GitHub App private key from file."""
        if self.github_private_key_path.exists():
            return self.github_private_key_path.read_text()
        return ""


@lru_cache
def get_settings() -> Settings:
    """Get cached application settings instance."""
    return Settings()
