"""Watchlist — the repositories under monitoring and where their tickets go.

Backed by config/repos.yaml so the list is reviewable, diffable and free of
secrets. The dashboard writes it, the agent reads it.

The file holds one section, `repositories`. It used to carry a `global` block of
defaults that no code read and that `save` rewrote on every edit, so it read as
configuration while changing nothing — removing it from the file alone would not
have held.

Each entry names the Jira project its findings are filed under. That key is
stored and shown in 控制台, but nothing files tickets by it: `jira_project_for`
has no callers, and the polling agent files no tickets at all.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from src.utils.logger import get_logger

logger = get_logger(__name__)

# Scanner categories the code implements. Files written before the names were
# normalised list tool names (bandit, semgrep, trivy, gitleaks) instead, so
# those are translated rather than dropped.
SCANNER_ALIASES = {
    "bandit": "sast",
    "semgrep": "sast",
    "trivy": "dependency",
    "gitleaks": "secrets",
    "pip-audit": "dependency",
}
KNOWN_SCANNERS = ("dependency", "sast", "secrets")

DEFAULT_BRANCHES = ("main",)


@dataclass
class MonitoredRepo:
    """A repository under monitoring."""

    name: str
    description: str = ""
    enabled: bool = True
    branches: list[str] = field(default_factory=lambda: list(DEFAULT_BRANCHES))
    jira_project_key: str = ""
    scanners: list[str] = field(default_factory=list)

    @property
    def owner(self) -> str:
        """Owner part of "owner/repo"."""
        return self.name.split("/", 1)[0] if "/" in self.name else ""

    @property
    def repo(self) -> str:
        """Repository part of "owner/repo"."""
        return self.name.split("/", 1)[1] if "/" in self.name else self.name

    @property
    def is_valid_name(self) -> bool:
        """Whether the name looks like a GitHub "owner/repo"."""
        return self.name.count("/") == 1 and all(self.name.split("/"))

    def to_yaml(self) -> dict[str, Any]:
        """Render as the mapping stored in repos.yaml.

        The keys are exactly the ones `from_yaml` reads back. `language` and
        `severity_threshold` used to be written as well, always as `""` and
        `"medium"`: nothing read either, and a constant value advertised a
        per-repository control that did not exist. The severity threshold is a
        single setting for the whole agent (`SEVERITY_THRESHOLD`).
        """
        return {
            "name": self.name,
            "description": self.description,
            "enabled": self.enabled,
            "branches": list(self.branches),
            "scanners": list(self.scanners) or list(KNOWN_SCANNERS),
            "jira": {"project_key": self.jira_project_key},
        }

    @classmethod
    def from_yaml(cls, data: dict[str, Any]) -> MonitoredRepo:
        """Build from a repos.yaml entry."""
        jira = data.get("jira") or {}
        branches = [b for b in (data.get("branches") or []) if b] or list(DEFAULT_BRANCHES)

        scanners: list[str] = []
        for raw in data.get("scanners") or []:
            mapped = SCANNER_ALIASES.get(str(raw).lower(), str(raw).lower())
            if mapped in KNOWN_SCANNERS and mapped not in scanners:
                scanners.append(mapped)

        return cls(
            name=str(data.get("name", "")),
            description=str(data.get("description", "") or ""),
            enabled=bool(data.get("enabled", True)),
            branches=branches,
            jira_project_key=str(jira.get("project_key", "") or ""),
            scanners=scanners,
        )


class Watchlist:
    """Reads and writes the monitored-repository configuration."""

    def __init__(self, path: Path) -> None:
        """Initialize the watchlist.

        Args:
            path: Path to repos.yaml.
        """
        self.path = Path(path)

    def load(self) -> list[MonitoredRepo]:
        """Read the monitored repositories.

        Returns:
            The configured repositories, or an empty list when the file is
            missing or unreadable.
        """
        if not self.path.exists():
            logger.warning("Watchlist file not found", path=str(self.path))
            return []

        try:
            raw = yaml.safe_load(self.path.read_text()) or {}
        except yaml.YAMLError as e:
            logger.error("Watchlist file is not valid YAML", path=str(self.path), error=str(e))
            return []

        entries = raw.get("repositories") or []
        repos = [MonitoredRepo.from_yaml(e) for e in entries if isinstance(e, dict)]
        return [r for r in repos if r.name]

    def save(self, repos: list[MonitoredRepo]) -> None:
        """Write the monitored repositories.

        Top-level keys already in the file are left alone, so a hand-written
        section is not lost by a panel edit. The `global` block this method
        used to add itself is not, because nothing read it.

        Args:
            repos: Repositories to store.
        """
        raw: dict[str, Any] = {}
        if self.path.exists():
            try:
                raw = yaml.safe_load(self.path.read_text()) or {}
            except yaml.YAMLError:
                raw = {}

        raw["repositories"] = [r.to_yaml() for r in repos]

        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(yaml.safe_dump(raw, sort_keys=False, allow_unicode=True))

    def add(self, repo: MonitoredRepo) -> list[MonitoredRepo]:
        """Add a repository, replacing any entry with the same name.

        Args:
            repo: Repository to add.

        Returns:
            The updated list.
        """
        repos = [r for r in self.load() if r.name != repo.name]
        repos.append(repo)
        self.save(repos)
        return repos

    def remove(self, name: str) -> list[MonitoredRepo]:
        """Remove a repository.

        Args:
            name: "owner/repo" to remove.

        Returns:
            The updated list.
        """
        repos = [r for r in self.load() if r.name != name]
        self.save(repos)
        return repos

    def update(self, name: str, **changes: Any) -> list[MonitoredRepo]:
        """Apply changes to one repository.

        Args:
            name: "owner/repo" to update.
            **changes: Fields to set on the matching entry.

        Returns:
            The updated list; unchanged when no entry matches.
        """
        repos = self.load()
        for repo in repos:
            if repo.name == name:
                for key, value in changes.items():
                    if hasattr(repo, key):
                        setattr(repo, key, value)
                break
        self.save(repos)
        return repos

    def jira_project_for(self, name: str) -> str:
        """Return the Jira project a repository files under.

        Args:
            name: "owner/repo".

        Returns:
            The repository's project key, or "" when it has none of its own.
        """
        for repo in self.load():
            if repo.name == name:
                return repo.jira_project_key
        return ""
