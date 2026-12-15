"""Scanner executable resolution works with an unactivated project venv."""

from __future__ import annotations

from pathlib import Path

from src.agents.scanner_agent import ScannerConfig


def test_scanner_cli_resolves_from_project_virtualenv_when_missing_from_path(tmp_path: Path, monkeypatch) -> None:
    binary = tmp_path / ".venv" / "bin" / "pip-audit"
    binary.parent.mkdir(parents=True)
    binary.write_text("#!/bin/sh\nexit 0\n")
    binary.chmod(0o755)
    monkeypatch.setattr("src.agents.scanner_agent.shutil.which", lambda _name: None)

    assert ScannerConfig._resolve_tool_path("pip-audit", project_root=tmp_path) == str(binary)
