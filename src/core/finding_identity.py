"""Stable identities for the same issue across commits and line movement."""

from __future__ import annotations

import hashlib
import re
from typing import Any


def finding_fingerprint(finding: Any) -> str:
    """Hash repo, scanner, rule/vulnerability and path without line numbers."""
    metadata = getattr(finding, "metadata", None) or {}
    repository = metadata.get("repository", "unknown-repository").strip().lower()
    rule = (
        metadata.get("rule_id")
        or metadata.get("check_id")
        or metadata.get("rule")
        or getattr(finding, "vuln_id", None)
        or re.sub(r"\s+", " ", getattr(finding, "title", "").strip().lower())
    )
    scanner = getattr(finding, "scanner", "").strip().lower()
    if scanner == "dependency":
        package = metadata.get("package") or metadata.get("name") or "unknown-package"
        rule = f"{rule}:package:{str(package).strip().lower()}"
    key = "\0".join(
        (
            repository,
            scanner,
            str(rule).strip().lower(),
            getattr(finding, "file_path", "").replace("\\", "/").strip("/"),
        )
    )
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]
