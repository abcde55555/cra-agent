"""CVSS base scores — turn a vector string into a number and a severity.

The dependency scanner used to guess severity from words in the advisory text.
A description that did not happen to contain "remote code execution" or "sql
injection" fell through to LOW, and under the default MEDIUM threshold those
findings were dropped without a trace — including, in a check here, a HIGH
denial-of-service advisory rated LOW because its text said neither.

Vectors are what the advisory databases actually publish, so this module reads
them. Only the CVSS v3.x base metrics are scored: v3 is what OSV carries for
CVEs today. A vector this module cannot read returns None, and the caller
decides what to do with "unknown" rather than being handed a fabricated number.

Reference: https://www.first.org/cvss/v3.1/specification-document
"""

from __future__ import annotations

from math import floor
from typing import Any

from src.core.models import Severity

# Metric weights, from the v3.1 specification section 7.4.
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

# Severity bands, specification section 5.
_BANDS: tuple[tuple[float, Severity], ...] = (
    (9.0, Severity.CRITICAL),
    (7.0, Severity.HIGH),
    (4.0, Severity.MEDIUM),
    (0.1, Severity.LOW),
)


def _round_up(value: float) -> float:
    """Round up to one decimal, as the specification's Roundup() defines it.

    Not `ceil`: the spec rounds away from a value that is already an exact
    tenth, so 4.0 stays 4.0 rather than becoming 4.1.
    """
    scaled = int(round(value * 100000))
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (floor(scaled / 10000) + 1) / 10.0


def parse_vector(vector: str) -> dict[str, str] | None:
    """Split a CVSS v3.x vector into its metrics.

    Args:
        vector: e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H".

    Returns:
        The metrics by name, or None when this is not a v3 base vector.
    """
    if not vector or not vector.upper().startswith("CVSS:3"):
        return None

    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        name, _, value = part.partition(":")
        if name and value:
            metrics[name.upper()] = value.upper()

    required = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    if any(name not in metrics for name in required):
        return None
    return metrics


def base_score(vector: str) -> float | None:
    """Compute the CVSS v3.x base score for a vector.

    Args:
        vector: CVSS v3 vector string.

    Returns:
        The base score between 0.0 and 10.0, or None when the vector cannot be
        read — an unreadable vector must not be reported as a score.
    """
    metrics = parse_vector(vector)
    if metrics is None:
        return None

    scope_changed = metrics["S"] == "C"

    try:
        av = _AV[metrics["AV"]]
        ac = _AC[metrics["AC"]]
        pr = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[metrics["PR"]]
        ui = _UI[metrics["UI"]]
        confidentiality = _CIA[metrics["C"]]
        integrity = _CIA[metrics["I"]]
        availability = _CIA[metrics["A"]]
    except KeyError:
        return None

    # Impact and exploitability, specification section 7.1.
    iss = 1 - ((1 - confidentiality) * (1 - integrity) * (1 - availability))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        return 0.0
    if scope_changed:
        return _round_up(min(1.08 * (impact + exploitability), 10.0))
    return _round_up(min(impact + exploitability, 10.0))


def severity_for_score(score: float) -> Severity:
    """Map a base score to a severity band.

    Args:
        score: CVSS base score, 0.0 to 10.0.

    Returns:
        The band the score falls in. A score of 0.0 is the one case with no
        band in the specification ("None"); it is reported as LOW, the lowest
        level the model has, rather than dropped.
    """
    for threshold, severity in _BANDS:
        if score >= threshold:
            return severity
    return Severity.LOW


def severity_from_vector(vector: str) -> Severity | None:
    """Severity for a CVSS v3 vector, or None when it cannot be read."""
    score = base_score(vector)
    return None if score is None else severity_for_score(score)


# The severity labels the advisory databases publish alongside (or instead of)
# a vector — GHSA's `database_specific.severity`, for instance.
_LABELS = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "moderate": Severity.MEDIUM,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "none": Severity.INFO,
}


def severity_from_label(label: Any) -> Severity | None:
    """Severity for a published label such as "HIGH" or "MODERATE"."""
    if not isinstance(label, str):
        return None
    return _LABELS.get(label.strip().lower())


# Preference order when an advisory carries several vectors: v3 before v4,
# because v3 is what `base_score` can score. A v4-only advisory falls through
# to the published label rather than being scored wrongly.
_VECTOR_PREFERENCE = ("CVSS_V3", "CVSS_V4")


def severity_from_osv_entry(entry: dict[str, Any]) -> Severity | None:
    """Severity for an OSV vulnerability object.

    Args:
        entry: An OSV `/v1/vulns/{id}` response body.

    Returns:
        The severity, or None when the entry carries nothing usable — in which
        case the caller keeps its own fallback rather than being told "low".
    """
    vectors = {item.get("type"): item.get("score") for item in entry.get("severity") or [] if isinstance(item, dict)}
    for kind in _VECTOR_PREFERENCE:
        vector = vectors.get(kind)
        if isinstance(vector, str):
            severity = severity_from_vector(vector)
            if severity is not None:
                return severity

    return severity_from_label((entry.get("database_specific") or {}).get("severity"))
