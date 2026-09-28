"""HTTP helpers shared by the integration clients."""

from __future__ import annotations

import os


def proxy_from_environment() -> str | None:
    """Resolve the proxy to use from the environment.

    Reads the usual variables in order of specificity and returns a plain
    string. httpx's own environment handling fails on some proxy values that
    curl and other clients accept, surfacing as a bare ConnectError('') that
    says nothing about the cause, so clients resolve it here and pass it in.

    Returns:
        Proxy URL, or None when no proxy is configured.
    """
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        value = os.environ.get(name)
        if value:
            return value
    return None


def describe_error(error: BaseException) -> str:
    """Render an exception readably for a log line.

    httpx raises several errors whose str() is empty — a ConnectError caused by
    a proxy or TLS failure stringifies to "" — which leaves logs reading
    "error=" with nothing after it. Fall back to the type name, and include the
    URL when the exception carries one.

    Args:
        error: The exception to describe.

    Returns:
        A non-empty description of the failure.
    """
    message = str(error).strip()
    parts = [f"{type(error).__name__}: {message}" if message else type(error).__name__]

    request = getattr(error, "request", None)
    if request is not None:
        parts.append(f"({request.method} {request.url})")

    return " ".join(parts)
