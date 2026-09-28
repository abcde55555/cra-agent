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
