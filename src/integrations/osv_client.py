"""OSV client — look up the published severity of a vulnerability.

pip-audit reports which advisories affect a dependency but not how severe they
are: its JSON carries `id`, `aliases`, `fix_versions` and `description`, and no
severity field. OSV, which is where pip-audit's data comes from, does publish
CVSS vectors — so the severity is fetched from there by identifier.

The identifier matters. pip-audit names a finding after its OSV id, usually a
`PYSEC-…`, and a PYSEC entry generally carries no severity — but its CVE alias
does. Looking up only the reported id therefore resolves almost nothing, which
is why `fetch_severities` is handed the aliases too and takes the first entry
that has an answer.

Nothing here is required for a scan to finish: a lookup that fails, times out or
returns nothing leaves the caller's own assessment in place.
"""

from __future__ import annotations

import asyncio

import httpx

from src.core.models import Severity
from src.scanners.cvss import severity_from_osv_entry
from src.utils.logger import get_logger

logger = get_logger(__name__)

OSV_API = "https://api.osv.dev/v1/vulns"

# Enough to keep twenty lookups from opening twenty sockets at once, without
# making a single slow response hold up the whole batch.
DEFAULT_CONCURRENCY = 8
DEFAULT_TIMEOUT = 15.0


class OSVClient:
    """Fetches vulnerability severities from the OSV API."""

    def __init__(
        self,
        base_url: str = OSV_API,
        timeout: float = DEFAULT_TIMEOUT,
        concurrency: int = DEFAULT_CONCURRENCY,
    ) -> None:
        """Initialize the client.

        Args:
            base_url: Prefix the identifier is appended to.
            timeout: Per-request timeout in seconds.
            concurrency: Maximum requests in flight at once.
        """
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.concurrency = concurrency
        # One scan looks up the same advisory once per affected file, and a
        # requirements file lists a package once per environment. Caching here
        # keeps that to a single request each.
        self._cache: dict[str, Severity | None] = {}

    async def _fetch_one(self, client: httpx.AsyncClient, vuln_id: str) -> Severity | None:
        """Fetch and score one advisory, or None when it has no usable data."""
        if vuln_id in self._cache:
            return self._cache[vuln_id]

        severity: Severity | None = None
        try:
            response = await client.get(f"{self.base_url}/{vuln_id}", timeout=self.timeout)
            if response.status_code == 200:
                severity = severity_from_osv_entry(response.json())
            elif response.status_code != 404:
                # 404 just means OSV does not know this identifier. Anything
                # else is worth a line in the log.
                logger.warning(
                    "OSV lookup returned an unexpected status",
                    vuln_id=vuln_id,
                    status=response.status_code,
                )
        except Exception as e:
            logger.debug("OSV lookup failed", vuln_id=vuln_id, error=str(e))

        self._cache[vuln_id] = severity
        return severity

    async def fetch_severities(self, vuln_ids: list[str]) -> dict[str, Severity]:
        """Resolve severities for a batch of identifiers.

        Args:
            vuln_ids: OSV identifiers to look up.

        Returns:
            The identifiers that resolved, mapped to their severity. An
            identifier with no published severity is absent rather than mapped
            to a default — the caller keeps its own fallback for those.
        """
        wanted = [v for v in dict.fromkeys(vuln_ids) if v]
        if not wanted:
            return {}

        semaphore = asyncio.Semaphore(self.concurrency)

        async with httpx.AsyncClient() as client:

            async def guarded(vuln_id: str) -> tuple[str, Severity | None]:
                async with semaphore:
                    return vuln_id, await self._fetch_one(client, vuln_id)

            results = await asyncio.gather(*(guarded(v) for v in wanted))

        resolved = {vuln_id: severity for vuln_id, severity in results if severity is not None}
        logger.info(
            "Resolved severities from OSV",
            requested=len(wanted),
            resolved=len(resolved),
        )
        return resolved
