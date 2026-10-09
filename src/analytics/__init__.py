"""Analytics module — metrics recording and the dashboard's read API.

Provides:
- Metrics collection and storage (`MetricsStore`)
- The models the store reads and writes (`ScanMetrics`, `FindingMetrics`)
- `DashboardSummary`, the aggregate the overview page renders
"""

from src.analytics.metrics_store import MetricsStore
from src.analytics.models import (
    DashboardSummary,
    FindingMetrics,
    ScanMetrics,
    SeverityDistribution,
)

__all__ = [
    "DashboardSummary",
    "FindingMetrics",
    "MetricsStore",
    "ScanMetrics",
    "SeverityDistribution",
]
