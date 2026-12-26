"""
reflectra.engine
------------------
Orchestration helper wiring probe_target -> plan_tasks -> BrowserConfirmationEngine.
"""

from __future__ import annotations

from .browser import BrowserConfirmationEngine, Task, VERSION  # noqa: F401
from .models import ProbeState, ReflectionResult
from .planner import PlanStats, plan_tasks  # noqa: F401
from .probe import ProbeResult
from .urltools import injection_points


def brute_force_probe_results(
    targets: list[str],
    point_kwargs: dict | None = None,
) -> dict[str, list[ProbeResult]]:
    """Used with --no-context-filter: synthesize AMBIGUOUS probe results for
    every injection point so the planner runs the FULL payload list."""
    results: dict[str, list[ProbeResult]] = {}
    kwargs = point_kwargs or {}
    for url in targets:
        results[url] = [
            ProbeResult(pt, ReflectionResult(marker="", state=ProbeState.AMBIGUOUS, contexts={"unknown"}))
            for pt in injection_points(url, **kwargs)
        ]
    return results
