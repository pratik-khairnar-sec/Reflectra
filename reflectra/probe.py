"""
reflectra.probe
-----------------
Phase 1 of a scan: cheap plain-HTTP reflection probing.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Optional

import requests
from requests.exceptions import ConnectionError as ReqConnectionError
from requests.exceptions import RequestException, Timeout

from .context import classify_reflection, make_marker
from .models import ProbeState, ReflectionResult
from .urltools import ParamPoint, injection_points
from .version import VERSION


@dataclass
class ProbeResult:
    point: ParamPoint
    reflection: ReflectionResult


def build_session(
    cookies: Optional[str],
    headers: Optional[list[str]],
    insecure: bool,
    proxy: Optional[str] = None,
) -> requests.Session:
    session = requests.Session()
    session.verify = not insecure

    if proxy:
        session.proxies.update({"http": proxy, "https": proxy})

    if cookies:
        for pair in cookies.split(";"):
            pair = pair.strip()
            if not pair or "=" not in pair:
                continue
            k, v = pair.split("=", 1)
            session.cookies.set(k.strip(), v.strip())

    if headers:
        for h in headers:
            if ":" not in h:
                continue
            k, v = h.split(":", 1)
            session.headers[k.strip()] = v.strip()

    session.headers.setdefault(
        "User-Agent",
        f"Reflectra/{VERSION} (+https://github.com/pratik-khairnar-sec/Reflectra; authorized-security-testing)",
    )
    return session


def probe_target(
    url: str,
    session: requests.Session,
    logger: logging.Logger,
    request_timeout: float = 10.0,
    rate_limiter=None,
    safety_budget=None,
    circuit_breaker=None,
) -> list[ProbeResult]:
    """Probe every injection point on `url`. Always returns exactly one
    ProbeResult per point, including points where the probe request itself
    failed -- callers must inspect `.reflection.state`."""
    results: list[ProbeResult] = []

    for point in injection_points(url):
        if circuit_breaker is not None and not circuit_breaker.allow(url):
            results.append(ProbeResult(point, ReflectionResult("", ProbeState.CONNECTION_ERROR, detail="circuit_open")))
            continue
        if safety_budget is not None:
            ok, reason = safety_budget.allow_request()
            if not ok:
                results.append(ProbeResult(point, ReflectionResult("", ProbeState.CONNECTION_ERROR, detail=reason)))
                continue
        if rate_limiter is not None and not rate_limiter.wait():
            results.append(ProbeResult(point, ReflectionResult("", ProbeState.CONNECTION_ERROR, detail="stopped")))
            continue

        marker = make_marker()
        probe_url = point.render(marker)
        try:
            resp = session.get(probe_url, timeout=request_timeout, allow_redirects=True)
        except Timeout:
            logger.debug(f"[probe] TIMEOUT on {probe_url}")
            if safety_budget is not None:
                safety_budget.record_error()
            if circuit_breaker is not None:
                circuit_breaker.record_failure(url)
            results.append(ProbeResult(point, ReflectionResult(marker, ProbeState.TIMEOUT)))
            continue
        except ReqConnectionError as exc:
            logger.debug(f"[probe] CONNECTION_ERROR on {probe_url}: {exc}")
            if safety_budget is not None:
                safety_budget.record_error()
            if circuit_breaker is not None:
                circuit_breaker.record_failure(url)
            results.append(ProbeResult(point, ReflectionResult(marker, ProbeState.CONNECTION_ERROR)))
            continue
        except RequestException as exc:
            logger.debug(f"[probe] request failed on {probe_url}: {exc}")
            if safety_budget is not None:
                safety_budget.record_error()
            if circuit_breaker is not None:
                circuit_breaker.record_failure(url)
            results.append(ProbeResult(point, ReflectionResult(marker, ProbeState.CONNECTION_ERROR, detail=str(exc))))
            continue

        if resp.status_code == 429 or resp.status_code >= 500:
            logger.debug(f"[probe] HTTP_ERROR {resp.status_code} on {probe_url}")
            if safety_budget is not None:
                safety_budget.record_error()
            if circuit_breaker is not None:
                circuit_breaker.record_failure(url)
            results.append(
                ProbeResult(point, ReflectionResult(marker, ProbeState.HTTP_ERROR, detail=f"HTTP {resp.status_code}"))
            )
            continue

        if circuit_breaker is not None:
            circuit_breaker.record_success(url)
        reflection = classify_reflection(resp.text, marker)
        results.append(ProbeResult(point, reflection))

    return results
