"""
reflectra.encoding_probe
---------------------------
Benign canary metacharacter-encoding matrix analyzer.

Sends harmless unique alphanumeric tokens containing ONE metacharacter at a
time (no <script>, no alert(), no event handlers, no exploit syntax) to
report which characters a server encodes, escapes, strips, or echoes raw in
each reflected context.
"""

from __future__ import annotations

import html as htmlmod
import logging
import uuid
from typing import Dict, List, Set

from .models import Finding, FindingKind
from .urltools import ParamPoint

# Single-character benign checks only -- zero exploit payloads.
CANARY_CHARS = ("<", ">", '"', "'", "/", "\\")

_CONTEXT_CRITICAL_CHARS: Dict[str, Set[str]] = {
    "html": {"<", ">"},
    "attr-dq": {'"'},
    "attr-sq": {"'"},
    "attr-uq": {"<", ">", '"', "'"},
    "attr-unquoted": {"<", ">", '"', "'"},
    "script": {'"', "'", "\\", "<"},
    "uri": {'"', "'", "<", ">"},
    "comment": {"<", ">"},
}


def classify_char_handling(body: str, prefix: str, ch: str, suffix: str) -> str:
    raw = f"{prefix}{ch}{suffix}"
    if raw in body:
        return "RAW"
    if f"{prefix}{htmlmod.escape(ch, quote=True)}{suffix}" in body:
        return "HTML_ENCODED"
    if ch == "'" and (f"{prefix}&#39;{suffix}" in body or f"{prefix}&#x27;{suffix}" in body or f"{prefix}&#X27;{suffix}" in body):
        return "HTML_ENCODED"
    if f"{prefix}\\{ch}{suffix}" in body:
        return "SLASH_ESCAPED"
    if f"{prefix}{suffix}" in body:
        return "STRIPPED"
    return "ABSENT"


def probe_encoding_matrix(
    point: ParamPoint,
    contexts: Set[str],
    session,
    logger: logging.Logger,
    timeout: float = 8.0,
    rate_limiter=None,
    safety_budget=None,
    circuit_breaker=None,
) -> tuple[Dict[str, str], List[Finding]]:
    """Measure output encoding per metacharacter for one reflected ParamPoint."""
    matrix: Dict[str, str] = {}
    findings: List[Finding] = []
    if not contexts:
        return matrix, findings

    for ch in CANARY_CHARS:
        if circuit_breaker is not None and not circuit_breaker.allow(point.base_url):
            break
        if safety_budget is not None:
            ok, _ = safety_budget.allow_request()
            if not ok:
                break
        if rate_limiter is not None and not rate_limiter.wait():
            break

        tok = uuid.uuid4().hex[:6]
        pre, suf = f"rfxa{tok}", f"b{tok}z"
        url = point.render(f"{pre}{ch}{suf}")
        try:
            resp = session.get(url, timeout=timeout, allow_redirects=True)
            if circuit_breaker is not None:
                circuit_breaker.record_success(point.base_url)
            matrix[ch] = classify_char_handling(resp.text, pre, ch, suf)
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"[enc-probe] error on {point.param} char={ch!r}: {exc}")
            if safety_budget is not None:
                safety_budget.record_error()
            if circuit_breaker is not None:
                circuit_breaker.record_failure(point.base_url)
            matrix[ch] = "ERROR"

    raw_chars = [c for c, st in matrix.items() if st == "RAW"]
    if not raw_chars:
        return matrix, findings

    critical_needed: Set[str] = set()
    for ctx in contexts:
        critical_needed.update(_CONTEXT_CRITICAL_CHARS.get(ctx, set()))
    exposed_critical = sorted(set(raw_chars) & critical_needed)
    if not exposed_critical and contexts == {"html"} and set(raw_chars).issubset({"/", "\\"}):
        return matrix, findings
    if exposed_critical:
        sev = "HIGH"
        msg = (
            f"Param '{point.param}' in context {sorted(contexts)} echoes critical char(s) unescaped: "
            f"{exposed_critical}. Matrix={matrix}. Apply context-aware output encoding."
        )
    else:
        sev = "LOW"
        msg = (
            f"Param '{point.param}' in context {sorted(contexts)} echoes non-critical char(s) raw: "
            f"{raw_chars}. Matrix={matrix}."
        )
    findings.append(
        Finding(
            kind=FindingKind.ENCODING_GAP,
            target_url=point.base_url,
            payload="",
            injected_url=point.base_url,
            context=",".join(sorted(contexts)),
            detail=msg,
            severity=sev,
            cwe="CWE-79",
        )
    )
    return matrix, findings
