"""
reflectra.sinks
----------------
Tightened DOM-sink static lead detector.

Scans JavaScript <script> block bodies (never HTML prose, comments, or
unrelated attributes) for known-dangerous sink statements containing the
test marker within the same call expression. Findings remain UNCONFIRMED
leads requiring manual verification.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_SCRIPT_BODY_RE = re.compile(r"<script\b[^>]*>([\s\S]*?)</script\s*>", re.IGNORECASE)
_JS_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")
_JS_LINE_COMMENT_RE = re.compile(r"(?<!:)//[^\r\n]*")

_SINK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("innerHTML", re.compile(r"\.innerHTML\s*=\s*[^;\r\n]{1,200}", re.IGNORECASE)),
    ("outerHTML", re.compile(r"\.outerHTML\s*=\s*[^;\r\n]{1,200}", re.IGNORECASE)),
    ("document.write", re.compile(r"\bdocument\.write(?:ln)?\s*\([^;\r\n]{1,200}", re.IGNORECASE)),
    ("eval", re.compile(r"\beval\s*\([^;\r\n]{1,200}")),
    ("setTimeout", re.compile(r"\bsetTimeout\s*\([^;\r\n]{1,200}")),
    ("setInterval", re.compile(r"\bsetInterval\s*\([^;\r\n]{1,200}")),
    ("Function(", re.compile(r"\bnew\s+Function\s*\([^;\r\n]{1,200}")),
    ("insertAdjacentHTML", re.compile(r"\.insertAdjacentHTML\s*\([^;\r\n]{1,200}", re.IGNORECASE)),
    ("location.href", re.compile(r"\blocation\.href\s*=\s*[^;\r\n]{1,200}", re.IGNORECASE)),
    ("location.assign", re.compile(r"\blocation\.assign\s*\([^;\r\n]{1,200}", re.IGNORECASE)),
    ("location.replace", re.compile(r"\blocation\.replace\s*\([^;\r\n]{1,200}", re.IGNORECASE)),
    (".html(", re.compile(r"\.html\s*\([^;\r\n]{1,200}")),
]

DANGEROUS_SINKS = [name for name, _ in _SINK_PATTERNS]


@dataclass
class SinkFinding:
    sink: str
    snippet: str


def find_reachable_sinks(page_source: str, marker: str) -> list[SinkFinding]:
    """Scan <script> bodies only for dangerous sink statements containing `marker`."""
    findings: list[SinkFinding] = []
    if not marker or marker not in (page_source or ""):
        return findings

    blocks = _SCRIPT_BODY_RE.findall(page_source)
    if not blocks:
        return findings

    seen: set[tuple[str, str]] = set()
    for raw_js in blocks:
        if marker not in raw_js:
            continue
        cleaned = _JS_LINE_COMMENT_RE.sub("", _JS_BLOCK_COMMENT_RE.sub("", raw_js))
        if marker not in cleaned:
            continue
        for sink, pattern in _SINK_PATTERNS:
            for m in pattern.finditer(cleaned):
                stmt = m.group(0).strip().replace("\n", " ")
                if marker in stmt:
                    snippet = stmt[:200]
                    key = (sink, snippet)
                    if key not in seen:
                        seen.add(key)
                        findings.append(SinkFinding(sink=sink, snippet=snippet))
    return findings


JS_SINK_PROBE = r"""
try {
    const marker = arguments[0];
    const hits = [];
    const html = document.documentElement.outerHTML;
    if (html.includes(marker)) {
        hits.push({sink: 'DOM outerHTML', snippet: html.substring(
            Math.max(0, html.indexOf(marker) - 60), html.indexOf(marker) + 60)});
    }
    return hits;
} catch (e) {
    return [];
}
"""
