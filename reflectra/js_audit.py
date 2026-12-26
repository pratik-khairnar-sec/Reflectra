"""
reflectra.js_audit
---------------------
Static passive JavaScript & HTML analyzer detecting:
  - Client-side DOM source -> sink patterns (STATIC_DOM_LEAD, CWE-79)
  - Framework raw-HTML directives (dangerouslySetInnerHTML, v-html, bypassSecurityTrustHtml)
  - postMessage listeners lacking .origin checks (POSTMESSAGE_NO_ORIGIN, CWE-345)
  - target="_blank" links missing rel="noopener" (low/hygiene lead)

Zero exploit payloads; pure defensive code-review triage.
"""

from __future__ import annotations

import re
from typing import List, Sequence

from .models import Finding, FindingKind

_INLINE_SCRIPT_RE = re.compile(r"<script\b(?![^>]*\bsrc=)[^>]*>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL)
_JS_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")
_JS_LINE_COMMENT_RE = re.compile(r"(?<!:)//[^\r\n]*")
_EVENT_ORIGIN_CHECK_RE = re.compile(r"\b(?:e|ev|evt|event|msg|message)\.origin\b", re.IGNORECASE)


def _strip_js_comments(js_text: str) -> str:
    return _JS_LINE_COMMENT_RE.sub("", _JS_BLOCK_COMMENT_RE.sub("", js_text or ""))

_DOM_SOURCES_RE = re.compile(
    r"\b(?:location\.(?:hash|search|href|pathname)|document\.(?:referrer|URL|documentURI|cookie)|window\.name)\b"
)

_DOM_SINKS = (
    ("innerHTML", re.compile(r"\.innerHTML\s*=")),
    ("outerHTML", re.compile(r"\.outerHTML\s*=")),
    ("insertAdjacentHTML", re.compile(r"\.insertAdjacentHTML\s*\(")),
    ("document.write", re.compile(r"\bdocument\.write(?:ln)?\s*\(")),
    ("eval", re.compile(r"\beval\s*\(")),
    ("Function", re.compile(r"\bnew\s+Function\s*\(")),
    ("setTimeout_string", re.compile(r"\bsetTimeout\s*\(\s*['\"`]")),
    ("setInterval_string", re.compile(r"\bsetInterval\s*\(\s*['\"`]")),
)

_FRAMEWORK_RAW_HTML = (
    ("dangerouslySetInnerHTML", re.compile(r"\bdangerouslySetInnerHTML\b")),
    ("v-html", re.compile(r"\bv-html\s*=")),
    ("bypassSecurityTrustHtml", re.compile(r"\bbypassSecurityTrustHtml\s*\(")),
    ("angular_innerHTML", re.compile(r"\[innerHTML\]\s*=")),
)

_POSTMSG_RE = re.compile(
    r"(?:addEventListener\s*\(\s*['\"]message['\"]|\.onmessage\s*=)([\s\S]{0,600})",
    re.IGNORECASE,
)


def audit_js_source(url: str, js_text: str, source_label: str = "inline") -> List[Finding]:
    """Statically inspect JavaScript text for risky DOM/postMessage/raw-HTML patterns."""
    cleaned = _strip_js_comments(js_text)
    if not cleaned:
        return []
    findings: List[Finding] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: FindingKind, context: str, detail: str, severity: str, cwe: str) -> None:
        key = (kind.value, context)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            Finding(
                kind=kind,
                target_url=url,
                payload="",
                injected_url=url,
                context=context,
                detail=f"[{source_label}] {detail}",
                severity=severity,
                cwe=cwe,
            )
        )

    sources = sorted(set(m.group(0) for m in _DOM_SOURCES_RE.finditer(cleaned)))
    if sources:
        for sink_name, rx in _DOM_SINKS:
            if rx.search(cleaned):
                add(
                    FindingKind.STATIC_DOM_LEAD,
                    f"dom:{sink_name}",
                    f"Sink '{sink_name}' co-located with source(s) {', '.join(sources[:4])} (manual taint review required).",
                    "MEDIUM",
                    "CWE-79",
                )

    for fw_name, rx in _FRAMEWORK_RAW_HTML:
        if rx.search(cleaned):
            add(
                FindingKind.STATIC_DOM_LEAD,
                f"framework:{fw_name}",
                f"Raw-HTML framework API '{fw_name}' detected (verify input sanitization).",
                "MEDIUM",
                "CWE-79",
            )

    for m in _POSTMSG_RE.finditer(cleaned):
        body_snippet = m.group(1)
        prev_snippet = cleaned[max(0, m.start() - 200):m.start()]
        if not re.search(r"\.origin\b", body_snippet) and not _EVENT_ORIGIN_CHECK_RE.search(prev_snippet):
            add(
                FindingKind.POSTMESSAGE_NO_ORIGIN,
                "postmessage",
                "postMessage handler found without '.origin' verification in surrounding handler body.",
                "MEDIUM",
                "CWE-345",
            )

    return findings


def audit_html_for_js_leads(url: str, html_body: str, unsafe_blank_links: Sequence[str] = ()) -> List[Finding]:
    """Audit inline <script> blocks, raw-HTML template attributes, and _blank links in HTML."""
    findings: List[Finding] = []
    # Inline script blocks
    for idx, m in enumerate(_INLINE_SCRIPT_RE.finditer(html_body or ""), start=1):
        findings.extend(audit_js_source(url, m.group(1), source_label=f"inline-script-{idx}"))
    # Check framework directives directly in HTML markup (e.g., v-html, [innerHTML])
    for fw_name, rx in _FRAMEWORK_RAW_HTML:
        if rx.search(html_body or ""):
            if not any(f.context == f"framework:{fw_name}" for f in findings):
                findings.append(
                    Finding(
                        kind=FindingKind.STATIC_DOM_LEAD,
                        target_url=url,
                        payload="",
                        injected_url=url,
                        context=f"framework:{fw_name}",
                        detail=f"[html] Raw-HTML directive '{fw_name}' detected in markup.",
                        severity="MEDIUM",
                        cwe="CWE-79",
                    )
                )
    if unsafe_blank_links:
        findings.append(
            Finding(
                kind=FindingKind.SECURITY_HEADER_WEAKNESS,
                target_url=url,
                payload="",
                injected_url=url,
                context="noopener",
                detail=f"{len(unsafe_blank_links)} target=\"_blank\" link(s) missing rel=\"noopener\".",
                severity="INFO",
                cwe="CWE-1022",
            )
        )
    return findings
