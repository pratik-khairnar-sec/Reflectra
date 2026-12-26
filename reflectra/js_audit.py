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
    if not js_text:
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

    sources = sorted(set(m.group(0) for m in _DOM_SOURCES_RE.finditer(js_text)))
    for sink_name, rx in _DOM_SINKS:
        if rx.search(js_text):
            if sources:
                add(
                    FindingKind.STATIC_DOM_LEAD,
                    f"dom:{sink_name}",
                    f"Sink '{sink_name}' co-located with source(s) {', '.join(sources[:4])} (manual taint review required).",
                    "MEDIUM",
                    "CWE-79",
                )
            else:
                add(
                    FindingKind.STATIC_DOM_LEAD,
                    f"dom:{sink_name}",
                    f"Sink '{sink_name}' present without obvious client source in same block.",
                    "LOW",
                    "CWE-79",
                )

    for fw_name, rx in _FRAMEWORK_RAW_HTML:
        if rx.search(js_text):
            add(
                FindingKind.STATIC_DOM_LEAD,
                f"framework:{fw_name}",
                f"Raw-HTML framework API '{fw_name}' detected (verify input sanitization).",
                "MEDIUM",
                "CWE-79",
            )

    for m in _POSTMSG_RE.finditer(js_text):
        snippet = m.group(1)
        if not re.search(r"\.origin\b", snippet):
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
