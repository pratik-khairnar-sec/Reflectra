"""
reflectra.audit_headers
--------------------------
Passive HTTP response security-header, CSP, Set-Cookie flag, and
Content-Type/nosniff auditor (never stores or logs cookie values).
"""

from __future__ import annotations

import re
from typing import Any, List, Mapping, Optional, Sequence
from urllib.parse import urlsplit

from .models import Finding, FindingKind


def _parse_csp(csp: str) -> dict[str, List[str]]:
    directives: dict[str, List[str]] = {}
    for part in csp.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        directives[name] = [t.lower() for t in tokens[1:]]
    return directives


def _extract_set_cookies(headers: Any) -> List[str]:
    if headers is None:
        return []
    # requests/urllib3 HTTPHeaderDict or raw HTTPMessage support getlist / get_all
    raw = getattr(headers, "raw", None)
    if raw is not None and hasattr(raw, "headers") and hasattr(raw.headers, "getlist"):
        return list(raw.headers.getlist("Set-Cookie"))
    if hasattr(headers, "get_all"):
        return list(headers.get_all("Set-Cookie") or [])
    if hasattr(headers, "getlist"):
        return list(headers.getlist("Set-Cookie") or [])
    val = headers.get("Set-Cookie") or headers.get("set-cookie")
    if not val:
        return []
    return [val] if isinstance(val, str) else list(val)


def _get_header(headers: Mapping[str, Any], name: str) -> str:
    nl = name.lower()
    for k, v in headers.items():
        if str(k).lower() == nl:
            return str(v)
    return ""


def audit_response_headers(
    url: str,
    headers: Mapping[str, Any],
    set_cookies: Optional[Sequence[str]] = None,
    has_reflection: bool = False,
) -> List[Finding]:
    """Audit a single HTTP response's security headers without sending requests."""
    findings: List[Finding] = []
    scheme = urlsplit(url).scheme.lower()
    is_https = scheme == "https"

    def add(kind: FindingKind, context: str, detail: str, severity: str, cwe: str) -> None:
        findings.append(
            Finding(
                kind=kind,
                target_url=url,
                payload="",
                injected_url=url,
                context=context,
                detail=detail,
                severity=severity,
                cwe=cwe,
            )
        )

    csp_raw = _get_header(headers, "Content-Security-Policy")
    if not csp_raw:
        add(
            FindingKind.SECURITY_HEADER_WEAKNESS,
            "csp",
            "Missing Content-Security-Policy header (no browser-level XSS mitigation layer).",
            "MEDIUM",
            "CWE-693",
        )
    else:
        csp = _parse_csp(csp_raw)
        script_src = csp.get("script-src") or csp.get("default-src") or []
        if "'unsafe-inline'" in script_src:
            add(
                FindingKind.SECURITY_HEADER_WEAKNESS,
                "csp",
                "CSP script-src/default-src allows 'unsafe-inline' (weakens XSS defense).",
                "MEDIUM",
                "CWE-693",
            )
        if "'unsafe-eval'" in script_src:
            add(
                FindingKind.SECURITY_HEADER_WEAKNESS,
                "csp",
                "CSP script-src/default-src allows 'unsafe-eval'.",
                "LOW",
                "CWE-693",
            )
        if "*" in script_src or "http:" in script_src or "https:" in script_src:
            add(
                FindingKind.SECURITY_HEADER_WEAKNESS,
                "csp",
                "CSP script-src/default-src uses overly broad wildcard/scheme source.",
                "MEDIUM",
                "CWE-693",
            )
        if "object-src" not in csp and "'none'" not in (csp.get("default-src") or []):
            add(
                FindingKind.SECURITY_HEADER_WEAKNESS,
                "csp",
                "CSP omits object-src 'none' (plugin/object hardening recommended).",
                "LOW",
                "CWE-693",
            )
        if "base-uri" not in csp:
            add(
                FindingKind.SECURITY_HEADER_WEAKNESS,
                "csp",
                "CSP omits base-uri directive (add base-uri 'self' or 'none').",
                "LOW",
                "CWE-693",
            )

    xcto = _get_header(headers, "X-Content-Type-Options").strip().lower()
    ctype = _get_header(headers, "Content-Type").strip().lower()
    if xcto != "nosniff":
        add(
            FindingKind.SECURITY_HEADER_WEAKNESS,
            "nosniff",
            "Missing X-Content-Type-Options: nosniff header.",
            "LOW",
            "CWE-16",
        )
        if has_reflection and ("json" in ctype or "javascript" in ctype or "text/plain" in ctype):
            add(
                FindingKind.CONTENT_TYPE_RISK,
                "content-type",
                f"Reflected non-HTML Content-Type '{ctype}' served without nosniff (MIME-sniffing risk).",
                "MEDIUM",
                "CWE-430",
            )

    if has_reflection and "text/html" in ctype:
        add(
            FindingKind.CONTENT_TYPE_RISK,
            "content-type",
            f"Reflection occurs in browser-renderable '{ctype}' response.",
            "INFO",
            "CWE-79",
        )

    xfo = _get_header(headers, "X-Frame-Options").strip().lower()
    has_frame_ancestors = bool(csp_raw and "frame-ancestors" in _parse_csp(csp_raw))
    if not xfo and not has_frame_ancestors:
        add(
            FindingKind.SECURITY_HEADER_WEAKNESS,
            "clickjacking",
            "Missing both X-Frame-Options and CSP frame-ancestors directive.",
            "LOW",
            "CWE-1021",
        )

    if is_https and not _get_header(headers, "Strict-Transport-Security"):
        add(
            FindingKind.SECURITY_HEADER_WEAKNESS,
            "hsts",
            "HTTPS response missing Strict-Transport-Security header.",
            "LOW",
            "CWE-319",
        )

    if not _get_header(headers, "Referrer-Policy"):
        add(
            FindingKind.SECURITY_HEADER_WEAKNESS,
            "referrer-policy",
            "Missing Referrer-Policy header.",
            "INFO",
            "CWE-200",
        )

    cookies_list = list(set_cookies) if set_cookies is not None else _extract_set_cookies(headers)
    for raw_ck in cookies_list:
        first = raw_ck.split(";", 1)[0]
        ck_name = first.split("=", 1)[0].strip() or "(unnamed)"
        # Never store cookie value anywhere
        attrs = raw_ck.lower()
        missing = []
        if not re.search(r";\s*httponly\b", attrs):
            missing.append("HttpOnly")
        if is_https and not re.search(r";\s*secure\b", attrs):
            missing.append("Secure")
        if not re.search(r";\s*samesite\s*=\s*(strict|lax|none)\b", attrs):
            missing.append("SameSite")
        if missing:
            sev = "MEDIUM" if "HttpOnly" in missing else "LOW"
            add(
                FindingKind.SECURITY_HEADER_WEAKNESS,
                "cookie-flags",
                f"Set-Cookie '{ck_name}' missing flag(s): {', '.join(missing)}.",
                sev,
                "CWE-1004" if "HttpOnly" in missing else "CWE-614",
            )

    return findings
