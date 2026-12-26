"""
reflectra.hacker_report
--------------------------
Full VAPT & Bug-Bounty-ready Obsidian Pro self-contained HTML report renderer
for Reflectra v8.1.0:
  - Zero external CDN fonts/scripts/images
  - Deterministic secret redaction on rendered URLs/payloads/details
  - Executive summary, overall risk posture, engagement ID & metadata
  - Inline SVG Severity Distribution & Bug Class charts
  - Discovered / Crawled Attack Surface inventory (from --crawl / --discover)
  - Structured finding cards (VAPT-###) with CVSS v3.1 baseline estimate,
    CWE, OWASP Top 10 (2021), parameter extraction, Steps to Reproduce, Impact,
    Remediation, one-click Copy Payload & Copy Bug-Bounty Markdown
  - Live Severity/Kind/Search filters, Cards/Table views & Print-to-PDF CSS
  - Strict http/https href guard (blocks javascript:/data: links)
"""

from __future__ import annotations

import hashlib
import html as htmlmod
from collections import defaultdict
from datetime import datetime
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from .enterprise import redact_sensitive
from .models import FindingKind
from .version import VERSION


def _bug_class(context: str, kind: FindingKind) -> str:
    ctx = (context or "").lower()
    if kind == FindingKind.BLIND_INJECTION:
        return "Blind / Stored XSS"
    if kind == FindingKind.SECURITY_HEADER_WEAKNESS:
        return "Security Headers & Cookies"
    if kind == FindingKind.STATIC_DOM_LEAD:
        return "Static JS / DOM Leads"
    if kind == FindingKind.POSTMESSAGE_NO_ORIGIN:
        return "PostMessage Missing Origin"
    if kind == FindingKind.ENCODING_GAP:
        return "Output Encoding Gaps"
    if kind == FindingKind.CONTENT_TYPE_RISK:
        return "Content-Type / MIME Risk"
    if kind == FindingKind.ERROR:
        return "Scan Errors"
    if "fallback" in ctx or "ambiguous" in ctx:
        return "Full-Coverage Fallback (probe uncertain)"
    if "script" in ctx:
        return "Script-Context XSS"
    if "attr" in ctx:
        return "Attribute-Context XSS"
    if "uri" in ctx:
        return "URI-Context XSS"
    if "comment" in ctx:
        return "HTML-Comment XSS"
    if "unreflected" in ctx or "dom" in ctx:
        return "DOM / Client-Side XSS"
    if "html" in ctx:
        return "HTML-Context XSS"
    return "Other"


_KIND_BADGE = {
    FindingKind.CONFIRMED_XSS: ("CONFIRMED", "#00E5C3"),
    FindingKind.SINK_REACHABLE_LEAD: ("SINK LEAD", "#F59E0B"),
    FindingKind.BLIND_INJECTION: ("BLIND SENT", "#38BDF8"),
    FindingKind.SECURITY_HEADER_WEAKNESS: ("HEADER", "#38BDF8"),
    FindingKind.STATIC_DOM_LEAD: ("DOM LEAD", "#F59E0B"),
    FindingKind.POSTMESSAGE_NO_ORIGIN: ("POSTMSG", "#F59E0B"),
    FindingKind.ENCODING_GAP: ("ENCODING", "#A78BFA"),
    FindingKind.CONTENT_TYPE_RISK: ("MIME RISK", "#38BDF8"),
    FindingKind.ERROR: ("ERROR", "#F43F5E"),
    FindingKind.INCONCLUSIVE: ("INCONCLUSIVE", "#94A3B8"),
}

_SEV_COLOR = {
    "CRITICAL": "#F43F5E",
    "HIGH": "#FB7185",
    "MEDIUM": "#F59E0B",
    "LOW": "#38BDF8",
    "INFO": "#94A3B8",
    "ERROR": "#F43F5E",
    "CLEAN": "#00E5C3",
}

_SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4, "ERROR": 5}

_SEVERITY_ORDER = [
    "Script-Context XSS",
    "HTML-Context XSS",
    "Attribute-Context XSS",
    "URI-Context XSS",
    "DOM / Client-Side XSS",
    "Blind / Stored XSS",
    "HTML-Comment XSS",
    "Output Encoding Gaps",
    "PostMessage Missing Origin",
    "Static JS / DOM Leads",
    "Security Headers & Cookies",
    "Content-Type / MIME Risk",
    "Full-Coverage Fallback (probe uncertain)",
    "Scan Errors",
    "Other",
]

_OWASP_BY_CWE = {
    "CWE-79": "A03:2021 – Injection",
    "CWE-345": "A08:2021 – Software & Data Integrity Failures",
    "CWE-693": "A05:2021 – Security Misconfiguration",
    "CWE-1021": "A05:2021 – Security Misconfiguration",
    "CWE-1004": "A05:2021 – Security Misconfiguration",
    "CWE-614": "A05:2021 – Security Misconfiguration",
    "CWE-430": "A05:2021 – Security Misconfiguration",
    "CWE-319": "A02:2021 – Cryptographic Failures",
    "CWE-200": "A01:2021 – Broken Access Control",
    "CWE-16": "A05:2021 – Security Misconfiguration",
    "CWE-1022": "A05:2021 – Security Misconfiguration",
}

_CVSS_BASE = {
    "HIGH": ("6.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    "MEDIUM": ("4.7", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N"),
    "LOW": ("3.1", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
    "INFO": ("0.0", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
    "ERROR": ("N/A", ""),
}


def _esc(s: str) -> str:
    return htmlmod.escape(s or "", quote=True)


def _safe_href(url: str) -> str:
    u = (url or "").strip()
    if u.lower().startswith(("http://", "https://")):
        return _esc(u)
    return "#"


def _finding_meta(f: Any) -> dict[str, str]:
    kind = f.kind
    sev = (getattr(f, "severity", "") or "").upper()
    cwe = (getattr(f, "cwe", "") or "").upper()

    if kind == FindingKind.CONFIRMED_XSS:
        sev = sev or "HIGH"
        cwe = cwe or "CWE-79"
        cvss, vec = "6.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
        impact = (
            "Arbitrary JavaScript executes in the victim's browser origin when opening the crafted link. "
            "Attackers can perform actions as the authenticated user, alter DOM content, read accessible "
            "non-HttpOnly storage/tokens, or redirect users to phishing pages."
        )
        remediation = (
            "Apply strict context-aware output encoding (HTML entity encoding for body text, attribute "
            "quoting + encoding for attributes, JSON/JS escaping inside scripts, URL scheme allowlisting "
            "for href/src). Enforce a nonce-based Content-Security-Policy without 'unsafe-inline' or 'unsafe-eval'."
        )
        priority = "P1 - Immediate"
        status = "Confirmed (Browser Dialog Verified)"
    elif kind == FindingKind.SINK_REACHABLE_LEAD:
        sev = sev or "MEDIUM"
        cwe = cwe or "CWE-79"
        cvss, vec = "4.7", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N"
        impact = (
            "Controlled bytes appear inside a dangerous client-side DOM sink call. Execution was not "
            "observed via alert dialog (may be blocked by CSP, escaping, or user-interaction requirements). "
            "Manual verification is required to determine exploitability."
        )
        remediation = (
            "Replace unsafe HTML/code sinks (innerHTML, document.write, eval) with safe APIs such as "
            "textContent or createElement. If rich HTML is strictly required, sanitize with a vetted library (e.g., DOMPurify)."
        )
        priority = "P2 - Verify Manually"
        status = "Unconfirmed Lead"
    elif kind == FindingKind.BLIND_INJECTION:
        sev = sev or "INFO"
        cwe = cwe or "CWE-79"
        cvss, vec = _CVSS_BASE["INFO"]
        impact = (
            "Out-of-band probe string was submitted to the endpoint. Impact exists only if an internal "
            "admin/worker/victim page later renders the stored input unescaped and triggers your collector."
        )
        remediation = (
            "Verify your external collector for callbacks. Ensure all stored fields are context-encoded "
            "in secondary admin panels, support dashboards, and PDF/email renderers."
        )
        priority = "P2 - Check Collector"
        status = "Injection Sent (Unconfirmed)"
    elif kind == FindingKind.ENCODING_GAP:
        sev = sev or "MEDIUM"
        cwe = cwe or "CWE-79"
        cvss, vec = _CVSS_BASE.get(sev, _CVSS_BASE["MEDIUM"])
        impact = (
            "Reflected input preserves special metacharacters unescaped in the detected HTML/attribute/script "
            "context, weakening defense-in-depth and potentially enabling markup or script breakout."
        )
        remediation = (
            "Encode all context-critical characters (<, >, \", ', \\, `) using framework auto-escaping "
            "or an explicit context-aware encoder prior to rendering."
        )
        priority = "P1 - Fix Encoding" if sev == "HIGH" else "P3 - Hardening"
        status = "Passive/Benign Finding"
    elif kind == FindingKind.POSTMESSAGE_NO_ORIGIN:
        sev = sev or "MEDIUM"
        cwe = cwe or "CWE-345"
        cvss, vec = _CVSS_BASE["MEDIUM"]
        impact = (
            "A window message listener accepts cross-origin messages without checking event.origin in the "
            "surrounding handler block, which can allow untrusted frames/tabs to trigger privileged client actions."
        )
        remediation = (
            "Validate event.origin against an explicit exact-origin allowlist before parsing or acting on "
            "event.data, and avoid passing message payloads into DOM HTML/eval sinks."
        )
        priority = "P2 - Review Handler"
        status = "Static Code Lead"
    elif kind == FindingKind.STATIC_DOM_LEAD:
        sev = sev or "LOW"
        cwe = cwe or "CWE-79"
        cvss, vec = _CVSS_BASE.get(sev, _CVSS_BASE["LOW"])
        impact = (
            "Static analysis detected a potentially dangerous DOM sink or raw-HTML framework directive. "
            "Exploitability depends on whether attacker-controlled data reaches the sink without sanitization."
        )
        remediation = (
            "Trace data flow from URL/storage/postMessage sources into the flagged sink; prefer safe text "
            "rendering APIs and avoid dangerouslySetInnerHTML / v-html / bypassSecurityTrustHtml on untrusted data."
        )
        priority = "P2 - Code Review" if sev == "MEDIUM" else "P3 - Hardening"
        status = "Static Code Lead"
    elif kind == FindingKind.CONTENT_TYPE_RISK:
        sev = sev or "LOW"
        cwe = cwe or "CWE-430"
        cvss, vec = _CVSS_BASE.get(sev, _CVSS_BASE["LOW"])
        impact = (
            "Reflected data is served either as browser-renderable HTML or as non-HTML without "
            "X-Content-Type-Options: nosniff, increasing MIME-sniffing or rendering risk."
        )
        remediation = (
            "Always set an explicit Content-Type with charset and X-Content-Type-Options: nosniff on all HTTP responses."
        )
        priority = "P2 - Header Fix" if sev == "MEDIUM" else "P3 - Hardening"
        status = "Passive Finding"
    elif kind == FindingKind.SECURITY_HEADER_WEAKNESS:
        sev = sev or "LOW"
        cwe = cwe or "CWE-693"
        cvss, vec = _CVSS_BASE.get(sev, _CVSS_BASE["LOW"])
        impact = (
            "Missing or permissive HTTP security headers or cookie attributes reduce browser-enforced "
            "defense-in-depth against XSS, clickjacking, MIME sniffing, or session theft."
        )
        remediation = (
            "Set a strict Content-Security-Policy (with object-src 'none', base-uri 'self', frame-ancestors), "
            "X-Content-Type-Options: nosniff, Referrer-Policy, HSTS on HTTPS, and HttpOnly; Secure; SameSite on cookies."
        )
        priority = "P2 - Header Fix" if sev == "MEDIUM" else "P3 - Hardening"
        status = "Passive Finding"
    elif kind == FindingKind.ERROR:
        sev = "ERROR"
        cwe = ""
        cvss, vec = "N/A", ""
        impact = "This test case could not complete due to a network, proxy, timeout, or browser error. It is NOT evidence that the endpoint is safe."
        remediation = "Inspect proxy/connectivity/rate-limit settings, check `reflectra --doctor`, and re-test this endpoint individually."
        priority = "Re-test Required"
        status = "Scan Error (Not Safe)"
    else:
        sev = sev or "INFO"
        cvss, vec = _CVSS_BASE.get(sev, _CVSS_BASE["INFO"])
        impact = "Informational or inconclusive scan record requiring analyst review."
        remediation = "Verify endpoint behavior manually within authorized scope."
        priority = "P3 - Review"
        status = "Inconclusive"

    owasp = _OWASP_BY_CWE.get(cwe, "A05:2021 – Security Misconfiguration") if cwe else "N/A"
    return {
        "severity": sev,
        "cwe": cwe,
        "cvss": cvss,
        "vector": vec,
        "owasp": owasp,
        "impact": impact,
        "remediation": remediation,
        "priority": priority,
        "status": status,
    }


def _extract_param(url: str) -> str:
    try:
        sp = urlsplit(url)
        qkeys = [k for k, _ in parse_qsl(sp.query, keep_blank_values=True)]
        if qkeys:
            return ", ".join(dict.fromkeys(qkeys))
        if sp.fragment and "=" in sp.fragment:
            fkeys = [k for k, _ in parse_qsl(sp.fragment, keep_blank_values=True)]
            if fkeys:
                return "fragment:" + ", ".join(dict.fromkeys(fkeys))
    except ValueError:
        pass
    return "-"


def _render_svg_chart(groups: dict[str, list], ordered: list[str]) -> str:
    if not ordered:
        return '<div class="empty-chart">No findings to chart.</div>'
    max_cnt = max(len(groups[c]) for c in ordered) or 1
    bar_h = 20
    gap = 8
    label_w = 240
    chart_w = 300
    svg_h = max(48, len(ordered) * (bar_h + gap) + 16)
    colors = ["#00E5C3", "#38BDF8", "#A78BFA", "#10B981", "#F59E0B", "#F43F5E"]
    items = []
    for idx, cls in enumerate(ordered):
        y = 8 + idx * (bar_h + gap)
        cnt = len(groups[cls])
        w = max(4, int((cnt / max_cnt) * chart_w))
        col = colors[idx % len(colors)]
        short_lbl = cls if len(cls) <= 30 else cls[:27] + "..."
        items.append(
            f'<text x="0" y="{y + 14}" fill="#CBD5E1" font-family="ui-monospace,Consolas,monospace" font-size="11">{_esc(short_lbl)}</text>'
            f'<rect x="{label_w}" y="{y}" width="{w}" height="{bar_h}" rx="4" fill="{col}" opacity="0.88"/>'
            f'<text x="{label_w + w + 8}" y="{y + 14}" fill="#F8FAFC" font-family="ui-monospace,Consolas,monospace" font-size="11">{cnt}</text>'
        )
    return (
        f'<svg viewBox="0 0 {label_w + chart_w + 50} {svg_h}" width="100%" style="max-width:640px;display:block;" '
        f'role="img" aria-label="Findings by bug class">{"".join(items)}</svg>'
    )


def _render_severity_chart(sev_counts: dict[str, int]) -> str:
    keys = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "ERROR"]
    max_cnt = max((sev_counts.get(k, 0) for k in keys), default=0) or 1
    bar_h = 18
    gap = 9
    label_w = 78
    chart_w = 210
    svg_h = len(keys) * (bar_h + gap) + 12
    items = []
    for idx, k in enumerate(keys):
        y = 6 + idx * (bar_h + gap)
        cnt = sev_counts.get(k, 0)
        w = int((cnt / max_cnt) * chart_w) if cnt > 0 else 2
        col = _SEV_COLOR.get(k, "#94A3B8")
        items.append(
            f'<text x="0" y="{y + 13}" fill="{col}" font-family="ui-monospace,Consolas,monospace" font-size="11" font-weight="700">{k}</text>'
            f'<rect x="{label_w}" y="{y}" width="{w}" height="{bar_h}" rx="4" fill="{col}" opacity="{0.9 if cnt else 0.2}"/>'
            f'<text x="{label_w + w + 8}" y="{y + 13}" fill="#F8FAFC" font-family="ui-monospace,Consolas,monospace" font-size="11">{cnt}</text>'
        )
    return (
        f'<svg viewBox="0 0 {label_w + chart_w + 42} {svg_h}" width="100%" style="max-width:340px;display:block;" '
        f'role="img" aria-label="Findings by severity">{"".join(items)}</svg>'
    )


def _bounty_markdown(fid: str, title: str, f_url: str, target_url: str, payload: str, detail: str, meta: dict[str, str], param: str) -> str:
    steps = [
        f"1. Open the affected endpoint in a clean browser session: `{f_url}`",
    ]
    if payload:
        steps.append(f"2. Observe parameter `{param}` receives the test value (`{payload}`).")
    steps.append(f"3. Observe result / browser behavior: `{detail or 'Execution verified via dialog'}`.")
    return (
        f"## [{fid}] {title}\n\n"
        f"- **Severity:** {meta['severity']} (Baseline CVSS v3.1: {meta['cvss']}{' ' + meta['vector'] if meta['vector'] else ''})\n"
        f"- **CWE / OWASP:** {meta['cwe'] or 'N/A'} | {meta['owasp']}\n"
        f"- **Affected Target:** `{target_url}`\n"
        f"- **Parameter:** `{param}`\n\n"
        f"### Proof of Concept\n"
        f"```\n{f_url}\n```\n\n"
        f"### Steps to Reproduce\n" + "\n".join(steps) + "\n\n"
        f"### Impact\n{meta['impact']}\n\n"
        f"### Remediation\n{meta['remediation']}\n"
    )


def render_hacker_report(engine, plan_stats, target_label: str = "") -> str:
    now_dt = datetime.now()
    gen_ts = now_dt.isoformat(timespec="seconds")
    report_seed = f"{target_label}|{gen_ts}|{len(engine.findings)}"
    report_id = f"RFX-{now_dt.strftime('%Y%m%d-%H%M%S')}-{hashlib.sha256(report_seed.encode('utf-8')).hexdigest()[:6].upper()}"

    groups: dict[str, list] = defaultdict(list)
    sev_counts: dict[str, int] = defaultdict(int)
    enriched: list[tuple[str, Any, dict[str, str], str, str, str, str, str]] = []

    for idx, f in enumerate(engine.findings, start=1):
        meta = _finding_meta(f)
        sev_counts[meta["severity"]] += 1
        cls = _bug_class(f.context, f.kind)
        groups[cls].append(idx - 1)
        safe_target = redact_sensitive(str(f.target_url))
        safe_inj = redact_sensitive(str(f.injected_url))
        safe_payload = redact_sensitive(str(f.payload))
        safe_detail = redact_sensitive(str(f.dialog_text or f.detail or ""))
        param = _extract_param(safe_inj)
        fid = f"VAPT-{idx:03d}"
        enriched.append((fid, f, meta, cls, safe_target, safe_inj, safe_payload, safe_detail))

    ordered_classes = [c for c in _SEVERITY_ORDER if c in groups] + [
        c for c in groups if c not in _SEVERITY_ORDER
    ]

    confirmed = sum(1 for f in engine.findings if f.kind == FindingKind.CONFIRMED_XSS)
    leads = sum(1 for f in engine.findings if f.kind == FindingKind.SINK_REACHABLE_LEAD)
    blind = sum(1 for f in engine.findings if f.kind == FindingKind.BLIND_INJECTION)
    triage_kinds = {
        FindingKind.SECURITY_HEADER_WEAKNESS,
        FindingKind.STATIC_DOM_LEAD,
        FindingKind.POSTMESSAGE_NO_ORIGIN,
        FindingKind.ENCODING_GAP,
        FindingKind.CONTENT_TYPE_RISK,
    }
    triage = sum(1 for f in engine.findings if f.kind in triage_kinds)
    errors = sum(1 for f in engine.findings if f.kind == FindingKind.ERROR)

    if sev_counts.get("CRITICAL", 0) > 0:
        posture = "CRITICAL"
    elif sev_counts.get("HIGH", 0) > 0:
        posture = "HIGH"
    elif sev_counts.get("MEDIUM", 0) > 0:
        posture = "MEDIUM"
    elif sev_counts.get("LOW", 0) > 0:
        posture = "LOW"
    elif errors > 0:
        posture = "ERROR"
    else:
        posture = "CLEAN"
    posture_col = _SEV_COLOR.get(posture, "#00E5C3")

    sections = []
    poc_index = 0
    for cls in ordered_classes:
        indices = groups[cls]
        row_html = []
        for gi in indices:
            fid, f, meta, _cls, safe_target, safe_inj, safe_payload, safe_detail = enriched[gi]
            badge_text, badge_color = _KIND_BADGE.get(f.kind, ("?", "#94A3B8"))
            sev_col = _SEV_COLOR.get(meta["severity"], "#94A3B8")
            is_poc = f.kind == FindingKind.CONFIRMED_XSS
            poc_id = f"poc-{poc_index}"
            md_id = f"md-{poc_index}"
            poc_index += 1
            param = _extract_param(safe_inj)

            copy_btn = (
                f'<button class="copy-btn" onclick="copyPayload(\'{poc_id}\', this)">copy payload</button>'
                if is_poc
                else ""
            )
            bounty_btn = (
                f'<button class="copy-btn bounty-btn" onclick="copyMarkdown(\'{md_id}\', this)">copy bug-bounty MD</button>'
                if is_poc
                else ""
            )
            md_blob = ""
            if is_poc:
                md_text = _bounty_markdown(
                    fid, f"{cls} ({f.context or 'reflected'})", safe_inj, safe_target, safe_payload, safe_detail, meta, param,
                )
                md_blob = f'<textarea id="{md_id}" class="sr-only" aria-hidden="true">{_esc(md_text)}</textarea>'

            cwe_pill = f'<span class="badge cwe">{_esc(meta["cwe"])}</span>' if meta["cwe"] else ""
            cvss_pill = f'<span class="badge cvss">CVSS {meta["cvss"]}</span>' if meta["cvss"] != "N/A" else ""
            payload_line = (
                f'<div class="meta"><b>Payload:</b> <code id="{poc_id}">{_esc(safe_payload)}</code> {copy_btn} {bounty_btn}</div>'
                if safe_payload
                else ""
            )
            open_attr = " open" if is_poc else ""
            ref_block = ""
            if meta["cwe"]:
                cwe_num = meta["cwe"].split("-", 1)[-1]
                ref_block = (
                    f'<div class="detail-row"><b>References:</b> '
                    f'<a href="https://cwe.mitre.org/data/definitions/{_esc(cwe_num)}.html" target="_blank" rel="noopener noreferrer">{_esc(meta["cwe"])}</a>'
                    f' &middot; <span>{_esc(meta["owasp"])}</span></div>'
                )

            row_html.append(f"""
            <div class="finding{' poc' if is_poc else ''}" data-kind="{_esc(f.kind.value)}" data-severity="{_esc(meta['severity'])}" data-search="{_esc((fid + ' ' + safe_inj + ' ' + safe_payload + ' ' + cls + ' ' + safe_detail + ' ' + meta['cwe']).lower())}">
              <div class="finding-head">
                <span class="fid">{_esc(fid)}</span>
                <span class="badge" style="color:{sev_col};border-color:{sev_col}">{_esc(meta['severity'])}</span>
                <span class="badge" style="color:{badge_color};border-color:{badge_color}">{badge_text}</span>
                {cvss_pill}{cwe_pill}
                <span class="status-tag">{_esc(meta['status'])}</span>
              </div>
              <a class="url" href="{_safe_href(safe_inj)}" target="_blank" rel="noopener noreferrer">{_esc(safe_inj)}</a>
              <div class="meta"><b>Kind:</b> <code>{_esc(f.kind.value)}</code> &nbsp;|&nbsp; <b>Context:</b> <code>{_esc(f.context or 'unknown')}</code> &nbsp;|&nbsp; <b>Param:</b> <code>{_esc(param)}</code></div>
              {payload_line}
              {f'<div class="meta"><b>Evidence / Detail:</b> {_esc(safe_detail)}</div>' if safe_detail else ''}
              <details class="vapt-details"{open_attr}>
                <summary>VAPT Analysis &amp; Remediation ({_esc(meta['priority'])})</summary>
                <div class="detail-row"><b>Steps to Reproduce:</b> Open <code>{_esc(safe_inj)}</code> in an isolated browser session{(' and observe dialog <code>' + _esc(safe_detail) + '</code>.') if is_poc and safe_detail else '; review evidence above.'}</div>
                <div class="detail-row"><b>Impact:</b> {_esc(meta['impact'])}</div>
                <div class="detail-row"><b>Remediation:</b> {_esc(meta['remediation'])}</div>
                {f'<div class="detail-row"><b>CVSS Vector:</b> <code>{_esc(meta["vector"])}</code></div>' if meta["vector"] else ''}
                {ref_block}
              </details>
              {md_blob}
              <div class="ts">{_esc(f.timestamp)}</div>
            </div>""")
        sections.append(f"""
        <section class="bugclass">
          <h2>{_esc(cls)} <span class="count">[{len(indices)}]</span></h2>
          {''.join(row_html)}
        </section>""")

    table_rows = "\n".join(
        f"""<tr data-kind="{_esc(f.kind.value)}" data-severity="{_esc(meta['severity'])}" data-search="{_esc((fid + ' ' + safe_inj + ' ' + safe_payload + ' ' + meta['cwe']).lower())}">
          <td class="mono">{_esc(fid)}</td>
          <td style="color:{_SEV_COLOR.get(meta['severity'], '#94A3B8')};font-weight:700">{_esc(meta['severity'])}</td>
          <td class="mono">{_esc(meta['cvss'])}</td>
          <td class="mono">{_esc(meta['cwe'] or '-')}</td>
          <td style="color:{_KIND_BADGE.get(f.kind, ('?', '#94A3B8'))[1]};font-weight:700">{_KIND_BADGE.get(f.kind, ('?', '#94A3B8'))[0]}</td>
          <td>{_esc(cls)}</td>
          <td><a href="{_safe_href(safe_inj)}" target="_blank" rel="noopener noreferrer">{_esc(safe_inj[:75])}{'...' if len(safe_inj) > 75 else ''}</a></td>
          <td>{_esc(safe_detail[:100])}{'...' if len(safe_detail) > 100 else ''}</td>
        </tr>"""
        for fid, f, meta, cls, _st, safe_inj, safe_payload, safe_detail in enriched
    )

    discovered = [redact_sensitive(str(u)) for u in (getattr(engine, "discovered_urls", []) or [])]
    post_forms = [redact_sensitive(str(p)) for p in (getattr(engine, "discovered_post_forms", []) or [])]
    disc_section = ""
    if discovered or post_forms:
        disc_block = ""
        if discovered:
            disc_items = "\n".join(
                f'<li><a href="{_safe_href(u)}" target="_blank" rel="noopener noreferrer">{_esc(u)}</a></li>'
                for u in discovered
            )
            disc_block = f'<ol class="disc-list">{disc_items}</ol>'
        post_block = ""
        if post_forms:
            post_items = "\n".join(f"<li><code>{_esc(p)}</code></li>" for p in post_forms)
            post_block = (
                f'<h3 style="font-size:0.9rem;color:#F59E0B;margin:0.9rem 0 0.4rem;">'
                f'POST Forms Inventory [{len(post_forms)} — manual review only, never auto-submitted]</h3>'
                f'<ol class="disc-list">{post_items}</ol>'
            )
        disc_section = f"""
        <section class="panel-box" id="surfaceView">
          <h2>Discovered Attack Surface <span class="count">[{len(discovered)} in-scope endpoint(s)]</span></h2>
          {disc_block}{post_block}
        </section>"""

    roadmap_rows = []
    seen_rm: set[tuple[str, str]] = set()
    for _fid, _f, meta, cls, _st, _si, _sp, _sd in sorted(enriched, key=lambda r: _SEV_RANK.get(r[2]["severity"], 9)):
        key = (meta["priority"], cls)
        if key in seen_rm or meta["severity"] == "ERROR":
            continue
        seen_rm.add(key)
        roadmap_rows.append(
            f"<tr><td>{_esc(meta['priority'])}</td><td>{_esc(cls)}</td><td>{_esc(meta['cwe'] or '-')}</td><td>{_esc(meta['remediation'])}</td></tr>"
        )
    roadmap_html = (
        f"""<section class="panel-box">
          <h2>Remediation Roadmap</h2>
          <table><thead><tr><th>Priority</th><th>Category</th><th>CWE</th><th>Recommended Action</th></tr></thead>
          <tbody>{''.join(roadmap_rows)}</tbody></table>
        </section>"""
        if roadmap_rows
        else ""
    )

    plan_html = ""
    if plan_stats is not None:
        plan_html = f"""
        <div class="plan">
          <span>probed: {plan_stats.total_points}</span>
          <span>reflected: {plan_stats.reflected_points}</span>
          <span>ambiguous: {plan_stats.ambiguous_points}</span>
          <span>unreflected: {plan_stats.not_reflected_points}</span>
          <span>fallback: {plan_stats.fallback_points}</span>
          <span>tasks: {plan_stats.total_tasks}</span>
        </div>"""

    safe_target_lbl = redact_sensitive(target_label or "target(s) as configured")
    exec_summary = (
        f"Automated context-aware assessment of <b>{_esc(safe_target_lbl)}</b> recorded "
        f"<b>{confirmed}</b> browser-confirmed XSS finding(s), <b>{leads}</b> unconfirmed DOM sink lead(s), "
        f"<b>{blind}</b> blind probe(s) sent, <b>{triage}</b> passive/encoding triage item(s), and "
        f"<b>{errors}</b> scan error(s). "
        f"{('<b>Action required:</b> remediate confirmed P1 items immediately and validate unconfirmed leads manually.') if confirmed else 'Zero browser-confirmed XSS dialogs fired; review any high-severity encoding gaps, passive leads, and scan errors.'}"
    )

    svg_chart = _render_svg_chart(groups, ordered_classes)
    sev_chart = _render_severity_chart(sev_counts)
    body = "".join(sections) if sections else '<div class="finding">No findings recorded.</div>'
    table_body = table_rows if enriched else '<tr><td colspan="8">No findings.</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Reflectra v{VERSION} // VAPT Report // {_esc(safe_target_lbl)}</title>
<style>
  :root {{
    --bg:#06090F; --panel:#0D121D; --card:#0F172A; --line:rgba(148,163,184,0.18);
    --text:#F8FAFC; --muted:#94A3B8; --teal:#00E5C3; --cyan:#38BDF8;
    --violet:#A78BFA; --amber:#F59E0B; --rose:#F43F5E;
  }}
  * {{ box-sizing:border-box; }}
  body {{
    background:var(--bg); color:var(--text);
    font-family:system-ui,-apple-system,'Segoe UI',sans-serif;
    margin:0; padding:2rem; line-height:1.5;
  }}
  .wrap {{ max-width:1220px; margin:0 auto; }}
  .hero {{ display:flex; flex-wrap:wrap; justify-content:space-between; gap:1rem; align-items:flex-start; margin-bottom:1.1rem; }}
  h1 {{ margin:0 0 0.2rem; font-size:1.85rem; background:linear-gradient(90deg,var(--violet),var(--cyan),var(--teal)); -webkit-background-clip:text; -webkit-text-fill-color:transparent; }}
  .sub {{ color:var(--muted); font-family:ui-monospace,Consolas,monospace; font-size:0.8rem; word-break:break-all; }}
  .posture {{ border:1px solid; border-radius:12px; padding:0.55rem 1rem; text-align:center; background:var(--panel); min-width:150px; }}
  .posture small {{ display:block; color:var(--muted); font-size:0.65rem; text-transform:uppercase; letter-spacing:0.08em; }}
  .posture strong {{ font-size:1.15rem; font-family:ui-monospace,Consolas,monospace; }}
  .summary, .panel-box {{ background:var(--panel); border:1px solid var(--line); border-radius:14px; padding:1.2rem 1.4rem; margin-bottom:1.2rem; }}
  .panel-box h2 {{ margin:0 0 0.7rem; font-size:1.02rem; color:var(--cyan); }}
  .exec-text {{ font-size:0.9rem; color:#E2E8F0; margin:0 0 1rem; }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(122px,1fr)); gap:10px; margin-bottom:1.1rem; }}
  .kpi {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:0.7rem 0.85rem; }}
  .kpi b {{ display:block; font-size:1.35rem; font-family:ui-monospace,Consolas,monospace; }}
  .kpi.confirmed b {{ color:var(--teal); }} .kpi.leads b {{ color:var(--amber); }}
  .kpi.blind b {{ color:var(--cyan); }} .kpi.errors b {{ color:var(--rose); }}
  .kpi span {{ font-size:0.68rem; color:var(--muted); letter-spacing:0.06em; text-transform:uppercase; }}
  .charts {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(300px,1fr)); gap:1.2rem; align-items:start; background:var(--card); border:1px solid var(--line); border-radius:10px; padding:0.95rem 1rem; }}
  .chart-title {{ font-size:0.72rem; color:var(--muted); text-transform:uppercase; letter-spacing:0.08em; margin-bottom:0.5rem; font-family:ui-monospace,Consolas,monospace; }}
  .plan {{ display:flex; flex-wrap:wrap; gap:0.8rem 1.4rem; font-family:ui-monospace,Consolas,monospace; font-size:0.78rem; color:var(--muted); margin-top:0.85rem; }}
  .meta-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:0.6rem 1.2rem; font-size:0.8rem; color:var(--muted); border-top:1px solid var(--line); padding-top:0.8rem; margin-top:0.9rem; }}
  .meta-grid b {{ color:#CBD5E1; }}
  .toolbar {{ display:flex; flex-wrap:wrap; gap:10px; margin:1.1rem 0; align-items:center; }}
  .toolbar button, .toolbar select, .toolbar input {{
    background:var(--card); color:var(--text); border:1px solid var(--line); border-radius:8px;
    padding:0.45rem 0.85rem; font-size:0.82rem; font-family:inherit;
  }}
  .toolbar button {{ cursor:pointer; }}
  .toolbar button.active {{ border-color:var(--teal); color:var(--teal); background:rgba(0,229,195,0.1); }}
  .toolbar input {{ flex:1; min-width:200px; }}
  .bugclass {{ border-left:2px solid var(--violet); padding-left:1rem; margin-bottom:1.5rem; }}
  .bugclass h2 {{ font-size:1.02rem; margin:0 0 0.6rem; color:var(--cyan); }}
  .count {{ color:var(--muted); font-size:0.82rem; }}
  .finding {{ background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:0.85rem 1.05rem; margin-bottom:0.65rem; font-size:0.85rem; }}
  .finding.poc {{ border-left:3px solid var(--teal); }}
  .finding-head {{ display:flex; flex-wrap:wrap; gap:6px; align-items:center; margin-bottom:0.35rem; }}
  .fid {{ font-family:ui-monospace,Consolas,monospace; font-weight:700; color:#F8FAFC; font-size:0.78rem; margin-right:2px; }}
  .badge {{ display:inline-block; border:1px solid; padding:0.06rem 0.45rem; border-radius:5px; font-size:0.68rem; font-weight:700; font-family:ui-monospace,Consolas,monospace; }}
  .badge.cwe {{ color:#A78BFA; border-color:#A78BFA; }}
  .badge.cvss {{ color:#E2E8F0; border-color:rgba(148,163,184,0.4); }}
  .status-tag {{ margin-left:auto; font-size:0.72rem; color:var(--muted); font-family:ui-monospace,Consolas,monospace; }}
  .url {{ display:inline-block; word-break:break-all; color:var(--cyan); text-decoration:none; margin-bottom:0.2rem; }}
  .url:hover {{ text-decoration:underline; }}
  .meta {{ color:var(--muted); margin-top:0.28rem; word-break:break-all; font-size:0.8rem; }}
  .meta b {{ color:#CBD5E1; }}
  .meta code, .detail-row code {{ color:#E2E8F0; background:var(--bg); padding:0.1rem 0.38rem; border-radius:4px; font-family:ui-monospace,Consolas,monospace; word-break:break-all; }}
  .vapt-details {{ margin-top:0.5rem; border-top:1px dashed var(--line); padding-top:0.45rem; font-size:0.8rem; color:#CBD5E1; }}
  .vapt-details summary {{ cursor:pointer; color:var(--teal); font-weight:600; font-size:0.78rem; }}
  .detail-row {{ margin-top:0.35rem; line-height:1.45; }}
  .detail-row a {{ color:var(--cyan); }}
  .copy-btn {{ background:transparent; border:1px solid var(--line); color:var(--muted); font-size:0.7rem; padding:0.12rem 0.5rem; border-radius:4px; cursor:pointer; margin-left:6px; }}
  .copy-btn:hover, .copy-btn.copied {{ color:var(--teal); border-color:var(--teal); }}
  .bounty-btn {{ border-color:rgba(0,229,195,0.4); color:var(--teal); }}
  .ts {{ color:#64748B; font-size:0.7rem; margin-top:0.38rem; font-family:ui-monospace,Consolas,monospace; }}
  .disc-list {{ margin:0; padding-left:1.3rem; font-family:ui-monospace,Consolas,monospace; font-size:0.8rem; column-count:auto; }}
  .disc-list li {{ margin:0.2rem 0; word-break:break-all; }}
  .disc-list a {{ color:var(--cyan); text-decoration:none; }}
  .disc-list a:hover {{ text-decoration:underline; }}
  table {{ width:100%; border-collapse:collapse; font-size:0.79rem; background:var(--panel); border:1px solid var(--line); border-radius:10px; overflow:hidden; }}
  th, td {{ padding:0.55rem 0.65rem; border-bottom:1px solid var(--line); text-align:left; word-break:break-word; vertical-align:top; }}
  th {{ color:var(--cyan); background:#080E1A; }}
  td a {{ color:var(--cyan); text-decoration:none; }}
  td.mono {{ font-family:ui-monospace,Consolas,monospace; white-space:nowrap; }}
  #tableView {{ display:none; }}
  .sr-only {{ position:absolute; left:-9999px; width:1px; height:1px; opacity:0; }}
  .empty-chart {{ color:var(--muted); font-size:0.8rem; padding:0.6rem 0; }}
  footer {{ color:var(--muted); margin-top:2rem; font-size:0.78rem; border-top:1px solid var(--line); padding-top:1rem; }}
  footer a {{ color:var(--teal); }}
  @media print {{
    body {{ background:#fff; color:#111; padding:0.8rem; }}
    .toolbar, .copy-btn {{ display:none !important; }}
    .summary, .panel-box, .finding, .charts, .kpi, .posture, table {{ background:#fff !important; color:#111 !important; border-color:#CBD5E1 !important; }}
    h1 {{ -webkit-text-fill-color:#0F172A; background:none; color:#0F172A; }}
    .finding, .panel-box, tr {{ break-inside:avoid; page-break-inside:avoid; }}
    a {{ color:#0369A1 !important; }}
    .meta, .sub, .exec-text, .vapt-details, .detail-row, .meta-grid, .plan {{ color:#334155 !important; }}
    code {{ background:#F1F5F9 !important; color:#0F172A !important; }}
    details.vapt-details {{ display:block; }}
  }}
</style></head>
<body>
  <div class="wrap">
    <div class="hero">
      <div>
        <h1>Reflectra v{VERSION} // VAPT &amp; Bug Bounty Report</h1>
        <div class="sub">Report ID: {_esc(report_id)} &nbsp;|&nbsp; Target: {_esc(safe_target_lbl)} &nbsp;|&nbsp; Generated: {_esc(gen_ts)}</div>
      </div>
      <div class="posture" style="border-color:{posture_col};">
        <small>Overall Posture</small>
        <strong style="color:{posture_col};">{posture}</strong>
      </div>
    </div>

    <div class="summary">
      <p class="exec-text">{exec_summary}</p>
      <div class="kpis">
        <div class="kpi confirmed"><b>{confirmed}</b><span>Confirmed XSS</span></div>
        <div class="kpi leads"><b>{leads}</b><span>Sink Leads</span></div>
        <div class="kpi blind"><b>{blind}</b><span>Blind Sent</span></div>
        <div class="kpi"><b>{triage}</b><span>Triage / Passive</span></div>
        <div class="kpi errors"><b>{errors}</b><span>Errors</span></div>
        <div class="kpi"><b>{len(discovered)}</b><span>Discovered URLs</span></div>
        <div class="kpi"><b>{engine.stats.total_requests}</b><span>Browser Reqs</span></div>
        <div class="kpi"><b>{engine.stats.elapsed}s</b><span>Elapsed</span></div>
      </div>
      <div class="charts">
        <div>
          <div class="chart-title">Severity Distribution</div>
          {sev_chart}
        </div>
        <div>
          <div class="chart-title">Findings by Vulnerability Class</div>
          {svg_chart}
        </div>
      </div>
      {plan_html}
      <div class="meta-grid">
        <div><b>Tool:</b> Reflectra v{VERSION}</div>
        <div><b>Author / Researcher:</b> Pratik Sanjay Khairnar (@pratikkhairnarsec)</div>
        <div><b>Methodology:</b> Same-origin Discovery &rarr; Probe &amp; Passive Audit &rarr; Browser Confirmation</div>
        <div><b>Data Hygiene:</b> Secrets, tokens, cookies &amp; JWTs deterministically redacted</div>
      </div>
    </div>

    {disc_section}

    <div class="toolbar">
      <button id="btnCards" class="active" onclick="showView('cards')">Detailed VAPT Cards</button>
      <button id="btnTable" onclick="showView('table')">Executive Matrix</button>
      <select id="sevFilter" onchange="applyFilter()">
        <option value="">All Severities</option>
        <option value="CRITICAL">CRITICAL</option>
        <option value="HIGH">HIGH</option>
        <option value="MEDIUM">MEDIUM</option>
        <option value="LOW">LOW</option>
        <option value="INFO">INFO</option>
        <option value="ERROR">ERROR</option>
      </select>
      <select id="kindFilter" onchange="applyFilter()">
        <option value="">All Kinds</option>
        <option value="CONFIRMED_XSS">CONFIRMED_XSS</option>
        <option value="SINK_REACHABLE_LEAD">SINK_REACHABLE_LEAD</option>
        <option value="BLIND_INJECTION">BLIND_INJECTION</option>
        <option value="ENCODING_GAP">ENCODING_GAP</option>
        <option value="POSTMESSAGE_NO_ORIGIN">POSTMESSAGE_NO_ORIGIN</option>
        <option value="STATIC_DOM_LEAD">STATIC_DOM_LEAD</option>
        <option value="SECURITY_HEADER_WEAKNESS">SECURITY_HEADER_WEAKNESS</option>
        <option value="CONTENT_TYPE_RISK">CONTENT_TYPE_RISK</option>
        <option value="ERROR">ERROR</option>
      </select>
      <input id="searchBox" type="search" placeholder="Filter by ID, URL, payload, CWE, or class..." oninput="applyFilter()">
      <button onclick="window.print()">Print / Save PDF</button>
    </div>

    <div id="cardsView">{body}</div>
    <div id="tableView">
      <table>
        <thead><tr><th>ID</th><th>Severity</th><th>CVSS</th><th>CWE</th><th>Status</th><th>Bug Class</th><th>URL</th><th>Detail</th></tr></thead>
        <tbody>{table_body}</tbody>
      </table>
    </div>

    {roadmap_html}

    <footer>
      <b>Scope &amp; Verification Notice:</b> Generated by <b>Reflectra v{VERSION}</b> &mdash; <a href="https://github.com/pratik-khairnar-sec/Reflectra" target="_blank" rel="noopener noreferrer">pratik-khairnar-sec/Reflectra</a>.<br>
      CVSS v3.1 scores represent baseline reflected/passive estimates &mdash; adjust metrics to target-specific CIA impact before submitting to a bug bounty program.
      Sink-reachable and blind entries are UNCONFIRMED leads; ERROR rows mean testing failed (NOT &ldquo;not vulnerable&rdquo;). Use strictly within written authorization.
    </footer>
  </div>

  <script>
    function showView(view) {{
      document.getElementById('cardsView').style.display = view === 'cards' ? 'block' : 'none';
      document.getElementById('tableView').style.display = view === 'table' ? 'block' : 'none';
      document.getElementById('btnCards').classList.toggle('active', view === 'cards');
      document.getElementById('btnTable').classList.toggle('active', view === 'table');
    }}
    function applyFilter() {{
      var q = (document.getElementById('searchBox').value || '').toLowerCase();
      var k = document.getElementById('kindFilter').value;
      var s = document.getElementById('sevFilter').value;
      document.querySelectorAll('[data-kind]').forEach(function (el) {{
        var okK = !k || el.getAttribute('data-kind') === k;
        var okS = !s || el.getAttribute('data-severity') === s;
        var okQ = !q || (el.getAttribute('data-search') || '').indexOf(q) !== -1;
        el.style.display = (okK && okS && okQ) ? '' : 'none';
      }});
    }}
    function copyText(text, btn, defaultLabel, doneLabel) {{
      var done = function () {{
        btn.textContent = doneLabel;
        btn.classList.add('copied');
        setTimeout(function () {{ btn.textContent = defaultLabel; btn.classList.remove('copied'); }}, 1600);
      }};
      if (navigator.clipboard && window.isSecureContext) {{
        navigator.clipboard.writeText(text).then(done).catch(function () {{ fallbackCopy(text, done); }});
      }} else {{
        fallbackCopy(text, done);
      }}
    }}
    function copyPayload(id, btn) {{
      var el = document.getElementById(id);
      if (!el) return;
      copyText(el.textContent, btn, 'copy payload', 'copied!');
    }}
    function copyMarkdown(id, btn) {{
      var el = document.getElementById(id);
      if (!el) return;
      copyText(el.value || el.textContent, btn, 'copy bug-bounty MD', 'MD copied!');
    }}
    function fallbackCopy(text, cb) {{
      var ta = document.createElement('textarea');
      ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select();
      try {{ document.execCommand('copy'); cb(); }} catch (e) {{}}
      document.body.removeChild(ta);
    }}
  </script>
</body></html>"""


def write_hacker_report(engine, plan_stats, output_path: str, target_label: str = "") -> None:
    content = render_hacker_report(engine, plan_stats, target_label)
    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write(content)
