"""
reflectra.hacker_report
--------------------------
Obsidian Pro self-contained HTML report renderer for Reflectra v8.0.0:
  - Zero external CDN fonts/scripts
  - Inline SVG bar chart by bug class
  - Live client-side search & kind filter
  - Strict http/https href guard (prevents javascript:/data: links)
  - Safe copyPayload(id, this) without implicit global `event`.
"""

from __future__ import annotations

import html as htmlmod
from collections import defaultdict
from datetime import datetime

from .models import FindingKind
from .version import VERSION


def _bug_class(context: str, kind: FindingKind) -> str:
    ctx = (context or "").lower()
    if kind == FindingKind.BLIND_INJECTION:
        return "Blind / Stored XSS"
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
    FindingKind.ERROR: ("ERROR", "#F43F5E"),
    FindingKind.INCONCLUSIVE: ("INCONCLUSIVE", "#94A3B8"),
}

_SEVERITY_ORDER = [
    "Script-Context XSS",
    "HTML-Context XSS",
    "Attribute-Context XSS",
    "URI-Context XSS",
    "DOM / Client-Side XSS",
    "Blind / Stored XSS",
    "HTML-Comment XSS",
    "Full-Coverage Fallback (probe uncertain)",
    "Scan Errors",
    "Other",
]


def _esc(s: str) -> str:
    return htmlmod.escape(s or "", quote=True)


def _safe_href(url: str) -> str:
    u = (url or "").strip()
    if u.lower().startswith(("http://", "https://")):
        return _esc(u)
    return "#"


def _render_svg_chart(groups: dict[str, list], ordered: list[str]) -> str:
    if not ordered:
        return ""
    max_cnt = max(len(groups[c]) for c in ordered) or 1
    bar_h = 20
    gap = 8
    label_w = 240
    chart_w = 340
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
        f'<svg viewBox="0 0 {label_w + chart_w + 50} {svg_h}" width="100%" style="max-width:680px;display:block;" '
        f'role="img" aria-label="Findings by bug class">{"".join(items)}</svg>'
    )


def render_hacker_report(engine, plan_stats, target_label: str = "") -> str:
    groups: dict[str, list] = defaultdict(list)
    for f in engine.findings:
        groups[_bug_class(f.context, f.kind)].append(f)

    ordered_classes = [c for c in _SEVERITY_ORDER if c in groups] + [
        c for c in groups if c not in _SEVERITY_ORDER
    ]

    confirmed = sum(1 for f in engine.findings if f.kind == FindingKind.CONFIRMED_XSS)
    leads = sum(1 for f in engine.findings if f.kind == FindingKind.SINK_REACHABLE_LEAD)
    blind = sum(1 for f in engine.findings if f.kind == FindingKind.BLIND_INJECTION)
    errors = sum(1 for f in engine.findings if f.kind == FindingKind.ERROR)

    sections = []
    poc_index = 0
    for cls in ordered_classes:
        rows = groups[cls]
        row_html = []
        for f in rows:
            badge_text, badge_color = _KIND_BADGE.get(f.kind, ("?", "#94A3B8"))
            detail = f.dialog_text or f.detail
            is_poc = f.kind == FindingKind.CONFIRMED_XSS
            poc_id = f"poc-{poc_index}"
            poc_index += 1
            copy_btn = (
                f'<button class="copy-btn" onclick="copyPayload(\'{poc_id}\', this)">copy payload</button>'
                if is_poc
                else ""
            )
            row_html.append(f"""
            <div class="finding{' poc' if is_poc else ''}" data-kind="{_esc(f.kind.value)}" data-search="{_esc((f.injected_url + ' ' + f.payload + ' ' + cls).lower())}">
              <span class="badge" style="color:{badge_color};border-color:{badge_color}">{badge_text}</span>
              <a class="url" href="{_safe_href(f.injected_url)}" target="_blank" rel="noopener noreferrer">{_esc(f.injected_url)}</a>
              <div class="meta">payload: <code id="{poc_id}">{_esc(f.payload)}</code> {copy_btn}</div>
              {f'<div class="meta">detail: {_esc(detail)}</div>' if detail else ''}
              <div class="ts">{_esc(f.timestamp)}</div>
            </div>""")
        sections.append(f"""
        <section class="bugclass">
          <h2>{_esc(cls)} <span class="count">[{len(rows)}]</span></h2>
          {''.join(row_html)}
        </section>""")

    table_rows = "\n".join(
        f"""<tr data-kind="{_esc(f.kind.value)}" data-search="{_esc((f.injected_url + ' ' + f.payload).lower())}">
          <td>{i+1}</td>
          <td style="color:{_KIND_BADGE.get(f.kind, ('?', '#94A3B8'))[1]};font-weight:700">{_KIND_BADGE.get(f.kind, ('?', '#94A3B8'))[0]}</td>
          <td>{_esc(_bug_class(f.context, f.kind))}</td>
          <td><a href="{_safe_href(f.injected_url)}" target="_blank" rel="noopener noreferrer">{_esc(f.injected_url[:90])}{'...' if len(f.injected_url) > 90 else ''}</a></td>
          <td class="mono">{_esc(f.payload[:60])}{'...' if len(f.payload) > 60 else ''}</td>
          <td>{_esc(f.dialog_text or f.detail)}</td>
        </tr>"""
        for i, f in enumerate(engine.findings)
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

    svg_chart = _render_svg_chart(groups, ordered_classes)
    body = "".join(sections) if sections else '<div class="finding">No findings recorded.</div>'
    table_body = table_rows if engine.findings else '<tr><td colspan="6">No findings.</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Reflectra v{VERSION} // {_esc(target_label) or 'Scan Report'}</title>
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
  .wrap {{ max-width:1160px; margin:0 auto; }}
  h1 {{ margin:0 0 0.2rem; font-size:1.8rem; background:linear-gradient(90deg,var(--violet),var(--cyan),var(--teal)); -webkit-background-clip:text; -webkit-text-fill-color:transparent; }}
  .sub {{ color:var(--muted); font-family:ui-monospace,Consolas,monospace; font-size:0.82rem; margin-bottom:1.2rem; }}
  .summary {{ background:var(--panel); border:1px solid var(--line); border-radius:14px; padding:1.2rem 1.4rem; margin-bottom:1.2rem; }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:10px; margin-bottom:1rem; }}
  .kpi {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:0.75rem 0.9rem; }}
  .kpi b {{ display:block; font-size:1.4rem; font-family:ui-monospace,Consolas,monospace; }}
  .kpi.confirmed b {{ color:var(--teal); }} .kpi.leads b {{ color:var(--amber); }}
  .kpi.blind b {{ color:var(--cyan); }} .kpi.errors b {{ color:var(--rose); }}
  .kpi span {{ font-size:0.7rem; color:var(--muted); letter-spacing:0.06em; text-transform:uppercase; }}
  .plan {{ display:flex; flex-wrap:wrap; gap:0.8rem 1.4rem; font-family:ui-monospace,Consolas,monospace; font-size:0.78rem; color:var(--muted); margin-top:0.8rem; }}
  .toolbar {{ display:flex; flex-wrap:wrap; gap:10px; margin:1.1rem 0; align-items:center; }}
  .toolbar button, .toolbar select, .toolbar input {{
    background:var(--card); color:var(--text); border:1px solid var(--line); border-radius:8px;
    padding:0.45rem 0.85rem; font-size:0.82rem; font-family:inherit;
  }}
  .toolbar button {{ cursor:pointer; }}
  .toolbar button.active {{ border-color:var(--teal); color:var(--teal); background:rgba(0,229,195,0.1); }}
  .toolbar input {{ flex:1; min-width:200px; }}
  .bugclass {{ border-left:2px solid var(--violet); padding-left:1rem; margin-bottom:1.5rem; }}
  .bugclass h2 {{ font-size:1rem; margin:0 0 0.6rem; color:var(--cyan); }}
  .count {{ color:var(--muted); font-size:0.82rem; }}
  .finding {{ background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:0.75rem 1rem; margin-bottom:0.55rem; font-size:0.85rem; }}
  .finding.poc {{ border-left:3px solid var(--teal); }}
  .badge {{ display:inline-block; border:1px solid; padding:0.06rem 0.45rem; border-radius:5px; font-size:0.68rem; font-weight:700; margin-right:0.5rem; font-family:ui-monospace,Consolas,monospace; }}
  .url {{ word-break:break-all; color:var(--cyan); text-decoration:none; }}
  .url:hover {{ text-decoration:underline; }}
  .meta {{ color:var(--muted); margin-top:0.3rem; word-break:break-all; font-size:0.8rem; }}
  .meta code {{ color:#E2E8F0; background:var(--bg); padding:0.1rem 0.4rem; border-radius:4px; font-family:ui-monospace,Consolas,monospace; }}
  .copy-btn {{ background:transparent; border:1px solid var(--line); color:var(--muted); font-size:0.7rem; padding:0.12rem 0.5rem; border-radius:4px; cursor:pointer; margin-left:6px; }}
  .copy-btn:hover, .copy-btn.copied {{ color:var(--teal); border-color:var(--teal); }}
  .ts {{ color:#64748B; font-size:0.7rem; margin-top:0.3rem; font-family:ui-monospace,Consolas,monospace; }}
  table {{ width:100%; border-collapse:collapse; font-size:0.8rem; background:var(--panel); border:1px solid var(--line); border-radius:10px; overflow:hidden; }}
  th, td {{ padding:0.55rem 0.7rem; border-bottom:1px solid var(--line); text-align:left; word-break:break-all; }}
  th {{ color:var(--cyan); background:#080E1A; }}
  td a {{ color:var(--cyan); text-decoration:none; }}
  td.mono {{ font-family:ui-monospace,Consolas,monospace; }}
  #tableView {{ display:none; }}
  footer {{ color:var(--muted); margin-top:2rem; font-size:0.78rem; border-top:1px solid var(--line); padding-top:1rem; }}
  footer a {{ color:var(--teal); }}
  @media print {{ .toolbar {{ display:none; }} body {{ background:#fff; color:#111; }} }}
</style></head>
<body>
  <div class="wrap">
    <h1>Reflectra v{VERSION} // Scan Report</h1>
    <div class="sub">{_esc(target_label) or 'target(s) as configured'} &nbsp;|&nbsp; generated {datetime.now().isoformat(timespec='seconds')}</div>

    <div class="summary">
      <div class="kpis">
        <div class="kpi confirmed"><b>{confirmed}</b><span>Confirmed XSS</span></div>
        <div class="kpi leads"><b>{leads}</b><span>Sink Leads</span></div>
        <div class="kpi blind"><b>{blind}</b><span>Blind Sent</span></div>
        <div class="kpi errors"><b>{errors}</b><span>Errors</span></div>
        <div class="kpi"><b>{engine.stats.total_requests}</b><span>Browser Reqs</span></div>
        <div class="kpi"><b>{engine.stats.elapsed}s</b><span>Elapsed</span></div>
      </div>
      {svg_chart}
      {plan_html}
    </div>

    <div class="toolbar">
      <button id="btnCards" class="active" onclick="showView('cards')">Grouped Cards</button>
      <button id="btnTable" onclick="showView('table')">Table View</button>
      <select id="kindFilter" onchange="applyFilter()">
        <option value="">All Kinds</option>
        <option value="CONFIRMED_XSS">CONFIRMED_XSS</option>
        <option value="SINK_REACHABLE_LEAD">SINK_REACHABLE_LEAD</option>
        <option value="BLIND_INJECTION">BLIND_INJECTION</option>
        <option value="ERROR">ERROR</option>
      </select>
      <input id="searchBox" type="search" placeholder="Filter by URL, payload, or class..." oninput="applyFilter()">
    </div>

    <div id="cardsView">{body}</div>
    <div id="tableView">
      <table>
        <thead><tr><th>#</th><th>Kind</th><th>Bug Class</th><th>URL</th><th>Payload</th><th>Dialog / Detail</th></tr></thead>
        <tbody>{table_body}</tbody>
      </table>
    </div>

    <footer>
      Generated by <b>Reflectra v{VERSION}</b> &mdash; <a href="https://github.com/pratik-khairnar-sec/Reflectra" target="_blank" rel="noopener noreferrer">pratik-khairnar-sec/Reflectra</a><br>
      Sink-reachable and blind entries are UNCONFIRMED leads; errors mean testing failed (not &ldquo;not vulnerable&rdquo;). Verify findings manually in authorized scope.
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
      document.querySelectorAll('[data-kind]').forEach(function (el) {{
        var okK = !k || el.getAttribute('data-kind') === k;
        var okQ = !q || (el.getAttribute('data-search') || '').indexOf(q) !== -1;
        el.style.display = (okK && okQ) ? '' : 'none';
      }});
    }}
    function copyPayload(id, btn) {{
      var el = document.getElementById(id);
      if (!el) return;
      var text = el.textContent;
      var done = function () {{
        btn.textContent = 'copied!';
        btn.classList.add('copied');
        setTimeout(function () {{ btn.textContent = 'copy payload'; btn.classList.remove('copied'); }}, 1500);
      }};
      if (navigator.clipboard && window.isSecureContext) {{
        navigator.clipboard.writeText(text).then(done).catch(function () {{ fallbackCopy(text, done); }});
      }} else {{
        fallbackCopy(text, done);
      }}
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
