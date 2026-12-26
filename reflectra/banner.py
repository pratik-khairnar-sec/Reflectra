"""
reflectra.banner
-------------------
Obsidian Pro terminal presentation for Reflectra v8.1.0:
  - Violet -> Cyan -> Teal slant ASCII banner
  - Rounded status & summary boxes with automatic ASCII fallback on cp1252
  - Preserves all public helper signatures from v7.0.0.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import sys

from . import config as cfgmod
from .enterprise import ui_safe
from .models import FindingKind

_ANSI_RE = re.compile(r"\033\[[0-9;]*m")


def _color_enabled() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("REFLECTRA_FORCE_COLOR"):
        return True
    return sys.stdout.isatty()


class C:
    def __init__(self, enabled: bool):
        self.e = enabled

    def __call__(self, code: str, text: str) -> str:
        if not self.e:
            return text
        return f"\033[{code}m{text}\033[0m"

    def green(self, t): return self("38;5;114;1", t)
    def dim_green(self, t): return self("38;5;65", t)
    def violet(self, t): return self("38;5;141;1", t)
    def teal(self, t): return self("38;5;43;1", t)
    def amber(self, t): return self("38;5;221;1", t)
    def cyan(self, t): return self("38;5;81;1", t)
    def red(self, t): return self("38;5;203;1", t)
    def bold(self, t): return self("1", t)
    def dim(self, t): return self("38;5;244", t)


ASCII_BANNER = [
    r"    ____       ______          __            ",
    r"   / __ \___  / __/ /__  _____/ /__________ _",
    r"  / /_/ / _ \/ /_/ / _ \/ ___/ __/ ___/ __ `/",
    r" / _, _/  __/ __/ /  __/ /__/ /_/ /  / /_/ / ",
    r"/_/ |_|\___/_/ /_/\___/\___/\__/_/   \__,_/  ",
]


def _vis_len(text: str) -> int:
    return len(_ANSI_RE.sub("", text))


def rounded_box(title: str, lines: list[str], color_border: str = "38;5;81", width: int = 86) -> str:
    c = C(_color_enabled())
    inner = max(width - 2, max((_vis_len(ln) + 2 for ln in lines), default=0), _vis_len(title) + 6)
    top_label = f" {title} "
    dashes = max(0, inner - _vis_len(top_label) - 2)
    b_start = f"\033[{color_border}m" if c.e else ""
    b_end = "\033[0m" if c.e else ""
    out = [f"  {b_start}╭──{b_end}{c.bold(top_label)}{b_start}{'─' * dashes}╮{b_end}"]
    for ln in lines:
        pad = max(0, inner - _vis_len(ln) - 2)
        out.append(f"  {b_start}│{b_end}  {ln}{' ' * pad}{b_start}│{b_end}")
    out.append(f"  {b_start}╰{'─' * inner}╯{b_end}")
    return ui_safe("\n".join(out))


def _env_label() -> str:
    sys_name = platform.system()
    if sys_name == "Linux" and "microsoft" in platform.release().lower():
        return "WSL2 / Kali Linux"
    return sys_name or "Unknown"


def print_banner(version: str) -> None:
    c = C(_color_enabled())
    print()
    for line in ASCII_BANNER:
        if c.e:
            mid = len(line) // 2
            print(f"\033[38;5;141m{line[:mid]}\033[38;5;81m{line[mid:]}\033[0m")
        else:
            print(line)
    sub = (
        f"  {c.bold(f'Reflectra v{version}')}  {c.dim('·')}  "
        f"{c.teal('Context-Aware XSS & Enterprise Governance')}"
    )
    meta = (
        f"  {c.dim('Author:')} {c.amber('@pratikkhairnarsec')}  {c.dim('·')}  "
        f"{c.cyan('Browser Confirm + SARIF/JUnit/Audit')}  {c.dim('·')}  "
        f"{c.dim('Windows & Kali')}"
    )
    print(ui_safe(sub))
    print(ui_safe(meta))
    chrome_ok = any(shutil.which(b) for b in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"))
    tg_tok, tg_chat = cfgmod.get_telegram_creds()
    tg_state = f"{c.green('● Ready')}" if (tg_tok and tg_chat and cfgmod.is_valid_telegram_token(tg_tok)) else f"{c.dim('○ Off')}"
    browser_state = f"{c.green('✓ Chrome Ready')}" if chrome_ok else f"{c.amber('○ Probe/DryRun Only')}"
    profs = len(cfgmod.list_profiles())
    status_lines = [
        f"{c.bold('Context-Aware XSS Engine')}   {c.dim('·')}   {browser_state}",
        f"{c.dim('Environment:')} {c.cyan(_env_label())}   {c.dim('Telegram:')} {tg_state}   {c.dim('Profiles:')} {c.violet(str(profs))}",
        f"{c.dim('Quick Tools:')} {c.teal('--help · --doctor · --self-test · --dry-run · --verify-audit')}",
    ]
    print()
    print(rounded_box(f"Reflectra v{version}", status_lines, color_border="38;5;141"))


def print_phase(label: str) -> None:
    c = C(_color_enabled())
    print(ui_safe(c.cyan(f"\n[>] {label}")))


def print_finding_live(kind: FindingKind, context: str, url: str, detail: str = "") -> None:
    c = C(_color_enabled())
    tag = {
        FindingKind.CONFIRMED_XSS: c.green("[CONFIRMED]"),
        FindingKind.SINK_REACHABLE_LEAD: c.amber("[SINK-LEAD]"),
        FindingKind.BLIND_INJECTION: c.cyan("[BLIND-SENT]"),
        FindingKind.SECURITY_HEADER_WEAKNESS: c.cyan("[HEADER]"),
        FindingKind.STATIC_DOM_LEAD: c.amber("[DOM-LEAD]"),
        FindingKind.POSTMESSAGE_NO_ORIGIN: c.amber("[POSTMSG]"),
        FindingKind.ENCODING_GAP: c.violet("[ENC-GAP]"),
        FindingKind.CONTENT_TYPE_RISK: c.cyan("[CTYPE]"),
        FindingKind.ERROR: c.red("[ERROR]"),
    }.get(kind, "[?]")
    short = url if len(url) < 110 else url[:107] + "..."
    extra = ""
    if kind == FindingKind.ERROR and detail:
        clean = detail.splitlines()[0][:90]
        extra = f" {c.dim('— ' + clean)}"
    print(ui_safe(f"    {tag} {c.dim('[' + context + ']')} {short}{extra}"))


def print_results_table(engine) -> None:
    c = C(_color_enabled())
    if not engine.findings:
        print(c.dim("  (no findings to display)"))
        return

    color_for = {
        FindingKind.CONFIRMED_XSS: c.green,
        FindingKind.SINK_REACHABLE_LEAD: c.amber,
        FindingKind.BLIND_INJECTION: c.cyan,
        FindingKind.SECURITY_HEADER_WEAKNESS: c.cyan,
        FindingKind.STATIC_DOM_LEAD: c.amber,
        FindingKind.POSTMESSAGE_NO_ORIGIN: c.amber,
        FindingKind.ENCODING_GAP: c.violet,
        FindingKind.CONTENT_TYPE_RISK: c.cyan,
        FindingKind.ERROR: c.red,
    }

    col_kind, col_ctx, col_url = 21, 14, 70
    header = f"  {'KIND':<{col_kind}} {'CONTEXT':<{col_ctx}} {'URL'}"
    print(c.bold(header))
    print(ui_safe(c.dim_green("  " + "-" * (col_kind + col_ctx + col_url + 2))))
    for f in engine.findings:
        paint = color_for.get(f.kind, c.dim)
        kind_s = f.kind.value[:col_kind]
        ctx_s = (f.context or "")[:col_ctx]
        url_s = f.injected_url if len(f.injected_url) <= col_url else f.injected_url[: col_url - 3] + "..."
        print(ui_safe(f"  {paint(f'{kind_s:<{col_kind}}')} {ctx_s:<{col_ctx}} {url_s}"))


def print_summary_block(engine, plan_stats) -> None:
    c = C(_color_enabled())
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
    errors = max(
        sum(1 for f in engine.findings if f.kind == FindingKind.ERROR),
        engine.stats.total_errors,
    )

    lines = []
    if plan_stats is not None:
        lines.extend([
            f"{c.dim('points probed          :')} {plan_stats.total_points}",
            f"{c.dim('  reflected (ctx ok)   :')} {plan_stats.reflected_points}",
            f"{c.dim('  ambiguous            :')} {plan_stats.ambiguous_points}",
            f"{c.dim('  not reflected        :')} {plan_stats.not_reflected_points}",
            f"{c.dim('  probe failed(fb)     :')} {plan_stats.fallback_points}",
            f"{c.dim('browser tasks planned  :')} {plan_stats.total_tasks}",
        ])
    lines.extend([
        f"{c.bold('CONFIRMED XSS')}          : {c.green(str(confirmed))}",
        f"{c.bold('SINK-REACHABLE LEADS')}   : {c.amber(str(leads))}  {c.dim('(unconfirmed)')}",
        f"{c.bold('BLIND INJECTIONS')}       : {c.cyan(str(blind))}  {c.dim('(unconfirmed)')}",
        f"{c.bold('PASSIVE/TRIAGE FINDS')}   : {c.violet(str(triage))}  {c.dim('(headers/js/encoding)')}",
        f"{c.bold('ERRORS')}                 : {c.red(str(errors))}  {c.dim('(not safe)')}",
        f"{c.dim('browser requests sent  :')} {engine.stats.total_requests}",
        f"{c.dim('time taken             :')} {engine.stats.elapsed}s",
    ])
    print()
    border = "38;5;203" if confirmed > 0 else ("38;5;221" if leads > 0 else "38;5;114")
    print(rounded_box("SCAN COMPLETE", lines, color_border=border, width=72))
