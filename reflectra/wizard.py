"""
reflectra.wizard
-------------------
Obsidian Pro rounded-box interactive setup wizard for Reflectra v8.1.0.
Builds an argparse.Namespace equivalent to CLI flags with safe defaults.
"""

from __future__ import annotations

import argparse
import os

from . import config as cfgmod
from .banner import C, _color_enabled, rounded_box
from .enterprise import ui_safe


def _c() -> C:
    return C(_color_enabled())


def _ask(prompt: str, default: str = "") -> str:
    c = _c()
    suffix = c.dim(f" [{default}]") if default else ""
    val = input(ui_safe(f"  {c.teal('>')} {prompt}{suffix}: ")).strip()
    return val if val else default


def _ask_yn(prompt: str, default_yes: bool = True) -> bool:
    c = _c()
    hint = c.green("Y") + "/n" if default_yes else "y/" + c.red("N")
    val = input(ui_safe(f"  {c.teal('>')} {prompt} ({hint}): ")).strip().lower()
    if not val:
        return default_yes
    return val.startswith("y")


def _is_float(s: str) -> bool:
    try:
        float(s)
        return True
    except ValueError:
        return False


def run_wizard(default_payload_file: str) -> argparse.Namespace:
    c = _c()
    env_proxies = sorted(
        k for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")
        if os.environ.get(k)
    )
    if env_proxies:
        print()
        print(rounded_box(
            "ENVIRONMENT PROXY WARNING",
            [
                f"Detected active proxy env vars: {', '.join(env_proxies)}",
                "HTTP probing & Chrome inherit HTTP(S)_PROXY (ALL_PROXY auto-isolated for Chrome).",
            ],
            color_border="38;5;221",
        ))
    print()
    print(rounded_box(
        "STEP 1 :: TARGET & AUTHORIZED SCOPE",
        [
            "Enter a single target URL (or leave blank to exit).",
            "Optional --allow-scope keeps requests strictly inside written scope.",
        ],
        color_border="38;5;81",
    ))
    url = _ask("Target URL (e.g. https://target.example/search?q=1)")
    while not url:
        print(c.red("    A target URL is required."))
        url = _ask("Target URL")
    allow_scope = _ask("Allow scope rule (blank = none, e.g. *.target.example)", "")

    print()
    print(rounded_box(
        "STEP 2 :: SCAN SPEED & SAFETY BUDGETS",
        [
            "Press Enter to accept highlighted defaults.",
            "Set --rate-limit > 0 to pace requests globally across workers.",
        ],
        color_border="38;5;141",
    ))
    threads = _ask("Concurrent browser workers", "5")
    timeout = _ask("Dialog wait timeout (seconds)", "2.0")
    rate_limit = _ask("Global rate limit req/s (0 = unlimited)", "0")
    full_coverage = _ask_yn("Use full original payload coverage (slower, most thorough)?", default_yes=False)
    dry_run = _ask_yn("Dry-run plan only (0 HTTP/browser requests)?", default_yes=False)
    no_browser = _ask_yn("Passive / probe only (skip launching Chrome)?", default_yes=False)
    audit_headers = _ask_yn("Audit HTTP security headers, CSP & cookie flags?", default_yes=True)
    audit_js = _ask_yn("Run passive JS DOM-sink & postMessage audit?", default_yes=True)
    discover = _ask_yn("Discover same-origin links/forms/scripts?", default_yes=False)
    crawl = _ask_yn("Crawl full website (same-origin BFS + JS routes + sitemaps)?", default_yes=False)
    crawl_depth = -1
    max_pages = 0
    max_discovered = 0
    crawl_threads = 4
    no_js_mine = False
    crawl_only = False
    dedup_params = False
    discover_meta = False
    only_params = False
    if crawl:
        cd_raw = _ask("  Crawl depth (-1 = unlimited, 0 = seed only)", "-1")
        try:
            crawl_depth = int(cd_raw)
        except ValueError:
            crawl_depth = -1
        mp_raw = _ask("  Max pages to crawl (0 = unlimited)", "0")
        max_pages = int(mp_raw) if mp_raw.isdigit() else 0
        md_raw = _ask("  Max discovered endpoints (0 = unlimited)", "0")
        max_discovered = int(md_raw) if md_raw.isdigit() else 0
        ct_raw = _ask("  Crawl worker threads", "4")
        crawl_threads = max(1, min(16, int(ct_raw))) if ct_raw.isdigit() else 4
        discover_meta = _ask_yn("  Include /robots.txt, /sitemap.xml & sitemap index?", default_yes=True)
        mine_js_in = _ask_yn("  Mine inline & external JS files for hidden routes?", default_yes=True)
        no_js_mine = not mine_js_in
        dedup_params = _ask_yn("  Deduplicate duplicate parameter shapes?", default_yes=True)
        crawl_only = _ask_yn("  Crawl only (list discovered URLs, skip scan)?", default_yes=False)
        if not crawl_only:
            include_all = _ask_yn("  Include ALL routes (bare pages too, not just ?params)?", default_yes=True)
            only_params = not include_all
    probe_encoding = _ask_yn("Run benign single-char encoding matrix on reflected params?", default_yes=False)

    print()
    print(rounded_box(
        "STEP 3 :: AUTHENTICATION & PROXY",
        ["Optional session cookies and upstream Burp/ZAP proxy routing."],
        color_border="38;5;81",
    ))
    auth = _ask_yn("Does this target need cookie authentication?", default_yes=False)
    cookie = _ask("Cookie string (e.g. session=abc; role=user)") if auth else None
    proxy = _ask("Upstream proxy (blank = none, e.g. http://127.0.0.1:8080)", "") or None

    print()
    print(rounded_box(
        "STEP 4 :: STOP CONDITIONS",
        ["Limit impact and runtime once confirmed findings are recorded."],
        color_border="38;5;141",
    ))
    max_confirmed_raw = _ask("Stop after N confirmed XSS findings (0 = run to completion)", "5")
    try:
        max_confirmed = int(max_confirmed_raw)
        if max_confirmed <= 0:
            max_confirmed = None
    except ValueError:
        max_confirmed = 5
    stop_target = _ask_yn("Stop remaining payloads per confirmed URL?", default_yes=True)

    print()
    print(rounded_box(
        "STEP 5 :: BLIND / OOB COLLECTOR",
        ["Optional external collector URL (Interactsh / Collaborator / self-hosted)."],
        color_border="38;5;81",
    ))
    blind = _ask_yn("Also send blind/stored XSS probes to a collector?", default_yes=False)
    blind_url = _ask("Collector URL") if blind else None

    print()
    print(rounded_box(
        "STEP 6 :: REPORTS & TELEGRAM DELIVERY",
        ["HTML report auto-saves into ./reports/ (zero-CDN SVG + safe links)."],
        color_border="38;5;43",
    ))
    sarif = _ask_yn("Also save redacted SARIF 2.1.0 report (out.sarif)?", default_yes=False)
    saved_token, saved_chat = cfgmod.get_telegram_creds()
    telegram_token, telegram_chat = None, None
    if saved_token and saved_chat:
        masked_chat = saved_chat[:3] + "***" if len(saved_chat) > 3 else "***"
        if _ask_yn(f"Send summary to saved Telegram chat ({masked_chat})?", default_yes=True):
            telegram_token, telegram_chat = saved_token, saved_chat
    else:
        if _ask_yn("Configure Telegram delivery? (saved locally at 0600)", default_yes=False):
            t_in = cfgmod.sanitize_telegram_token(_ask("Telegram bot token (from @BotFather)"))
            c_in = cfgmod.sanitize_telegram_chat_id(_ask("Telegram chat ID"))
            if t_in and c_in and cfgmod.is_valid_telegram_token(t_in):
                telegram_token, telegram_chat = t_in, c_in
                cfgmod.save_telegram_creds(t_in, c_in)
                print(c.dim(f"    Saved to {cfgmod.config_path_display()}."))
            elif t_in:
                print(c.amber("    Invalid Telegram token format; skipping Telegram."))

    return argparse.Namespace(
        url=url,
        file=None,
        request=None,
        request_scheme="https",
        from_har=None,
        from_openapi=None,
        openapi_base_url="",
        payload=default_payload_file,
        threads=int(threads) if threads.isdigit() else 5,
        browsers=0,
        timeout=float(timeout) if _is_float(timeout) else 2.0,
        wait=0.0,
        no_browser=no_browser,
        show_browser=False,
        only_params=only_params,
        no_query=False,
        no_fragment=False,
        no_ext=False,
        params="",
        max_payloads_per_point=0,
        all_payloads=False,
        no_context_filter=full_coverage,
        no_sink_probe=False,
        skip_unreflected=False,
        audit_headers=audit_headers,
        discover=discover,
        discover_meta=discover_meta,
        crawl=crawl,
        crawl_depth=crawl_depth,
        max_pages=max_pages,
        crawl_threads=crawl_threads,
        no_js_mine=no_js_mine,
        crawl_only=crawl_only,
        max_discovered=max_discovered,
        dedup_params=dedup_params,
        audit_js=audit_js,
        probe_encoding=probe_encoding,
        cookie=cookie,
        header=[],
        fixed_ua=None,
        insecure=False,
        proxy=proxy,
        blind_url=blind_url,
        blind_only=False,
        output=None,
        report_style="hacker",
        sarif_report="out.sarif" if sarif else None,
        junit_report=None,
        jsonl_report=None,
        md_report=None,
        compare=None,
        plain=False,
        no_color=False,
        verbose=False,
        no_banner=False,
        json=False,
        dry_run=dry_run,
        doctor=False,
        self_test=False,
        tui=False,
        allow_scope=[allow_scope] if allow_scope else [],
        deny_scope=[],
        scope_file=None,
        rate_limit=float(rate_limit) if _is_float(rate_limit) else 0.0,
        delay=0.0,
        jitter=0.0,
        max_requests=0,
        max_duration=0.0,
        max_errors=0,
        circuit_breaker=0,
        circuit_cooldown=30.0,
        checkpoint=None,
        resume=False,
        audit_log=None,
        verify_audit=None,
        webhook_url=None,
        discord_webhook=None,
        webhook_kind="slack",
        profile=None,
        save_profile=None,
        telegram_token=telegram_token,
        telegram_chat_id=telegram_chat,
        setup_telegram=False,
        no_telegram=False,
        setup_discord=False,
        no_discord=False,
        max_confirmed=max_confirmed,
        keep_going=False,
        stop_on_first_confirmed=False,
        stop_target_on_confirm=stop_target,
        forget_telegram=False,
        wizard=False,
    )
