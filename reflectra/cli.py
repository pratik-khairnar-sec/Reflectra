"""
Reflectra v8.1.0 CLI Entrypoint
===============================
Context-Aware XSS Scanner with ScopeGuard, safety budgets, checkpoint/resume,
tamper-evident audit logs, passive security-header/JS/discovery/encoding
analyzers, redacted SARIF/JUnit/JSONL/Markdown exporters, and Obsidian Pro UI.

Author: Pratik Sanjay Khairnar (@pratikkhairnarsec)
GitHub: https://github.com/pratik-khairnar-sec/Reflectra
License: MIT
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys

from reflectra import config as cfgmod
from reflectra import naming, telegram_notify
from reflectra.audit_headers import audit_response_headers
from reflectra.banner import print_banner, print_finding_live, print_results_table, print_summary_block
from reflectra.blind import build_blind_payloads
from reflectra.browser import BrowserConfirmationEngine
from reflectra.discovery import crawl_site, dedup_endpoints_by_signature, discover_meta_endpoints, extract_page_artifacts
from reflectra.encoding_probe import probe_encoding_matrix
from reflectra.engine import brute_force_probe_results
from reflectra.js_audit import audit_html_for_js_leads, audit_js_source
from reflectra.enterprise import (
    AuditLogger,
    CheckpointStore,
    CircuitBreaker,
    JsonlStreamWriter,
    LiveTUI,
    RateLimiter,
    SafetyBudget,
    ScopeGuard,
    compare_reports,
    export_junit_xml,
    export_markdown,
    export_sarif,
    import_from_har,
    import_from_openapi,
    load_targets_from_stdin,
    parse_raw_http_request,
    run_doctor,
    run_self_test,
    scan_signature,
    send_webhook_notification,
    verify_audit_log,
)
from reflectra.hacker_report import write_hacker_report
from reflectra.models import FindingKind
from reflectra.planner import plan_tasks
from reflectra.probe import _extract_raw_set_cookies, build_session, probe_target
from reflectra.report import write_report
from reflectra.urltools import injection_points, is_static_asset_url
from reflectra.version import VERSION
from reflectra.wizard import run_wizard


def find_default_payload_file() -> str:
    """Find default xss.txt payload file across package, repo root, cwd, or shared prefix."""
    pkg_payload = os.path.join(os.path.dirname(os.path.abspath(__file__)), "payloads", "xss.txt")
    if os.path.isfile(pkg_payload):
        return pkg_payload
    repo_payload = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "payloads", "xss.txt")
    if os.path.isfile(repo_payload):
        return repo_payload
    shared_payload = os.path.join(sys.prefix, "share", "reflectra", "payloads", "xss.txt")
    if os.path.isfile(shared_payload):
        return shared_payload
    cwd_payload = os.path.join(os.getcwd(), "payloads", "xss.txt")
    if os.path.isfile(cwd_payload):
        return cwd_payload
    return repo_payload


DEFAULT_PAYLOAD_FILE = find_default_payload_file()


def setup_logging(verbose: bool, use_stderr: bool = False) -> logging.Logger:
    logger = logging.getLogger("reflectra")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.propagate = False
    logger.handlers.clear()
    handler = logging.StreamHandler(sys.stderr if use_stderr else sys.stdout)
    fmt = "%(asctime)s [%(levelname)s] %(message)s" if verbose else "%(message)s"
    handler.setFormatter(logging.Formatter(fmt, datefmt="%H:%M:%S"))
    logger.addHandler(handler)
    logging.getLogger("WDM").setLevel(logging.ERROR if not verbose else logging.INFO)
    logging.getLogger("selenium").setLevel(logging.ERROR if not verbose else logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.ERROR if not verbose else logging.WARNING)
    return logger


def load_payloads(path: str, logger: logging.Logger) -> list[str]:
    if os.path.isfile(path):
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            payloads = [
                line.rstrip("\n\r")
                for line in fh
                if line.strip() and not line.lstrip().startswith("#")
            ]
        if not payloads:
            logger.error(f"[!] Payload file '{path}' is empty.")
            sys.exit(1)
        return payloads
    return [path]


def load_targets(args: argparse.Namespace, logger: logging.Logger) -> tuple[list[str], list[str], str | None]:
    """Collect targets from -u, -f (or '-' stdin), -r, --from-har, --from-openapi."""
    targets: list[str] = []
    extra_headers = list(args.header or [])
    cookie = args.cookie

    if args.url:
        targets.append(args.url.strip())
    if args.file:
        if args.file == "-":
            targets.extend(load_targets_from_stdin())
        else:
            if not os.path.isfile(args.file):
                logger.error(f"[!] URL file not found: {args.file}")
                sys.exit(1)
            with open(args.file, "r", encoding="utf-8", errors="ignore") as fh:
                targets.extend(line.strip() for line in fh if line.strip() and not line.lstrip().startswith("#"))
    if getattr(args, "request", None):
        req = parse_raw_http_request(args.request, scheme=getattr(args, "request_scheme", "https"))
        targets.append(req["url"])
        extra_headers.extend(req["headers"])
        if not cookie and req["cookie"]:
            cookie = req["cookie"]
    if getattr(args, "from_har", None):
        targets.extend(import_from_har(args.from_har))
    if getattr(args, "from_openapi", None):
        targets.extend(import_from_openapi(args.from_openapi, getattr(args, "openapi_base_url", "")))

    seen: set[str] = set()
    deduped: list[str] = []
    for t in targets:
        if t and t not in seen:
            seen.add(t)
            deduped.append(t)
    if not deduped:
        logger.error("[!] No targets provided. Use -u, -f, -f -, -r, --from-har, or --from-openapi.")
        sys.exit(1)
    return deduped, extra_headers, cookie


def parse_cookie_string(cookie_str: str) -> dict:
    cookies = {}
    for pair in (cookie_str or "").split(";"):
        pair = pair.strip()
        if pair and "=" in pair:
            k, v = pair.split("=", 1)
            cookies[k.strip()] = v.strip()
    return cookies


def mask_secret(value: str) -> str:
    if not value:
        return "(none)"
    return f"<set, {len(value)} chars>"


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="reflectra",
        description=f"Reflectra v{VERSION} - context-aware XSS scanner with passive analyzers & enterprise governance",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    tgt = p.add_argument_group("target selection & importers")
    tgt.add_argument("-u", "--url", help="Single target URL to scan")
    tgt.add_argument("-f", "--file", "-l", "--list", dest="file", help="File containing one target URL per line (use '-' for stdin)")
    tgt.add_argument("-r", "--request", help="Import raw HTTP request file (Burp Suite / OWASP ZAP format)")
    tgt.add_argument("--request-scheme", choices=["http", "https"], default="https", help="Scheme for relative -r paths")
    tgt.add_argument("--from-har", help="Import HTTP/HTTPS target URLs from a .har capture")
    tgt.add_argument("--from-openapi", help="Import endpoints from an OpenAPI 3.x / Swagger 2.0 JSON spec (YAML needs PyYAML)")
    tgt.add_argument("--openapi-base-url", default="", help="Override server base URL for --from-openapi")

    ana = p.add_argument_group("passive & benign v8.1.0 analyzers (opt-in)")
    ana.add_argument("--audit-headers", action="store_true", help="Passive CSP, nosniff, XFO, HSTS, Referrer-Policy & Set-Cookie flag audit")
    ana.add_argument("--discover", action="store_true", help="Passively extract same-origin links/forms/scripts within ScopeGuard")
    ana.add_argument("--discover-meta", action="store_true", help="Passively inspect same-origin /robots.txt and /sitemap.xml")
    ana.add_argument("--crawl", action="store_true", help="Advanced GET-only same-origin BFS crawl (HTML + JS routes + sitemaps + POST inventory) within ScopeGuard")
    ana.add_argument("--crawl-depth", type=int, default=-1, help="Max BFS link depth for --crawl (-1 = unlimited, 0 = seed only)")
    ana.add_argument("--max-pages", type=int, default=0, help="Max HTML pages fetched during --crawl (0 = unlimited)")
    ana.add_argument("--crawl-threads", type=int, default=4, help="Concurrent HTTP worker threads for --crawl (1..16)")
    ana.add_argument("--no-js-mine", action="store_true", help="Disable mining inline/external JS files for routes during --crawl")
    ana.add_argument("--crawl-only", action="store_true", help="Run --crawl and report discovered endpoints without probing/browser confirmation")
    ana.add_argument("--max-discovered", type=int, default=0, help="Cap discovered URLs/scripts per target (0 = unlimited)")
    ana.add_argument("--dedup-params", action="store_true", help="Deduplicate URLs sharing the same path and sorted query-param shape")
    ana.add_argument("--audit-js", "--dom", "--postmessage", dest="audit_js", action="store_true",
                     help="Passive static JS/HTML audit (DOM sinks, raw-HTML directives, postMessage .origin)")
    ana.add_argument("--probe-encoding", action="store_true",
                     help="Benign single-char (<,>,\",',/,\\) output-encoding matrix on reflected params")

    scan = p.add_argument_group("scan options & point filters")
    scan.add_argument("-p", "--payload", default=DEFAULT_PAYLOAD_FILE,
                      help="Payload file path, or a single literal payload string")
    scan.add_argument("-t", "--threads", type=int, default=5, help="Concurrent browser worker threads")
    scan.add_argument("-b", "--browsers", type=int, default=0, help="Cap Chrome WebDriver pool size separately from -t (0=match threads)")
    scan.add_argument("--timeout", type=float, default=2.0, help="Seconds to wait for a JS dialog")
    scan.add_argument("--wait", type=float, default=0.0, help="Extra settle wait (seconds) after page load before checking DOM/dialog")
    scan.add_argument("--no-browser", action="store_true", help="Run HTTP probe & passive/benign analyzers only (skip Chrome)")
    scan.add_argument("--show-browser", action="store_true", help="Show visible Chrome window instead of headless mode")
    scan.add_argument("--only-params", action="store_true", help="Only test URLs with existing query/fragment params (skip synthetic ?test=)")
    scan.add_argument("--no-query", action="store_true", help="Skip query-string injection points")
    scan.add_argument("--no-fragment", action="store_true", help="Skip URL fragment injection points")
    scan.add_argument("--no-ext", action="store_true", help="Skip static asset extensions (.png, .css, .js, .pdf, etc.)")
    scan.add_argument("--params", default="", help="Comma-separated known query param names to include on target URLs")
    scan.add_argument("--max-payloads-per-point", type=int, default=0,
                      help="Cap payloads tried per reflected injection point (0 = no cap)")
    scan.add_argument("--max-fallback-payloads", type=int, default=0,
                      help="Explicit opt-in cap for ambiguous/probe-failed fallback points (0 = full coverage)")
    scan.add_argument("--all-payloads", action="store_true", help="Explicitly disable any profile payload cap")
    scan.add_argument("--no-context-filter", "--no-filter", dest="no_context_filter", action="store_true",
                      help="Skip phase-1 reflection probing; run full payload list against every point")
    scan.add_argument("--no-sink-probe", action="store_true", help="Disable DOM-sink static analysis on non-firing payloads")
    scan.add_argument("--skip-unreflected", action="store_true",
                      help="Skip sampling unreflected params (faster, may miss pure DOM XSS)")
    scan.add_argument("--max-confirmed", type=int, default=None,
                      help="Stop scanning after N CONFIRMED XSS findings")
    scan.add_argument("--keep-going", action="store_true", help="Explicitly override any profile --max-confirmed stop cap")
    scan.add_argument("--stop-on-first-confirmed", action="store_true",
                      help="Shorthand for --max-confirmed 1")
    scan.add_argument("--stop-target-on-confirm", action="store_true",
                      help="Skip remaining payloads for a confirmed URL while continuing other targets")

    safe = p.add_argument_group("scope, pacing & safety budgets")
    safe.add_argument("--allow-scope", "--scope", dest="allow_scope", action="append", default=[],
                      help="Allow host/wildcard/CIDR rule (repeatable)")
    safe.add_argument("--deny-scope", action="append", default=[], help="Deny rule taking precedence over allow (repeatable)")
    safe.add_argument("--scope-file", help="Scope rules file (prefix deny lines with '!')")
    safe.add_argument("--rate-limit", "--rps", dest="rate_limit", type=float, default=0.0,
                      help="Global max requests/second across workers (0=unlimited)")
    safe.add_argument("--delay", type=float, default=0.0, help="Fixed sleep seconds before each request")
    safe.add_argument("--jitter", type=float, default=0.0, help="Random jitter [0, JITTER] added to --delay")
    safe.add_argument("--max-requests", type=int, default=0, help="Global hard cap on HTTP/browser requests (0=unlimited)")
    safe.add_argument("--max-duration", type=float, default=0.0, help="Global hard cap on wall seconds (0=unlimited)")
    safe.add_argument("--max-errors", type=int, default=0, help="Global hard cap on errors (0=unlimited)")
    safe.add_argument("--circuit-breaker", type=int, default=0, help="Trip host after N consecutive errors/429/5xx (0=off)")
    safe.add_argument("--circuit-cooldown", type=float, default=30.0, help="Circuit breaker cooldown seconds")

    res = p.add_argument_group("checkpoint, profiles & audit")
    res.add_argument("--checkpoint", "--state", dest="checkpoint", help="Path to atomic JSON checkpoint file")
    res.add_argument("--resume", action="store_true", help="Resume from --checkpoint (verifies SHA-256 scan signature)")
    res.add_argument("--audit-log", help="Append SHA-256 hash-chained redacted audit JSONL entries")
    res.add_argument("--verify-audit", help="Verify hash-chain integrity of an audit JSONL file and exit")
    res.add_argument("--profile", help="Load credential-free defaults from ~/.reflectra/profiles/<name>.json")
    res.add_argument("--save-profile", help="Save safe tuning defaults (never cookies/tokens) to profile name")

    auth = p.add_argument_group("authentication & proxy")
    auth.add_argument("-c", "--cookie", dest="cookie", help="Cookie header string, e.g. \"session=abc; role=user\"")
    auth.add_argument("-H", "--header", dest="header", action="append", default=[], help="Extra header 'Name: value', repeatable")
    auth.add_argument("--fixed-ua", nargs="?", const="auto", default=None,
                      help="Use a fixed User-Agent (bare = Reflectra honest UA, or pass custom string)")
    auth.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification")
    auth.add_argument("--proxy", help="Route HTTP & browser requests through proxy, e.g. http://127.0.0.1:8080")

    blind = p.add_argument_group("blind / stored XSS")
    blind.add_argument("--blind-url", help="External out-of-band collector URL")
    blind.add_argument("--blind-only", action="store_true", help="Only run blind injection, skip live browser confirmation")

    out = p.add_argument_group("output & exporters")
    out.add_argument("-o", "--output", help="Primary report path (.json, .html, or .txt); auto-named in ./reports/ if omitted")
    out.add_argument("--report-style", choices=["default", "hacker"], default="hacker", help="HTML visual theme")
    out.add_argument("--sarif-report", help="Export redacted SARIF 2.1.0 report (CWE-79)")
    out.add_argument("--junit-report", help="Export JUnit XML report for CI/CD")
    out.add_argument("--jsonl-report", help="Stream redacted JSONL findings line-by-line")
    out.add_argument("--md-report", help="Export redacted, triager-ready Markdown summary")
    out.add_argument("--compare", help="Compare confirmed findings against a previous JSON report")
    out.add_argument("--plain", action="store_true", help="Disable ANSI colors / ASCII banner")
    out.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    out.add_argument("--tui", action="store_true", help="Show live pure-stdlib ANSI RPS/counter bar on stderr")
    out.add_argument("-v", "--verbose", action="store_true")
    out.add_argument("--no-banner", action="store_true")
    out.add_argument("--version", action="version", version=f"Reflectra {VERSION}")

    diag = p.add_argument_group("diagnostics & planning")
    diag.add_argument("--dry-run", action="store_true", help="Print resolved scope, targets & task estimate (0 requests)")
    diag.add_argument("--doctor", action="store_true", help="Check runtime deps, Chrome binary, payloads, profiles & Telegram format")
    diag.add_argument("--self-test", action="store_true", help="Run offline loopback verification on ephemeral 127.0.0.1:0")
    diag.add_argument("--json", action="store_true", help="Emit machine-readable JSON for --doctor, --self-test, or --dry-run")

    tg = p.add_argument_group("notifications")
    tg.add_argument("--telegram-token", help="Telegram bot token (saved locally at 0600)")
    tg.add_argument("--telegram-chat-id", help="Telegram chat/channel ID")
    tg.add_argument("--setup-telegram", action="store_true", help="Interactively save Telegram bot credentials (0600) and exit")
    tg.add_argument("--no-telegram", action="store_true", help="Disable saved Telegram notification delivery for this run")
    tg.add_argument("--forget-telegram", action="store_true", help="Delete saved Telegram credentials and exit")
    tg.add_argument("--webhook-url", help="Slack/Discord/Teams webhook URL (no cookies/headers sent)")
    tg.add_argument("--discord-webhook", help="Discord webhook URL (shorthand for --webhook-url + --webhook-kind discord)")
    tg.add_argument("--setup-discord", action="store_true", help="Interactively save Discord webhook URL (0600) and exit")
    tg.add_argument("--no-discord", action="store_true", help="Disable Discord/webhook notification delivery for this run")
    tg.add_argument("--webhook-kind", choices=["slack", "discord", "teams"], default="slack", help="Webhook payload format")

    wiz = p.add_argument_group("interactive mode")
    wiz.add_argument("--wizard", action="store_true", help="Launch interactive rounded-box setup wizard")
    return p


def _apply_profile(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    if not getattr(args, "profile", None):
        return
    data = cfgmod.load_profile(args.profile)
    defaults = parser.parse_args([])
    for k, v in data.items():
        if hasattr(args, k) and getattr(args, k) == getattr(defaults, k):
            setattr(args, k, v)


def deliver_results(engine, plan_stats, args, logger, target_label: str, audit_logger=None) -> None:
    if not getattr(args, "json", False):
        print_results_table(engine)
        print_summary_block(engine, plan_stats)

    report_path = args.output
    auto_named = False
    if not report_path:
        report_path = naming.auto_report_path(target_label, ext=".html")
        auto_named = True

    ext = os.path.splitext(report_path)[1].lower()
    if ext in (".html", ".htm") and args.report_style == "hacker":
        write_hacker_report(engine, plan_stats, report_path, target_label)
        logger.info(f"[i] Report saved to {report_path}" + (" (auto-named)" if auto_named else ""))
    else:
        write_report(engine, report_path, logger, plan_stats)

    if getattr(args, "sarif_report", None):
        export_sarif(engine.findings, args.sarif_report)
        logger.info(f"[i] SARIF 2.1.0 saved to {args.sarif_report}")
    if getattr(args, "junit_report", None):
        export_junit_xml(engine.findings, args.junit_report)
        logger.info(f"[i] JUnit XML saved to {args.junit_report}")
    if getattr(args, "md_report", None):
        export_markdown(engine.findings, args.md_report, target_label)
        logger.info(f"[i] Markdown report saved to {args.md_report}")
    if getattr(args, "compare", None):
        diff = compare_reports(args.compare, engine.findings)
        logger.info(f"[i] Regression diff: NEW={len(diff['new'])} FIXED={len(diff['fixed'])} PERSISTENT={len(diff['persistent'])}")

    confirmed = sum(1 for f in engine.findings if f.kind == FindingKind.CONFIRMED_XSS)
    leads = sum(1 for f in engine.findings if f.kind == FindingKind.SINK_REACHABLE_LEAD)
    errors = max(sum(1 for f in engine.findings if f.kind == FindingKind.ERROR), engine.stats.total_errors)

    if audit_logger is not None:
        audit_logger.record("scan_complete", {
            "confirmed": confirmed, "sink_leads": leads, "errors": errors, "requests": engine.stats.total_requests,
        })

    if not getattr(args, "no_discord", False):
        webhook_url = getattr(args, "discord_webhook", None) or getattr(args, "webhook_url", None) or cfgmod.get_discord_webhook()
        webhook_kind = (
            "discord"
            if (getattr(args, "discord_webhook", None) or (not getattr(args, "webhook_url", None) and webhook_url))
            else getattr(args, "webhook_kind", "slack")
        )
        if webhook_url:
            ok_wh = send_webhook_notification(
                webhook_url, webhook_kind,
                confirmed, leads, errors, target_label,
            )
            logger.info(f"[i] Webhook ({webhook_kind}): {'delivered' if ok_wh else 'failed'}")

    if getattr(args, "no_telegram", False):
        return

    telegram_token = cfgmod.sanitize_telegram_token(args.telegram_token) if args.telegram_token else None
    telegram_chat = cfgmod.sanitize_telegram_chat_id(args.telegram_chat_id) if args.telegram_chat_id else None
    if not (telegram_token and telegram_chat):
        saved_token, saved_chat = cfgmod.get_telegram_creds()
        if saved_token and saved_chat:
            telegram_token, telegram_chat = saved_token, saved_chat

    if telegram_token and telegram_chat:
        logger.info(f"[i] Telegram delivery: token={mask_secret(telegram_token)} chat_id={mask_secret(telegram_chat)}")
        ok = telegram_notify.notify(
            telegram_token, telegram_chat, engine, plan_stats, logger,
            report_path=report_path, target_label=target_label,
        )
        if ok:
            logger.info("[i] Telegram: summary delivered.")
            if args.telegram_token and args.telegram_chat_id and cfgmod.is_valid_telegram_token(telegram_token):
                cfgmod.save_telegram_creds(telegram_token, telegram_chat)
        else:
            logger.warning("[!] Telegram: delivery failed -- check token/chat_id and network access.")


def main(argv: list[str] | None = None) -> int:
    raw_args = list(sys.argv[1:]) if argv is None else list(argv)

    if "--forget-telegram" in raw_args:
        cfgmod.clear_telegram_creds()
        print(f"Saved Telegram credentials removed from {cfgmod.config_path_display()}.")
        return 0

    parser = build_arg_parser()
    if not raw_args or "--wizard" in raw_args:
        print_banner(VERSION)
        args = run_wizard(DEFAULT_PAYLOAD_FILE)
    else:
        args = parser.parse_args(raw_args)

    if getattr(args, "setup_telegram", False):
        t_in = cfgmod.sanitize_telegram_token(input("Telegram bot token (from @BotFather): ").strip())
        c_in = cfgmod.sanitize_telegram_chat_id(input("Telegram chat ID: ").strip())
        if t_in and c_in and cfgmod.is_valid_telegram_token(t_in):
            cfgmod.save_telegram_creds(t_in, c_in)
            print(f"Saved Telegram credentials to {cfgmod.config_path_display()}.")
            return 0
        print("Invalid Telegram token format or empty chat ID.")
        return 1

    if getattr(args, "setup_discord", False):
        wh_in = input("Discord webhook URL: ").strip()
        if wh_in.startswith(("https://", "http://")):
            cfgmod.save_discord_webhook(wh_in)
            print(f"Saved Discord webhook to {cfgmod.config_path_display()}.")
            return 0
        print("Invalid webhook URL (must start with http:// or https://).")
        return 1

    if getattr(args, "plain", False) or getattr(args, "no_color", False):
        os.environ["NO_COLOR"] = "1"

    _apply_profile(args, parser)
    use_json = bool(getattr(args, "json", False))
    logger = setup_logging(args.verbose, use_stderr=use_json)

    # Diagnostic / verification standalone modes (no targets or Selenium required)
    if getattr(args, "verify_audit", None):
        ok, count, msg = verify_audit_log(args.verify_audit)
        if use_json:
            print(json.dumps({"ok": ok, "entries": count, "detail": msg}, indent=2))
        else:
            print(f"Audit log verification: {'OK' if ok else 'FAILED'} ({count} entries) — {msg}")
        return 0 if ok else 1

    if getattr(args, "doctor", False):
        report = run_doctor(args.payload)
        if use_json:
            print(json.dumps(report, indent=2))
        else:
            print(f"Reflectra v{VERSION} Doctor — ok={report['ok']} python={report['python']} browser_ready={report['browser_ready']}")
            print(f"  modules : {report['modules']}")
            print(f"  chrome  : {report['chrome_binary'] or 'not found'}")
            print(f"  payloads: {report['payload_count']} ({report['payload_file']})")
            print(f"  profiles: {report['profiles']}")
            print(f"  telegram: {report['telegram_status']}")
            if report.get("env_proxies_set"):
                print(f"  WARNING : proxy env vars active: {report['env_proxies_set']} (may route/break Chrome or HTTP)")
        return 0 if report["ok"] else 1

    if getattr(args, "self_test", False):
        res = run_self_test()
        if use_json:
            print(json.dumps(res, indent=2))
        else:
            print(f"Reflectra v{VERSION} Self-Test — ok={res['ok']} (127.0.0.1:{res['loopback_port']})")
            for k, v in res["checks"].items():
                print(f"  [{'PASS' if v else 'FAIL'}] {k}")
        return 0 if res["ok"] else 1

    has_target_src = any([
        args.url, args.file, getattr(args, "request", None),
        getattr(args, "from_har", None), getattr(args, "from_openapi", None),
    ])
    if not has_target_src:
        parser.error("You must specify a target with -u, -f, -f -, -r, --from-har, or --from-openapi (or run with no args for wizard).")

    if not args.no_banner and raw_args and not use_json:
        print_banner(VERSION)

    if getattr(args, "save_profile", None):
        prof_path = cfgmod.save_profile(args.save_profile, vars(args))
        logger.info(f"[i] Saved credential-free profile to {prof_path}")

    targets, extra_headers, eff_cookie = load_targets(args, logger)
    payloads = load_payloads(args.payload, logger)

    scope_guard = ScopeGuard(
        allow_rules=getattr(args, "allow_scope", None),
        deny_rules=getattr(args, "deny_scope", None),
        scope_file=getattr(args, "scope_file", None),
    )
    allowed_targets, blocked_targets = scope_guard.filter_targets(targets)
    if blocked_targets:
        for bt, reason in blocked_targets:
            logger.warning(f"[scope] SKIPPED {bt} ({reason})")

    if getattr(args, "no_ext", False):
        before = len(allowed_targets)
        allowed_targets = [u for u in allowed_targets if not is_static_asset_url(u)]
        dropped_ext = before - len(allowed_targets)
        if dropped_ext:
            logger.info(f"[i] --no-ext skipped {dropped_ext} static asset URL(s)")

    if getattr(args, "dedup_params", False):
        allowed_targets, dropped_dup = dedup_endpoints_by_signature(allowed_targets)
        if dropped_dup:
            logger.info(f"[i] --dedup-params collapsed {dropped_dup} duplicate parameter-shape URL(s)")

    custom_params = [x.strip() for x in (getattr(args, "params", "") or "").split(",") if x.strip()]
    point_kwargs = {
        "only_params": bool(getattr(args, "only_params", False)),
        "skip_query": bool(getattr(args, "no_query", False)),
        "skip_fragment": bool(getattr(args, "no_fragment", False)),
        "custom_params": custom_params or None,
    }

    if getattr(args, "dry_run", False):
        total_points = sum(len(injection_points(u, **point_kwargs)) for u in allowed_targets)
        cap = 0 if getattr(args, "all_payloads", False) else (args.max_payloads_per_point or len(payloads))
        cap = cap or len(payloads)
        plan = {
            "version": VERSION,
            "dry_run": True,
            "targets_input": len(targets),
            "targets_allowed": len(allowed_targets),
            "targets_blocked": len(blocked_targets),
            "blocked": [{"target": t, "reason": r} for t, r in blocked_targets],
            "injection_points": total_points,
            "payloads_loaded": len(payloads),
            "max_requests_estimate": total_points * (min(len(payloads), cap) + (0 if args.no_context_filter else 1)),
            "scope_active": scope_guard.active,
            "no_browser": bool(getattr(args, "no_browser", False)),
            "crawl": bool(getattr(args, "crawl", False) or getattr(args, "crawl_only", False)),
            "crawl_depth": int(getattr(args, "crawl_depth", -1)),
            "max_pages": max(0, int(getattr(args, "max_pages", 0) or 0)),
            "max_discovered": max(0, int(getattr(args, "max_discovered", 0) or 0)),
        }
        if use_json:
            print(json.dumps(plan, indent=2))
        else:
            print(f"[DRY-RUN] allowed={plan['targets_allowed']} blocked={plan['targets_blocked']} points={plan['injection_points']} est_max_reqs={plan['max_requests_estimate']}")
        return 0

    if not allowed_targets:
        logger.error("[!] All targets were blocked by scope rules or filters. Exiting with zero requests sent.")
        return 1

    targets = allowed_targets
    logger.info(f"[i] Loaded {len(targets)} target(s), {len(payloads)} payload(s)")

    cookies = parse_cookie_string(eff_cookie) if eff_cookie else {}
    rate_limiter = RateLimiter(args.rate_limit, args.delay, args.jitter) if (args.rate_limit > 0 or args.delay > 0 or args.jitter > 0) else None
    safety_budget = SafetyBudget(args.max_requests, args.max_duration, args.max_errors) if (args.max_requests > 0 or args.max_duration > 0 or args.max_errors > 0) else None
    circuit_breaker = CircuitBreaker(args.circuit_breaker, args.circuit_cooldown) if args.circuit_breaker > 0 else None
    audit_logger = AuditLogger(args.audit_log) if getattr(args, "audit_log", None) else None
    jsonl_writer = JsonlStreamWriter(args.jsonl_report) if getattr(args, "jsonl_report", None) else None

    env_proxies = sorted(k for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy") if os.environ.get(k))
    if env_proxies and not getattr(args, "proxy", None) and not use_json:
        logger.warning(f"[!] Environment proxy vars detected: {env_proxies}. Requests/Chrome inherit OS proxy settings (ALL_PROXY auto-normalized/isolated for Chrome).")
    if getattr(args, "proxy", None) and args.proxy.strip().lower().startswith(("socks5h://", "socks4a://")) and not use_json:
        logger.info(f"[i] Chrome proxy scheme will be normalized from '{args.proxy.split('://', 1)[0]}://' to '{args.proxy.split('://', 1)[0][:-1]}://'.")

    fixed_ua_raw = getattr(args, "fixed_ua", None)
    fixed_ua = None if not fixed_ua_raw else (
        f"Reflectra/{VERSION} (+https://github.com/pratik-khairnar-sec/Reflectra; authorized-security-testing)"
        if fixed_ua_raw == "auto" else fixed_ua_raw
    )
    session = build_session(eff_cookie, extra_headers, args.insecure, proxy=args.proxy, fixed_ua=fixed_ua)

    checkpoint_store = None
    if getattr(args, "checkpoint", None):
        sig = scan_signature(targets, payloads, {
            "no_context_filter": bool(args.no_context_filter),
            "skip_unreflected": bool(args.skip_unreflected),
            "max_payloads_per_point": 0 if getattr(args, "all_payloads", False) else args.max_payloads_per_point,
        })
        checkpoint_store = CheckpointStore(args.checkpoint, sig, resume=bool(args.resume))

    if audit_logger is not None:
        audit_logger.record("scan_start", {"targets": len(targets), "payloads": len(payloads), "scope_active": scope_guard.active})

    if args.blind_url:
        all_points = [pt for url in targets for pt in injection_points(url, **point_kwargs)]
        blind_payloads = build_blind_payloads(args.blind_url)
        blind_engine = BrowserConfirmationEngine(
            args.threads, args.timeout, logger,
            cookies=cookies, insecure=args.insecure, proxy=args.proxy,
            rate_limiter=rate_limiter, safety_budget=safety_budget,
            circuit_breaker=circuit_breaker, jsonl_writer=jsonl_writer, audit_logger=audit_logger,
            extra_headers=extra_headers,
        )
        blind_engine.run_blind_injection(all_points, blind_payloads, logger)
        if args.blind_only:
            deliver_results(blind_engine, None, args, logger, target_label=", ".join(targets), audit_logger=audit_logger)
            return 0

    discovered_urls: list[str] = []
    discovered_post_forms: list[str] = []
    crawled_pages_count = 0
    if getattr(args, "crawl", False) or getattr(args, "crawl_only", False):
        max_disc = max(0, int(getattr(args, "max_discovered", 0) or 0))
        crawl_depth = int(getattr(args, "crawl_depth", -1))
        max_pages = max(0, int(getattr(args, "max_pages", 0) or 0))
        crawl_threads = max(1, min(16, int(getattr(args, "crawl_threads", 4) or 4)))
        mine_js = not bool(getattr(args, "no_js_mine", False))
        # Always include robots.txt / sitemap.xml when crawling unless user wants zero meta
        include_meta = True if (getattr(args, "discover_meta", False) or getattr(args, "crawl", False) or getattr(args, "crawl_only", False)) else False
        depth_lbl = "unlimited" if crawl_depth < 0 else str(crawl_depth)
        page_lbl = "unlimited" if max_pages == 0 else str(max_pages)
        url_lbl = "unlimited" if max_disc == 0 else str(max_disc)
        logger.info(
            f"[i] Crawling {len(targets)} seed(s) (same-origin BFS, depth={depth_lbl}, "
            f"max_pages={page_lbl}, max_urls={url_lbl}, threads={crawl_threads}, js_mine={mine_js}, meta={include_meta})"
        )
        crawl_res = crawl_site(
            targets, session, scope_guard=scope_guard,
            max_depth=crawl_depth, max_pages=max_pages, max_urls=max_disc,
            rate_limiter=rate_limiter, safety_budget=safety_budget, circuit_breaker=circuit_breaker,
            include_meta=include_meta, mine_js=mine_js, threads=crawl_threads,
            logger=logger,
        )
        crawled_pages_count = len(crawl_res["pages_visited"])
        discovered_post_forms = list(crawl_res.get("post_forms", []))
        # Include all discovered routes (bare + parameterized) when --only-params is NOT set
        pool_eps = list(crawl_res["urls"])
        if not getattr(args, "only_params", False):
            seen_p = set(pool_eps)
            for rt in crawl_res.get("all_routes", []):
                if rt not in seen_p:
                    seen_p.add(rt)
                    pool_eps.append(rt)
        if getattr(args, "dedup_params", False) and pool_eps:
            pool_eps, dropped_c = dedup_endpoints_by_signature(pool_eps)
            if dropped_c:
                logger.info(f"[i] Crawl dedup collapsed {dropped_c} duplicate parameter-shape URL(s)")
        discovered_urls = pool_eps[:max_disc] if max_disc > 0 else pool_eps
        logger.info(
            f"[i] Crawl visited {crawled_pages_count} page(s), found {len(crawl_res['urls'])} parameterized/form endpoint(s), "
            f"{len(crawl_res.get('all_routes', []))} total route(s), {len(discovered_post_forms)} POST form(s) [inventory only], "
            f"{len(crawl_res.get('scripts', []))} JS file(s)"
        )
        for du in discovered_urls[:30]:
            logger.info(f"    [CRAWLED] {du}")
        if len(discovered_urls) > 30:
            logger.info(f"    ... (+{len(discovered_urls) - 30} more saved in report 'discovered_urls')")
        for pf in discovered_post_forms[:15]:
            logger.info(f"    [POST-FORM] {pf} (not auto-submitted)")

        if getattr(args, "crawl_only", False):
            crawl_engine = BrowserConfirmationEngine(
                1, args.timeout, logger,
                cookies=cookies, insecure=args.insecure, proxy=args.proxy,
                audit_logger=audit_logger, jsonl_writer=jsonl_writer, extra_headers=extra_headers,
            )
            crawl_engine.discovered_urls = discovered_urls
            crawl_engine.discovered_post_forms = discovered_post_forms
            crawl_engine.stats.end_time = crawl_engine.stats.start_time
            deliver_results(crawl_engine, None, args, logger, target_label=", ".join(targets), audit_logger=audit_logger)
            return 0

        if discovered_urls:
            merged = list(targets)
            seen_t = set(merged)
            for du in discovered_urls:
                if du not in seen_t:
                    seen_t.add(du)
                    merged.append(du)
            if getattr(args, "only_params", False):
                merged = [u for u in merged if injection_points(u, **point_kwargs)]
            if getattr(args, "dedup_params", False):
                merged, _ = dedup_endpoints_by_signature(merged)
            targets = merged[: max_disc + len(targets)] if max_disc > 0 else merged
            logger.info(f"[i] Target queue expanded to {len(targets)} endpoint(s) after crawl")

    want_passive = any([
        getattr(args, "audit_headers", False),
        getattr(args, "discover", False),
        getattr(args, "discover_meta", False),
        getattr(args, "audit_js", False),
    ])
    page_snapshots: dict = {} if want_passive else None
    passive_findings = []

    if args.no_context_filter:
        logger.info("[i] --no-context-filter set: skipping probe, using full payload coverage")
        probe_results = brute_force_probe_results(targets, point_kwargs=point_kwargs)
        if want_passive:
            for url in targets:
                try:
                    r = session.get(url, timeout=10, allow_redirects=True)
                    page_snapshots[url] = {
                        "url": r.url or url,
                        "headers": dict(r.headers),
                        "set_cookies": _extract_raw_set_cookies(r),
                        "body": r.text,
                        "has_reflection": False,
                    }
                except Exception as exc:  # noqa: BLE001
                    logger.debug(f"[passive] snapshot failed for {url}: {exc}")
    else:
        probe_results = {}
        for url in targets:
            logger.info(f"[i] Probing {url}")
            probe_results[url] = probe_target(
                url, session, logger,
                rate_limiter=rate_limiter, safety_budget=safety_budget, circuit_breaker=circuit_breaker,
                page_snapshots=page_snapshots, point_kwargs=point_kwargs,
            )

    if want_passive and page_snapshots:
        max_disc = max(0, int(getattr(args, "max_discovered", 0) or 0))
        seen_scripts: set[str] = set()
        extra_discovered: list[str] = []
        for orig_url, snap in list(page_snapshots.items()):
            eff_url = snap["url"]
            if getattr(args, "audit_headers", False):
                passive_findings.extend(audit_response_headers(
                    eff_url, snap["headers"], set_cookies=snap["set_cookies"], has_reflection=snap["has_reflection"],
                ))
            art = {"urls": [], "scripts": [], "unsafe_blank_links": []}
            if getattr(args, "discover", False) or getattr(args, "audit_js", False):
                art = extract_page_artifacts(eff_url, snap["body"], scope_guard=scope_guard, max_urls=max_disc)
            if getattr(args, "discover", False):
                extra_discovered.extend(art["urls"])
            if getattr(args, "discover_meta", False):
                extra_discovered.extend(discover_meta_endpoints(eff_url, session, scope_guard=scope_guard, max_urls=max_disc))
            if getattr(args, "audit_js", False):
                passive_findings.extend(audit_html_for_js_leads(eff_url, snap["body"], unsafe_blank_links=art["unsafe_blank_links"]))
                for s_url in art["scripts"]:
                    if s_url in seen_scripts or (max_disc > 0 and len(seen_scripts) >= max_disc):
                        continue
                    seen_scripts.add(s_url)
                    if circuit_breaker is not None and not circuit_breaker.allow(s_url):
                        continue
                    if safety_budget is not None and not safety_budget.allow_request()[0]:
                        break
                    if rate_limiter is not None and not rate_limiter.wait():
                        break
                    try:
                        sr = session.get(s_url, timeout=8)
                        if sr.status_code == 200 and sr.text:
                            passive_findings.extend(audit_js_source(s_url, sr.text, source_label=s_url.rsplit("/", 1)[-1] or "script.js"))
                    except Exception as exc:  # noqa: BLE001
                        logger.debug(f"[js-audit] failed to fetch {s_url}: {exc}")

        if extra_discovered:
            if getattr(args, "dedup_params", False):
                extra_discovered, _ = dedup_endpoints_by_signature(extra_discovered)
            seen_d = set(discovered_urls)
            for eu in extra_discovered:
                if eu not in targets and eu not in seen_d and (max_disc <= 0 or len(discovered_urls) < max_disc):
                    seen_d.add(eu)
                    discovered_urls.append(eu)
            logger.info(f"[i] Discovery found {len(extra_discovered)} additional in-scope endpoint(s)")
            for du in extra_discovered[:25]:
                logger.info(f"    [DISCOVERED] {du}")
            if len(extra_discovered) > 25:
                logger.info(f"    ... (+{len(extra_discovered) - 25} more in JSON report 'discovered_urls')")

    if getattr(args, "probe_encoding", False):
        for url, prs in probe_results.items():
            for pr in prs:
                if pr.reflection.reflected:
                    _, enc_findings = probe_encoding_matrix(
                        pr.point, pr.reflection.contexts, session, logger,
                        rate_limiter=rate_limiter, safety_budget=safety_budget, circuit_breaker=circuit_breaker,
                    )
                    passive_findings.extend(enc_findings)

    max_pp = None if getattr(args, "all_payloads", False) else (args.max_payloads_per_point or None)
    max_fb = None if getattr(args, "all_payloads", False) else (getattr(args, "max_fallback_payloads", 0) or None)
    tasks, plan_stats = plan_tasks(
        probe_results, payloads, max_pp, args.skip_unreflected, logger,
        max_fallback_payloads=max_fb,
    )
    if max_pp and not max_fb and (plan_stats.ambiguous_points + plan_stats.fallback_points) > 0:
        logger.warning(
            f"[!] Note: --max-payloads-per-point={max_pp} only caps REFLECTED points; "
            f"{plan_stats.ambiguous_points + plan_stats.fallback_points} ambiguous/probe-failed point(s) "
            f"retain full coverage ({len(payloads)} payload(s) each). Pass --max-fallback-payloads N to bound them."
        )

    max_confirmed = None if getattr(args, "keep_going", False) else getattr(args, "max_confirmed", None)
    if max_confirmed is None and not getattr(args, "keep_going", False) and getattr(args, "stop_on_first_confirmed", False):
        max_confirmed = 1

    tui = LiveTUI(total_tasks=len(tasks), enabled=bool(getattr(args, "tui", False) and not use_json and not getattr(args, "no_browser", False)))
    engine = BrowserConfirmationEngine(
        args.threads, args.timeout, logger,
        cookies=cookies, insecure=args.insecure,
        probe_sinks=not args.no_sink_probe, verbose=args.verbose,
        max_confirmed=max_confirmed,
        on_finding=(None if (use_json or tui.enabled) else lambda f: print_finding_live(f.kind, f.context, f.injected_url, f.detail)),
        proxy=args.proxy,
        stop_target_on_confirm=bool(getattr(args, "stop_target_on_confirm", False)),
        rate_limiter=rate_limiter,
        safety_budget=safety_budget,
        circuit_breaker=circuit_breaker,
        checkpoint_store=checkpoint_store,
        jsonl_writer=jsonl_writer,
        audit_logger=audit_logger,
        tui=tui,
        headless=not bool(getattr(args, "show_browser", False)),
        max_browsers=int(getattr(args, "browsers", 0) or 0),
        settle_wait=float(getattr(args, "wait", 0.0) or 0.0),
        extra_headers=extra_headers,
    )
    engine.discovered_urls = discovered_urls
    engine.discovered_post_forms = discovered_post_forms

    for pf in passive_findings:
        engine.findings.append(pf)
        if jsonl_writer is not None:
            try:
                jsonl_writer.write(pf)
            except OSError:
                pass
        if not use_json and not tui.enabled:
            print_finding_live(pf.kind, pf.context, pf.injected_url, pf.detail)

    if getattr(args, "no_browser", False):
        engine.stats.end_time = engine.stats.start_time
        logger.info(f"[i] --no-browser set: completed passive/probe checks ({len(passive_findings)} finding(s)); Chrome not launched.")
        deliver_results(engine, plan_stats, args, logger, target_label=", ".join(targets), audit_logger=audit_logger)
        return 0

    if not tasks:
        logger.info("[i] No candidate injection points found. Nothing to confirm in-browser.")
        if passive_findings:
            deliver_results(engine, plan_stats, args, logger, target_label=", ".join(targets), audit_logger=audit_logger)
        return 0

    try:
        engine.run(tasks)
    except KeyboardInterrupt:
        logger.info("\n[i] Interrupted -- delivering results gathered so far.")
        deliver_results(engine, plan_stats, args, logger, target_label=", ".join(targets), audit_logger=audit_logger)
        return 130
    except Exception as exc:  # noqa: BLE001
        logger.error(f"[!] Fatal error during scan: {exc}")
        return 1

    deliver_results(engine, plan_stats, args, logger, target_label=", ".join(targets), audit_logger=audit_logger)
    return 0


if __name__ == "__main__":
    sys.exit(main())
