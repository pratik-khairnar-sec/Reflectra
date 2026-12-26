"""
Reflectra v8.0.0 CLI Entrypoint
===============================
Context-Aware XSS Scanner with ScopeGuard, safety budgets, checkpoint/resume,
tamper-evident audit logs, redacted SARIF/JUnit/JSONL/Markdown exporters,
importers, diagnostics, and Obsidian Pro UI.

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
from reflectra.banner import print_banner, print_finding_live, print_results_table, print_summary_block
from reflectra.blind import build_blind_payloads
from reflectra.browser import BrowserConfirmationEngine
from reflectra.engine import brute_force_probe_results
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
from reflectra.probe import build_session, probe_target
from reflectra.report import write_report
from reflectra.urltools import injection_points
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
        description="Reflectra v8.0.0 - context-aware XSS scanner with browser confirmation & enterprise governance",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    tgt = p.add_argument_group("target selection & importers")
    tgt.add_argument("-u", "--url", help="Single target URL to scan")
    tgt.add_argument("-f", "--file", help="File containing one target URL per line (use '-' for stdin)")
    tgt.add_argument("-r", "--request", help="Import raw HTTP request file (Burp Suite / OWASP ZAP format)")
    tgt.add_argument("--request-scheme", choices=["http", "https"], default="https", help="Scheme for relative -r paths")
    tgt.add_argument("--from-har", help="Import HTTP/HTTPS target URLs from a .har capture")
    tgt.add_argument("--from-openapi", help="Import endpoints from an OpenAPI 3.x / Swagger 2.0 JSON spec (YAML needs PyYAML)")
    tgt.add_argument("--openapi-base-url", default="", help="Override server base URL for --from-openapi")

    scan = p.add_argument_group("scan options")
    scan.add_argument("-p", "--payload", default=DEFAULT_PAYLOAD_FILE,
                      help="Payload file path, or a single literal payload string")
    scan.add_argument("-t", "--threads", type=int, default=5, help="Concurrent browser worker threads")
    scan.add_argument("--timeout", type=float, default=2.0, help="Seconds to wait for a JS dialog")
    scan.add_argument("--max-payloads-per-point", type=int, default=0,
                      help="Cap payloads tried per injection point (0 = no cap)")
    scan.add_argument("--no-context-filter", action="store_true",
                      help="Skip phase-1 reflection probing; run full payload list against every point")
    scan.add_argument("--no-sink-probe", action="store_true", help="Disable DOM-sink static analysis on non-firing payloads")
    scan.add_argument("--skip-unreflected", action="store_true",
                      help="Skip sampling unreflected params (faster, may miss pure DOM XSS)")
    scan.add_argument("--max-confirmed", type=int, default=None,
                      help="Stop scanning after N CONFIRMED XSS findings")
    scan.add_argument("--stop-on-first-confirmed", action="store_true",
                      help="Shorthand for --max-confirmed 1")
    scan.add_argument("--stop-target-on-confirm", action="store_true",
                      help="Skip remaining payloads for a confirmed URL while continuing other targets")

    safe = p.add_argument_group("scope, pacing & safety budgets")
    safe.add_argument("--allow-scope", action="append", default=[], help="Allow host/wildcard/CIDR rule (repeatable)")
    safe.add_argument("--deny-scope", action="append", default=[], help="Deny rule taking precedence over allow (repeatable)")
    safe.add_argument("--scope-file", help="Scope rules file (prefix deny lines with '!')")
    safe.add_argument("--rate-limit", type=float, default=0.0, help="Global max requests/second across workers (0=unlimited)")
    safe.add_argument("--delay", type=float, default=0.0, help="Fixed sleep seconds before each request")
    safe.add_argument("--jitter", type=float, default=0.0, help="Random jitter [0, JITTER] added to --delay")
    safe.add_argument("--max-requests", type=int, default=0, help="Global hard cap on HTTP/browser requests (0=unlimited)")
    safe.add_argument("--max-duration", type=float, default=0.0, help="Global hard cap on wall seconds (0=unlimited)")
    safe.add_argument("--max-errors", type=int, default=0, help="Global hard cap on errors (0=unlimited)")
    safe.add_argument("--circuit-breaker", type=int, default=0, help="Trip host after N consecutive errors/429/5xx (0=off)")
    safe.add_argument("--circuit-cooldown", type=float, default=30.0, help="Circuit breaker cooldown seconds")

    res = p.add_argument_group("checkpoint, profiles & audit")
    res.add_argument("--checkpoint", help="Path to atomic JSON checkpoint file")
    res.add_argument("--resume", action="store_true", help="Resume from --checkpoint (verifies SHA-256 scan signature)")
    res.add_argument("--audit-log", help="Append SHA-256 hash-chained redacted audit JSONL entries")
    res.add_argument("--verify-audit", help="Verify hash-chain integrity of an audit JSONL file and exit")
    res.add_argument("--profile", help="Load credential-free defaults from ~/.reflectra/profiles/<name>.json")
    res.add_argument("--save-profile", help="Save safe tuning defaults (never cookies/tokens) to profile name")

    auth = p.add_argument_group("authentication & proxy")
    auth.add_argument("--cookie", help="Cookie header string, e.g. \"session=abc; role=user\"")
    auth.add_argument("--header", action="append", default=[], help="Extra header 'Name: value', repeatable")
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
    tg.add_argument("--forget-telegram", action="store_true", help="Delete saved Telegram credentials and exit")
    tg.add_argument("--webhook-url", help="Slack/Discord/Teams webhook URL (no cookies/headers sent)")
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
    else:
        write_report(engine, report_path, logger, plan_stats)
    logger.info(f"[i] Report saved to {report_path}" + (" (auto-named)" if auto_named else ""))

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

    if getattr(args, "webhook_url", None):
        ok_wh = send_webhook_notification(
            args.webhook_url, getattr(args, "webhook_kind", "slack"),
            confirmed, leads, errors, target_label,
        )
        logger.info(f"[i] Webhook ({args.webhook_kind}): {'delivered' if ok_wh else 'failed'}")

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

    if getattr(args, "dry_run", False):
        total_points = sum(len(injection_points(u)) for u in allowed_targets)
        cap = args.max_payloads_per_point or len(payloads)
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
        }
        if use_json:
            print(json.dumps(plan, indent=2))
        else:
            print(f"[DRY-RUN] allowed={plan['targets_allowed']} blocked={plan['targets_blocked']} points={plan['injection_points']} est_max_reqs={plan['max_requests_estimate']}")
        return 0

    if not allowed_targets:
        logger.error("[!] All targets were blocked by scope rules. Exiting with zero requests sent.")
        return 1

    targets = allowed_targets
    logger.info(f"[i] Loaded {len(targets)} target(s), {len(payloads)} payload(s)")

    cookies = parse_cookie_string(eff_cookie) if eff_cookie else {}
    rate_limiter = RateLimiter(args.rate_limit, args.delay, args.jitter) if (args.rate_limit > 0 or args.delay > 0 or args.jitter > 0) else None
    safety_budget = SafetyBudget(args.max_requests, args.max_duration, args.max_errors) if (args.max_requests > 0 or args.max_duration > 0 or args.max_errors > 0) else None
    circuit_breaker = CircuitBreaker(args.circuit_breaker, args.circuit_cooldown) if args.circuit_breaker > 0 else None
    audit_logger = AuditLogger(args.audit_log) if getattr(args, "audit_log", None) else None
    jsonl_writer = JsonlStreamWriter(args.jsonl_report) if getattr(args, "jsonl_report", None) else None

    checkpoint_store = None
    if getattr(args, "checkpoint", None):
        sig = scan_signature(targets, payloads, {
            "no_context_filter": bool(args.no_context_filter),
            "skip_unreflected": bool(args.skip_unreflected),
            "max_payloads_per_point": args.max_payloads_per_point,
        })
        checkpoint_store = CheckpointStore(args.checkpoint, sig, resume=bool(args.resume))

    if audit_logger is not None:
        audit_logger.record("scan_start", {"targets": len(targets), "payloads": len(payloads), "scope_active": scope_guard.active})

    if args.blind_url:
        all_points = [pt for url in targets for pt in injection_points(url)]
        blind_payloads = build_blind_payloads(args.blind_url)
        blind_engine = BrowserConfirmationEngine(
            args.threads, args.timeout, logger,
            cookies=cookies, insecure=args.insecure, proxy=args.proxy,
            rate_limiter=rate_limiter, safety_budget=safety_budget,
            circuit_breaker=circuit_breaker, jsonl_writer=jsonl_writer, audit_logger=audit_logger,
        )
        blind_engine.run_blind_injection(all_points, blind_payloads, logger)
        if args.blind_only:
            return 0

    if args.no_context_filter:
        logger.info("[i] --no-context-filter set: skipping probe, using full payload coverage")
        probe_results = brute_force_probe_results(targets)
    else:
        session = build_session(eff_cookie, extra_headers, args.insecure, proxy=args.proxy)
        probe_results = {}
        for url in targets:
            logger.info(f"[i] Probing {url}")
            probe_results[url] = probe_target(
                url, session, logger,
                rate_limiter=rate_limiter, safety_budget=safety_budget, circuit_breaker=circuit_breaker,
            )

    max_pp = args.max_payloads_per_point or None
    tasks, plan_stats = plan_tasks(probe_results, payloads, max_pp, args.skip_unreflected, logger)
    if not tasks:
        logger.info("[i] No candidate injection points found. Nothing to confirm in-browser.")
        return 0

    max_confirmed = getattr(args, "max_confirmed", None)
    if max_confirmed is None and getattr(args, "stop_on_first_confirmed", False):
        max_confirmed = 1

    tui = LiveTUI(total_tasks=len(tasks), enabled=bool(getattr(args, "tui", False) and not use_json))
    engine = BrowserConfirmationEngine(
        args.threads, args.timeout, logger,
        cookies=cookies, insecure=args.insecure,
        probe_sinks=not args.no_sink_probe, verbose=args.verbose,
        max_confirmed=max_confirmed,
        on_finding=(None if (use_json or tui.enabled) else lambda f: print_finding_live(f.kind, f.context, f.injected_url)),
        proxy=args.proxy,
        stop_target_on_confirm=bool(getattr(args, "stop_target_on_confirm", False)),
        rate_limiter=rate_limiter,
        safety_budget=safety_budget,
        circuit_breaker=circuit_breaker,
        checkpoint_store=checkpoint_store,
        jsonl_writer=jsonl_writer,
        audit_logger=audit_logger,
        tui=tui,
    )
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
