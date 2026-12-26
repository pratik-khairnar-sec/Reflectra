"""Comprehensive offline & loopback (127.0.0.1:0) test suite for Reflectra v8.0.0."""

from __future__ import annotations

import inspect
import io
import json
import logging
import os
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from reflectra import VERSION, config as cfgmod, telegram_notify
from reflectra.browser import BrowserConfirmationEngine, Task
from reflectra.cli import build_arg_parser, main as cli_main
from reflectra.enterprise import (
    AuditLogger,
    CheckpointStore,
    CircuitBreaker,
    JsonlStreamWriter,
    RateLimiter,
    SafetyBudget,
    ScopeGuard,
    compare_reports,
    export_junit_xml,
    export_markdown,
    export_sarif,
    import_from_har,
    import_from_openapi,
    parse_raw_http_request,
    redact_sensitive,
    run_doctor,
    run_self_test,
    scan_signature,
    send_webhook_notification,
    ui_safe,
    verify_audit_log,
)
from reflectra.hacker_report import render_hacker_report
from reflectra.models import Finding, FindingKind
from reflectra.urltools import ParamPoint
from reflectra.wizard import run_wizard


def _null_logger() -> logging.Logger:
    lg = logging.getLogger("reflectra.test.v8")
    lg.handlers.clear()
    lg.addHandler(logging.NullHandler())
    return lg


class TestReflectraV8(unittest.TestCase):
    def test_version_and_lazy_import(self):
        self.assertEqual(VERSION, "8.1.0")
        parser = build_arg_parser()
        self.assertIsNotNone(parser)

    def test_ui_safe_cp1252(self):
        class FakeStream:
            encoding = "cp1252"

        out = ui_safe("╭─ ✓ ● · ─╮", FakeStream())
        out.encode("cp1252")
        self.assertIn("+", out)
        self.assertIn("OK", out)

    def test_scope_guard_deny_wins_and_cidr(self):
        with tempfile.TemporaryDirectory() as td:
            sf = Path(td) / "scope.txt"
            sf.write_text("# comment\n*.example.com\n10.0.0.0/24\n!admin.example.com\n!10.0.0.99\n", encoding="utf-8")
            sg = ScopeGuard(scope_file=str(sf))
            self.assertTrue(sg.is_allowed("https://app.example.com/a")[0])
            self.assertFalse(sg.is_allowed("https://admin.example.com/a")[0])
            self.assertTrue(sg.is_allowed("http://10.0.0.5/x")[0])
            self.assertFalse(sg.is_allowed("http://10.0.0.99/x")[0])
            self.assertFalse(sg.is_allowed("https://evil.org/")[0])
            kept, blocked = sg.filter_targets(["https://a.example.com", "https://admin.example.com"])
            self.assertEqual(kept, ["https://a.example.com"])
            self.assertEqual(len(blocked), 1)

    def test_rate_limiter_budget_and_circuit_breaker(self):
        rl = RateLimiter(rps=100.0)
        self.assertTrue(rl.wait())

        sb = SafetyBudget(max_requests=2, max_errors=1)
        self.assertTrue(sb.allow_request()[0])
        self.assertTrue(sb.allow_request()[0])
        self.assertFalse(sb.allow_request()[0])

        sb2 = SafetyBudget(max_errors=1)
        sb2.record_error()
        self.assertFalse(sb2.allow_request()[0])

        cb = CircuitBreaker(threshold=2, cooldown=5.0)
        self.assertTrue(cb.allow("https://api.example.com/a"))
        self.assertFalse(cb.record_failure("https://api.example.com/a"))
        self.assertTrue(cb.record_failure("https://api.example.com/a"))
        self.assertFalse(cb.allow("https://api.example.com/b"))
        cb.record_success("https://api.example.com/a")
        self.assertTrue(cb.allow("https://api.example.com/a"))

    def test_checkpoint_resume_and_signature_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            cp = str(Path(td) / "scan.cp.json")
            sig = scan_signature(["https://a.example.com"], ["p1", "p2"], {"mode": "test"})
            store = CheckpointStore(cp, sig, resume=False)
            store.mark_done("k1", {"kind": "CONFIRMED_XSS"})
            resumed = CheckpointStore(cp, sig, resume=True)
            self.assertTrue(resumed.is_done("k1"))
            self.assertEqual(len(resumed.findings), 1)
            with self.assertRaises(ValueError):
                CheckpointStore(cp, "0" * 64, resume=True)

    def test_audit_chain_tamper_and_redaction(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "audit.jsonl"
            al = AuditLogger(str(p))
            al.record("scan_start", {"hdr": "Authorization: Bearer super_secret_abc123", "token": "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"})
            raw = p.read_text(encoding="utf-8")
            self.assertNotIn("super_secret_abc123", raw)
            self.assertNotIn("ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890", raw)
            ok, cnt, _ = verify_audit_log(str(p))
            self.assertTrue(ok)
            self.assertEqual(cnt, 1)
            # Tamper file
            p.write_text(raw.replace("scan_start", "tampered"), encoding="utf-8")
            ok2, _, _ = verify_audit_log(str(p))
            self.assertFalse(ok2)

    def test_importers(self):
        with tempfile.TemporaryDirectory() as td:
            raw_p = Path(td) / "req.txt"
            raw_p.write_text("GET /search?q=1 HTTP/1.1\r\nHost: app.example.com\r\nCookie: sid=xyz\r\nX-Test: 1\r\n\r\n", encoding="utf-8")
            req = parse_raw_http_request(str(raw_p))
            self.assertEqual(req["url"], "https://app.example.com/search?q=1")
            self.assertEqual(req["cookie"], "sid=xyz")
            self.assertIn("X-Test: 1", req["headers"])

            har_p = Path(td) / "cap.har"
            har_p.write_text(json.dumps({"log": {"entries": [
                {"request": {"url": "https://app.example.com/a?x=1"}},
                {"request": {"url": "https://app.example.com/a?x=1"}},
                {"request": {"url": "chrome://settings"}},
            ]}}), encoding="utf-8")
            self.assertEqual(import_from_har(str(har_p)), ["https://app.example.com/a?x=1"])

            oa_p = Path(td) / "api.json"
            oa_p.write_text(json.dumps({
                "servers": [{"url": "https://api.example.com"}],
                "paths": {"/items/{id}": {"get": {"parameters": [{"in": "query", "name": "q"}]}}},
            }), encoding="utf-8")
            self.assertEqual(import_from_openapi(str(oa_p)), ["https://api.example.com/items/1?q=1"])

    def test_exporters_and_compare(self):
        f1 = Finding(FindingKind.CONFIRMED_XSS, "https://app.example.com/s", "<marker>", "https://app.example.com/s?q=marker&api_key=SECRET12345", "html", "1")
        f2 = Finding(FindingKind.SINK_REACHABLE_LEAD, "https://app.example.com/s", "m2", "https://app.example.com/s?q=m2", "dom", "", "innerHTML")
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "r.sarif"
            jp = Path(td) / "r.xml"
            mp = Path(td) / "r.md"
            jlp = Path(td) / "r.jsonl"
            prev = Path(td) / "prev.json"

            export_sarif([f1, f2], str(sp))
            sarif = json.loads(sp.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), 2)
            self.assertNotIn("SECRET12345", sp.read_text(encoding="utf-8"))

            export_junit_xml([f1, f2], str(jp))
            root = ET.parse(str(jp)).getroot()
            self.assertEqual(root.attrib["failures"], "1")

            export_markdown([f1, f2], str(mp), "https://app.example.com")
            self.assertIn("CONFIRMED_XSS", mp.read_text(encoding="utf-8"))

            writer = JsonlStreamWriter(str(jlp))
            writer.write(f1)
            self.assertEqual(len(jlp.read_text(encoding="utf-8").splitlines()), 1)

            prev.write_text(json.dumps({"findings": [{"kind": "CONFIRMED_XSS", "target_url": "https://old.example.com", "context": "html"}]}), encoding="utf-8")
            diff = compare_reports(str(prev), [f1])
            self.assertEqual(len(diff["new"]), 1)
            self.assertEqual(len(diff["fixed"]), 1)

    def test_webhook_excludes_credentials_by_signature(self):
        sig = inspect.signature(send_webhook_notification)
        for bad in ("cookie", "cookies", "header", "headers", "authorization"):
            self.assertNotIn(bad, sig.parameters)
        with mock.patch("requests.post", return_value=SimpleNamespace(status_code=200)) as m:
            self.assertTrue(send_webhook_notification("https://hooks.example.com/x", "discord", 1, 2, 0, "https://app.example.com"))
            self.assertIn("content", m.call_args.kwargs["json"])

    def test_config_sanitizes_telegram_and_profiles_strip_secrets(self):
        self.assertEqual(cfgmod.sanitize_telegram_token("bot123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ12345\n"), "123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ12345")
        self.assertTrue(cfgmod.is_valid_telegram_token("bot123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ12345"))
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(cfgmod, "CONFIG_DIR", Path(td)), \
                 mock.patch.object(cfgmod, "CONFIG_FILE", Path(td) / "config.json"), \
                 mock.patch.object(cfgmod, "PROFILES_DIR", Path(td) / "profiles"):
                cfgmod.save_profile("safe", {
                    "threads": 3, "rate_limit": 2.0,
                    "cookie": "sid=leak", "header": ["Authorization: Bearer x"],
                    "telegram_token": "tok", "webhook_url": "https://secret", "proxy": "http://127.0.0.1:8080",
                    "dry_run": True, "doctor": True, "self_test": True, "save_profile": "safe", "resume": True, "json": True,
                })
                loaded = cfgmod.load_profile("safe")
                self.assertEqual(loaded["threads"], 3)
                for forbidden in ("cookie", "header", "telegram_token", "webhook_url", "proxy", "dry_run", "doctor", "self_test", "save_profile", "resume", "json"):
                    self.assertNotIn(forbidden, loaded)

    def test_telegram_html_escaping_and_no_cookies(self):
        sig = inspect.signature(telegram_notify.notify)
        self.assertNotIn("cookie", sig.parameters)
        self.assertNotIn("headers", sig.parameters)
        fake_engine = SimpleNamespace(
            findings=[Finding(FindingKind.CONFIRMED_XSS, "https://x.example/?a=<script>", "<p>", "https://x.example/?a=<script>alert(1)</script>", "html")],
            stats=SimpleNamespace(total_requests=1, total_errors=0, elapsed=0.1),
        )
        txt = telegram_notify.build_summary_text(fake_engine, None, "https://x.example/?a=<img src=x>")
        self.assertNotIn("<script>", txt)
        self.assertIn("&lt;script&gt;", txt)

    def test_hacker_report_obsidian_svg_and_href_guard(self):
        fake_engine = SimpleNamespace(
            findings=[
                Finding(FindingKind.CONFIRMED_XSS, "https://x.example/", "<m>", "https://x.example/?q=1", "html", "1"),
                Finding(FindingKind.SINK_REACHABLE_LEAD, "https://x.example/", "m", "javascript:alert(1)", "dom", "", "innerHTML"),
            ],
            stats=SimpleNamespace(total_requests=2, total_errors=0, elapsed=0.2),
        )
        html = render_hacker_report(fake_engine, None, "https://x.example/")
        self.assertNotIn("fonts.googleapis.com", html)
        self.assertIn("<svg", html)
        self.assertNotIn('href="javascript:', html)
        self.assertIn("copyPayload('poc-0', this)", html)

    def test_cli_doctor_selftest_dryrun_json(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--doctor", "--json"])
        self.assertEqual(rc, 0)
        doc = json.loads(buf.getvalue())
        self.assertEqual(doc["version"], "8.1.0")
        self.assertTrue(doc["ok"])

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--self-test", "--json"])
        self.assertEqual(rc, 0)
        st = json.loads(buf.getvalue())
        self.assertTrue(st["ok"])
        self.assertTrue(all(st["checks"].values()))

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["-u", "https://app.example.com/?q=1", "--allow-scope", "*.example.com", "--dry-run", "--json"])
        self.assertEqual(rc, 0)
        plan = json.loads(buf.getvalue())
        self.assertEqual(plan["targets_allowed"], 1)
        self.assertTrue(plan["dry_run"])

    def test_wizard_completes_with_mocked_input(self):
        answers = iter(["https://app.example.com/?q=1", "*.example.com", "", "", "", "", "y", "", "", "", "", "", "", "", "", "", "", "", "", ""])
        with mock.patch("builtins.input", side_effect=lambda *_: next(answers)), \
             mock.patch.object(cfgmod, "get_telegram_creds", return_value=(None, None)):
            ns = run_wizard("payloads/xss.txt")
        self.assertEqual(ns.url, "https://app.example.com/?q=1")
        self.assertEqual(ns.allow_scope, ["*.example.com"])
        self.assertTrue(ns.dry_run)
        self.assertFalse(ns.crawl)

    def test_stop_target_on_confirm_isolates_per_url(self):
        eng = BrowserConfirmationEngine(1, 1.0, _null_logger(), stop_target_on_confirm=True)
        p1 = ParamPoint("https://a.example.com/s?q=1", "query", "q")
        p2 = ParamPoint("https://b.example.com/s?q=1", "query", "q")
        eng._record(FindingKind.CONFIRMED_XSS, Task(p1, "p1", "html"), "https://a.example.com/s?q=p1", "1")
        with mock.patch.object(eng.driver_pool, "acquire", side_effect=RuntimeError("should_not_hit_a")) as acq:
            eng.confirm_one(Task(p1, "p2", "html"))
            self.assertEqual(acq.call_count, 0)
            eng.confirm_one(Task(p2, "p1", "html"))
            self.assertEqual(acq.call_count, 1)


if __name__ == "__main__":
    unittest.main()
