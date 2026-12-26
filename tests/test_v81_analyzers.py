"""Offline & loopback (127.0.0.1:0) test suite for Reflectra v8.1.0 analyzers,
safe CLI flags/aliases, and DriverPool fail-fast + init serialization."""

from __future__ import annotations

import http.server
import io
import json
import logging
import os
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from reflectra import VERSION, config as cfgmod
from reflectra.audit_headers import audit_response_headers
from reflectra.browser import (
    BrowserConfirmationEngine,
    DriverPool,
    Task,
    _chrome_proxy_env,
    _detect_neterror,
    normalize_chrome_proxy,
    parse_extra_headers,
)
from reflectra.cli import build_arg_parser, main as cli_main
from reflectra.discovery import (
    _is_loop_path,
    crawl_site,
    dedup_endpoints_by_signature,
    discover_meta_endpoints,
    extract_js_endpoints,
    extract_page_artifacts,
)
from reflectra.encoding_probe import classify_char_handling, probe_encoding_matrix
from reflectra.enterprise import ScopeGuard, export_junit_xml, export_markdown, export_sarif, run_self_test
from reflectra.hacker_report import render_hacker_report
from reflectra.js_audit import audit_html_for_js_leads, audit_js_source
from reflectra.models import Finding, FindingKind
from reflectra.probe import build_session, probe_target
from reflectra.urltools import ParamPoint, injection_points, is_static_asset_url
from reflectra.wizard import run_wizard


def _null_logger() -> logging.Logger:
    lg = logging.getLogger("reflectra.test.v81")
    lg.handlers.clear()
    lg.addHandler(logging.NullHandler())
    return lg


class _V81FixtureHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        sp = urlsplit(self.path)
        qs = parse_qs(sp.query)

        if sp.path == "/robots.txt":
            body = b"User-agent: *\nDisallow: /internal-check?mode=1\nAllow: /docs/info\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if sp.path == "/sitemap.xml":
            port = self.server.server_address[1]
            body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                f'<urlset><url><loc>http://127.0.0.1:{port}/map-page?id=42</loc></url>'
                '<url><loc>https://external.example.invalid/ignore</loc></url></urlset>'
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/xml")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if sp.path == "/app.js":
            body = (
                b"const s = location.hash;\n"
                b"el.innerHTML = s;\n"
                b"window.addEventListener('message', function(e){ document.body.insertAdjacentHTML('beforeend', e.data); });\n"
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if sp.path == "/hardened":
            body = b"<html><body><p>ok</p></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
            )
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Set-Cookie", "sid=SUPER_SECRET_VALUE; HttpOnly; Secure; SameSite=Strict")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        q = qs.get("q", [""])[0]
        # Intentionally encode quotes/slashes only in /encoded; echo raw in /search for testing
        if sp.path == "/encoded":
            import html as htmlmod
            q_out = htmlmod.escape(q, quote=True)
        else:
            q_out = q
        html = (
            "<html><body>"
            f"<p>Result: {q_out}</p>"
            '<a href="/item?id=1">item</a>'
            '<a href="https://offsite.example.invalid/x?a=1">offsite</a>'
            '<a href="https://example.org/ext" target="_blank">blank</a>'
            '<form method="GET" action="/find"><input name="term"><input type="password" name="pw"></form>'
            '<script src="/app.js"></script>'
            '<script>var x = location.search; el.innerHTML = x;</script>'
            '<div v-html="content"></div>'
            "</body></html>"
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Set-Cookie", "session=COOKIE_VAL_NEVER_LOG")
        self.send_header("Content-Length", str(len(html)))
        self.end_headers()
        self.wfile.write(html)

    def log_message(self, format: str, *args) -> None:
        return


class TestReflectraV81Analyzers(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _V81FixtureHandler)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_version_810(self):
        self.assertEqual(VERSION, "8.1.0")

    def test_audit_headers_weak_vs_hardened_and_no_cookie_leak(self):
        weak = audit_response_headers(
            "https://app.example.com/search?q=1",
            {
                "Content-Type": "text/plain",
                "Content-Security-Policy": "script-src 'unsafe-inline' 'unsafe-eval' *",
            },
            set_cookies=["sid=DO_NOT_LEAK_ME_12345"],
            has_reflection=True,
        )
        text = json.dumps([f.detail for f in weak])
        self.assertNotIn("DO_NOT_LEAK_ME_12345", text)
        self.assertIn("sid", text)
        self.assertTrue(any(f.context == "csp" for f in weak))
        self.assertTrue(any(f.context == "cookie-flags" for f in weak))
        self.assertTrue(any(f.kind == FindingKind.CONTENT_TYPE_RISK for f in weak))

        hardened = audit_response_headers(
            "https://app.example.com/hardened",
            {
                "Content-Type": "text/html; charset=utf-8",
                "Content-Security-Policy": "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Strict-Transport-Security": "max-age=31536000",
                "Referrer-Policy": "no-referrer",
            },
            set_cookies=["sid=SECRET_VALUE; HttpOnly; Secure; SameSite=Strict"],
            has_reflection=False,
        )
        self.assertEqual(hardened, [])

    def test_discovery_page_meta_and_dedup(self):
        sess = build_session(None, None, False)
        resp = sess.get(f"{self.base}/search?q=hi", timeout=5)
        sg = ScopeGuard(allow_rules=["127.0.0.1"])
        art = extract_page_artifacts(f"{self.base}/search?q=hi", resp.text, scope_guard=sg, max_urls=20)
        self.assertTrue(any("/item?id=1" in u for u in art["urls"]))
        self.assertTrue(any("/find?term=1" in u for u in art["urls"]))
        self.assertFalse(any("pw=" in u for u in art["urls"]))
        self.assertFalse(any("offsite.example.invalid" in u for u in art["urls"]))
        self.assertEqual(art["scripts"], [f"{self.base}/app.js"])
        self.assertEqual(len(art["unsafe_blank_links"]), 1)

        meta = discover_meta_endpoints(self.base, sess, scope_guard=sg, timeout=5, max_urls=20)
        self.assertTrue(any("/internal-check?mode=1" in u for u in meta))
        self.assertTrue(any("/map-page?id=42" in u for u in meta))
        self.assertFalse(any("external.example.invalid" in u for u in meta))

        deduped, dropped = dedup_endpoints_by_signature([
            f"{self.base}/item?id=1&lang=en",
            f"{self.base}/item?lang=fr&id=2",
            f"{self.base}/other?x=1",
        ])
        self.assertEqual(len(deduped), 2)
        self.assertEqual(dropped, 1)

    def test_js_audit_sources_sinks_frameworks_and_postmessage(self):
        findings = audit_js_source(
            f"{self.base}/app.js",
            "const s = location.hash; el.innerHTML = s; window.addEventListener('message', (e) => { eval(e.data); });",
            source_label="app.js",
        )
        self.assertTrue(any(f.kind == FindingKind.STATIC_DOM_LEAD and f.context == "dom:innerHTML" and f.severity == "MEDIUM" for f in findings))
        self.assertTrue(any(f.kind == FindingKind.POSTMESSAGE_NO_ORIGIN and f.cwe == "CWE-345" for f in findings))

        safe_pm = audit_js_source(
            f"{self.base}/safe.js",
            "window.addEventListener('message', (e) => { if (e.origin !== 'https://app.example') return; });",
            source_label="safe.js",
        )
        self.assertFalse(any(f.kind == FindingKind.POSTMESSAGE_NO_ORIGIN for f in safe_pm))

        html_leads = audit_html_for_js_leads(
            f"{self.base}/page",
            '<div dangerouslySetInnerHTML="x"></div><div v-html="y"></div><div [innerHTML]="z"></div>',
            unsafe_blank_links=["https://example.org/ext"],
        )
        contexts = {f.context for f in html_leads}
        self.assertIn("framework:dangerouslySetInnerHTML", contexts)
        self.assertIn("framework:v-html", contexts)
        self.assertIn("framework:angular_innerHTML", contexts)
        self.assertIn("noopener", contexts)

    def test_encoding_probe_classifies_raw_vs_encoded(self):
        self.assertEqual(classify_char_handling("rfxab<suf", "rfxab", "<", "suf"), "RAW")
        self.assertEqual(classify_char_handling("rfxab&lt;suf", "rfxab", "<", "suf"), "HTML_ENCODED")
        self.assertEqual(classify_char_handling("rfxab&#x27;suf", "rfxab", "'", "suf"), "HTML_ENCODED")
        self.assertEqual(classify_char_handling("rfxab\\\"suf", "rfxab", '"', "suf"), "SLASH_ESCAPED")
        self.assertEqual(classify_char_handling("rfxabsuf", "rfxab", "<", "suf"), "STRIPPED")
        self.assertEqual(classify_char_handling("nothing", "rfxab", "<", "suf"), "ABSENT")

        sess = build_session(None, None, False)
        lg = _null_logger()
        mat_raw, f_raw = probe_encoding_matrix(ParamPoint(f"{self.base}/search?q=1", "query", "q"), {"html"}, sess, lg, timeout=5)
        self.assertEqual(mat_raw["<"], "RAW")
        self.assertTrue(f_raw and f_raw[0].kind == FindingKind.ENCODING_GAP and f_raw[0].severity == "HIGH")

        mat_enc, f_enc = probe_encoding_matrix(ParamPoint(f"{self.base}/encoded?q=1", "query", "q"), {"html"}, sess, lg, timeout=5)
        self.assertEqual(mat_enc["<"], "HTML_ENCODED")
        self.assertFalse(any(f.severity == "HIGH" for f in f_enc))

    def test_urltools_filters_and_custom_params(self):
        pts_all = injection_points("https://app.example.com/search?q=1#tab=info")
        self.assertEqual({p.location for p in pts_all}, {"query", "fragment"})

        pts_no_q = injection_points("https://app.example.com/search?q=1#tab=info", skip_query=True)
        self.assertEqual([p.location for p in pts_no_q], ["fragment"])

        pts_only = injection_points("https://app.example.com/bare", only_params=True)
        self.assertEqual(pts_only, [])

        pts_custom = injection_points("https://app.example.com/bare", custom_params=["q", "search"])
        self.assertEqual([p.param for p in pts_custom], ["q", "search"])

        self.assertTrue(is_static_asset_url("https://app.example.com/logo.png?v=1"))
        self.assertFalse(is_static_asset_url("https://app.example.com/search?q=1"))

    def test_driver_pool_fail_fast_prevents_error_spam(self):
        pool = DriverPool(_null_logger(), headless=False, max_browsers=2)
        self.assertFalse(pool._headless)
        self.assertEqual(pool._max_browsers, 2)

        eng = BrowserConfirmationEngine(3, 1.0, _null_logger(), max_driver_failures=2)
        tasks = [
            Task(ParamPoint(f"{self.base}/search?q=1", "query", "q"), f"p{i}", "html")
            for i in range(25)
        ]
        with mock.patch.object(eng.driver_pool, "acquire", side_effect=RuntimeError("simulated chromedriver failure")) as acq:
            eng.run(tasks)
        # Fail-fast circuit must trip instead of flooding 25 duplicate ERROR rows
        self.assertLessEqual(acq.call_count, 4)
        err_findings = [f for f in eng.findings if f.kind == FindingKind.ERROR]
        self.assertGreaterEqual(len(err_findings), 1)
        self.assertLessEqual(len(err_findings), 3)
        self.assertTrue(any("simulated chromedriver failure" in f.detail for f in err_findings))

    def test_cli_end_to_end_no_browser_with_all_analyzers_and_exporters(self):
        with tempfile.TemporaryDirectory() as td:
            html_out = str(Path(td) / "rep.html")
            json_out = str(Path(td) / "rep.json")
            sarif_out = str(Path(td) / "rep.sarif")
            md_out = str(Path(td) / "rep.md")
            junit_out = str(Path(td) / "rep.xml")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main([
                    "-u", f"{self.base}/search?q=hello",
                    "--allow-scope", "127.0.0.1",
                    "--no-browser",
                    "--no-telegram",
                    "--no-discord",
                    "--audit-headers",
                    "--discover",
                    "--discover-meta",
                    "--dedup-params",
                    "--audit-js",
                    "--probe-encoding",
                    "--fixed-ua", "ReflectraTestUA/8.1",
                    "-o", html_out,
                    "--sarif-report", sarif_out,
                    "--md-report", md_out,
                    "--junit-report", junit_out,
                    "--no-banner",
                ])
            self.assertEqual(rc, 0)
            html_text = Path(html_out).read_text(encoding="utf-8")
            self.assertIn("SECURITY_HEADER_WEAKNESS", html_text)
            self.assertIn("STATIC_DOM_LEAD", html_text)
            self.assertIn("POSTMESSAGE_NO_ORIGIN", html_text)
            self.assertIn("ENCODING_GAP", html_text)
            self.assertNotIn("COOKIE_VAL_NEVER_LOG", html_text)

            sarif = json.loads(Path(sarif_out).read_text(encoding="utf-8"))
            rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
            self.assertIn("REFLECTRA-SECURITY_HEADER_WEAKNESS", rule_ids)
            self.assertIn("REFLECTRA-STATIC_DOM_LEAD", rule_ids)
            self.assertIn("REFLECTRA-POSTMESSAGE_NO_ORIGIN", rule_ids)
            self.assertIn("REFLECTRA-ENCODING_GAP", rule_ids)

            self.assertTrue(Path(md_out).is_file())
            self.assertTrue(Path(junit_out).is_file())

            # Also verify JSON output includes severity/cwe
            with redirect_stdout(io.StringIO()):
                rc2 = cli_main([
                    "-u", f"{self.base}/search?q=hello",
                    "--no-browser", "--no-telegram", "--audit-headers",
                    "-o", json_out, "--no-banner",
                ])
            self.assertEqual(rc2, 0)
            jdata = json.loads(Path(json_out).read_text(encoding="utf-8"))
            self.assertEqual(jdata["version"], "8.1.0")
            self.assertTrue(any(f.get("cwe") == "CWE-693" for f in jdata["findings"]))

    def test_cli_aliases_and_self_test_and_wizard(self):
        p = build_arg_parser()
        ns = p.parse_args([
            "-u", "https://app.example.com/?q=1",
            "--scope", "*.example.com",
            "--no-filter",
            "--rps", "2.5",
            "-c", "sid=abc",
            "-H", "X-Test: 1",
            "--state", "cp.json",
            "--discord-webhook", "https://discord.example/hook",
            "--dom",
            "--postmessage",
            "--only-params",
            "--no-query",
            "--no-ext",
            "--params", "q,search",
            "-b", "2",
            "--wait", "0.5",
            "--show-browser",
            "--no-browser",
            "--no-telegram",
            "--no-discord",
            "--keep-going",
            "--all-payloads",
        ])
        self.assertEqual(ns.allow_scope, ["*.example.com"])
        self.assertTrue(ns.no_context_filter)
        self.assertEqual(ns.rate_limit, 2.5)
        self.assertEqual(ns.cookie, "sid=abc")
        self.assertEqual(ns.checkpoint, "cp.json")
        self.assertEqual(ns.browsers, 2)
        self.assertEqual(ns.wait, 0.5)
        self.assertTrue(ns.show_browser)
        self.assertTrue(ns.no_browser)
        self.assertTrue(ns.audit_js)

        st = run_self_test()
        self.assertTrue(st["ok"])
        for key in ("audit_headers", "discovery", "js_audit", "encoding_probe"):
            self.assertTrue(st["checks"].get(key), msg=f"missing/failed self-test check: {key}")

        answers = iter(["https://app.example.com/?q=1", "*.example.com", "", "", "", "", "y", "", "", "", "", "", "", "", "", "", "", "", "", ""])
        with mock.patch("builtins.input", side_effect=lambda *_: next(answers)), \
             mock.patch.object(cfgmod, "get_telegram_creds", return_value=(None, None)):
            wns = run_wizard("payloads/xss.txt")
        self.assertTrue(hasattr(wns, "audit_headers"))
        self.assertTrue(hasattr(wns, "no_browser"))
        self.assertTrue(hasattr(wns, "audit_js"))
        self.assertTrue(hasattr(wns, "probe_encoding"))
        self.assertFalse(wns.crawl)

        crawl_answers = iter([
            "http://127.0.0.1:9195/", "127.0.0.1",
            "", "", "", "", "", "", "", "", "",  # threads..discover
            "y", "-1", "0", "0", "6", "y", "y", "y", "n", "y",  # unlimited crawl options
            "",  # probe_encoding
            "", "", "", "", "", "", "",  # auth..sarif + telegram
        ])
        with mock.patch("builtins.input", side_effect=lambda *_: next(crawl_answers)), \
             mock.patch.object(cfgmod, "get_telegram_creds", return_value=(None, None)):
            cns = run_wizard("payloads/xss.txt")
        self.assertTrue(cns.crawl)
        self.assertEqual(cns.crawl_depth, -1)
        self.assertEqual(cns.max_pages, 0)
        self.assertEqual(cns.max_discovered, 0)
        self.assertEqual(cns.crawl_threads, 6)
        self.assertTrue(cns.discover_meta)
        self.assertFalse(cns.no_js_mine)
        self.assertTrue(cns.dedup_params)
        self.assertFalse(cns.crawl_only)
        self.assertFalse(cns.only_params)

    def test_refused_offensive_flags_not_added(self):
        p = build_arg_parser()
        option_strings = {opt for action in p._actions for opt in action.option_strings}
        for disallowed in ("--waf-bypass", "--waf-max", "--ai", "--ai-points", "--ai-rounds", "--ai-model", "--inject-headers", "--mine", "--mine-list"):
            self.assertNotIn(disallowed, option_strings)

    def test_proxy_normalization_and_env_isolation(self):
        self.assertEqual(normalize_chrome_proxy("socks5h://127.0.0.1:9050"), "socks5://127.0.0.1:9050")
        self.assertEqual(normalize_chrome_proxy("socks4a://127.0.0.1:9050"), "socks4://127.0.0.1:9050")
        self.assertEqual(normalize_chrome_proxy("http://127.0.0.1:8118"), "http://127.0.0.1:8118")
        self.assertIsNone(normalize_chrome_proxy(None))

        with mock.patch.dict(os.environ, {
            "HTTP_PROXY": "http://127.0.0.1:8118",
            "HTTPS_PROXY": "http://127.0.0.1:8118",
            "ALL_PROXY": "socks5h://127.0.0.1:9050",
            "all_proxy": "socks5h://127.0.0.1:9050",
            "NO_PROXY": "",
            "no_proxy": "",
        }, clear=False):
            with _chrome_proxy_env(None) as eff:
                self.assertIsNone(eff)
                self.assertNotIn("ALL_PROXY", os.environ)
                self.assertNotIn("all_proxy", os.environ)
                for lb in ("localhost", "127.0.0.1", "::1"):
                    self.assertIn(lb, os.environ["NO_PROXY"])
                    self.assertIn(lb, os.environ["no_proxy"])
            self.assertEqual(os.environ["ALL_PROXY"], "socks5h://127.0.0.1:9050")

        with mock.patch.dict(os.environ, {
            "ALL_PROXY": "socks5h://127.0.0.1:9050",
        }, clear=True):
            with _chrome_proxy_env(None) as eff:
                self.assertEqual(eff, "socks5://127.0.0.1:9050")
                self.assertNotIn("ALL_PROXY", os.environ)

        with _chrome_proxy_env("socks5h://127.0.0.1:9050") as eff:
            self.assertEqual(eff, "socks5://127.0.0.1:9050")

    def test_detect_neterror_catches_chrome159_dom_error(self):
        fake = SimpleNamespace(
            current_url="http://192.0.2.1/html?v=x",
            execute_script=lambda _js: {"href": "chrome-error://chromewebdata/", "isErr": True, "code": "ERR_CONNECTION_REFUSED"},
        )
        res = _detect_neterror(fake)
        self.assertIsNotNone(res)
        self.assertIn("ERR_CONNECTION_REFUSED", res)

        healthy = SimpleNamespace(
            current_url="http://127.0.0.1:9191/ok",
            execute_script=lambda _js: {"href": "http://127.0.0.1:9191/ok", "isErr": False, "code": ""},
        )
        self.assertIsNone(_detect_neterror(healthy))

    def test_parse_extra_headers_and_max_confirmed_atomic_cap(self):
        hdrs = parse_extra_headers(["X-Lab-Auth: secret123", "Host: evil", "Cookie: a=b", "Authorization: Bearer tok"])
        self.assertEqual(hdrs, {"X-Lab-Auth": "secret123", "Authorization": "Bearer tok"})

        eng = BrowserConfirmationEngine(4, 1.0, _null_logger(), max_confirmed=1)
        pt = ParamPoint("http://t/x?q=1", "query", "q")
        barrier = threading.Barrier(4)

        def _hit(i):
            barrier.wait()
            eng._record(FindingKind.CONFIRMED_XSS, Task(pt, f"p{i}", "html"), f"http://t/x?q=p{i}", dialog_text="1")

        threads = [threading.Thread(target=_hit, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        confirmed = [f for f in eng.findings if f.kind == FindingKind.CONFIRMED_XSS]
        self.assertEqual(len(confirmed), 1)
        self.assertTrue(eng._stop_event.is_set())

    def test_encoding_probe_attr_uq_high_and_html_slash_noise_suppressed(self):
        sess = build_session(None, None, False)
        lg = _null_logger()
        _, f_uq = probe_encoding_matrix(ParamPoint(f"{self.base}/search?q=1", "query", "q"), {"attr-uq"}, sess, lg, timeout=5)
        self.assertTrue(f_uq and f_uq[0].severity == "HIGH")

        with mock.patch.object(sess, "get") as mget:
            def _resp(url, **_kw):
                from urllib.parse import parse_qs, urlsplit
                import html as htmlmod
                v = parse_qs(urlsplit(url).query).get("q", [""])[0]
                return SimpleNamespace(text=f"<p>{htmlmod.escape(v, quote=True)}</p>")
            mget.side_effect = _resp
            mat, f_safe = probe_encoding_matrix(ParamPoint(f"{self.base}/encoded?q=1", "query", "q"), {"html"}, sess, lg, timeout=5)
            self.assertEqual(mat["<"], "HTML_ENCODED")
            self.assertEqual(f_safe, [])

    def test_probe_snapshot_uses_clean_target_url_and_telegram_version(self):
        from reflectra import telegram_notify
        sess = build_session(None, None, False)
        snaps: dict = {}
        target = f"{self.base}/search?q=cleanval"
        probe_target(target, sess, _null_logger(), page_snapshots=snaps)
        self.assertEqual(snaps[target]["url"], target)
        self.assertNotIn("rfx", snaps[target]["url"])

        fake_eng = SimpleNamespace(findings=[], stats=SimpleNamespace(total_requests=0, total_errors=0, elapsed=0.0))
        summary = telegram_notify.build_summary_text(fake_eng, None, target)
        self.assertIn(f"v{VERSION}", summary)

    def test_crawl_site_bfs_safety_guards_and_cli_modes(self):
        pages = {
            "/": (
                "text/html",
                '<a href="/about">about</a>'
                '<a href="/logout">logout</a>'
                '<a href="/static/logo.png">logo</a>'
                '<a href="https://offsite.example.invalid/?q=1">ext</a>'
                '<a href="/redir-out">redir</a>'
                '<form method="POST" action="/mutate"><input name="x"></form>',
            ),
            "/about": (
                "text/html",
                '<a href="/contact">contact</a><a href="/search?q=1">s1</a><a href="/search?q=2">s2</a>',
            ),
            "/contact": (
                "text/html",
                '<form method="GET" action="/feedback"><input name="msg"><input type="password" name="pw"></form>'
                '<script src="/app.js"></script>',
            ),
            "/app.js": ("application/javascript", "const a = location.hash; el.innerHTML = a;"),
            "/search": ("text/html", "<p>search ok</p>"),
            "/feedback": ("text/html", "<p>feedback ok</p>"),
            "/robots.txt": ("text/plain", "Allow: /meta?k=1\n"),
            "/sitemap.xml": ("application/xml", ""),
        }
        hit_paths: list[str] = []

        class _CrawlHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                return

            def do_GET(self) -> None:
                sp = urlsplit(self.path)
                hit_paths.append(sp.path)
                if sp.path == "/redir-out":
                    self.send_response(302)
                    self.send_header("Location", "https://offsite.example.invalid/landing")
                    self.end_headers()
                    return
                ctype, body_s = pages.get(sp.path, ("text/html", "<html>not found</html>"))
                body = body_s.encode("utf-8")
                self.send_response(200 if sp.path in pages else 404)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                hit_paths.append("POST:" + urlsplit(self.path).path)
                self.send_response(200)
                self.end_headers()

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CrawlHandler)
        port = srv.server_address[1]
        base = f"http://127.0.0.1:{port}"
        pages["/sitemap.xml"] = (
            "application/xml",
            f'<urlset><url><loc>{base}/sm?id=9</loc></url></urlset>',
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            sess = build_session(None, None, False)
            sg = ScopeGuard(allow_rules=["127.0.0.1"])
            res = crawl_site([f"{base}/"], sess, scope_guard=sg, max_depth=3, max_pages=20, max_urls=30, include_meta=True)
            self.assertNotIn("/logout", hit_paths)
            self.assertNotIn("/static/logo.png", hit_paths)
            self.assertFalse(any(p.startswith("POST:") for p in hit_paths))
            self.assertTrue(any("/search?q=1" in u for u in res["urls"]))
            self.assertTrue(any("/feedback?msg=1" in u for u in res["urls"]))
            self.assertFalse(any("pw=" in u for u in res["urls"]))
            self.assertTrue(any("/meta?k=1" in u for u in res["urls"]))
            self.assertTrue(any("/sm?id=9" in u for u in res["urls"]))
            self.assertFalse(any("offsite.example.invalid" in u for u in res["urls"]))
            self.assertFalse(any("offsite.example.invalid" in p for p in res["pages_visited"]))
            self.assertIn(f"{base}/app.js", res["scripts"])

            # Depth 0 should stay on seed page only (never follow /about -> /contact)
            res_d0 = crawl_site([f"{base}/"], sess, scope_guard=sg, max_depth=0, max_pages=20, max_urls=30)
            self.assertEqual(len(res_d0["pages_visited"]), 1)

            # CLI --crawl-only writes discovered_urls to JSON and returns 0
            with tempfile.TemporaryDirectory() as td:
                out_json = str(Path(td) / "crawl.json")
                with redirect_stdout(io.StringIO()):
                    rc = cli_main([
                        "-u", f"{base}/",
                        "--crawl-only", "--crawl-depth", "3", "--dedup-params",
                        "--allow-scope", "127.0.0.1",
                        "--no-telegram", "--no-discord", "--no-banner",
                        "-o", out_json,
                    ])
                self.assertEqual(rc, 0)
                data = json.loads(Path(out_json).read_text(encoding="utf-8"))
                self.assertTrue(any("/feedback?msg=1" in u for u in data.get("discovered_urls", [])))
                self.assertTrue(any("/search?q=1" in u for u in data.get("discovered_urls", [])))
                self.assertFalse(any("/search?q=2" in u for u in data.get("discovered_urls", [])))

                # CLI --crawl --no-browser feeds crawled endpoints into probe & passive audit
                out_scan = str(Path(td) / "crawl_scan.json")
                with redirect_stdout(io.StringIO()):
                    rc2 = cli_main([
                        "-u", f"{base}/",
                        "--crawl", "--crawl-depth", "3", "--dedup-params", "--only-params",
                        "--allow-scope", "127.0.0.1",
                        "--audit-headers", "--no-browser",
                        "--no-telegram", "--no-discord", "--no-banner",
                        "-o", out_scan,
                    ])
                self.assertEqual(rc2, 0)
                sdata = json.loads(Path(out_scan).read_text(encoding="utf-8"))
                self.assertGreaterEqual(sdata["plan_stats"]["total_points"], 2)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_vapt_bug_bounty_html_report(self):
        fake_engine = SimpleNamespace(
            findings=[
                Finding(
                    FindingKind.CONFIRMED_XSS,
                    "http://127.0.0.1:9195/search?q=1",
                    "<marker>",
                    "http://127.0.0.1:9195/search?q=marker&api_key=SECRET_TOKEN_XYZ",
                    "html",
                    "1",
                ),
                Finding(
                    FindingKind.SINK_REACHABLE_LEAD,
                    "http://127.0.0.1:9195/dom?d=hi",
                    "m2",
                    "javascript:alert(1)",
                    "dom",
                    "",
                    "innerHTML",
                ),
                Finding(
                    FindingKind.SECURITY_HEADER_WEAKNESS,
                    "http://127.0.0.1:9195/search?q=1",
                    "",
                    "http://127.0.0.1:9195/search?q=1",
                    "csp",
                    "",
                    "Missing Content-Security-Policy header.",
                    severity="MEDIUM",
                    cwe="CWE-693",
                ),
            ],
            stats=SimpleNamespace(total_requests=3, total_errors=0, elapsed=1.2),
            discovered_urls=["http://127.0.0.1:9195/search?q=1", "http://127.0.0.1:9195/dom?d=hi"],
        )
        html_out = render_hacker_report(fake_engine, None, "http://127.0.0.1:9195/")
        for token in (
            "VAPT &amp; Bug Bounty Report",
            "Report ID: RFX-",
            "Overall Posture",
            "HIGH",
            "Findings by severity",
            "Findings by bug class",
            "Discovered Attack Surface",
            "VAPT-001",
            "CVSS 6.1",
            "CWE-79",
            "A03:2021",
            "Steps to Reproduce:",
            "Impact:",
            "Remediation:",
            "Remediation Roadmap",
            "copyPayload('poc-0', this)",
            "copyMarkdown('md-0', this)",
            "Print / Save PDF",
        ):
            self.assertIn(token, html_out)
        self.assertNotIn("SECRET_TOKEN_XYZ", html_out)
        self.assertNotIn("fonts.googleapis.com", html_out)
        self.assertNotIn('href="javascript:', html_out)

    def test_advanced_unlimited_crawl_js_mining_sitemap_index_and_loop_guard(self):
        self.assertTrue(_is_loop_path("http://127.0.0.1/a/b/a/b/a/b/a/b/end"))
        self.assertFalse(_is_loop_path("http://127.0.0.1/v1/org/team/project/item/123"))

        # Chain 7 hops deep (exceeds old max_depth=5 cap!) + JS routes + iframe + meta refresh + sitemapindex + POST form
        pages = {
            "/": (
                "text/html",
                '<a href="/d1">d1</a>'
                '<iframe src="/frame?f=1"></iframe>'
                '<div data-href="/data-route?x=1"></div>'
                '<meta http-equiv="refresh" content="0;url=/meta-redir?r=1">'
                '<form method="POST" action="/submit"><input name="note"></form>'
                '<script>fetch("/api/inline?k=1");</script>'
                '<script src="/bundle.js"></script>',
            ),
            "/bundle.js": ("application/javascript", 'axios.get("/api/hidden?id=2"); window.location="/from-js";'),
            "/d1": ("text/html", '<a href="/d2">d2</a>'),
            "/d2": ("text/html", '<a href="/d3">d3</a>'),
            "/d3": ("text/html", '<a href="/d4">d4</a>'),
            "/d4": ("text/html", '<a href="/d5">d5</a>'),
            "/d5": ("text/html", '<a href="/d6">d6</a>'),
            "/d6": ("text/html", '<a href="/d7?deep=yes">deep</a>'),
            "/d7": ("text/html", "<p>reached depth 7</p>"),
            "/frame": ("text/html", "<p>frame</p>"),
            "/data-route": ("text/html", "<p>data</p>"),
            "/meta-redir": ("text/html", "<p>meta</p>"),
            "/api/inline": ("application/json", "{}"),
            "/api/hidden": ("application/json", "{}"),
            "/from-js": ("text/html", "<p>js</p>"),
            "/sm-leaf": ("text/html", "<p>leaf</p>"),
            "/a/b/a/b/a/b/a/b/loop": ("text/html", "<p>loop</p>"),
        }

        class _AdvHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                return

            def do_GET(self) -> None:
                sp = urlsplit(self.path)
                port = self.server.server_address[1]
                base = f"http://127.0.0.1:{port}"
                if sp.path == "/robots.txt":
                    body = f"Sitemap: {base}/sitemap_index.xml\n".encode("utf-8")
                    ct = "text/plain"
                elif sp.path == "/sitemap_index.xml":
                    body = f'<sitemapindex><sitemap><loc>{base}/sm_child.xml</loc></sitemap></sitemapindex>'.encode("utf-8")
                    ct = "application/xml"
                elif sp.path == "/sm_child.xml":
                    body = f'<urlset><url><loc>{base}/sm-leaf?s=9</loc></url></urlset>'.encode("utf-8")
                    ct = "application/xml"
                else:
                    ct, s = pages.get(sp.path, ("text/html", "not found"))
                    body = s.encode("utf-8")
                self.send_response(200 if sp.path in pages or sp.path in ("/robots.txt", "/sitemap_index.xml", "/sm_child.xml") else 404)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _AdvHandler)
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            sess = build_session(None, None, False)
            sg = ScopeGuard(allow_rules=["127.0.0.1"])
            res = crawl_site(
                [f"{base}/"], sess, scope_guard=sg,
                max_depth=-1, max_pages=0, max_urls=0,
                include_meta=True, mine_js=True, threads=4,
            )
            eps = set(res["urls"])
            self.assertIn(f"{base}/d7?deep=yes", eps)
            self.assertIn(f"{base}/frame?f=1", eps)
            self.assertIn(f"{base}/data-route?x=1", eps)
            self.assertIn(f"{base}/meta-redir?r=1", eps)
            self.assertIn(f"{base}/api/inline?k=1", eps)
            self.assertIn(f"{base}/api/hidden?id=2", eps)
            self.assertIn(f"{base}/sm-leaf?s=9", eps)
            self.assertIn(f"{base}/from-js", set(res["all_routes"]))
            self.assertTrue(any(f"POST {base}/submit" in p for p in res["post_forms"]))
            self.assertGreaterEqual(len(res["pages_visited"]), 10)

            # Verify VAPT HTML renders POST Forms Inventory
            fake_eng = SimpleNamespace(
                findings=[],
                stats=SimpleNamespace(total_requests=0, total_errors=0, elapsed=0.0),
                discovered_urls=res["urls"],
                discovered_post_forms=res["post_forms"],
            )
            rep_html = render_hacker_report(fake_eng, None, base)
            self.assertIn("POST Forms Inventory", rep_html)
            self.assertIn("/submit", rep_html)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_false_positive_guards_v811(self):
        from reflectra.sinks import find_reachable_sinks

        # 1) sinks.py ignores HTML prose, attributes, bare $(, and JS comments
        self.assertEqual(find_reachable_sinks("<p>innerHTML = rfxmark123</p>", "rfxmark123"), [])
        self.assertEqual(find_reachable_sinks("<div data-x='rfxmark123'></div>", "rfxmark123"), [])
        self.assertEqual(find_reachable_sinks("<script>$(rfxmark123); // el.innerHTML = rfxmark123</script>", "rfxmark123"), [])
        self.assertEqual(find_reachable_sinks("<script>/* document.write(rfxmark123) */</script>", "rfxmark123"), [])
        hits = find_reachable_sinks("<script>el.innerHTML = rfxmark123;</script>", "rfxmark123")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].sink, "innerHTML")

        # 2) js_audit.py strips comments, drops source-less LOW leads, handles preceding handler .origin check
        self.assertEqual(
            audit_js_source(f"{self.base}/c.js", "// const s = location.hash; el.innerHTML = s;", "c.js"),
            [],
        )
        self.assertEqual(
            audit_js_source(f"{self.base}/n.js", "el.innerHTML = '<b>static</b>';", "n.js"),
            [],
        )
        pm_named_safe = audit_js_source(
            f"{self.base}/pm.js",
            "function onMsg(e){ if (e.origin !== 'https://app.example') return; } window.addEventListener('message', onMsg);",
            "pm.js",
        )
        self.assertFalse(any(f.kind == FindingKind.POSTMESSAGE_NO_ORIGIN for f in pm_named_safe))
        pm_loc_unsafe = audit_js_source(
            f"{self.base}/pm2.js",
            "const cur = location.origin; window.addEventListener('message', (e) => { eval(e.data); });",
            "pm2.js",
        )
        self.assertTrue(any(f.kind == FindingKind.POSTMESSAGE_NO_ORIGIN for f in pm_loc_unsafe))

        # 3) audit_headers.py does not emit INFO CONTENT_TYPE_RISK on reflected text/html
        html_hdrs = audit_response_headers(
            "https://app.example.com/search?q=1",
            {"Content-Type": "text/html; charset=utf-8", "X-Content-Type-Options": "nosniff"},
            has_reflection=True,
        )
        self.assertFalse(any(f.kind == FindingKind.CONTENT_TYPE_RISK for f in html_hdrs))

        # 4) probe.py treats application/json + nosniff reflection as NOT_REFLECTED
        sess = build_session(None, None, False)
        with mock.patch.object(sess, "get") as mget:
            def _json_resp(url, **_kw):
                q = parse_qs(urlsplit(url).query).get("q", [""])[0]
                return SimpleNamespace(
                    url=url,
                    status_code=200,
                    text=json.dumps({"echo": q}),
                    headers={"Content-Type": "application/json; charset=utf-8", "X-Content-Type-Options": "nosniff"},
                )
            mget.side_effect = _json_resp
            res_json = probe_target(f"{self.base}/api?q=test", sess, _null_logger())
            self.assertFalse(res_json[0].reflection.reflected)
            self.assertIn("nosniff", res_json[0].reflection.detail)

        # 5) discovery.extract_js_endpoints strips JS comments before mining
        js_eps = extract_js_endpoints(
            f"{self.base}/",
            '// fetch("/api/dead?a=1");\n/* axios.get("/api/old?b=2"); */\nfetch("/api/live?c=3");',
        )
        self.assertIn(f"{self.base}/api/live?c=3", js_eps)
        self.assertFalse(any("dead" in u or "old" in u for u in js_eps))

        # 6) browser.py suppresses site-native alerts firing on clean baseline load
        from selenium.common.exceptions import TimeoutException, UnexpectedAlertPresentException, WebDriverException
        from selenium.webdriver.support import expected_conditions as EC
        from selenium.webdriver.support.ui import WebDriverWait

        def _make_fake_driver(alert_map):
            state = {"pending": None}
            class _FakeAlert:
                def __init__(self, txt):
                    self.text = txt
                def accept(self):
                    state["pending"] = None
            class _FakeDriver:
                current_url = f"{self.base}/search?q=1"
                def get(self, url):
                    if "rfxbasecheck" in url:
                        state["pending"] = alert_map.get("base")
                    else:
                        state["pending"] = alert_map.get("payload")
                def execute_script(self, _js):
                    return {"href": self.current_url, "isErr": False, "code": ""}
                @property
                def switch_to(self):
                    return SimpleNamespace(alert=_FakeAlert(state["pending"]))
            def _wait_factory(_drv, _to):
                class _W:
                    def until(self, _cond):
                        if state["pending"] is None:
                            raise TimeoutException("no alert")
                        return _FakeAlert(state["pending"])
                return _W()
            return _FakeDriver(), _wait_factory

        # Site-native alert ("notice") also fires on clean baseline -> INCONCLUSIVE
        eng_fp = BrowserConfirmationEngine(1, 0.2, _null_logger(), probe_sinks=False)
        drv_fp, wf_fp = _make_fake_driver({"base": "notice", "payload": "notice"})
        pt = ParamPoint(f"{self.base}/search?q=1", "query", "q")
        with mock.patch.object(eng_fp.driver_pool, "acquire", return_value=drv_fp), \
             mock.patch.object(eng_fp.driver_pool, "release"), \
             mock.patch("reflectra.browser._load_selenium", return_value=(None, TimeoutException, UnexpectedAlertPresentException, WebDriverException, None, None, EC, wf_fp, None)):
            eng_fp.confirm_one(Task(pt, "<p>", "html"))
        self.assertEqual(len(eng_fp.findings), 1)
        self.assertEqual(eng_fp.findings[0].kind, FindingKind.INCONCLUSIVE)

        # Genuine XSS (baseline has no alert) -> CONFIRMED_XSS
        eng_ok = BrowserConfirmationEngine(1, 0.2, _null_logger(), probe_sinks=False)
        drv_ok, wf_ok = _make_fake_driver({"base": None, "payload": "rfx-ok"})
        with mock.patch.object(eng_ok.driver_pool, "acquire", return_value=drv_ok), \
             mock.patch.object(eng_ok.driver_pool, "release"), \
             mock.patch("reflectra.browser._load_selenium", return_value=(None, TimeoutException, UnexpectedAlertPresentException, WebDriverException, None, None, EC, wf_ok, None)):
            eng_ok.confirm_one(Task(pt, "<p>", "html"))
        self.assertEqual(len(eng_ok.findings), 1)
        self.assertEqual(eng_ok.findings[0].kind, FindingKind.CONFIRMED_XSS)

    def test_v81_polishing_dialog_norm_isolation_fallback_and_spa(self):
        from reflectra.browser import _dialogs_match_baseline, normalize_dialog_text
        from reflectra.models import ProbeState, ReflectionResult
        from reflectra.planner import plan_tasks
        from reflectra.probe import ProbeResult

        # 1) Normalized dynamic site-native alert suppression (never suppresses bare numbers unless exact)
        self.assertEqual(normalize_dialog_text("Session expires in 59s at 13:34:01"), "Session expires in <NUM>s at <TIME>")
        self.assertTrue(_dialogs_match_baseline("Session expires in 59s", "Session expires in 58s"))
        self.assertTrue(_dialogs_match_baseline("Notice 2026-12-26T10:00:00Z", "Notice 2026-12-26T10:05:12Z"))
        self.assertTrue(_dialogs_match_baseline("1", "1"))
        self.assertFalse(_dialogs_match_baseline("1", "2"))
        self.assertFalse(_dialogs_match_baseline("42", "99"))

        # 2) Cross-task driver isolation drains stray alert and resets to about:blank before release
        nav_log: list[str] = []
        alert_accepted = {"n": 0}
        from selenium.common.exceptions import TimeoutException, UnexpectedAlertPresentException, WebDriverException
        from selenium.webdriver.support import expected_conditions as EC

        class _IsoAlert:
            text = "stray"
            def accept(self):
                alert_accepted["n"] += 1

        class _IsoDriver:
            current_url = f"{self.base}/search?q=1"
            def get(self, url):
                nav_log.append(url)
            def execute_script(self, _js):
                return {"href": self.current_url, "isErr": False, "code": ""}
            @property
            def switch_to(self):
                return SimpleNamespace(alert=_IsoAlert())

        def _no_alert(_d, _t):
            class _W:
                def until(self, _c):
                    raise TimeoutException("none")
            return _W()

        eng_iso = BrowserConfirmationEngine(1, 0.1, _null_logger(), probe_sinks=False)
        pt = ParamPoint(f"{self.base}/search?q=1", "query", "q")
        with mock.patch.object(eng_iso.driver_pool, "acquire", return_value=_IsoDriver()), \
             mock.patch.object(eng_iso.driver_pool, "release") as mrel, \
             mock.patch("reflectra.browser._load_selenium", return_value=(None, TimeoutException, UnexpectedAlertPresentException, WebDriverException, None, None, EC, _no_alert, None)):
            eng_iso.confirm_one(Task(pt, "probe", "html"))
        self.assertGreaterEqual(alert_accepted["n"], 1)
        self.assertEqual(nav_log[-1], "about:blank")
        self.assertEqual(mrel.call_count, 1)

        # 3) Opt-in --max-fallback-payloads bounds AMBIGUOUS/FALLBACK without breaking default full coverage
        payloads = [f"p{i}" for i in range(10)]
        amb_res = {pt.base_url: [ProbeResult(pt, ReflectionResult("m", ProbeState.AMBIGUOUS))]}
        tasks_full, _ = plan_tasks(amb_res, payloads, max_payloads_per_point=2, skip_unreflected=False, logger=_null_logger())
        self.assertEqual(len(tasks_full), 10)
        tasks_cap, _ = plan_tasks(amb_res, payloads, max_payloads_per_point=2, skip_unreflected=False, logger=_null_logger(), max_fallback_payloads=3)
        self.assertEqual(len(tasks_cap), 3)

        # 4) SPA route extraction (JSON-escaped slashes, router path, Next.js page key) + structured post_form_specs
        spa_js = r'const a="\/api\/v1\/items?k=1"; const routes=[{path:"/dashboard"},{page:"/checkout"}];'
        spa_eps = extract_js_endpoints(f"{self.base}/", spa_js)
        self.assertIn(f"{self.base}/api/v1/items?k=1", spa_eps)
        self.assertIn(f"{self.base}/dashboard", spa_eps)
        self.assertIn(f"{self.base}/checkout", spa_eps)

        art = extract_page_artifacts(f"{self.base}/", '<form method="POST" action="/save"><input name="title"><input name="body"></form>')
        self.assertEqual(art["post_form_specs"], [{"method": "POST", "action": f"{self.base}/save", "params": ["title", "body"]}])


if __name__ == "__main__":
    unittest.main()
