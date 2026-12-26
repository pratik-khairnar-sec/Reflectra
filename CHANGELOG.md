# Changelog

## v8.1.0 — Unlimited BFS Crawler, Passive Analyzers, Chrome 159 Proxy/CDP Fixes & Full VAPT Report

Major additive release introducing an unlimited concurrent same-origin BFS crawler, passive security-header/JS/encoding analyzers, full bug-bounty/VAPT HTML reports, proxy/CDP hardening for Chrome 159, and `94` CLI options (`113` flags/aliases).

### Added
- **Advanced Unlimited Same-Origin BFS Crawler (`reflectra/discovery.py`)**: `--crawl`, `--crawl-only`, `--crawl-depth` (`-1` = unlimited, `0` = seed only), `--max-pages` (`0` = unlimited), `--max-discovered` (`0` = unlimited), `--crawl-threads` (`4`, `1..16`), `--no-js-mine`, and `--dedup-params`. Extracts HTML links, `<iframe>`, `<frame>`, `<meta refresh>`, `<base>`, `formaction`, `data-*` route attrs, hash SPA routes, GET `<form>` (including hidden fields), inline/external JS routes (`fetch`, `axios`, `XHR`, `$.get`, route literals), `/robots.txt` (`Allow`/`Disallow`/`Sitemap:`), and recursive `<sitemapindex>`. Passively inventories `POST` forms (never submitted), guards against broken relative-link loops, enforces same-origin + `ScopeGuard` deny-wins, and skips destructive/logout paths and static assets.
- **Passive & Benign Analyzers (`reflectra/audit_headers.py`, `reflectra/js_audit.py`, `reflectra/encoding_probe.py`)**: `--audit-headers` (CSP, `nosniff`, `XFO`, `HSTS`, `Referrer-Policy`, cookie flags without leaking values, `CONTENT_TYPE_RISK`), `--audit-js` / `--dom` / `--postmessage` (DOM sources/sinks, raw-HTML framework directives, `postMessage` missing `.origin`, `_blank` missing `noopener`), and `--probe-encoding` (benign single-char `< > " ' / \` output-encoding matrix).
- **Full VAPT & Bug Bounty HTML Report (`reflectra/hacker_report.py`)**: Report ID (`RFX-...`), overall risk posture badge, dual inline SVG charts (Severity Distribution + Vulnerability Class), **Discovered Attack Surface** & **POST Forms Inventory**, `VAPT-###` cards with baseline CVSS v3.1 score/vector, CWE links, OWASP Top 10 (2021), parameter extraction, collapsible Steps to Reproduce / Impact / Remediation, one-click `copy payload` & `copy bug-bounty MD`, live Severity/Kind/Search filters, Remediation Roadmap, `@media print` PDF styling, and deterministic secret redaction.
- **New CLI Flags & Interactive Wizard (`reflectra/cli.py`, `reflectra/wizard.py`)**: Added `-b/--browsers`, `--wait`, `--no-browser`, `--show-browser`, `--only-params`, `--no-query`, `--no-fragment`, `--no-ext`, `--params`, `--all-payloads`, `--keep-going`, `--fixed-ua`, `--setup-telegram`, `--no-telegram`, `--setup-discord`, `--no-discord`, `--discord-webhook`, `--crawl*`, plus interactive unlimited crawl prompts in `STEP 2`.
- **Tests (`tests/test_v81_analyzers.py`)**: Added unit, loopback, proxy-isolation, CDP header, neterror DOM, atomic cap, depth-7 crawl, JS mining, sitemap index, and VAPT HTML report tests (**`88/88` passing** on WSL2 Kali).

### Added & Hardened (v8.1.0 Precision & Isolation Polish)
- **Normalized dynamic baseline dialog suppression (`reflectra/browser.py`)**: Collapses ISO timestamps, `HH:MM:SS` clocks, UUIDs, long hex tokens, and digit runs via `normalize_dialog_text()` so dynamic site-native alerts downgrade to `INCONCLUSIVE`, while bare numeric alerts (`1` vs `2`) are never suppressed unless exact strings match.
- **Cross-task WebDriver isolation (`reflectra/browser.py`)**: Drains stray pending alerts and navigates reused drivers to `about:blank` before pool release so delayed alerts from task N cannot bleed into task N+1.
- **Opt-in fallback queue cap (`reflectra/planner.py`, `reflectra/cli.py`)**: Added `--max-fallback-payloads N` (`0` = full coverage default, preserving existing coverage guarantees) to bound `AMBIGUOUS` / probe-failed browser queues deterministically when needed.
- **Enhanced static SPA route mining & structured POST specs (`reflectra/discovery.py`)**: Unescapes JSON-escaped slashes (`\/api\/...`), matches router `path`/`route`/`pathname`/`page`/`to`/`href` literals, and emits `post_form_specs` alongside `post_forms`.

### Removed (Repository Cleanup)
- Removed `Dockerfile`, `.dockerignore`, and `.github/workflows/publish-package.yml` (GHCR workflow), plus Docker/GHCR references in `README.md` and `docs/index.html`, and added local Docker/lab ignore rules to `.gitignore` so container/lab files are never uploaded to GitHub.

### Fixed (v8.1.0 False-Positive Hardening)
- **`reflectra/browser.py` (site-native dialog suppression)**: Added lazy baseline dialog check (`_baseline_dialogs`) triggered only when a candidate alert fires; loads the endpoint with benign marker `rfxbasecheck` once per `base_url` and downgrades identical site-native dialogs from `CONFIRMED_XSS` to `INCONCLUSIVE`.
- **`reflectra/sinks.py`**: Restricted DOM-sink lead scanning strictly to comment-stripped `<script>` block bodies with statement-bounded regexes (`[^;\r\n]{1,200}`); removed overly broad bare `$(` token and prose/attribute false positives.
- **`reflectra/js_audit.py`**: Stripped JS line/block comments before scanning, dropped source-less `LOW` `STATIC_DOM_LEAD` noise, and added preceding named-handler event `.origin` lookback (without letting unrelated `location.origin` suppress missing handler checks).
- **`reflectra/audit_headers.py`**: Removed noisy `INFO` `CONTENT_TYPE_RISK` emitted on normal reflected `text/html` pages while keeping `MEDIUM` alerts for reflected non-HTML (`json`/`javascript`/`text/plain`) without `nosniff`.
- **`reflectra/probe.py`**: Classified reflected JSON responses (`application/json`, `application/ld+json`, `+json`) carrying `X-Content-Type-Options: nosniff` as `NOT_REFLECTED` with explanatory detail.
- **`reflectra/discovery.py`**: Stripped JS comments inside `extract_js_endpoints()` before route mining.
- **`tests/test_v81_analyzers.py`**: Added `test_false_positive_guards_v811` covering all six guards (**`89/89` passing** on WSL2 Kali).

### Fixed
- **`reflectra/browser.py` (`ERR_TUNNEL_CONNECTION_FAILED` & Chrome 159 neterror detection)**: Added `normalize_chrome_proxy()` (`socks5h://` → `socks5://`, `socks4a://` → `socks4://`) and `_chrome_proxy_env()` (strips `ALL_PROXY`/`all_proxy` during Chrome launch so Chromium never sends HTTP `CONNECT` to Tor SOCKS5 ports, while keeping `localhost,127.0.0.1,::1` in `NO_PROXY` for Selenium loopback RPC). Added DOM/JS `_detect_neterror()` catching Chrome 159 neterror pages even when `driver.current_url` stays on the target URL.
- **`reflectra/browser.py` (CDP `-H` headers & atomic stop caps)**: Forwarded `-H` custom headers into Chrome via CDP `Network.setExtraHTTPHeaders` (values never logged) and serialized `--max-confirmed` / `--stop-target-on-confirm` checks inside `self._lock` to prevent concurrent overshoot. Added serialized init lock and fail-fast abort after consecutive driver acquisition failures.
- **`reflectra/encoding_probe.py`**: Fixed `"attr-unquoted"` → `"attr-uq"` mismatch (critical raw chars now report `HIGH`), and suppressed noisy `LOW` findings for raw `/` and `\` in pure `html` text context.
- **`reflectra/probe.py`**: Stored clean target URL in `page_snapshots` when `resp.url` shares `(scheme, netloc, path)` so header findings no longer stamp ephemeral `rfx...` probe markers.
- **`reflectra/cli.py` & `reflectra/report.py`**: Ensured `--blind-only` calls `deliver_results()` (writes report + `scan_complete` audit event), exposed `discovered_urls` & `discovered_post_forms` in JSON/HTML reports, removed duplicate `[i] Report saved to` log line, and warned when `--max-payloads-per-point` meets `ambiguous`/`fallback` points.
- **`reflectra/telegram_notify.py`**: Replaced hardcoded `v8.0.0` with `f"v{VERSION}"`.
- **`docs/CLI_REFERENCE.md`**: Regenerated from `build_arg_parser()` with sanitized default payload path (`reflectra/payloads/xss.txt`).

---

## v8.0.0 — Enterprise Safety, Governance, Exporters, Lazy Browser & Obsidian Pro UI

Major additive release preserving 100% of `v7.0.0` flags, defaults, and browser-confirmation semantics while introducing `reflectra/enterprise.py`, lazy Selenium loading, hardened reporting/notifications, packaging fixes, Docker/GHCR publishing, and Obsidian Pro terminal/web UI.

### Added
- **Single-source versioning & lazy Selenium loading (`reflectra/version.py`, `reflectra/browser.py`)**: `--version`, `--help`, `--doctor`, `--self-test`, `--dry-run`, and `--verify-audit` run cleanly even without Chrome/Selenium installed.
- **Scope, pacing & resilience (`reflectra/enterprise.py`)**: `ScopeGuard` (`--allow-scope`, `--deny-scope`, `--scope-file`, deny-wins CIDR/wildcard), global `RateLimiter` (`--rate-limit`, `--delay`, `--jitter`), hard safety budgets (`--max-requests`, `--max-duration`, `--max-errors`), per-host `CircuitBreaker` (`--circuit-breaker`, `--circuit-cooldown`), and `--stop-target-on-confirm`.
- **Importers & checkpointing**: Stdin piping (`-f -`), raw Burp/ZAP HTTP requests (`-r`, `--request-scheme`), `.har` captures (`--from-har`), OpenAPI 3.x / Swagger 2.0 JSON (`--from-openapi`, `--openapi-base-url`), `--dry-run --json`, and atomic SHA-256 `CheckpointStore` (`--checkpoint`, `--resume`).
- **Exporters, diffing & audit trail**: `SARIF 2.1.0` (`--sarif-report`, `CWE-79`), `JUnit XML` (`--junit-report`), streaming `JSONL` (`--jsonl-report`), `Markdown` (`--md-report`), regression diffing (`--compare`), and SHA-256 hash-chained redacted audit log (`--audit-log`, `--verify-audit`).
- **Profiles, webhooks, diagnostics & UI**: Credential-free `--profile` / `--save-profile`, cookie/header-free Slack/Discord/Teams webhooks (`--webhook-url`, `--webhook-kind`), `--doctor`, offline `127.0.0.1:0` `--self-test`, pure-stdlib ANSI `--tui`, violet-to-cyan slant banner, rounded `STEP 1–6` wizard, and `ui_safe()` Windows `cp1252` fallback.
- **Packaging, container & docs**: `MANIFEST.in` + `share/reflectra/payloads` wheel bundling, `LEGAL_NOTICE.md`, `Dockerfile`, `.dockerignore`, `.github/workflows/publish-package.yml` (GHCR), `.github/dependabot.yml`, `assets/reflectra-banner.svg`, `docs/ARCHITECTURE.md`, source-generated `docs/CLI_REFERENCE.md` (`64` flags), and upgraded `docs/index.html`.
- **Tests**: Added `tests/test_v8_features.py` (`15` tests; `60/60` passing on WSL2 Kali, `15/15` passing on Windows `cp1252` without Selenium).

### Fixed
- **`reflectra/telegram_notify.py`**: Sanitized whitespace/newlines and stray `bot` prefix (prevents HTTP 404), validated token shape before network calls, and HTML-escaped `target_label` / XSS URLs under `parse_mode="HTML"`.
- **`reflectra/hacker_report.py`**: Removed external Google Font CDN `@import`, added inline zero-CDN SVG breakdown chart + search/kind filter, guarded `<a href>` schemes to `http://`/`https://`, and replaced implicit global `event.target` with `copyPayload(id, this)`.
- **`reflectra/browser.py`**: `run_blind_injection()` now honors `cookies`, `insecure`, `proxy`, `rate_limiter`, `safety_budget`, and `circuit_breaker`.
- **`reflectra/enterprise.py`**: Normalized `\r\r\n` / `\r\n` / `\r` via raw bytes in `parse_raw_http_request()` for cross-platform Burp request files.
- **CI matrix**: Excluded unavailable Python `3.9` on `ubuntu-latest` (`Ubuntu 26.04`) while keeping `3.9–3.13` on `windows-latest`; added `--doctor --json`, `--self-test --json`, and `test_v8_features.py`.

---

## v7.0.0 — Modern Packaging, CI/CD & Community Standards

Major release elevating Reflectra to modern Python package standards, automated multi-platform CI/CD, and open source community infrastructure.

### Added
- **PEP 517/621 Packaging (`pyproject.toml`)**: Full metadata, classifiers, dependencies, dev extras, and standard build backend (`setuptools.build_meta`).
- **Global CLI Command**: Direct terminal execution via `reflectra` command installed into environment path (`console_scripts` entrypoint `reflectra.cli:main`).
- **Package Module Execution**: `python -m reflectra` support via `reflectra/__main__.py`.
- **Automated CI/CD Workflow (`.github/workflows/ci.yml`)**: Continuous integration testing matrix across Python 3.9, 3.10, 3.11, 3.12, and 3.13 on both Ubuntu and Windows runners.
- **Repository Health & Governance**:
  - `CONTRIBUTING.md`: Development environment setup, coding guidelines, testing protocols, and PR workflows.
  - `CODE_OF_CONDUCT.md`: Contributor Covenant v2.1 code of conduct.
  - `SECURITY.md`: Vulnerability disclosure policy and security contacts.
  - `.github/ISSUE_TEMPLATE/`: Bug report and Feature request templates.
  - `.github/pull_request_template.md`: Standardized PR checklist and validation requirements.
  - `.gitattributes`: Normalized LF/CRLF text line endings across Unix and Windows environments.
- **Expanded Test Suite**: Extended automated unit and integration tests to 45 tests, all deterministically passing.

### Changed
- Synchronized package version to `7.0.0` across `browser.py`, `__init__.py`, `cli.py`, and `pyproject.toml`.
- Updated User-Agent header in `reflectra/probe.py` to `Reflectra/7.0.0`.
- Modernized `README.md` with Shields.io badges, ASCII banner, Mermaid execution pipeline, comparison matrix, and installation guide.

---

Builds on v2.0.0's architecture without touching the detection core (`browser.py`'s `confirm_one`/`DriverPool` logic is unchanged from v2.0.0). This release is about making the tool fast to pick up and demo-ready, not about changing what "confirmed" means.

### Added
- `reflectra/wizard.py`: interactive one-click mode — run `python3 reflectra.py` with no arguments and get a numbered, colorized 6-step prompt flow (target, speed, auth, stop condition, blind XSS, Telegram) instead of needing to remember CLI flags. Every question has a sensible default.
- `reflectra/config.py`: persistent local Telegram credential storage (`~/.reflectra/config.json`, `chmod 600`) — token/chat ID are asked once, ever; every future run (wizard or plain CLI) auto-delivers without re-asking. `--forget-telegram` clears it.
- `reflectra/naming.py`: reports are now **always** saved — if `-o` isn't given, an HTML report auto-saves into `./reports/`, named after the target and a timestamp (e.g. `reports/reflectra_target-tld_20260929-141501.html`).
- `--max-confirmed N`: stop the scan after N confirmed XSS findings (cancels remaining queued browser tasks, not just future ones not yet picked up). Wizard default is `5`. `--stop-on-first-confirmed` kept as shorthand for `N=1`.
- `reflectra/banner.py`: live, per-finding colorized terminal feed as results come in (green=confirmed, amber=sink-lead, cyan=blind, red=error), plus a colorized results table before the final summary.
- `reflectra/hacker_report.py`: every finding URL is now a real `target="_blank"` link for manual proof-of-concept verification, confirmed findings have a one-click "copy payload" button, and a card/table view toggle switches between the grouped-by-bug-class layout and a flat table — same data, either layout.
- On `Ctrl+C`, results gathered so far are always written to a report and delivered to Telegram (if configured) before exiting, same as a normal completion.

### Changed
- `BrowserConfirmationEngine.__init__` gained `max_confirmed: Optional[int]` (general form) alongside the existing `stop_on_first_confirmed: bool` (now an alias for `max_confirmed=1`) and `on_finding: Optional[callable]` (live UI callback). All three are additive, default-off/`None`, and do not change behavior for any existing caller that doesn't set them.
- `deliver_results()` in `reflectra.py` no longer has a "no report" branch — a report path is always resolved (explicit `-o`, or auto-named) before rendering, so Telegram delivery (when configured) always has a file to attach.

### Testing added this release
- `tests/test_unit.py` grew from 24 to 35 tests: stop-on-first/`max_confirmed` threshold behavior (confirms it does *not* stop early at 1-4 confirmed when the threshold is 5), `on_finding` callback invocation and exception-safety, and `reflectra/naming.py` path generation (directory creation, slug sanitization, multi-target labels).
- Wizard flow and `deliver_results()` auto-naming verified end-to-end with simulated input and synthetic findings — confirmed the report file is actually written with the target name embedded, not just that a path string is returned.

### Known limitations (unchanged from v2.0.0, still honest)
- The actual browser-confirmation path (`browser.py`) has still not been executed against a real Chrome instance in the environment this was built in — no Chrome/Chromium binary available there. Logic is unchanged from the v2.0.0 code that was structurally reviewed against the original working v1 engine; run `tests/test_legacy_engine_compatibility.py` yourself on a machine with Chrome installed before treating it as verified.
- No CSP-awareness, no WAF/rate-limit backoff (see README Roadmap).
- Context classifier is heuristic; `AMBIGUOUS`/misclassification always falls back to full coverage rather than being resolved more precisely.

## v2.0.0 — Reflectra (initial architecture)

Renamed from Reflectra-XSS, restructured from one ~600-line script into a package. `reflectra/browser.py` is the preserved v1 detection core — not reimplemented — with every other module built additively around it.

### Added
- `reflectra/browser.py`: original v1 `DriverPool` and `_check_injection` confirmation logic, restructured into `BrowserConfirmationEngine`, preserved as the detection core — not reimplemented.
- `reflectra/models.py`: explicit `ProbeState` enum (`REFLECTED`/`AMBIGUOUS`/`NOT_REFLECTED`/`TIMEOUT`/`CONNECTION_ERROR`/`HTTP_ERROR`) and `FindingKind` enum (`CONFIRMED_XSS`/`SINK_REACHABLE_LEAD`/`BLIND_INJECTION`/`ERROR`/`INCONCLUSIVE`).
- `reflectra/probe.py`: real-HTTP phase-1 reflection probing with explicit failure-state classification (never conflates a timeout with "not reflected").
- `reflectra/planner.py`: fallback-safe payload selection — prioritizes on confident context, but only ever *reorders*; only an explicit `--max-payloads-per-point` cap can reduce coverage, and probe failures (`TIMEOUT`/`CONNECTION_ERROR`/`HTTP_ERROR`/`AMBIGUOUS`) always yield full, uncapped coverage.
- `reflectra/sinks.py`: DOM-sink static analysis, reported as `SINK_REACHABLE_LEAD` (unconfirmed), never conflated with `CONFIRMED_XSS`.
- `reflectra/blind.py`: blind/stored XSS payload injection against an external, user-supplied OOB collector.
- `--cookie` / `--header` authenticated scanning, applied consistently to both the probe session and the browser driver; secret values masked in verbose logs.
- `--no-context-filter`, `--max-payloads-per-point`, `--skip-unreflected`, `--blind-url`, `--blind-only`, `--insecure` CLI flags — every one verified working against real `argparse --help` output.
- Test suite: `tests/test_unit.py` (24 tests), `tests/test_integration_probe.py` (10 tests, real local HTTP server), `tests/test_legacy_engine_compatibility.py` (10-case browser compatibility checklist, Chrome-gated).
- `tests/fixtures/fixture_server.py`: dependent-free local vulnerable test app with deterministic HTML/attribute/script/DOM-only/escaped reflection cases, for testing without relying on a third-party target.

### Changed
- Project renamed Reflectra-XSS → Reflectra; restructured from one ~600-line script into a package. `browser.py` is the preserved detection core; every other module is additive orchestration around it.
- Report schema now distinguishes `CONFIRMED_XSS` from `SINK_REACHABLE_LEAD` from `BLIND_INJECTION` from `ERROR` — previously v1 only had implicit "vulnerable" vs. "not vulnerable, or errored" states, with errors under-visible in the summary.

### Improved
- Default behavior favors coverage over aggression: `--max-payloads-per-point` now defaults to `0` (no cap) rather than the earlier draft's default of 150 — every payload still runs, context detection only changes ordering unless the user explicitly opts into a smaller cap.
- Probe failures (network timeout, connection refused, 5xx) are structurally incapable of being read as "not reflected" — they route through a dedicated `FALLBACK_STATES` set in `planner.py` that always yields full payload coverage for that point.

### Fixed
- **Driver-acquisition failures now produce a `FindingKind.ERROR`** (previously: a failure inside `DriverPool.acquire()` — e.g. no Chrome binary, no network to fetch chromedriver — only incremented an internal counter with no corresponding `Finding`, so the scan summary could show `Errors: 0` / `Confirmed: 0` even when the browser layer never actually ran. Caught during this project's own live CLI dry-run testing; fixed in `browser.py::confirm_one` and reflected in `report.py`'s summary line, which now takes `max(finding_count, stats.total_errors)` as an additional safety net.
- Earlier draft's `context.py::select_payloads()` *filtered* non-matching payloads outright on confident context detection. Replaced with `planner.py::select_for_point()`, which *reorders* and only truncates via an explicit user-controlled cap — this was the actual architectural regression flagged in review, now corrected.

### Known limitations
- Browser-confirmation path (`browser.py`) is unit/structurally reviewed and unchanged in logic from the tested-working v1 engine, but has **not** been executed end-to-end against a real Chrome instance in this development environment. Treat as unverified until you run `tests/test_legacy_engine_compatibility.py` yourself.
- No CSP-awareness, no WAF/rate-limit backoff (see README Roadmap).
- Context classifier is heuristic; `AMBIGUOUS`/misclassification always falls back to full coverage rather than being resolved more precisely.

## v1.0.0 — Reflectra-XSS (original)

Single-file scanner (`reflectra_xss.py`, preserved unmodified as `legacy_reflectra_xss.py`):
- Selenium + headless Chrome, `DriverPool` for driver reuse across threads
- Injects every payload into every query/fragment parameter of every target (exhaustive, O(targets × payloads))
- Confirms via native JS dialog (`alert`/`confirm`/`prompt`) detection
- JSON / HTML / TXT reports
- ~2,600 curated payloads (`payloads/xss.txt`)
- Threaded via `ThreadPoolExecutor`, `--threads` configurable
