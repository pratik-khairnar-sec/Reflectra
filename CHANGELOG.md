# Changelog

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
