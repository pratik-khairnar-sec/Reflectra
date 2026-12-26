<p align="center">
  <img src="assets/reflectra-banner.svg" alt="Reflectra v8.1.0 — Context-Aware XSS Scanner, Unlimited BFS Crawler & VAPT Reporting" width="100%">
</p>

<p align="center">
  <a href="https://github.com/pratik-khairnar-sec/Reflectra/actions/workflows/ci.yml"><img src="https://github.com/pratik-khairnar-sec/Reflectra/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI Status"></a>
  <a href="https://github.com/pratik-khairnar-sec/Reflectra/releases/tag/v8.1.0"><img src="https://img.shields.io/badge/Release-v8.1.0--Stable-00E5C3?style=flat-square&logo=github" alt="Release v8.1.0"></a>
  <img src="https://img.shields.io/badge/Python-3.9%E2%80%933.14-38BDF8?style=flat-square&logo=python&logoColor=white" alt="Python 3.9-3.14">
  <img src="https://img.shields.io/badge/CLI_Options-94_(113_Flags)-A78BFA?style=flat-square" alt="94 CLI Options (113 Flags)">
  <img src="https://img.shields.io/badge/Exporters-7_Formats-00E5C3?style=flat-square" alt="7 Exporters">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-64748B?style=flat-square" alt="MIT License"></a>
</p>

<p align="center">
  <a href="https://pratik-khairnar-sec.github.io/Reflectra/"><img src="https://img.shields.io/badge/Live_Docs-GitHub_Pages-00E5C3?style=for-the-badge&logo=googlechrome&logoColor=06090F" alt="Live Docs"></a>
  <a href="docs/ARCHITECTURE.md"><img src="https://img.shields.io/badge/Architecture-Pipeline_Guide-8B5CF6?style=for-the-badge" alt="Architecture"></a>
  <a href="docs/CLI_REFERENCE.md"><img src="https://img.shields.io/badge/CLI_Reference-94_Options-38BDF8?style=for-the-badge" alt="CLI Reference"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-Policy-10B981?style=for-the-badge" alt="Security Policy"></a>
</p>

> **Reflectra v8.1.0** is a context-aware Cross-Site Scripting (XSS) detection, passive security-audit, and same-origin discovery framework for authorized security assessments. It combines explicit HTTP reflection probing, an unlimited concurrent same-origin BFS crawler (`HTML` + `JS` route mining + recursive `sitemapindex`), passive header/JS/encoding analyzers, proxy-hardened headless Chrome confirmation (with CDP `-H` headers), `ScopeGuard`, hard safety budgets, atomic checkpoint/resume, hash-chained audit logging, and 7 redacted report exporters including a full VAPT & Bug Bounty HTML report.

---

## Navigation

- [Highlights (v8.1.0)](#highlights-v810)
- [Quick Start & Container](#quick-start--container)
- [Architecture & Modules](#architecture--modules)
- [Core Workflows](#core-workflows)
- [Exporters & Privacy](#exporters--privacy)
- [Verified Testing & CI](#verified-testing--ci)
- [Known Limitations](#known-limitations)
- [Documentation & Governance](#documentation--governance)
- [Legal & Author](#legal--author)

---

## Highlights (v8.1.0)

- **Advanced unlimited same-origin BFS crawler (`reflectra/discovery.py`):** `--crawl` / `--crawl-only` with unlimited defaults (`--crawl-depth -1`, `--max-pages 0`, `--max-discovered 0`, `--crawl-threads 4`). Extracts links from HTML (`<a>`, `<area>`, `<link>`, `<iframe>`, `<frame>`, `<meta refresh>`, `<base>`, `data-*`, `formaction`, GET `<form>` including hidden fields), mines inline & external `.js` bundles (`fetch`, `axios`, `XHR`, `$.get`, route strings), follows `/robots.txt` (`Sitemap:`) & `<sitemapindex>`, inventories `POST` forms passively (never submitted), guards against broken relative-link loops, and enforces same-origin + `ScopeGuard` deny-wins.
- **Passive & benign analyzers:** `--audit-headers` (CSP, `nosniff`, `XFO`, `HSTS`, `Referrer-Policy`, `Set-Cookie` flags without leaking values, `CONTENT_TYPE_RISK`), `--audit-js` (`DOM` sources/sinks, raw-HTML framework directives, `postMessage` missing `.origin`, `_blank` missing `noopener`), and `--probe-encoding` (benign single-char `< > " ' / \` encoding matrix including `attr-uq` critical detection).
- **Full VAPT & Bug Bounty HTML report (`reflectra/hacker_report.py`):** Zero-CDN Obsidian Pro report with Report ID (`RFX-...`), overall risk posture, dual inline SVG charts (Severity Distribution + Vulnerability Class), **Discovered Attack Surface** & **POST Forms Inventory**, `VAPT-###` cards with baseline CVSS v3.1 score/vector, CWE, OWASP Top 10 (2021), parameter extraction, collapsible Steps to Reproduce / Impact / Remediation, one-click `copy payload` & `copy bug-bounty MD`, live Severity/Kind/Search filters, Remediation Roadmap, Print-to-PDF CSS, and deterministic secret redaction.
- **Proxy, CDP & Chrome 159 hardening (`reflectra/browser.py`):** Auto-normalizes `socks5h://` → `socks5://` and `socks4a://` → `socks4://`, isolates `ALL_PROXY`/`all_proxy` during Chrome launch (prevents Chromium `ERR_TUNNEL_CONNECTION_FAILED`), enforces `localhost,127.0.0.1,::1` in `NO_PROXY` (protects Selenium loopback RPC), detects Chrome 159 neterror pages via DOM/JS (`location.href` / `.neterror` / `#main-frame-error`), forwards `-H` headers via CDP `Network.setExtraHTTPHeaders`, serializes driver init with fail-fast abort, and enforces atomic `--max-confirmed` / `--stop-target-on-confirm` locking.
- **Scope, governance & UI:** `ScopeGuard` (exact, `*.wildcard`, CIDR, deny-wins), `RateLimiter`, `SafetyBudget`, `CircuitBreaker`, `CheckpointStore` (`--checkpoint`, `--resume`), hash-chained `--audit-log` (`--verify-audit`), importers (`-f -`, `-r`, `--from-har`, `--from-openapi`), `SARIF 2.1.0` / `JUnit XML` / `JSONL` / `Markdown`, interactive wizard with full unlimited crawl prompts, `--tui`, and `ui_safe()` Windows `cp1252` fallback.

---

## Quick Start & Container

```bash
git clone https://github.com/pratik-khairnar-sec/Reflectra.git
cd Reflectra
pip install .

reflectra --version
reflectra --doctor
reflectra --self-test
```

Launch the interactive rounded-box wizard:

```bash
reflectra
```

Container image (GHCR, non-root `uid 10001`):

```bash
docker pull ghcr.io/pratik-khairnar-sec/reflectra:8.1.0
docker run --rm ghcr.io/pratik-khairnar-sec/reflectra:8.1.0 --doctor
docker run --rm ghcr.io/pratik-khairnar-sec/reflectra:8.1.0 --self-test
```

---

## Architecture & Modules

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the Mermaid execution pipeline and design guarantees.

| Module | Responsibility |
| :--- | :--- |
| [`reflectra/version.py`](reflectra/version.py) | Single source of truth (`VERSION = "8.1.0"`) |
| [`reflectra/cli.py`](reflectra/cli.py) | `94` CLI options (`113` flags/aliases), crawler, analyzers, importers & exporters |
| [`reflectra/discovery.py`](reflectra/discovery.py) | Unlimited concurrent same-origin BFS crawler, JS route miner, recursive `sitemapindex`, POST inventory |
| [`reflectra/audit_headers.py`](reflectra/audit_headers.py) | Passive CSP, `nosniff`, `XFO`, `HSTS`, `Referrer-Policy`, `Set-Cookie` flag & `Content-Type` audit |
| [`reflectra/js_audit.py`](reflectra/js_audit.py) | Static JS/HTML DOM source→sink, framework raw-HTML & `postMessage` `.origin` analyzer |
| [`reflectra/encoding_probe.py`](reflectra/encoding_probe.py) | Benign single-character output-encoding matrix (`< > " ' / \`) |
| [`reflectra/enterprise.py`](reflectra/enterprise.py) | `ScopeGuard`, `RateLimiter`, `SafetyBudget`, `CircuitBreaker`, `CheckpointStore`, `AuditLogger`, importers, `SARIF`/`JUnit`/`MD`/`JSONL`, webhooks, `LiveTUI`, `ui_safe`, `--doctor`, `--self-test` |
| [`reflectra/probe.py`](reflectra/probe.py) | Phase-1 HTTP reflection probe (`--proxy`, clean snapshots & safety hooks) |
| [`reflectra/context.py`](reflectra/context.py) | Explicit reflection-state & HTML/attr/script/URI/comment classifier |
| [`reflectra/planner.py`](reflectra/planner.py) | Fallback-safe payload ordering (`TIMEOUT`/errors never mark safe) |
| [`reflectra/browser.py`](reflectra/browser.py) | Lazy Selenium Chrome engine, proxy normalization, CDP `-H` headers, Chrome 159 neterror detection, atomic caps |
| [`reflectra/sinks.py`](reflectra/sinks.py) | Post-negative DOM-sink static lead detector |
| [`reflectra/hacker_report.py`](reflectra/hacker_report.py) | Zero-CDN full VAPT & Bug Bounty HTML report (dual SVG charts, CVSS/CWE/OWASP, copy MD, Print-to-PDF) |
| [`reflectra/telegram_notify.py`](reflectra/telegram_notify.py) | HTML-escaped, token-sanitized, cookie/header-free Telegram delivery |
| [`reflectra/config.py`](reflectra/config.py) | `0600` Telegram/Discord config + self-heal + credential-free profiles |
| [`reflectra/banner.py`](reflectra/banner.py) & [`wizard.py`](reflectra/wizard.py) | Violet-to-cyan slant banner, rounded `STEP 1–6` wizard with full crawl prompts, `cp1252` fallback |

---

## Core Workflows

```bash
# 1. Safe scoped dry-run (0 HTTP/browser requests)
reflectra -u "https://app.example.com/search?q=1" \
  --allow-scope "*.example.com" --deny-scope admin.example.com \
  --dry-run --json

# 2. Unlimited same-origin crawl + passive audits + full VAPT HTML report (authorized scope only)
reflectra -u "http://127.0.0.1:9195/" --crawl --dedup-params \
  --allow-scope 127.0.0.1 --audit-headers --audit-js --probe-encoding \
  --stop-target-on-confirm -o vapt_report.html

# 3. Crawl-only endpoint inventory (unlimited depth/pages, JSON export)
reflectra -u "http://127.0.0.1:9195/" --crawl-only --dedup-params \
  --allow-scope 127.0.0.1 -o attack_surface.json

# 4. Import from HAR / OpenAPI JSON / raw Burp request / stdin
reflectra --from-har capture.har --allow-scope "*.example.com" --dry-run --json
reflectra --from-openapi api.json --openapi-base-url https://api.example.com --dry-run --json
reflectra -r request.txt --proxy http://127.0.0.1:8080 --rate-limit 2 --sarif-report out.sarif

# 5. Full CI/governance scan with budgets, resume & hash-chained audit trail
cat urls.txt | reflectra -f - --allow-scope "*.example.com" \
  --rate-limit 2 --max-requests 200 --max-duration 180 --circuit-breaker 5 \
  --stop-target-on-confirm --checkpoint scan.cp.json --resume \
  --audit-log audit.jsonl --jsonl-report stream.jsonl \
  --sarif-report out.sarif --junit-report ci.xml --md-report out.md

# 6. Verify audit integrity & compare regression diff
reflectra --verify-audit audit.jsonl
reflectra -u "https://app.example.com/search?q=1" --compare previous.json
```

All **`94` CLI options (`113` flags/aliases)** are documented in [`docs/CLI_REFERENCE.md`](docs/CLI_REFERENCE.md).

---

## Exporters & Privacy

| Format | Flag | Notes |
| :--- | :--- | :--- |
| **HTML (Obsidian Pro)** | `-o out.html` (`--report-style hacker`) | Zero-CDN, inline SVG chart, search/filter, `http://`/`https://` href guard, safe copy button |
| **JSON** | `-o out.json` | Structured findings, summary & plan stats |
| **TXT** | `-o out.txt` | Plain-text audit output |
| **SARIF 2.1.0** | `--sarif-report` | `CWE-79` rules, deterministic fingerprints, redacted URIs/details |
| **JUnit XML** | `--junit-report` | CI/CD pass/fail integration |
| **JSONL Stream** | `--jsonl-report` | Crash-safe, line-by-line redacted stream |
| **Markdown** | `--md-report` | Triager-ready redacted summary |

- `SARIF`, Markdown, JUnit XML, JSONL, and audit logs redact bearer tokens, cookies, API keys, JWTs, and Telegram tokens deterministically (`<REDACTED:sha256>`).
- Telegram and Slack/Discord/Teams webhooks exclude cookies and custom headers by signature.

---

## Verified Testing & CI

| Layer | Environment | Measured Result |
| :--- | :--- | :--- |
| **Full Test Suite (incl. Live Chrome 159)** | WSL2 Kali (Python `3.14.11`) | **`88/88 PASS`** (`test_unit`, `test_integration_probe`, `test_legacy_engine_compatibility`, `test_v8_features`, `test_v81_analyzers`) |
| **Offline Self-Test (`--self-test`)** | WSL2 Kali (`127.0.0.1:0`) | **`8/8 PASS`** (`probe`, `scope_guard`, `audit_chain`, `sarif`, `audit_headers`, `discovery`, `js_audit`, `encoding_probe`) |
| **GitHub Actions CI (`9` Jobs)** | `ubuntu-latest` (`3.10–3.13`) + `windows-latest` (`3.9–3.13`) | Verified on push (`pip install .`, `--doctor`, `--self-test`, `pytest`) |

> Browser integration tests in [`tests/test_legacy_engine_compatibility.py`](tests/test_legacy_engine_compatibility.py) require a live Chrome/Chromium binary and cleanly skip when unavailable.

---

## Known Limitations

- **Detection scope:** Reflectra focuses on context-aware XSS detection, browser dialog confirmation, and enterprise governance — it intentionally does **not** include WAF-bypass payload mutators or AI exploit generators.
- **YAML OpenAPI:** JSON specs work with zero extra dependencies; YAML requires optional `PyYAML`.
- **Browser engine:** Full live dialog confirmation requires Chrome/Chromium + `selenium` + `webdriver_manager`. The Docker image targets lightweight probe/dry-run/audit/CI workflows without bundling Chromium.
- **CI Python 3.9 on Ubuntu:** Excluded on `ubuntu-latest` (`Ubuntu 26.04` dropped prebuilt `3.9` tarballs); verified continuously on `windows-latest`.

---

## Documentation & Governance

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Mermaid pipeline & guarantees
- [`docs/CLI_REFERENCE.md`](docs/CLI_REFERENCE.md) — Source-generated reference (`94` options / `113` flags & aliases)
- [`USER_GUIDE.md`](USER_GUIDE.md) — Detailed operator walkthrough
- [`CHANGELOG.md`](CHANGELOG.md) — Release history (`v8.1.0`)
- [`SECURITY.md`](SECURITY.md) — Responsible disclosure
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Contribution checklist
- [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) — Community standards
- [`LEGAL_NOTICE.md`](LEGAL_NOTICE.md) — Authorized-use notice (separate from standard MIT [`LICENSE`](LICENSE))

---

## Legal & Author

> [!CAUTION]
> **Reflectra is intended strictly for authorized security assessments, penetration testing, and bug bounty research with explicit prior written scope permission.**

Created and maintained by **Pratik Sanjay Khairnar (`@pratikkhairnarsec`)**
- GitHub: [pratik-khairnar-sec](https://github.com/pratik-khairnar-sec) · Live Docs: [pratik-khairnar-sec.github.io/Reflectra](https://pratik-khairnar-sec.github.io/Reflectra/)
- Companion Tools: [BlindStrike](https://github.com/pratik-khairnar-sec/BlindStrike) · [ForensicForge](https://github.com/pratik-khairnar-sec/ForensicForge) · [ReconForge](https://github.com/pratik-khairnar-sec/ReconForge)
