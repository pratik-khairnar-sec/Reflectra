<p align="center">
  <img src="assets/reflectra-banner.svg" alt="Reflectra v8.0.0 — Context-Aware XSS Scanner with ScopeGuard & Enterprise Reporting" width="100%">
</p>

<p align="center">
  <a href="https://github.com/pratik-khairnar-sec/Reflectra/actions/workflows/ci.yml"><img src="https://github.com/pratik-khairnar-sec/Reflectra/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI Status"></a>
  <a href="https://github.com/pratik-khairnar-sec/Reflectra/releases/tag/v8.0.0"><img src="https://img.shields.io/badge/Release-v8.0.0--Stable-00E5C3?style=flat-square&logo=github" alt="Release v8.0.0"></a>
  <img src="https://img.shields.io/badge/Python-3.9%E2%80%933.14-38BDF8?style=flat-square&logo=python&logoColor=white" alt="Python 3.9-3.14">
  <img src="https://img.shields.io/badge/CLI_Flags-64-A78BFA?style=flat-square" alt="64 CLI Flags">
  <img src="https://img.shields.io/badge/Exporters-7_Formats-00E5C3?style=flat-square" alt="7 Exporters">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-64748B?style=flat-square" alt="MIT License"></a>
</p>

<p align="center">
  <a href="https://pratik-khairnar-sec.github.io/Reflectra/"><img src="https://img.shields.io/badge/Live_Docs-GitHub_Pages-00E5C3?style=for-the-badge&logo=googlechrome&logoColor=06090F" alt="Live Docs"></a>
  <a href="docs/ARCHITECTURE.md"><img src="https://img.shields.io/badge/Architecture-Pipeline_Guide-8B5CF6?style=for-the-badge" alt="Architecture"></a>
  <a href="docs/CLI_REFERENCE.md"><img src="https://img.shields.io/badge/CLI_Reference-64_Flags-38BDF8?style=for-the-badge" alt="CLI Reference"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Security-Policy-10B981?style=for-the-badge" alt="Security Policy"></a>
</p>

> **Reflectra v8.0.0** is a context-aware Cross-Site Scripting (XSS) detection and browser-confirmation framework for authorized security assessments. It combines explicit HTTP reflection probing, fallback-safe planning, lazy headless Chrome dialog confirmation, DOM-sink lead analysis, `ScopeGuard`, hard safety budgets, atomic checkpoint/resume, tamper-evident hash-chained audit logging, and 7 redacted report exporters (`HTML`, `JSON`, `TXT`, `SARIF 2.1.0`, `JUnit XML`, `JSONL`, `Markdown`).

---

## Navigation

- [Highlights (v8.0.0)](#highlights-v800)
- [Quick Start & Container](#quick-start--container)
- [Architecture & Modules](#architecture--modules)
- [Core Workflows](#core-workflows)
- [Exporters & Privacy](#exporters--privacy)
- [Verified Testing & CI](#verified-testing--ci)
- [Known Limitations](#known-limitations)
- [Documentation & Governance](#documentation--governance)
- [Legal & Author](#legal--author)

---

## Highlights (v8.0.0)

- **Scope & safety guardrails (`reflectra/enterprise.py`):** `ScopeGuard` (exact, `*.wildcard`, IPv4/IPv6 CIDR, deny-wins), global `RateLimiter` (`--rate-limit`, `--delay`, `--jitter`), hard caps (`--max-requests`, `--max-duration`, `--max-errors`), per-host `CircuitBreaker`, and `--stop-target-on-confirm`.
- **Interoperability & planning:** Stdin piping (`-f -`), raw Burp/ZAP HTTP requests (`-r`), `.har` captures (`--from-har`), OpenAPI 3.x / Swagger 2.0 JSON (`--from-openapi`), `--dry-run --json`, and atomic SHA-256 `CheckpointStore` (`--checkpoint`, `--resume`).
- **Lazy browser dependencies:** `selenium` and `webdriver_manager` load strictly inside `DriverPool`, so `--version`, `--help`, `--doctor`, `--self-test`, `--dry-run`, and `--verify-audit` work cleanly without Chrome installed.
- **Enterprise reporting & audit trail:** Zero-CDN Obsidian Pro HTML report (inline SVG chart, search/kind filters, strict `http://`/`https://` link guard, fixed `copyPayload(id, this)`), `SARIF 2.1.0` (`CWE-79`), `JUnit XML`, streaming `JSONL`, `Markdown`, `--compare` regression diff, and SHA-256 hash-chained `--audit-log` (`--verify-audit`).
- **Hardened notifications & profiles:** Telegram HTML-escaping fix + token sanitization (`0600` config), credential-free Slack/Discord/Teams webhooks (no cookies/headers by signature), and credential-free `--profile` / `--save-profile`.
- **Tactical Obsidian Pro UI:** Violet-to-cyan slant banner, rounded `STEP 1–6` wizard cards, pure-stdlib ANSI Live TUI (`--tui`), and automatic ASCII fallback (`ui_safe()`) on Windows `cp1252` consoles.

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
docker pull ghcr.io/pratik-khairnar-sec/reflectra:8.0.0
docker run --rm ghcr.io/pratik-khairnar-sec/reflectra:8.0.0 --doctor
docker run --rm ghcr.io/pratik-khairnar-sec/reflectra:8.0.0 --self-test
```

---

## Architecture & Modules

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the Mermaid execution pipeline and design guarantees.

| Module | Responsibility |
| :--- | :--- |
| [`reflectra/version.py`](reflectra/version.py) | Single source of truth (`VERSION = "8.0.0"`) |
| [`reflectra/cli.py`](reflectra/cli.py) | `64` CLI flags, importers, dry-run planner, diagnostics & exporters |
| [`reflectra/enterprise.py`](reflectra/enterprise.py) | `ScopeGuard`, `RateLimiter`, `SafetyBudget`, `CircuitBreaker`, `CheckpointStore`, `AuditLogger`, importers, `SARIF`/`JUnit`/`MD`/`JSONL`, webhooks, `LiveTUI`, `ui_safe`, `--doctor`, `--self-test` |
| [`reflectra/probe.py`](reflectra/probe.py) | Phase-1 HTTP reflection probe (`--proxy` + safety hooks) |
| [`reflectra/context.py`](reflectra/context.py) | Explicit reflection-state & HTML/attr/script/URI/comment classifier |
| [`reflectra/planner.py`](reflectra/planner.py) | Fallback-safe payload ordering (`TIMEOUT`/errors never mark safe) |
| [`reflectra/browser.py`](reflectra/browser.py) | Lazy-imported Selenium Chrome dialog confirmation core + per-target stop |
| [`reflectra/sinks.py`](reflectra/sinks.py) | Post-negative DOM-sink static lead detector |
| [`reflectra/hacker_report.py`](reflectra/hacker_report.py) | Zero-CDN Obsidian Pro HTML report (inline SVG chart, search/filter, safe links) |
| [`reflectra/telegram_notify.py`](reflectra/telegram_notify.py) | HTML-escaped, token-sanitized, cookie/header-free Telegram delivery |
| [`reflectra/config.py`](reflectra/config.py) | `0600` Telegram config + self-heal + credential-free profiles |
| [`reflectra/banner.py`](reflectra/banner.py) & [`wizard.py`](reflectra/wizard.py) | Violet-to-cyan slant banner, rounded `STEP 1–6` wizard, `cp1252` fallback |

---

## Core Workflows

```bash
# 1. Safe scoped dry-run (0 HTTP/browser requests)
reflectra -u "https://app.example.com/search?q=1" \
  --allow-scope "*.example.com" --deny-scope admin.example.com \
  --dry-run --json

# 2. Import from HAR / OpenAPI JSON / raw Burp request / stdin
reflectra --from-har capture.har --allow-scope "*.example.com" --dry-run --json
reflectra --from-openapi api.json --openapi-base-url https://api.example.com --dry-run --json
reflectra -r request.txt --proxy http://127.0.0.1:8080 --rate-limit 2 --sarif-report out.sarif

# 3. Full CI/governance scan with budgets, resume & hash-chained audit trail
cat urls.txt | reflectra -f - --allow-scope "*.example.com" \
  --rate-limit 2 --max-requests 200 --max-duration 180 --circuit-breaker 5 \
  --stop-target-on-confirm --checkpoint scan.cp.json --resume \
  --audit-log audit.jsonl --jsonl-report stream.jsonl \
  --sarif-report out.sarif --junit-report ci.xml --md-report out.md

# 4. Verify audit integrity & compare regression diff
reflectra --verify-audit audit.jsonl
reflectra -u "https://app.example.com/search?q=1" --compare previous.json
```

All **`64` exact flags** are documented in [`docs/CLI_REFERENCE.md`](docs/CLI_REFERENCE.md).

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
| **Unit, Probe & v8 Suite** | WSL2 Kali (Python `3.14.11`) | **`60/60 PASS`** (`test_unit`, `test_integration_probe`, `test_v8_features`) |
| **v8 Suite (No Selenium, `cp1252`)** | Windows (Python `3.14.7`) | **`15/15 PASS`** + `--doctor` (`ok: true`, `2,605` payloads) + `--self-test` (`4/4`) |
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
- [`docs/CLI_REFERENCE.md`](docs/CLI_REFERENCE.md) — Source-generated reference (`64` flags)
- [`USER_GUIDE.md`](USER_GUIDE.md) — Detailed operator walkthrough
- [`CHANGELOG.md`](CHANGELOG.md) — Release history (`v8.0.0`)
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
