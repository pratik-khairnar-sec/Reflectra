# Reflectra v8.1.0 — Architecture & Execution Pipeline

Reflectra separates its **detection core** (`reflectra/browser.py`, lazy Selenium + CDP headers + proxy normalization), **HTTP reflection/context planner** (`probe.py`, `context.py`, `planner.py`), **passive/discovery layer** (`discovery.py`, `audit_headers.py`, `js_audit.py`, `encoding_probe.py`), and **enterprise governance layer** (`enterprise.py`).

## Execution Pipeline

```mermaid
flowchart TD
    IN["Inputs: -u | -f | -f - | -r | --from-har | --from-openapi"] --> PROF["Credential-Free --profile"]
    PROF --> SCOPE["ScopeGuard (--allow-scope / --deny-scope / --scope-file)"]
    SCOPE --> DRY{"--dry-run?"}
    DRY -->|"Yes"| PLAN["Print JSON/Text Plan & Exit 0 (0 requests)"]
    DRY -->|"No"| CRAWL["Optional --crawl: Unlimited Concurrent Same-Origin BFS + JS Routes + Sitemaps + POST Inventory"]
    CRAWL --> GUARD["RateLimiter + SafetyBudget + CircuitBreaker + CheckpointStore"]
    GUARD --> PROBE["Phase 1: HTTP Reflection Probe & Clean Page Snapshots"]
    PROBE --> PASSIVE["Passive Analyzers: Headers/CSP · JS/DOM/postMessage · Benign Encoding Matrix"]
    PROBE --> SEL["Fallback-Safe Payload Planner (REFLECTED prioritizes; errors fall back full)"]
    SEL --> BROWSER["Phase 2: Lazy Headless Chrome Confirmation (Proxy-Isolated, CDP Headers, Neterror DOM Check)"]
    BROWSER --> SINK["Post-Negative DOM Sink Probe (Unconfirmed Lead)"]
    SINK --> OUT["Exporters: Full VAPT HTML (Dual SVG + CVSS/CWE/OWASP + Copy MD), JSON, TXT, SARIF 2.1.0, JUnit, JSONL, MD"]
    PASSIVE --> OUT
    OUT --> AUDIT["SHA-256 Hash-Chained Audit Log (--verify-audit)"]
    OUT --> NOTIFY["Optional Alerts: Telegram (HTML-escaped) / Slack / Discord / Teams"]
```

## Key Guarantees

- **Lazy Browser Dependencies:** `selenium` and `webdriver_manager` load strictly inside `DriverPool`, so `--version`, `--help`, `--doctor`, `--self-test`, `--dry-run`, `--crawl-only`, and `--verify-audit` work cleanly without Chrome installed.
- **Same-Origin Safe Crawling:** `crawl_site()` is GET-only, never submits `POST` forms (inventories them passively), enforces `ScopeGuard` on every redirect/link/JS route/sitemap, skips static assets & destructive paths (`/logout`, `/delete`, etc.), and guards against broken relative-link recursion loops.
- **Proxy & Chrome 159 Safety:** `_chrome_proxy_env()` normalizes `socks5h://` → `socks5://`, strips `ALL_PROXY`/`all_proxy` during Chrome launch to avoid Chromium `ERR_TUNNEL_CONNECTION_FAILED`, and keeps loopback off proxies for Selenium RPC. `_detect_neterror()` detects neterror DOM pages even when `driver.current_url` remains on the target URL.
- **Explicit Probe States:** `TIMEOUT`, `CONNECTION_ERROR`, and `HTTP_ERROR` never collapse into `NOT_REFLECTED`; uncertain probes fall back to full coverage.
- **Privacy & Redaction:** HTML, `SARIF`, Markdown, JUnit XML, JSONL, and audit logs redact cookies, bearer tokens, API keys, JWTs, and Telegram tokens deterministically (`<REDACTED:sha256>`). Webhooks and Telegram helpers exclude cookies/headers by signature.
- **Cross-Platform Console Safety:** `ui_safe()` translates Unicode box-drawing glyphs to ASCII when running under legacy Windows `cp1252` consoles.
- **Full VAPT HTML Reports:** Zero external CDN fonts/scripts, dual inline SVG charts, CVSS v3.1 baseline estimates, CWE/OWASP mapping, Attack Surface + POST Forms Inventory, live filters, Print-to-PDF CSS, strict `http://`/`https://` href guard, and `copyPayload`/`copyMarkdown` without implicit globals.
