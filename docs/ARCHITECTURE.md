# Reflectra v8.0.0 — Architecture & Execution Pipeline

Reflectra separates its **detection core** (`reflectra/browser.py`, preserved with lazy Selenium loading), **HTTP reflection/context planner** (`probe.py`, `context.py`, `planner.py`), and **v8.0.0 enterprise governance layer** (`enterprise.py`).

## Execution Pipeline

```mermaid
flowchart TD
    IN["Inputs: -u | -f | -f - | -r | --from-har | --from-openapi"] --> PROF["Credential-Free --profile"]
    PROF --> SCOPE["ScopeGuard (--allow-scope / --deny-scope / --scope-file)"]
    SCOPE --> DRY{"--dry-run?"}
    DRY -->|"Yes"| PLAN["Print JSON/Text Plan & Exit 0 (0 requests)"]
    DRY -->|"No"| GUARD["RateLimiter + SafetyBudget + CircuitBreaker + CheckpointStore"]
    GUARD --> PROBE["Phase 1: HTTP Reflection Probe & Context Classifier"]
    PROBE --> SEL["Fallback-Safe Payload Planner (REFLECTED prioritizes; errors fall back full)"]
    SEL --> BROWSER["Phase 2: Lazy Headless Chrome Confirmation (alert/confirm/prompt)"]
    BROWSER --> SINK["Post-Negative DOM Sink Probe (Unconfirmed Lead)"]
    SINK --> OUT["Exporters: HTML (SVG + safe links), JSON, TXT, SARIF 2.1.0, JUnit XML, JSONL, MD"]
    OUT --> AUDIT["SHA-256 Hash-Chained Audit Log (--verify-audit)"]
    OUT --> NOTIFY["Optional Alerts: Telegram (HTML-escaped) / Slack / Discord / Teams"]
```

## Key Guarantees

- **Lazy Browser Dependencies:** `selenium` and `webdriver_manager` load strictly inside `DriverPool`, so `--version`, `--help`, `--doctor`, `--self-test`, `--dry-run`, and `--verify-audit` work cleanly without Chrome installed.
- **Explicit Probe States:** `TIMEOUT`, `CONNECTION_ERROR`, and `HTTP_ERROR` never collapse into `NOT_REFLECTED`; uncertain probes fall back to full coverage.
- **Privacy & Redaction:** `SARIF`, Markdown, JUnit XML, JSONL, and audit logs redact cookies, bearer tokens, API keys, JWTs, and Telegram tokens deterministically (`<REDACTED:sha256>`). Webhooks and Telegram helpers exclude cookies/headers by signature.
- **Cross-Platform Console Safety:** `ui_safe()` translates Unicode box-drawing glyphs to ASCII when running under legacy Windows `cp1252` consoles.
- **Safe HTML Reports:** Zero external CDN fonts/scripts, inline SVG charts, live search/kind filters, strict `http://`/`https://` href guard, and `copyPayload(id, this)` without implicit globals.
