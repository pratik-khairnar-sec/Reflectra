# Reflectra v8.1.0 — Complete CLI Reference

> Auto-generated directly from `reflectra.cli.build_arg_parser()` (`95` options / `114` flags & aliases) — zero manual drift.

| Flag(s) | Default | Choices | Description |
| :--- | :--- | :--- | :--- |
| `-h`, `--help` | — | — | show this help message and exit |
| `-u`, `--url` | `None` | — | Single target URL to scan |
| `-f`, `--file`, `-l`, `--list` | `None` | — | File containing one target URL per line (use '-' for stdin) |
| `-r`, `--request` | `None` | — | Import raw HTTP request file (Burp Suite / OWASP ZAP format) |
| `--request-scheme` | `'https'` | `http`, `https` | Scheme for relative -r paths |
| `--from-har` | `None` | — | Import HTTP/HTTPS target URLs from a .har capture |
| `--from-openapi` | `None` | — | Import endpoints from an OpenAPI 3.x / Swagger 2.0 JSON spec (YAML needs PyYAML) |
| `--openapi-base-url` | `''` | — | Override server base URL for --from-openapi |
| `--audit-headers` | `False` | — | Passive CSP, nosniff, XFO, HSTS, Referrer-Policy & Set-Cookie flag audit |
| `--discover` | `False` | — | Passively extract same-origin links/forms/scripts within ScopeGuard |
| `--discover-meta` | `False` | — | Passively inspect same-origin /robots.txt and /sitemap.xml |
| `--crawl` | `False` | — | Advanced GET-only same-origin BFS crawl (HTML + JS routes + sitemaps + POST inventory) within ScopeGuard |
| `--crawl-depth` | `-1` | — | Max BFS link depth for --crawl (-1 = unlimited, 0 = seed only) |
| `--max-pages` | `0` | — | Max HTML pages fetched during --crawl (0 = unlimited) |
| `--crawl-threads` | `4` | — | Concurrent HTTP worker threads for --crawl (1..16) |
| `--no-js-mine` | `False` | — | Disable mining inline/external JS files for routes during --crawl |
| `--crawl-only` | `False` | — | Run --crawl and report discovered endpoints without probing/browser confirmation |
| `--max-discovered` | `0` | — | Cap discovered URLs/scripts per target (0 = unlimited) |
| `--dedup-params` | `False` | — | Deduplicate URLs sharing the same path and sorted query-param shape |
| `--audit-js`, `--dom`, `--postmessage` | `False` | — | Passive static JS/HTML audit (DOM sinks, raw-HTML directives, postMessage .origin) |
| `--probe-encoding` | `False` | — | Benign single-char (<,>,",',/,\) output-encoding matrix on reflected params |
| `-p`, `--payload` | `'reflectra/payloads/xss.txt'` | — | Payload file path, or a single literal payload string |
| `-t`, `--threads` | `5` | — | Concurrent browser worker threads |
| `-b`, `--browsers` | `0` | — | Cap Chrome WebDriver pool size separately from -t (0=match threads) |
| `--timeout` | `2.0` | — | Seconds to wait for a JS dialog |
| `--wait` | `0.0` | — | Extra settle wait (seconds) after page load before checking DOM/dialog |
| `--no-browser` | `False` | — | Run HTTP probe & passive/benign analyzers only (skip Chrome) |
| `--show-browser` | `False` | — | Show visible Chrome window instead of headless mode |
| `--only-params` | `False` | — | Only test URLs with existing query/fragment params (skip synthetic ?test=) |
| `--no-query` | `False` | — | Skip query-string injection points |
| `--no-fragment` | `False` | — | Skip URL fragment injection points |
| `--no-ext` | `False` | — | Skip static asset extensions (.png, .css, .js, .pdf, etc.) |
| `--params` | `''` | — | Comma-separated known query param names to include on target URLs |
| `--max-payloads-per-point` | `0` | — | Cap payloads tried per reflected injection point (0 = no cap) |
| `--max-fallback-payloads` | `0` | — | Explicit opt-in cap for ambiguous/probe-failed fallback points (0 = full coverage) |
| `--all-payloads` | `False` | — | Explicitly disable any profile payload cap |
| `--no-context-filter`, `--no-filter` | `False` | — | Skip phase-1 reflection probing; run full payload list against every point |
| `--no-sink-probe` | `False` | — | Disable DOM-sink static analysis on non-firing payloads |
| `--skip-unreflected` | `False` | — | Skip sampling unreflected params (faster, may miss pure DOM XSS) |
| `--max-confirmed` | `None` | — | Stop scanning after N CONFIRMED XSS findings |
| `--keep-going` | `False` | — | Explicitly override any profile --max-confirmed stop cap |
| `--stop-on-first-confirmed` | `False` | — | Shorthand for --max-confirmed 1 |
| `--stop-target-on-confirm` | `False` | — | Skip remaining payloads for a confirmed URL while continuing other targets |
| `--allow-scope`, `--scope` | `[]` | — | Allow host/wildcard/CIDR rule (repeatable) |
| `--deny-scope` | `[]` | — | Deny rule taking precedence over allow (repeatable) |
| `--scope-file` | `None` | — | Scope rules file (prefix deny lines with '!') |
| `--rate-limit`, `--rps` | `0.0` | — | Global max requests/second across workers (0=unlimited) |
| `--delay` | `0.0` | — | Fixed sleep seconds before each request |
| `--jitter` | `0.0` | — | Random jitter [0, JITTER] added to --delay |
| `--max-requests` | `0` | — | Global hard cap on HTTP/browser requests (0=unlimited) |
| `--max-duration` | `0.0` | — | Global hard cap on wall seconds (0=unlimited) |
| `--max-errors` | `0` | — | Global hard cap on errors (0=unlimited) |
| `--circuit-breaker` | `0` | — | Trip host after N consecutive errors/429/5xx (0=off) |
| `--circuit-cooldown` | `30.0` | — | Circuit breaker cooldown seconds |
| `--checkpoint`, `--state` | `None` | — | Path to atomic JSON checkpoint file |
| `--resume` | `False` | — | Resume from --checkpoint (verifies SHA-256 scan signature) |
| `--audit-log` | `None` | — | Append SHA-256 hash-chained redacted audit JSONL entries |
| `--verify-audit` | `None` | — | Verify hash-chain integrity of an audit JSONL file and exit |
| `--profile` | `None` | — | Load credential-free defaults from ~/.reflectra/profiles/<name>.json |
| `--save-profile` | `None` | — | Save safe tuning defaults (never cookies/tokens) to profile name |
| `-c`, `--cookie` | `None` | — | Cookie header string, e.g. "session=abc; role=user" |
| `-H`, `--header` | `[]` | — | Extra header 'Name: value', repeatable |
| `--fixed-ua` | `None` | — | Use a fixed User-Agent (bare = Reflectra honest UA, or pass custom string) |
| `--insecure` | `False` | — | Disable TLS certificate verification |
| `--proxy` | `None` | — | Route HTTP & browser requests through proxy, e.g. http://127.0.0.1:8080 |
| `--blind-url` | `None` | — | External out-of-band collector URL |
| `--blind-only` | `False` | — | Only run blind injection, skip live browser confirmation |
| `-o`, `--output` | `None` | — | Primary report path (.json, .html, or .txt); auto-named in ./reports/ if omitted |
| `--report-style` | `'hacker'` | `default`, `hacker` | HTML visual theme |
| `--sarif-report` | `None` | — | Export redacted SARIF 2.1.0 report (CWE-79) |
| `--junit-report` | `None` | — | Export JUnit XML report for CI/CD |
| `--jsonl-report` | `None` | — | Stream redacted JSONL findings line-by-line |
| `--md-report` | `None` | — | Export redacted, triager-ready Markdown summary |
| `--compare` | `None` | — | Compare confirmed findings against a previous JSON report |
| `--plain` | `False` | — | Disable ANSI colors / ASCII banner |
| `--no-color` | `False` | — | Disable ANSI colors |
| `--tui` | `False` | — | Show live pure-stdlib ANSI RPS/counter bar on stderr |
| `-v`, `--verbose` | `False` | — |  |
| `--no-banner` | `False` | — |  |
| `--version` | `'==SUPPRESS=='` | — | show program's version number and exit |
| `--dry-run` | `False` | — | Print resolved scope, targets & task estimate (0 requests) |
| `--doctor` | `False` | — | Check runtime deps, Chrome binary, payloads, profiles & Telegram format |
| `--self-test` | `False` | — | Run offline loopback verification on ephemeral 127.0.0.1:0 |
| `--json` | `False` | — | Emit machine-readable JSON for --doctor, --self-test, or --dry-run |
| `--telegram-token` | `None` | — | Telegram bot token (saved locally at 0600) |
| `--telegram-chat-id` | `None` | — | Telegram chat/channel ID |
| `--setup-telegram` | `False` | — | Interactively save Telegram bot credentials (0600) and exit |
| `--no-telegram` | `False` | — | Disable saved Telegram notification delivery for this run |
| `--forget-telegram` | `False` | — | Delete saved Telegram credentials and exit |
| `--webhook-url` | `None` | — | Slack/Discord/Teams webhook URL (no cookies/headers sent) |
| `--discord-webhook` | `None` | — | Discord webhook URL (shorthand for --webhook-url + --webhook-kind discord) |
| `--setup-discord` | `False` | — | Interactively save Discord webhook URL (0600) and exit |
| `--no-discord` | `False` | — | Disable Discord/webhook notification delivery for this run |
| `--webhook-kind` | `'slack'` | `slack`, `discord`, `teams` | Webhook payload format |
| `--wizard` | `False` | — | Launch interactive rounded-box setup wizard |
