# Reflectra v8.0.0 — Complete CLI Reference

> Auto-generated directly from `reflectra.cli.build_arg_parser()` (`64` flags total) — zero manual drift.

| Flag(s) | Default | Choices | Description |
| :--- | :--- | :--- | :--- |
| `-h`, `--help` | — | — | show this help message and exit |
| `-u`, `--url` | `None` | — | Single target URL to scan |
| `-f`, `--file` | `None` | — | File containing one target URL per line (use '-' for stdin) |
| `-r`, `--request` | `None` | — | Import raw HTTP request file (Burp Suite / OWASP ZAP format) |
| `--request-scheme` | `'https'` | `http`, `https` | Scheme for relative -r paths |
| `--from-har` | `None` | — | Import HTTP/HTTPS target URLs from a .har capture |
| `--from-openapi` | `None` | — | Import endpoints from an OpenAPI 3.x / Swagger 2.0 JSON spec (YAML needs PyYAML) |
| `--openapi-base-url` | `''` | — | Override server base URL for --from-openapi |
| `-p`, `--payload` | `'J:\\Cybersecurity and Offensive Research\\Tools Repositories and Arsenals\\My GitHub Repos\\Public\\Reflectra\\reflectra\\payloads\\xss.txt'` | — | Payload file path, or a single literal payload string |
| `-t`, `--threads` | `5` | — | Concurrent browser worker threads |
| `--timeout` | `2.0` | — | Seconds to wait for a JS dialog |
| `--max-payloads-per-point` | `0` | — | Cap payloads tried per injection point (0 = no cap) |
| `--no-context-filter` | `False` | — | Skip phase-1 reflection probing; run full payload list against every point |
| `--no-sink-probe` | `False` | — | Disable DOM-sink static analysis on non-firing payloads |
| `--skip-unreflected` | `False` | — | Skip sampling unreflected params (faster, may miss pure DOM XSS) |
| `--max-confirmed` | `None` | — | Stop scanning after N CONFIRMED XSS findings |
| `--stop-on-first-confirmed` | `False` | — | Shorthand for --max-confirmed 1 |
| `--stop-target-on-confirm` | `False` | — | Skip remaining payloads for a confirmed URL while continuing other targets |
| `--allow-scope` | `[]` | — | Allow host/wildcard/CIDR rule (repeatable) |
| `--deny-scope` | `[]` | — | Deny rule taking precedence over allow (repeatable) |
| `--scope-file` | `None` | — | Scope rules file (prefix deny lines with '!') |
| `--rate-limit` | `0.0` | — | Global max requests/second across workers (0=unlimited) |
| `--delay` | `0.0` | — | Fixed sleep seconds before each request |
| `--jitter` | `0.0` | — | Random jitter [0, JITTER] added to --delay |
| `--max-requests` | `0` | — | Global hard cap on HTTP/browser requests (0=unlimited) |
| `--max-duration` | `0.0` | — | Global hard cap on wall seconds (0=unlimited) |
| `--max-errors` | `0` | — | Global hard cap on errors (0=unlimited) |
| `--circuit-breaker` | `0` | — | Trip host after N consecutive errors/429/5xx (0=off) |
| `--circuit-cooldown` | `30.0` | — | Circuit breaker cooldown seconds |
| `--checkpoint` | `None` | — | Path to atomic JSON checkpoint file |
| `--resume` | `False` | — | Resume from --checkpoint (verifies SHA-256 scan signature) |
| `--audit-log` | `None` | — | Append SHA-256 hash-chained redacted audit JSONL entries |
| `--verify-audit` | `None` | — | Verify hash-chain integrity of an audit JSONL file and exit |
| `--profile` | `None` | — | Load credential-free defaults from ~/.reflectra/profiles/<name>.json |
| `--save-profile` | `None` | — | Save safe tuning defaults (never cookies/tokens) to profile name |
| `--cookie` | `None` | — | Cookie header string, e.g. "session=abc; role=user" |
| `--header` | `[]` | — | Extra header 'Name: value', repeatable |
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
| `--version` | — | — | show program's version number and exit |
| `--dry-run` | `False` | — | Print resolved scope, targets & task estimate (0 requests) |
| `--doctor` | `False` | — | Check runtime deps, Chrome binary, payloads, profiles & Telegram format |
| `--self-test` | `False` | — | Run offline loopback verification on ephemeral 127.0.0.1:0 |
| `--json` | `False` | — | Emit machine-readable JSON for --doctor, --self-test, or --dry-run |
| `--telegram-token` | `None` | — | Telegram bot token (saved locally at 0600) |
| `--telegram-chat-id` | `None` | — | Telegram chat/channel ID |
| `--forget-telegram` | `False` | — | Delete saved Telegram credentials and exit |
| `--webhook-url` | `None` | — | Slack/Discord/Teams webhook URL (no cookies/headers sent) |
| `--webhook-kind` | `'slack'` | `slack`, `discord`, `teams` | Webhook payload format |
| `--wizard` | `False` | — | Launch interactive rounded-box setup wizard |

**Total CLI flags verified:** `64`
