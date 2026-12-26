"""
reflectra.telegram_notify
----------------------------
Optional delivery of the final scan report/summary to Telegram via the
standard Bot API. Structurally excludes cookies, Authorization headers,
and custom headers from function signatures so sensitive auth state cannot
leak by construction.

Hardened in v8.0.0:
  - Sanitizes token/chat_id (strips whitespace/newlines and stray 'bot' prefix)
  - Validates token shape before making any HTTP call
  - HTML-escapes target labels and XSS URLs under parse_mode='HTML' so
    angle brackets inside findings never break Telegram API entity parsing.
"""

from __future__ import annotations

import html as htmlmod
import logging
import os
from typing import Optional

import requests

from .config import is_valid_telegram_token, sanitize_telegram_chat_id, sanitize_telegram_token
from .version import VERSION

API_BASE = "https://api.telegram.org"


def mask(value: str) -> str:
    if not value:
        return "(none)"
    return f"<set, {len(value)} chars>"


def send_message(token: str, chat_id: str, text: str, logger: logging.Logger, parse_mode: str = "HTML") -> bool:
    """Send a text message (capped cleanly below Telegram's 4096-char limit)."""
    tok = sanitize_telegram_token(token)
    chat = sanitize_telegram_chat_id(chat_id)
    if not tok or not chat:
        return False
    if not is_valid_telegram_token(tok):
        logger.warning("[telegram] invalid bot token format (expected digits:secret from @BotFather); skipping send.")
        return False
    url = f"{API_BASE}/bot{tok}/sendMessage"
    try:
        resp = requests.post(
            url,
            data={"chat_id": chat, "text": text[:4000], "parse_mode": parse_mode, "disable_web_page_preview": True},
            timeout=15,
        )
        if resp.status_code != 200:
            logger.warning(f"[telegram] sendMessage failed: HTTP {resp.status_code}")
            return False
        return True
    except requests.RequestException as exc:
        logger.warning(f"[telegram] sendMessage error: {type(exc).__name__}")
        return False


def send_document(token: str, chat_id: str, file_path: str, caption: str, logger: logging.Logger) -> bool:
    """Send a report file as a document attachment."""
    tok = sanitize_telegram_token(token)
    chat = sanitize_telegram_chat_id(chat_id)
    if not tok or not chat:
        return False
    if not is_valid_telegram_token(tok):
        logger.warning("[telegram] invalid bot token format; skipping document upload.")
        return False
    if not os.path.isfile(file_path):
        logger.warning(f"[telegram] report file not found: {file_path}")
        return False
    url = f"{API_BASE}/bot{tok}/sendDocument"
    try:
        with open(file_path, "rb") as fh:
            resp = requests.post(
                url,
                data={"chat_id": chat, "caption": caption[:1000]},
                files={"document": (os.path.basename(file_path), fh)},
                timeout=60,
            )
        if resp.status_code != 200:
            logger.warning(f"[telegram] sendDocument failed: HTTP {resp.status_code}")
            return False
        return True
    except requests.RequestException as exc:
        logger.warning(f"[telegram] sendDocument error: {type(exc).__name__}")
        return False


def build_summary_text(engine, plan_stats, target_label: str = "") -> str:
    """Short HTML-escaped summary safe for Telegram's HTML parse_mode."""
    from .models import FindingKind

    confirmed = sum(1 for f in engine.findings if f.kind == FindingKind.CONFIRMED_XSS)
    leads = sum(1 for f in engine.findings if f.kind == FindingKind.SINK_REACHABLE_LEAD)
    blind = sum(1 for f in engine.findings if f.kind == FindingKind.BLIND_INJECTION)
    errors = max(sum(1 for f in engine.findings if f.kind == FindingKind.ERROR), engine.stats.total_errors)

    safe_target = htmlmod.escape(target_label or "as configured")
    lines = [
        f"<b>Reflectra v{VERSION} scan complete</b>",
        f"Target: <code>{safe_target[:250]}</code>",
        "",
        f"CONFIRMED XSS: <b>{confirmed}</b>",
        f"Sink-reachable leads: {leads} (unconfirmed)",
        f"Blind injections sent: {blind} (unconfirmed)",
        f"Errors: {errors}",
        f"Requests sent: {engine.stats.total_requests}",
        f"Time: {engine.stats.elapsed}s",
    ]
    if confirmed:
        lines.append("")
        lines.append("Top confirmed URL(s):")
        for f in [x for x in engine.findings if x.kind == FindingKind.CONFIRMED_XSS][:5]:
            lines.append(f"- <code>{htmlmod.escape(f.injected_url[:150])}</code>")
    return "\n".join(lines)


def notify(token: str, chat_id: str, engine, plan_stats, logger: logging.Logger,
           report_path: Optional[str] = None, target_label: str = "") -> bool:
    """Send summary message and optional attached report file."""
    summary = build_summary_text(engine, plan_stats, target_label)
    ok = send_message(token, chat_id, summary, logger)
    if ok and report_path:
        send_document(token, chat_id, report_path, caption="Reflectra full report", logger=logger)
    return ok
