"""
reflectra.config
-------------------
Persistent local config & credential-free scan profiles.

Storage: ~/.reflectra/config.json (0600 on POSIX) and
~/.reflectra/profiles/<name>.json (explicitly strips all secrets/auth).
Never committed to the repo and never sent anywhere except to Telegram's
Bot API when the user explicitly enables delivery.
"""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

CONFIG_DIR = Path(os.environ.get("REFLECTRA_HOME", str(Path.home() / ".reflectra")))
CONFIG_FILE = CONFIG_DIR / "config.json"
PROFILES_DIR = CONFIG_DIR / "profiles"

TELEGRAM_TOKEN_RE = re.compile(r"^\d{6,}:[A-Za-z0-9_-]{20,}$")
PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

FORBIDDEN_PROFILE_KEYS = frozenset({
    "cookie", "cookies", "header", "headers",
    "telegram_token", "telegram_chat_id",
    "webhook_url", "authorization", "token", "proxy",
    "url", "file", "output", "wizard", "forget_telegram",
    "dry_run", "doctor", "self_test", "json", "save_profile", "profile",
    "resume", "checkpoint", "audit_log", "verify_audit", "compare",
    "request", "from_har", "from_openapi", "sarif_report", "junit_report",
    "jsonl_report", "md_report", "blind_url", "discord_webhook",
    "setup_telegram", "setup_discord", "no_telegram", "no_discord",
    "crawl_only",
})


def _chmod_private(path: Path) -> None:
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def sanitize_telegram_token(token: Optional[str]) -> str:
    """Strip whitespace/newlines and accidental leading 'bot' prefix."""
    t = (token or "").strip()
    if t.lower().startswith("bot") and ":" in t and t[3:4].isdigit():
        t = t[3:]
    return t.strip()


def sanitize_telegram_chat_id(chat_id: Optional[str]) -> str:
    return (chat_id or "").strip()


def is_valid_telegram_token(token: Optional[str]) -> bool:
    return bool(TELEGRAM_TOKEN_RE.match(sanitize_telegram_token(token)))


def load_config() -> dict:
    if not CONFIG_FILE.is_file():
        return {}
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def save_config(data: dict) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    tmp = CONFIG_FILE.with_suffix(".json.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    os.replace(tmp, CONFIG_FILE)
    _chmod_private(CONFIG_FILE)


def get_telegram_creds() -> Tuple[Optional[str], Optional[str]]:
    env_tok = sanitize_telegram_token(os.environ.get("REFLECTRA_TELEGRAM_TOKEN"))
    env_chat = sanitize_telegram_chat_id(os.environ.get("REFLECTRA_TELEGRAM_CHAT_ID"))
    if env_tok and env_chat:
        return env_tok, env_chat

    cfg = load_config()
    tg = cfg.get("telegram", {})
    if not isinstance(tg, dict):
        return None, None
    raw_tok = tg.get("token")
    raw_chat = tg.get("chat_id")
    tok = sanitize_telegram_token(raw_tok)
    chat = sanitize_telegram_chat_id(raw_chat)
    if not tok or not chat:
        return None, None
    # Self-heal dirty persisted whitespace / accidental 'bot' prefix
    if (tok != raw_tok or chat != raw_chat) and is_valid_telegram_token(tok):
        save_telegram_creds(tok, chat)
    return tok, chat


def save_telegram_creds(token: str, chat_id: str) -> None:
    tok = sanitize_telegram_token(token)
    chat = sanitize_telegram_chat_id(chat_id)
    cfg = load_config()
    cfg["telegram"] = {"token": tok, "chat_id": chat}
    save_config(cfg)


def clear_telegram_creds() -> None:
    cfg = load_config()
    cfg.pop("telegram", None)
    save_config(cfg)


def get_discord_webhook() -> Optional[str]:
    cfg = load_config()
    url = str(cfg.get("discord_webhook") or "").strip()
    return url if url.startswith(("https://", "http://")) else None


def save_discord_webhook(url: str) -> None:
    cfg = load_config()
    cfg["discord_webhook"] = url.strip()
    save_config(cfg)


def config_path_display() -> str:
    return str(CONFIG_FILE)


# --------------------------------------------------------------------------- #
# Credential-Free Scan Profiles
# --------------------------------------------------------------------------- #

def _profile_path(name: str) -> Path:
    if not PROFILE_NAME_RE.match(name or ""):
        raise ValueError(f"Invalid profile name '{name}' (use alphanumeric, '.', '_', '-')")
    return PROFILES_DIR / f"{name}.json"


def save_profile(name: str, settings: Dict[str, Any]) -> Path:
    """Persist safe tuning defaults only -- explicitly drops credentials & URLs."""
    path = _profile_path(name)
    safe = {
        k: v
        for k, v in settings.items()
        if k not in FORBIDDEN_PROFILE_KEYS and not k.startswith("_") and v is not None
    }
    PROFILES_DIR.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(safe, fh, indent=2, sort_keys=True)
    os.replace(tmp, path)
    _chmod_private(path)
    return path


def load_profile(name: str) -> Dict[str, Any]:
    path = _profile_path(name)
    if not path.is_file():
        raise FileNotFoundError(f"Profile not found: {path}")
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, dict):
        return {}
    return {k: v for k, v in raw.items() if k not in FORBIDDEN_PROFILE_KEYS}


def list_profiles() -> List[str]:
    if not PROFILES_DIR.is_dir():
        return []
    return sorted(p.stem for p in PROFILES_DIR.glob("*.json") if p.is_file())
