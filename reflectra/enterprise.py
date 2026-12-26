"""
reflectra.enterprise
-----------------------
Additive, zero-new-dependency enterprise safety, interoperability, reporting,
auditing, diagnostics, and live-TUI modules for Reflectra v8.1.0.

All modules are strictly pure Python stdlib (+ existing `requests` in
self-test/webhook) and stay strictly within authorized detection, scope
governance, reliability, and redacted reporting -- zero evasion or exploit
payload generation.
"""

from __future__ import annotations

import hashlib
import http.server
import importlib.util
import ipaddress
import json
import os
import random
import re
import shutil
import sys
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlencode, urljoin, urlsplit

from .version import VERSION

# --------------------------------------------------------------------------- #
# Console Encoding Safety (Windows cp1252 fallback)
# --------------------------------------------------------------------------- #

_ASCII_FALLBACK = str.maketrans({
    "╭": "+", "╮": "+", "╰": "+", "╯": "+", "─": "-", "│": "|",
    "├": "+", "┤": "+", "┬": "+", "┴": "+", "┼": "+",
    "✓": "OK", "●": "*", "○": "o", "·": "|", "—": "-", "–": "-",
    "→": "->", "▸": ">", "█": "#", "▁": "_", "▂": ".", "▃": "-",
    "▄": "=", "▅": "+", "▆": "*", "▇": "#",
})


def ui_safe(text: str, stream: Any = None) -> str:
    """Replace box-drawing glyphs with ASCII when the target console cannot encode them."""
    target = stream if stream is not None else sys.stdout
    enc = getattr(target, "encoding", None) or "utf-8"
    try:
        text.encode(enc)
        return text
    except (UnicodeEncodeError, LookupError):
        return text.translate(_ASCII_FALLBACK).encode(enc, errors="replace").decode(enc, errors="replace")


# --------------------------------------------------------------------------- #
# Deterministic Secret Redaction
# --------------------------------------------------------------------------- #

_REDACT_PATTERNS = (
    re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)[^\s\"',;&]+"),
    re.compile(r"(?i)(cookie\s*[:=]\s*)[^\r\n]+"),
    re.compile(r"(?i)((?:api[_-]?key|access[_-]?token|session(?:id)?|jwt|secret|password)\s*[=:]\s*)[^\s\"',;&]+"),
    re.compile(r"\b\d{6,12}:[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{25,})\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
)


def _redacted_tag(secret: str) -> str:
    digest = hashlib.sha256(secret.encode("utf-8", errors="ignore")).hexdigest()[:10]
    return f"<REDACTED:{digest}>"


def redact_sensitive(text: str) -> str:
    """Deterministically redact tokens, cookies, API keys, and JWTs."""
    if not text:
        return ""
    out = str(text)
    for idx, rx in enumerate(_REDACT_PATTERNS):
        if idx < 3:
            out = rx.sub(lambda m: m.group(1) + _redacted_tag(m.group(0)[len(m.group(1)):]), out)
        else:
            out = rx.sub(lambda m: _redacted_tag(m.group(0)), out)
    return out


# --------------------------------------------------------------------------- #
# ScopeGuard (exact, *.wildcard, IPv4/IPv6 CIDR, deny-wins)
# --------------------------------------------------------------------------- #

def _normalize_host(target: str) -> str:
    raw = (target or "").strip()
    if "://" in raw:
        host = urlsplit(raw).hostname or ""
    else:
        host = urlsplit(f"https://{raw}").hostname or raw
    return host.lower().strip("[]")


class ScopeGuard:
    """Deny-wins scope filter evaluated before any HTTP or browser request."""

    def __init__(
        self,
        allow_rules: Optional[Sequence[str]] = None,
        deny_rules: Optional[Sequence[str]] = None,
        scope_file: Optional[str] = None,
    ):
        self.allow_rules: List[str] = []
        self.deny_rules: List[str] = []
        self._allow_nets: List[Any] = []
        self._deny_nets: List[Any] = []

        for r in allow_rules or ():
            self._add_rule(r, is_deny=False)
        for r in deny_rules or ():
            self._add_rule(r, is_deny=True)
        if scope_file:
            with open(scope_file, "r", encoding="utf-8") as fh:
                for line in fh:
                    s = line.strip()
                    if not s or s.startswith("#"):
                        continue
                    if s.startswith("!"):
                        self._add_rule(s[1:].strip(), is_deny=True)
                    else:
                        self._add_rule(s, is_deny=False)

    def _add_rule(self, rule: str, is_deny: bool) -> None:
        r = (rule or "").strip().lower()
        if not r:
            return
        if "://" in r:
            r = _normalize_host(r)
        if "/" in r:
            try:
                net = ipaddress.ip_network(r, strict=False)
                (self._deny_nets if is_deny else self._allow_nets).append(net)
                return
            except ValueError:
                pass
        (self.deny_rules if is_deny else self.allow_rules).append(r)

    @property
    def active(self) -> bool:
        return bool(self.allow_rules or self.deny_rules or self._allow_nets or self._deny_nets)

    def _matches(self, host: str, rules: List[str], nets: List[Any]) -> bool:
        if not host:
            return False
        for r in rules:
            if r.startswith("*."):
                suffix = r[2:]
                if host == suffix or host.endswith("." + suffix):
                    return True
            elif host == r:
                return True
        if nets:
            try:
                ip = ipaddress.ip_address(host)
                if any(ip in net for net in nets):
                    return True
            except ValueError:
                pass
        return False

    def is_allowed(self, url_or_host: str) -> Tuple[bool, str]:
        if not self.active:
            return True, "no_scope_configured"
        host = _normalize_host(url_or_host)
        if self._matches(host, self.deny_rules, self._deny_nets):
            return False, f"denied_by_scope:{host}"
        if self.allow_rules or self._allow_nets:
            if self._matches(host, self.allow_rules, self._allow_nets):
                return True, f"allowed_by_scope:{host}"
            return False, f"outside_allow_scope:{host}"
        return True, f"not_denied:{host}"

    def filter_targets(self, targets: Sequence[str]) -> Tuple[List[str], List[Tuple[str, str]]]:
        kept: List[str] = []
        blocked: List[Tuple[str, str]] = []
        for t in targets:
            ok, reason = self.is_allowed(t)
            if ok:
                kept.append(t)
            else:
                blocked.append((t, reason))
        return kept, blocked


# --------------------------------------------------------------------------- #
# RateLimiter, SafetyBudget & Per-Host CircuitBreaker
# --------------------------------------------------------------------------- #

class RateLimiter:
    """Thread-safe global RPS limiter with optional fixed delay & jitter."""

    def __init__(self, rps: float = 0.0, delay: float = 0.0, jitter: float = 0.0):
        self.rps = max(0.0, float(rps))
        self.delay = max(0.0, float(delay))
        self.jitter = max(0.0, float(jitter))
        self._min_interval = (1.0 / self.rps) if self.rps > 0 else 0.0
        self._next_slot = 0.0
        self._lock = threading.Lock()

    def wait(self, stop_event: Optional[threading.Event] = None) -> bool:
        """Sleep to respect pacing rules. Returns False if stop_event fired."""
        extra = self.delay + (random.uniform(0.0, self.jitter) if self.jitter > 0 else 0.0)
        wait_for = 0.0
        with self._lock:
            now = time.monotonic()
            if self._min_interval > 0:
                if now < self._next_slot:
                    wait_for = self._next_slot - now
                    self._next_slot += self._min_interval
                else:
                    self._next_slot = now + self._min_interval
            wait_for += extra
        if wait_for <= 0:
            return not (stop_event and stop_event.is_set())
        if stop_event is not None:
            return not stop_event.wait(wait_for)
        time.sleep(wait_for)
        return True


class SafetyBudget:
    """Thread-safe global hard caps on requests, wall duration, and errors."""

    def __init__(self, max_requests: int = 0, max_duration: float = 0.0, max_errors: int = 0):
        self.max_requests = max(0, int(max_requests))
        self.max_duration = max(0.0, float(max_duration))
        self.max_errors = max(0, int(max_errors))
        self.requests = 0
        self.errors = 0
        self.start = time.monotonic()
        self.tripped_reason = ""
        self._lock = threading.Lock()

    def allow_request(self) -> Tuple[bool, str]:
        with self._lock:
            if self.tripped_reason:
                return False, self.tripped_reason
            if self.max_duration > 0 and (time.monotonic() - self.start) >= self.max_duration:
                self.tripped_reason = f"max_duration_exceeded:{self.max_duration}s"
                return False, self.tripped_reason
            if self.max_requests > 0 and self.requests >= self.max_requests:
                self.tripped_reason = f"max_requests_exceeded:{self.max_requests}"
                return False, self.tripped_reason
            if self.max_errors > 0 and self.errors >= self.max_errors:
                self.tripped_reason = f"max_errors_exceeded:{self.max_errors}"
                return False, self.tripped_reason
            self.requests += 1
            return True, ""

    def record_error(self) -> None:
        with self._lock:
            self.errors += 1
            if self.max_errors > 0 and self.errors >= self.max_errors and not self.tripped_reason:
                self.tripped_reason = f"max_errors_exceeded:{self.max_errors}"


class CircuitBreaker:
    """Per-host breaker tripping after N consecutive errors/429/5xx responses."""

    def __init__(self, threshold: int = 0, cooldown: float = 30.0):
        self.threshold = max(0, int(threshold))
        self.cooldown = max(1.0, float(cooldown))
        self._failures: Dict[str, int] = {}
        self._open_until: Dict[str, float] = {}
        self._lock = threading.Lock()

    @property
    def active(self) -> bool:
        return self.threshold > 0

    def allow(self, url_or_host: str) -> bool:
        if not self.active:
            return True
        host = _normalize_host(url_or_host)
        with self._lock:
            until = self._open_until.get(host, 0.0)
            if until <= 0.0:
                return True
            if time.monotonic() >= until:
                self._open_until.pop(host, None)
                self._failures[host] = 0
                return True
            return False

    def record_success(self, url_or_host: str) -> None:
        if not self.active:
            return
        host = _normalize_host(url_or_host)
        with self._lock:
            self._failures[host] = 0
            self._open_until.pop(host, None)

    def record_failure(self, url_or_host: str) -> bool:
        if not self.active:
            return False
        host = _normalize_host(url_or_host)
        with self._lock:
            count = self._failures.get(host, 0) + 1
            self._failures[host] = count
            if count >= self.threshold:
                self._open_until[host] = time.monotonic() + self.cooldown
                return True
            return False


# --------------------------------------------------------------------------- #
# Atomic SHA-256 Checkpoint & Resume
# --------------------------------------------------------------------------- #

def scan_signature(targets: Sequence[str], payloads: Sequence[str], flags: Dict[str, Any]) -> str:
    payload = json.dumps({
        "targets": sorted(targets),
        "payload_count": len(payloads),
        "payloads_sha256": hashlib.sha256("\n".join(payloads).encode("utf-8", errors="ignore")).hexdigest(),
        "flags": flags,
    }, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class CheckpointStore:
    """Atomic JSON checkpoint store with SHA-256 scan signature verification."""

    def __init__(self, path: str, signature: str, resume: bool = False):
        self.path = Path(path)
        self.signature = signature
        self.done_keys: set[str] = set()
        self.findings: List[Dict[str, Any]] = []
        self._lock = threading.Lock()
        if resume and self.path.is_file():
            self._load()

    def _load(self) -> None:
        with open(self.path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        saved_sig = data.get("signature", "")
        if saved_sig != self.signature:
            raise ValueError(
                f"Checkpoint signature mismatch ({saved_sig[:10]} != {self.signature[:10]}); "
                "targets, payloads, or core flags changed."
            )
        self.done_keys = set(data.get("done_keys", []))
        self.findings = list(data.get("findings", []))

    def is_done(self, key: str) -> bool:
        with self._lock:
            return key in self.done_keys

    def mark_done(self, key: str, finding_dict: Optional[Dict[str, Any]] = None) -> None:
        with self._lock:
            self.done_keys.add(key)
            if finding_dict is not None:
                self.findings.append(finding_dict)
            self._save_locked()

    def _save_locked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        data = {
            "tool": "Reflectra",
            "version": VERSION,
            "signature": self.signature,
            "updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "done_keys": sorted(self.done_keys),
            "findings": self.findings,
        }
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        os.replace(tmp, self.path)


# --------------------------------------------------------------------------- #
# Tamper-Evident Hash-Chained Audit Logger
# --------------------------------------------------------------------------- #

class AuditLogger:
    """Append-only SHA-256 hash-chained JSONL audit log with automatic redaction."""

    GENESIS = "0" * 64

    def __init__(self, path: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._prev = self._tail_hash()

    def _tail_hash(self) -> str:
        if not self.path.is_file():
            return self.GENESIS
        last = ""
        with open(self.path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                if line.strip():
                    last = line.strip()
        if not last:
            return self.GENESIS
        try:
            return str(json.loads(last).get("entry_hash", self.GENESIS))
        except json.JSONDecodeError:
            return self.GENESIS

    def record(self, event: str, data: Optional[Dict[str, Any]] = None) -> str:
        safe_data = json.loads(redact_sensitive(json.dumps(data or {}, sort_keys=True, default=str)))
        with self._lock:
            entry = {
                "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "event": event,
                "data": safe_data,
                "prev_hash": self._prev,
            }
            canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"))
            entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            entry["entry_hash"] = entry_hash
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
            self._prev = entry_hash
            return entry_hash


def verify_audit_log(path: str) -> Tuple[bool, int, str]:
    """Verify hash-chain integrity of an audit JSONL file."""
    p = Path(path)
    if not p.is_file():
        return False, 0, f"Audit log not found: {path}"
    prev = AuditLogger.GENESIS
    count = 0
    with open(p, "r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            s = raw.strip()
            if not s:
                continue
            try:
                entry = json.loads(s)
            except json.JSONDecodeError as exc:
                return False, count, f"Line {line_no}: invalid JSON ({exc})"
            recorded_hash = entry.pop("entry_hash", "")
            if entry.get("prev_hash") != prev:
                return False, count, f"Line {line_no}: prev_hash mismatch"
            canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"))
            expected = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if recorded_hash != expected:
                return False, count, f"Line {line_no}: entry_hash tampered"
            prev = recorded_hash
            count += 1
    return True, count, "ok"


# --------------------------------------------------------------------------- #
# Input Importers (stdin, raw HTTP, HAR, OpenAPI JSON)
# --------------------------------------------------------------------------- #

def load_targets_from_stdin() -> List[str]:
    out: List[str] = []
    for line in sys.stdin:
        s = line.strip()
        if s and not s.startswith("#"):
            out.append(s)
    return out


def parse_raw_http_request(path: str, scheme: str = "https") -> Dict[str, Any]:
    """Parse a Burp/ZAP raw HTTP request file into URL + non-sensitive metadata."""
    text = Path(path).read_bytes().decode("utf-8", errors="ignore")
    text = text.replace("\r\r\n", "\n").replace("\r\n", "\n").replace("\r", "\n")
    parts = text.split("\n\n", 1)
    head_lines = parts[0].splitlines()
    if not head_lines:
        raise ValueError("Empty raw HTTP request file")
    req_parts = head_lines[0].strip().split()
    if len(req_parts) < 2:
        raise ValueError(f"Malformed request line: {head_lines[0]}")
    method, target = req_parts[0].upper(), req_parts[1]
    headers: List[str] = []
    host = ""
    cookie = ""
    for line in head_lines[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kn, vn = k.strip(), v.strip()
        if kn.lower() == "host":
            host = vn
        elif kn.lower() == "cookie":
            cookie = vn
        elif kn.lower() not in ("content-length", "connection", "accept-encoding"):
            headers.append(f"{kn}: {vn}")
    if target.startswith(("http://", "https://")):
        url = target
    else:
        if not host:
            raise ValueError("Raw request uses relative path but lacks Host header")
        url = f"{scheme}://{host}{target}"
    return {"method": method, "url": url, "headers": headers, "cookie": cookie or None}


def import_from_har(path: str) -> List[str]:
    """Extract parameterized HTTP/HTTPS URLs from a .har capture."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    entries = data.get("log", {}).get("entries", [])
    seen: set[str] = set()
    urls: List[str] = []
    for ent in entries:
        u = str(ent.get("request", {}).get("url", "")).strip()
        if not u.startswith(("http://", "https://")):
            continue
        if u not in seen:
            seen.add(u)
            urls.append(u)
    return urls


def import_from_openapi(path: str, base_url_override: str = "") -> List[str]:
    """Extract endpoint URLs with query parameter placeholders from OpenAPI 3.x / Swagger 2.0 JSON."""
    raw = Path(path).read_text(encoding="utf-8")
    if Path(path).suffix.lower() in (".yml", ".yaml"):
        try:
            import yaml  # type: ignore
        except ImportError as exc:
            raise RuntimeError("YAML OpenAPI specs require optional PyYAML (pip install pyyaml)") from exc
        spec = yaml.safe_load(raw)
    else:
        spec = json.loads(raw)

    if base_url_override:
        base = base_url_override.rstrip("/")
    elif spec.get("servers"):
        base = str(spec["servers"][0].get("url", "https://target.example")).rstrip("/")
    elif spec.get("host"):
        sch = (spec.get("schemes") or ["https"])[0]
        base_path = str(spec.get("basePath") or "").rstrip("/")
        base = f"{sch}://{spec['host']}{base_path}"
    else:
        base = "https://target.example"

    urls: List[str] = []
    seen: set[str] = set()
    for route, ops in (spec.get("paths") or {}).items():
        if not isinstance(ops, dict):
            continue
        route_params = ops.get("parameters") or []
        for method, op in ops.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete") or not isinstance(op, dict):
                continue
            qparams: Dict[str, str] = {}
            for p in list(route_params) + list(op.get("parameters") or []):
                if isinstance(p, dict) and p.get("in") == "query" and p.get("name"):
                    qparams[str(p["name"])] = "1"
            clean_route = re.sub(r"\{[^}]+\}", "1", str(route))
            url = urljoin(base + "/", clean_route.lstrip("/"))
            if qparams:
                sep = "&" if "?" in url else "?"
                url = f"{url}{sep}{urlencode(qparams)}"
            if url not in seen:
                seen.add(url)
                urls.append(url)
    return urls


# --------------------------------------------------------------------------- #
# Enterprise Exporters (SARIF 2.1.0, JUnit XML, Markdown, JSONL, Compare)
# --------------------------------------------------------------------------- #

def _finding_dict(f: Any) -> Dict[str, Any]:
    return {
        "kind": f.kind.value if hasattr(f.kind, "value") else str(f.kind),
        "target_url": redact_sensitive(str(f.target_url)),
        "injected_url": redact_sensitive(str(f.injected_url)),
        "context": str(f.context or ""),
        "payload": redact_sensitive(str(f.payload)),
        "dialog_text": redact_sensitive(str(f.dialog_text or "")),
        "detail": redact_sensitive(str(f.detail or "")),
        "severity": str(getattr(f, "severity", "") or ""),
        "cwe": str(getattr(f, "cwe", "") or ""),
        "timestamp": str(f.timestamp),
    }


class JsonlStreamWriter:
    """Crash-safe, line-by-line redacted JSONL writer."""

    def __init__(self, path: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def write(self, finding: Any) -> None:
        rec = _finding_dict(finding)
        with self._lock:
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")


def export_sarif(findings: Sequence[Any], output_path: str) -> None:
    """Export redacted SARIF 2.1.0 report tagged with exact CWE IDs."""
    sarif_kinds = {
        "CONFIRMED_XSS",
        "SINK_REACHABLE_LEAD",
        "BLIND_INJECTION",
        "SECURITY_HEADER_WEAKNESS",
        "STATIC_DOM_LEAD",
        "POSTMESSAGE_NO_ORIGIN",
        "ENCODING_GAP",
        "CONTENT_TYPE_RISK",
    }
    results: List[Dict[str, Any]] = []
    for f in findings:
        d = _finding_dict(f)
        if d["kind"] not in sarif_kinds:
            continue
        sev = d["severity"].upper()
        if d["kind"] == "CONFIRMED_XSS" or sev == "HIGH":
            level = "error"
        elif sev == "INFO":
            level = "note"
        else:
            level = "warning"
        rule_id = f"REFLECTRA-{d['kind']}"
        fp = hashlib.sha256(f"{d['kind']}|{d['target_url']}|{d['context']}|{d['payload']}|{d['detail']}".encode("utf-8")).hexdigest()
        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {
                "text": f"{d['kind']} in context '{d['context'] or 'unknown'}' on {d['target_url']}"
                + (f": {d['detail']}" if d["detail"] else "")
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": d["injected_url"]},
                }
            }],
            "partialFingerprints": {"primaryLocationLineHash": fp[:32]},
            "properties": {
                "context": d["context"],
                "severity": d["severity"],
                "cwe": d["cwe"],
                "dialog_text": d["dialog_text"],
                "detail": d["detail"],
                "timestamp": d["timestamp"],
            },
        })

    rules = [
        {
            "id": "REFLECTRA-CONFIRMED_XSS",
            "name": "ConfirmedCrossSiteScripting",
            "shortDescription": {"text": "Confirmed Cross-Site Scripting (CWE-79)"},
            "properties": {"tags": ["security", "external/cwe/cwe-79"]},
        },
        {
            "id": "REFLECTRA-SINK_REACHABLE_LEAD",
            "name": "DomSinkReachableLead",
            "shortDescription": {"text": "Unconfirmed DOM sink lead (manual verification required)"},
            "properties": {"tags": ["security", "external/cwe/cwe-79"]},
        },
        {
            "id": "REFLECTRA-BLIND_INJECTION",
            "name": "BlindXssInjectionSent",
            "shortDescription": {"text": "Blind XSS probe sent (check external collector)"},
            "properties": {"tags": ["security", "external/cwe/cwe-79"]},
        },
        {
            "id": "REFLECTRA-SECURITY_HEADER_WEAKNESS",
            "name": "SecurityHeaderWeakness",
            "shortDescription": {"text": "Missing or weak HTTP security header / cookie flag (CWE-693/1004/1021)"},
            "properties": {"tags": ["security", "external/cwe/cwe-693"]},
        },
        {
            "id": "REFLECTRA-STATIC_DOM_LEAD",
            "name": "StaticDomSinkLead",
            "shortDescription": {"text": "Static JavaScript DOM sink or raw-HTML framework directive (CWE-79)"},
            "properties": {"tags": ["security", "external/cwe/cwe-79"]},
        },
        {
            "id": "REFLECTRA-POSTMESSAGE_NO_ORIGIN",
            "name": "PostMessageMissingOrigin",
            "shortDescription": {"text": "postMessage listener missing .origin validation (CWE-345)"},
            "properties": {"tags": ["security", "external/cwe/cwe-345"]},
        },
        {
            "id": "REFLECTRA-ENCODING_GAP",
            "name": "OutputEncodingGap",
            "shortDescription": {"text": "Reflected metacharacter echoed without context-aware encoding (CWE-79)"},
            "properties": {"tags": ["security", "external/cwe/cwe-79"]},
        },
        {
            "id": "REFLECTRA-CONTENT_TYPE_RISK",
            "name": "ContentTypeRisk",
            "shortDescription": {"text": "Reflected Content-Type / MIME-sniffing exposure (CWE-430/79)"},
            "properties": {"tags": ["security", "external/cwe/cwe-430"]},
        },
    ]

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Reflectra",
                    "version": VERSION,
                    "informationUri": "https://github.com/pratik-khairnar-sec/Reflectra",
                    "rules": rules,
                }
            },
            "results": results,
        }],
    }
    Path(output_path).write_text(json.dumps(sarif, indent=2), encoding="utf-8")


def export_junit_xml(findings: Sequence[Any], output_path: str) -> None:
    """Export JUnit XML report for CI/CD pass/fail pipelines."""
    confirmed = [_finding_dict(f) for f in findings if _finding_dict(f)["kind"] == "CONFIRMED_XSS"]
    suite = ET.Element(
        "testsuite",
        name="Reflectra XSS Assessment",
        tests=str(max(1, len(findings))),
        failures=str(len(confirmed)),
    )
    if not findings:
        ET.SubElement(suite, "testcase", classname="reflectra", name="no_findings")
    else:
        for i, f in enumerate(findings, start=1):
            d = _finding_dict(f)
            tc = ET.SubElement(suite, "testcase", classname=f"reflectra.{d['context'] or 'unknown'}", name=f"finding_{i}_{d['kind']}")
            if d["kind"] == "CONFIRMED_XSS":
                fail = ET.SubElement(tc, "failure", message=f"Confirmed XSS ({d['context']}) on {d['target_url']}")
                fail.text = redact_sensitive(f"URL: {d['injected_url']}\nPayload: {d['payload']}\nDialog: {d['dialog_text']}")
    Path(output_path).write_text(ET.tostring(suite, encoding="unicode", xml_declaration=True), encoding="utf-8")


def export_markdown(findings: Sequence[Any], output_path: str, target_label: str = "") -> None:
    """Export redacted, triager-ready Markdown summary."""
    rows = [_finding_dict(f) for f in findings]
    confirmed = sum(1 for r in rows if r["kind"] == "CONFIRMED_XSS")
    leads = sum(1 for r in rows if r["kind"] == "SINK_REACHABLE_LEAD")
    blind = sum(1 for r in rows if r["kind"] == "BLIND_INJECTION")
    triage = sum(1 for r in rows if r["kind"] in {
        "SECURITY_HEADER_WEAKNESS", "STATIC_DOM_LEAD", "POSTMESSAGE_NO_ORIGIN",
        "ENCODING_GAP", "CONTENT_TYPE_RISK",
    })
    errors = sum(1 for r in rows if r["kind"] == "ERROR")
    lines = [
        f"# Reflectra v{VERSION} Assessment Report",
        "",
        f"- **Target:** `{redact_sensitive(target_label or 'as configured')}`",
        f"- **Generated:** `{datetime.now(timezone.utc).isoformat(timespec='seconds')}`",
        f"- **Confirmed XSS:** `{confirmed}` | **Sink Leads:** `{leads}` | **Blind Sent:** `{blind}` | **Passive/Triage:** `{triage}` | **Errors:** `{errors}`",
        "",
        "| # | Kind | Severity | CWE | Context | Target | Detail |",
        "| ---: | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for i, r in enumerate(rows, start=1):
        lines.append(
            f"| {i} | `{r['kind']}` | `{r['severity'] or '-'}` | `{r['cwe'] or '-'}` | `{r['context'] or 'unknown'}` | `{r['target_url']}` | `{r['dialog_text'] or r['detail']}` |"
        )
    Path(output_path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def compare_reports(previous_json_path: str, current_findings: Sequence[Any]) -> Dict[str, List[str]]:
    """Diff current findings against a saved Reflectra JSON report (NEW / FIXED / PERSISTENT)."""
    prev = json.loads(Path(previous_json_path).read_text(encoding="utf-8"))
    def _key(d: Dict[str, Any]) -> str:
        return f"{d.get('kind','')}|{d.get('target_url','')}|{d.get('context','')}"

    prev_set = {_key(f) for f in prev.get("findings", []) if f.get("kind") == "CONFIRMED_XSS"}
    curr_set = {_key(_finding_dict(f)) for f in current_findings if _finding_dict(f)["kind"] == "CONFIRMED_XSS"}
    return {
        "new": sorted(curr_set - prev_set),
        "fixed": sorted(prev_set - curr_set),
        "persistent": sorted(curr_set & prev_set),
    }


# --------------------------------------------------------------------------- #
# Cookie/Header-Free Webhooks (Slack / Discord / Teams)
# --------------------------------------------------------------------------- #

def send_webhook_notification(
    webhook_url: str,
    kind: str,
    confirmed: int,
    leads: int,
    errors: int,
    target_label: str = "",
) -> bool:
    """Send a redacted scan summary webhook. Accepts no cookies or auth headers."""
    import requests

    if not webhook_url or not webhook_url.startswith(("https://", "http://")):
        return False
    text = (
        f"Reflectra v{VERSION} scan complete | target={redact_sensitive(target_label or 'configured')} "
        f"| confirmed={confirmed} | sink_leads={leads} | errors={errors}"
    )
    k = (kind or "slack").lower()
    if k == "discord":
        payload = {"content": text}
    elif k == "teams":
        payload = {"text": text}
    else:
        payload = {"text": text}
    try:
        resp = requests.post(webhook_url, json=payload, timeout=15)
        return 200 <= resp.status_code < 300
    except requests.RequestException:
        return False


# --------------------------------------------------------------------------- #
# Live Pure-Stdlib ANSI Dashboard (Optional --tui)
# --------------------------------------------------------------------------- #

class LiveTUI:
    """Lightweight stderr status dashboard with RPS & counters (zero curses deps)."""

    def __init__(self, total_tasks: int = 0, enabled: bool = False):
        self.total = max(0, int(total_tasks))
        self.enabled = enabled
        self.done = 0
        self.confirmed = 0
        self.leads = 0
        self.errors = 0
        self.start = time.monotonic()
        self._lock = threading.Lock()
        self._last_draw = 0.0

    def update(self, kind: Optional[str] = None, force: bool = False) -> None:
        if not self.enabled:
            return
        with self._lock:
            if kind is not None:
                self.done += 1
                if kind == "CONFIRMED_XSS":
                    self.confirmed += 1
                elif kind == "SINK_REACHABLE_LEAD":
                    self.leads += 1
                elif kind == "ERROR":
                    self.errors += 1
            now = time.monotonic()
            if not force and (now - self._last_draw) < 0.25:
                return
            self._last_draw = now
            elapsed = max(0.01, now - self.start)
            rps = self.done / elapsed
            line = (
                f"\r[TUI] {self.done}/{self.total or '?'} | RPS={rps:.1f} "
                f"| CONFIRMED={self.confirmed} | LEADS={self.leads} | ERR={self.errors}   "
            )
            sys.stderr.write(ui_safe(line, sys.stderr))
            sys.stderr.flush()

    def finish(self) -> None:
        if not self.enabled:
            return
        self.update(force=True)
        sys.stderr.write("\n")
        sys.stderr.flush()


# --------------------------------------------------------------------------- #
# Diagnostics (--doctor) & Offline Loopback Self-Test (--self-test)
# --------------------------------------------------------------------------- #

def run_doctor(payload_file: str) -> Dict[str, Any]:
    """Inspect runtime environment without sending external network traffic."""
    from . import config as cfgmod

    mods = {m: bool(importlib.util.find_spec(m)) for m in ("requests", "urllib3", "selenium", "webdriver_manager", "pytest", "yaml")}
    chrome_bins = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome")
    chrome_path = next((shutil.which(b) for b in chrome_bins if shutil.which(b)), None)

    payload_exists = os.path.isfile(payload_file)
    payload_count = 0
    if payload_exists:
        with open(payload_file, "r", encoding="utf-8", errors="ignore") as fh:
            payload_count = sum(1 for ln in fh if ln.strip() and not ln.lstrip().startswith("#"))

    tg_tok, tg_chat = cfgmod.get_telegram_creds()
    tg_status = "missing"
    if tg_tok and tg_chat:
        tg_status = "valid_format" if cfgmod.is_valid_telegram_token(tg_tok) else "invalid_format"

    ok = bool(mods["requests"] and mods["urllib3"] and payload_exists and payload_count > 0)
    env_proxies = sorted(k for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy") if os.environ.get(k))
    return {
        "ok": ok,
        "tool": "Reflectra",
        "version": VERSION,
        "python": sys.version.split()[0],
        "modules": mods,
        "chrome_binary": chrome_path,
        "payload_file": payload_file,
        "payload_count": payload_count,
        "profiles": cfgmod.list_profiles(),
        "telegram_status": tg_status,
        "browser_ready": bool(mods["selenium"] and mods["webdriver_manager"] and chrome_path),
        "env_proxies_set": env_proxies,
    }


def run_self_test() -> Dict[str, Any]:
    """Offline loopback E2E test on ephemeral 127.0.0.1:0 (never uses port 8080)."""
    import logging
    import tempfile
    from .probe import build_session, probe_target

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            from urllib.parse import parse_qs
            qs = parse_qs(urlsplit(self.path).query)
            q = qs.get("q", [""])[0]
            body = f"<html><body><p>result:{q}</p></body></html>".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    logger = logging.getLogger("reflectra.selftest")
    logger.addHandler(logging.NullHandler())

    checks: Dict[str, bool] = {}
    try:
        # 1. Loopback reflection probe & context tagging
        sess = build_session(None, None, False)
        res = probe_target(f"http://127.0.0.1:{port}/search?q=test", sess, logger, request_timeout=5.0)
        checks["loopback_probe_reflected"] = bool(res and res[0].reflection.reflected and "html" in res[0].reflection.contexts)

        # 2. ScopeGuard deny-wins
        sg = ScopeGuard(allow_rules=["*.example.com"], deny_rules=["admin.example.com"])
        checks["scope_guard"] = sg.is_allowed("https://app.example.com")[0] and not sg.is_allowed("https://admin.example.com")[0]

        # 3. Redaction & Audit hash-chain
        with tempfile.TemporaryDirectory() as td:
            audit_path = os.path.join(td, "audit.jsonl")
            al = AuditLogger(audit_path)
            al.record("test", {"note": "Authorization: Bearer super_secret_token_value"})
            ok_chain, cnt, _ = verify_audit_log(audit_path)
            raw_audit = Path(audit_path).read_text(encoding="utf-8")
            checks["audit_chain_and_redaction"] = ok_chain and cnt == 1 and "super_secret_token_value" not in raw_audit

            # 4. SARIF export schema sanity
            from .models import Finding, FindingKind
            sarif_path = os.path.join(td, "out.sarif")
            export_sarif([Finding(FindingKind.CONFIRMED_XSS, f"http://127.0.0.1:{port}/search", "marker", f"http://127.0.0.1:{port}/search?q=marker", "html")], sarif_path)
            parsed = json.loads(Path(sarif_path).read_text(encoding="utf-8"))
            checks["sarif_export"] = parsed.get("version") == "2.1.0" and len(parsed["runs"][0]["results"]) == 1

            # 5. v8.1.0 passive/benign analyzers
            from .audit_headers import audit_response_headers
            from .discovery import extract_page_artifacts
            from .encoding_probe import classify_char_handling
            from .js_audit import audit_js_source

            hdr_f = audit_response_headers(f"http://127.0.0.1:{port}/", {"Content-Type": "text/html"}, set_cookies=["s=NEVERLEAK"])
            checks["audit_headers"] = bool(hdr_f) and all("NEVERLEAK" not in x.detail for x in hdr_f)

            disc = extract_page_artifacts(f"http://127.0.0.1:{port}/", '<a href="/next?a=1">n</a><script src="/a.js"></script>')
            checks["discovery"] = bool(disc["urls"] and disc["scripts"])

            js_f = audit_js_source(f"http://127.0.0.1:{port}/a.js", "el.innerHTML = location.hash; window.addEventListener('message', e => eval(e.data));")
            checks["js_audit"] = any(x.kind == FindingKind.STATIC_DOM_LEAD for x in js_f) and any(x.kind == FindingKind.POSTMESSAGE_NO_ORIGIN for x in js_f)

            checks["encoding_probe"] = (
                classify_char_handling("a<b", "a", "<", "b") == "RAW"
                and classify_char_handling("a&lt;b", "a", "<", "b") == "HTML_ENCODED"
            )
    finally:
        server.shutdown()
        server.server_close()

    return {
        "ok": all(checks.values()),
        "version": VERSION,
        "loopback_port": port,
        "checks": checks,
    }
