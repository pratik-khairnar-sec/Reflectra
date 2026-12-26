"""
reflectra.models
------------------
Shared enums and small dataclasses used across probe, planner, browser,
and v8.1.0 passive/benign security analyzers.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


class ProbeState(str, Enum):
    REFLECTED = "REFLECTED"
    NOT_REFLECTED = "NOT_REFLECTED"
    AMBIGUOUS = "AMBIGUOUS"
    TIMEOUT = "TIMEOUT"
    CONNECTION_ERROR = "CONNECTION_ERROR"
    HTTP_ERROR = "HTTP_ERROR"


class FindingKind(str, Enum):
    CONFIRMED_XSS = "CONFIRMED_XSS"
    SINK_REACHABLE_LEAD = "SINK_REACHABLE_LEAD"
    BLIND_INJECTION = "BLIND_INJECTION"
    SECURITY_HEADER_WEAKNESS = "SECURITY_HEADER_WEAKNESS"
    STATIC_DOM_LEAD = "STATIC_DOM_LEAD"
    POSTMESSAGE_NO_ORIGIN = "POSTMESSAGE_NO_ORIGIN"
    ENCODING_GAP = "ENCODING_GAP"
    CONTENT_TYPE_RISK = "CONTENT_TYPE_RISK"
    ERROR = "ERROR"
    INCONCLUSIVE = "INCONCLUSIVE"


@dataclass
class ReflectionResult:
    marker: str
    state: ProbeState
    contexts: set[str] = field(default_factory=set)
    occurrences: int = 0
    html_encoded: bool = False
    js_string_escaped: bool = False
    detail: str = ""

    @property
    def reflected(self) -> bool:
        return self.state == ProbeState.REFLECTED


@dataclass
class Finding:
    kind: FindingKind
    target_url: str
    payload: str
    injected_url: str
    context: str = ""
    dialog_text: str = ""
    detail: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))
    severity: str = ""
    cwe: str = ""
