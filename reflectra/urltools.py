"""
reflectra.urltools
--------------------
Shared representation of "one injectable point on one URL" so the probe
phase and the confirmation phase inject into exactly the same set of
locations (query params, fragment params, or a synthetic param when the
URL has neither).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Sequence
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

STATIC_ASSET_EXTENSIONS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp",
    ".css", ".js", ".mjs", ".map", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".pdf", ".zip", ".tar", ".gz", ".mp3", ".mp4", ".avi", ".mov", ".webm",
})


def is_static_asset_url(url: str) -> bool:
    """Return True when the URL path ends with a static media/asset extension."""
    path = (urlsplit(url).path or "").lower()
    return any(path.endswith(ext) for ext in STATIC_ASSET_EXTENSIONS)


@dataclass(frozen=True)
class ParamPoint:
    base_url: str
    location: str  # "query" | "fragment" | "fragment-raw" | "synthetic"
    param: str

    def render(self, value: str) -> str:
        scheme, netloc, path, query_string, fragment = urlsplit(self.base_url)
        scheme = scheme or "http"

        if self.location == "query":
            params = parse_qs(query_string, keep_blank_values=True)
            params[self.param] = [value]
            new_query = urlencode(params, doseq=True)
            return urlunsplit((scheme, netloc, path, new_query, fragment))

        if self.location == "fragment":
            params = parse_qs(fragment, keep_blank_values=True)
            params[self.param] = [value]
            new_fragment = urlencode(params, doseq=True)
            return urlunsplit((scheme, netloc, path, query_string, new_fragment))

        if self.location == "fragment-raw":
            return urlunsplit((scheme, netloc, path, query_string, value))

        if self.location == "synthetic":
            new_query = urlencode({self.param: value})
            return urlunsplit((scheme, netloc, path, new_query, fragment))

        raise ValueError(f"unknown location: {self.location}")


def injection_points(
    url: str,
    only_params: bool = False,
    skip_query: bool = False,
    skip_fragment: bool = False,
    custom_params: Optional[Sequence[str]] = None,
) -> list[ParamPoint]:
    scheme, netloc, path, query_string, fragment = urlsplit(url)
    points: list[ParamPoint] = []
    seen: set[tuple[str, str]] = set()

    def _add(location: str, param: str) -> None:
        key = (location, param)
        if key not in seen:
            seen.add(key)
            points.append(ParamPoint(url, location, param))

    if not skip_query:
        query_params = parse_qs(query_string, keep_blank_values=True)
        for key in query_params:
            _add("query", key)
        for cp in custom_params or ():
            name = (cp or "").strip()
            if name:
                _add("query", name)

    if fragment and not skip_fragment:
        if "=" in fragment:
            frag_params = parse_qs(fragment, keep_blank_values=True)
            for key in frag_params:
                _add("fragment", key)
        else:
            _add("fragment-raw", "_frag")

    if not points and not only_params:
        _add("synthetic", "test")

    return points
