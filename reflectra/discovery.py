"""
reflectra.discovery
----------------------
Advanced passive, GET-only, same-origin BFS website crawler and endpoint
discovery engine for Reflectra v8.1.0:
  - Unlimited mode: max_depth=-1, max_pages=0, max_urls=0
  - Multi-threaded BFS worker pool honoring RateLimiter/SafetyBudget/CircuitBreaker
  - Extracts links from <a>, <area>, <link>, <iframe>, <frame>, <base>,
    <meta refresh>, data-href/data-url/data-src/data-endpoint, GET <form>
    (including hidden fields), and inline/external JavaScript routes
  - Passively inventories POST forms (never submits them!)
  - Parses /robots.txt (including Sitemap: directives) & recursive <sitemapindex>
  - Infinite-loop protection: path-segment repeat guard + exact/shape dedup
  - Strictly filtered through same-origin & ScopeGuard deny-wins checks
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from .urltools import is_static_asset_url

_SKIP_CRAWL_SEGMENTS = (
    "logout", "log-out", "log_out", "signout", "sign-out", "sign_out",
    "delete", "remove", "destroy", "deactivate", "unsubscribe",
)

_META_REFRESH_RE = re.compile(r"url\s*=\s*['\"]?([^'\"\s;>]+)", re.IGNORECASE)

_JS_ENDPOINT_RES = (
    re.compile(r"""\bfetch\s*\(\s*['"`]((?:https?://|/|./|\.\./)[^'"`\s\\{}()]{1,220})['"`]"""),
    re.compile(r"""\baxios\.(?:get|post|put|patch|delete|request)\s*\(\s*['"`]((?:https?://|/|./|\.\./)[^'"`\s\\{}()]{1,220})['"`]"""),
    re.compile(r"""\.(?:open)\s*\(\s*['"`](?:GET|POST|PUT|PATCH|DELETE)['"`]\s*,\s*['"`]((?:https?://|/|./|\.\./)[^'"`\s\\{}()]{1,220})['"`]""", re.IGNORECASE),
    re.compile(r"""(?:\$|\bjQuery)\.(?:get|post|ajax|getJSON)\s*\(\s*['"`]((?:https?://|/|./|\.\./)[^'"`\s\\{}()]{1,220})['"`]"""),
    re.compile(r"""\b(?:location\.href|window\.location|action|endpoint|apiUrl|url)\s*[:=]\s*['"`]((?:/[A-Za-z0-9_.\-/]{1,180})(?:\?[A-Za-z0-9_=&%.\-]{1,180})?)['"`]"""),
    re.compile(r"""\b(?:path|route|pathname|page|to|href)\s*['"]?\s*[:=]\s*['"`]((?:/[A-Za-z0-9_.\-/]{1,180})(?:\?[A-Za-z0-9_=&%.\-]{1,180})?)['"`]"""),
    re.compile(r"""['"`](/(?:api|v\d+|search|query|user|users|admin|account|auth|login|register|profile|item|items|product|products|page|pages|docs|app|dashboard|settings|filter|find|view|details|report|export|download|upload|graphql|rest)[A-Za-z0-9_.\-/]*(?:\?[A-Za-z0-9_=&%.\-]{1,180})?)['"`]""", re.IGNORECASE),
)

_INLINE_SCRIPT_RE = re.compile(r"<script\b(?![^>]*\bsrc=)[^>]*>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL)


class _PageExtractor(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.effective_base = base_url
        self.links: List[str] = []
        self.scripts: List[str] = []
        self.forms: List[Tuple[str, str, List[str]]] = []
        self.unsafe_blank_links: List[str] = []
        self._cur_form_action: Optional[str] = None
        self._cur_form_method: str = "GET"
        self._cur_form_params: List[str] = []

    def _add_link(self, raw: str) -> None:
        val = (raw or "").strip()
        if not val or val.startswith(("#", "mailto:", "tel:", "javascript:", "data:", "blob:")):
            if val.startswith("#/"):
                self.links.append(urljoin(self.effective_base, val))
            return
        self.links.append(urljoin(self.effective_base, val))

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        ad = {k.lower(): (v or "") for k, v in attrs}

        if t == "base":
            href = ad.get("href", "").strip()
            if href:
                self.effective_base = urljoin(self.base_url, href)
            return

        if t in ("a", "area"):
            href = ad.get("href", "").strip()
            if href:
                self._add_link(href)
                if t == "a" and ad.get("target", "").lower() == "_blank":
                    rel = ad.get("rel", "").lower()
                    if "noopener" not in rel:
                        full = urljoin(self.effective_base, href)
                        if not href.startswith(("#", "mailto:", "tel:", "javascript:")):
                            self.unsafe_blank_links.append(full)
        elif t == "link":
            rel = ad.get("rel", "").lower()
            href = ad.get("href", "").strip()
            if href and not any(x in rel for x in ("stylesheet", "icon", "preload", "prefetch", "font", "manifest", "shortcut")):
                self._add_link(href)
        elif t in ("iframe", "frame", "embed"):
            src = ad.get("src", "").strip()
            if src:
                self._add_link(src)
        elif t == "meta":
            if ad.get("http-equiv", "").lower() == "refresh":
                m = _META_REFRESH_RE.search(ad.get("content", ""))
                if m:
                    self._add_link(m.group(1))
        elif t == "script":
            src = ad.get("src", "").strip()
            if src:
                self.scripts.append(urljoin(self.effective_base, src))
        elif t == "form":
            action = ad.get("action", "").strip()
            self._cur_form_action = urljoin(self.effective_base, action) if action else self.effective_base
            self._cur_form_method = (ad.get("method") or "GET").upper()
            self._cur_form_params = []
        elif t in ("input", "textarea", "select") and self._cur_form_action is not None:
            name = ad.get("name", "").strip()
            itype = ad.get("type", "").lower()
            if name and itype not in ("submit", "button", "reset", "image", "file", "password"):
                if name not in self._cur_form_params:
                    self._cur_form_params.append(name)
        elif t == "button":
            fa = ad.get("formaction", "").strip()
            if fa:
                self._add_link(fa)

        # Data-attribute routes common in SPAs / server templates
        for attr in ("data-href", "data-url", "data-src", "data-endpoint", "data-action"):
            val = ad.get(attr, "").strip()
            if val:
                self._add_link(val)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._cur_form_action is not None:
            self.forms.append((self._cur_form_action, self._cur_form_method, list(self._cur_form_params)))
            self._cur_form_action = None
            self._cur_form_method = "GET"
            self._cur_form_params = []


def _same_origin(base_url: str, candidate: str) -> bool:
    b = urlsplit(base_url)
    c = urlsplit(candidate)
    if c.scheme not in ("http", "https"):
        return False
    return (b.scheme.lower(), b.netloc.lower()) == (c.scheme.lower(), c.netloc.lower())


def _is_loop_path(url: str) -> bool:
    """Detect broken relative-link recursion (e.g. /a/b/a/b/a/b) without limiting normal depth."""
    parts = [p for p in (urlsplit(url).path or "").split("/") if p]
    if len(parts) < 8:
        return False
    counts: Dict[str, int] = {}
    for seg in parts:
        counts[seg] = counts.get(seg, 0) + 1
        if counts[seg] >= 4:
            return True
    return False


def _is_destructive_path(url: str) -> bool:
    path_low = (urlsplit(url).path or "").lower()
    parts = [p for p in path_low.split("/") if p]
    return any(seg in parts or seg == part.split(".")[0] for part in parts for seg in _SKIP_CRAWL_SEGMENTS)


def _url_shape(url: str) -> Tuple[str, str, str, Tuple[str, ...]]:
    sp = urlsplit(url)
    keys = tuple(sorted({k for k, _ in parse_qsl(sp.query, keep_blank_values=True)}))
    return (sp.scheme.lower(), sp.netloc.lower(), sp.path, keys)


def _strip_frag_unless_spa(url: str) -> str:
    sp = urlsplit(url)
    if sp.fragment.startswith("/") and "=" in sp.fragment:
        return url
    return urlunsplit(sp._replace(fragment=""))


_JS_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")
_JS_LINE_COMMENT_RE = re.compile(r"(?<!:)//[^\r\n]*")


def _strip_js_comments(js_text: str) -> str:
    return _JS_LINE_COMMENT_RE.sub("", _JS_BLOCK_COMMENT_RE.sub("", js_text or ""))


def extract_js_endpoints(base_url: str, js_text: str, scope_guard=None, max_urls: int = 0) -> List[str]:
    """Passively mine same-origin relative/absolute & JSON-escaped SPA routes from JavaScript."""
    cleaned = _strip_js_comments(js_text)
    if not cleaned:
        return []
    if r"\/" in cleaned:
        cleaned = cleaned.replace(r"\/", "/")
    found: List[str] = []
    seen: set[str] = set()
    for rx in _JS_ENDPOINT_RES:
        for m in rx.finditer(cleaned):
            raw = m.group(1).strip().rstrip(",;)")
            if not raw or raw.startswith("//") or any(ch in raw for ch in ("<", ">", "{", "}", " ", "\n", "\r")):
                continue
            full = _strip_frag_unless_spa(urljoin(base_url, raw))
            if not _same_origin(base_url, full):
                continue
            if scope_guard is not None and not scope_guard.is_allowed(full)[0]:
                continue
            if is_static_asset_url(full) or _is_destructive_path(full):
                continue
            if full not in seen:
                seen.add(full)
                found.append(full)
                if max_urls > 0 and len(found) >= max_urls:
                    return found
    return found


def extract_page_artifacts(
    base_url: str,
    html_body: str,
    scope_guard=None,
    max_urls: int = 0,
    mine_js: bool = True,
) -> Dict[str, Any]:
    """Passively extract same-origin links, parameterized URLs, GET forms, POST form
    inventory (never submitted!), JS routes, scripts, and unsafe _blank anchors."""
    parser = _PageExtractor(base_url)
    try:
        parser.feed(html_body or "")
        parser.close()
    except Exception:  # noqa: BLE001
        pass

    cap = max(0, int(max_urls or 0))

    def _keep(u: str) -> bool:
        if not _same_origin(base_url, u):
            return False
        if scope_guard is not None and not scope_guard.is_allowed(u)[0]:
            return False
        return True

    def _under_cap(lst: list) -> bool:
        return cap <= 0 or len(lst) < cap

    discovered: List[str] = []
    nav_links: List[str] = []
    post_forms: List[str] = []
    post_form_specs: List[Dict[str, Any]] = []
    js_endpoints: List[str] = []
    seen: set[str] = set()
    seen_nav: set[str] = set()
    seen_post: set[str] = set()

    for link in parser.links:
        clean_link = _strip_frag_unless_spa(link)
        if _keep(clean_link) and not is_static_asset_url(clean_link) and clean_link not in seen_nav:
            if cap <= 0 or len(nav_links) < cap * 2:
                seen_nav.add(clean_link)
                nav_links.append(clean_link)
        if _under_cap(discovered) and _keep(clean_link) and ("?" in clean_link) and clean_link not in seen:
            seen.add(clean_link)
            discovered.append(clean_link)

    for action, method, params in parser.forms:
        if not _keep(action):
            continue
        if method == "GET":
            if not params or not _under_cap(discovered):
                continue
            sp = urlsplit(action)
            existing = dict(parse_qsl(sp.query, keep_blank_values=True))
            for p in params:
                existing.setdefault(p, "1")
            full = urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(existing), ""))
            if full not in seen:
                seen.add(full)
                discovered.append(full)
        else:
            label = f"{method} {action}" + (f" [{', '.join(params)}]" if params else "")
            if label not in seen_post:
                seen_post.add(label)
                post_forms.append(label)
                post_form_specs.append({"method": method, "action": action, "params": list(params)})

    if mine_js and html_body:
        for m in _INLINE_SCRIPT_RE.finditer(html_body):
            for ep in extract_js_endpoints(parser.effective_base, m.group(1), scope_guard=scope_guard, max_urls=cap):
                if ep not in seen_nav:
                    seen_nav.add(ep)
                    nav_links.append(ep)
                if ep not in js_endpoints:
                    js_endpoints.append(ep)
                if "?" in ep and ep not in seen and _under_cap(discovered):
                    seen.add(ep)
                    discovered.append(ep)

    scripts: List[str] = []
    seen_s: set[str] = set()
    for s in parser.scripts:
        if _keep(s) and s not in seen_s and (cap <= 0 or len(scripts) < cap):
            seen_s.add(s)
            scripts.append(s)

    return {
        "urls": discovered,
        "nav_links": nav_links,
        "js_endpoints": js_endpoints,
        "post_forms": post_forms,
        "post_form_specs": post_form_specs,
        "scripts": scripts,
        "unsafe_blank_links": sorted(set(parser.unsafe_blank_links))[:50],
    }


def discover_meta_endpoints(
    base_url: str,
    session,
    scope_guard=None,
    timeout: float = 8.0,
    max_urls: int = 0,
    max_sitemaps: int = 10,
) -> List[str]:
    """Passively inspect same-origin /robots.txt (Allow/Disallow/Sitemap) and
    recursive /sitemap.xml (<urlset> & <sitemapindex>)."""
    sp = urlsplit(base_url)
    origin = f"{sp.scheme}://{sp.netloc}"
    cap = max(0, int(max_urls or 0))
    found: List[str] = []
    seen: set[str] = set()
    sitemap_queue: deque[str] = deque([f"{origin}/sitemap.xml"])
    sitemaps_seen: set[str] = set()

    def _add(u: str) -> None:
        if (cap > 0 and len(found) >= cap) or u in seen:
            return
        if not _same_origin(origin, u):
            return
        if scope_guard is not None and not scope_guard.is_allowed(u)[0]:
            return
        if is_static_asset_url(u) or _is_destructive_path(u):
            return
        seen.add(u)
        found.append(u)

    # robots.txt
    try:
        r = session.get(f"{origin}/robots.txt", timeout=timeout)
        if r.status_code == 200 and r.text:
            for line in r.text.splitlines():
                ms = re.match(r"(?i)^\s*sitemap\s*:\s*(\S+)", line)
                if ms:
                    sm = ms.group(1).strip()
                    if _same_origin(origin, sm) and sm not in sitemaps_seen:
                        sitemap_queue.append(sm)
                    continue
                m = re.match(r"(?i)^\s*(?:allow|disallow)\s*:\s*(\S+)", line)
                if m:
                    path = m.group(1).strip()
                    if path.startswith("/") and "*" not in path and "$" not in path:
                        _add(urljoin(origin + "/", path.lstrip("/")))
    except Exception:  # noqa: BLE001
        pass

    # sitemap.xml + nested <sitemapindex>
    while sitemap_queue and len(sitemaps_seen) < max(1, int(max_sitemaps)):
        sm_url = sitemap_queue.popleft()
        if sm_url in sitemaps_seen:
            continue
        sitemaps_seen.add(sm_url)
        if not _same_origin(origin, sm_url):
            continue
        if scope_guard is not None and not scope_guard.is_allowed(sm_url)[0]:
            continue
        try:
            r = session.get(sm_url, timeout=timeout)
            if r.status_code != 200 or not r.text:
                continue
            root = ET.fromstring(r.text)
            root_tag = root.tag.lower()
            if root_tag.endswith("sitemapindex"):
                for elem in root.iter():
                    if elem.tag.lower().endswith("loc") and elem.text:
                        child = elem.text.strip()
                        if _same_origin(origin, child) and child not in sitemaps_seen:
                            sitemap_queue.append(child)
            else:
                for elem in root.iter():
                    if elem.tag.lower().endswith("loc") and elem.text:
                        _add(elem.text.strip())
                        if cap > 0 and len(found) >= cap:
                            return found
        except Exception:  # noqa: BLE001
            continue

    return found


def crawl_site(
    seed_urls: Sequence[str],
    session,
    scope_guard=None,
    max_depth: int = -1,
    max_pages: int = 0,
    max_urls: int = 0,
    timeout: float = 8.0,
    rate_limiter=None,
    safety_budget=None,
    circuit_breaker=None,
    include_meta: bool = True,
    mine_js: bool = True,
    threads: int = 4,
    logger=None,
) -> Dict[str, List[str]]:
    """Concurrent, GET-only, same-origin BFS crawler strictly enforced by ScopeGuard.

    Args:
      max_depth: -1 = unlimited, 0 = seed page(s) only, N>0 = exact BFS depth cap.
      max_pages: 0 = unlimited HTML pages fetched, N>0 = hard page cap.
      max_urls:  0 = unlimited discovered endpoints, N>0 = hard endpoint cap.
    """
    depth_unlimited = int(max_depth) < 0
    depth_cap = -1 if depth_unlimited else max(0, int(max_depth))
    page_cap = max(0, int(max_pages or 0))
    url_cap = max(0, int(max_urls or 0))
    workers = max(1, min(16, int(threads or 4)))

    queue: deque[Tuple[str, int, str]] = deque()
    visited_shapes: set[Tuple[str, str, str, Tuple[str, ...]]] = set()
    pages_visited: List[str] = []
    endpoints: List[str] = []
    seen_endpoints: set[str] = set()
    all_routes: List[str] = []
    seen_routes: set[str] = set()
    scripts: List[str] = []
    seen_scripts: set[str] = set()
    fetched_scripts: set[str] = set()
    post_forms: List[str] = []
    post_form_specs: List[Dict[str, Any]] = []
    seen_post: set[str] = set()
    unsafe_blank: set[str] = set()
    meta_origins_checked: set[str] = set()

    def _enqueue(raw_url: str, depth: int, origin_seed: str) -> None:
        clean = _strip_frag_unless_spa(raw_url)
        if not _same_origin(origin_seed, clean):
            return
        if scope_guard is not None and not scope_guard.is_allowed(clean)[0]:
            return
        if is_static_asset_url(clean) or _is_destructive_path(clean) or _is_loop_path(clean):
            return
        shape = _url_shape(clean)
        if shape in visited_shapes:
            return
        visited_shapes.add(shape)
        queue.append((clean, depth, origin_seed))

    def _record_route(u: str, origin_seed: str) -> None:
        clean = _strip_frag_unless_spa(u)
        if clean in seen_routes:
            return
        if not _same_origin(origin_seed, clean):
            return
        if scope_guard is not None and not scope_guard.is_allowed(clean)[0]:
            return
        if is_static_asset_url(clean) or _is_destructive_path(clean) or _is_loop_path(clean):
            return
        seen_routes.add(clean)
        all_routes.append(clean)

    def _record_endpoint(u: str, origin_seed: str) -> None:
        clean = _strip_frag_unless_spa(u)
        if (url_cap > 0 and len(endpoints) >= url_cap) or clean in seen_endpoints:
            return
        if not _same_origin(origin_seed, clean):
            return
        if scope_guard is not None and not scope_guard.is_allowed(clean)[0]:
            return
        if is_static_asset_url(clean) or _is_destructive_path(clean) or _is_loop_path(clean):
            return
        seen_endpoints.add(clean)
        endpoints.append(clean)

    def _fetch_one(url: str) -> Tuple[str, Optional[str], Optional[str], Optional[str]]:
        """Returns (eff_url, content_type, text, err_reason)."""
        if circuit_breaker is not None and not circuit_breaker.allow(url):
            return url, None, None, "circuit_open"
        if safety_budget is not None:
            ok, reason = safety_budget.allow_request()
            if not ok:
                return url, None, None, f"budget:{reason}"
        if rate_limiter is not None and not rate_limiter.wait():
            return url, None, None, "stopped"
        try:
            resp = session.get(url, timeout=timeout, allow_redirects=True)
        except Exception as exc:  # noqa: BLE001
            if safety_budget is not None:
                safety_budget.record_error()
            if circuit_breaker is not None:
                circuit_breaker.record_failure(url)
            if logger is not None:
                logger.debug(f"[crawl] fetch failed for {url}: {exc}")
            return url, None, None, "req_error"
        eff_url = resp.url or url
        if resp.status_code == 429 or resp.status_code >= 500:
            if safety_budget is not None:
                safety_budget.record_error()
            if circuit_breaker is not None:
                circuit_breaker.record_failure(eff_url)
            return eff_url, None, None, f"http:{resp.status_code}"
        if circuit_breaker is not None:
            circuit_breaker.record_success(eff_url)
        ctype = str(resp.headers.get("Content-Type", "") or "").lower()
        return eff_url, ctype, (resp.text or ""), None

    for seed in seed_urls:
        sp = urlsplit(seed)
        if sp.scheme not in ("http", "https"):
            continue
        origin = f"{sp.scheme}://{sp.netloc}"
        _enqueue(seed, 0, origin)
        _record_route(seed, origin)
        if include_meta and origin not in meta_origins_checked:
            meta_origins_checked.add(origin)
            for mu in discover_meta_endpoints(seed, session, scope_guard=scope_guard, timeout=timeout, max_urls=url_cap):
                _record_route(mu, origin)
                if "?" in mu:
                    _record_endpoint(mu, origin)
                if depth_unlimited or depth_cap > 0:
                    _enqueue(mu, 1, origin)

    scheduled = 0
    stop_budget = False
    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            inflight: dict[Any, Tuple[str, int, str]] = {}
            while (queue or inflight) and not stop_budget:
                while queue and len(inflight) < workers and not stop_budget:
                    if page_cap > 0 and scheduled >= page_cap:
                        break
                    cur_url, depth, origin = queue.popleft()
                    scheduled += 1
                    inflight[pool.submit(_fetch_one, cur_url)] = (cur_url, depth, origin)

                if not inflight:
                    break

                done, _ = wait(list(inflight.keys()), return_when=FIRST_COMPLETED)
                for fut in done:
                    _orig_url, depth, origin = inflight.pop(fut)
                    try:
                        eff_url, ctype, text, err = fut.result()
                    except Exception:  # noqa: BLE001
                        continue
                    if err and err.startswith("budget:"):
                        if logger is not None:
                            logger.warning(f"[crawl] safety budget reached ({err}); stopping crawl.")
                        stop_budget = True
                        continue
                    if err or ctype is None:
                        continue
                    if not _same_origin(origin, eff_url):
                        continue
                    if scope_guard is not None and not scope_guard.is_allowed(eff_url)[0]:
                        continue

                    pages_visited.append(eff_url)
                    _record_route(eff_url, origin)
                    if logger is not None and len(pages_visited) % 25 == 0:
                        logger.info(f"[crawl] progress: {len(pages_visited)} page(s) visited, {len(endpoints)} parameterized endpoint(s), {len(queue)} queued")

                    if ctype and "html" not in ctype:
                        continue

                    art = extract_page_artifacts(eff_url, text or "", scope_guard=scope_guard, max_urls=url_cap, mine_js=mine_js)
                    for u in art["urls"]:
                        _record_endpoint(u, origin)
                        _record_route(u, origin)
                    for nl in art["nav_links"]:
                        _record_route(nl, origin)
                    for idx_pf, pf in enumerate(art["post_forms"]):
                        if pf not in seen_post:
                            seen_post.add(pf)
                            post_forms.append(pf)
                            specs = art.get("post_form_specs") or []
                            if idx_pf < len(specs):
                                post_form_specs.append(specs[idx_pf])
                    for s in art["scripts"]:
                        if s not in seen_scripts and (url_cap <= 0 or len(scripts) < url_cap):
                            seen_scripts.add(s)
                            scripts.append(s)
                    unsafe_blank.update(art["unsafe_blank_links"])

                    if depth_unlimited or depth < depth_cap:
                        for nxt in art["nav_links"]:
                            _enqueue(nxt, depth + 1, origin)
                        for nxt in art["urls"]:
                            _enqueue(nxt, depth + 1, origin)

            # Passively mine fetched same-origin JS bundles for hidden API/page routes
            if mine_js and scripts and not stop_budget:
                js_to_fetch = [s for s in scripts if s not in fetched_scripts]
                if url_cap > 0:
                    js_to_fetch = js_to_fetch[:url_cap]
                js_futs = {pool.submit(_fetch_one, su): su for su in js_to_fetch}
                for fut in js_futs:
                    su = js_futs[fut]
                    fetched_scripts.add(su)
                    try:
                        eff_s, _ct, js_text, err = fut.result()
                    except Exception:  # noqa: BLE001
                        continue
                    if err or not js_text:
                        continue
                    sp_s = urlsplit(eff_s)
                    origin_s = f"{sp_s.scheme}://{sp_s.netloc}"
                    for ep in extract_js_endpoints(eff_s, js_text, scope_guard=scope_guard, max_urls=url_cap):
                        _record_route(ep, origin_s)
                        if "?" in ep:
                            _record_endpoint(ep, origin_s)
    except KeyboardInterrupt:
        if logger is not None:
            logger.info(f"\n[crawl] Interrupted -- keeping {len(pages_visited)} page(s) and {len(endpoints)} endpoint(s) discovered so far.")

    return {
        "pages_visited": pages_visited,
        "urls": endpoints,
        "all_routes": all_routes,
        "post_forms": post_forms,
        "post_form_specs": post_form_specs,
        "scripts": scripts,
        "unsafe_blank_links": sorted(unsafe_blank)[:50],
    }


def dedup_endpoints_by_signature(urls: Sequence[str]) -> Tuple[List[str], int]:
    """Deduplicate URLs sharing the same (scheme, host, path, sorted query keys)."""
    kept: List[str] = []
    seen: set[Tuple[str, str, str, Tuple[str, ...]]] = set()
    for u in urls:
        sig = _url_shape(u)
        if sig not in seen:
            seen.add(sig)
            kept.append(u)
    return kept, len(urls) - len(kept)
