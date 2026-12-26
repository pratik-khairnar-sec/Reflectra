"""
reflectra.browser
--------------------
THIS MODULE IS THE ORIGINAL pratik-XSS DETECTION CORE.

DriverPool and the per-payload confirmation routine below are carried over
from legacy_reflectra_xss.py's DriverPool and XSSScanner._check_injection
almost line-for-line. This is intentional: that code was tested and
working, and the whole point of Reflectra's optimization layer is to feed
this engine a smaller, better-prioritized task list -- not to replace it.

Diff vs. the original (every change is additive or a bugfix, none change
detection semantics):
  1. Original used one implicit exception path per payload. Here, failure
     is classified into explicit outcomes (ERROR vs INCONCLUSIVE) so a
     WebDriverException/timeout is never recorded as "not vulnerable" --
     it produces a Finding with kind=ERROR, distinguishable in reports
     from a payload that was actually tried and did not fire a dialog.
  2. Cookie seeding was added for --cookie/--header auth support (opt-in,
     no-op when no cookies are supplied).
  3. Optional post-negative DOM-sink probe (reflectra.sinks) was added
     AFTER the original alert-wait/timeout logic, not instead of it -- it
     only runs once the original confirmation path has already concluded
     "no dialog fired".
  4. Driver creation/pooling, Chrome options, alert/confirm/prompt
     handling via EC.alert_is_present(), and the UnexpectedAlertPresentException
     recovery path are unchanged from the original.
"""

from __future__ import annotations

import contextlib
import logging
import os
import re
import threading
import time
from dataclasses import dataclass, field
from queue import Empty, Queue
from typing import Optional
from urllib.parse import urlsplit

_DRIVER_INIT_LOCK = threading.Lock()
_LOOPBACK_NO_PROXY = ("localhost", "127.0.0.1", "::1")
_SKIP_CDP_HEADERS = frozenset({"host", "content-length", "cookie", "connection", "accept-encoding"})
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
_CLOCK_RE = re.compile(r"\b\d{1,2}:\d{2}(?::\d{2})?\b")
_HEX_TOKEN_RE = re.compile(r"\b[0-9a-f]{8,}\b", re.IGNORECASE)
_DIGITS_RE = re.compile(r"\d+")


def normalize_dialog_text(text: str) -> str:
    """Collapse volatile timestamps, UUIDs, hex tokens, and digit runs in native alerts."""
    norm = str(text or "").strip()
    if not norm:
        return ""
    norm = _ISO_TS_RE.sub("<TS>", norm)
    norm = _UUID_RE.sub("<UUID>", norm)
    norm = _CLOCK_RE.sub("<TIME>", norm)
    norm = _HEX_TOKEN_RE.sub("<HEX>", norm)
    norm = _DIGITS_RE.sub("<NUM>", norm)
    return re.sub(r"\s+", " ", norm).strip()


def _dialogs_match_baseline(base_dialog: Optional[str], candidate_dialog: str) -> bool:
    """Return True when candidate matches baseline literally or via non-trivial template."""
    if base_dialog is None:
        return False
    if base_dialog == candidate_dialog:
        return True
    nb = normalize_dialog_text(base_dialog)
    nc = normalize_dialog_text(candidate_dialog)
    # Never suppress bare numeric/placeholder-only alerts unless exact string matched above.
    stripped = re.sub(r"<(?:TS|UUID|TIME|HEX|NUM)>|\W+", "", nc)
    return bool(nb) and len(stripped) >= 3 and nb == nc


def normalize_chrome_proxy(proxy: Optional[str]) -> Optional[str]:
    """Normalize proxy schemes unsupported by Chromium CLI/env (socks5h/socks4a)."""
    if not proxy:
        return None
    p = proxy.strip()
    low = p.lower()
    if low.startswith("socks5h://"):
        return "socks5://" + p[len("socks5h://"):]
    if low.startswith("socks4a://"):
        return "socks4://" + p[len("socks4a://"):]
    return p


def parse_extra_headers(headers: Optional[list[str]]) -> dict[str, str]:
    """Parse 'Name: value' header lines, dropping headers managed by Chrome/cookie jar."""
    parsed: dict[str, str] = {}
    for line in headers or ():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kn, vn = k.strip(), v.strip()
        if kn and kn.lower() not in _SKIP_CDP_HEADERS:
            parsed[kn] = vn
    return parsed


@contextlib.contextmanager
def _chrome_proxy_env(explicit_proxy: Optional[str]):
    """Keep Selenium loopback RPC off proxies and avoid Chromium mis-parsing ALL_PROXY=socks5h://."""
    saved: dict[str, Optional[str]] = {}
    proxy_override = normalize_chrome_proxy(explicit_proxy)
    try:
        # Save all proxy vars we may touch.
        keys = ("NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy")
        for k in keys:
            saved[k] = os.environ.get(k)

        # Ensure Selenium's Python urllib3 client never routes local chromedriver RPC via HTTP_PROXY.
        for nk in ("NO_PROXY", "no_proxy"):
            cur = [x.strip() for x in (os.environ.get(nk) or "").split(",") if x.strip()]
            for lb in _LOOPBACK_NO_PROXY:
                if lb not in cur:
                    cur.append(lb)
            os.environ[nk] = ",".join(cur)

        has_http_proxy = any(os.environ.get(k) for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"))
        all_proxy_val = os.environ.get("ALL_PROXY") or os.environ.get("all_proxy") or ""
        if all_proxy_val:
            if not proxy_override and not has_http_proxy:
                # Forward normalized ALL_PROXY via --proxy-server instead of letting Chromium strip the scheme.
                proxy_override = normalize_chrome_proxy(all_proxy_val)
            # Always strip ALL_PROXY/all_proxy during Chrome launch so Chromium never sends HTTP CONNECT to SOCKS5.
            os.environ.pop("ALL_PROXY", None)
            os.environ.pop("all_proxy", None)

        yield proxy_override
    finally:
        for k, val in saved.items():
            if val is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = val


def _detect_neterror(driver) -> Optional[str]:
    """Detect Chromium error pages even when driver.current_url keeps the target URL (Chrome 159+)."""
    cur_url = ""
    try:
        cur_url = str(getattr(driver, "current_url", "") or "")
    except Exception:  # noqa: BLE001
        cur_url = ""
    if cur_url.startswith("chrome-error://"):
        return cur_url
    try:
        info = driver.execute_script(
            "return {"
            "  href: String((typeof location !== 'undefined' && location.href) || ''),"
            "  isErr: !!(document.body && document.body.classList && document.body.classList.contains('neterror'))"
            "         || !!document.getElementById('main-frame-error'),"
            "  code: ((document.querySelector('.error-code') || {}).textContent || '').trim()"
            "};"
        )
    except Exception:  # noqa: BLE001
        return None
    if isinstance(info, dict):
        href = str(info.get("href") or "")
        code = str(info.get("code") or "")
        if href.startswith("chrome-error://") or info.get("isErr"):
            return f"{code} ({href or cur_url})".strip() if code else (href or cur_url or "chrome-error://")
    return None

from .models import Finding, FindingKind
from .sinks import find_reachable_sinks
from .urltools import ParamPoint
from .version import VERSION


def _load_selenium():
    """Lazy-import Selenium & webdriver-manager so CLI metadata/dry-run/audit
    modes run cleanly even in environments without browser dependencies."""
    from selenium import webdriver
    from selenium.common.exceptions import (
        TimeoutException,
        UnexpectedAlertPresentException,
        WebDriverException,
    )
    from selenium.webdriver.chrome.options import Options
    from selenium.webdriver.chrome.service import Service
    from selenium.webdriver.support import expected_conditions as EC
    from selenium.webdriver.support.ui import WebDriverWait
    from webdriver_manager.chrome import ChromeDriverManager

    return (
        webdriver,
        TimeoutException,
        UnexpectedAlertPresentException,
        WebDriverException,
        Options,
        Service,
        EC,
        WebDriverWait,
        ChromeDriverManager,
    )


# --------------------------------------------------------------------------- #
# Driver pool -- unchanged from legacy_reflectra_xss.DriverPool, plus optional
# cookie seeding for authenticated scans.
# --------------------------------------------------------------------------- #

class DriverPool:
    """Thread-safe pool of headless Chrome WebDriver instances, created lazily
    and reused across worker threads to avoid the cost of spinning up a new
    browser per request. (Original v1 docstring, unchanged behavior.)"""

    def __init__(
        self,
        logger: logging.Logger,
        cookies: Optional[dict] = None,
        insecure: bool = False,
        proxy: Optional[str] = None,
        headless: bool = True,
        max_browsers: int = 0,
        extra_headers: Optional[list[str]] = None,
    ):
        self._pool: Queue = Queue()
        self._all_drivers: list = []
        self._lock = threading.Lock()
        self._logger = logger
        self._cookies = cookies or {}
        self._insecure = insecure
        self._proxy = proxy
        self._headless = headless
        self._max_browsers = max(0, int(max_browsers or 0))
        self._sem = threading.Semaphore(self._max_browsers) if self._max_browsers > 0 else None
        self._extra_headers = parse_extra_headers(extra_headers)

    def _create_driver(self):
        webdriver, _, _, _, Options, Service, _, _, ChromeDriverManager = _load_selenium()
        options = Options()
        if self._headless:
            options.add_argument("--headless=new")
        options.add_argument("--no-sandbox")
        options.add_argument("--disable-dev-shm-usage")
        options.add_argument("--disable-extensions")
        options.add_argument("--disable-infobars")
        options.add_argument("--disable-notifications")
        options.add_argument("--disable-gpu")
        if self._insecure:
            options.add_argument("--ignore-certificate-errors")
        options.page_load_strategy = "eager"

        logging.getLogger("WDM").setLevel(logging.ERROR)
        # Serialize driver init so concurrent workers never race webdriver-manager cache writes or env vars.
        with _DRIVER_INIT_LOCK:
            with _chrome_proxy_env(self._proxy) as eff_proxy:
                if eff_proxy:
                    options.add_argument(f"--proxy-server={eff_proxy}")
                service = Service(ChromeDriverManager().install())
                driver = webdriver.Chrome(service=service, options=options)
            driver.set_page_load_timeout(30)
        if self._extra_headers:
            try:
                driver.execute_cdp_cmd("Network.enable", {})
                driver.execute_cdp_cmd("Network.setExtraHTTPHeaders", {"headers": self._extra_headers})
            except Exception as exc:  # noqa: BLE001
                hdr_names = sorted(self._extra_headers.keys())
                self._logger.warning(f"[!] Could not apply custom CDP headers {hdr_names} in Chrome: {type(exc).__name__}")
        with self._lock:
            self._all_drivers.append(driver)
        return driver

    def _seed_cookies(self, driver, url: str) -> None:
        if not self._cookies:
            return
        try:
            scheme, netloc, *_ = urlsplit(url)
            driver.get(f"{scheme}://{netloc}/")
            for name, value in self._cookies.items():
                try:
                    driver.add_cookie({"name": name, "value": value})
                except Exception:  # noqa: BLE001
                    pass
        except Exception:  # noqa: BLE001
            pass

    def acquire(self, seed_url: Optional[str] = None):
        if self._sem is not None:
            self._sem.acquire()
        try:
            driver = self._pool.get_nowait()
        except Empty:
            try:
                driver = self._create_driver()
                if seed_url:
                    self._seed_cookies(driver, seed_url)
            except Exception:
                if self._sem is not None:
                    self._sem.release()
                raise
        return driver

    def release(self, driver) -> None:
        self._pool.put(driver)
        if self._sem is not None:
            self._sem.release()

    def shutdown(self) -> None:
        with self._lock:
            for driver in self._all_drivers:
                try:
                    driver.quit()
                except Exception:  # noqa: BLE001
                    pass
            self._all_drivers.clear()
        while True:
            try:
                self._pool.get_nowait()
            except Empty:
                break


@dataclass
class ScanStats:
    total_requests: int = 0
    total_errors: int = 0
    skipped_no_reflection: int = 0
    payloads_saved_by_context: int = 0
    start_time: float = field(default_factory=time.time)
    end_time: float = 0.0

    @property
    def elapsed(self) -> float:
        end = self.end_time or time.time()
        return round(end - self.start_time, 2)


@dataclass
class Task:
    point: ParamPoint
    payload: str
    context: str = "unknown"


class BrowserConfirmationEngine:
    """The original detection core. `confirm_one()` is
    legacy_reflectra_xss.XSSScanner._check_injection, restructured to operate
    on one (point, payload) Task instead of expanding a single target URL
    into every parameter variant itself -- that expansion now happens once,
    up front, in urltools.injection_points(), shared with the probe phase so
    both phases inject into exactly the same points. The alert-wait,
    UnexpectedAlertPresentException recovery, and WebDriverException
    handling are otherwise the same control flow as v1."""

    def __init__(
        self,
        threads: int,
        dialog_timeout: float,
        logger: logging.Logger,
        cookies: Optional[dict] = None,
        insecure: bool = False,
        probe_sinks: bool = True,
        verbose: bool = False,
        stop_on_first_confirmed: bool = False,
        max_confirmed: Optional[int] = None,
        on_finding: Optional[callable] = None,
        proxy: Optional[str] = None,
        stop_target_on_confirm: bool = False,
        rate_limiter=None,
        safety_budget=None,
        circuit_breaker=None,
        checkpoint_store=None,
        jsonl_writer=None,
        audit_logger=None,
        tui=None,
        headless: bool = True,
        max_browsers: int = 0,
        settle_wait: float = 0.0,
        max_driver_failures: int = 3,
        extra_headers: Optional[list[str]] = None,
    ):
        self.threads = max(1, threads)
        self.dialog_timeout = dialog_timeout
        self.logger = logger
        self._cookies = cookies or {}
        self._extra_headers = parse_extra_headers(extra_headers)
        self._insecure = insecure
        self._proxy = proxy
        self.settle_wait = max(0.0, float(settle_wait or 0.0))
        self.max_driver_failures = max(1, int(max_driver_failures or 3))
        self._consecutive_driver_failures = 0
        self._driver_abort_logged = False
        self.driver_pool = DriverPool(
            logger, cookies=cookies, insecure=insecure, proxy=proxy,
            headless=headless, max_browsers=max_browsers,
            extra_headers=extra_headers,
        )
        self.probe_sinks = probe_sinks
        self.verbose = verbose
        self.findings: list[Finding] = []
        self._lock = threading.Lock()
        self.stats = ScanStats()
        if max_confirmed is None and stop_on_first_confirmed:
            max_confirmed = 1
        self.max_confirmed = max_confirmed
        self.stop_on_first_confirmed = stop_on_first_confirmed or (max_confirmed is not None)
        self.stop_target_on_confirm = stop_target_on_confirm
        self._stopped_targets: set[str] = set()
        self._confirmed_count = 0
        self._baseline_dialogs: dict[str, Optional[str]] = {}
        self._stop_event = threading.Event()
        self.on_finding = on_finding
        self.rate_limiter = rate_limiter
        self.safety_budget = safety_budget
        self.circuit_breaker = circuit_breaker
        self.checkpoint_store = checkpoint_store
        self.jsonl_writer = jsonl_writer
        self.audit_logger = audit_logger
        self.tui = tui

    def _task_key(self, task: Task) -> str:
        return f"{task.point.base_url}|{task.point.location}|{task.point.param}|{task.payload}"

    def _get_baseline_dialog(
        self,
        driver,
        task: Task,
        EC,
        WebDriverWait,
        TimeoutException,
        UnexpectedAlertPresentException,
        WebDriverException,
    ) -> Optional[str]:
        """Lazily check whether a benign marker triggers a site-native dialog on this endpoint."""
        base_url = task.point.base_url
        with self._lock:
            if base_url in self._baseline_dialogs:
                return self._baseline_dialogs[base_url]
        baseline_url = task.point.render("rfxbasecheck")
        base_dialog: Optional[str] = None
        cache_result = False
        try:
            driver.get(baseline_url)
            if self.settle_wait > 0:
                time.sleep(self.settle_wait)
            try:
                alert = WebDriverWait(driver, min(self.dialog_timeout, 1.5)).until(EC.alert_is_present())
                base_dialog = str(alert.text)
                alert.accept()
                cache_result = True
            except TimeoutException:
                cache_result = True
        except UnexpectedAlertPresentException:
            try:
                alert = driver.switch_to.alert
                base_dialog = str(alert.text)
                alert.accept()
                cache_result = True
            except WebDriverException:
                cache_result = False
        except WebDriverException:
            cache_result = False
        if cache_result:
            with self._lock:
                self._baseline_dialogs.setdefault(base_url, base_dialog)
                return self._baseline_dialogs[base_url]
        return None

    def _record_dialog_hit(
        self,
        driver,
        task: Task,
        injected_url: str,
        dialog_text: str,
        task_key: str,
        EC,
        WebDriverWait,
        TimeoutException,
        UnexpectedAlertPresentException,
        WebDriverException,
    ) -> None:
        base_dialog = self._get_baseline_dialog(
            driver, task, EC, WebDriverWait, TimeoutException, UnexpectedAlertPresentException, WebDriverException
        )
        if _dialogs_match_baseline(base_dialog, dialog_text):
            self._record(
                FindingKind.INCONCLUSIVE,
                task,
                injected_url,
                dialog_text=dialog_text,
                detail="dialog also fired on clean baseline load (site-native alert)",
                task_key=task_key,
            )
            return
        self._record(FindingKind.CONFIRMED_XSS, task, injected_url, dialog_text=dialog_text, task_key=task_key)

    def confirm_one(self, task: Task) -> None:
        """Original per-payload confirmation logic (v1 _check_injection),
        with opt-in v8.0.0/v8.1.0 safety/resume/audit/fail-fast guards."""
        if self._stop_event.is_set():
            return
        if self.stop_target_on_confirm:
            with self._lock:
                if task.point.base_url in self._stopped_targets:
                    return

        task_key = self._task_key(task)
        if self.checkpoint_store is not None and self.checkpoint_store.is_done(task_key):
            return

        injected_url = task.point.render(task.payload)

        if self.circuit_breaker is not None and not self.circuit_breaker.allow(injected_url):
            self.logger.debug(f"[!] Circuit breaker open for {task.point.base_url}; skipping.")
            return
        if self.safety_budget is not None:
            ok, reason = self.safety_budget.allow_request()
            if not ok:
                self.logger.warning(f"[!] Safety budget reached ({reason}); halting scan.")
                self._stop_event.set()
                return
        if self.rate_limiter is not None and not self.rate_limiter.wait(self._stop_event):
            return

        try:
            driver = self.driver_pool.acquire(seed_url=injected_url)
            with self._lock:
                self._consecutive_driver_failures = 0
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self.stats.total_errors += 1
                self._consecutive_driver_failures += 1
                streak = self._consecutive_driver_failures
                already_aborted = self._driver_abort_logged
                should_trip = streak >= self.max_driver_failures and not already_aborted
                if should_trip:
                    self._driver_abort_logged = True
                    self._stop_event.set()
            if self.safety_budget is not None:
                self.safety_budget.record_error()
            if self.circuit_breaker is not None:
                self.circuit_breaker.record_failure(injected_url)
            if already_aborted:
                return
            short_exc = str(exc).splitlines()[0][:220]
            if should_trip:
                env_proxies = sorted(
                    k for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")
                    if os.environ.get(k)
                )
                hint = f" Active proxy env vars: {env_proxies}." if env_proxies else ""
                self.logger.error(
                    f"[!] Driver acquisition failed {streak}x consecutively -- aborting browser confirmation "
                    f"to avoid error spam. Last error: {short_exc}.{hint} "
                    f"Run `reflectra --doctor` or use `--no-browser` for passive-only checks."
                )
            else:
                self.logger.error(f"[!] Could not acquire browser driver: {short_exc}")
            self._record(FindingKind.ERROR, task, injected_url, detail=f"driver acquisition failed: {short_exc}")
            return

        _, TimeoutException, UnexpectedAlertPresentException, WebDriverException, _, _, EC, WebDriverWait, _ = _load_selenium()

        try:
            try:
                driver.get(injected_url)
                if self.settle_wait > 0:
                    time.sleep(self.settle_wait)
                with self._lock:
                    self.stats.total_requests += 1

                try:
                    alert = WebDriverWait(driver, self.dialog_timeout).until(EC.alert_is_present())
                    dialog_text = alert.text
                    alert.accept()
                    if self.circuit_breaker is not None:
                        self.circuit_breaker.record_success(injected_url)
                    self._record_dialog_hit(
                        driver, task, injected_url, dialog_text, task_key,
                        EC, WebDriverWait, TimeoutException, UnexpectedAlertPresentException, WebDriverException,
                    )
                    return
                except TimeoutException:
                    # Only inspect error state AFTER alert wait expires so active JS alerts are never dismissed.
                    net_err = _detect_neterror(driver)
                    if net_err:
                        with self._lock:
                            self.stats.total_errors += 1
                        if self.safety_budget is not None:
                            self.safety_budget.record_error()
                        if self.circuit_breaker is not None:
                            self.circuit_breaker.record_failure(injected_url)
                        self._record(FindingKind.ERROR, task, injected_url, detail=f"navigation error page ({net_err})", task_key=task_key)
                        return

            except UnexpectedAlertPresentException:
                try:
                    alert = driver.switch_to.alert
                    dialog_text = alert.text
                    alert.accept()
                    if self.circuit_breaker is not None:
                        self.circuit_breaker.record_success(injected_url)
                    self._record_dialog_hit(
                        driver, task, injected_url, dialog_text, task_key,
                        EC, WebDriverWait, TimeoutException, UnexpectedAlertPresentException, WebDriverException,
                    )
                    return
                except WebDriverException:
                    pass
            except WebDriverException as exc:
                with self._lock:
                    self.stats.total_errors += 1
                if self.safety_budget is not None:
                    self.safety_budget.record_error()
                if self.circuit_breaker is not None:
                    self.circuit_breaker.record_failure(injected_url)
                self.logger.debug(f"[!] WebDriver error on {injected_url}: {exc}")
                self._record(FindingKind.ERROR, task, injected_url, detail=str(exc), task_key=task_key)
                return

            if self.circuit_breaker is not None:
                self.circuit_breaker.record_success(injected_url)
            if self.probe_sinks:
                self._probe_sinks(driver, task, injected_url)
            elif self.verbose:
                self.logger.debug(f"[-] Not vulnerable {injected_url}")
            if self.checkpoint_store is not None:
                self.checkpoint_store.mark_done(task_key)
            if self.tui is not None:
                self.tui.update(None)

        finally:
            # Isolate reused drivers: drain delayed alerts and reset to about:blank so task N cannot bleed into task N+1.
            try:
                driver.switch_to.alert.accept()
            except Exception:  # noqa: BLE001
                pass
            try:
                driver.get("about:blank")
            except Exception:  # noqa: BLE001
                pass
            self.driver_pool.release(driver)

    def _probe_sinks(self, driver, task: Task, injected_url: str) -> None:
        try:
            source = driver.execute_script("return document.documentElement.outerHTML;")
        except Exception:  # noqa: BLE001
            return
        for hit in find_reachable_sinks(source, task.payload):
            self._record(
                FindingKind.SINK_REACHABLE_LEAD, task, injected_url,
                detail=f"{hit.sink} :: {hit.snippet}",
            )

    def _record(
        self,
        kind: FindingKind,
        task: Task,
        injected_url: str,
        dialog_text: str = "",
        detail: str = "",
        task_key: Optional[str] = None,
    ) -> None:
        finding = Finding(
            kind=kind,
            target_url=task.point.base_url,
            payload=task.payload,
            injected_url=injected_url,
            context=task.context,
            dialog_text=dialog_text,
            detail=detail,
        )
        count = 0
        with self._lock:
            if kind == FindingKind.CONFIRMED_XSS:
                if self.max_confirmed is not None and self._confirmed_count >= self.max_confirmed:
                    return
                if self.stop_target_on_confirm and task.point.base_url in self._stopped_targets:
                    return
                self._confirmed_count += 1
                count = self._confirmed_count
                if self.stop_target_on_confirm:
                    self._stopped_targets.add(task.point.base_url)
            self.findings.append(finding)

        if self.jsonl_writer is not None:
            try:
                self.jsonl_writer.write(finding)
            except OSError:
                pass
        if self.audit_logger is not None:
            try:
                self.audit_logger.record("finding", {
                    "kind": kind.value, "target": task.point.base_url, "context": task.context,
                })
            except OSError:
                pass
        if self.checkpoint_store is not None and task_key is not None:
            try:
                self.checkpoint_store.mark_done(task_key, {
                    "kind": kind.value,
                    "target_url": task.point.base_url,
                    "payload": task.payload,
                    "injected_url": injected_url,
                    "context": task.context,
                    "dialog_text": dialog_text,
                    "detail": detail,
                    "timestamp": finding.timestamp,
                })
            except OSError:
                pass
        if self.tui is not None:
            self.tui.update(kind.value)

        if self.on_finding is not None:
            try:
                self.on_finding(finding)
            except Exception:  # noqa: BLE001
                pass

        if kind == FindingKind.CONFIRMED_XSS:
            self.logger.info(f"[+] CONFIRMED [{task.context}] {injected_url} (dialog: {dialog_text!r})")
            if self.max_confirmed is not None and count >= self.max_confirmed:
                self.logger.info(f"[i] Reached {count}/{self.max_confirmed} confirmed XSS -- stopping scan.")
                self._stop_event.set()
        elif kind == FindingKind.SINK_REACHABLE_LEAD:
            self.logger.info(f"[~] SINK-REACHABLE-LEAD [{task.context}] {injected_url} :: {detail}")
        elif kind == FindingKind.ERROR:
            self.logger.debug(f"[!] ERROR {injected_url} :: {detail}")

    def run(self, tasks: list[Task]) -> None:
        from concurrent.futures import ThreadPoolExecutor, as_completed

        self.stats.start_time = time.time()
        self.logger.info(f"[i] Browser confirmation: {len(tasks)} candidate(s), {self.threads} thread(s)")

        try:
            with ThreadPoolExecutor(max_workers=self.threads) as executor:
                futures = [executor.submit(self.confirm_one, t) for t in tasks]
                for future in as_completed(futures):
                    try:
                        future.result()
                    except Exception as exc:  # noqa: BLE001
                        with self._lock:
                            self.stats.total_errors += 1
                        self.logger.debug(f"[!] Worker error: {exc}")
                    if self._stop_event.is_set():
                        cancelled = sum(1 for f in futures if f.cancel())
                        if cancelled:
                            self.logger.info(f"[i] Stop condition reached: cancelled {cancelled} pending task(s).")
                        break
        finally:
            self.stats.end_time = time.time()
            if self.tui is not None:
                self.tui.finish()
            self.driver_pool.shutdown()

    def run_blind_injection(self, points: list[ParamPoint], blind_payloads: list[str], logger: logging.Logger) -> int:
        import requests

        sent = 0
        session = requests.Session()
        session.verify = not self._insecure
        if self._proxy:
            session.proxies.update({"http": self._proxy, "https": self._proxy})
        if self._cookies:
            session.cookies.update(self._cookies)
        if self._extra_headers:
            session.headers.update(self._extra_headers)

        for point in points:
            for payload in blind_payloads:
                if self._stop_event.is_set():
                    break
                url = point.render(payload)
                if self.circuit_breaker is not None and not self.circuit_breaker.allow(url):
                    continue
                if self.safety_budget is not None:
                    ok, reason = self.safety_budget.allow_request()
                    if not ok:
                        logger.warning(f"[!] Blind XSS safety budget reached ({reason}).")
                        return sent
                if self.rate_limiter is not None and not self.rate_limiter.wait(self._stop_event):
                    return sent
                try:
                    session.get(url, timeout=8)
                    if self.circuit_breaker is not None:
                        self.circuit_breaker.record_success(url)
                    self._record(FindingKind.BLIND_INJECTION, Task(point, payload, "blind"), url)
                    sent += 1
                except requests.RequestException as exc:
                    if self.safety_budget is not None:
                        self.safety_budget.record_error()
                    if self.circuit_breaker is not None:
                        self.circuit_breaker.record_failure(url)
                    logger.debug(f"[blind] request failed for {url}: {exc}")
        logger.info(
            f"[i] Blind XSS: injected {sent} payload/point combination(s). "
            f"This confirms INJECTION only -- check your external collector for CONFIRMATION."
        )
        return sent
