"""HTTP helpers, connection pooling, and shared request pacing/budgets."""

import threading
import time
import urllib.parse

import requests
from requests.adapters import HTTPAdapter

requests.packages.urllib3.disable_warnings()

DEFAULT_UA = "XSSion/4.1 (+https://github.com/alham-rizvi/XSSion)"


class RequestController:
    """Apply one global minimum interval and an optional hard request budget.

    The controller is thread-safe, so parallel workers cannot accidentally exceed
    the configured maximum or multiply ``--delay`` by the worker count.
    ``max_requests=0`` means unlimited.
    """

    def __init__(self, max_requests=0, delay=0):
        if max_requests < 0:
            raise ValueError("max_requests must be zero or greater")
        if delay < 0:
            raise ValueError("delay must be zero or greater")
        self.max_requests = int(max_requests)
        self.delay = float(delay)
        self._count = 0
        self._next_start = 0.0
        self._statuses = {}
        self._errors = {}
        self._budget_denials = 0
        self._stop_status = None
        self._lock = threading.Lock()

    def acquire(self):
        """Reserve one request slot, wait for its global start time, or return False."""
        with self._lock:
            if self._stop_status is not None:
                return False
            if self.max_requests and self._count >= self.max_requests:
                self._budget_denials += 1
                return False
            now = time.monotonic()
            wait = max(0.0, self._next_start - now)
            self._next_start = max(now, self._next_start) + self.delay
            self._count += 1
        if wait:
            time.sleep(wait)
        # Another worker may have seen a blocking response while this request
        # was waiting for its global pace slot. Cancel the reservation before I/O.
        with self._lock:
            if self._stop_status is not None:
                self._count -= 1
                return False
        return True

    def set_delay(self, delay):
        """Update the global pacing interval (used after WAF auto-throttling)."""
        if delay < 0:
            raise ValueError("delay must be zero or greater")
        with self._lock:
            self.delay = float(delay)

    @property
    def count(self):
        with self._lock:
            return self._count

    @property
    def exhausted(self):
        with self._lock:
            return bool(self.max_requests and self._count >= self.max_requests)

    @property
    def budget_denials(self):
        """Number of request attempts rejected because the configured budget was used."""
        with self._lock:
            return self._budget_denials

    @property
    def stopped(self):
        with self._lock:
            return self._stop_status is not None

    @property
    def halted(self):
        with self._lock:
            return bool(self._stop_status is not None
                        or (self.max_requests and self._count >= self.max_requests))

    @property
    def stop_status(self):
        with self._lock:
            return self._stop_status

    @property
    def status_counts(self):
        with self._lock:
            return dict(self._statuses)

    @property
    def error_counts(self):
        with self._lock:
            return dict(self._errors)

    def record_error(self, error_type):
        """Count a transport exception, which has no HTTP response code."""
        name = str(error_type or "RequestError")
        with self._lock:
            self._errors[name] = self._errors.get(name, 0) + 1

    def record_status(self, status_code):
        """Record a response and pause on denial, throttling, or server errors."""
        try:
            status_code = int(status_code)
        except (TypeError, ValueError):
            return
        with self._lock:
            self._statuses[status_code] = self._statuses.get(status_code, 0) + 1
            should_stop = (status_code in (401, 403, 406, 408, 429, 451)
                           or 500 <= status_code <= 599)
            if should_stop and self._stop_status is None:
                self._stop_status = status_code


def build_session(threads=20, headers=None, cookie=None, user_agent=DEFAULT_UA):
    """Create a pooled requests.Session with transport retries disabled."""
    session = requests.Session()
    adapter = HTTPAdapter(
        pool_connections=max(threads, 10),
        pool_maxsize=max(threads, 10),
        max_retries=0,
    )
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.headers.update({"User-Agent": user_agent})
    if headers:
        session.headers.update(headers)
    if cookie:
        session.headers.update({"Cookie": cookie})
    return session


def parse_headers(header_list, cookie=None):
    """Turn ['Name: Value', ...] into a dict, plus optional cookie."""
    out = {}
    for h in header_list or []:
        if ":" in h:
            k, v = h.split(":", 1)
            out[k.strip()] = v.strip()
    if cookie:
        out["Cookie"] = cookie
    return out


def build_target(url, params, param, value, method):
    """Return (target_url, data_dict) for a request injecting `value` into `param`."""
    parsed = urllib.parse.urlparse(url)
    base = parsed._replace(query="").geturl()
    test_params = {k: (v[:] if isinstance(v, list) else v) for k, v in params.items()}
    test_params[param] = value
    if method == "POST":
        return base, test_params
    query = urllib.parse.urlencode(test_params, doseq=True)
    return parsed._replace(query=query).geturl(), None


def _request(session, method, url, data=None, timeout=10, delay=0,
             extra_headers=None, controller=None, verify_tls=True,
             request_info=None):
    """Send one request and optionally fill a trace dictionary with its outcome."""
    if request_info is not None:
        request_info.clear()
        request_info.update({
            "method": method,
            "url": url,
            "requested": False,
            "status_code": None,
            "elapsed_ms": 0.0,
            "error": None,
            "skip_reason": None,
        })

    if controller is not None:
        if not controller.acquire():
            if request_info is not None:
                if controller.stop_status is not None:
                    request_info["skip_reason"] = (
                        "paused after HTTP %d" % controller.stop_status
                    )
                elif controller.exhausted:
                    request_info["skip_reason"] = "request budget exhausted"
                else:
                    request_info["skip_reason"] = "request not admitted"
            return None
    elif delay:
        time.sleep(delay)

    if request_info is not None:
        request_info["requested"] = True
    started = time.monotonic()
    try:
        kwargs = {
            "timeout": timeout,
            "verify": verify_tls,
            "headers": extra_headers,
            # Do not silently follow a redirect to an unapproved host.
            "allow_redirects": False,
        }
        if method == "POST":
            response = session.post(url, data=data, **kwargs)
        else:
            response = session.get(url, **kwargs)
        status_code = getattr(response, "status_code", None)
        if request_info is not None:
            request_info["status_code"] = status_code
        if controller is not None:
            controller.record_status(status_code)
        return response
    except Exception as exc:
        if controller is not None:
            controller.record_error(type(exc).__name__)
        if request_info is not None:
            message = " ".join(str(exc).split())
            request_info["error"] = (type(exc).__name__ + (": " + message if message else ""))[:240]
        return None
    finally:
        if request_info is not None and request_info["requested"]:
            request_info["elapsed_ms"] = round((time.monotonic() - started) * 1000, 1)


def describe_request(request_info):
    """Format a compact HTTP status, transport error, or skip reason."""
    info = request_info or {}
    elapsed = info.get("elapsed_ms", 0.0)
    if info.get("status_code") is not None:
        return "HTTP %s (%.1f ms)" % (info["status_code"], elapsed)
    if info.get("error"):
        return "ERROR %s (%.1f ms)" % (info["error"], elapsed)
    if info.get("skip_reason"):
        return "SKIPPED (%s)" % info["skip_reason"]
    return "NO RESPONSE"


def send(session, url, params, param, value, method="GET", timeout=10, delay=0,
         extra_headers=None, controller=None, verify_tls=True, request_info=None):
    """Fire one request injecting `value` into `param`. Returns Response or None."""
    target, data = build_target(url, params, param, value, method)
    return _request(session, method, target, data=data, timeout=timeout, delay=delay,
                    extra_headers=extra_headers, controller=controller,
                    verify_tls=verify_tls, request_info=request_info)


def fetch(session, url, timeout=10, extra_headers=None, controller=None,
          verify_tls=True, request_info=None):
    """Fetch a page through the shared request controller."""
    return _request(session, "GET", url, timeout=timeout,
                    extra_headers=extra_headers, controller=controller,
                    verify_tls=verify_tls, request_info=request_info)


def target_url(url, params, param, value):
    """Build the display/GET URL for a given injection (used for reporting)."""
    t, _ = build_target(url, params, param, value, "GET")
    return t
