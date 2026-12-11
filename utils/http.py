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
        self._stop_status = None
        self._lock = threading.Lock()

    def acquire(self):
        """Reserve one request slot, wait for its global start time, or return False."""
        with self._lock:
            if self._stop_status is not None:
                return False
            if self.max_requests and self._count >= self.max_requests:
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
             extra_headers=None, controller=None, verify_tls=True):
    """Send a single request, returning a response or None on failure/budget limit."""
    if controller is not None:
        if not controller.acquire():
            return None
    elif delay:
        time.sleep(delay)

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
        if controller is not None:
            controller.record_status(getattr(response, "status_code", None))
        return response
    except Exception:
        return None


def send(session, url, params, param, value, method="GET", timeout=10, delay=0,
         extra_headers=None, controller=None, verify_tls=True):
    """Fire one request injecting `value` into `param`. Returns Response or None."""
    target, data = build_target(url, params, param, value, method)
    return _request(session, method, target, data=data, timeout=timeout, delay=delay,
                    extra_headers=extra_headers, controller=controller,
                    verify_tls=verify_tls)


def fetch(session, url, timeout=10, extra_headers=None, controller=None,
          verify_tls=True):
    """Fetch a page through the shared request controller."""
    return _request(session, "GET", url, timeout=timeout,
                    extra_headers=extra_headers, controller=controller,
                    verify_tls=verify_tls)


def target_url(url, params, param, value):
    """Build the display/GET URL for a given injection (used for reporting)."""
    t, _ = build_target(url, params, param, value, "GET")
    return t
