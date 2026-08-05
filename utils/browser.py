"""Headless-browser execution confirmation (Playwright).

Import is runtime-guarded: if Playwright (or its browser binary) is unavailable,
`available()` returns False and `confirm()` returns an 'unavailable' result with an
install hint, so the scan continues without crashing.
"""

INSTALL_HINT = "pip install playwright && python -m playwright install chromium"

try:  # guarded import
    from playwright.sync_api import sync_playwright  # noqa: F401
    _IMPORT_OK = True
    _IMPORT_ERR = None
except Exception as e:  # ImportError or any load failure
    _IMPORT_OK = False
    _IMPORT_ERR = str(e)


def available():
    return _IMPORT_OK


# JS injected before page scripts: hijack alert/confirm/prompt so any XSS "fires"
# into a flag we can read back, and also catch errors.
_HOOK = """
() => {
  window.__xssion_fired = [];
  const cap = (name) => (arg) => { window.__xssion_fired.push(name + ':' + arg); return true; };
  window.alert = cap('alert');
  window.confirm = cap('confirm');
  window.prompt = cap('prompt');
}
"""


def confirm(url, timeout_ms=7000, headers=None):
    """Load `url` headless and report whether alert/confirm/prompt fired.

    Returns dict: {available, executed, signals, error}.
    """
    if not _IMPORT_OK:
        return {"available": False, "executed": False, "signals": [],
                "error": f"Playwright unavailable ({_IMPORT_ERR}). Install: {INSTALL_HINT}"}
    fired = []
    error = None
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
            ctx = browser.new_context(ignore_https_errors=True,
                                      extra_http_headers=headers or {})
            page = ctx.new_page()
            page.add_init_script(_HOOK)
            # Native dialogs (in case a real alert slips through the hook).
            page.on("dialog", lambda d: (fired.append("dialog:" + d.message), d.dismiss()))
            page.on("pageerror", lambda e: None)
            try:
                page.goto(url, timeout=timeout_ms, wait_until="load")
                page.wait_for_timeout(600)  # let async sinks run
            except Exception as nav_err:
                error = f"navigation: {nav_err}"
            try:
                captured = page.evaluate("() => window.__xssion_fired || []")
                fired.extend(captured or [])
            except Exception:
                pass
            browser.close()
    except Exception as e:
        return {"available": True, "executed": False, "signals": [],
                "error": f"browser launch failed: {e}. Try: {INSTALL_HINT}"}
    return {"available": True, "executed": bool(fired),
            "signals": sorted(set(fired)), "error": error}
