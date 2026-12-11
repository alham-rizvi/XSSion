#!/usr/bin/env python3
"""End-to-end + unit test suite for XSSion.

Runs anywhere: uses real `requests` if importable, otherwise falls back to the
bundled request stub in tests/stubs/. Starts the local vulnerable server,
runs the scanner as a subprocess, and asserts on the JSON findings.

Usage:  python3 tests/test_xssion.py
Exit code 0 = all passed, 1 = failure.
"""
import contextlib
import csv
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
STUBS = os.path.join(HERE, "stubs")

# Prefer real requests; fall back to a stub so the suite runs offline.
try:
    import requests  # noqa: F401
    _PYPATH = ROOT
except Exception:
    _PYPATH = os.pathsep.join([ROOT, STUBS])

PORT = 8099
BASE = f"http://127.0.0.1:{PORT}"

_passed = 0
_failed = 0


def check(name, cond, detail=""):
    global _passed, _failed
    if cond:
        _passed += 1
        print(f"  [PASS] {name}")
    else:
        _failed += 1
        print(f"  [FAIL] {name}  {detail}")


def wait_for_port(port, timeout=5):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), 0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def run_scan(extra_args, env):
    """Run xssion.py, return parsed JSON findings + raw stdout."""
    out_json = tempfile.NamedTemporaryFile(suffix=".json", delete=False).name
    out_txt = tempfile.NamedTemporaryFile(suffix=".txt", delete=False).name
    payload_file = os.path.join(HERE, "payloads.txt")
    cmd = [sys.executable, os.path.join(ROOT, "xssion.py"),
           "-p", payload_file, "--no-banner",
           "--json", out_json, "-o", out_txt] + extra_args
    proc = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True,
                          timeout=120)
    findings = []
    if os.path.exists(out_json) and os.path.getsize(out_json):
        with open(out_json) as fh:
            findings = json.load(fh)
    return findings, proc.stdout + proc.stderr


def types_of(findings):
    return [f["type"] for f in findings]


# ---------------- UNIT TESTS ----------------
def unit_tests():
    print("[*] Unit tests")
    sys.path.insert(0, _PYPATH.split(os.pathsep)[-1])
    sys.path.insert(0, ROOT)
    from utils import payloads, detectors, context, http, scope, printer, waf, ui
    from xssion import banner, build_parser

    setup_help = subprocess.run(
        ["bash", os.path.join(ROOT, "setup.sh"), "--help"],
        capture_output=True, text=True, timeout=10,
    )
    check("setup script help documents OS setup and optional confirmation",
          setup_help.returncode == 0 and "Linux or macOS" in setup_help.stdout
          and "--with-confirm" in setup_help.stdout)
    update_help = subprocess.run(
        ["bash", os.path.join(ROOT, "update.sh"), "--help"],
        capture_output=True, text=True, timeout=10,
    )
    check("update script help describes safe main updates",
          update_help.returncode == 0 and "origin/main" in update_help.stdout
          and "--with-confirm" in update_help.stdout)
    check("CLI exposes the banner color override",
          "--no-color" in build_parser().format_help())
    help_env = os.environ.copy()
    help_env["PYTHONPATH"] = _PYPATH
    cli_help = subprocess.run(
        [sys.executable, os.path.join(ROOT, "xssion.py"), "--help"],
        cwd=ROOT, env=help_env, capture_output=True, text=True, timeout=10,
    )
    check("CLI help shows the startup banner before usage",
          cli_help.returncode == 0 and "██" in cli_help.stdout
          and cli_help.stdout.find("XSSion v4.1.0") < cli_help.stdout.find("usage:"))
    no_banner_help = subprocess.run(
        [sys.executable, os.path.join(ROOT, "xssion.py"), "--no-banner", "--help"],
        cwd=ROOT, env=help_env, capture_output=True, text=True, timeout=10,
    )
    check("--no-banner suppresses logo in CLI help",
          no_banner_help.returncode == 0 and "██" not in no_banner_help.stdout
          and "usage:" in no_banner_help.stdout)

    # mutation cap (per payload)
    m = payloads.mutate("<svg onload=alert(1)>", charset_info={"url": True, "html_entity": True},
                        max_variants=2)
    check("mutate max_variants caps output", len(m) == 2, f"got {len(m)}")
    check("mutate keeps original first", m[0] == "<svg onload=alert(1)>")

    # expand returns (list, dropped) and honors max_total
    out, dropped = payloads.expand(["<script>alert(1)</script>", "x"], ["html"],
                                   charset_info={"url": True}, max_total=5)
    check("expand caps total", len(out) == 5 and dropped > 0, f"len={len(out)} dropped={dropped}")
    plain_set, _ = payloads.expand(["base"], ["html"], mutate_on=False, smart_on=False)
    check("no-smart flag leaves only file payloads", plain_set == ["base"], str(plain_set))

    # smart payloads are context-specific
    attr = payloads.smart_payloads(["attribute"])
    check("smart payloads attribute breakout", any('"' in p for p in attr))

    # false-positive guard: escaped echo is NOT a reflection
    hit, _ = detectors.reflected("<script>alert(1)</script>",
                                 "&lt;script&gt;alert(1)&lt;/script&gt;")
    check("escaped echo is not a hit", hit is False)
    hit2, ctx = detectors.reflected("<script>alert(1)</script>",
                                    "<div><script>alert(1)</script></div>")
    check("raw echo is a hit", hit2 is True)

    # DOM static analysis
    dom = detectors.dom_static("<script>document.getElementById('o').innerHTML=location.hash</script>")
    check("dom source->sink detected", dom["vulnerable"] is True, str(dom))

    # reflection context classification
    ctxs = context.reflection_context("MARK", "<script>var a='MARK'</script>")
    check("context detects script", "script" in ctxs, str(ctxs))

    # global request budget remains exact under concurrent workers
    budget = http.RequestController(max_requests=7)
    with ThreadPoolExecutor(max_workers=24) as pool:
        grants = list(pool.map(lambda _: budget.acquire(), range(64)))
    check("concurrent request budget is a hard cap",
          sum(grants) == 7 and budget.count == 7,
          f"grants={sum(grants)}, count={budget.count}")
    check("denied requests are counted after budget exhaustion",
          budget.budget_denials == 57, str(budget.budget_denials))

    status_budget = http.RequestController(max_requests=10)
    status_budget.record_status(404)
    check("ordinary 404 status does not stop the scan", not status_budget.halted)
    status_budget.record_status(429)
    check("429 status stops further requests",
          status_budget.halted and status_budget.stop_status == 429
          and not status_budget.acquire())
    stop_codes = (401, 403, 406, 408, 429, 451, 500, 503, 599)

    def pauses_on(status):
        controller = http.RequestController(max_requests=10)
        controller.record_status(status)
        return controller.halted and controller.stop_status == status

    check("auth, block, rate-limit, and server-error codes pause scanning",
          all(pauses_on(code) for code in stop_codes))
    paced = http.RequestController(max_requests=10, delay=0.1)
    check("first paced request is admitted", paced.acquire())
    with ThreadPoolExecutor(max_workers=1) as pool:
        waiting_request = pool.submit(paced.acquire)
        time.sleep(0.02)
        paced.record_status(429)
        waiting_allowed = waiting_request.result(timeout=2)
    check("block response cancels paced reservations",
          not waiting_allowed and paced.count == 1)

    # same-origin scope and explicit additional host allowlist
    check("scope allows seed origin",
          scope.is_in_scope("https://example.test/a", "https://example.test/b"))
    check("scope blocks unrelated hostname by default",
          not scope.is_in_scope("https://example.test/a", "https://other.test/b"))
    check("scope allows exact explicit hostname",
          scope.is_in_scope("https://example.test/a", "https://other.test/b",
                            extra_hosts={"other.test"}))
    try:
        scope.parse_http_url("file:///etc/passwd", "target URL")
        invalid_url_rejected = False
    except ValueError:
        invalid_url_rejected = True
    check("scope rejects non-HTTP URLs", invalid_url_rejected)

    # Banner gradient stays confined to the logo; progress remains monochrome.
    banner_stream = io.StringIO()
    with contextlib.redirect_stdout(banner_stream):
        banner()
    banner_text = banner_stream.getvalue()
    check("startup banner prints the pixel XSSION wordmark",
          "██" in banner_text and "Authorized XSS Scanner" in banner_text)
    check("redirected startup banner contains no ANSI colors", "\x1b[" not in banner_text)
    color_banner_stream = io.StringIO()
    with contextlib.redirect_stdout(color_banner_stream):
        banner(color=True)
    color_banner_text = color_banner_stream.getvalue()
    color_codes = {
        code.split("m", 1)[0]
        for code in color_banner_text.split("\x1b[")[1:]
        if code.startswith("1;38;2;")
    }
    check("banner renders a multicolor truecolor pixel gradient",
          "\x1b[1;38;2;" in color_banner_text and len(color_codes) > 3)
    plain_banner_stream = io.StringIO()
    with contextlib.redirect_stdout(plain_banner_stream):
        banner(color=False)
    check("no-color mode keeps the banner plain", "\x1b[" not in plain_banner_stream.getvalue())
    wordmark = ui.pixel_wordmark()
    check("pixel wordmark renders a seven-row XSSION mark",
          len(wordmark) == 7 and all("██" in row for row in wordmark)
          and len({len(row) for row in wordmark}) == 1)
    progress_stream = io.StringIO()
    progress = ui.PixelProgress(2, stream=progress_stream, enabled=True, interval=0.03)
    progress.start()
    progress.update()
    time.sleep(0.04)
    progress.finish("budget limit")
    progress_text = progress_stream.getvalue()
    check("pixel progress counts sent work without completing skipped jobs",
          "XSSion scanning" in progress_text and "budget limit 1/2" in progress_text)
    check("pixel progress uses no ANSI escape sequences", "\x1b[" not in progress_text)
    non_tty_stream = io.StringIO()
    quiet_progress = ui.PixelProgress(1, stream=non_tty_stream)
    quiet_progress.start()
    quiet_progress.update()
    quiet_progress.finish()
    check("progress animation stays quiet when output is redirected",
          non_tty_stream.getvalue() == "")

    # WAF signatures are passive, evidence-backed, and conservative
    class FakeResponse:
        def __init__(self, headers=None, status=200, text=""):
            self.headers = headers or {}
            self.status_code = status
            self.text = text

    cloudflare = waf.identify_response(FakeResponse(
        {"CF-RAY": "abc123", "Server": "cloudflare"}, text="ok"))
    check("Cloudflare fingerprint reports evidence and confidence",
          cloudflare["name"] == "Cloudflare" and cloudflare["confidence"] == "high"
          and len(cloudflare["evidence"]) >= 2)
    aws = waf.identify_response(FakeResponse(
        {"x-amzn-waf-action": "challenge"}, text=""))
    check("AWS WAF header fingerprint is recognized", aws["name"] == "AWS WAF")
    generic_block = waf.identify_response(FakeResponse(status=403, text="forbidden"))
    check("unknown 403 is a block signal, not a vendor fingerprint",
          generic_block["blocked"] and not generic_block["detected"])
    neutral = waf.identify_response(FakeResponse({"Server": "nginx"}, text="ok"))
    check("ordinary server headers do not create a WAF false positive",
          not neutral["detected"] and not neutral["blocked"])

    class RecordingSession:
        def __init__(self, response):
            self.response = response
            self.urls = []

        def get(self, url, **kwargs):
            self.urls.append(url)
            return self.response

    recording = RecordingSession(FakeResponse({"CF-RAY": "abc123"}, text="ok"))
    waf.fingerprint(recording, "https://example.test/?q=seed", {"q": ["seed"]})
    query_sent = urllib.parse.parse_qs(urllib.parse.urlsplit(recording.urls[0]).query)
    check("WAF fingerprint uses one benign request without attack-shaped payload",
          len(recording.urls) == 1 and query_sent.get("q") == ["xssionbenign"])

    trace_session = RecordingSession(FakeResponse(status=404, text="not found"))
    trace_controller = http.RequestController(max_requests=2)
    request_trace = {}
    http.fetch(trace_session, "https://example.test/not-found",
               controller=trace_controller, request_info=request_trace)
    check("HTTP trace records requested URL, status, and latency",
          request_trace["requested"] and request_trace["status_code"] == 404
          and request_trace["elapsed_ms"] >= 0
          and trace_controller.status_counts == {404: 1})

    class FailingSession:
        def get(self, url, **kwargs):
            raise TimeoutError("simulated timeout")

    failed_trace = {}
    failed_controller = http.RequestController(max_requests=2)
    check("HTTP trace distinguishes transport errors from response codes",
          http.fetch(FailingSession(), "https://example.test/slow",
                     controller=failed_controller, request_info=failed_trace) is None
          and failed_trace["error"].startswith("TimeoutError:")
          and failed_controller.error_counts == {"TimeoutError": 1})

    denied_controller = http.RequestController(max_requests=1)
    denied_controller.acquire()
    denied_trace = {}
    http.fetch(trace_session, "https://example.test/over-budget",
               controller=denied_controller, request_info=denied_trace)
    check("HTTP trace explains requests skipped by the budget",
          not denied_trace["requested"]
          and denied_trace["skip_reason"] == "request budget exhausted"
          and denied_controller.budget_denials == 1)

    # output formats are valid, overwrite-safe, and spreadsheet-safe
    reporter = printer.Reporter()
    reporter.findings = [{
        "type": "REFLECTED", "param": "q", "payload": "=1+1",
        "url": "https://example.test/?q=x", "detail": "context=html",
    }]
    with tempfile.TemporaryDirectory() as tmp:
        text_path = os.path.join(tmp, "findings.txt")
        json_path = os.path.join(tmp, "findings.json")
        csv_path = os.path.join(tmp, "findings.csv")
        sarif_path = os.path.join(tmp, "findings.sarif")
        with open(text_path, "w") as fh:
            fh.write("STALE RESULT\\n")
        reporter.write_text(text_path)
        reporter.write_json(json_path)
        reporter.write_csv(csv_path)
        reporter.write_sarif(sarif_path, version="4.1.0")
        with open(text_path) as fh:
            text_report = fh.read()
        with open(json_path) as fh:
            json_report = json.load(fh)
        with open(csv_path, newline="") as fh:
            csv_report = list(csv.DictReader(fh))
        with open(sarif_path) as fh:
            sarif_report = json.load(fh)
        check("text report replaces stale contents", "STALE RESULT" not in text_report)
        check("JSON report keeps finding payload", json_report[0]["payload"] == "=1+1")
        check("CSV neutralizes spreadsheet formulas",
              csv_report[0]["payload"] == "'=1+1")
        check("SARIF report has 2.1.0 rule and result",
              sarif_report["version"] == "2.1.0"
              and sarif_report["runs"][0]["results"][0]["ruleId"] == "XSSION-REFLECTED")
        reporter.findings = []
        reporter.write_text(text_path)
        reporter.write_json(json_path)
        with open(text_path) as fh:
            empty_text = fh.read()
        with open(json_path) as fh:
            empty_json = json.load(fh)
        check("empty scan reports explain zero findings",
              "No findings were detected in this scan." in empty_text
              and "STALE RESULT" not in empty_text and empty_json == [])


# ---------------- E2E TESTS ----------------
def e2e_tests(env):
    print("[*] End-to-end tests")

    # 1. reflected + false-positive guard (name reflects raw, safe is escaped)
    f, _ = run_scan(["-u", f"{BASE}/?name=test&safe=test", "--no-waf",
                     "--max-variants", "4"], env)
    params_hit = {x["param"] for x in f}
    check("reflected XSS found on 'name'", any(x["type"] == "REFLECTED" for x in f))
    check("no false positive on escaped 'safe'", "safe" not in params_hit,
          f"params={params_hit}")

    # 2. DOM static analysis
    f, _ = run_scan(["-u", f"{BASE}/?name=test", "--no-waf", "--dom",
                     "--max-variants", "2"], env)
    check("DOM finding reported", "DOM" in types_of(f))

    # 3. stored XSS: inject via /post?c=, detect on /board
    f, _ = run_scan(["-u", f"{BASE}/post?c=x", "--no-waf",
                     "--stored-url", f"{BASE}/board", "--max-variants", "2"], env)
    check("stored XSS detected on /board", "STORED" in types_of(f))

    # 4. crawler discovers /page2?name=
    f, out = run_scan(["-u", f"{BASE}/?name=test", "--crawl", "--depth", "2",
                       "--no-waf", "-v", "--max-variants", "2"], env)
    check("crawler discovered page2 param", any("page2" in x["url"] for x in f),
          "no page2 URL in findings")
    check("verbose crawler shows live fetch and response status",
          "[crawl] GET" in out and "HTTP 200" in out
          and "[crawl] finished:" in out)
    _, crawl_404 = run_scan(["-u", f"{BASE}/status/404?q=test", "--crawl",
                             "--depth", "0", "--no-waf", "--no-charset",
                             "--no-probe", "--no-smart", "--no-mutate",
                             "--max-payloads", "1", "-v"], env)
    check("verbose crawler reports non-2xx HTTP status",
          "[crawl] GET" in crawl_404 and "HTTP 404" in crawl_404)

    # 4b. GET forms are converted into parameterized candidate URLs
    f, out = run_scan(["-u", f"{BASE}/forms", "--crawl", "--depth", "1",
                       "--no-waf", "--no-charset", "--max-variants", "2"], env)
    check("crawler discovers named GET form fields",
          any("/search?" in x["url"] and "term=" in x["url"] for x in f),
          "no search-form finding")
    check("crawler keeps unrelated hosts out of scope",
          not any("outside.invalid" in x["url"] for x in f))

    # 5. WAF fingerprint + auto-throttle
    _, out = run_scan(["-u", f"{BASE}/waf?q=test", "--max-variants", "2"], env)
    check("WAF (Cloudflare) fingerprinted", "Cloudflare" in out, out[-200:])
    check("WAF auto-throttle engaged", "Auto-tuned" in out)

    # 6. charset probe marks url-encoding viable (server decodes %3C)
    _, out = run_scan(["-u", f"{BASE}/?name=t", "--no-waf", "-v",
                       "--max-variants", "2"], env)
    check("charset probe finds viable encoding", "viable encodings" in out)

    # 7. mutation cap logged when exceeded
    _, out = run_scan(["-u", f"{BASE}/?name=t", "--no-waf", "--max-payloads", "3"], env)
    check("mutation/payload cap applied", "capped payloads" in out or "dropped" in out)

    # 8. hard request cap applies to all scanner HTTP checks
    _, out = run_scan(["-u", f"{BASE}/?name=test", "--no-waf", "--no-charset",
                       "--no-probe", "--no-smart", "--no-mutate",
                       "--max-requests", "1", "--max-variants", "2"], env)
    check("request budget caps scanner traffic", "Requests    : 1" in out, out[-300:])
    check("payload summary distinguishes sent requests from planned jobs",
          "Payload requests: 1 sent / 2 planned" in out, out[-300:])
    check("payload jobs skipped by budget are counted",
          "Payload checks not sent: 1 (request budget exhausted: 1)" in out,
          out[-300:])
    check("request budget exhaustion is explicit", "Request budget exhausted" in out)
    check("budget-limited run is not labeled as fully completed",
          "Scan incomplete: request budget reached" in out)

    # 8b. report non-blocking statuses, but pause after throttling/block statuses
    _, out = run_scan(["-u", f"{BASE}/status/404?q=test", "--no-waf",
                       "--no-charset", "--no-probe", "--no-smart", "--no-mutate",
                       "--max-payloads", "2", "--threads", "1"], env)
    check("404 responses are counted without false XSS findings",
          "HTTP response status counts: 404=2" in out and "No findings" in out)
    check("ordinary 404 does not trigger the block pause",
          "Scan paused after HTTP status" not in out)

    _, trace_out = run_scan(["-u", f"{BASE}/status/404?q=test", "--no-waf",
                             "--no-charset", "--no-probe", "--no-smart", "--no-mutate",
                             "--max-payloads", "2", "--threads", "1", "-vv"], env)
    check("double-verbose output prints HTTP code for every sent payload",
          trace_out.count("[payload ") == 2 and trace_out.count("HTTP 404") == 2
          and "payload='" in trace_out, trace_out[-600:])

    _, error_trace = run_scan(["-u", f"{BASE}/status/drop?q=test", "--no-waf",
                               "--no-charset", "--no-probe", "--no-smart",
                               "--no-mutate", "--max-payloads", "2",
                               "--threads", "1", "-vv"], env)
    check("double-verbose payload output distinguishes transport errors from HTTP codes",
          error_trace.count("[payload ") == 2 and error_trace.count("ERROR ") == 2
          and "Transport errors (no HTTP response code):" in error_trace
          and "HTTP response status counts" not in error_trace,
          error_trace[-600:])

    _, out = run_scan(["-u", f"{BASE}/status/429?q=test", "--no-waf",
                       "--no-charset", "--no-probe", "--no-smart", "--no-mutate",
                       "--max-payloads", "2", "--threads", "1"], env)
    check("429 responses pause further requests",
          "HTTP response status counts: 429=1" in out
          and "Scan paused after HTTP status 429" in out
          and "Requests    : 1" in out)
    check("payloads skipped after a block status are counted",
          "Payload checks not sent: 1 (paused after HTTP 429: 1)" in out,
          out[-500:])
    check("redirected CLI output suppresses the progress animation",
          "XSSion payload requests" not in out)
    check("CLI output contains no ANSI color codes", "\x1b[" not in out)

    # 9. CLI writes CSV and SARIF reports alongside the legacy text/JSON outputs
    with tempfile.TemporaryDirectory() as tmp:
        csv_path = os.path.join(tmp, "findings.csv")
        sarif_path = os.path.join(tmp, "findings.sarif")
        findings, _ = run_scan(["-u", f"{BASE}/?name=test", "--no-waf",
                                "--no-charset", "--max-variants", "2",
                                "--csv", csv_path, "--sarif", sarif_path], env)
        with open(csv_path, newline="") as fh:
            csv_rows = list(csv.DictReader(fh))
        with open(sarif_path) as fh:
            sarif_cli = json.load(fh)
    check("CLI exports CSV findings", bool(findings) and bool(csv_rows))
    check("CLI exports SARIF results",
          sarif_cli["version"] == "2.1.0"
          and bool(sarif_cli["runs"][0]["results"]))

    # 10. stored targets outside the default origin are rejected before scanning
    cmd = [sys.executable, os.path.join(ROOT, "xssion.py"),
           "-u", f"{BASE}/?name=test", "-p", os.path.join(HERE, "payloads.txt"),
           "--stored-url", "https://outside.invalid/board", "--no-banner"]
    proc = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True,
                          timeout=20)
    check("out-of-scope stored URL is rejected",
          proc.returncode != 0 and "outside the target scope" in proc.stderr,
          proc.stderr[-300:])

    # 10. headless confirm degrades gracefully when playwright absent
    try:
        import playwright  # noqa: F401
        have_pw = True
    except Exception:
        have_pw = False
    if not have_pw:
        _, out = run_scan(["-u", f"{BASE}/?name=test", "--no-waf", "--confirm",
                           "--max-variants", "2"], env)
        check("headless confirm degrades gracefully",
              "unavailable" in out.lower() and "Scan completed" in out)
    else:
        print("  [SKIP] playwright installed; graceful-fallback test not applicable")


def main():
    env = dict(os.environ)
    env["PYTHONPATH"] = _PYPATH
    print(f"[*] PYTHONPATH = {_PYPATH}")

    # start server in a subprocess
    server = subprocess.Popen([sys.executable, os.path.join(HERE, "vulnserver.py"), str(PORT)],
                              env=env)
    try:
        if not wait_for_port(PORT):
            print("[!] vuln server failed to start")
            return 1
        unit_tests()
        e2e_tests(env)
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except Exception:
            server.kill()

    print(f"\n[=] {_passed} passed, {_failed} failed")
    return 0 if _failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
