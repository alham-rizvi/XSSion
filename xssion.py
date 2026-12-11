#!/usr/bin/env python3
"""XSSion v4.1: authorized XSS scanning with bounded, scope-aware requests."""

import argparse
import os
import sys
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed

from utils import http, waf as wafmod, context as ctxmod, payloads as plmod
from utils import detectors, browser, crawler, scope
from utils.printer import Reporter
from utils.ui import PixelProgress, pixel_wordmark, supports_color

VERSION = "4.1.0"


def banner(color=None):
    if color is None:
        color = supports_color(sys.stdout)
    print()
    print("\n".join(pixel_wordmark(color=color)))
    print(f"\nXSSion v{VERSION} | Authorized XSS Scanner")
    print("Made by: @alhamrizvii\n")


def _show_help_banner(argv):
    """Show branding before argparse exits early for its built-in help action."""
    if not any(arg in ("-h", "--help") for arg in argv):
        return
    if "--no-banner" not in argv:
        banner(color=False if "--no-color" in argv else None)


def show_features(color=None):
    banner(color=color)
    print("\n[ XSSion v4.1 - Features ]\n")
    feats = [
        "Concurrent scanning with pooled HTTP connections",
        "Global request pacing and a hard request budget",
        "Same-origin crawling, exact-host allowlists, and GET form discovery",
        "Reflection context detection and escaped-echo filtering",
        "Context-aware test payload generation and configurable caps",
        "Passive WAF/edge fingerprinting with confidence and conservative pacing",
        "Stored XSS checks and DOM source-to-sink heuristics",
        "Optional headless execution confirmation with Playwright",
        "TLS certificate verification by default; --insecure is opt-in",
        "Text, JSON, spreadsheet-safe CSV, and SARIF 2.1.0 reports",
        "Pixel-art banner with a TTY-only gradient and monochrome scan progress",
        "Verbose output, custom headers, and GET/POST requests",
    ]
    for feature in feats:
        print("  * " + feature)
    print(f"\nVersion: {VERSION}")
    sys.exit(0)


def build_parser():
    p = argparse.ArgumentParser(usage="xssion -u <url> -p <payloads.txt> [options]")
    p.add_argument("-u", "--url", help="Target URL with parameters")
    p.add_argument("-p", "--payloads", help="Payload file")
    p.add_argument("-t", "--timeout", type=float, default=10,
                   help="Request timeout in seconds (default: 10)")
    p.add_argument("-b", "--blind", help="Blind XSS callback URL")
    p.add_argument("--delay", type=float, default=0,
                   help="Global minimum interval between HTTP request starts (seconds)")
    p.add_argument("--max-requests", type=int, default=1000,
                   help="Hard cap across scanner HTTP requests (default: 1000, 0 = unlimited)")
    p.add_argument("--method", choices=["GET", "POST"], default="GET", help="HTTP method")
    p.add_argument("--threads", type=int, default=20, help="Concurrent workers (1-64)")
    p.add_argument("--headers", action="store_true", help="Inject blind payload into headers")
    p.add_argument("-H", "--header", action="append", default=[],
                   help="Custom header 'Name: Value' (repeatable)")
    p.add_argument("--cookie", help="Cookie header value")
    p.add_argument("--scope-host", action="append", default=[], metavar="HOST",
                   help="Allow crawling/checking this exact additional hostname (repeatable)")
    p.add_argument("--insecure", action="store_true",
                   help="Disable TLS certificate verification (not recommended)")
    # advanced detection
    p.add_argument("--dom", action="store_true", help="DOM XSS static analysis")
    p.add_argument("--stored-url", action="append", default=[],
                   help="URL(s) to check for stored payloads (repeatable, must be in scope)")
    p.add_argument("--confirm", action="store_true",
                   help="Confirm execution with headless browser (Playwright)")
    p.add_argument("--headless-timeout", type=int, default=7000,
                   help="Headless navigation timeout in ms (default: 7000)")
    p.add_argument("--crawl", action="store_true", help="Crawl & discover parameters")
    p.add_argument("--depth", type=int, default=2, help="Crawl depth (default: 2)")
    p.add_argument("--max-pages", type=int, default=100,
                   help="Maximum pages fetched during crawling (default: 100)")
    # optional tuning
    p.add_argument("--no-waf", action="store_true", help="Disable WAF detection/tuning")
    p.add_argument("--no-mutate", action="store_true", help="Disable payload mutations")
    p.add_argument("--max-variants", type=int, default=6,
                   help="Max variants per payload (default: 6, 0 = unlimited)")
    p.add_argument("--max-payloads", type=int, default=0,
                   help="Cap total payloads per parameter (0 = unlimited)")
    p.add_argument("--no-charset", action="store_true", help="Disable charset probe")
    p.add_argument("--no-smart", action="store_true", help="Disable smart payloads")
    p.add_argument("--no-probe", action="store_true", help="Test every payload (no pre-probe)")
    # output
    p.add_argument("-o", "--output", default="XSSionv4_results.txt", help="Text output file")
    p.add_argument("--json", help="JSON output file")
    p.add_argument("--csv", help="CSV output file (spreadsheet formula prefixes are neutralized)")
    p.add_argument("--sarif", help="SARIF 2.1.0 output file for code-scanning tools")
    p.add_argument("-v", "--verbose", action="count", default=0,
                   help="Show live crawl details; repeat for per-payload HTTP results (-vv)")
    p.add_argument("--features", action="store_true", help="Show feature list")
    p.add_argument("--no-banner", action="store_true", help="Hide banner")
    p.add_argument("--no-color", action="store_true",
                   help="Disable the banner's terminal gradient colors")
    p.add_argument("--no-progress", action="store_true",
                   help="Disable the animated progress indicator")
    p.add_argument("--version", action="version", version=f"XSSion {VERSION}")
    return p


def _report_http_statuses(rep, controller):
    counts = controller.status_counts
    if counts:
        details = ", ".join(f"{code}={counts[code]}" for code in sorted(counts))
        rep.info("HTTP response status counts: " + details)
    errors = controller.error_counts
    if errors:
        details = ", ".join("%s=%d" % (name, errors[name]) for name in sorted(errors))
        rep.warn("Transport errors (no HTTP response code): " + details)
    if controller.stop_status is not None:
        rep.warn("Scan paused after HTTP status %d; remaining checks were not sent."
                 % controller.stop_status)


def _payload_preview(payload, limit=120):
    text = str(payload)
    if len(text) > limit:
        text = text[:limit - 3] + "..."
    return repr(text)


def _payload_trace_line(result, total):
    request = result["request"]
    status = request.get("status_code")
    outcome = http.describe_request(request)
    if status is not None:
        try:
            status = int(status)
        except (TypeError, ValueError):
            status = 0
        if status < 200 or status >= 300:
            outcome += "; not evaluated as an XSS finding"
        elif result.get("finding"):
            outcome += "; REFLECTED (%s)" % result["finding"]["context"]
        else:
            outcome += "; no unescaped reflection"
    payload = _payload_preview(result["payload"])
    return "[payload %d/%d] param=%r %s payload=%s" % (
        result["index"], total, result["param"], outcome, payload,
    )


def _validate_args(args, parser):
    """Validate user input before creating a session or sending a request."""
    if not args.url or not args.payloads:
        parser.error("both --url and --payloads are required")
    for name, value in (("timeout", args.timeout), ("headless-timeout", args.headless_timeout)):
        if value <= 0:
            parser.error(f"--{name} must be greater than zero")
    if args.threads < 1 or args.threads > 64:
        parser.error("--threads must be between 1 and 64")
    if args.delay < 0:
        parser.error("--delay must be zero or greater")
    if args.max_requests < 0:
        parser.error("--max-requests must be zero or greater")
    if args.depth < 0 or args.depth > 20:
        parser.error("--depth must be between 0 and 20")
    if args.max_pages < 1:
        parser.error("--max-pages must be at least 1")
    if args.max_variants < 0 or args.max_payloads < 0:
        parser.error("--max-variants and --max-payloads must be zero or greater")
    if not os.path.isfile(args.payloads):
        parser.error(f"payload file not found: {args.payloads}")
    for header in args.header:
        if ":" not in header or not header.split(":", 1)[0].strip():
            parser.error(f"invalid header {header!r}; expected 'Name: Value'")

    try:
        scope.parse_http_url(args.url, "target URL")
        allowed_hosts = {scope.normalize_host(host) for host in args.scope_host}
        if args.blind:
            scope.parse_http_url(args.blind, "blind callback URL")
        for stored_url in args.stored_url:
            scope.parse_http_url(stored_url, "stored URL")
            if not scope.is_in_scope(args.url, stored_url, extra_hosts=allowed_hosts):
                parser.error(
                    f"stored URL is outside the target scope: {stored_url}. "
                    "Use --scope-host HOST only when you are authorized to include it."
                )
    except ValueError as exc:
        parser.error(str(exc))
    return allowed_hosts


def main():
    parser = build_parser()
    _show_help_banner(sys.argv[1:])
    args = parser.parse_args()
    if args.features:
        show_features(color=False if args.no_color else None)
    allowed_hosts = _validate_args(args, parser)

    if not args.no_banner:
        banner(color=False if args.no_color else None)

    rep = Reporter(verbose=args.verbose)
    try:
        with open(args.payloads, "r", errors="ignore") as fh:
            base_payloads = [line.strip() for line in fh if line.strip()]
    except OSError as exc:
        parser.error(f"could not read payload file: {exc}")
    if not base_payloads:
        parser.error("payload file contains no non-empty payloads")

    extra_headers = http.parse_headers(args.header, args.cookie)
    session = http.build_session(args.threads, extra_headers)
    verify_tls = not args.insecure
    controller = http.RequestController(args.max_requests, delay=args.delay)

    # ---- target discovery ----
    targets = []  # list of (url, params_dict)
    seed_parsed = urllib.parse.urlparse(args.url)
    seed_params = urllib.parse.parse_qs(seed_parsed.query, keep_blank_values=True)
    if seed_params:
        targets.append((args.url, seed_params))

    if args.crawl:
        rep.info("Crawling for parameters (depth %d, page cap %d)..."
                 % (args.depth, args.max_pages))
        discovered = crawler.crawl(
            session, args.url, depth=args.depth, max_pages=args.max_pages,
            timeout=args.timeout, verbose=args.verbose, controller=controller,
            verify_tls=verify_tls, extra_hosts=allowed_hosts,
        )
        for url in discovered:
            parsed = urllib.parse.urlparse(url)
            params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            if params and not any(url == target[0] for target in targets):
                targets.append((url, params))
        rep.good("Discovered %d parameterized URL(s)" % len(targets))

    if not targets:
        rep.bad("No parameters found (URL has none and --crawl found none).")
        _report_http_statuses(rep, controller)
        if controller.exhausted:
            rep.warn("Request budget exhausted before a parameterized target was found.")
        sys.exit(1)

    # ---- WAF identification and conservative tuning ----
    threads, delay = args.threads, args.delay
    waf = None
    if not args.no_waf and not controller.halted:
        rep.info("Identifying WAF signals...")
        waf = wafmod.fingerprint(session, targets[0][0], targets[0][1],
                                 args.timeout, controller=controller,
                                 verify_tls=verify_tls)
        if args.verbose and waf.get("request"):
            rep.v(1, "[waf] benign probe: " + http.describe_request(waf["request"]))
        if waf["detected"]:
            rep.warn("WAF/edge signal: %s (%s, %s confidence)%s" %
                     (waf["name"], waf["kind"], waf["confidence"],
                      "; blocking response" if waf["blocked"] else ""))
            if waf.get("evidence"):
                rep.info("Fingerprint evidence: " + ", ".join(waf["evidence"]))
        elif waf["blocked"]:
            rep.warn("Unidentified filtering signal in benign probe (HTTP %s)."
                     % (waf.get("status_code") or "unknown"))
        else:
            rep.good("No WAF/edge signature detected")
        if waf["detected"] or waf["blocked"]:
            threads, delay = wafmod.throttle_profile(waf, threads, delay)
            controller.set_delay(delay)
            rep.info("Auto-tuned pacing: threads=%d delay=%.1fs" % (threads, delay))

    print("[+] Targets       :", len(targets))
    print("[+] Base payloads :", len(base_payloads))
    print("[+] Method        :", args.method)
    print("[+] Threads       :", threads)
    print("[+] Request budget:",
          "unlimited" if args.max_requests == 0 else args.max_requests)
    print("[+] TLS verify    :", "off" if args.insecure else "on")
    print("[+] Mutations     :", "off" if args.no_mutate else "on")
    print("[+] Confirm       :",
          ("on" if browser.available() else "unavailable") if args.confirm else "off")
    if args.verbose < 2:
        rep.info("Use -v for live crawl details; -vv adds per-payload HTTP status/error traces.")
    print("-" * 64)

    # ---- per-target scan ----
    payload_requests_sent = 0
    payload_checks_planned = 0
    payload_skip_reasons = {}
    for url, params in targets:
        if controller.halted:
            break
        rep.info("Scanning %s" % url)
        for param in params:
            if controller.halted:
                break
            # charset probe
            charset_info = None
            if not args.no_charset:
                charset_info = ctxmod.charset_probe(
                    session, url, params, param, args.timeout,
                    controller=controller, verify_tls=verify_tls,
                )
                viable = [name for name, ok in charset_info.items() if ok]
                if viable:
                    rep.v(1, "    [charset] viable encodings: %s" % ", ".join(viable))

            # reflection probe -> context
            contexts = []
            if not args.no_probe and not controller.halted:
                marker = ctxmod.rand_marker()
                probe_info = {}
                response = http.send(
                    session, url, params, param, marker,
                    method=args.method, timeout=args.timeout, controller=controller,
                    verify_tls=verify_tls, request_info=probe_info,
                )
                if args.verbose:
                    rep.v(1, "[probe] parameter=%r: %s" %
                          (param, http.describe_request(probe_info)))
                if response is not None and marker in (getattr(response, "text", "") or ""):
                    contexts = ctxmod.reflection_context(marker, response.text)
                    rep.good("Param '%s' reflects (context=%s)" %
                             (param, ",".join(contexts) or "?"))
                else:
                    rep.v(1, "    [no-reflect] %s" % param)
                    if args.no_smart:
                        continue
            if controller.halted:
                break

            # build payload set (file + context-specific checks + configured mutations)
            smart_contexts = contexts if not args.no_smart else []
            payload_set, dropped = plmod.expand(
                base_payloads, smart_contexts, waf=waf,
                charset_info=charset_info, mutate_on=not args.no_mutate,
                max_variants=args.max_variants, max_total=args.max_payloads,
                smart_on=not args.no_smart,
            )
            rep.v(1, "    [payloads] %d for param '%s'" % (len(payload_set), param))
            if dropped:
                rep.warn("capped payloads for '%s': %d dropped (--max-payloads=%d)"
                         % (param, dropped, args.max_payloads))

            def scan_job(index, payload, _param=param, _url=url, _params=params):
                request_info = {}
                response = http.send(
                    session, _url, _params, _param, payload,
                    method=args.method, timeout=args.timeout, controller=controller,
                    verify_tls=verify_tls, request_info=request_info,
                )
                finding = None
                if response is not None:
                    try:
                        status_code = int(getattr(response, "status_code", 0))
                    except (TypeError, ValueError):
                        status_code = 0
                    if 200 <= status_code < 300:
                        hit, contexts_found = detectors.reflected(
                            payload, getattr(response, "text", "") or "")
                        if hit:
                            target = http.target_url(_url, _params, _param, payload)
                            finding = {
                                "param": _param, "payload": payload,
                                "context": ",".join(contexts_found) or "html",
                                "url": target,
                            }
                return {
                    "index": index, "param": _param, "payload": payload,
                    "request": request_info, "finding": finding,
                }

            payload_checks_planned += len(payload_set)
            with ThreadPoolExecutor(max_workers=threads) as executor:
                futures = [
                    executor.submit(scan_job, index, payload)
                    for index, payload in enumerate(payload_set, start=1)
                ]
                progress = PixelProgress(
                    len(futures), label="payload requests",
                    enabled=False if args.no_progress or args.verbose >= 2 else None,
                )
                payload_requests_completed = 0
                progress.start()
                try:
                    for future in as_completed(futures):
                        result = future.result()
                        request_info = result["request"]
                        if request_info.get("requested"):
                            payload_requests_sent += 1
                            payload_requests_completed += 1
                            progress.update(payload_requests_completed)
                            if args.verbose >= 2:
                                rep.v(2, _payload_trace_line(result, len(futures)))
                        else:
                            reason = request_info.get("skip_reason") or "request not sent"
                            payload_skip_reasons[reason] = payload_skip_reasons.get(reason, 0) + 1
                        finding = result.get("finding")
                        if finding:
                            rep.add("REFLECTED", finding["param"], finding["payload"],
                                    finding["url"], detail="context=" + finding["context"])
                finally:
                    if controller.stop_status is not None:
                        finish_reason = "HTTP %d pause" % controller.stop_status
                    elif controller.exhausted:
                        finish_reason = "budget limit"
                    else:
                        finish_reason = "complete"
                    progress.finish(finish_reason)

    if payload_skip_reasons:
        skipped_total = sum(payload_skip_reasons.values())
        skipped_details = ", ".join(
            "%s: %d" % (reason, payload_skip_reasons[reason])
            for reason in sorted(payload_skip_reasons)
        )
        rep.warn("Payload checks not sent: %d (%s)" %
                 (skipped_total, skipped_details))

    # ---- stored XSS ----
    if args.stored_url and not controller.halted:
        rep.info("Checking for stored XSS across %d URL(s)..." % len(args.stored_url))
        for url, params in targets:
            for param in params:
                if controller.halted:
                    break
                hits = detectors.stored(
                    session, url, params, param, args.stored_url,
                    method=args.method, timeout=args.timeout, controller=controller,
                    verify_tls=verify_tls,
                )
                for hit in hits:
                    rep.add("STORED", param, hit["payload"], hit["found_at"],
                            detail="marker=%s injected via %s" % (hit["marker"], url))

    # ---- DOM static analysis ----
    if args.dom and not controller.halted:
        rep.info("Running DOM XSS static analysis...")
        for url, params in targets:
            if controller.halted:
                break
            response = http.fetch(session, url, timeout=args.timeout,
                                  controller=controller, verify_tls=verify_tls)
            if response is None:
                continue
            dom = detectors.dom_static(getattr(response, "text", "") or "")
            if dom["vulnerable"]:
                rep.add("DOM", next(iter(params), "-"), "(static analysis)", url,
                        detail="sources=%s sinks=%s" % (dom["sources"], dom["sinks"]))
            elif dom["sinks"]:
                rep.v(1, "    [dom] sinks but no source @ %s: %s"
                      % (url, dom["sinks"]))

    # ---- headless execution confirmation ----
    if args.confirm:
        if not browser.available():
            rep.warn("Headless confirmation unavailable: %s" % browser.INSTALL_HINT)
        else:
            rep.info("Confirming candidate execution with a scoped headless browser...")
            candidates = [finding for finding in list(rep.findings)
                          if finding["type"] in ("REFLECTED", "DOM")]
            for finding in candidates:
                if controller.halted:
                    break
                result = browser.confirm(
                    finding["url"], timeout_ms=args.headless_timeout,
                    headers=extra_headers, controller=controller,
                    scope_seed=args.url, extra_hosts=allowed_hosts,
                    verify_tls=verify_tls,
                )
                if result.get("executed"):
                    rep.add("CONFIRMED", finding["param"], finding["payload"],
                            finding["url"], detail="signals=%s" % result["signals"])
                elif result.get("error"):
                    rep.v(1, "    [confirm] %s -> %s"
                          % (finding["url"], result["error"]))

    # ---- blind XSS ----
    if args.blind and not controller.halted:
        rep.info("Sending blind XSS test markers...")
        blind_payload = f'"><script src={args.blind}></script>'
        header_payloads = {"User-Agent": blind_payload, "Referer": blind_payload} \
            if args.headers else None
        sent = 0
        for url, params in targets:
            for param in params:
                if controller.halted:
                    break
                response = http.send(
                    session, url, params, param, blind_payload, method=args.method,
                    timeout=args.timeout, extra_headers=header_payloads,
                    controller=controller, verify_tls=verify_tls,
                )
                sent += response is not None
        if sent:
            rep.add("BLIND", "-", blind_payload, args.url,
                    detail="callback=" + args.blind)

    # Write requested reports even when there are no findings, so a zero-result
    # scan cannot leave stale results from an older run.
    report_paths = []
    if args.output:
        rep.write_text(args.output)
        report_paths.append(args.output)
    if args.json:
        rep.write_json(args.json)
        report_paths.append(args.json)
    if args.csv:
        rep.write_csv(args.csv)
        report_paths.append(args.csv)
    if args.sarif:
        rep.write_sarif(args.sarif, version=VERSION)
        report_paths.append(args.sarif)

    # ---- summary ----
    counts = rep.counts()
    print("-" * 64)
    if controller.stop_status is not None:
        print("[!] Scan stopped after HTTP %d" % controller.stop_status)
    elif controller.exhausted:
        print("[!] Scan incomplete: request budget reached")
    else:
        print("[✓] Scan completed")
    print("[✓] Requests    :", controller.count)
    print("[✓] Payload requests:", payload_requests_sent, "sent /",
          payload_checks_planned, "planned")
    _report_http_statuses(rep, controller)
    if controller.exhausted:
        if controller.budget_denials:
            rep.warn("Request budget exhausted; denied %d additional request attempt(s)." %
                     controller.budget_denials)
        else:
            rep.warn("Request budget exhausted; any checks not yet started were not run.")
    if waf and waf.get("detected"):
        print("[✓] WAF/edge    :", waf["name"], "(" + waf["confidence"] + ")")
    elif waf and waf.get("blocked"):
        print("[!] Filter signal:", waf.get("status_code") or "response text")
    for kind in ("CONFIRMED", "STORED", "REFLECTED", "DOM", "BLIND"):
        if counts.get(kind):
            print("[✓] %-11s:" % kind, counts[kind])
    if report_paths:
        print("[✓] Reports     :", ", ".join(report_paths))
    if not rep.findings:
        print("[i] No findings.")


if __name__ == "__main__":
    main()
