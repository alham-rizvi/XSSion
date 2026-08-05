# XSSion test suite

Reproducible end-to-end + unit tests. Runs offline — if `requests`/`termcolor`
aren't installed, the suite falls back to the bundled stubs in `tests/stubs/`.

## Run

```bash
python3 tests/test_xssion.py
```

Exit code `0` = all passed, `1` = a failure.

## What it covers

| Test | Asserts |
|------|---------|
| Reflected + false-positive guard | raw `name` is flagged, HTML-escaped `safe` is **not** |
| DOM static analysis | `location.hash → innerHTML` reported as DOM finding |
| Stored XSS | payload injected on `/post` is detected on `/board` |
| Crawler | `/page2?name=` is discovered from a link and scanned |
| WAF | Cloudflare fingerprinted on `/waf`, auto-throttle engaged |
| Charset probe | URL-encoding marked viable (server decodes `%3C`) |
| Mutation cap | `--max-payloads` truncation is applied and logged |
| Headless fallback | `--confirm` degrades gracefully when Playwright is absent |
| Unit | mutation cap, expand `max_total`, context classification, DOM sink detection |

## Files

- `vulnserver.py` — deliberately vulnerable local server (testing only)
- `test_xssion.py` — the suite
- `payloads.txt` — small payload list used by the tests
- `stubs/` — offline fallbacks for `requests` + `termcolor`
