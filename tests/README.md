# XSSion test suite

The suite combines unit tests with end-to-end checks against the deliberately
vulnerable server in this directory. It runs without internet access. If `requests`
is not installed, it uses the bundled request stub in `tests/stubs/`.

## Run

```bash
python3 tests/test_xssion.py
# or
make test
```

Exit code `0` means all checks passed. `make lint` byte-compiles the application and
test modules.

## Coverage

The tests exercise:

- Raw reflected input and filtering of HTML-escaped echoes.
- Stored-marker checks and DOM source-to-sink heuristics.
- Same-origin crawling, GET form field discovery, and out-of-scope link filtering.
- WAF signal detection, request pacing, status-code reporting, and stop-on-block behavior.
- Concurrent request budgets, plain console output, and URL scope validation.
- Text, JSON, CSV, and SARIF output, including empty reports and spreadsheet safety.
- Graceful behavior when Playwright is not installed.

## Files

- `vulnserver.py`: local-only deliberately vulnerable test server.
- `test_xssion.py`: unit and end-to-end tests.
- `payloads.txt`: short payload set for quick tests.
- `stubs/`: offline fallback for `requests`.

The test server binds to `127.0.0.1`. Do not expose it to a network.
