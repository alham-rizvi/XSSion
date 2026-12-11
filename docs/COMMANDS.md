# XSSion Command Cookbook

Use these commands only on systems you own or have explicit written permission to
assess. Replace the example host with an in-scope system. Review the request budget
and stored-data side effects before scanning.

## Install

On Linux, macOS, or WSL, the one-command setup detects the OS, installs Python if it
is missing, creates an isolated user environment, and exposes `xssion` in
`~/.local/bin`:

```bash
bash setup.sh
```

For optional Playwright confirmation plus Chromium and Linux browser libraries:

```bash
bash setup.sh --with-confirm
```

Native Windows shells should use WSL. For a manual core install, run
`python3 -m pip install -e .`. The `xssion` command is also available by running
`python3 xssion.py` from the checkout.

From a clean `main` checkout, update the source and installed user command with:

```bash
bash update.sh
```

The updater lists new commits and fast-forwards only when it can do so safely. It
refuses to switch branches or overwrite local changes. Use `bash update.sh --with-confirm`
to reinstall the optional Playwright and Chromium dependencies as well.

## Basic scans

```bash
# Scan one query parameter with the default 1000-request budget
xssion -u "https://app.example.test/search?q=test" \
  -p xss_all_payloads.txt

# Scan several existing parameters
xssion -u "https://app.example.test/page?id=1&q=test&ref=x" \
  -p xss_all_payloads.txt --max-requests 800

# Send discovered parameter values in a POST body
xssion -u "https://app.example.test/comment?message=test" \
  -p xss_all_payloads.txt --method POST
```

## Crawling and forms

```bash
# Follow same-origin links and discover query parameters and GET form fields
xssion -u "https://app.example.test/" -p xss_all_payloads.txt \
  --crawl --depth 2 --max-pages 80 --max-requests 1200

# Add one explicitly authorized hostname to the crawl scope
xssion -u "https://app.example.test/" -p xss_all_payloads.txt \
  --crawl --scope-host api.example.test
```

The crawler supports GET forms and uses harmless placeholder values while discovering
fields. POST forms are skipped. For a POST endpoint, seed the scanner with a URL that
contains its field names and use `--method POST`.

## Detection checks

```bash
# Static source-to-sink inspection of inline scripts
xssion -u "https://app.example.test/search?q=test" \
  -p tests/payloads.txt --dom

# Inject a unique marker and inspect a same-origin board page for persistence
xssion -u "https://app.example.test/comment?message=test" \
  -p tests/payloads.txt --stored-url "https://app.example.test/board"

# Optional headless confirmation (requires the Playwright extra and browser)
xssion -u "https://app.example.test/search?q=test" \
  -p tests/payloads.txt --confirm

# Send a blind test marker to a callback service you control
xssion -u "https://app.example.test/search?q=test" \
  -p tests/payloads.txt --blind "https://collector.example.test/xssion"
```

Blind mode sends a marker only. It does not run a callback receiver or verify a
callback event. Stored checks can write data to the application, so use disposable
test records.

## Pacing and request volume

```bash
# Global spacing plus an explicit hard cap
xssion -u "https://app.example.test/search?q=test" \
  -p xss_all_payloads.txt --threads 4 --delay 0.25 --max-requests 600

# Bound variants per payload and total payloads per parameter
xssion -u "https://app.example.test/search?q=test" \
  -p xss_all_payloads.txt --max-variants 4 --max-payloads 400
```

`--max-requests` defaults to `1000`. The budget includes scanner HTTP requests made
for crawling, WAF checks, probes, payload tests, stored checks, DOM fetches, and
headless-browser traffic. `--max-requests 0` disables the cap. `--delay` is a global
minimum interval between request starts, not a per-worker sleep. The adapter does not
retry requests behind the budget counter.

HTTP response codes are summarized at the end of the scan. `401`, `403`, `406`, `408`,
`429`, `451`, and any `5xx` response pause further traffic. Other error responses are
counted but are not reported as XSS findings. Review the response and authorization
scope before running another assessment; XSSion does not try alternate payloads to
evade server or WAF blocks.

## Terminal display

The startup banner uses a block-pixel XSSION wordmark with a violet-to-cyan-to-pink
gradient in interactive terminals. Scan and progress text remain monochrome. Redirected
output has no color, and `--no-color` or the `NO_COLOR` environment variable disables
the banner gradient. Interactive terminals show a small animated progress marker while
payload checks run; `--no-progress` disables it. `xssion --help` also shows the logo
above the options; `--no-banner --help` hides it for plain help output.

## Live diagnostics

```bash
# Follow the crawler's page-by-page HTTP status and discovery counts
xssion -u "https://app.example.test/" -p xss_all_payloads.txt \
  --crawl --depth 2 -v

# Log status/latency and a payload preview for every request actually sent
xssion -u "https://app.example.test/search?q=test" \
  -p xss_all_payloads.txt --max-requests 500 -vv
```

`-v` shows the requested page, crawl depth, HTTP status, latency, discovered links,
and GET form counts as the crawl runs. `-vv` adds per-payload HTTP codes, network
exception details where no response was received, verdicts, and a shortened payload
preview. The final summary compares sent requests with planned payload checks, while
budget-skipped payloads are counted separately. Progress counts only requests actually
sent. Transport failures are labeled with their exception type and have no HTTP code.

## Scope, TLS, and redirects

```bash
# Additional exact hostname, only when it is included in the authorization scope
xssion -u "https://app.example.test/" -p tests/payloads.txt \
  --crawl --scope-host api.example.test

# Disable TLS verification only when required in a controlled environment
xssion -u "https://app.example.test/search?q=test" \
  -p tests/payloads.txt --insecure
```

By default, crawling and stored checks stay on the seed origin. `--scope-host` adds an
exact hostname; wildcards are not supported. Direct scanner requests do not follow
redirects. Browser confirmation may follow only in-scope redirects. TLS certificates
are verified unless `--insecure` is explicitly set.

## Request options

```bash
# Custom headers and cookies
xssion -u "https://app.example.test/search?q=test" \
  -p tests/payloads.txt \
  -H "Authorization: Bearer REPLACE_WITH_YOUR_TEST_TOKEN" \
  -H "X-Requested-With: XMLHttpRequest" \
  --cookie "session=REPLACE_WITH_YOUR_TEST_SESSION"
```

Do not place real credentials in shell history or shared logs. Keep credentials in a
local environment and use a test account.

## Optional scan tuning

```bash
# Skip WAF signal detection, mutations, and charset probes
xssion -u "https://app.example.test/search?q=test" \
  -p tests/payloads.txt --no-waf --no-mutate --no-charset

# Probe every payload and disable context-tailored payload generation
xssion -u "https://app.example.test/search?q=test" \
  -p tests/payloads.txt --no-probe --no-smart
```

WAF/edge identification uses one benign parameter request and response headers,
cookies, and body signatures. It reports evidence and confidence, but cannot guarantee
which product is deployed. It does not send an attack-shaped fingerprint probe or try
to evade controls. Keep conservative pacing and test only within your authorization.

## Output formats

```bash
xssion -u "https://app.example.test/search?q=test" \
  -p tests/payloads.txt \
  -o findings.txt \
  --json findings.json \
  --csv findings.csv \
  --sarif findings.sarif
```

Text output is replaced on each run. JSON, CSV, and SARIF files are written even when
there are no findings, so a clean run cannot leave stale data. CSV formula prefixes
are neutralized for safer spreadsheet viewing.

## Development

```bash
make test
make lint
make demo
make clean
```

`make demo` starts the bundled vulnerable server on loopback and tests only that local
server. See [`../README.md`](../README.md) for the full option reference.
