<img width="1127" height="749" alt="image" src="https://github.com/user-attachments/assets/5ba34876-bbcd-453d-b1f1-67cdfd6fdf0a" />

![GitHub stars](https://img.shields.io/github/stars/alham-rizvi/XSSion?style=for-the-badge)
![Python](https://img.shields.io/badge/python-3.6%2B-blue?style=for-the-badge)
![License](https://img.shields.io/github/license/alham-rizvi/XSSion?style=for-the-badge)

XSSion is a command-line tool for **authorized XSS security assessments**. It checks
reflected input, performs a small same-origin crawl, inspects inline JavaScript for
possible source-to-sink patterns, and can export results for review or code-scanning
workflows.

> **Authorization required.** Only test systems you own or have explicit written
> permission to assess. Start with a low request budget and a test account. See
> [`DISCLAIMER.md`](DISCLAIMER.md) and [`SECURITY.md`](SECURITY.md).

## Highlights

- Concurrent scanning with pooled HTTP connections and a global request budget.
- Same-origin crawling, exact-host allowlists, query discovery, and GET form fields.
- Reflection context hints and filtering for HTML-escaped echoes.
- Stored XSS checks and heuristic DOM source-to-sink analysis.
- Optional Playwright execution confirmation.
- Passive, evidence-backed WAF/edge fingerprinting from one benign response, with
  conservative request pacing. No attack-shaped fingerprint probe is sent.
- Text, JSON, CSV, and SARIF 2.1.0 reports.
- TLS certificate verification and same-origin scope checks are enabled by default.

XSSion reports **testing indicators**, not guaranteed vulnerabilities. Reflection and
DOM analysis are heuristic. Manually validate findings before reporting them.

## Install

On Linux, macOS, or WSL, the setup script detects the OS, checks for Python and
virtual-environment support, installs Python with the available OS package manager
when needed, installs XSSion's core dependencies in an isolated user environment,
and exposes a user-wide `xssion` command in `~/.local/bin`.

```bash
git clone https://github.com/alham-rizvi/XSSion.git
cd XSSion
bash setup.sh
```

The installer prints the detected OS, installed version, command location, and a
ready-to-run `xssion --help` check. Start a new terminal after setup if the installer
had to add `~/.local/bin` to your shell's PATH. Native Windows users should run the
script inside WSL.

To also install the optional Playwright confirmation dependency, Chromium, and Linux
browser libraries:

```bash
bash setup.sh --with-confirm
```

For a manual installation instead, use `python3 -m pip install -e .`. The optional
browser setup can also be installed manually with `python3 -m pip install -e '.[confirm]'`
and `python3 -m playwright install chromium`.

To check for recent upstream commits and refresh the installed command:

```bash
bash update.sh
```

`update.sh` fast-forwards a clean `main` checkout only; it never switches branches or
overwrites local changes. It prints the incoming commits, then reruns setup. Add
`--with-confirm` to refresh the optional browser dependencies too.

## Quick start

Scan a URL on a system you are authorized to test. XSSion requires a URL with at least
one query parameter unless `--crawl` discovers parameters or GET forms.

```bash
xssion \
  -u "https://app.example.test/search?q=test" \
  -p xss_all_payloads.txt \
  --max-requests 500 \
  --no-banner
```

Run `xssion --help` for the complete CLI and pixel banner, or `xssion --features` for
a short feature list. Use `xssion --no-banner --help` for plain help output.
`xssion --version` prints the installed version.

## Example assessment

The following example keeps all checks on the target origin, limits request volume,
and writes several report formats. Replace the example host and paths only with
in-scope assets:

```bash
xssion \
  -u "https://app.example.test/search?q=test" \
  -p xss_all_payloads.txt \
  --crawl --depth 2 --max-pages 80 \
  --dom \
  --stored-url "https://app.example.test/board" \
  --confirm \
  --threads 8 --delay 0.1 --max-requests 1200 \
  --json findings.json --csv findings.csv --sarif findings.sarif \
  -vv
```

Stored checks submit a unique marker and may create persistent test data. Use a
non-production test account or a disposable record. The blind option sends a marker
to the supplied callback URL; it does not host or monitor a callback service. Use only
a callback endpoint you control:

```bash
xssion -u "https://app.example.test/search?q=test" \
  -p tests/payloads.txt \
  --blind "https://collector.example.test/xssion" \
  --max-requests 100
```

## Scope and request safety

- The initial URL must be absolute HTTP or HTTPS and must not contain embedded
  credentials.
- Crawling stays on the target origin by default. `--scope-host HOST` adds one exact
  hostname to the allowlist. Repeat the option to add more hosts. Wildcards are not
  supported.
- `--stored-url` must use the target origin or an explicitly allowed hostname.
- Direct scanner requests do not follow redirects. Browser confirmation may follow
  redirects only when the destination remains within the configured scope.
- TLS certificates are verified by default. `--insecure` disables verification and
  should be reserved for controlled environments with a clear reason.
- `--max-requests` defaults to 1000 and limits scanner HTTP requests across crawling,
  WAF checks, probes, payload tests, stored checks, and browser confirmation. Set it
  to `0` for no limit. The completed request count is shown in the summary.
- `--delay` is a global minimum interval between request starts, including concurrent
  workers. WAF signals may increase the delay and lower concurrency.
- HTTP response codes are summarized. `401`, `403`, `406`, `408`, `429`, `451`, and
  `5xx` responses pause further requests. Other error responses are counted but are
  not reported as XSS findings. XSSion does not try alternate payloads to evade blocks.
- Scan output and the animated progress marker stay monochrome. The block-pixel
  XSSION banner uses a violet-to-cyan-to-pink truecolor gradient in interactive
  terminals; redirected output stays plain. Use `--no-color` or set `NO_COLOR` to
  suppress banner colors, and `--no-progress` to disable the progress animation.
- `--threads` accepts 1 to 64 workers. `--max-pages` bounds pages fetched by the
  crawler, while `--depth` bounds crawl depth.

## CLI reference

| Option | Description |
|---|---|
| `-u, --url URL` | Target URL. Include query parameters, or use `--crawl`. |
| `-p, --payloads FILE` | Newline-delimited test payloads. |
| `-t, --timeout SECONDS` | Per-request timeout, default `10`. |
| `--method {GET,POST}` | Request method, default `GET`. |
| `--threads N` | Concurrent workers, from `1` to `64`, default `20`. |
| `--delay SECONDS` | Global minimum interval between request starts. |
| `--max-requests N` | Request budget, default `1000`; `0` disables the cap. |
| `--crawl` | Discover same-origin links and GET form parameters. |
| `--depth N` | Maximum crawl depth, default `2`. |
| `--max-pages N` | Maximum pages fetched while crawling, default `100`. |
| `--scope-host HOST` | Allow one additional exact hostname; repeatable. |
| `--stored-url URL` | Page to check for a persisted marker; repeatable and scope-checked. |
| `--dom` | Run heuristic DOM source-to-sink analysis on inline scripts. |
| `--confirm` | Use Playwright to check candidate execution. |
| `--headless-timeout MS` | Headless navigation timeout, default `7000`. |
| `-b, --blind URL` | Send a blind test marker containing the callback URL. |
| `--headers` | Also place the blind marker in selected request headers. |
| `--no-waf` | Skip passive WAF/edge fingerprinting and conservative pacing. |
| `--no-mutate` | Disable configured payload mutations. |
| `--max-variants N` | Maximum variants per payload, default `6`; `0` is unlimited. |
| `--max-payloads N` | Maximum payloads per parameter; `0` is unlimited. |
| `--no-charset` | Skip the encoding behavior probe. |
| `--no-smart` | Skip context-tailored payload generation. |
| `--no-probe` | Skip reflection pre-probes and test every configured payload. |
| `--insecure` | Disable TLS certificate verification. Avoid unless required. |
| `-H, --header NAME: VALUE` | Add a custom request header; repeatable. |
| `--cookie VALUE` | Add a Cookie header. |
| `-o, --output FILE` | Text report, default `XSSionv4_results.txt`. |
| `--json FILE` | JSON findings report. |
| `--csv FILE` | CSV report with spreadsheet formula prefixes neutralized. |
| `--sarif FILE` | SARIF 2.1.0 report for code-scanning integrations. |
| `-v, -vv` | `-v` shows live crawl/page results; `-vv` logs each sent payload with HTTP status or transport error. |
| `--features` | Print the feature list and exit. |
| `--no-banner` | Hide the startup banner. |
| `--no-color` | Disable gradient color in the startup logo. |
| `--no-progress` | Disable the animated progress indicator. |
| `--version` | Print the version and exit. |

### Live diagnostics

```bash
# Show each crawl request as it starts, then its HTTP result and discoveries
xssion -u "https://app.example.test/" -p xss_all_payloads.txt \
  --crawl --depth 2 -v

# Show the result of each payload request, including status code or transport error
xssion -u "https://app.example.test/search?q=test" \
  -p xss_all_payloads.txt --max-requests 500 -vv
```

`-v` prints live crawl page, depth, HTTP status, latency, links, and form counts.
`-vv` prints each payload that was actually sent, its HTTP status and latency, whether
it was evaluated/reflected, and a shortened payload preview. The final summary
compares sent requests with planned payload checks, and checks rejected by the request
budget are summarized separately. Progress counts only requests actually sent. Network
failures are labeled `ERROR` with the exception type; they have no HTTP response code.

The crawler discovers query parameters and named fields in **GET** forms. POST forms
are skipped by crawling. To test a POST endpoint, provide its URL with a query
parameter and use `--method POST` explicitly. The request method applies to the scan.

## Reports

Reports are sorted by finding type. Text output is overwritten on each run, rather
than appended to stale results. If there are no findings, the text report says so
explicitly; JSON, CSV, and SARIF remain valid reports with no findings.

- **Text**: compact lines for terminal and manual review.
- **JSON**: a flat array of finding objects for compatibility with scripts.
- **CSV**: `type`, `param`, `payload`, `url`, and `detail` columns. Values beginning
  with spreadsheet formula characters are prefixed to reduce spreadsheet injection
  risk.
- **SARIF**: SARIF 2.1.0 results with a rule and severity level for each finding type.
  Reflections and static DOM matches remain indicators that require review.

## Development and tests

The test suite runs locally and uses a deliberately vulnerable HTTP server bound to
loopback. It does not scan external hosts:

```bash
make test
make lint
make demo
```

`make demo` runs the scanner against the bundled local server. The suite covers
request limits, scope checks, crawling, GET forms, XSS indicators, reports, and the
Playwright-missing fallback. See [`tests/README.md`](tests/README.md).

## Documentation

- [`docs/COMMANDS.md`](docs/COMMANDS.md): command cookbook.
- [`CHANGELOG.md`](CHANGELOG.md): version history and unreleased changes.
- [`CONTRIBUTING.md`](CONTRIBUTING.md): contribution guidelines.
- [`SECURITY.md`](SECURITY.md): reporting security issues in XSSion.
- [`DISCLAIMER.md`](DISCLAIMER.md): permitted-use notice.

## License

MIT. See [`LICENSE`](LICENSE).
