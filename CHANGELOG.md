# Changelog

All notable changes to XSSion are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Global request pacing and a hard request budget (`--delay`, `--max-requests`).
- Same-origin scope enforcement for crawling and stored-check URLs, with exact-host
  allowlisting through repeatable `--scope-host` options.
- TLS certificate verification by default, plus an explicit `--insecure` opt-out.
- URL and option validation, a crawl page cap, and a version flag.
- GET form discovery during crawling, using harmless placeholder values for fields.
- CSV and SARIF 2.1.0 report formats, with spreadsheet formula neutralization in CSV.
- An installable `xssion` console command and optional Playwright confirmation extra.
- Plain monochrome scan/status output, an HTTP status summary, and TTY-only animated
  progress, with `--no-progress` to disable the animation.
- A pixel-font XSSION banner with a terminal-only truecolor gradient; `--no-color` and
  `NO_COLOR` keep it monochrome.
- `setup.sh` for OS detection, Python/dependency setup, an isolated user install, and a
  global user command; optional Playwright/Chromium setup uses `--with-confirm`.
- `update.sh` to list upstream commits, safely fast-forward a clean `main` checkout,
  and refresh the installed user command.
- Live crawler/page diagnostics with `-v` and per-payload HTTP/error tracing with `-vv`.
- Payload summaries distinguish sent requests from planned checks and report
  budget/stop skips; progress counts only requests actually sent.
- Empty text reports now explicitly state when a scan found no findings.
- Passive WAF/edge response fingerprints for Cloudflare, Akamai, AWS WAF, CloudFront,
  Imperva, F5, Sucuri, Barracuda, ModSecurity, Wordfence, and Azure Front Door.

### Changed
- Show the startup wordmark before CLI help output; `--no-banner` suppresses it.
- Replace the attack-shaped WAF fingerprint request with one benign request and
  show the matching response evidence and confidence.

### Fixed
- Request counts now include crawling, probes, stored checks, and DOM fetches.
- Disabled hidden HTTP adapter retries so the configured request budget is not bypassed.
- Stop after authorization, WAF-block, rate-limit, or server-error statuses instead of
  continuing to send test requests. Non-terminal status codes are summarized.
- Make `--no-smart` disable generated payloads as its help text promises.
- Direct HTTP requests do not follow redirects; browser confirmation blocks
  destinations that are outside the configured scope.

## [4.0.0] - 2026-08-05

### Added
- **Stored / persistent XSS** detection (`--stored-url`, repeatable): inject a unique
  marker on one endpoint and detect persistence on other pages.
- **Crawler + parameter discovery** (`--crawl`, `--depth N`): same-host BFS that mines
  URLs carrying query parameters and feeds them into the scan.
- **Headless execution confirmation** (`--confirm`, `--headless-timeout`): Playwright
  drives the page and hooks `alert/confirm/prompt` to prove real execution, upgrading
  findings to `[CONFIRMED]`. Degrades gracefully with an install hint if Playwright
  is missing.
- **Smart, context-aware payloads**: breakouts tailored to the reflection context
  (html / attribute / script / comment) instead of only a static list.
- **WAF fingerprinting + auto-throttle**: detects Cloudflare, Akamai, AWS WAF,
  Imperva/Incapsula, F5 BIG-IP, Sucuri, Barracuda, ModSecurity, Wordfence; backs off
  concurrency/adds delay on 403/406/429.
- **Bypass mutations**: case-swap, `/**/` comment breaks, slash/newline separators.
- **Charset/encoding reflection probe**: detects which encodings the app decodes
  (URL, double-URL, HTML entity/decimal, JS unicode) and only sends viable variants.
- **Mutation caps**: `--max-variants` (per payload, default 6) and `--max-payloads`
  (per parameter) with logged truncation - no silent dropping.
- **JSON output** (`--json`) and severity-ranked reporting
  (CONFIRMED > STORED > REFLECTED > DOM > BLIND).
- **Reproducible test suite** in `tests/` (unit + end-to-end against a bundled
  vulnerable server; runs offline via stub deps).
- Repository essentials: `CHANGELOG.md`, `RELEASE_NOTES.md`, `docs/COMMANDS.md`,
  `Makefile`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, GitHub CI and
  issue/PR templates.

### Changed
- **Refactored** the single-file script into a modular `utils/` package
  (`http`, `waf`, `context`, `payloads`, `detectors`, `browser`, `crawler`,
  `printer`/`reporter`) with a slim `xssion.py` orchestrator.
- CLI standardized on `-u/--url` and `-p/--payloads` with many new options.
- `setup.py` fixed (removed stray `pipx install .` line, corrected `scripts=`,
  added `find_packages()`), `requirements.txt` now lists `playwright` (was `figlet`).

### Removed
- Unused `utils/scanner.py`.

## [3.0.0] - 2026-08-05

### Added
- **Concurrent scanning** via a thread pool (`--threads`) plus connection pooling
  and retries - large speed-up over the sequential v2 loop.
- **Probe-first engine**: sends a random marker per parameter to learn which
  parameters reflect (and in what context) before firing the full payload list;
  `--no-probe` disables it.
- **Context-aware reflection**: classifies reflections as html / attribute / script
  / comment.
- **DOM XSS static analysis** (`--dom`): flags `source → sink` flows (e.g.
  `location.hash → innerHTML`) in inline scripts.
- **Verbose levels** (`-v`, `-vv`), custom headers (`-H`), cookies (`--cookie`),
  configurable output file (`-o`).

### Changed
- Reduced false positives by filtering HTML-escaped echoes of the payload.

## [2.0.0] - 2026-08-05

### Added
- Reflected XSS detection (context-aware) with an HTML-escaped false-positive filter.
- Blind XSS injection via callback URL (`-b/--blind`).
- Header-based injection (`--headers`).
- GET & POST method support (`--method`).
- Request delay (`--delay`), timeout (`-t/--timeout`), and a clean CLI.
- Results saved to `XSSionv2_results.txt`.
- ASCII banner and `--features` listing.

## [1.0.0] - initial

### Added
- First public release: fast reflected-XSS reflection finder with live per-payload
  output and automatic parameter detection.

[4.0.0]: https://github.com/alham-rizvi/XSSion/releases/tag/v4.0.0
[3.0.0]: https://github.com/alham-rizvi/XSSion/releases/tag/v3.0.0
[2.0.0]: https://github.com/alham-rizvi/XSSion/releases/tag/v2.0.0
[1.0.0]: https://github.com/alham-rizvi/XSSion/releases/tag/v1.0.0
