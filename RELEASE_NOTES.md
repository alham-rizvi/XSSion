# XSSion 4.1.0 Development Notes

These notes describe the current development work on the `4.1.0` line. They do not
represent a published release tag.

## Highlights

- A global request budget, shared pacing, and a crawl page cap.
- Same-origin crawling with exact-host allowlists and GET form field discovery.
- TLS verification by default, no automatic redirect following, and URL validation.
- Text, JSON, CSV, and SARIF 2.1.0 reports. Empty runs replace stale report contents.
- An installable `xssion` command and optional Playwright confirmation dependency.
- Plain console output, response status summaries, and a stop on block/rate-limit/server-error codes.
- Pixel-art XSSION wordmark with a terminal-only color gradient; scan text and progress remain monochrome.
- `setup.sh` automates OS detection, core dependency installation, isolated setup, and a user-wide `xssion` command.
- `update.sh` checks upstream commits, safely updates a clean `main` checkout, and reinstalls the command.
- `-v` provides live crawler details; `-vv` traces each sent payload's HTTP result and transport errors.
- Payload summaries distinguish planned checks from requests sent, report skipped work, and make empty text reports explicit.
- Passive WAF/edge fingerprinting with response evidence and confidence, without an attack-shaped probe.

## Quick start

```bash
python3 -m pip install -e .
xssion -u "https://app.example.test/search?q=test" \
  -p xss_all_payloads.txt --max-requests 500
```

Headless confirmation requires the optional dependency and Chromium:

```bash
python3 -m pip install -e '.[confirm]'
python3 -m playwright install chromium
```

## Behavior notes

- `--max-requests` defaults to `1000`. Use `0` only when an unlimited run is
  appropriate for the written assessment scope.
- `--stored-url` must be on the seed origin or an exact hostname allowed with
  `--scope-host`.
- Crawling discovers GET form fields. POST forms must be seeded explicitly.
- Direct scanner requests do not follow redirects. Browser confirmation is limited
  to same-origin or explicitly allowed destinations.
- TLS verification is on by default. `--insecure` is available for controlled cases.

See [`README.md`](README.md) for usage and [`docs/COMMANDS.md`](docs/COMMANDS.md) for
runnable examples.
