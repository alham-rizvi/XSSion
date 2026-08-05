# Contributing to XSSion

Thanks for your interest in improving XSSion! Contributions of all kinds are welcome —
bug fixes, new detection/bypass techniques, docs, and tests.

## Getting started

```bash
git clone https://github.com/alhamrizvi-cloud/XSSion.git
cd XSSion
pip3 install -r requirements.txt
python3 -m playwright install chromium   # optional, for --confirm

make test        # run the suite
```

## Project layout

```
xssion.py          # CLI orchestrator (argument parsing + scan pipeline)
utils/
  http.py          # session, request helpers
  waf.py           # WAF fingerprint + throttle tuning
  context.py       # reflection-context + charset probe
  payloads.py      # smart payloads + bypass mutations
  detectors.py     # reflected / stored / DOM detection
  browser.py       # headless execution confirmation (Playwright)
  crawler.py       # same-host crawl + param discovery
  printer.py       # Reporter: printing, severity ordering, text/JSON output
tests/             # offline unit + end-to-end suite + vuln server
docs/              # command cookbook and other docs
```

## Guidelines

- **Keep it modular.** New capabilities usually belong in a `utils/` module with a
  small, testable function surface; wire them into `xssion.py`.
- **Add a test.** Extend `tests/test_xssion.py` (and `tests/vulnserver.py` if you need
  a new vulnerable endpoint). Run `make test` — it must pass.
- **No silent limits.** If a feature caps or truncates work, `log` what was dropped.
- **Style.** Standard-library first; keep dependencies minimal. Match the existing
  code style (4-space indent, docstrings on public functions).
- **Update docs.** Touch `README.md`, `docs/COMMANDS.md`, and `CHANGELOG.md`
  (under an `## [Unreleased]` heading) when behavior or flags change.

## Pull requests

1. Branch from `main`.
2. Ensure `make lint` and `make test` pass.
3. Describe **what** changed and **why**; link any related issue.
4. Be respectful — see [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## Ethics

XSSion is for authorized testing only. Do not contribute features whose only purpose is
to facilitate illegal activity. See [`DISCLAIMER.md`](DISCLAIMER.md).
