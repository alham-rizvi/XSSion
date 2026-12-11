# Contributing to XSSion

Thanks for your interest in improving XSSion. Bug fixes, defensive scan features,
documentation, and tests are welcome.

## Getting started

```bash
git clone https://github.com/alham-rizvi/XSSion.git
cd XSSion
python3 -m pip install -e .

# Optional browser confirmation
python3 -m pip install -e '.[confirm]'
python3 -m playwright install chromium

make test
```

## Project layout

```
xssion.py          # CLI orchestrator and scan pipeline
utils/
  http.py          # pooled requests, global pacing, and request budgets
  scope.py         # URL validation and exact-host scope checks
  waf.py           # WAF signal detection and conservative throttle profiles
  context.py       # reflection-context and charset probes
  payloads.py      # context-aware payloads and configured mutations
  detectors.py     # reflected, stored, and DOM indicators
  browser.py       # scoped headless execution confirmation
  crawler.py       # same-origin crawl and GET form parameter discovery
  printer.py       # text, JSON, CSV, and SARIF reporting
tests/             # offline unit and end-to-end suite with local test server
docs/              # command cookbook and project documentation
```

## Guidelines

- **Keep it modular.** Put reusable capabilities in a `utils/` module and wire them
  into the CLI with a small, testable interface.
- **Add tests.** Extend `tests/test_xssion.py` and, when needed, the loopback-only
  server in `tests/vulnserver.py`. Run `make test` and `make lint`.
- **Respect scope and request budgets.** New network code should use the shared HTTP
  request controller, preserve TLS verification by default, and enforce target scope.
- **Make limits visible.** Log when work is capped or skipped; do not silently discard
  results.
- **Keep dependencies modest.** Prefer the standard library where practical.
- **Update docs.** Touch `README.md`, `docs/COMMANDS.md`, and `CHANGELOG.md` under the
  `## [Unreleased]` heading when behavior or flags change.

## Pull requests

1. Branch from `main`.
2. Ensure `make lint` and `make test` pass.
3. Describe what changed and why, and link any related issue.
4. Follow the [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## Ethics

XSSion is for authorized testing only. Do not contribute features whose only purpose
is to facilitate illegal activity. See [`DISCLAIMER.md`](DISCLAIMER.md).
