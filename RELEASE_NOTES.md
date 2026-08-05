# XSSion v4.0 — Release Notes

**Release date:** 2026-08-05
**Codename:** Advanced XSS Scanner + Bypass Engine

XSSion grew from a fast reflected-XSS reflection finder into a full XSS scanner:
multiple vulnerability classes, a WAF-aware bypass engine, execution confirmation,
crawling, and a reproducible test suite — all in a clean modular package.

---

## ✨ Highlights

- **Four XSS classes:** Reflected, Stored/persistent, DOM (static), and Blind.
- **Execution confirmation:** `--confirm` uses a headless browser to prove a payload
  actually fires (`[CONFIRMED]`), not just that it reflected.
- **Bypass engine:** WAF fingerprint + auto-throttle, plus case/comment/slash/newline
  and encoding mutations gated by a live charset probe.
- **Discovery:** `--crawl` finds parameters for you.
- **Fast & safe:** concurrent scanning with connection pooling; mutation caps
  (`--max-variants`, `--max-payloads`) keep request volume bounded and logged.
- **Reproducible tests:** `python3 tests/test_xssion.py` — 18 checks, runs offline.

## 🚀 Quick start

```bash
pip3 install -r requirements.txt
python3 -m playwright install chromium        # only needed for --confirm

python3 xssion.py -u "https://target.com/search?q=test" -p xss_all_payloads.txt
```

Full-power scan:

```bash
python3 xssion.py \
  -u "https://target.com/page?id=1&q=test" \
  -p xss_all_payloads.txt \
  --crawl --depth 2 --dom \
  --stored-url "https://target.com/board" \
  --confirm -b https://your.xss.ht \
  --threads 40 -vv --json results.json
```

See [`docs/COMMANDS.md`](docs/COMMANDS.md) for a full command cookbook.

## ⬆️ Upgrading from v2 / v3

- **CLI is now flag-based.** Old positional usage (`xssion <URL> <payloads>`) →
  `xssion -u <URL> -p <payloads>`. Existing v2/v3 flags (`-b/--blind`, `--headers`,
  `--method`, `--delay`, `-t/--timeout`, `--no-banner`, `--features`) are unchanged.
- **New dependency:** `playwright` (only required if you use `--confirm`; the scan
  runs fine without it and prints an install hint).
- Output files are now `XSSionv4_results.txt` (text) and optional `--json`.

## ⚠️ Legal

XSSion is for **authorized security testing and education only**. Only scan systems you
own or have explicit written permission to test. See [`DISCLAIMER.md`](DISCLAIMER.md).

## 🙏 Credits

Author: **Alham Rizvii** (@alhamrizvii). Contributions welcome — see
[`CONTRIBUTING.md`](CONTRIBUTING.md).
