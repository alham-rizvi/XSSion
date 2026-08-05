# XSSion — Command Cookbook

Every command below is runnable. Replace `TARGET` with a URL you are **authorized** to test.
Assumes deps are installed (`pip3 install -r requirements.txt`).

> Tip: run `python3 xssion.py --features` to list every capability, and
> `python3 xssion.py -h` for the full flag reference.

---

## Setup

```bash
# Install runtime dependencies
pip3 install -r requirements.txt

# Install the headless browser (only needed for --confirm)
python3 -m playwright install chromium

# Optional: install as a global `xssion` command
pip3 install .
```

## Basic scans

```bash
# Minimal reflected-XSS scan of one parameter
python3 xssion.py -u "https://TARGET/search?q=test" -p xss_all_payloads.txt

# Scan several parameters (all are auto-detected)
python3 xssion.py -u "https://TARGET/page?id=1&q=test&ref=x" -p xss_all_payloads.txt

# POST body injection
python3 xssion.py -u "https://TARGET/login" -p xss_all_payloads.txt --method POST
```

## Speed & throttling

```bash
# More concurrency for large payload files
python3 xssion.py -u "https://TARGET/?q=1" -p xss_all_payloads.txt --threads 40

# Be gentle (slow target / rate limits)
python3 xssion.py -u "https://TARGET/?q=1" -p xss_all_payloads.txt --threads 4 --delay 0.5

# Bound request volume (cap variants per payload + total per parameter)
python3 xssion.py -u "https://TARGET/?q=1" -p xss_all_payloads.txt \
  --max-variants 4 --max-payloads 500
```

## XSS classes

```bash
# DOM XSS static analysis (source -> sink)
python3 xssion.py -u "https://TARGET/?q=1" -p xss_all_payloads.txt --dom

# Stored / persistent XSS: inject here, look for it on other pages
python3 xssion.py -u "https://TARGET/post?comment=x" -p xss_all_payloads.txt \
  --stored-url "https://TARGET/board" --stored-url "https://TARGET/feed"

# Blind XSS via out-of-band callback (+ header injection)
python3 xssion.py -u "https://TARGET/?q=1" -p xss_all_payloads.txt \
  -b https://your.xss.ht --headers

# Confirm real execution with a headless browser
python3 xssion.py -u "https://TARGET/?q=1" -p xss_all_payloads.txt --confirm
```

## Discovery (crawling)

```bash
# Crawl same host to discover parameters, then scan them
python3 xssion.py -u "https://TARGET/" -p xss_all_payloads.txt --crawl --depth 2
```

## Bypass / evasion

```bash
# Default: WAF fingerprint + auto-throttle + mutations + charset probe all ON.
python3 xssion.py -u "https://TARGET/?q=1" -p xss_all_payloads.txt -vv

# Turn individual bypass features off
python3 xssion.py -u "https://TARGET/?q=1" -p xss_all_payloads.txt --no-waf
python3 xssion.py -u "https://TARGET/?q=1" -p xss_all_payloads.txt --no-mutate
python3 xssion.py -u "https://TARGET/?q=1" -p xss_all_payloads.txt --no-charset
python3 xssion.py -u "https://TARGET/?q=1" -p xss_all_payloads.txt --no-smart

# Brute every payload (skip the reflection pre-probe)
python3 xssion.py -u "https://TARGET/?q=1" -p xss_all_payloads.txt --no-probe
```

## Auth / custom requests

```bash
# Custom headers (repeatable) and a session cookie
python3 xssion.py -u "https://TARGET/?q=1" -p xss_all_payloads.txt \
  -H "Authorization: Bearer TOKEN" -H "X-Requested-With: XMLHttpRequest" \
  --cookie "session=abc123"
```

## Output

```bash
# Text + JSON output, verbose
python3 xssion.py -u "https://TARGET/?q=1" -p xss_all_payloads.txt \
  -o findings.txt --json findings.json -vv
```

## The everything scan

```bash
python3 xssion.py \
  -u "https://TARGET/page?id=1&q=test" \
  -p xss_all_payloads.txt \
  --crawl --depth 2 \
  --dom \
  --stored-url "https://TARGET/board" \
  --confirm \
  -b https://your.xss.ht \
  -H "Cookie: session=abc123" \
  --threads 40 --max-variants 6 \
  -vv --json results.json
```

## Development & testing

```bash
# Run the full test suite (unit + end-to-end, offline-capable)
python3 tests/test_xssion.py

# Or via make
make test          # run tests
make lint          # byte-compile all modules (syntax check)
make run URL="https://TARGET/?q=1"   # convenience wrapper
make demo          # start local vuln server + scan it (safe, offline)
make clean         # remove result/artifact files
```

## Recommended bug-bounty workflow

```
gau / katana            # collect URLs
   ↓
xssion --crawl          # discover params (or feed URLs directly)
   ↓
xssion --dom --confirm  # scan + confirm execution
   ↓
manual verification of CONFIRMED / REFLECTED / STORED hits
```
