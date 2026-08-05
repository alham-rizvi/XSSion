<img width="1366" height="768" alt="image" src="https://github.com/user-attachments/assets/56a639c9-9cf6-401c-b94b-6608651ec168" />

# 🗡️ XSSion - Advanced XSS Scanner + Bypass Engine
![GitHub stars](https://img.shields.io/github/stars/alhamrizvi-cloud/XSSion?style=for-the-badge)
![Python](https://img.shields.io/badge/python-3.x-blue?style=for-the-badge)
![License](https://img.shields.io/github/license/alhamrizvi-cloud/XSSion?style=for-the-badge)
![Bug Bounty](https://img.shields.io/badge/bug%20bounty-ready-red?style=for-the-badge)
![CI](https://img.shields.io/github/actions/workflow/status/alhamrizvi-cloud/XSSion/ci.yml?style=for-the-badge)

XSSion is a fast, transparent **XSS scanning tool** for bug bounty hunters and penetration testers.
It detects **Reflected, Stored, DOM, and Blind** XSS, confirms real execution with a headless browser,
and ships a **WAF-aware bypass engine** — all while showing every payload tested in real time.

> ⚠️ **For authorized testing only.** Only scan systems you own or have written permission to test.
> See [`DISCLAIMER.md`](DISCLAIMER.md).

## 🧠 Description

**Detection**
- ⚡ **Concurrent** engine (thread pool) + connection pooling — fast
- 🧠 **Probe-first**: finds which params reflect *before* firing the full payload list
- 🎯 **Context-aware** reflection (html / attribute / script / comment)
- 🧬 **Smart payloads**: generates breakouts tailored to the reflection context
- 🩹 **Stored / persistent XSS**: inject on one endpoint, detect on others (`--stored-url`)
- 🌱 **DOM XSS** static analysis (source → sink) with `--dom`
- 🕶️ **Headless execution confirmation** (Playwright) → `[CONFIRMED]` (`--confirm`)
- 🕷️ **Crawler + parameter discovery** (`--crawl --depth N`)
- 🩸 **Blind XSS** via callback URL + optional header injection

**Bypass / evasion**
- 🛡️ **WAF fingerprint** (Cloudflare / Akamai / AWS / Imperva / F5 / Sucuri / ModSec …) + **auto-throttle** on block
- 🔀 **Mutations**: case-swap, `/**/` comment breaks, slash/newline separators
- 🔤 **Charset probe**: detects which encodings the app decodes, only sends viable bypass variants

**Output**
- 🗣️ **Verbose** levels (`-v`, `-vv`) like Dalfox / XSStrike
- 📌 Results to text **and** JSON, ranked by severity (CONFIRMED > STORED > REFLECTED > DOM > BLIND)
- 🐍 Python 3, modular `utils/` package

## 🛠️ Installation

Clone the repository:

```bash
git clone https://github.com/alhamrizvi-cloud/XSSion.git
cd XSSion
````

Install dependencies:

```bash
pip3 install -r requirements.txt
```

## 📦 Make XSSion a Global Command

To run `xssion` from anywhere:

1. Add the shebang at the top if not present:

   ```python
   #!/usr/bin/env python3
   ```
2. Give execute permissions:

   ```bash
   chmod +x xssion.py
   ```
3. Move to a directory in your PATH:

   ```bash
   sudo mv xssion.py /usr/local/bin/xssion
   ```

Now you can run:

```bash
xssion <URL> <xss_all_payloads.txt>
or
xssion <URL> xss_all_payloads.txt
```

## 🚀 Usage

### Basic

```bash
python3 xssion.py -u "https://target.com/search?q=test" -p xss_all_payloads.txt
```

### Full-power scan (crawl + all XSS types + bypass + confirm)

```bash
python3 xssion.py \
  -u "https://target.com/page?id=1&q=test" \
  -p xss_all_payloads.txt \
  --crawl --depth 2 \
  --dom \
  --stored-url "https://target.com/board" \
  --confirm \
  -b https://your.xss.ht \
  --threads 40 -vv \
  --json results.json
```

### Options

| Flag | Description |
|------|-------------|
| `-u, --url` | Target URL with parameters |
| `-p, --payloads` | Payload file |
| **Detection** | |
| `--crawl` / `--depth N` | Crawl same host & discover parameters |
| `--dom` | DOM XSS static analysis (source → sink) |
| `--stored-url URL` | Check URL(s) for persisted payloads (repeatable) |
| `--confirm` | Confirm execution with headless browser (Playwright) |
| `--headless-timeout` | Headless navigation timeout in ms (default 7000) |
| `-b, --blind` | Blind XSS callback URL |
| `--headers` | Also inject blind payload into request headers |
| **Bypass** | |
| `--no-waf` | Disable WAF detection + auto-throttle |
| `--no-mutate` | Disable case/comment/encoding bypass mutations |
| `--no-charset` | Disable charset/encoding reflection probe |
| `--no-smart` | Disable context-tailored payload generation |
| `--no-probe` | Test every payload (skip reflection pre-check) |
| `--max-variants` | Max bypass variants per payload (default 6, 0 = unlimited) |
| `--max-payloads` | Cap total payloads per parameter (0 = unlimited) |
| **Request** | |
| `-H, --header` | Custom header `'Name: Value'` (repeatable) |
| `--cookie` | Cookie value |
| `--method` | `GET` or `POST` |
| `--threads` | Concurrent workers (default 20) |
| `--delay` | Delay between requests (s) |
| **Output** | |
| `-v, -vv` | Verbose / very verbose |
| `-o, --output` | Text output file |
| `--json` | JSON output file |
| `--features` | Show feature list |

> `--confirm` needs Playwright: `pip install playwright && python -m playwright install chromium`.
> If it's missing, XSSion warns and continues (findings just won't be upgraded to `[CONFIRMED]`).

Run `python3 xssion.py --features` for the full feature list.

> **Tip:** each payload is expanded into bypass variants (case/comment/encoding).
> On huge payload files use `--max-variants N` and/or `--max-payloads N` to keep the
> request count bounded — XSSion logs how many were dropped.

## 🧪 Testing

A reproducible suite (unit + end-to-end against a local vulnerable server) lives in `tests/`.
It runs offline — if `requests`/`termcolor` aren't installed it falls back to bundled stubs.

```bash
python3 tests/test_xssion.py
```

Exit code `0` = all passed. See `tests/README.md` for what each test covers.

You can also use the Makefile:

```bash
make test     # run the suite
make lint     # byte-compile all modules (syntax check)
make demo     # start local vuln server, scan it, stop (offline-safe)
make clean    # remove result/artifact files
```

## 📚 Documentation

| Doc | What's in it |
|-----|--------------|
| [`docs/COMMANDS.md`](docs/COMMANDS.md) | Full command cookbook — every runnable command |
| [`CHANGELOG.md`](CHANGELOG.md) | Version history (v1 → v4) |
| [`RELEASE_NOTES.md`](RELEASE_NOTES.md) | v4.0 highlights & upgrade notes |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | How to contribute + project layout |
| [`SECURITY.md`](SECURITY.md) | How to report a vulnerability in XSSion |
| [`DISCLAIMER.md`](DISCLAIMER.md) | Legal / authorized-use notice |


## 📂 Example Payloads File

`xss_payloads.txt`:

```txt
"><svg/onload=alert(1)>
<script>alert(1)</script>
"><img src=x onerror=alert(1)>
```

## 📥 Output

Reflected payloads are saved to:

```
XSSion.txt
```

Example:

```
[XSS] https://target.com/search?q=<script>alert(1)</script> | <script>alert(1)</script>
```

## 📋 Features

* 🧪 Automatic parameter detection
* 🟡 Shows each payload tested
* 🔴 Highlights reflected ones
* 📊 Results logged to file


## 📈 Recommended Bug Bounty Workflow

```
gau / katana
   ↓
paramspider / arjun
   ↓
filter URLs with params
   ↓
XSSion
   ↓
If Reflected = manual verification
```


## ⚠️ Notes

* XSSion finds **reflections**, try manual testing too if the parameter is vulnerable
* Some sites sanitize input or use client-side encoding
* Works best during early recon

## 🧪 Tested With

* Python 3.6+
* Linux & macOS


## 👨‍💻 Author

**Alham Rizvii** — Bug Bounty Hunter & Cybersecurity Enthusiast
Contributors are allowed

## 📜 License

This project is licensed under the **MIT License**.
See the `LICENSE` file for details.


....
