# XSSion - developer convenience targets
# Usage: make <target>

PYTHON ?= python3
PORT   ?= 8099
URL    ?= http://127.0.0.1:$(PORT)/?name=test&safe=test
PAYLOADS ?= tests/payloads.txt

.PHONY: help install install-confirm browser test lint run demo clean

help:
	@echo "XSSion make targets:"
	@echo "  install          Install XSSion and its core dependencies"
	@echo "  install-confirm  Install XSSion plus Playwright for --confirm"
	@echo "  browser          Install the Playwright Chromium browser (for --confirm)"
	@echo "  test      Run the unit + end-to-end test suite"
	@echo "  lint      Byte-compile all modules (syntax check)"
	@echo "  run       Run a scan (override URL=... PAYLOADS=...)"
	@echo "  demo      Start the local vuln server, scan it, then stop (offline-safe)"
	@echo "  clean     Remove result files and __pycache__"

install:
	$(PYTHON) -m pip install -e .

install-confirm:
	$(PYTHON) -m pip install -e '.[confirm]'

browser:
	$(PYTHON) -m playwright install chromium

test:
	$(PYTHON) tests/test_xssion.py

lint:
	$(PYTHON) -m compileall -q xssion.py utils tests
	bash -n setup.sh update.sh

run:
	$(PYTHON) xssion.py -u "$(URL)" -p "$(PAYLOADS)"

# Self-contained demo against the bundled vulnerable server (no external target).
demo:
	@echo "[*] Starting local vulnerable server on :$(PORT)"
	@$(PYTHON) tests/vulnserver.py $(PORT) & echo $$! > .demo_pid; sleep 1; \
	$(PYTHON) xssion.py \
	  -u "http://127.0.0.1:$(PORT)/?name=test&safe=test" \
	  -p $(PAYLOADS) --crawl --dom \
	  --stored-url "http://127.0.0.1:$(PORT)/board" \
	  --max-variants 4 -v --no-banner; \
	kill `cat .demo_pid` 2>/dev/null; rm -f .demo_pid
	@echo "[*] Demo done."

clean:
	rm -f XSSion*_results.txt results.json findings.txt findings.json findings.csv findings.sarif .demo_pid
	find . -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true
