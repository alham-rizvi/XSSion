"""Reporting: colored/verbose printing, severity ordering, text + JSON output.

Kept as printer.py for backwards-compat; also importable as utils.reporter.
"""

import json

from termcolor import colored

SEVERITY = {"CONFIRMED": 0, "STORED": 1, "REFLECTED": 2, "DOM": 3, "BLIND": 4}
_COLOR = {"CONFIRMED": "red", "STORED": "red", "REFLECTED": "red",
          "DOM": "magenta", "BLIND": "blue"}


class Reporter:
    def __init__(self, verbose=0):
        self.verbose = verbose
        self.findings = []

    # ---- verbose-aware log helpers ----
    def info(self, msg):
        print(colored("[*] " + msg, "cyan"))

    def good(self, msg):
        print(colored("[+] " + msg, "green"))

    def warn(self, msg):
        print(colored("[!] " + msg, "yellow"))

    def bad(self, msg):
        print(colored("[-] " + msg, "red"))

    def v(self, level, msg, color=None):
        if self.verbose >= level:
            print(colored(msg, color) if color else msg)

    # ---- findings ----
    def add(self, ftype, param, payload, url, detail=""):
        f = {"type": ftype, "param": param, "payload": payload,
             "url": url, "detail": detail}
        self.findings.append(f)
        color = _COLOR.get(ftype, "red")
        print(colored(f"[{ftype}] ", color) +
              colored(f"param={param} ", "yellow") +
              colored(url, "magenta"))
        if detail:
            print(colored("    " + detail, "yellow"))
        self.v(1, "    payload: " + payload, "white")
        return f

    def counts(self):
        c = {}
        for f in self.findings:
            c[f["type"]] = c.get(f["type"], 0) + 1
        return c

    # ---- output ----
    def sorted_findings(self):
        return sorted(self.findings, key=lambda f: SEVERITY.get(f["type"], 9))

    def write_text(self, path):
        with open(path, "a") as fh:
            for f in self.sorted_findings():
                fh.write(f"[{f['type']}] {f['url']} | param={f['param']} | "
                         f"{f['payload']} | {f['detail']}\n")

    def write_json(self, path):
        with open(path, "w") as fh:
            json.dump(self.sorted_findings(), fh, indent=2)


# ---- legacy module-level helpers (backwards compat) ----
def info(msg):
    print(colored("[*] " + msg, "cyan"))


def good(msg):
    print(colored("[+] " + msg, "green"))


def bad(msg):
    print(colored("[-] " + msg, "red"))


def reflected(payload):
    print(colored("[REFLECTED] ", "red") + payload)
