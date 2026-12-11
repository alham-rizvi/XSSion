"""Reporting: colored/verbose printing, severity ordering, and report exports.

Kept as printer.py for backwards-compatibility; also importable as utils.reporter.
"""

import csv
import json

from termcolor import colored

SEVERITY = {"CONFIRMED": 0, "STORED": 1, "REFLECTED": 2, "DOM": 3, "BLIND": 4}
_COLOR = {"CONFIRMED": "red", "STORED": "red", "REFLECTED": "red",
          "DOM": "magenta", "BLIND": "blue"}

_SARIF_RULES = {
    "CONFIRMED": {
        "level": "error", "name": "Confirmed cross-site scripting",
        "description": "A browser execution signal was observed while checking the finding.",
        "security_severity": "9.8",
    },
    "STORED": {
        "level": "error", "name": "Potential stored cross-site scripting",
        "description": "A unique test marker persisted and was observed on a follow-up page.",
        "security_severity": "8.0",
    },
    "REFLECTED": {
        "level": "warning", "name": "Unescaped reflected input",
        "description": "Test input was reflected without HTML escaping; manual review is required.",
        "security_severity": "6.1",
    },
    "DOM": {
        "level": "warning", "name": "Potential DOM-based cross-site scripting",
        "description": "Static analysis found a possible client-side source-to-sink pattern.",
        "security_severity": "5.3",
    },
    "BLIND": {
        "level": "note", "name": "Blind XSS test marker sent",
        "description": "A callback test marker was sent; verify any callback out of band.",
        "security_severity": "4.0",
    },
}


def _csv_safe(value):
    """Neutralize spreadsheet formula prefixes in fields written to CSV."""
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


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
        finding = {"type": ftype, "param": param, "payload": payload,
                   "url": url, "detail": detail}
        self.findings.append(finding)
        color = _COLOR.get(ftype, "red")
        print(colored(f"[{ftype}] ", color) +
              colored(f"param={param} ", "yellow") +
              colored(url, "magenta"))
        if detail:
            print(colored("    " + detail, "yellow"))
        self.v(1, "    payload: " + payload, "white")
        return finding

    def counts(self):
        counts = {}
        for finding in self.findings:
            counts[finding["type"]] = counts.get(finding["type"], 0) + 1
        return counts

    # ---- output ----
    def sorted_findings(self):
        return sorted(self.findings, key=lambda finding: SEVERITY.get(finding["type"], 9))

    def write_text(self, path):
        """Write a fresh text report, replacing any earlier scan's contents."""
        with open(path, "w", encoding="utf-8") as fh:
            for finding in self.sorted_findings():
                fh.write(f"[{finding['type']}] {finding['url']} | "
                         f"param={finding['param']} | {finding['payload']} | "
                         f"{finding['detail']}\n")

    def write_json(self, path):
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.sorted_findings(), fh, indent=2, ensure_ascii=False)
            fh.write("\n")

    def write_csv(self, path):
        """Write spreadsheet-safe findings with a stable, documented header."""
        fields = ("type", "param", "payload", "url", "detail")
        with open(path, "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            for finding in self.sorted_findings():
                writer.writerow({key: _csv_safe(finding.get(key, "")) for key in fields})

    def write_sarif(self, path, version="unknown"):
        """Write a SARIF 2.1.0 file suitable for code-scanning integrations."""
        rules_by_type = {}
        results = []
        for finding in self.sorted_findings():
            ftype = finding.get("type", "UNKNOWN")
            spec = _SARIF_RULES.get(ftype, {
                "level": "warning", "name": f"XSSion finding: {ftype}",
                "description": "A finding was produced by XSSion.",
                "security_severity": "5.0",
            })
            rule_id = "XSSION-" + str(ftype).upper()
            rules_by_type.setdefault(rule_id, {
                "id": rule_id,
                "name": spec["name"],
                "shortDescription": {"text": spec["name"]},
                "fullDescription": {"text": spec["description"]},
                "defaultConfiguration": {"level": spec["level"]},
                "properties": {
                    "tags": ["security", "cross-site-scripting"],
                    "security-severity": spec["security_severity"],
                },
            })
            url = str(finding.get("url", ""))
            param = str(finding.get("param", "-"))
            results.append({
                "ruleId": rule_id,
                "level": spec["level"],
                "message": {"text": f"{spec['name']} for parameter {param}."},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": url},
                    },
                }],
                "properties": {
                    "type": ftype,
                    "parameter": finding.get("param", ""),
                    "payload": finding.get("payload", ""),
                    "detail": finding.get("detail", ""),
                },
            })

        report = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {
                    "name": "XSSion",
                    "semanticVersion": str(version),
                    "informationUri": "https://github.com/alham-rizvi/XSSion",
                    "rules": list(rules_by_type.values()),
                }},
                "results": results,
            }],
        }
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, ensure_ascii=False)
            fh.write("\n")


# ---- legacy module-level helpers (backwards compatibility) ----
def info(msg):
    print(colored("[*] " + msg, "cyan"))


def good(msg):
    print(colored("[+] " + msg, "green"))


def bad(msg):
    print(colored("[-] " + msg, "red"))


def reflected(payload):
    print(colored("[REFLECTED] ", "red") + payload)
