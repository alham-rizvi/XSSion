# Security Policy

## Scope

XSSion is an offensive-security testing tool. This policy covers vulnerabilities in
**XSSion itself** (the scanner code), not vulnerabilities you find in third-party
targets using it.

## Reporting a vulnerability

If you discover a security issue in XSSion (e.g. a code-execution bug triggered by a
malicious server response, an unsafe file write, or a dependency vulnerability):

1. **Do not** open a public issue.
2. Report privately via GitHub Security Advisories
   ("Report a vulnerability" on the repository's **Security** tab), or contact the
   maintainer directly.
3. Include: affected version, reproduction steps, and impact.

We aim to acknowledge reports within **7 days** and to ship a fix or mitigation as
quickly as is practical.

## Supported versions

| Version | Supported |
|---------|-----------|
| 4.x     | ✅ |
| < 4.0   | ❌ (please upgrade) |

## Responsible use

XSSion must only be used against systems you are authorized to test. See
[`DISCLAIMER.md`](DISCLAIMER.md).
