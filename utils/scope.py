"""URL validation and explicit host-scope checks."""

import urllib.parse


_HTTP_SCHEMES = {"http", "https"}


def parse_http_url(value, label="URL"):
    """Parse an absolute HTTP(S) URL or raise a useful ValueError."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty HTTP or HTTPS URL")
    value = value.strip()
    try:
        parsed = urllib.parse.urlsplit(value)
        hostname = parsed.hostname
        # Accessing .port validates malformed and out-of-range port numbers.
        parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid {label}: {exc}") from exc
    if parsed.scheme.lower() not in _HTTP_SCHEMES or not hostname:
        raise ValueError(f"{label} must be an absolute HTTP or HTTPS URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{label} must not include embedded credentials")
    if any(char.isspace() for char in value):
        raise ValueError(f"{label} must not contain whitespace")
    return parsed


def normalize_host(value):
    """Normalize an exact hostname supplied to ``--scope-host``."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("scope host must be a non-empty hostname")
    raw = value.strip()
    if "*" in raw or "/" in raw or "@" in raw or any(c.isspace() for c in raw):
        raise ValueError(f"scope host must be an exact hostname: {value!r}")
    candidate = raw if "://" in raw else "//" + raw
    try:
        parsed = urllib.parse.urlsplit(candidate)
        hostname = parsed.hostname
        parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid scope host {value!r}: {exc}") from exc
    if not hostname or parsed.path or parsed.query or parsed.fragment:
        raise ValueError(f"scope host must contain only a hostname: {value!r}")
    return hostname.rstrip(".").lower()


def _origin(parsed):
    scheme = parsed.scheme.lower()
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return scheme, (parsed.hostname or "").rstrip(".").lower(), port


def is_in_scope(seed_url, candidate_url, extra_hosts=None):
    """True for the seed origin or an exact hostname explicitly allowlisted."""
    try:
        seed = parse_http_url(seed_url, "seed URL")
        candidate = parse_http_url(candidate_url, "candidate URL")
    except ValueError:
        return False
    if _origin(seed) == _origin(candidate):
        return True
    allowed = {normalize_host(host) for host in (extra_hosts or [])}
    return (candidate.hostname or "").rstrip(".").lower() in allowed
