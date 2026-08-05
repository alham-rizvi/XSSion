"""Minimal termcolor stub for offline test runs (no-op coloring)."""


def colored(text, *args, **kwargs):
    return str(text)
