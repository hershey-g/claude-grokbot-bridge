"""Make strong keys, and refuse missing, short, repeated or placeholder ones."""

from __future__ import annotations

import re
import secrets

MIN_KEY_LEN = 32
MIN_DISTINCT = 10
_PLACEHOLDER = re.compile(
    r"change.?me|replace|example|placeholder|your.?(?:key|token|secret)|xxxx|dummy|sample|"
    r"password|insert|todo|default|fake|test.?(?:key|token|secret)|(?:token|secret|key).?here", re.I)


class KeyProblem(ValueError):
    """The message says what is wrong and never repeats the key."""


def new_key() -> str:
    while True:
        key = secrets.token_hex(32)
        if weakness(key) is None:
            return key


def weakness(value: str, min_len: int = MIN_KEY_LEN) -> str | None:
    """Why ``value`` is not acceptable as a key, or None."""
    if not value or not value.strip():
        return "is missing"
    if _PLACEHOLDER.search(value):
        return "looks like a placeholder, not a real key"
    if len(value) < min_len:
        return f"is too short (use at least {min_len} random characters)"
    if len(set(value)) < MIN_DISTINCT or value in (value + value)[1:-1]:
        return "is too simple (repeated characters)"
    steps = sum(abs(ord(b) - ord(a)) <= 1 for a, b in zip(value, value[1:]))
    if steps * 2 > len(value):
        return "is too simple (a sequence)"
    return None


def require_strong(name: str, value: str, min_len: int = MIN_KEY_LEN) -> str:
    if problem := weakness(value, min_len):
        command = "./setup.sh --yes" + (" --rotate-keys" if value.strip() else "")
        raise KeyProblem(f"{name} {problem}. To make a strong one, run {command}")
    return value
