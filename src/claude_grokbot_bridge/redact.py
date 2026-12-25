"""Strip secrets, keys and tokens from any text returned to a caller.

Applied to every transcript string before it leaves the process. Patterns are
deliberately broad: a false positive costs a little readability, a false
negative leaks a credential.
"""

from __future__ import annotations

import json
import re
from bisect import bisect_right
from itertools import chain

REDACTED = "[REDACTED]"
_OP_REF = re.compile(r"(op://[^\s`'\",;<>]+)", re.I)
_ENV_REF = re.compile(r"\$(?:[a-z_]\w*|\{[a-z_]\w*\})", re.I | re.ASCII)
_WRAP = re.compile(r"[ \t]*(?:\\[ \t]*)?\r?\n[ \t]*")


def _pem_marker(direction: str) -> str:
    # Keep word separators while allowing a record break inside any marker word.
    wrap = rf"(?:{_WRAP.pattern})?"
    prefix, private, key = (wrap.join(word) for word in (f"-----{direction}", "PRIVATE", "KEY-----"))
    return rf"{prefix}\s+(?:[A-Z0-9]+\s+)*{private}\s+{key}"


_PRIVATE_KEY = re.compile(rf"{_pem_marker('BEGIN')}.*?(?:{_pem_marker('END')}|\Z)", re.S)
_SECRET_FIELD = r"""
    (?:key|[A-Z0-9_\-\.]*(?:secret|token|passw(?:or)?d|passwd|api[_\-]?key|apikey|access[_\-]?key|
    private[_\-]?key|client[_\-]?secret|auth|credential|session[_\-]?key|signing[_\-]?key|hmac)
    [A-Z0-9_\-\.]*)
"""
_ASSIGNMENT_PREFIX = rf"""\b{_SECRET_FIELD}["']?[ \t]*[:=][ \t]*"""
_QUOTED_ASSIGNMENT = re.compile(
    rf"""({_ASSIGNMENT_PREFIX})("(?:\\[\s\S]|[^"\\])*(?:"|\\?\Z)|'(?:\\[\s\S]|[^'\\])*(?:'|\\?\Z))""",
    re.I | re.X,
)
_DOTENV_ASSIGNMENT = re.compile(
    rf"""(^[ \t]*(?:export[ \t]+)?{_SECRET_FIELD}[ \t]*=[ \t]*)
         ((?![\s"'])(?:[^\\\r\n]|\\(?:[ \t]*\r?\n|[^\r\n]|\Z))+)""",
    re.I | re.X | re.M,
)
_ASSIGNMENT_LINE = re.compile(rf"(?:export[ \t]+)?{_ASSIGNMENT_PREFIX}", re.I | re.X)

# (name, pattern). Order matters: specific shapes before generic ones.
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("anthropic", re.compile(r"sk-ant-[A-Za-z0-9_\-]{10,}")),
    ("openai", re.compile(r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}")),
    ("xai", re.compile(r"xai-[A-Za-z0-9]{20,}")),
    ("github", re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})")),
    ("gitlab", re.compile(r"glpat-[A-Za-z0-9_\-]{20,}")),
    ("cloudflare_service", re.compile(r"\bcfast_[A-Za-z0-9]{48}\b")),
    ("slack", re.compile(r"xox[abposr]-[A-Za-z0-9\-]{10,}")),
    ("slack_webhook", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("stripe", re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("twilio", re.compile(r"\b(?:SK|AC)[0-9a-f]{32}\b")),
    ("sendgrid", re.compile(r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b")),
    ("telegram_bot", re.compile(r"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("tailscale", re.compile(r"tskey-[a-z]+-[A-Za-z0-9\-]{10,}")),
    ("npm", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("bearer", re.compile(r"(?i)(\bbearer[ \t]+)[A-Za-z0-9_\-\.=+/]+")),
    ("basic_auth", re.compile(r"(?i)(\bbasic[ \t]+)[A-Za-z0-9+/=]{12,}")),
    ("url_credentials", re.compile(r"([a-z][a-z0-9+\-.]*://[^\s:/@]+:)[^\s@/]+(@)")),
    # Prose: "the password is hunter2", "api key was abc123", "token: xyz".
    ("prose", re.compile(
        r"""(?ix)
        (\b(?:pass(?:word|phrase|wd|code)?|pwd|passcode|pin|secret|token|api[\s_\-]?key|access[\s_\-]?key|
            private[\s_\-]?key|credentials?)
           \s+(?:is|was|=|:|is\s+now|would\s+be)\s+["'`]?)
        ([^\s"'`,;]{4,})
        """)),
    # KEY=value / "key": "value" style assignments whose name looks secret.
    ("assignment", re.compile(
        rf"""({_ASSIGNMENT_PREFIX})(\[REDACTED\]|\$\{{[a-z_]\w*\}}|[^\s"'`,;}}{{)\]]+)""",
        re.I | re.X)),
    # Generic high-entropy blobs: long hex (>= 32) and long base64/base64url (>= 40).
    # This also hides full 40-char git SHAs; short SHAs are kept.
    ("long_hex", re.compile(r"(?<![A-Za-z0-9])[0-9a-fA-F]{32,}(?![A-Za-z0-9])")),
    ("long_b64", re.compile(r"(?<![A-Za-z0-9+/_\-])[A-Za-z0-9+/_\-]{40,}={0,2}(?![A-Za-z0-9+/_\-=])")),
]

_PROSE_SKIP = {
    "required", "missing", "invalid", "valid", "expired", "correct", "wrong", "empty", "unset", "stored",
    "being", "still", "also", "already", "needed", "optional", "present", "absent", "revoked", "rotated",
    "redacted", "there", "here", "fine", "good", "set", "not", "the", "now", "none", "null", "true", "false",
    "that", "this", "what", "safe", "used", "only", "from", "available", "configured", "working", "ignored",
}


REDACTION_FAILED = "[REDACTED: redaction failed]"
_STRUCTURED_FIELD = re.compile(
    r"password|passwd|passphrase|passcode|secret|token|credential|apikey|accesskey|"
    r"privatekey|signingkey|sessionkey|authorization|hmac|cookie|^(?:key|auth|pwd|pin)$"
)
_JSON_FIELD = re.compile(r'("(?:\\[^\r\n]|[^"\\])*")[ \t\r\n]*:[ \t\r\n]*')


def _sensitive_field(key: str) -> bool:
    return bool(_STRUCTURED_FIELD.search(re.sub(r"[^a-z0-9]", "", key.lower())))


def _redact_json_fields(text: str, keep_lines: bool) -> str:
    """Mask sensitive JSON values in transcript text, including objects and arrays."""
    if '"' not in text:
        return text
    decoder = json.JSONDecoder()
    parts = []
    end = 0
    for field in _JSON_FIELD.finditer(text):
        if field.start() < end:
            continue
        try:
            key = decoder.decode(field[1])
        except ValueError:
            continue
        if not _sensitive_field(key):
            continue
        try:
            value, stop = decoder.raw_decode(text, field.end())
        except ValueError:
            if text[field.end():field.end() + 1] not in ('"', "[", "{"):
                continue
            value, stop = None, len(text)
        if isinstance(value, str) and (_ENV_REF.fullmatch(value) or _OP_REF.fullmatch(value)):
            continue
        parts.extend((text[end:field.end()], json.dumps(REDACTED)))
        if keep_lines:
            parts.append("\n" * text[field.end():stop].count("\n"))
        end = stop
    parts.append(text[end:])
    return "".join(parts)


def redact(text: str, credentials: tuple[str, ...] = (), *, _keep_lines: bool = False) -> str:
    """Return ``text`` with every recognised secret replaced by ``[REDACTED]``.

    Fails closed: if anything goes wrong (or ``text`` is not a string), the
    whole value is replaced rather than returned unredacted.
    """
    if text is None or text == "":
        return text
    try:
        if not isinstance(text, str):
            raise TypeError("not a string")
        def sub(pattern, replacement, text):
            def replace(match):
                result = replacement(match)
                if _keep_lines:
                    result += "\n" * (match[0].count("\n") - result.count("\n"))
                return result
            return pattern.sub(replace, text)

        text = sub(_PRIVATE_KEY, lambda _: REDACTED, text)
        for value in filter(None, credentials):
            text = sub(re.compile(re.escape(value)), lambda _: REDACTED, text)
        text = _redact_json_fields(text, _keep_lines)
        text = sub(_QUOTED_ASSIGNMENT, _redact_assignment, text)
        # Match wrapped tokens before an unquoted assignment can consume the first fragment.
        parts = _OP_REF.split(text)
        for index in range(0, len(parts), 2):
            parts[index] = _redact_wrapped(parts[index], credentials, _keep_lines)
        text = "".join(parts)
        text = sub(_DOTENV_ASSIGNMENT, _redact_assignment, text)
        parts = _OP_REF.split(text)
        for index in range(0, len(parts), 2):
            parts[index] = _redact_patterns(parts[index], sub)
        return "".join(parts)
    except Exception:  # noqa: BLE001 - never return unredacted text
        return REDACTION_FAILED


def _redact_wrapped(text: str, credentials: tuple[str, ...], keep_lines: bool) -> str:
    """Find recognizable tokens with line wrapping removed, then mask their original spans."""
    pieces, boundaries, offsets = [], [], [0]
    assignment_starts = [0]
    start = length = 0
    for wrap in _WRAP.finditer(text):
        pieces.append(text[start:wrap.start()])
        length += wrap.start() - start
        boundaries.append(length)
        offsets.append(wrap.end() - length)
        if _ASSIGNMENT_LINE.match(text, wrap.end()):
            assignment_starts.append(length)
        start = wrap.end()
    if not boundaries:
        return text
    pieces.append(text[start:])
    compact = "".join(pieces)
    # Provider patterns must stop before a new assignment. Exact credentials can contain assignment syntax.
    sections = list(zip(assignment_starts, [*assignment_starts[1:], len(compact)]))
    patterns = []
    for name, pat in _PATTERNS:
        if name == "url_credentials":
            break
        patterns.append(re.compile(pat.pattern.removeprefix(r"\b").removesuffix(r"\b"), pat.flags))
    scans = chain(
        ((pattern, left, right) for pattern in patterns for left, right in sections),
        ((re.compile(re.escape(value)), 0, len(compact)) for value in credentials if value and "\n" not in value),
    )
    spans = []
    for pattern, left, right in scans:
        for match in pattern.finditer(compact, left, right):
            first = bisect_right(boundaries, match.start())
            last = bisect_right(boundaries, match.end() - 1)
            if first != last:
                spans.append((match.start() + offsets[first], match.end() + offsets[last]))
    parts = []
    end = 0
    for left, right in sorted(spans):
        if right <= end:
            continue
        if left >= end:
            parts.extend((text[end:left], REDACTED))
        if keep_lines:
            parts.append("\n" * text[max(end, left):right].count("\n"))
        end = right
    parts.append(text[end:])
    return "".join(parts)


def redact_chunks(chunks: list[str], credentials: tuple[str, ...] = ()) -> list[str]:
    """Carry the entire redaction context before splitting back at message boundaries."""
    if not chunks:
        return []
    lines = iter(redact("\n".join(chunks), credentials, _keep_lines=True).split("\n"))
    result = ["\n".join(next(lines, REDACTED) for _ in range(chunk.count("\n") + 1)) for chunk in chunks]
    if next(lines, None) is not None:
        return [REDACTED] * len(chunks)
    return [REDACTED if raw.strip() and not safe.strip() else safe for raw, safe in zip(chunks, result)]


def redact_excerpt(chunks: list[str], excerpt: str, credentials: tuple[str, ...] = ()) -> str:
    """Build a matched excerpt from the buffered, redacted transcript."""
    trimmed = excerpt.strip()
    if not trimmed:
        return excerpt
    matching = [index for index, chunk in enumerate(chunks) if trimmed in chunk]
    if not matching:
        return "[summary unavailable]"
    safe = redact_chunks(chunks, credentials)
    # Prefer a redacted occurrence when the same excerpt appears in multiple messages.
    for index in reversed(matching):
        if safe[index] == chunks[index]:
            continue
        if chunks[index].strip() == trimmed:
            return safe[index] if chunks[index] == excerpt else safe[index].strip()
        # Replacement changes offsets, so truncate the redacted message from its start.
        return safe[index].strip()[:len(trimmed)]

    message = safe[matching[-1]]
    start = message.find(excerpt)
    if start < 0:
        excerpt = trimmed
        start = message.index(excerpt)
    return message[start:start + len(excerpt)]


def _redact_patterns(out: str, sub) -> str:
    for name, pat in _PATTERNS:
        if name in ("bearer", "basic_auth"):
            out = sub(pat, lambda m: m.group(1) + REDACTED, out)
        elif name == "url_credentials":
            out = sub(pat, lambda m: m.group(1) + REDACTED + m.group(2), out)
        elif name == "assignment":
            out = sub(pat, _redact_assignment, out)
        elif name == "prose":
            out = sub(pat, _redact_prose, out)
        elif name == "long_b64":
            out = sub(pat, _redact_b64, out)
        else:
            out = sub(pat, lambda _: REDACTED, out)
    return out


def redact_truncate(text: str | None, limit: int, marker: str = " …[truncated]",
                    *, credentials: tuple[str, ...] = ()) -> str | None:
    """Redact the full text first, then cut it, so a secret split by the cut can't survive."""
    out = redact(text, credentials) if credentials else redact(text)
    if out and len(out) > limit:
        out = out[:limit] + marker
    return out


def _redact_prose(m: re.Match[str]) -> str:
    value = m.group(2)
    if value.startswith("[REDACTED") or value.startswith("$") or value.lower().strip(".!?") in _PROSE_SKIP:
        return m.group(0)
    return m.group(1) + REDACTED


def _redact_b64(m: re.Match[str]) -> str:
    """Only blobs that look random: mixed case + digits, few path separators."""
    s = m.group(0)
    if (any(c.isdigit() for c in s) and any(c.isupper() for c in s) and any(c.islower() for c in s)
            and s.count("/") <= len(s) // 16 and max(map(len, re.split(r"[/_\-]", s))) >= 16):
        return REDACTED
    return s


def _redact_assignment(m: re.Match[str]) -> str:
    value = m.group(2).rstrip(" \t")
    quote = value[0] if value.startswith(("'", '"')) else ""
    if quote:
        value = value[1:-1] if value.endswith(quote) and len(value) > 1 else value[1:]
    if (value == REDACTED or _ENV_REF.fullmatch(value) or _OP_REF.fullmatch(value)
            or value.lower() in {"true", "false", "none", "null", "undefined", "required"}):
        return m.group(0)
    return m.group(1) + quote + REDACTED + quote


def redact_obj(obj, credentials: tuple[str, ...] = ()):
    """Recursively redact every string inside a JSON-like structure."""
    if isinstance(obj, str):
        return redact(obj, credentials)
    if isinstance(obj, list):
        return [redact_obj(x, credentials) for x in obj]
    if isinstance(obj, dict):
        result = {}
        for key, value in obj.items():
            safe_key = redact(key, credentials) if isinstance(key, str) else key
            if safe_key != key:
                safe_key = REDACTED
                index = 2
                while safe_key in obj or safe_key in result:
                    safe_key = f"{REDACTED} {index}"
                    index += 1
            sensitive = isinstance(key, str) and _sensitive_field(key)
            result[safe_key] = REDACTED if sensitive else redact_obj(value, credentials)
        return result
    return obj
