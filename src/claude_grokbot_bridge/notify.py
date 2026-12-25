"""Hook: POST a signed session event to the bridge's /events (or another receiver you run).

Stdlib only, so it can run straight from Claude Code / Codex hook configs
without the project venv:

  Claude Code (Stop / Notification hooks; JSON on stdin):
      python3 /path/to/hooks/session-notify claude
  Codex (``notify`` in ~/.codex/config.toml; JSON as last argv):
      notify = ["python3", "/path/to/hooks/session-notify", "codex"]

Env:
  GROKBOT_SESSION_WEBHOOK_URL     where to POST. Unset -> do nothing.
  GROKBOT_SESSION_WEBHOOK_SECRET  HMAC-SHA256 key. Unset -> do nothing.
  GROKBOT_SESSION_WEBHOOK_ALLOWED_URLS  independently approved URLs, space separated.
  SESSION_BRIDGE_HOST_LABEL       optional host name override.
  SESSION_BRIDGE_ALLOWED_REPOS and the source-specific session dirs scope hook data.
  Values may also come from ~/.config/claude-grokbot-bridge/hooks.env (must be chmod 600);
  real environment variables win.

Body: {source, host, session, event, summary, pr_url, time}
  event is one of finished | waiting | blocked | pr_opened.
Headers:
  X-Grokbot-Timestamp: unix seconds
  X-Grokbot-Signature: sha256=hex(HMAC(secret, f"{timestamp}.{body}"))

The hook never fails the agent: every error is swallowed and it exits 0.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import stat
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

from .config import config_dir, install_blocklist, CLAUDE_DIRS_ENV, CODEX_DIRS_ENV, REPOS_ENV, SEND_TOKEN_ENV, TOKEN_ENV, WEBHOOK_SECRET_ENV, secret_value
from .exclude import cwd_allowed, is_excluded, normalize_repos, path_excluded
from .redact import redact_excerpt, redact_obj
from .sessions import _records, _text_of, _transcript_key, history_cwds, valid_session_id

URL_ENV = "GROKBOT_SESSION_WEBHOOK_URL"
SECRET_ENV = "GROKBOT_SESSION_WEBHOOK_SECRET"
ALLOWED_URLS_ENV = "GROKBOT_SESSION_WEBHOOK_ALLOWED_URLS"
PR_RE = re.compile(r"https://github\.com/[\w.\-]+/[\w.\-]+/pull/\d+")
SUMMARY_MAX = 600


def sign(secret: str, timestamp: str, body: bytes) -> str:
    mac = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256)
    return "sha256=" + mac.hexdigest()


def url_allowed(url: str, approved: tuple[str, ...] = ()) -> bool:
    """Accept an exact configured URL, with plaintext HTTP restricted to loopback."""
    if url not in approved or path_excluded(url) or any(c.isspace() or c == "\\" for c in url):
        return False
    try:
        u = urllib.parse.urlsplit(url)
        if not u.hostname or u.username is not None or u.fragment or u.port == 0:
            return False
        if u.scheme == "https":
            return True
        if u.scheme == "http":
            return u.hostname == "localhost" or ipaddress.ip_address(u.hostname).is_loopback
    except ValueError:
        pass
    return False


def _hook_transcript(path: Path, roots: tuple[str, ...], repos: tuple[str, ...], cwd: str) -> list[dict] | None:
    resolved = path.resolve(strict=True)
    if (path.suffix != ".jsonl" or resolved.suffix != ".jsonl" or path_excluded(path, resolved)
            or not any(resolved.is_relative_to(root) for root in roots)):
        return None

    # Anchor every component of the resolved path, including the configured directory.
    parts = resolved.parts[1:]
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(resolved.anchor, dir_flags)
    try:
        for component in parts[:-1]:
            child = os.open(component, dir_flags, dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as f:
            before = os.fstat(f.fileno())
            if not stat.S_ISREG(before.st_mode):
                return None
            raw = f.read(before.st_size)
            if len(raw) != before.st_size or _transcript_key(before) != _transcript_key(os.fstat(f.fileno())):
                return None
    finally:
        os.close(directory)

    records = list(_records(raw))
    history = history_cwds(records)
    if not history or not all(cwd_allowed(value, repos) for value in history):
        return None
    if os.path.realpath(cwd) not in {os.path.realpath(value) for value in history}:
        return None
    return records


def _flatten(content) -> str:
    if isinstance(content, str):
        return content
    parts = []
    for c in content if isinstance(content, list) else []:
        if isinstance(c, dict):
            if c.get("type") == "text" and isinstance(c.get("text"), str):
                parts.append(c["text"])
            elif c.get("type") == "tool_result":
                parts.append(_flatten(c.get("content")) if isinstance(c.get("content"), list) else str(c.get("content")))
    return "\n".join(parts)


def _claude_messages(records: list[dict]):
    for record in records:
        role, message = record.get("type"), record.get("message")
        if role in ("user", "assistant") and isinstance(message, dict):
            yield role, message.get("content")


def claude_turn_info(recs: list[dict], direct: str = "", credentials: tuple[str, ...] = ()) -> tuple[str, str | None]:
    """Summarize the latest turn with redaction context from earlier records."""
    texts, roles = [], []
    last_user = 0
    for role, content in _claude_messages(recs):
        if role == "user" and not any(isinstance(block, dict) and block.get("type") == "tool_result"
                                      for block in (content if isinstance(content, list) else [])):
            last_user = len(texts)
        texts.append(_flatten(content))
        roles.append(role)
    if is_excluded(*texts[last_user:]):
        raise PermissionError("excluded turn")
    links = PR_RE.findall("\n".join(texts[last_user:])) or PR_RE.findall(direct)
    if direct.strip() and (not texts or direct != texts[-1]):
        summary = direct
    else:
        summary = next((texts[i] for i in range(len(texts) - 1, last_user - 1, -1)
                        if roles[i] == "assistant" and texts[i].strip()), "")
    return redact_excerpt(texts, summary, credentials), links[-1] if links else None


def build_event(source: str, data: dict, env: dict | None = None) -> dict | None:
    """Map a checked local session to the webhook body. None means it cannot be sent."""
    env = os.environ if env is None else env
    if source not in ("claude", "codex") or not isinstance(data, dict):
        return None
    install_blocklist(env)
    host = env.get("SESSION_BRIDGE_HOST_LABEL") or socket.gethostname()
    cwd, path = data.get("cwd"), data.get("transcript_path")
    session = (data.get("session_id") if source == "claude"
               else data.get("thread-id") or data.get("thread_id") or data.get("session_id"))
    hook = data.get("hook_event_name", "")
    kind = data.get("type", "")
    notice = data.get("message") or ""
    ntype = data.get("notification_type") or ""
    direct = data.get("last-assistant-message") or data.get("last_assistant_message") or ""
    if (not all(isinstance(value, str) for value in (cwd, host, session, hook, kind, notice, ntype, direct))
            or not session or (path is not None and not isinstance(path, str))
            or is_excluded(host, session, hook, kind, notice, ntype, direct)
            or path_excluded(cwd, path, host, session)):
        return None
    repos = normalize_repos(env.get(REPOS_ENV, "").split(os.pathsep))
    if not os.path.isdir(cwd) or not cwd_allowed(cwd, repos):
        return None
    dir_env = CLAUDE_DIRS_ENV if source == "claude" else CODEX_DIRS_ENV
    roots = normalize_repos(env.get(dir_env, "").split(os.pathsep))
    if not roots:
        return None
    try:
        if path is None:
            if not valid_session_id(f"{source}:{session}"):
                return None
            matches = {
                entry for root in map(Path, roots) if not path_excluded(root)
                for entry in root.rglob(f"*{session}.jsonl") if not path_excluded(entry)
            }
            if len(matches) != 1:
                return None
            transcript, = matches
        else:
            transcript = Path(path)
            if not transcript.is_absolute():
                return None
        records = _hook_transcript(transcript, roots, repos, cwd)
        if records is None:
            return None
        values = {env.get(SECRET_ENV, ""), env.get(WEBHOOK_SECRET_ENV, ""),
                  secret_value(env, TOKEN_ENV), secret_value(env, SEND_TOKEN_ENV)}
        credentials = tuple(sorted(values - {""}, key=len, reverse=True))
    except (OSError, RuntimeError, ValueError):
        return None

    pr_url = None
    if source == "claude" and hook == "Notification":
        summary = redact_excerpt([_flatten(content) for _, content in _claude_messages(records)], notice, credentials)
        event = "blocked" if ("permission" in notice.lower() or "permission" in ntype) else "waiting"
    elif source == "claude":
        try:
            summary, pr_url = claude_turn_info(records, direct, credentials)
        except PermissionError:
            return None
        event = "pr_opened" if pr_url else "finished"
    else:
        texts = [_text_of(payload.get("content"), False) for record in records
                 if isinstance(payload := record.get("payload"), dict) and payload.get("type") == "message"
                 and payload.get("role") in ("user", "assistant")]
        summary = redact_excerpt(texts, direct, credentials)
        links = PR_RE.findall(direct)
        pr_url = links[-1] if links else None
        if kind == "agent-turn-complete":
            event = "pr_opened" if pr_url else "finished"
        elif "approval" in kind or "permission" in kind:
            event = "blocked"
        else:
            event = "waiting"
    if is_excluded(summary, pr_url) or path_excluded(pr_url):
        return None
    outbound = redact_obj({
        "source": source, "host": host, "session": session, "event": event, "summary": summary.strip(),
        "pr_url": pr_url, "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }, credentials)
    if len(outbound["summary"]) > SUMMARY_MAX:
        outbound["summary"] = outbound["summary"][:SUMMARY_MAX] + "…"
    return outbound


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def post(url: str, secret: str, event: dict, timeout: float = 5.0, *, approved: tuple[str, ...] | None = None) -> int:
    if approved is None:
        approved = tuple(os.environ.get(ALLOWED_URLS_ENV, "").split())
    if not url_allowed(url, approved):
        raise ValueError("webhook URL is outside the configured allowlist")
    body = json.dumps(event, separators=(",", ":")).encode()
    ts = str(int(time.time()))
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json",
        "User-Agent": "claude-grokbot-bridge",
        "X-Grokbot-Timestamp": ts,
        "X-Grokbot-Signature": sign(secret, ts, body),
    })
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    with opener.open(req, timeout=timeout) as resp:
        return resp.status


def run(argv: list[str], stdin_text: str | None = None, env: dict | None = None) -> int:
    env = os.environ if env is None else env
    url, secret = env.get(URL_ENV, ""), env.get(SECRET_ENV, "")
    if not url or not secret:
        return 0  # not configured: do nothing
    approved = tuple(env.get(ALLOWED_URLS_ENV, "").split())
    if not url_allowed(url, approved):
        print("session-notify: webhook URL is outside the configured allowlist", file=sys.stderr)
        return 0
    source = argv[0] if argv else ""
    try:
        if source == "codex":
            raw = argv[-1] if len(argv) > 1 else "{}"
        else:
            raw = stdin_text if stdin_text is not None else sys.stdin.read()
        data = json.loads(raw or "{}")
        event = build_event(source, data, env)
        if event:
            post(url, secret, event, approved=approved)
    except Exception as e:  # never break the agent
        print(f"session-notify: {type(e).__name__}", file=sys.stderr)
    return 0


def load_env_file(path: str) -> dict[str, str]:
    """Optional KEY=VALUE file so the secret need not live in settings.json or shell rc.

    Ignored unless owned by the current user and not group/world readable.
    """
    out: dict[str, str] = {}
    try:
        st = os.stat(path)
        if st.st_uid != os.getuid() or st.st_mode & 0o077:
            return out
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                out[k.strip().removeprefix("export ").strip()] = v.strip().strip("'\"")
    except OSError:
        pass
    return out


def main(argv: list[str] | None = None) -> int:
    env = {**load_env_file(str(config_dir() / "hooks.env")), **{k: v for k, v in os.environ.items() if v}}
    return run(sys.argv[1:] if argv is None else argv, env=env)


if __name__ == "__main__":
    raise SystemExit(main())
