"""Discover Claude Code and Codex sessions on disk, derive status, read transcripts."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable

from .exclude import blocklist, cwd_allowed, in_repo, is_excluded, path_excluded, session_excluded
from .redact import REDACTED, redact, redact_chunks, redact_excerpt, redact_obj, redact_truncate
from .tmux import Pane

RUNNING, WAITING, DONE = "running", "waiting_on_input", "done"
PUBLIC_STATUS = {RUNNING: "running", WAITING: "idle", DONE: "finished"}

# A turn still in flight that has written within this window is "running".
RUNNING_WINDOW_S = 180
# Without a tmux pane to prove the process is alive, a finished turn this
# recent is treated as waiting on input rather than done.
LIVE_GUESS_WINDOW_S = 3600
HEAD_LINES = 60
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9\-]{7,99}$")
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
TAIL_BYTES = 256 * 1024


@dataclass
class Session:
    id: str  # "<source>:<uuid>"
    source: str  # claude | codex
    path: str
    cwd: str | None
    title: str | None
    updated: float
    status: str = DONE
    turn_open: bool = False
    last_message: str | None = None
    tmux_target: str | None = None
    pane_match: str | None = None  # exact | heuristic | ambiguous
    created: float | None = None
    extra: dict = field(default_factory=dict)

    def public(self, *, host: str = "", login: str = "", repos: tuple[str, ...] = (),
               credentials: tuple[str, ...] = ()) -> dict:
        d = asdict(self)
        d.pop("path")
        d.pop("extra")
        d.pop("created")
        d["updated"] = utc_time(self.updated)
        d["cwd"] = redact(self.cwd, credentials)
        d["tmux_target"] = redact(self.tmux_target, credentials)
        d["title"], d["last_message"] = _redacted_metadata(self, credentials)
        for k in ("title", "last_message"):
            if d[k]:
                d[k] = redact_truncate(d[k], 300, "…", credentials=credentials)
        repo = next((repo for repo in repos if in_repo(self.cwd, (repo,))), None)
        d.update(
            host=host, login=login, tool=self.source, name=d["title"] or self.id,
            started_at=utc_time(self.created if self.created is not None else self.updated),
            last_activity=d["updated"], repo=redact(repo, credentials),
            status=PUBLIC_STATUS[self.status], legacy_status=self.status,
        )
        return d


def utc_time(value: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(value))


def valid_session_id(value: str) -> bool:
    source, sep, raw = value.partition(":")
    return bool(sep and source in ("claude", "codex") and _ID_RE.fullmatch(raw)
                and not path_excluded(value))


# ---------------------------------------------------------------- file utils

def _head(path: Path, n: int = HEAD_LINES) -> list[dict]:
    out = []
    try:
        with open(path, "rb") as f:
            for i, line in enumerate(f):
                if i >= n:
                    break
                try:
                    record = json.loads(line)
                    if isinstance(record, dict):
                        out.append(record)
                except ValueError:
                    pass
    except OSError:
        pass
    return out


MAX_TAIL_BYTES = 16 * 1024 * 1024


def _is_message(r: dict) -> bool:
    if r.get("type") in ("user", "assistant") and isinstance(r.get("message"), dict):
        return True
    p = _payload(r)
    return r.get("type") == "response_item" and p.get("type") == "message" and p.get("role") in ("user", "assistant")


def _tail(path: Path, nbytes: int = TAIL_BYTES) -> list[dict]:
    """Records from the end of the file.

    Claude can append very large records (attachments, request blobs) after the
    last message, so the window doubles until it reaches a user/assistant message
    or MAX_TAIL_BYTES.
    """
    out: list[dict] = []
    while True:
        try:
            with open(path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - nbytes))
                data = f.read()
        except OSError:
            return []
        lines = data.split(b"\n")
        if size > nbytes:
            lines = lines[1:]  # first line is probably partial
        out = []
        for line in lines:
            if line.strip():
                try:
                    record = json.loads(line)
                    if isinstance(record, dict):
                        out.append(record)
                except ValueError:
                    pass
        if size <= nbytes or nbytes >= MAX_TAIL_BYTES or any(_is_message(r) for r in out):
            return out
        nbytes *= 4


_REMINDER_RE = re.compile(r"<system-reminder>.*?(?:</system-reminder>|\Z)", re.S)


def _strip_reminders(text: str) -> str:
    """Drop injected <system-reminder> blocks (global context, not session content)."""
    return _REMINDER_RE.sub("", text) if "<system-reminder>" in text else text


def _session_text(records: list[dict], cwd: str | None) -> str:
    """Session-specific text for the blocklist check.

    Includes real user prompts, assistant text, and instruction files (CLAUDE.md)
    that live inside the session's own cwd. Skips global context that every
    session carries (user memory, skill listings, raw API request blobs), which
    would otherwise exclude nearly everything.
    """
    parts: list[str] = []
    for r in records:
        t = r.get("type")
        if t in ("user", "assistant") and isinstance(r.get("message"), dict):
            parts.append(_text_of(r["message"].get("content"), False))
        elif (t == "attachment" and cwd and isinstance(attachment := r.get("attachment"), dict)
              and attachment.get("type") == "instructions"):
            root = os.path.realpath(cwd) + os.sep
            files = attachment.get("files")
            for f in files if isinstance(files, list) else []:
                fp = f.get("path") if isinstance(f, dict) else None
                if isinstance(fp, str) and fp and os.path.realpath(fp).startswith(root):
                    parts.append(fp)
                    parts.append(str(f.get("content") or ""))
        elif t == "response_item":
            p = _payload(r)
            if p.get("type") == "message" and p.get("role") in ("user", "assistant"):
                txt = _text_of(p.get("content"), False)
                if not txt.lstrip().startswith(("<", "# AGENTS.md")):
                    parts.append(txt)
        elif t == "event_msg":
            p = _payload(r)
            if p.get("last_agent_message"):
                parts.append(str(p["last_agent_message"]))
    return "\n".join(parts)


def _first_ts(records: list[dict]) -> float | None:
    for r in records:
        ts = r.get("timestamp") or _payload(r).get("timestamp")
        if isinstance(ts, str):
            try:
                return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
            except ValueError:
                continue
    return None


def _all(path: Path) -> Iterable[dict]:
    with open(path, "rb") as f:
        for line in f:
            try:
                record = json.loads(line)
                if isinstance(record, dict):
                    yield record
            except ValueError:
                continue


_BAD_CWD = "\0"  # stands for a cwd field that is present but not a string: never allowed


@dataclass(frozen=True)
class _History:
    cwds: tuple[str, ...] = ()
    ai_title: str | None = None
    custom_title: str | None = None


_HISTORY_CACHE: dict[tuple, tuple] = {}  # (path, blocklist) -> (stat key, digest, prefix digest, offset, history)
_HISTORY_CACHE_MAX = 8192


def _payload(record: dict) -> dict:
    value = record.get("payload")
    return value if isinstance(value, dict) else {}


def _record_names(record: dict) -> list[str]:
    fields = {
        "ai-title": ("aiTitle",), "custom-title": ("customTitle",), "summary": ("summary",),
        "session_meta": ("name", "title", "thread_name"),
        "thread_name_updated": ("thread_name", "name"),
    }
    kind = record.get("type")
    if kind == "event_msg":
        kind = _payload(record).get("type")
    if not isinstance(kind, str):
        return []
    return [value for key in fields.get(kind, ()) for value in (record.get(key), _payload(record).get(key))
            if isinstance(value, str) and value]


def _record_cwds(r) -> list[str]:
    """cwd fields of one record: Claude's top-level ``cwd``, Codex's ``payload.cwd``
    (session_meta, turn_context)."""
    out = []
    if not isinstance(r, dict):
        return out
    p = r.get("payload")
    for fields in (r, p):
        if isinstance(fields, dict) and "cwd" in fields:
            c = fields["cwd"]
            out.append(c if isinstance(c, str) and c else _BAD_CWD)
    return out


def _transcript_key(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _records(data: bytes) -> Iterable[dict]:
    for line in data.split(b"\n"):
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict):
            yield record


def history_cwds(records: Iterable[dict], previous: tuple[str, ...] = ()) -> tuple[str, ...]:
    """Collect every recorded cwd and reject excluded session content across the history."""
    return _scan_history(records, _History(previous)).cwds


def _scan_history(records: Iterable[dict], previous: _History) -> _History:
    seen = dict.fromkeys(previous.cwds)
    ai_title, custom_title = previous.ai_title, previous.custom_title
    for record in records:
        seen.update(dict.fromkeys(_record_cwds(record)))
        if _BAD_CWD in seen or path_excluded(*_record_names(record)):
            return _History((_BAD_CWD,))
        roots = seen if record.get("type") == "attachment" else (None,)
        if any(is_excluded(_session_text([record], cwd)) for cwd in roots):
            return _History((_BAD_CWD,))
        if record.get("type") == "ai-title" and isinstance(value := record.get("aiTitle"), str) and value:
            ai_title = value
        elif record.get("type") == "custom-title" and isinstance(value := record.get("customTitle"), str) and value:
            custom_title = value
    return _History(tuple(seen), ai_title, custom_title)


def _transcript_history(path: Path) -> _History | None:
    """Hash the snapshot on each lookup. On a verified append, decode only the new records."""
    key = (str(path), blocklist())
    try:
        with open(path, "rb") as f:
            before = _transcript_key(os.fstat(f.fileno()))
            data = f.read(before[2])
            if len(data) != before[2] or before != _transcript_key(os.fstat(f.fileno())):
                return None
    except OSError:
        return None
    digest = hashlib.sha256(data).digest()
    old_stat, old_digest, old_prefix, offset, history = _HISTORY_CACHE.get(key, ((), None, None, 0, _History()))
    if before == old_stat and digest == old_digest:
        return history
    if (before[:2] != old_stat[:2] or before[2] <= old_stat[2]
            or hashlib.sha256(memoryview(data)[:offset]).digest() != old_prefix):
        offset, history = 0, _History()
    # Inspect valid records even if the producer has yet to append a newline.
    complete = data.rfind(b"\n") + 1
    history = _scan_history(_records(data[offset:complete]), history)
    result = _scan_history(_records(data[complete:]), history) if complete < len(data) else history
    if len(_HISTORY_CACHE) >= _HISTORY_CACHE_MAX:
        _HISTORY_CACHE.clear()
    prefix = digest if complete == len(data) else hashlib.sha256(memoryview(data)[:complete]).digest()
    # Do not let a partial final record become part of the incremental prefix.
    if complete == len(data):
        _HISTORY_CACHE[key] = (before, digest, prefix, complete, history)
    else:
        _HISTORY_CACHE[key] = (before, None, prefix, complete, history)
    return result


def all_cwds(path: Path) -> tuple[str, ...] | None:
    history = _transcript_history(path)
    return history.cwds if history is not None else None


def transcript_allowed(path: Path, repos: tuple[str, ...]) -> bool:
    return not path_excluded(path, os.path.realpath(path)) and _cwds_ok(all_cwds(path), repos)


def _cwds_ok(cwds, repos: tuple[str, ...]) -> bool:
    """Deny unless there is at least one cwd and every one is servable."""
    return bool(cwds) and all(cwd_allowed(c, repos) for c in cwds)


def _text_of(content, include_tools: bool) -> str:
    """Flatten Claude/Codex message content into readable text."""
    if isinstance(content, str):
        return _strip_reminders(content)
    parts: list[str] = []
    for c in content if isinstance(content, list) else []:
        if not isinstance(c, dict):
            continue
        t = c.get("type")
        if t in ("text", "input_text", "output_text"):
            if isinstance(value := c.get("text"), str):
                parts.append(_strip_reminders(value))
        elif include_tools and t == "tool_use":
            body = redact_truncate(json.dumps(redact_obj(c.get("input")), ensure_ascii=False), 2000)
            parts.append(f"[tool {c.get('name')}] {body}")
        elif include_tools and t == "tool_result":
            body = c.get("content")
            body = _text_of(body, True) if isinstance(body, list) else str(body)
            parts.append(f"[tool result] {redact_truncate(body, 2000)}")
    return "\n".join(p for p in parts if p)


# ---------------------------------------------------------------- claude

def _claude_session(path: Path, repos: tuple[str, ...]) -> Session | None:
    if not repos or path_excluded(path):
        return None
    # every cwd the session ever recorded (it may cd) must be inside an allowed repo
    history = _transcript_history(path)
    if history is None or not _cwds_ok(history.cwds, repos):
        return None
    head = _head(path)
    original_cwd = next((r.get("cwd") for r in head if r.get("cwd")), None) or history.cwds[0]
    created = _first_ts(head)
    tail = _tail(path)
    # anything appended between the scan and the tail read is checked too
    recent_cwds = [c for r in tail for c in _record_cwds(r)]
    if not _cwds_ok([original_cwd, *recent_cwds], repos):
        return None
    cwd = recent_cwds[-1] if recent_cwds else original_cwd
    title = history.ai_title
    custom_title = history.custom_title
    turn_open = False
    last_msg = None
    for r in tail:
        t = r.get("type")
        if t == "ai-title" and isinstance(value := r.get("aiTitle"), str) and value:
            title = value
        elif t == "custom-title" and isinstance(value := r.get("customTitle"), str) and value:
            custom_title = value
        elif t == "last-prompt" and not title:
            title = r.get("lastPrompt")
        elif t in ("user", "assistant") and not r.get("isSidechain") and isinstance(r.get("message"), dict):
            msg = r["message"]
            if t == "user":
                # tool results arrive as user records; either way the agent now owes a reply
                turn_open = True
                txt = _text_of(msg.get("content"), False)
                if txt and not txt.startswith("<"):
                    last_msg = "user: " + txt
            else:
                stop = msg.get("stop_reason")
                has_tool = any(isinstance(c, dict) and c.get("type") == "tool_use" for c in msg.get("content") or [])
                turn_open = has_tool or stop == "tool_use"
                txt = _text_of(msg.get("content"), False)
                if txt:
                    last_msg = "assistant: " + txt
        if t == "system" and r.get("subtype") in ("turn_duration", "stop_hook_summary"):
            turn_open = False
    title = custom_title or title
    if (path_excluded(title) or any(path_excluded(*_record_names(r)) for r in tail)
            or session_excluded(cwd, title, last_msg, _session_text(head, cwd), _session_text(tail, cwd))):
        return None
    sid = path.stem
    if not valid_session_id(f"claude:{sid}"):
        return None
    try:
        updated = path.stat().st_mtime
    except OSError:
        return None
    return Session(id=f"claude:{sid}", source="claude", path=str(path), cwd=cwd, title=title,
                   updated=updated, turn_open=turn_open, last_message=last_msg, created=created)


def _readable(d: Path) -> bool:
    return d.is_dir() and os.access(d, os.R_OK | os.X_OK)


def _safe_glob(d: Path, pattern: str, recursive: bool = False) -> list[Path]:
    """glob that skips unreadable subtrees instead of failing the whole listing."""
    try:
        paths = d.rglob(pattern) if recursive else d.glob(pattern)
        return [path for path in paths if _safe_file(path, d)]
    except OSError:
        return []


def _safe_file(path: Path, root: Path) -> bool:
    try:
        resolved = path.resolve()
        return (stat.S_ISREG(path.lstat().st_mode) and resolved.is_relative_to(root.resolve())
                and not path_excluded(path, resolved))
    except (OSError, RuntimeError):
        return False


def _codex_names(directory: Path) -> dict[str, str]:
    index = directory.parent / "session_index.jsonl"
    if not _safe_file(index, directory.parent):
        return {}
    try:
        return {r["id"]: r["thread_name"] for r in _all(index)
                if isinstance(r.get("id"), str) and isinstance(r.get("thread_name"), str)}
    except OSError:
        return {}


def discover_claude(dirs: Iterable[Path], repos: tuple[str, ...], max_age_days: float | None = None) -> list[Session]:
    out = []
    if not repos:
        return out
    cutoff = time.time() - max_age_days * 86400 if max_age_days else 0
    for d in dirs:
        if path_excluded(d) or not _readable(d):
            continue
        for path in _safe_glob(d, "*/*.jsonl"):
            if path_excluded(path.parent.name):
                continue
            try:
                if path.stat().st_mtime < cutoff:
                    continue
            except OSError:
                continue
            s = _claude_session(path, repos)
            if s:
                out.append(s)
    return out


# ---------------------------------------------------------------- codex

def _codex_session(path: Path, repos: tuple[str, ...], names: dict[str, str]) -> Session | None:
    if not repos or path_excluded(path):
        return None
    cwds = all_cwds(path)
    if not _cwds_ok(cwds, repos):
        return None
    head = _head(path, 5)
    meta = next((_payload(r) for r in head if r.get("type") == "session_meta"), {})
    cwd = meta.get("cwd")
    if not cwd_allowed(cwd, repos):
        return None
    sid = meta.get("id") or meta.get("session_id") or path.stem.split("-", 6)[-1]
    if not isinstance(sid, str) or not valid_session_id(f"codex:{sid}"):
        return None
    tail = _tail(path)
    turn_open = False
    last_msg = None
    title = names.get(sid) or next(iter(_record_names({"type": "session_meta", "payload": meta})), None)
    for r in tail:
        p = _payload(r)
        rc = _record_cwds(r)
        if rc and not _cwds_ok(rc, repos):
            return None  # appended after the full scan
        if r.get("type") == "turn_context" and p.get("cwd"):
            cwd = p["cwd"]
        if r.get("type") == "event_msg":
            et = p.get("type")
            if et == "task_started":
                turn_open = True
            elif et in ("task_complete", "turn_aborted"):
                turn_open = False
                if isinstance(p.get("last_agent_message"), str) and p["last_agent_message"]:
                    last_msg = "assistant: " + p["last_agent_message"]
        elif r.get("type") == "response_item" and p.get("type") == "message" and p.get("role") in ("user", "assistant"):
            txt = _text_of(p.get("content"), False)
            if txt and not txt.lstrip().startswith("<"):
                last_msg = f"{p['role']}: {txt}"
                if p["role"] == "user" and not title:
                    lines = txt.splitlines()
                    title = lines[0] if lines else None
    if (path_excluded(title) or any(path_excluded(*_record_names(r)) for r in tail)
            or session_excluded(cwd, title, last_msg, _session_text(head, cwd), _session_text(tail, cwd))):
        return None
    try:
        updated = path.stat().st_mtime
    except OSError:
        return None
    return Session(id=f"codex:{sid}", source="codex", path=str(path), cwd=cwd, title=title,
                   updated=updated, turn_open=turn_open, last_message=last_msg,
                   created=_first_ts(head))


def discover_codex(dirs: Iterable[Path], repos: tuple[str, ...], max_age_days: float | None = None) -> list[Session]:
    out = []
    if not repos:
        return out
    cutoff = time.time() - max_age_days * 86400 if max_age_days else 0
    for d in dirs:
        if path_excluded(d) or not _readable(d):
            continue
        names = _codex_names(d)
        for path in _safe_glob(d, "*.jsonl", recursive=True):
            try:
                if path.stat().st_mtime < cutoff:
                    continue
            except OSError:
                continue
            s = _codex_session(path, repos, names)
            if s:
                out.append(s)
    return out


# ---------------------------------------------------------------- status

def identity_matches(pane: Pane, session: Session) -> bool:
    if pane.agent != session.source or not session.cwd:
        return False
    if os.path.realpath(pane.agent_cwd or pane.cwd) != os.path.realpath(session.cwd):
        return False
    ids = {value.lower() for value in _UUID_RE.findall(pane.agent_cmdline)}
    if ids:
        return session.id.split(":", 1)[1].lower() in ids
    if pane.agent_started is not None:
        return session.created is not None and -10 <= session.created - pane.agent_started <= 120
    return pane.agent_pid is None


def excluded_by_pane(session: Session, panes: list[Pane]) -> bool:
    return any(pane.excluded and identity_matches(pane, session) for pane in panes)


def attach_panes(sessions: list[Session], panes: list[Pane]) -> None:
    """Match live tmux panes to sessions of the same tool and cwd.

    Exact when the agent was started with the session id on its command line
    (--resume <id>). Otherwise each pane takes the unclaimed session whose first
    record is closest after the process start. When several panes share a
    tool+cwd the match is flagged "ambiguous" and send_message requires an
    explicit tmux_target.
    """
    panes = [pane for pane in panes if not pane.excluded]
    by_key: dict[tuple[str, str], list[Session]] = {}
    for s in sessions:
        if s.cwd:
            by_key.setdefault((s.source, os.path.realpath(s.cwd)), []).append(s)
    pane_count: dict[tuple[str, str], int] = {}
    for pane in panes:
        k = (pane.agent or "", os.path.realpath(pane.agent_cwd or pane.cwd))
        pane_count[k] = pane_count.get(k, 0) + 1
    for pane in sorted(panes, key=lambda p: p.agent_started or 0, reverse=True):
        key = (pane.agent or "", os.path.realpath(pane.agent_cwd or pane.cwd))
        cands = [s for s in by_key.get(key, []) if s.tmux_target is None and identity_matches(pane, s)]
        if not cands:
            continue
        exact = [s for s in cands if s.id.split(":", 1)[1] in pane.agent_cmdline]
        if exact:
            chosen, how = exact[0], "exact"
        else:
            started = pane.agent_started
            after = [s for s in cands if started and s.created and s.created >= started - 10]
            if after:
                chosen = min(after, key=lambda s: s.created)
            else:
                chosen = max(cands, key=lambda s: s.updated)
            how = "ambiguous" if pane_count[key] > 1 else "heuristic"
        chosen.tmux_target = pane.target
        chosen.pane_match = how


def derive_status(s: Session, now: float | None = None, panes_known: bool = True) -> str:
    now = time.time() if now is None else now
    age = now - s.updated
    live = s.tmux_target is not None or (not panes_known and age < LIVE_GUESS_WINDOW_S)
    if s.turn_open and age < RUNNING_WINDOW_S:
        return RUNNING
    if live:
        # turn finished, or stalled mid-turn (permission prompt / question) with the process alive
        return WAITING
    return DONE


def list_sessions(claude_dirs, codex_dirs, panes: list[Pane] | None, *, repos: tuple[str, ...],
                  max_age_days: float = 14, status_filter: str | None = None,
                  limit: int | None = 100) -> list[Session]:
    now = time.time()
    cutoff = now - max_age_days * 86400 if max_age_days else 0
    sessions = [s for s in discover_claude(claude_dirs, repos, max_age_days) if s.updated >= cutoff]
    sessions += discover_codex(codex_dirs, repos, max_age_days)
    if panes:
        sessions = [s for s in sessions if not excluded_by_pane(s, panes)]
    attach_panes(sessions, panes or [])
    for s in sessions:
        s.status = derive_status(s, now, panes_known=panes is not None)
    if status_filter:
        sessions = [s for s in sessions if s.status == status_filter]
    sessions.sort(key=lambda s: s.updated, reverse=True)
    return sessions[:limit]


# ---------------------------------------------------------------- transcripts

def find_session(session_id: str, claude_dirs, codex_dirs, repos: tuple[str, ...]) -> Session | None:
    if not repos or not isinstance(session_id, str):
        return None
    source, _, raw = session_id.partition(":")
    if not raw:
        source, raw = "", session_id
    if not _ID_RE.fullmatch(raw) or path_excluded(raw):
        return None
    if source in ("", "claude"):
        for d in claude_dirs:
            if path_excluded(d) or not _readable(d):
                continue
            for path in _safe_glob(d, f"*/{raw}.jsonl"):
                s = _claude_session(path, repos)
                if s:
                    return s
    if source in ("", "codex"):
        for d in codex_dirs:
            if path_excluded(d) or not _readable(d):
                continue
            names = _codex_names(d)
            for path in _safe_glob(d, f"*{raw}*.jsonl", recursive=True):
                s = _codex_session(path, repos, names)
                if s and s.id == f"codex:{raw}":
                    return s
    return None


def read_transcript(s: Session, *, max_messages: int = 50, include_tools: bool = False,
                    max_chars_per_message: int = 4000, repos: tuple[str, ...] | None = None) -> list[dict]:
    return transcript_page(s, max_messages=max_messages, include_tools=include_tools,
                           max_chars_per_message=max_chars_per_message, repos=repos)[0]


def transcript_page(s: Session, *, max_messages: int = 50, include_tools: bool = False,
                    max_chars_per_message: int = 4000, repos: tuple[str, ...] | None = None,
                    before: int | None = None, credentials: tuple[str, ...] = ()) -> tuple[list[dict], int | None]:
    """Messages of ``s``. With ``repos``, every record's cwd is re-checked while
    reading, so a session that left the allowlist after it was found is refused."""
    path = Path(s.path)
    if repos is not None and not transcript_allowed(path, repos):
        raise PermissionError("session not found")
    messages = []
    checked_cwds = set()
    for r in _all(path):
        if repos is not None:
            for cwd in set(_record_cwds(r)) - checked_cwds:
                if not cwd_allowed(cwd, repos):
                    raise PermissionError("session not found")
                checked_cwds.add(cwd)
            if path_excluded(*_record_names(r)):
                raise PermissionError("session not found")
        if not (message := _record_message(r, s.source, include_tools)):
            continue
        role, ts, text = message
        if is_excluded(text):
            if text.startswith("[tool"):
                text = "[omitted]"
            else:
                raise PermissionError("session not found")
        messages.append((role, ts, text))

    # Context on either side of the cursor can complete a secret in this page.
    texts = redact_chunks([text for _, _, text in messages], credentials)
    end = min(len(messages), before - 1) if before is not None else len(messages)
    first = max(0, end - max_messages)
    page = [
        {"role": role, "time": redact(ts, credentials),
         "text": redact_truncate(texts[index], max_chars_per_message)}
        for index, (role, ts, _) in enumerate(messages[first:end], start=first)
    ]
    return page, first + 1 if first else None


def _record_message(r: dict, source: str, include_tools: bool) -> tuple[str, str | None, str] | None:
    ts = r.get("timestamp")
    if source == "claude":
        role = r.get("type")
        if role not in ("user", "assistant") or r.get("isSidechain") or not isinstance(r.get("message"), dict):
            return None
        text = _text_of(r["message"].get("content"), include_tools)
    else:
        p = _payload(r)
        role = p.get("role")
        if r.get("type") != "response_item":
            return None
        if p.get("type") == "message" and role in ("user", "assistant"):
            text = _text_of(p.get("content"), include_tools)
        elif include_tools and p.get("type") in ("function_call", "custom_tool_call"):
            role = "assistant"
            arguments = p.get("arguments") or p.get("input")
            text = f"[tool {p.get('name')}] {redact_truncate(str(redact_obj(arguments)), 2000)}"
        elif include_tools and p.get("type") in ("function_call_output", "custom_tool_call_output"):
            role = "tool"
            text = f"[tool result] {redact_truncate(str(redact_obj(p.get('output'))), 2000)}"
        else:
            return None
    return (role, ts, text) if text.strip() else None


def _snippet_messages(s: Session) -> Iterable[tuple[str, str]]:
    last_text = None
    for record in _all(Path(s.path)):
        if message := _record_message(record, s.source, False):
            role, _, text = message
        elif (s.source == "codex" and record.get("type") == "event_msg"
              and isinstance(text := _payload(record).get("last_agent_message"), str) and text != last_text):
            role = "assistant"
        else:
            continue
        yield role, text
        last_text = text


def redact_transcript_excerpt(s: Session, excerpt: str, credentials: tuple[str, ...]) -> str:
    if not excerpt.strip():
        return excerpt
    try:
        texts = [text for _, text in _snippet_messages(s)]
    except OSError:
        return REDACTED
    return redact_excerpt(texts, excerpt, credentials)


def _redacted_metadata(s: Session, credentials: tuple[str, ...]) -> tuple[str | None, str | None]:
    """Apply the same transcript context to the conversation snippets in the inventory."""
    if not s.title and not s.last_message:
        return s.title, s.last_message
    title, last = s.title, s.last_message
    last_role, _, last_text = (last or "").partition(": ")
    texts = []
    title_at = last_at = None
    try:
        for role, text in _snippet_messages(s):
            if title and (title == text or title == text.partition("\n")[0]):
                title_at = len(texts)
            if role == last_role and text == last_text:
                last_at = len(texts)
            texts.append(text)
    except OSError:
        return REDACTED if title else None, REDACTED if last else None
    safe = redact_chunks(texts, credentials)
    if title_at is not None:
        title = safe[title_at].partition("\n")[0] or REDACTED
    if last:
        last = f"{last_role}: {safe[last_at] or REDACTED}" if last_at is not None else REDACTED
    return title, last
