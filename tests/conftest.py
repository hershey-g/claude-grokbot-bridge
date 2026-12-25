import hashlib
import json
import os
import time
from pathlib import Path

import pytest

from claude_grokbot_bridge import exclude


def key(name: str) -> str:
    """A strong key that is the same in every run and is not a real key anywhere."""
    return hashlib.sha256(b"test only " + name.encode()).hexdigest()


TOKEN = key("t")
BLOCKED_WORDS = ("project-codename", "zebra")


@pytest.fixture(autouse=True)
def no_blocklist():
    """The default: no blocklist, whatever an earlier test installed."""
    exclude.set_blocklist(exclude.Blocklist())
    yield
    exclude.set_blocklist(exclude.Blocklist())


@pytest.fixture
def blocked(no_blocklist, monkeypatch):
    monkeypatch.setenv("BRIDGE_BLOCKED_WORDS", ",".join(BLOCKED_WORDS))
    exclude.set_blocklist(exclude.Blocklist.build(BLOCKED_WORDS))


def write_jsonl(path: Path, records: list[dict]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n")
    return path


def make_repo(path: Path, remote: str = "https://git.example.test/fixture/app.git") -> Path:
    (path / ".git").mkdir(parents=True, exist_ok=True)
    (path / ".git" / "config").write_text(f'[remote "origin"]\n\turl = {remote}\n')
    return path


@pytest.fixture
def roots(tmp_path):
    make_repo(tmp_path)
    claude = tmp_path / "claude" / "projects"
    codex = tmp_path / "codex" / "sessions"
    claude.mkdir(parents=True)
    codex.mkdir(parents=True)
    return claude, codex


def claude_records(cwd: str, sid: str, user: str, assistant: str, *, open_turn: bool = False):
    recs = [
        {"type": "user", "cwd": cwd, "sessionId": sid, "timestamp": "2026-12-04T12:00:00Z",
         "message": {"role": "user", "content": user}},
        {"type": "assistant", "cwd": cwd, "sessionId": sid, "timestamp": "2026-12-04T12:00:05Z",
         "message": {"role": "assistant", "stop_reason": "tool_use" if open_turn else "end_turn",
                     "content": [{"type": "text", "text": assistant}]
                     + ([{"type": "tool_use", "id": "x", "name": "Bash", "input": {"command": "ls"}}] if open_turn else [])}},
        {"type": "ai-title", "sessionId": sid, "aiTitle": "Test title"},
    ]
    return recs


def codex_records(cwd: str, sid: str, user: str, assistant: str, *, complete: bool = True):
    recs = [
        {"type": "session_meta", "timestamp": "2026-12-04T12:00:00Z", "payload": {"id": sid, "cwd": cwd}},
        {"type": "event_msg", "payload": {"type": "task_started"}},
        {"type": "response_item", "payload": {"type": "message", "role": "user",
                                              "content": [{"type": "input_text", "text": user}]}},
        {"type": "response_item", "payload": {"type": "message", "role": "assistant",
                                              "content": [{"type": "output_text", "text": assistant}]}},
    ]
    if complete:
        recs.append({"type": "event_msg", "payload": {"type": "task_complete", "last_agent_message": assistant}})
    return recs


def make_claude(root: Path, cwd: str, sid: str, *a, age: float = 0, **kw) -> Path:
    enc = cwd.replace("/", "-")
    p = write_jsonl(root / enc / f"{sid}.jsonl", claude_records(cwd, sid, *a, **kw))
    t = time.time() - age
    os.utime(p, (t, t))
    return p


def make_codex(root: Path, cwd: str, sid: str, *a, age: float = 0, **kw) -> Path:
    p = write_jsonl(root / "2026" / "12" / "04" / f"rollout-2026-12-04T12-00-00-{sid}.jsonl",
                    codex_records(cwd, sid, *a, **kw))
    t = time.time() - age
    os.utime(p, (t, t))
    return p
