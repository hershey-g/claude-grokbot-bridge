import hashlib
import hmac
import json
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from claude_grokbot_bridge import notify
from tests.conftest import key, make_repo, write_jsonl

SECRET = key("s")


URL = "https://hooks.example.test/receive"


@pytest.fixture
def hook_env(tmp_path):
    repo = make_repo(tmp_path / "app")
    transcripts = tmp_path / "transcripts"
    transcripts.mkdir()
    env = {
        notify.URL_ENV: URL, notify.SECRET_ENV: SECRET, notify.ALLOWED_URLS_ENV: URL,
        "SESSION_BRIDGE_ALLOWED_REPOS": str(repo), "SESSION_BRIDGE_CLAUDE_DIRS": str(transcripts),
        "SESSION_BRIDGE_CODEX_DIRS": str(transcripts), "SESSION_BRIDGE_HOST_LABEL": "server-one",
        "BRIDGE_BLOCKED_WORDS": "project-codename",
    }
    return repo, transcripts, env


@pytest.fixture
def hook_server(monkeypatch):
    got = []

    def open_request(request, timeout):
        assert request.full_url == URL
        got.append((dict(request.header_items()), request.data))
        return nullcontext(SimpleNamespace(status=204))

    monkeypatch.setattr(notify.urllib.request, "build_opener", lambda *handlers: SimpleNamespace(open=open_request))
    return got


def _transcript(hook_env, assistant="all done", trailing=()):
    repo, transcripts, _ = hook_env
    return write_jsonl(transcripts / "t.jsonl", [
        {"type": "user", "cwd": str(repo), "message": {"role": "user", "content": "open a PR"}},
        {"type": "assistant", "message": {"role": "assistant", "content": [
            {"type": "text", "text": assistant}]}},
        *trailing,
    ])


def test_noop_when_url_unset(monkeypatch):
    called = []
    monkeypatch.setattr(notify, "post", lambda *a, **k: called.append(a))
    assert notify.run(["claude"], stdin_text='{"session_id":"x"}', env={}) == 0
    assert notify.run(["claude"], stdin_text='{"session_id":"x"}',
                      env={notify.SECRET_ENV: SECRET}) == 0
    assert called == []


def test_noop_when_secret_unset(monkeypatch):
    called = []
    monkeypatch.setattr(notify, "post", lambda *a, **k: called.append(a))
    notify.run(["claude"], stdin_text="{}", env={notify.URL_ENV: "https://example.com/h"})
    assert called == []


def test_claude_stop_posts_signed_event_with_pr(hook_env, hook_server):
    repo, _, env = hook_env
    tp = _transcript(hook_env, "Opened https://github.com/fixture/x/pull/12 with token ghp_" + "a" * 36)
    data = {"session_id": "abc", "transcript_path": str(tp), "cwd": str(repo), "hook_event_name": "Stop"}
    assert notify.run(["claude"], stdin_text=json.dumps(data), env=env) == 0
    (headers, body), = hook_server
    ev = json.loads(body)
    assert ev["event"] == "pr_opened"
    assert ev["pr_url"] == "https://github.com/fixture/x/pull/12"
    assert ev["source"] == "claude" and ev["session"] == "abc" and ev["host"]
    assert set(ev) == {"source", "host", "session", "event", "summary", "pr_url", "time"}
    assert "ghp_" + "a" * 36 not in ev["summary"]
    ts = headers["X-grokbot-timestamp"]
    want = "sha256=" + hmac.new(SECRET.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    assert headers["X-grokbot-signature"] == want


def test_claude_notification_permission_is_blocked(hook_env):
    repo, _, env = hook_env
    tp = _transcript(hook_env)
    base = {"session_id": "s", "hook_event_name": "Notification", "cwd": str(repo), "transcript_path": str(tp)}
    ev = notify.build_event("claude", {**base, "message": "Claude needs your permission to use Bash"}, env)
    assert ev["event"] == "blocked"
    ev = notify.build_event("claude", {**base, "message": "Claude is waiting for your input"}, env)
    assert ev["event"] == "waiting"


def test_claude_stop_without_pr_is_finished(hook_env):
    repo, _, env = hook_env
    tp = _transcript(hook_env)
    ev = notify.build_event("claude", {"session_id": "s", "cwd": str(repo),
                                       "transcript_path": str(tp), "hook_event_name": "Stop"}, env)
    assert ev["event"] == "finished" and ev["summary"] == "all done" and ev["pr_url"] is None


def test_codex_notify_argv(hook_env, hook_server):
    repo, transcripts, env = hook_env
    sid = "synthetic-thread"
    write_jsonl(transcripts / f"rollout-{sid}.jsonl",
                [{"type": "session_meta", "payload": {"cwd": str(repo), "id": sid}}])
    payload = {"type": "agent-turn-complete", "thread-id": sid, "cwd": str(repo),
               "last-assistant-message": "PR: https://github.com/a/b/pull/3"}
    notify.run(["codex", json.dumps(payload)], env=env)
    ev = json.loads(hook_server[0][1])
    assert ev["source"] == "codex" and ev["session"] == sid and ev["event"] == "pr_opened"


def test_blocked_not_posted(monkeypatch, hook_env):
    called = []
    monkeypatch.setattr(notify, "post", lambda *a, **k: called.append(a))
    _, _, env = hook_env
    notify.run(["claude"], stdin_text=json.dumps({"session_id": "s", "cwd": "/home/you/projectcodename-app",
                                                  "hook_event_name": "Stop"}), env=env)
    notify.run(["codex", json.dumps({"type": "agent-turn-complete", "cwd": "/srv/ProjectCodename"})], env=env)
    assert called == []


@pytest.mark.parametrize("url,ok", [
    ("https://hooks.example.com/x", True),
    ("http://127.0.0.1:9000/x", True),
    ("http://192.0.2.10/x", False),
    ("http://example.com/x", False),
    ("ftp://x/y", False),
])
def test_url_allowed(url, ok):
    assert notify.url_allowed(url, (url,)) is ok


def test_hook_never_raises(monkeypatch, hook_env):
    def boom(*a, **k):
        raise OSError("down")

    monkeypatch.setattr(notify, "post", boom)
    repo, _, env = hook_env
    data = {"session_id": "s", "cwd": str(repo), "hook_event_name": "Stop",
            "transcript_path": str(_transcript(hook_env))}
    assert notify.run(["claude"], stdin_text=json.dumps(data), env=env) == 0
    assert notify.run(["claude"], stdin_text="not json", env=env) == 0


def test_env_file_requires_private_mode(tmp_path):
    f = tmp_path / "hooks.env"
    f.write_text("GROKBOT_SESSION_WEBHOOK_URL=https://x.example/h\nexport GROKBOT_SESSION_WEBHOOK_SECRET='abc'\n")
    f.chmod(0o644)
    assert notify.load_env_file(str(f)) == {}
    f.chmod(0o600)
    assert notify.load_env_file(str(f)) == {notify.URL_ENV: "https://x.example/h", notify.SECRET_ENV: "abc"}


def test_blocked_repo_or_summary_not_posted(hook_env):
    repo, _, env = hook_env
    data = {"session_id": "s", "cwd": str(repo), "hook_event_name": "Notification",
            "transcript_path": str(_transcript(hook_env)), "message": "m"}
    assert notify.build_event("claude", {**data, "message": "PR for ProjectCodename"}, env) is None
    make_repo(repo, "https://git.example.test/fixture/projectcodename-app.git")
    assert notify.build_event("claude", data, env) is None


def test_stop_finds_message_behind_large_trailing_records(hook_env):
    repo, _, env = hook_env
    big = {"type": "attachment", "attachment": {"type": "x", "content": "z" * 400_000}}
    tp = _transcript(hook_env, "final words", (big, big))
    ev = notify.build_event("claude", {"session_id": "s", "cwd": str(repo),
                                       "transcript_path": str(tp), "hook_event_name": "Stop"}, env)
    assert ev["summary"] == "final words"


def test_stop_prefers_last_assistant_message_field(hook_env):
    repo, _, env = hook_env
    direct = "PR https://github.com/a/b/pull/9"
    newest = {"type": "assistant", "message": {"role": "assistant", "content": "all done"}}
    tp = _transcript(hook_env, f"Earlier note: {direct} is ready.", trailing=(newest,))
    ev = notify.build_event("claude", {"session_id": "s", "cwd": str(repo), "hook_event_name": "Stop",
                                       "transcript_path": str(tp), "last_assistant_message": direct}, env)
    assert ev["summary"] == direct and ev["event"] == "pr_opened"
