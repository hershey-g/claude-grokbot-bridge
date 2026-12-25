import json

import pytest
from starlette.testclient import TestClient

from claude_grokbot_bridge import notify, server
from claude_grokbot_bridge.config import SEND_TOKEN_ENV
from tests.conftest import make_claude, make_codex, make_repo
from tests.test_cross_record_redaction import _call
from tests.test_server import A, WSECRET, _cfg, _signed


OPAQUE = "".join(("qx", "~fixture~", "opaque!", "material-value"))
PEM_BODY = "".join(("synthetic", "fixture", "private", "key", "body", "padding"))
PEM_LABEL = " RSA " + "PRIVATE KEY-----"
PUBLIC = "Public fixture text."


@pytest.fixture
def summary_config(roots, tmp_path):
    repo = make_repo(tmp_path / "app")
    return _cfg(roots, allowed_repos=(str(repo),), use_tmux=False, send_token=OPAQUE, webhook_secret=WSECRET)


def _event_summary(cfg, source, excerpt):
    app, _ = server.build_app(cfg)
    raw, headers = _signed({"source": source, "host": "test", "session": A,
                            "event": "finished", "summary": excerpt})
    with TestClient(app) as client:
        response = client.post("/events", content=raw, headers=headers)
        assert response.status_code == 200 and response.json()["stored"]
        event, = _call(client, "recent_events")["events"]
    return event["summary"]


def _hook_summary(cfg, path, transcript, excerpt, monkeypatch):
    sent = []
    monkeypatch.setattr(notify, "post", lambda url, secret, event, **kwargs: sent.append(event))
    url = "https://hooks.example.test/receive"
    env = {notify.URL_ENV: url, notify.ALLOWED_URLS_ENV: url, notify.SECRET_ENV: WSECRET,
           notify.REPOS_ENV: cfg.allowed_repos[0], notify.CLAUDE_DIRS_ENV: str(cfg.claude_dirs[0]),
           notify.CODEX_DIRS_ENV: str(cfg.codex_dirs[0]), SEND_TOKEN_ENV: OPAQUE}
    payload = {"cwd": cfg.allowed_repos[0], "transcript_path": str(transcript)}
    if path == "codex-completion":
        payload.update({"thread-id": A, "type": "agent-turn-complete", "last-assistant-message": excerpt})
        assert notify.run(["codex", json.dumps(payload)], env=env) == 0
    else:
        payload["session_id"] = A
        if path == "claude-notification":
            payload.update(hook_event_name="Notification", message=excerpt)
        else:
            payload.update(hook_event_name="Stop", last_assistant_message=excerpt)
        assert notify.run(["claude"], stdin_text=json.dumps(payload), env=env) == 0
    event, = sent
    assert event["event"] == ("waiting" if path == "claude-notification" else "finished")
    return event["summary"]


@pytest.mark.parametrize("path", ["claude-notification", "claude-stop", "codex-completion",
                                   "claude-events", "codex-events"])
@pytest.mark.parametrize("first, last, excerpt, expected", [
    pytest.param(OPAQUE[:2], OPAQUE[2:] + ".\n" + PUBLIC, OPAQUE[2:], ".\n" + PUBLIC, id="opaque-cut-2"),
    pytest.param("-----BEGIN" + PEM_LABEL, PEM_BODY + "\n-----END" + PEM_LABEL + "\n" + PUBLIC,
                 PEM_BODY[:32], PUBLIC, id="pem-body-32"),
])
def test_clipped_summary_redacts_split_secret(first, last, excerpt, expected, path, summary_config, monkeypatch):
    cfg = summary_config
    cwd = cfg.allowed_repos[0]
    if path.startswith("claude-"):
        source = "claude"
        transcript = make_claude(cfg.claude_dirs[0], cwd, A, first, last)
    else:
        source = "codex"
        transcript = make_codex(cfg.codex_dirs[0], cwd, A, first, last)

    if path.endswith("-events"):
        summary = _event_summary(cfg, source, excerpt)
    else:
        summary = _hook_summary(cfg, path, transcript, excerpt, monkeypatch)
    assert excerpt not in summary
    assert summary == expected


def test_unmatched_summary_uses_placeholder(summary_config):
    cfg = summary_config
    make_claude(cfg.claude_dirs[0], cfg.allowed_repos[0], A, "Start fixture", PUBLIC)
    assert _event_summary(cfg, "claude", "Unmatched fixture summary") == "[summary unavailable]"
