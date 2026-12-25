"""Send checks, key rules, status, redaction edges and rate limits."""

import os
import re

import pytest
from starlette.testclient import TestClient

from claude_grokbot_bridge import redact as R
from claude_grokbot_bridge import server as srv
from claude_grokbot_bridge import sessions as S
from claude_grokbot_bridge.config import Config, ConfigError
from claude_grokbot_bridge.redact import REDACTED, redact, redact_truncate
from claude_grokbot_bridge.tmux import Pane
from tests.conftest import key, make_claude, TOKEN
from tests.test_server import (
    A, HDRS, INIT, SEND_TOKEN, WSECRET, FakeCtx, _cfg, _rpc, _send_tool, _signed, fake_tmux as tmux_fixture,  # noqa: F401
)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUTH = {**HDRS, "authorization": f"Bearer {TOKEN}"}


# ================================================================ separate send token

@pytest.mark.parametrize("ctx", [FakeCtx(send_token=None), FakeCtx(send_token=key("x")), FakeCtx(send_token=TOKEN), None])
def test_send_needs_send_token(roots, tmp_path, fake_tmux, ctx):
    state, sent = fake_tmux
    make_claude(roots[0], str(tmp_path), A, "x", "y")
    state["panes"] = [Pane("w:0.0", 1, str(tmp_path), "claude", None, str(tmp_path))]
    cfg = _cfg(roots, use_tmux=True, enable_send=True, send_token=SEND_TOKEN)
    fn = srv.build_mcp(cfg)._tool_manager.get_tool("send_message").fn
    with pytest.raises(ValueError, match="Send-Token"):
        fn(session_id=f"claude:{A}", text="hi", ctx=ctx)
    assert sent == []


def test_send_token_over_http(roots, tmp_path, fake_tmux):
    state, sent = fake_tmux
    make_claude(roots[0], str(tmp_path), A, "x", "y")
    state["panes"] = [Pane("w:0.0", 1, str(tmp_path), "claude", None, str(tmp_path))]
    app, _ = srv.build_app(_cfg(roots, use_tmux=True, enable_send=True, send_token=SEND_TOKEN))
    call = _rpc("tools/call", {"name": "send_message", "arguments": {"session_id": f"claude:{A}", "text": "go"}}, 4)
    with TestClient(app) as c:
        c.post("/mcp", json=INIT, headers=AUTH)
        r = c.post("/mcp", json=call, headers=AUTH)
        assert r.json()["result"]["isError"] and sent == []
        r = c.post("/mcp", json=call, headers={**AUTH, srv.SEND_TOKEN_HEADER: SEND_TOKEN})
        assert not r.json()["result"].get("isError"), r.text
        assert sent == [("w:0.0", "go")]


def test_send_token_without_enable_stays_off(roots):
    cfg = _cfg(roots, send_token=SEND_TOKEN)
    assert not cfg.send_enabled
    assert "send_message" not in {t.name for t in srv.build_mcp(cfg)._tool_manager.list_tools()}


# ================================================================ secrets must differ

def test_webhook_secret_equal_to_bearer_refused():
    with pytest.raises(ConfigError, match="differ"):
        Config(token=TOKEN, webhook_secret=TOKEN)


def test_send_token_equal_to_bearer_or_secret_refused():
    with pytest.raises(ConfigError, match="differ"):
        Config(token=TOKEN, send_token=TOKEN, enable_send=True)
    with pytest.raises(ConfigError, match="differ"):
        Config(token=TOKEN, webhook_secret=WSECRET, send_token=WSECRET, enable_send=True)


def test_from_env_refuses_shared_secret(tmp_path, capsys, monkeypatch):
    env = {"SESSION_BRIDGE_TOKEN": TOKEN, "SESSION_BRIDGE_WEBHOOK_SECRET": TOKEN,
           "SESSION_BRIDGE_CLAUDE_DIRS": "", "SESSION_BRIDGE_CODEX_DIRS": ""}
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    assert srv.main(["--check"]) == 2
    assert TOKEN not in capsys.readouterr().err


def test_short_webhook_secret_refused():
    with pytest.raises(ConfigError):
        Config(token=TOKEN, webhook_secret="short")


# ================================================================ /events: body cap, replay cache

@pytest.fixture
def ev(roots, tmp_path):
    make_claude(roots[0], str(tmp_path / "proj"), A, "hi", "yo")
    app, mcp = srv.build_app(_cfg(roots, use_tmux=False, webhook_secret=WSECRET))
    with TestClient(app) as c:
        yield c, mcp


EV = {"source": "claude", "host": "h", "session": A, "event": "finished", "summary": "ok",
      "pr_url": None, "time": "2026-12-06T12:00:00Z"}


def test_events_body_cap_by_content_length(ev):
    c, mcp = ev
    raw, h = _signed({**EV, "summary": "x" * (srv.EVENT_MAX_BYTES + 10)})
    assert c.post("/events", content=raw, headers=h).status_code == 413
    assert len(mcp._bridge_events) == 0


def test_events_body_cap_when_streamed_without_length(ev):
    c, _ = ev
    raw, h = _signed({**EV, "summary": "x" * (srv.EVENT_MAX_BYTES + 10)})

    def chunks():
        for i in range(0, len(raw), 4096):
            yield raw[i:i + 4096]
    r = c.post("/events", content=chunks(), headers=h)
    assert r.status_code == 413


def test_events_replay_rejected(ev):
    c, mcp = ev
    raw, h = _signed(EV)
    assert c.post("/events", content=raw, headers=h).json()["stored"]
    assert c.post("/events", content=raw, headers=h).status_code == 409
    assert len(mcp._bridge_events) == 1


# ================================================================ redaction

def test_redact_before_truncate_in_transcript(roots, tmp_path):
    claude, codex = roots
    limit = 200
    secret = "hunter2hunter2hunter2"
    text = "x" * (limit - len("password=") - 4) + "password=" + secret  # cut leaves 4 chars of the secret
    make_claude(claude, str(tmp_path), A, text, "ok")
    s = S.find_session(f"claude:{A}", [claude], [codex], (str(tmp_path),))
    msgs = S.read_transcript(s, max_chars_per_message=limit)
    assert "hunt" not in msgs[0]["text"]


def test_redact_before_truncate_in_listing(roots, tmp_path):
    claude, codex = roots
    secret = "sk-ant-api03-" + "Q" * 60
    make_claude(claude, str(tmp_path), A, "x", "y" * 280 + " " + secret)
    (s,) = S.list_sessions([claude], [codex], None, repos=(str(tmp_path),))
    out = s.public()["last_message"]
    assert "sk-ant" not in out and "QQQQ" not in out


def test_redact_truncate_helper():
    s = "token=" + "Z" * 30
    assert "ZZ" not in redact_truncate(s, 10)
    assert redact_truncate(None, 5) is None
    assert redact_truncate("short", 10) == "short"


@pytest.mark.parametrize("secret", [
    "0123456789abcdef0123456789abcdef",                     # 32 hex
    "a3f1c9e2" * 8,                                          # 64 hex
    "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MEFCQ0RFRkdISUpLTE1O",     # base64
    "dGhpcy1pcy1hLXNlY3JldC12YWx1ZQ_Ab12Cd34Ef56Gh78Ij90",  # base64url
])
def test_long_hex_and_base64_redacted(secret):
    out = redact(f"value {secret} end")
    assert secret not in out and REDACTED in out


@pytest.mark.parametrize("text,leak", [
    ("the password is hunter2", "hunter2"),
    ("My API key was abc123xyz", "abc123xyz"),
    ("Password: correcthorsebattery", "correcthorsebattery"),
    ("the passphrase is now Tr0ub4dor", "Tr0ub4dor"),
    ("PIN is 482915", "482915"),
])
def test_prose_secrets_redacted(text, leak):
    assert leak not in redact(text)


@pytest.mark.parametrize("text", [
    "the password is required",
    "token is expired, please log in",
    "commit 1a1a1a1 fixed it",
    "session 1a1a1a1a-1a1a-4a1a-8a1a-1a1a1a1a1a1a is done",
    "/home/you/repos/claude-grokbot-bridge/src/claude_grokbot_bridge/sessions.py",
    "rollout-2026-12-04T12-00-00-aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa.jsonl",
    "https://github.com/example-org/claude-grokbot-bridge/pull/1",
])
def test_ordinary_text_kept(text):
    assert redact(text) == text


def test_redaction_fails_closed(monkeypatch):
    class Boom:
        def sub(self, *a, **k):
            raise RuntimeError("regex engine fell over")
    monkeypatch.setattr(R, "_PATTERNS", [("boom", Boom())])
    out = redact("ghp_" + "a" * 36)
    assert out == R.REDACTION_FAILED and "ghp_" not in out


def test_redaction_fails_closed_on_non_string():
    assert redact(b"ghp_" + b"a" * 36) == R.REDACTION_FAILED
    assert redact(12345) == R.REDACTION_FAILED


def test_cwd_redacted_in_public_view(roots, tmp_path):
    claude, codex = roots
    cwd = tmp_path / ("ghp_" + "a" * 36)
    make_claude(claude, str(cwd), A, "x", "y")
    (s,) = S.list_sessions([claude], [codex], None, repos=(str(tmp_path),))
    assert "ghp_" not in s.public()["cwd"] and REDACTED in s.public()["cwd"]


# ================================================================ rate limit / lockout

class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def test_rate_limit():
    clk = Clock()
    lim = srv.Limiter(clock=clk)
    assert not any(lim.blocked("192.0.2.1") for _ in range(srv.RATE_LIMIT))
    assert lim.blocked("192.0.2.1")
    assert not lim.blocked("192.0.2.2")  # per IP
    clk.t += srv.RATE_WINDOW_S + 1
    assert not lim.blocked("192.0.2.1")


def test_lockout_after_failed_auth():
    clk = Clock()
    lim = srv.Limiter(clock=clk)
    for _ in range(srv.AUTH_FAIL_LIMIT):
        lim.fail("192.0.2.9")
    assert lim.blocked("192.0.2.9")
    clk.t += srv.LOCKOUT_S + 1
    assert not lim.blocked("192.0.2.9")


def test_lockout_is_per_credential_not_ip(roots):
    # Behind cloudflared every caller is loopback: a flood of bad tokens must lock out
    # those tokens, never the real one.
    app, _ = srv.build_app(_cfg(roots, use_tmux=False))
    bad = {**HDRS, "authorization": "Bearer " + key("x")}
    with TestClient(app) as c:
        for _ in range(srv.AUTH_FAIL_LIMIT):
            assert c.post("/mcp", json=INIT, headers=bad).status_code == 401
        assert c.post("/mcp", json=INIT, headers=bad).status_code == 429
        assert c.post("/mcp", json=INIT, headers=AUTH).status_code == 200
        for _ in range(srv.AUTH_FAIL_LIMIT):
            c.post("/mcp", json=INIT, headers=HDRS)  # no credential at all: keyed on IP
        assert c.post("/mcp", json=INIT, headers=HDRS).status_code == 429
        assert c.post("/mcp", json=INIT, headers=AUTH).status_code == 200


def test_caller_key_never_contains_the_token():
    scope = {"type": "http", "client": ("127.0.0.1", 1), "headers": [(b"authorization", f"Bearer {TOKEN}".encode())]}
    k = srv.caller_key(scope)
    assert k.startswith("tok:") and TOKEN not in k and "t" * 8 not in k
    assert srv.caller_key({"type": "http", "client": ("10.0.0.1", 1), "headers": []}) == "ip:10.0.0.1"


def test_bad_event_signatures_locked_out_but_valid_ones_still_pass(ev):
    c, mcp = ev
    codes = []
    for _ in range(srv.AUTH_FAIL_LIMIT + 1):
        raw, h = _signed(EV, secret=key("y"))
        codes.append(c.post("/events", content=raw, headers=h).status_code)
    assert codes[:srv.AUTH_FAIL_LIMIT - 1] == [401] * (srv.AUTH_FAIL_LIMIT - 1)
    assert codes[-1] == 429
    raw, h = _signed(EV)
    assert c.post("/events", content=raw, headers=h).json()["stored"]
    assert len(mcp._bridge_events) == 1


# ================================================================ SDK pin

def test_mcp_sdk_pinned_exactly():
    text = open(os.path.join(REPO, "pyproject.toml")).read()
    assert re.search(r'"mcp==\d+\.\d+\.\d+"', text), "pin the MCP SDK to an exact version"
