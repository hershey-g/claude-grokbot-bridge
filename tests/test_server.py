import json

import pytest
from starlette.testclient import TestClient

from claude_grokbot_bridge import server as srv
from claude_grokbot_bridge import tmux
from claude_grokbot_bridge.config import Config, ConfigError, check_bind_host, load_token
from claude_grokbot_bridge.tmux import Pane
from tests.conftest import key, make_claude, TOKEN

A = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
HDRS = {"accept": "application/json, text/event-stream", "content-type": "application/json",
        "host": "127.0.0.1:8765"}


SEND_TOKEN = key("s")


def _cfg(roots, **kw):
    claude, codex = roots
    kw.setdefault("allowed_repos", (str(claude.parents[1]),))
    return Config(token=TOKEN, claude_dirs=[claude], codex_dirs=[codex], host_label="test", **kw)


class _Req:
    def __init__(self, headers):
        self.headers = headers


class FakeCtx:
    """Stands in for FastMCP's Context: only request headers are read."""

    def __init__(self, send_token=SEND_TOKEN):
        hdrs = {srv.SEND_TOKEN_HEADER: send_token} if send_token is not None else {}
        self.request_context = type("RC", (), {"request": _Req(hdrs)})()


def _rpc(method, params=None, id_=1):
    return {"jsonrpc": "2.0", "id": id_, "method": method, "params": params or {}}


INIT = _rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "t", "version": "0"}})


@pytest.fixture
def client(roots):
    app, _ = srv.build_app(_cfg(roots, use_tmux=False))
    with TestClient(app) as c:
        yield c


# ---------------------------------------------------------------- auth

def test_missing_token_rejected(client):
    r = client.post("/mcp", json=INIT, headers=HDRS)
    assert r.status_code == 401


def test_wrong_token_rejected(client):
    r = client.post("/mcp", json=INIT, headers={**HDRS, "authorization": "Bearer " + key("x")})
    assert r.status_code == 401


def test_token_without_bearer_prefix_rejected(client):
    r = client.post("/mcp", json=INIT, headers={**HDRS, "authorization": TOKEN})
    assert r.status_code == 401


def test_any_path_requires_auth(client):
    assert client.get("/", headers=HDRS).status_code == 401
    assert client.get("/mcp", headers=HDRS).status_code == 401


def test_valid_token_lists_read_only_tools_by_default(client):
    h = {**HDRS, "authorization": f"Bearer {TOKEN}"}
    r = client.post("/mcp", json=INIT, headers=h)
    assert r.status_code == 200, r.text
    r = client.post("/mcp", json=_rpc("tools/list", id_=2), headers=h)
    names = {t["name"] for t in r.json()["result"]["tools"]}
    assert names == {"list_sessions", "read_session", "read_transcript", "recent_events"}
    for bad in ("delete", "kill", "write", "remove", "exec"):
        assert not any(bad in n for n in names)


def test_tool_call_returns_redacted_transcript(roots, client, tmp_path):
    claude, _ = roots
    leak = "sk-ant-api03-" + "z" * 50
    make_claude(claude, str(tmp_path), A, f"key is {leak}", "noted")
    h = {**HDRS, "authorization": f"Bearer {TOKEN}"}
    client.post("/mcp", json=INIT, headers=h)
    r = client.post("/mcp", json=_rpc("tools/call", {"name": "read_transcript",
                                                     "arguments": {"session_id": f"claude:{A}"}}, 3), headers=h)
    body = r.text
    assert leak not in body
    assert "[REDACTED]" in body


def test_dns_rebinding_host_rejected(client):
    h = {**HDRS, "authorization": f"Bearer {TOKEN}", "host": "evil.example.com"}
    r = client.post("/mcp", json=INIT, headers=h)
    assert r.status_code in (400, 403, 421)


# ---------------------------------------------------------------- config guards

def test_bind_allowed():
    check_bind_host("127.0.0.1")


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "::1", "localhost", "192.168.1.10", "8.8.8.8",
                                  "10.0.0.5", "192.0.2.10", "fd7a:115c:a1e0::1", "example.com"])
def test_bind_refused(host):
    with pytest.raises(ConfigError):
        check_bind_host(host)


def test_token_required():
    with pytest.raises(ConfigError):
        load_token({})
    with pytest.raises(ConfigError):
        load_token({"SESSION_BRIDGE_TOKEN": "short"})
    assert load_token({"SESSION_BRIDGE_TOKEN": TOKEN}) == TOKEN


def test_from_env_refuses_public_bind(monkeypatch):
    monkeypatch.setenv("SESSION_BRIDGE_TOKEN", TOKEN)
    monkeypatch.setenv("SESSION_BRIDGE_HOST", "0.0.0.0")
    with pytest.raises(ConfigError):
        Config.from_env()


def test_main_exits_without_token(monkeypatch, capsys):
    monkeypatch.delenv("SESSION_BRIDGE_TOKEN", raising=False)
    assert srv.main(["--check"]) == 2
    assert TOKEN not in capsys.readouterr().out


# ---------------------------------------------------------------- send_message

def _send_tool(roots, panes, sent, ctx=None):
    cfg = _cfg(roots, use_tmux=True, enable_send=True, send_token=SEND_TOKEN)
    mcp = srv.build_mcp(cfg)
    fn = mcp._tool_manager.get_tool("send_message").fn
    ctx = ctx or FakeCtx()
    return lambda **kw: fn(ctx=ctx, **kw)


@pytest.fixture(name="fake_tmux")
def fake_tmux(monkeypatch):
    sent = []
    state = {"panes": []}
    monkeypatch.setattr(tmux, "tmux_available", lambda: True)
    monkeypatch.setattr(tmux, "list_agent_panes", lambda **kwargs: state["panes"])
    monkeypatch.setattr(tmux, "send_keys", lambda t, text, press_enter=True: sent.append((t, text)))
    return state, sent


def test_send_to_live_pane(roots, tmp_path, fake_tmux):
    state, sent = fake_tmux
    claude, _ = roots
    make_claude(claude, str(tmp_path), A, "x", "y")
    state["panes"] = [Pane("w:0.0", 1, str(tmp_path), "claude", None, str(tmp_path))]
    fn = _send_tool(roots, None, sent)
    out = fn(session_id=f"claude:{A}", text="please continue")
    assert out["ok"] and sent == [("w:0.0", "please continue")]


def test_send_refuses_non_agent_pane(roots, tmp_path, fake_tmux):
    state, sent = fake_tmux
    claude, _ = roots
    make_claude(claude, str(tmp_path), A, "x", "y")
    state["panes"] = [Pane("w:0.0", 1, str(tmp_path), "claude", None, str(tmp_path))]
    fn = _send_tool(roots, None, sent)
    with pytest.raises(ValueError):
        fn(session_id=f"claude:{A}", text="rm -rf /", tmux_target="shell:0.0")
    assert sent == []


def test_send_refuses_without_pane(roots, tmp_path, fake_tmux):
    state, sent = fake_tmux
    claude, _ = roots
    make_claude(claude, str(tmp_path), A, "x", "y")
    fn = _send_tool(roots, None, sent)
    with pytest.raises(ValueError):
        fn(session_id=f"claude:{A}", text="hi")
    assert sent == []


def test_send_refuses_sw(roots, fake_tmux):
    state, sent = fake_tmux
    claude, _ = roots
    cwd = "/home/you/repos/projectcodename"
    make_claude(claude, cwd, A, "x", "y")
    state["panes"] = [Pane("w:0.0", 1, cwd, "claude", None, cwd)]
    fn = _send_tool(roots, None, sent)
    with pytest.raises(ValueError):
        fn(session_id=f"claude:{A}", text="hi", tmux_target="w:0.0")
    assert sent == []


def test_send_ambiguous_needs_explicit_target(roots, tmp_path, fake_tmux):
    state, sent = fake_tmux
    claude, _ = roots
    make_claude(claude, str(tmp_path), A, "x", "y")
    state["panes"] = [Pane(f"w{i}:0.0", i, str(tmp_path), "claude", None, str(tmp_path)) for i in (1, 2)]
    fn = _send_tool(roots, None, sent)
    with pytest.raises(ValueError, match="explicitly"):
        fn(session_id=f"claude:{A}", text="hi")
    fn(session_id=f"claude:{A}", text="hi", tmux_target="w2:0.0")
    assert sent == [("w2:0.0", "hi")]


def test_send_tools_absent_when_off(roots):
    cfg = _cfg(roots, use_tmux=False, enable_send=False)
    names = {t.name for t in srv.build_mcp(cfg)._tool_manager.list_tools()}
    assert names == {"list_sessions", "read_session", "read_transcript", "recent_events"}


def test_send_keys_rejects_odd_targets():
    for bad in ("w:0.0; rm -rf /", "-t", "a b:0.0", ""):
        with pytest.raises(ValueError):
            tmux.send_keys(bad, "x")


# ---------------------------------------------------------------- /events receiver

WSECRET = key("w")


@pytest.fixture
def ev_client(roots, tmp_path):
    make_claude(roots[0], str(tmp_path / "proj"), A, "hi", "yo")
    app, mcp = srv.build_app(_cfg(roots, use_tmux=False, webhook_secret=WSECRET))
    with TestClient(app) as c:
        yield c, mcp


def _signed(body: dict, secret=WSECRET, ts=None):
    import time as _t
    from claude_grokbot_bridge.notify import sign
    raw = json.dumps(body).encode()
    ts = str(int(_t.time())) if ts is None else ts
    return raw, {"content-type": "application/json", "host": "127.0.0.1:8765",
                 "x-grokbot-timestamp": ts, "x-grokbot-signature": sign(secret, ts, raw)}


EV = {"source": "claude", "host": "h", "session": A, "event": "finished",
      "summary": "done, token ghp_" + "a" * 36, "pr_url": None, "time": "2026-12-04T20:00:00Z"}


def test_event_accepted_and_listed_redacted(ev_client):
    c, mcp = ev_client
    raw, h = _signed(EV)
    r = c.post("/events", content=raw, headers=h)
    assert r.status_code == 200 and r.json()["stored"]
    h2 = {**HDRS, "authorization": f"Bearer {TOKEN}"}
    c.post("/mcp", json=INIT, headers=h2)
    r = c.post("/mcp", json=_rpc("tools/call", {"name": "recent_events", "arguments": {}}, 5), headers=h2)
    assert A in r.text and "ghp_" + "a" * 36 not in r.text


def test_standalone_recent_events_preserves_receipt_filter_and_response(ev_client):
    client, mcp = ev_client
    before = ("2026-12-04T20:00:00Z", "2026-12-04T20:00:01Z", "2026-12-04T20:00:02Z")
    events = [{**EV, "summary": "Fixture summary", "received": stamp} for stamp in before]
    mcp._bridge_events.extend(events)
    headers = {**HDRS, "authorization": f"Bearer {TOKEN}"}

    for args, selected in (({}, events), ({"since": before[0]}, events[1:]),
                           ({"since": before[1], "limit": 1}, events[-1:])):
        response = client.post("/mcp", headers=headers, json=_rpc(
            "tools/call", {"name": "recent_events", "arguments": args}))
        result = response.json()["result"]
        assert not result.get("isError") and "structuredContent" not in result
        assert json.loads(result["content"][0]["text"]) == {"host": "test", "events": selected}


def test_event_bad_signature_rejected(ev_client):
    c, mcp = ev_client
    raw, h = _signed(EV, secret=key("x"))
    assert c.post("/events", content=raw, headers=h).status_code == 401
    assert len(mcp._bridge_events) == 0


def test_event_stale_timestamp_rejected(ev_client):
    c, _ = ev_client
    raw, h = _signed(EV, ts="1000000000")
    assert c.post("/events", content=raw, headers=h).status_code == 401


def test_event_bad_type_rejected(ev_client):
    c, _ = ev_client
    raw, h = _signed({**EV, "event": "rm -rf"})
    assert c.post("/events", content=raw, headers=h).status_code == 400


def test_events_bearer_exemption_is_only_for_post_events(ev_client):
    c, _ = ev_client
    assert c.get("/events", headers=HDRS).status_code == 401
    assert c.post("/mcp", json=INIT, headers=HDRS).status_code == 401


def test_events_endpoint_off_without_secret(client):
    raw, h = _signed(EV)
    assert client.post("/events", content=raw, headers=h).status_code == 401
