import asyncio
import json
import os
import subprocess
import time
from pathlib import Path

import httpx
import pytest
from starlette.testclient import TestClient

from claude_grokbot_bridge import federation, server, tmux
from claude_grokbot_bridge.config import ConfigError, load_token
from claude_grokbot_bridge.federation import Peer
from claude_grokbot_bridge.redact import REDACTED
from tests.conftest import key, make_claude, make_codex, make_repo, TOKEN
from tests.test_cross_record_redaction import _call
from tests.test_server import A, HDRS, SEND_TOKEN, _cfg, _rpc
from tests.test_server import fake_tmux as tmux_fixture  # noqa: F401

pytestmark = pytest.mark.usefixtures("blocked")

B = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
AUTH = {**HDRS, "authorization": f"Bearer {TOKEN}"}
SEND_AUTH = {**AUTH, server.SEND_TOKEN_HEADER: SEND_TOKEN}
DEPLOY = Path(__file__).resolve().parents[1] / "deploy"


def mock_async_client(monkeypatch, respond):
    original = httpx.AsyncClient
    monkeypatch.setattr(federation.httpx, "AsyncClient",
                        lambda **kw: original(transport=httpx.MockTransport(respond), **kw))


def call(client, name, headers=AUTH, **arguments):
    response = client.post("/mcp", headers=headers, json=_rpc("tools/call", {"name": name, "arguments": arguments}))
    assert response.status_code == 200
    return response.json()["result"]


def test_inventory_metadata_and_page_order(roots, tmp_path):
    repo = tmp_path / "synthetic-project"
    make_repo(repo)
    make_claude(roots[0], str(repo), A, "hello", "answer", age=10 * 86400)
    make_codex(roots[1], str(repo), B, "work", "working", complete=False)
    app, _ = server.build_app(_cfg(roots, login="alice", allowed_repos=(str(repo),), use_tmux=False))
    with TestClient(app) as client:
        first = call(client, "list_sessions", limit=1)["structuredContent"]
        second = call(client, "list_sessions", limit=1, cursor=first["next_cursor"])["structuredContent"]
        filtered = call(client, "list_sessions", status="finished")["structuredContent"]
    row, = first["sessions"]
    assert row["qualified_id"] == f"test/alice/codex:{B}"
    assert (row["host"], row["login"], row["tool"], row["name"], row["status"]) == (
        "test", "alice", "codex", "work", "running"
    )
    assert row["started_at"] == "2026-12-04T12:00:00Z"
    assert row["last_activity"] == row["updated"]
    assert row["cwd"] == row["repo"] == str(repo)
    assert second["sessions"] == filtered["sessions"]
    assert second["sessions"][0]["id"] == f"claude:{A}"
    assert second["next_cursor"] is None


def test_paginated_read_stays_stable_after_append(roots, tmp_path):
    path = make_claude(roots[0], str(tmp_path), A, "older question", "recent answer")
    app, _ = server.build_app(_cfg(roots, login="alice", use_tmux=False))
    with TestClient(app) as client:
        ref = f"test/alice/claude:{A}"
        first = call(client, "read_session", session_id=ref, limit=1)["structuredContent"]
        with path.open("a") as out:
            out.write(json.dumps({"type": "user", "message": {"content": "new append"}}) + "\n")
        older = call(client, "read_session", session_id=ref, limit=1, before=first["next_before"])
    assert first["messages"][0]["text"] == "recent answer"
    assert older["structuredContent"]["messages"][0]["text"] == "older question"
    assert older["structuredContent"]["next_before"] is None


@pytest.mark.parametrize("kind", ["claude-title", "codex-name", "cwd", "login", "repo", "tmux-name"])
def test_blocked_excluded_from_all_tools(kind, roots, tmp_path, fake_tmux):
    state, sent = fake_tmux
    cwd = str(tmp_path / ("projectcodename-work" if kind == "cwd" else "project"))
    Path(cwd).mkdir()
    make_repo(Path(cwd))
    if kind == "repo":
        (Path(cwd) / ".git" / "config").write_text('[remote "origin"]\nurl = https://example.test/team/my-zebra-app.git\n')
    if kind == "codex-name":
        make_codex(roots[1], cwd, A, "hello", "answer")
        (roots[1].parent / "session_index.jsonl").write_text(json.dumps({"id": A, "thread_name": "zebra-kitchen"}) + "\n")
        source = "codex"
    else:
        path = make_claude(roots[0], cwd, A, "hello", "answer")
        if kind == "claude-title":
            with path.open("a") as out:
                out.write('{"type":"custom-title","customTitle":"zebra-garden"}\n')
        source = "claude"
    name = "zebra-notes:0.0" if kind == "tmux-name" else "panel:0.0"
    state["panes"] = [tmux.Pane(name, 1, cwd, source, agent_cwd=cwd, agent_cmdline=f"{source} --resume {A}")]
    cfg = _cfg(roots, login="project-codename" if kind == "login" else "alice", allowed_repos=(cwd,),
               use_tmux=True, enable_send=True, send_token=SEND_TOKEN)
    app, _ = server.build_app(cfg)
    with TestClient(app) as client:
        assert call(client, "list_sessions")["structuredContent"]["sessions"] == []
        assert call(client, "read_session", session_id=f"{source}:{A}")["isError"]
        assert call(client, "send_to_session", SEND_AUTH, session_id=f"{source}:{A}", text="Continue")["isError"]
    assert not sent


def test_redaction_in_metadata_transcript_and_errors(roots, tmp_path, caplog):
    caplog.set_level("INFO")
    op = "op://Synthetic Vault/Fixture/password"
    bearer = "fake-b"
    aws = "AKIA" + "ABCDEFGHIJKLMNOP"
    pem_body = "SyntheticPrivateKeyData"
    message = (
        f'Authorization: Bearer {bearer}\nAWS_ACCESS_KEY_ID={aws}\n'
        'DATABASE_PASSWORD="two synthetic words"\n'
        f'-----BEGIN PRIVATE KEY-----\n{pem_body}\n-----END PRIVATE KEY-----\n'
        f'SERVICE_TOKEN=op://Synthetic/Fixture/password\n{TOKEN}'
    )
    path = make_claude(roots[0], str(tmp_path), A, message, "answer")
    with path.open("a") as out:
        out.write(json.dumps({"type": "ai-title", "aiTitle": f"Bearer {bearer}"}) + "\n")
        out.write(json.dumps({"type": "assistant", "timestamp": TOKEN,
                              "message": {"content": op}}) + "\n")
    app, _ = server.build_app(_cfg(roots, login="alice", use_tmux=False))
    with TestClient(app) as client:
        listing = call(client, "list_sessions")
        read = call(client, "read_session", session_id=f"claude:{A}")
        error = call(client, "read_session", session_id={"bad": TOKEN})
    for result in (listing, read, error, caplog.text):
        assert not any(secret in str(result) for secret in (bearer, aws, pem_body, "two synthetic words", TOKEN))
    assert REDACTED in str(listing) and REDACTED in str(read)
    assert "SERVICE_TOKEN=op://Synthetic/Fixture/password" in read["structuredContent"]["messages"][0]["text"]


def test_token_file_enforces_exact_private_mode(tmp_path):
    path = tmp_path / "token"
    path.write_text(TOKEN + "\n")
    env = {"SESSION_BRIDGE_TOKEN_FILE": str(path)}
    path.chmod(0o640)
    with pytest.raises(ConfigError, match="0600"):
        load_token(env)
    path.chmod(0o600)
    assert load_token(env) == TOKEN
    link = tmp_path / "token-link"
    link.symlink_to(path)
    with pytest.raises(ConfigError, match="could not read"):
        load_token({"SESSION_BRIDGE_TOKEN_FILE": str(link)})
    with pytest.raises(ConfigError, match="either"):
        load_token({**env, "SESSION_BRIDGE_TOKEN": TOKEN})


def test_valid_token_rate_limit_and_tool_surface(roots, monkeypatch):
    monkeypatch.setattr(server, "RATE_LIMIT", 4)
    app, _ = server.build_app(_cfg(roots, login="alice", use_tmux=False, enable_send=True, send_token=SEND_TOKEN))
    with TestClient(app) as client:
        assert client.post("/mcp", json=_rpc("tools/list"), headers=HDRS).status_code == 401
        bad = {**HDRS, "authorization": "Bearer synthetic-wrong-token"}
        assert client.post("/mcp", json=_rpc("tools/list"), headers=bad).status_code == 401
        for _ in range(4):
            response = client.post("/mcp", json=_rpc("tools/list"), headers=AUTH)
            assert response.status_code == 200
        assert {tool["name"] for tool in response.json()["result"]["tools"]} == {
            "list_sessions", "read_session", "read_transcript", "recent_events", "send_message", "send_to_session",
        }
        assert client.post("/mcp", json=_rpc("tools/list"), headers=AUTH).status_code == 429


def test_send_refuses_finished_and_accepts_live(roots, tmp_path, fake_tmux):
    state, sent = fake_tmux
    make_claude(roots[0], str(tmp_path), A, "question", "finished", age=86400)
    app, _ = server.build_app(_cfg(roots, login="alice", enable_send=True, send_token=SEND_TOKEN))
    args = {"session_id": f"test/alice/claude:{A}", "text": "Please continue."}
    with TestClient(app) as client:
        refused = call(client, "send_to_session", SEND_AUTH, **args)
        assert refused["isError"] and "finished session" in str(refused)
        state["panes"] = [tmux.Pane("panel:0.0", 1, str(tmp_path), "claude", 2, str(tmp_path),
                                    agent_cmdline=f"claude --resume {A}")]
        assert call(client, "send_to_session", **args)["isError"]
        for text in ("!echo nope", " /exit", "line\nline", "a\x1bb"):
            assert call(client, "send_to_session", SEND_AUTH, **{**args, "text": text})["isError"]
        assert call(client, "send_to_session", SEND_AUTH, **args)["structuredContent"]["ok"]
    assert sent == [("panel:0.0", args["text"])]


def test_same_cwd_does_not_make_an_old_session_live(roots, tmp_path, fake_tmux):
    state, sent = fake_tmux
    make_claude(roots[0], str(tmp_path), A, "previous", "finished", age=86400)
    state["panes"] = [tmux.Pane("panel:0.0", 1, str(tmp_path), "claude", 2, str(tmp_path),
                                agent_cmdline="claude", agent_started=time.time())]
    app, _ = server.build_app(_cfg(roots, login="alice", enable_send=True, send_token=SEND_TOKEN))
    with TestClient(app) as client:
        listed = call(client, "list_sessions")["structuredContent"]["sessions"]
        assert listed[0]["status"] == "finished"
        assert call(client, "send_to_session", SEND_AUTH, session_id=f"claude:{A}", text="Prompt")["isError"]
    assert not sent


def test_stable_tmux_target_and_literal_then_enter(monkeypatch, tmp_path):
    pane = tmux.Pane("panel:0.0", 1, str(tmp_path), "claude", 2, str(tmp_path), pane_id="%4")
    calls = []
    monkeypatch.setattr(tmux, "list_agent_panes", lambda: [pane])
    monkeypatch.setattr(tmux.subprocess, "run", lambda argv, **kwargs: calls.append((argv, kwargs)))
    tmux.send_keys(pane.target, "Test;", pane=pane)
    assert calls[0][0] == ["tmux", "send-keys", "-t", "%4", "-l", "--", r"Test\;",
                           ";", "send-keys", "-t", "%4", "Enter"]
    assert not calls[0][1].get("shell", False)
    monkeypatch.setattr(tmux, "list_agent_panes", lambda: [])
    with pytest.raises(ValueError, match="pane changed"):
        tmux.send_keys(pane.target, "Test", pane=pane)
    assert len(calls) == 1


def test_check_reports_loopback_and_send_without_keys(tmp_path, monkeypatch, capsys):
    make_repo(tmp_path)
    values = {"SESSION_BRIDGE_TOKEN": TOKEN, "SESSION_BRIDGE_CLAUDE_DIRS": "", "SESSION_BRIDGE_CODEX_DIRS": "",
              "SESSION_BRIDGE_ALLOWED_REPOS": str(tmp_path), "SESSION_BRIDGE_ENABLE_SEND": "1",
              "SESSION_BRIDGE_SEND_TOKEN": SEND_TOKEN}
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    assert server.main(["--check"]) == 0
    check = capsys.readouterr().out
    assert "host=127.0.0.1" in check and "send=on" in check
    assert TOKEN not in check and SEND_TOKEN not in check
    monkeypatch.setenv("SESSION_BRIDGE_HOST", "192.0.2.10")
    assert server.main(["--check"]) == 2


def test_mac_uses_foreground_agent_and_process_cwd(monkeypatch):
    monkeypatch.setattr(tmux.sys, "platform", "darwin")
    monkeypatch.setattr(tmux, "_ps", lambda *args: f"123 123 {os.geteuid()}" if "pgid=,tpgid=,uid=" in args else "codex")
    monkeypatch.setattr(tmux.subprocess, "run", lambda *args, **kwargs: subprocess.CompletedProcess(
        args, 0, stdout="p123\nfcwd\nn/Users/you/synthetic\n"))
    assert tmux._find_agent(123, {}) == ("codex", 123)
    assert tmux._agent_cwd(123) == "/Users/you/synthetic"
    monkeypatch.setattr(tmux, "_ps", lambda *args: f"123 456 {os.geteuid()}" if "pgid=,tpgid=,uid=" in args else "codex")
    assert tmux._find_agent(123, {}) is None


@pytest.mark.parametrize("argv", [
    ["bash", "-c", "claude"],
    ["/usr/local/bin/claude", "--print", "synthetic input"],
    ["/usr/local/bin/codex", "exec", "synthetic input"],
    ["node", "/usr/local/bin/codex", "app-server"],
])
def test_noninteractive_processes_cannot_receive_sends(argv):
    assert tmux._agent_of(argv) is None


@pytest.mark.parametrize(("arguments", "expected_age"), [
    ({}, 1),
    ({"max_age_days": None}, 1),
    ({"max_age_days": 0}, 0),
    ({"max_age_days": 3.5}, 3.5),
])
def test_gateway_forwards_list_age(roots, monkeypatch, arguments, expected_age):
    peer = Peer("server-one", "alice", "http://127.0.0.1:8765/mcp", TOKEN)
    calls = []

    def fake_call(self, tool, args):
        calls.append((tool, args))
        return {"sessions": []}

    monkeypatch.setattr(Peer, "call", fake_call)
    app, _ = server.build_app(_cfg(roots, peers=(peer,), use_tmux=False))
    with TestClient(app) as client:
        result = call(client, "list_sessions", status="finished", limit=3, **arguments)["structuredContent"]

    assert result["unavailable"] == []
    assert calls == [("list_sessions", {"status": "finished", "max_age_days": expected_age,
                                        "limit": 3, "cursor": None})]


def test_gateway_merges_worker_events_by_receipt_time(roots, monkeypatch):
    logins = ("alice", "bob", "offline")
    peers = tuple(Peer("server-one", login, f"http://127.0.0.1:{9001 + i}/mcp", TOKEN)
                  for i, login in enumerate(logins))
    calls = []

    def event(summary, second, **overrides):
        return {"source": "claude", "host": "server-one", "session": A, "event": "finished",
                "summary": summary, "pr_url": None, "time": "2026-12-04T20:01:00Z",
                "received": f"2026-12-04T20:00:{second:02}Z", **overrides}

    rows = {
        "alice": [event("old", 1), event("worker one", 4, qualified_id="source-supplied"),
                event("Project Codename private event", 6)],
        "bob": [event("boundary", 2), event("worker two", 3),
                   event(f"Worker text {TOKEN}", 5, time="2026-12-04T19:58:00Z")],
    }

    def respond(request):
        payload = json.loads(request.content)["params"]
        login = logins[request.url.port - 9001]
        calls.append((login, payload))
        if login == "offline":
            raise httpx.ConnectError("worker unavailable", request=request)
        return httpx.Response(200, json={"result": {"structuredContent": {"events": rows[login]}}})

    mock_async_client(monkeypatch, respond)
    app, mcp = server.build_app(_cfg(roots, peers=peers, use_tmux=False))
    mcp._bridge_events.append(event("gateway local", 4))
    since = "2026-12-04T20:00:02Z"
    with TestClient(app) as client:
        filtered = _call(client, "recent_events", since=since)
        limited = _call(client, "recent_events", since=since, limit=2)
    assert filtered["host"] == "test"
    assert filtered["unavailable"] == limited["unavailable"] == ["server-one/offline"]
    assert [row["summary"] for row in filtered["events"]] == [
        "worker two", "gateway local", "worker one", f"Worker text {REDACTED}",
    ]
    assert [row.get("qualified_id") for row in filtered["events"]] == [
        f"server-one/bob/claude:{A}", None, f"server-one/alice/claude:{A}", f"server-one/bob/claude:{A}",
    ]
    assert limited["events"] == filtered["events"][-2:]
    assert sorted(login for login, _ in calls) == sorted(logins * 2)
    assert all(payload == {"name": "recent_events", "arguments": {"since": since, "limit": 500}}
               for _, payload in calls)


def test_gateway_recent_events_obeys_peer_deadline(roots, monkeypatch):
    peer = Peer("server-one", "alice", "http://127.0.0.1:8765/mcp", TOKEN)
    cancelled = []

    async def stalled(request):
        try:
            await asyncio.wait_for(asyncio.Event().wait(), timeout=2)
        except asyncio.CancelledError:
            cancelled.append(True)
            raise

    monkeypatch.setattr(federation, "PEER_TIMEOUT", 0.05)
    mock_async_client(monkeypatch, stalled)
    app, _ = server.build_app(_cfg(roots, peers=(peer,), use_tmux=False))
    with TestClient(app) as client:
        result = _call(client, "recent_events")
    assert cancelled == [True]
    assert result == {"host": "test", "events": [], "unavailable": [peer.label]}


def test_gateway_routes_send_by_qualified_login(roots, monkeypatch):
    alice = Peer("server-one", "alice", "http://127.0.0.1:8765/mcp", key("r"), key("s"))
    mac = Peer("laptop", "you", "https://laptop.example.com/mcp",
               key("m"), key("n"))
    calls = []

    def fake_call(peer, tool, args):
        calls.append((peer.label, tool, args))
        return {"ok": True, "session_id": args["session_id"]}

    monkeypatch.setattr(Peer, "call", fake_call)
    app, _ = server.build_app(_cfg(roots, peers=(alice, mac), use_tmux=False,
                                   enable_send=True, send_token=SEND_TOKEN))
    with TestClient(app) as client:
        for ref in (f"{alice.label}/claude:{A}", f"{mac.label}/claude:{A}"):
            assert call(client, "send_to_session", SEND_AUTH, session_id=ref, text="Continue")["structuredContent"]["ok"]
        assert call(client, "send_to_session", SEND_AUTH, session_id=f"claude:{A}", text="Continue")["isError"]
    assert [(label, tool) for label, tool, _ in calls] == [
        (alice.label, "send_to_session"), (mac.label, "send_to_session"),
    ]
