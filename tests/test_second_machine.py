"""One bridge reading its own sessions and a second bridge's, over real local HTTP."""

import json
import os
import socket
import subprocess
import sys
import time

import httpx
import pytest
from starlette.testclient import TestClient

from claude_grokbot_bridge import server
from claude_grokbot_bridge.config import Config, ConfigError
from claude_grokbot_bridge.federation import Peer, load_peers
from tests.conftest import TOKEN, key, make_claude, make_codex, make_repo
from tests.test_connector import call
from tests.test_cross_record_redaction import _call
from tests.test_server import A, WSECRET, _cfg, _signed

B = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
HERE = "cccccccc-cccc-cccc-cccc-cccccccccccc"
WORKER_KEY = key("worker")


@pytest.fixture
def worker(roots, tmp_path):
    """A second bridge in its own process, with its own folder and key."""
    make_claude(roots[0], str(make_repo(tmp_path / "far")), A, "far question", "far answer")
    make_codex(roots[1], str(tmp_path / "far"), B, "older far question", "far answer", age=3600)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SESSION_BRIDGE_", "BRIDGE_"))}
    env.update(SESSION_BRIDGE_TOKEN=WORKER_KEY, SESSION_BRIDGE_HOST_LABEL="far", SESSION_BRIDGE_PORT=str(port),
               SESSION_BRIDGE_WEBHOOK_SECRET=WSECRET, SESSION_BRIDGE_CLAUDE_DIRS=str(roots[0]),
               SESSION_BRIDGE_CODEX_DIRS=str(roots[1]), SESSION_BRIDGE_ALLOWED_REPOS=str(tmp_path / "far"),
               CLAUDE_GROKBOT_BRIDGE_CONFIG=str(tmp_path / "no-config"))
    process = subprocess.Popen([sys.executable, "-m", "claude_grokbot_bridge", "sessions"], env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            except OSError:
                time.sleep(0.1)
        yield f"http://127.0.0.1:{port}"
    finally:
        process.terminate()
        process.wait(timeout=10)


def test_both_machines_in_one_list(roots, tmp_path, worker):
    login = _cfg(roots).login
    make_claude(roots[0], str(make_repo(tmp_path / "near")), HERE, "near question", "near answer", age=60)
    peer = Peer("far", login, f"{worker}/mcp", WORKER_KEY)
    offline = Peer("gone", login, "http://127.0.0.1:9/mcp", key("gone"))
    app, _ = server.build_app(_cfg(roots, peers=(peer, offline), allowed_repos=(str(tmp_path / "near"),), use_tmux=False))
    far, near = f"far/{login}/claude:{A}", f"test/{login}/claude:{HERE}"
    with TestClient(app) as client:
        everything = call(client, "list_sessions")["structuredContent"]
        assert everything["unavailable"] == [offline.label]
        assert [row["qualified_id"] for row in everything["sessions"]] == [far, near, f"far/{login}/codex:{B}"]
        # Paging walks through both machines without gaps or repeats.
        seen, cursor = [], None
        while True:
            page = call(client, "list_sessions", limit=1, cursor=cursor)["structuredContent"]
            seen += [row["qualified_id"] for row in page["sessions"]]
            cursor = page["next_cursor"]
            if not cursor:
                break
        assert seen == [far, near, f"far/{login}/codex:{B}"]
        for ref, answer in ((far, "far answer"), (near, "near answer"), (f"claude:{HERE}", "near answer")):
            read = call(client, "read_session", session_id=ref, limit=1)["structuredContent"]
            assert read["messages"][0]["text"] == answer
        assert call(client, "read_session", session_id=f"far/nobody/claude:{A}")["isError"]
        raw, headers = _signed({"source": "claude", "host": "far", "session": A, "event": "finished",
                                "summary": "far answer"})
        assert httpx.post(f"{worker}/events", content=raw, headers=headers).json()["stored"]
        event, = _call(client, "recent_events")["events"]
        assert (event["qualified_id"], event["summary"]) == (far, "far answer")


def test_same_name_twice_is_refused(roots):
    login = _cfg(roots).login
    with pytest.raises(ConfigError, match="same name"):
        _cfg(roots, peers=(Peer("test", login, "http://127.0.0.1:9/mcp", TOKEN),))


def test_peers_file(tmp_path):
    example = json.loads(open("deploy/examples/peers.example.json").read())
    path, secret, send = tmp_path / "peers.json", tmp_path / "k", tmp_path / "s"
    for file, value in ((secret, key("p")), (send, key("q"))):
        file.write_text(value)
        file.chmod(0o600)
    for row in example:
        row["token_file"] = str(secret)
        if "send_token_file" in row:
            row["send_token_file"] = str(send)
    path.write_text(json.dumps(example))
    peers = load_peers(str(path))
    assert [(p.label, p.url, bool(p.send_token)) for p in peers] == [
        ("laptop/you", "https://laptop.example.com/mcp", False), ("server-two/you", "http://127.0.0.1:8766/mcp", True)]
    for endpoint in ("http://laptop.example.com/mcp", "http://0.0.0.0:8766/mcp", "https://laptop.example.com/mcp?x=1",
                     "https://user@laptop.example.com/mcp", "https://laptop.example.com/other", "/run/some.sock"):
        path.write_text(json.dumps([{**example[0], "endpoint": endpoint}]))
        with pytest.raises(ConfigError, match="endpoint"):
            load_peers(str(path))
    path.write_text(json.dumps(example))
    secret.write_text("too-short")
    with pytest.raises(ConfigError, match="too short"):
        load_peers(str(path))
    assert Config(token=TOKEN).peers == ()
