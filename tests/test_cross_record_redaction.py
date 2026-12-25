import json

import pytest
from starlette.testclient import TestClient

from claude_grokbot_bridge import notify, server
from claude_grokbot_bridge.config import SEND_TOKEN_ENV
from claude_grokbot_bridge.federation import Peer
from tests.conftest import TOKEN, make_repo, write_jsonl
from tests.test_server import A, HDRS, WSECRET, _cfg, _rpc, _signed

OPAQUE = "local-fixture~only:opaque~redaction!value"
PUBLIC = "Public fixture text."


def _opaque_fixture(*cuts):
    edges = (0, *cuts, len(OPAQUE))
    chunks = [OPAQUE[start:end] for start, end in zip(edges, edges[1:])]
    return chunks, chunks


PEM_BODY = "synthetic-key-body"
PROVIDER = "ghp_" + "x" * 36
SHAPES = [
    pytest.param(["-----BE", "GIN RSA PRIVATE", " KEY-----\n" + PEM_BODY + "\n-----END RSA PRIVATE KEY-----"],
                 [PEM_BODY], id="pem-header"),
    pytest.param(["FIXTURE_PASSWORD=" + PROVIDER[:19], PROVIDER[19:]],
                 [PROVIDER[:19], PROVIDER[19:]], id="provider-assignment"),
    pytest.param(*_opaque_fixture(2), id="opaque-2"),
    pytest.param(*_opaque_fixture(3, 17), id="opaque-3-17"),
    pytest.param(*_opaque_fixture(7, 23), id="opaque-7-23"),
]


def _call(client, name, **arguments):
    response = client.post("/mcp", headers={**HDRS, "authorization": f"Bearer {TOKEN}"},
                           json=_rpc("tools/call", {"name": name, "arguments": arguments}))
    assert response.status_code == 200
    result = response.json()["result"]
    assert not result.get("isError"), result
    if "structuredContent" in result:
        return result["structuredContent"]
    return json.loads(result["content"][0]["text"])


@pytest.mark.parametrize("chunks, fragments", SHAPES)
def test_split_transcript_redaction(chunks, fragments, roots, tmp_path, monkeypatch, subtests):
    repo = make_repo(tmp_path / "app")
    chunks = [*chunks[:-1], chunks[-1] + ".\n" + PUBLIC]
    transcript = write_jsonl(roots[0] / "app" / f"{A}.jsonl", [
        {"type": role, "cwd": str(repo), "sessionId": A, "message": {"role": role, "content": text}}
        for role, text in zip(["user", *("assistant" for _ in chunks[1:])], chunks)
    ])
    cfg = _cfg(roots, allowed_repos=(str(repo),), use_tmux=False, send_token=OPAQUE, webhook_secret=WSECRET)
    worker_app, _ = server.build_app(cfg)

    with TestClient(worker_app) as worker:
        for path in ("list", "read", "relay-list", "relay-read", "hook", "events"):
            with subtests.test(path=path):
                texts = _outbound_texts(path, chunks, worker, cfg, transcript, monkeypatch)
                assert PUBLIC in texts[-1]
                assert all(fragment not in text for text in texts for fragment in fragments)


def _outbound_texts(path, chunks, worker, cfg, transcript, monkeypatch):
    if path == "events":
        raw, headers = _signed({"source": "claude", "host": "test", "session": A,
                                "event": "finished", "summary": chunks[-1]})
        response = worker.post("/events", content=raw, headers=headers)
        assert response.status_code == 200 and response.json()["stored"]
        event, = _call(worker, "recent_events")["events"]
        return [event["summary"]]

    if path == "hook":
        sent = []
        monkeypatch.setattr(notify, "post", lambda url, secret, event, **kwargs: sent.append(event))
        url = "https://hooks.example.test/receive"
        env = {notify.URL_ENV: url, notify.ALLOWED_URLS_ENV: url, notify.SECRET_ENV: WSECRET,
               notify.REPOS_ENV: cfg.allowed_repos[0], notify.CLAUDE_DIRS_ENV: str(cfg.claude_dirs[0]),
               SEND_TOKEN_ENV: OPAQUE}
        payload = {"cwd": cfg.allowed_repos[0], "transcript_path": str(transcript), "session_id": A,
                   "hook_event_name": "Notification", "message": chunks[-1]}
        assert notify.run(["claude"], stdin_text=json.dumps(payload), env=env) == 0
        event, = sent
        return [event["summary"]]

    if path.startswith("relay-"):
        peer = Peer(cfg.host_label, cfg.login, "https://worker.example.test/mcp", TOKEN)
        monkeypatch.setattr(Peer, "call", lambda self, tool, args: _call(worker, tool, **args))
        gateway_app, _ = server.build_app(_cfg((cfg.claude_dirs[0], cfg.codex_dirs[0]), login="gateway", allowed_repos=(),
                                           peers=(peer,), use_tmux=False))
        with TestClient(gateway_app) as gateway:
            return _transcript_texts(gateway, path, f"{peer.label}/claude:{A}", len(chunks))

    return _transcript_texts(worker, path, f"claude:{A}", len(chunks))


def _transcript_texts(client, path, ref, message_count):
    if path.endswith("list"):
        row, = _call(client, "list_sessions")["sessions"]
        assert row["qualified_id"].endswith(ref)
        return [row["last_message"]]

    newest = _call(client, "read_session", session_id=ref, limit=1)
    older = _call(client, "read_session", session_id=ref, before=newest["next_before"])
    assert len(newest["messages"]) == 1
    messages = older["messages"] + newest["messages"]
    assert len(messages) == message_count
    return [message["text"] for message in messages]
