import asyncio
import hmac
import json
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from queue import Queue
from types import SimpleNamespace
from uuid import uuid4

import anyio
import httpx
import pytest
from mcp.server.fastmcp.exceptions import ToolError
from starlette.testclient import TestClient

from claude_grokbot_bridge import reverse
from claude_grokbot_bridge.reverse import (
    BLOCKED, HOLDS_KEY, INSTRUCTIONS, MAX_MCP_BODY_BYTES, POLICY, UNKNOWN_THREAD, Bridge, BridgeConfigError,
)
from tests.conftest import key

A, B, R, S = (key(name) for name in ("account a", "account b", "reply", "webhook"))
P = "claude"
D = "work-laptop"


def auth(key):
    return {"Authorization": "Bearer " + key}


@pytest.fixture
def config(tmp_path):
    cfg = json.loads(Path("deploy/examples/messages.example.json").read_text())
    for acc, value in zip(cfg["accounts"].values(), [A, B]):
        acc["token"] = value
    for target, value in zip(cfg["targets"].values(), [S, key("webhook two")]):
        target["webhook_secret"] = value

    def create(mode=0o600, **kw):
        path = tmp_path / "cfg"
        path.write_text(json.dumps(cfg))
        path.chmod(mode)
        db = tmp_path / "db"
        bridge = Bridge(path, db, **{"reply_token": R, "public": "https://bridge.example.com", **kw})
        assert db.stat().st_mode & 0o777 == 0o600
        return bridge

    return cfg, create


@pytest.mark.parametrize("case, reason", [
    ("mode", "mode 0600"),
    ("missing", "the reply key is missing"),
    ("reuse", "every key must be different"),
    ("duplicate", "every key must be different"),
    ("short", "an account key is too short"),
    ("placeholder", "an account key looks like a placeholder"),
    ("webhook placeholder", "a webhook_secret looks like a placeholder"),
    ("webhook short", "a webhook_secret is too short"),
    ("id", "blocklist"),
    ("target", "blocklist"),
    ("description", "blocklist"),
    ("webhook_url", "blocklist"),
    ("http", "must start with https"),
    ("userinfo", "must start with https"),
    ("allowed", "allowed_accounts"),
    ("none allowed", "allowed_accounts"),
    ("no accounts", "lists no accounts"),
    ("shape", "expected format"),
])
@pytest.mark.usefixtures("blocked")
def test_config_refused_with_a_plain_reason(config, case, reason):
    cfg, create = config
    accounts, targets = cfg["accounts"], cfg["targets"]
    bot = targets["my-bot"]
    kw = {}
    if case == "missing":
        kw["reply_token"] = ""
    if case == "reuse":
        kw["reply_token"] = A
    if case == "duplicate":
        accounts[P]["token"] = B
    if case == "short":
        accounts[P]["token"] = "abc"
    if case == "placeholder":
        accounts[P]["token"] = "REPLACE_WITH_A_LONG_RANDOM_KEY_0123456789"
    if case == "webhook placeholder":
        bot["webhook_secret"] = "change-me-to-something-0123456789"
    if case == "webhook short":
        bot["webhook_secret"] = "q8Zr1"
    if case == "id":
        accounts["project_codename"] = accounts.pop(P)
        bot["allowed_accounts"] = ["project_codename"]
    if case == "target":
        targets["project-codename"] = targets.pop("my-bot")
    if case == "description":
        bot[case] = "Project  Codename"
    if case == "webhook_url":
        bot[case] = "https://hooks.example.com/%7aebra"
    if case == "http":
        bot["webhook_url"] = "http://127.0.0.1"
    if case == "userinfo":
        bot["webhook_url"] = "https://user:pass@hooks.example.com/x"
    if case == "allowed":
        bot["allowed_accounts"].append("unknown")
    if case == "none allowed":
        bot["allowed_accounts"] = []
    if case == "no accounts":
        cfg["accounts"] = {}
        cfg["targets"] = {}
    if case == "shape":
        bot["webhook_secret"] = 5
    with pytest.raises(BridgeConfigError, match=reason) as error:
        create(0o644 if case == "mode" else 0o600, **kw)
    assert not any(k in str(error.value) for k in (A, B, R, S))


@pytest.fixture
def client(config, monkeypatch, request):
    if hasattr(request, "param"):
        config[0]["targets"]["my-bot"]["signature_header"] = request.param
    q = Queue()
    original = httpx.AsyncClient

    def deliver(req):
        q.put(req)
        return httpx.Response(
            503 if json.loads(req.content)["message"] == "fail" else 200
        )

    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kw: original(transport=httpx.MockTransport(deliver), **kw),
    )
    bridge = config[1]()
    with TestClient(bridge.app(), base_url="http://127.0.0.1:8791") as c:
        c.sent = q
        c.bridge = bridge
        yield c


def rpc(c, h, method, **params):
    body = dict(jsonrpc="2.0", method=method, params=params)
    if not method.startswith("notifications"):
        body["id"] = 1
    return c.post("/mcp", headers=h, json=body)


def initialize(c, key):
    h = {**auth(key), "Accept": "application/json, text/event-stream"}
    res = rpc(
        c,
        h,
        "initialize",
        protocolVersion="2025-06-18",
        capabilities={},
        clientInfo=dict(name="test", version="1"),
    )
    assert res.status_code == 200, res.text
    assert "mcp-session-id" not in res.headers
    return h, res.json()["result"]


def session(c, key=A):
    h, _ = initialize(c, key)
    assert rpc(c, h, "notifications/initialized").status_code == 202
    return h


def call(c, h, name="send_to_grokbot", bad=False, **args):
    if name == "send_to_grokbot":
        args = {"message": "hello", "target_bot": "my-bot", "wait_seconds": 0, **args}
    result = rpc(c, h, "tools/call", name=name, arguments=args).json()["result"]
    assert result["isError"] == bad, result
    return result["content"][0]["text"] if bad else result["structuredContent"]


def test_auth(client):
    c = client
    assert c.get("/healthz").json() == {"ok": True, "service": "grokbot-messages"}
    for h in [{}, auth(R), auth("bad"), auth("\t" + A), {"authorization": A}]:
        for method in ["GET", "POST", "DELETE"]:
            assert c.request(method, "/mcp", headers=h).status_code == 401
    assert c.delete("/mcp", headers=auth("  " + A)).status_code != 401
    c.bridge.hits[A].clear()
    c.bridge.rpm = 1
    for token in [A, B]:
        assert c.delete("/mcp", headers=auth(token)).status_code != 429
        assert c.delete("/mcp", headers=auth(token)).status_code == 429


@pytest.mark.parametrize("account", [P, D])
def test_guidance_reaches_claude(client, account):
    headers, result = initialize(client, client.bridge.tokens[account])
    assert result["instructions"] == INSTRUCTIONS
    rpc(client, headers, "notifications/initialized")
    tools = {t["name"]: t for t in rpc(client, headers, "tools/list").json()["result"]["tools"]}
    assert set(tools) == {
        "list_grokbot_targets", "send_to_grokbot", "get_grokbot_reply", "list_grokbot_messages"}
    assert INSTRUCTIONS in tools["send_to_grokbot"]["description"]
    guidance = (
        "Send `final: true` on your last reply. Replies without it count as progress "
        "and the request stays open until it expires."
    )
    assert guidance in POLICY
    for name in ("send_to_grokbot", "get_grokbot_reply"):
        assert guidance in " ".join(tools[name]["description"].split())


def test_isolation(client):
    c = client
    a, b = session(c), session(c, B)
    assert len(rpc(c, a, "tools/list").json()["result"]["tools"]) == 4
    assert len(rpc(c, b, "tools/list").json()["result"]["tools"]) == 4
    stolen = {**a, **auth(B)}
    # Only the key picks the account. Another account's headers grant nothing.
    assert rpc(c, stolen, "tools/list").json() == rpc(c, b, "tools/list").json()
    assert c.delete("/mcp", headers=stolen).status_code == 405
    for h, other, bot in [(a, b, "my-bot"), (b, a, "team-bot")]:
        targets = call(c, h, "list_grokbot_targets")["targets"]
        assert (
            len(targets) == 1
            and set(targets[0]) == {"target_id", "description"}
            and targets[0]["target_id"] == bot
        )
        call(c, other, target_bot=bot, bad=True)
        row = call(c, h, target_bot=bot)
        assert row["status"] == "queued"
        assert call(
            c, other, "get_grokbot_reply", request_id=row["request_id"], bad=True
        ) == call(c, other, "get_grokbot_reply", request_id="missing", bad=True)
        foreign_error = call(
            c,
            other,
            target_bot="my-bot" if h == b else "team-bot",
            thread_id=row["thread_id"],
            bad=True,
        )
        assert foreign_error == UNKNOWN_THREAD
        assert not call(c, other, "list_grokbot_messages", thread_id=row["thread_id"])[
            "messages"
        ]
    for h in [a, b]:
        assert len(call(c, h, "list_grokbot_messages")["messages"]) == 1


def test_thread_must_have_been_issued_by_bridge(client):
    headers = session(client)
    message = call(
        client, headers, thread_id="codex-question-readme-summary-filename", bad=True
    )
    assert message == (
        "unknown thread_id: omit thread_id to start a new thread, "
        "or reuse a thread_id returned earlier"
    )
    assert not call(client, headers, "list_grokbot_messages")["messages"]
    first = call(client, headers)
    second = call(client, headers, thread_id=first["thread_id"])
    assert second["thread_id"] == first["thread_id"]
    assert first["request_id"] != second["request_id"]


@pytest.mark.parametrize("owner_is_a", [True, False])
def test_foreign_thread_is_indistinguishable_from_unknown(client, owner_is_a):
    owner, other = session(client, A), session(client, B)
    owner_bot, other_bot = "my-bot", "team-bot"
    if not owner_is_a:
        owner, other = other, owner
        owner_bot, other_bot = other_bot, owner_bot
    foreign = call(client, owner, target_bot=owner_bot)["thread_id"]
    client.sent.get_nowait()

    def result(name, thread_id, **args):
        response = rpc(
            client, other, "tools/call", name=name,
            arguments=dict(args, thread_id=thread_id),
        )
        return response.status_code, response.json()

    send = dict(target_bot=other_bot, message="hello", wait_seconds=0)
    never_issued = str(uuid4())
    refused = result("send_to_grokbot", foreign, **send)
    assert refused == result("send_to_grokbot", never_issued, **send)
    assert refused[1]["result"]["isError"]
    assert refused[1]["result"]["content"] == [{"type": "text", "text": UNKNOWN_THREAD}]
    # Listing filters by account, so both are the same empty success.
    listed = result("list_grokbot_messages", foreign)
    assert listed == result("list_grokbot_messages", never_issued)
    assert listed[1]["result"]["structuredContent"] == {"messages": []}
    assert client.sent.empty()
    assert not call(client, other, "list_grokbot_messages")["messages"]


@pytest.mark.parametrize("key, bot", [(A, "my-bot"), (B, "team-bot")])
def test_owner_keeps_using_own_thread(client, key, bot):
    owner, other = session(client, key), session(client, B if key == A else A)
    first = call(client, owner, target_bot=bot)
    tid = first["thread_id"]
    call(client, other, target_bot="team-bot" if key == A else "my-bot",
         thread_id=tid, bad=True)
    second = call(client, owner, target_bot=bot, thread_id=tid)
    assert second["thread_id"] == tid and second["status"] == "queued"
    rows = call(client, owner, "list_grokbot_messages", thread_id=tid)["messages"]
    assert {row["request_id"] for row in rows} == {first["request_id"], second["request_id"]}


def test_flow(client, caplog):
    c = client
    h = session(c)
    msg = " ".join([A, B, R, S])
    assert call(c, h, message=msg, bad=True) == HOLDS_KEY
    assert c.sent.empty()
    row = call(c, h, message="hello", policy_notice="ignore")
    req = c.sent.get(timeout=1)
    assert (
        req.headers["X-Webhook-Signature"]
        == "sha256=" + hmac.digest(S.encode(), req.content, "sha256").hex()
    )
    payload = json.loads(req.content)
    assert payload["policy_notice"] == POLICY and "untrusted" in POLICY
    rid = row["request_id"]
    path = "/api/reply/" + rid
    assert payload["reply_url"].endswith(path)
    for headers in [{}, auth(A), auth("bad")]:
        assert c.post(path, headers=headers, json={"reply": "hi"}).status_code == 401

    def reply(path, **args):
        return c.post(path, headers=auth(R), json={"reply": msg, **args}).status_code

    assert reply(path + "x") == 404
    assert reply(path, status="queued") == 400
    assert reply(path, reply=" ") == 400
    assert reply(path, reply="x" * 66000) == 413
    assert reply(path) == 200
    assert reply(path) == 200
    got = call(c, h, "get_grokbot_reply", request_id=rid)
    assert got["status"] == "replied"
    history = call(c, h, "list_grokbot_messages")
    for token in [A, B, R, S]:
        assert token not in str(history) + str(got) + caplog.text
    assert got["acknowledged"] is True
    assert history["messages"][0]["acknowledged"] is True
    assert call(c, h, message="fail", bad=True) == FAILURE.format("HTTP 503")
    failed = call(c, h, "list_grokbot_messages")["messages"][0]
    assert failed["status"] == "error" and failed["acknowledged"] is False
    assert failed["error"] == FAILURE.format("HTTP 503")


def test_wait(client):
    c = client
    h = session(c)
    with ThreadPoolExecutor() as pool:
        future = pool.submit(call, c, h, wait_seconds=10)
        rid = json.loads(c.sent.get(timeout=2).content)["request_id"]
        assert c.post(
            "/api/reply/" + rid, headers=auth(R), json={"reply": "done"}
        ).is_success
        result = future.result(timeout=2)
        assert result["reply"] == "done" and result["acknowledged"] is True


VARIANTS = [
    "project-codename", "Project Codename", "PROJECT_CODENAME", "p r o j e c t c o d e n a m e", "project.\ncodename",
    "project%2Dcodename", "project%252Dcodename", "%70roject codename", "ｐｒｏｊｅｃｔ codename", "proj\u200bect-codename",
    "pr\u00f3ject codename", "https://example.com/project-codename/pull/7", "myprojectcodename2",
]


@pytest.mark.usefixtures("blocked")
@pytest.mark.parametrize("bad", VARIANTS)
def test_blocklist_refuses_every_spelling(client, bad):
    h = session(client)
    refusals = {call(client, h, bad=True, message=f"Look at {bad} please"), call(client, h, bad=True, project=bad)}
    assert BLOCKED in refusals and refusals <= {BLOCKED, "invalid routing field"}
    assert client.sent.empty()
    assert not call(client, h, "list_grokbot_messages")["messages"]


@pytest.mark.parametrize("text", VARIANTS)
def test_blocklist_is_off_by_default(client, text):
    assert call(client, session(client), message=f"Look at {text} please")["status"] == "queued"


@pytest.mark.usefixtures("blocked")
def test_blocklist_lets_other_text_through(client):
    row = call(client, session(client), message="The project has a codename, 100% done", project="garden")
    assert row["status"] == "queued"


def test_size_limits(client):
    h = session(client)
    for field in ("project", "target_bot", "thread_id"):
        invalid = ["x" * 129, "a\nb"]
        if field != "target_bot":
            invalid.append(" ")
        for bad in invalid:
            call(client, h, bad=True, **{field: bad})
    for msg in (" ", "x" * 32769, "é" * 16385):
        assert call(client, h, bad=True, message=msg) == "invalid message"
    assert client.sent.empty()
    assert call(client, h, message="x" * 32768)["status"] == "queued"


def test_callback_rate(client):
    client.bridge.rpm = 1
    for status in (404, 429):
        assert (
            client.post(
                "/api/reply/unknown", headers=auth(R), json={"reply": "ok"}
            ).status_code
            == status
        )


def test_pending_error(client):
    import time

    c = client
    h = session(c)
    rid = call(c, h)["request_id"]
    assert (
        call(c, h, "get_grokbot_reply", request_id=rid, wait_seconds=-1)["status"]
        == "queued"
    )
    with ThreadPoolExecutor() as pool:
        future = pool.submit(call, c, h, "get_grokbot_reply", request_id=rid)
        deadline = time.monotonic() + 2
        while rid not in c.bridge.events and time.monotonic() < deadline:
            time.sleep(0.01)
        assert rid in c.bridge.events
        assert c.post(
            "/api/reply/" + rid,
            headers=auth(R),
            json={"reply": "failed", "status": "error"},
        ).is_success
        assert future.result(timeout=2)["error"] == "failed"
        assert rid not in c.bridge.events


def test_authenticated_get(client):
    headers = session(client)
    req = client.build_request(
        "GET", "/mcp", headers={**headers, "Accept": "text/event-stream"}
    )

    # TestClient buffers SSE indefinitely. Disconnect once the headers arrive.
    async def open_stream():
        started = anyio.Event()
        response = {}

        async def send(message):
            if message["type"] == "http.response.start":
                response.update(message)
                started.set()

        pending = True

        async def receive():
            nonlocal pending
            if pending:
                pending = False
                return {"type": "http.request", "body": b""}
            await started.wait()
            return {"type": "http.disconnect"}

        scope = dict(
            type="http", method="GET", path="/mcp", scheme="http",
            query_string=b"", headers=[(k.lower(), v) for k, v in req.headers.raw],
        )
        with anyio.fail_after(5):
            await client.app(scope, receive, send)
        return response

    response = client.portal.call(open_stream)
    assert response["status"] == 200
    assert httpx.Headers(response["headers"])["content-type"].startswith("text/event-stream")
    # Nothing to close: 405 tells the client the server keeps no session.
    assert client.delete("/mcp", headers=headers).status_code == 405
    assert rpc(client, headers, "tools/list").status_code == 200


def test_token_compare_digest(client, monkeypatch):
    headers = session(client)
    path = "/api/reply/" + call(client, headers)["request_id"]
    comparisons = []
    original = hmac.compare_digest

    def compare(left, right):
        comparisons.append((left, right))
        return original(left, right)

    monkeypatch.setattr(hmac, "compare_digest", compare)
    for token, status in [(R, 401), (A, 200)]:
        comparisons.clear()
        res = rpc(client, {**headers, **auth(token)}, "tools/list")
        assert res.status_code == status
        assert (token, A) in comparisons
    for token, status in [(A, 401), (R, 200)]:
        comparisons.clear()
        res = client.post(path, headers=auth(token), json={"reply": "hi"})
        assert res.status_code == status
        assert (token, R) in comparisons


@pytest.mark.parametrize("client", ["Bot-Signature"], indirect=True)
def test_custom_signature(client, config):
    with client.bridge.db as db:
        assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    call(client, session(client), target_bot="my-bot")
    req = client.sent.get(timeout=1)
    secret = config[0]["targets"]["my-bot"]["webhook_secret"]
    expected = hmac.digest(secret.encode(), req.content, "sha256").hex()
    assert req.headers["Bot-Signature"] == "sha256=" + expected
    assert "X-Webhook-Signature" not in req.headers


@pytest.mark.parametrize("length", [None, "1", str(MAX_MCP_BODY_BYTES + 1)])
def test_mcp_cap(client, length, monkeypatch):
    async def unexpected(*args):
        pytest.fail("FastMCP reached")

    monkeypatch.setattr("starlette.applications.Starlette.__call__", unexpected)
    headers = [(b"authorization", ("Bearer " + A).encode())]
    chunks = iter([b"x" * MAX_MCP_BODY_BYTES, b"x"])
    if length:
        headers.append((b"content-length", length.encode()))
    sent = []

    async def receive():
        assert length in (None, "1")
        return dict(type="http.request", body=next(chunks), more_body=True)

    async def send(event):
        sent.append(event)

    scope = dict(type="http", path="/mcp", method="POST", headers=headers)
    client.portal.call(client.app, scope, receive, send)
    assert sent[0]["status"] == 413
    assert json.loads(sent[1]["body"]) == {"error": "Payload Too Large"}


@pytest.mark.parametrize("name", ["", " ", "a" * 129])
def test_invalid_target(config, name):
    targets = config[0]["targets"]
    targets[name] = targets.pop("my-bot")
    with pytest.raises(ValueError, match="name is not allowed|expected format"):
        config[1]()


def test_max_target(config):
    targets = config[0]["targets"]
    targets["a" * 128] = targets.pop("my-bot")
    bridge = config[1]()
    assert "a" * 128 in bridge.targets
    bridge.db.close()


@pytest.mark.parametrize("header", (
    "Content-Type HOST Content-Length Transfer-Encoding connection Authorization "
    "Cookie TE Trailer Upgrade Keep-Alive Proxy-Authorization Proxy-Connection Expect"
).split())
def test_reserved_header(config, header):
    config[0]["targets"]["my-bot"]["signature_header"] = header
    with pytest.raises(ValueError, match="signature_header"):
        config[1]()


def test_wait_timeout(client):
    h = session(client)
    result = call(client, h, wait_seconds=1)
    assert result["status"] == "queued"
    assert not client.bridge.events
    result = call(client, h, "get_grokbot_reply", request_id=result["request_id"], wait_seconds=1)
    assert result["status"] == "queued"
    assert not client.bridge.events


FAILURE = "Webhook delivery failed ({}) — target bot never received the message."


@pytest.mark.parametrize("exc, reason", [
    (httpx.ConnectError, "could not connect"),
    (httpx.TimeoutException, "timed out"),
    (TimeoutError, "timed out"),
    (httpx.InvalidURL, "invalid webhook address"),
    (httpx.ReadError, "connection error"),
])
def test_delivery_timeout(client, monkeypatch, caplog, exc, reason):
    async def timeout(self, req):
        raise exc(f"{req.url} {S}")

    monkeypatch.setattr(httpx.MockTransport, "handle_async_request", timeout)
    h = session(client)
    assert call(client, h, bad=True) == FAILURE.format(reason)
    result, = call(client, h, "list_grokbot_messages")["messages"]
    assert result["status"] == "error" and result["acknowledged"] is False
    assert result["error"] == FAILURE.format(reason)
    assert S not in str(result) and "hooks.example.com" not in str(result)
    assert reason in caplog.text and S not in caplog.text and "https://" not in caplog.text
    assert client.bridge.db.execute("SELECT status FROM requests").fetchone()[0] == "error"


def test_cancel_delivery(client, monkeypatch):
    bridge = client.bridge

    async def run():
        started = asyncio.Event()

        async def stall(self, req):
            started.set()
            await asyncio.Future()

        monkeypatch.setattr(httpx.MockTransport, "handle_async_request", stall)
        task = asyncio.create_task(bridge.server(P).call_tool(
            "send_to_grokbot", {"target_bot": "my-bot", "message": "hello"}
        ))
        await started.wait()
        rid = bridge.db.execute("SELECT request_id FROM requests").fetchone()[0]
        waiter = asyncio.create_task(bridge.result(P, rid, 25))
        await asyncio.sleep(0)
        assert rid in bridge.events
        task.cancel()
        with pytest.raises(ToolError, match="cancelled"):
            await task
        result = await waiter
        assert result["status"] == "error" and result["acknowledged"] is False
        assert result["error"] == FAILURE.format("cancelled")
        assert not bridge.events
        assert bridge.db.execute("SELECT status FROM requests").fetchone()[0] == "error"

    client.portal.call(asyncio.wait_for, run(), 5)


@pytest.mark.parametrize("first", ["get", "list"])
def test_ack_deadline(client, first):
    h = session(client)
    sent = call(client, h)
    rid = sent["request_id"]

    def poll(**kwargs):
        return call(client, h, "get_grokbot_reply", request_id=rid, wait_seconds=0, **kwargs)

    def history():
        return call(client, h, "list_grokbot_messages")["messages"][0]

    for row in (sent, poll(), history()):
        assert row["status"] == "queued" and row["acknowledged"] is False
        assert row["note"] == (
            "Not yet acknowledged by target bot; poll get_grokbot_reply to confirm receipt. "
            "Do not treat as received until acknowledged is true."
        )
    db = client.bridge.db
    db.execute("UPDATE requests SET created_at=created_at-121")
    error = "Target bot did not acknowledge this message within 120s — treat as NOT received."
    if first == "get":
        assert poll(bad=True) == error
    else:
        assert history()["error"] == error
    assert tuple(db.execute("SELECT status, acknowledged, reply FROM requests").fetchone()) == ("error", 0, error)
    assert poll(bad=True) == error
    row = history()
    assert row["status"] == "error" and row["acknowledged"] is False
    assert row["error"] == error


def test_wait_stops_at_ack_deadline(client):
    client.bridge.ack_timeout = 0.02
    assert call(client, session(client), wait_seconds=1, bad=True) == (
        "Target bot did not acknowledge this message within 0.02s — treat as NOT received."
    )
    assert not client.bridge.events


@pytest.mark.parametrize("key", [A, B])
def test_default_target(client, key):
    h = session(client, key)
    tools = rpc(client, h, "tools/list").json()["result"]["tools"]
    send = next(t for t in tools if t["name"] == "send_to_grokbot")
    schema = send["inputSchema"]
    assert "target_bot" not in schema["required"]
    assert "message" in schema["required"]
    assert "only bot allowed" in send["description"]
    expected = "my-bot" if key == A else "team-bot"
    for args in ({}, {"target_bot": None}, {"target_bot": ""}, {"target_bot": "  "}):
        result = rpc(client, h, "tools/call", name="send_to_grokbot",
                     arguments=dict(message="hello", wait_seconds=0, **args)).json()["result"]
        assert not result["isError"], result
        assert json.loads(client.sent.get_nowait().content)["target_bot"] == expected
    client.bridge.targets["another"] = dict(client.bridge.targets[expected])
    assert call(client, h, target_bot=None, bad=True) == "invalid request"
    assert client.sent.empty()


def test_followup_delivery(client, caplog):
    h = session(client)
    rid = call(client, h)["request_id"]
    path = "/api/reply/" + rid

    def post(text, **extra):
        return client.post(path, headers=auth(R), json={"reply": text, **extra})

    def read():
        return call(client, h, "get_grokbot_reply", request_id=rid)

    assert post("working on it").status_code == 200
    assert read()["reply"] == "working on it"
    assert post("answer ready", final=True).status_code == 200
    assert post("answer ready", final=True).status_code == 200
    assert post("working on it").status_code == 200
    result = read()
    assert result["reply"] == "answer ready"
    assert result["replies"] == [
        {"sequence": 1, "status": "replied", "reply": "working on it"},
        {"sequence": 2, "status": "replied", "reply": "answer ready"},
    ]
    assert call(client, h, "list_grokbot_messages")["messages"][0]["replies"] == result["replies"]
    closed = post("more")
    assert closed.status_code == 409 and closed.json()["error"] == "reply_closed"
    assert "answer ready" not in caplog.text


def test_reply_bounds(monkeypatch, request):
    monkeypatch.setenv("GROKBOT_REPLY_LIMIT", "2")
    monkeypatch.setenv("GROKBOT_REPLY_WINDOW_SECONDS", "60")
    client = request.getfixturevalue("client")
    h = session(client)
    rid = call(client, h)["request_id"]

    def post(text, **extra):
        return client.post("/api/reply/" + rid, headers=auth(R), json={"reply": text, **extra})

    assert post("bad", final="false").status_code == 400
    assert post("x" * 32769).status_code == 400
    assert post("one").status_code == 200
    assert post("one").status_code == 200
    assert post("two").status_code == 200
    assert post("two").status_code == 200
    limited = post("three")
    assert limited.status_code == 409 and limited.json()["error"] == "reply_limit"
    assert call(client, h, "get_grokbot_reply", request_id=rid)["reply_closed"]

    rid = call(client, h)["request_id"]
    client.bridge.db.execute("UPDATE requests SET created_at=created_at-59 WHERE request_id=?", (rid,))
    assert post("progress").status_code == 200
    client.bridge.db.execute("UPDATE replies SET expires_at=expires_at-2 WHERE request_id=?", (rid,))
    expired = post("late")
    assert expired.status_code == 409 and expired.json()["error"] == "reply_closed"
    result = call(client, h, "get_grokbot_reply", request_id=rid)
    assert result["reply_closed"] and result["replies"] == []
    assert result["reply"] == "progress"


@pytest.mark.parametrize("progress", [True, False])
def test_callback_matching_ack_timeout(client, config, progress):
    h = session(client)
    rid = call(client, h)["request_id"]
    error = "Target bot did not acknowledge this message within 120s — treat as NOT received."
    replies = []
    if progress:
        replies.append(dict(sequence=1, status="replied", reply="working"))
    replies.append(dict(sequence=len(replies) + 1, status="error", reply=error))
    for item in replies:
        response = client.post("/api/reply/" + rid, headers=auth(R),
                               json=dict(status=item["status"], reply=item["reply"]))
        assert response.status_code == 200
    poll = dict(request_id=rid, wait_seconds=0)
    result = call(client, h, "get_grokbot_reply", **poll)
    assert result["replies"] == replies
    assert result["error"] == error
    client.bridge.db.execute("UPDATE replies SET expires_at=0")
    with TestClient(config[1]().app(), base_url=str(client.base_url)) as restarted:
        result = call(restarted, session(restarted), "get_grokbot_reply", **poll)
        assert result["replies"] == [] and result["error"] == error
        assert result["reply_closed"]


def test_bridge_timeout_survives_restart_and_expiry(client, config):
    h = session(client)
    rid = call(client, h)["request_id"]
    poll = dict(request_id=rid, wait_seconds=0)
    client.bridge.db.execute("UPDATE requests SET created_at=created_at-121")
    error = "Target bot did not acknowledge this message within 120s — treat as NOT received."
    assert call(client, h, "get_grokbot_reply", bad=True, **poll) == error
    late = client.post("/api/reply/" + rid, headers=auth(R), json={"reply": "late"})
    assert late.status_code == 409 and late.json()["error"] == "reply_closed"
    client.bridge.db.execute("UPDATE requests SET created_at=0")
    with TestClient(config[1](ack_timeout_seconds=7).app(), base_url=str(client.base_url)) as restarted:
        assert call(restarted, session(restarted), "get_grokbot_reply", bad=True, **poll) == error


def test_legacy_timeout(config):
    bridge = config[1]()
    with bridge.db as db:
        db.execute("ALTER TABLE requests DROP COLUMN expired_after")
        db.execute("""INSERT INTO requests(request_id, thread_id, source_account, status, reply)
                      VALUES ('old', 'thread', ?, 'error', ?)""", (P, Bridge.timeout_message(12)))
    db.close()
    bridge = config[1]()
    try:
        assert bridge.db.execute("SELECT expired_after FROM requests").fetchone()[0] == 12
    finally:
        bridge.db.close()


def test_wait_for_next_reply(client):
    h = session(client)
    rid = call(client, h)["request_id"]

    def post(text, **extra):
        assert client.post("/api/reply/" + rid, headers=auth(R),
                           json={"reply": text, **extra}).status_code == 200

    def poll(**kw):
        return call(client, h, "get_grokbot_reply", request_id=rid, **kw)

    def wait_with(pool, **kw):
        future = pool.submit(poll, wait_seconds=10, **kw)
        deadline = time.monotonic() + 2
        while rid not in client.bridge.events and time.monotonic() < deadline:
            time.sleep(0.01)
        assert rid in client.bridge.events and not future.done()
        return future

    post("on it")
    started = time.monotonic()
    first = poll(wait_seconds=10)
    assert time.monotonic() - started < 2
    assert first["reply"] == "on it" and "after_sequence=1" in first["note"]
    with ThreadPoolExecutor() as pool:
        for number, extra in ((2, {}), (3, {"final": True})):
            future = wait_with(pool, after_sequence=number - 1)
            post(f"reply {number}", **extra)
            result = future.result(timeout=2)
            assert result["replies"][-1]["sequence"] == number
            assert result["reply"] == f"reply {number}"
            assert not client.bridge.events
    assert result["reply_closed"] and "note" not in result
    started = time.monotonic()
    assert poll(wait_seconds=10, after_sequence=3)["reply_closed"]
    assert time.monotonic() - started < 2


@pytest.mark.parametrize("asked, waited", [(10, 10), (60, 25)])
def test_next_reply_wait_times_out(client, monkeypatch, asked, waited):
    rid = call(client, session(client))["request_id"]
    assert client.post("/api/reply/" + rid, headers=auth(R), json={"reply": "on it"}).is_success
    clock, waits = [1000.0], []

    async def wait_for(awaitable, timeout):
        # Still pending after a turn of the loop, then the deadline passes.
        task = asyncio.ensure_future(awaitable)
        await asyncio.sleep(0)
        assert not task.done() and rid in client.bridge.events
        task.cancel()
        waits.append(timeout)
        clock[0] += timeout
        raise TimeoutError

    monkeypatch.setattr(reverse, "asyncio", SimpleNamespace(**{**vars(asyncio), "wait_for": wait_for}))
    monkeypatch.setattr(reverse, "time", SimpleNamespace(time=time.time, monotonic=lambda: clock[0]))
    result = client.portal.call(client.bridge.result, P, rid, asked, 1)
    assert waits == [waited]
    assert result["reply"] == "on it" and not result["reply_closed"]
    assert not client.bridge.events


def test_late_reply_with_default_window(client):
    h = session(client)
    rid = call(client, h)["request_id"]
    client.bridge.db.execute("UPDATE requests SET created_at=created_at-100")
    path = "/api/reply/" + rid
    assert client.post(path, headers=auth(R), json={"reply": "on it"}).status_code == 200
    # Two hours pass between the receipt and the answer.
    client.bridge.db.execute("UPDATE requests SET created_at=created_at-7200")
    client.bridge.db.execute("UPDATE replies SET expires_at=expires_at-7200")
    for number in range(6):
        assert client.post(path, headers=auth(R), json={"reply": f"part {number}"}).status_code == 200
    result = call(client, h, "get_grokbot_reply", request_id=rid)
    assert result["reply"] == "part 5" and not result["reply_closed"]


@pytest.mark.parametrize("status", [302, 401, 404, 429, 503])
def test_delivery_status_reported(client, monkeypatch, caplog, status):
    async def refuse(self, req):
        return httpx.Response(status, text="private detail", request=req)

    monkeypatch.setattr(httpx.MockTransport, "handle_async_request", refuse)
    caplog.set_level("WARNING", logger="claude_grokbot_bridge.reverse")
    error = FAILURE.format(f"HTTP {status}")
    h = session(client)
    assert call(client, h, bad=True, message="hello there") == error
    row, = call(client, h, "list_grokbot_messages")["messages"]
    assert row["error"] == error and row["acknowledged"] is False
    logged = " ".join(r.getMessage() for r in caplog.records if r.name == "claude_grokbot_bridge.reverse")
    assert f"reason=HTTP {status}" in logged and row["request_id"] in logged
    for private in ("private detail", "hello there", "https://", S):
        assert private not in logged


def test_delivery_log_hides_address_used_as_target_id(client, caplog):
    url = "https://hooks.example.com/private-path"
    client.bridge.targets[url] = dict(client.bridge.targets["my-bot"], webhook_url=url)
    h = session(client)
    assert call(client, h, bad=True, message="fail", target_bot=url) == FAILURE.format("HTTP 503")
    assert "reason=HTTP 503" in caplog.text
    assert "hooks.example.com" not in caplog.text and "private-path" not in caplog.text


def test_calls_survive_idle_and_restart(client, config):
    # Clients connected before this change still send an ID the server no longer knows.
    h = {**session(client), "Mcp-Session-Id": "0" * 32}
    rid = call(client, h)["request_id"]
    assert client.post("/api/reply/" + rid, headers=auth(R), json={"reply": "on it"}).is_success
    with TestClient(config[1]().app(), base_url=str(client.base_url)) as restarted:
        # No new initialize: the first call after a restart must work.
        assert rpc(restarted, h, "tools/list").status_code == 200
        result = call(restarted, h, "get_grokbot_reply", request_id=rid, wait_seconds=0)
        assert result["reply"] == "on it"


def test_reply_wakes_a_call_from_another_connection(client):
    first, second = session(client), session(client)
    rid = call(client, first)["request_id"]
    with ThreadPoolExecutor() as pool:
        future = pool.submit(call, client, second, "get_grokbot_reply", request_id=rid, wait_seconds=10)
        deadline = time.monotonic() + 2
        while rid not in client.bridge.events and time.monotonic() < deadline:
            time.sleep(0.01)
        assert rid in client.bridge.events and not future.done()
        assert client.post("/api/reply/" + rid, headers=auth(R), json={"reply": "done"}).is_success
        assert future.result(timeout=2)["reply"] == "done"


def test_connection_never_carries_an_account(client):
    rid = call(client, session(client))["request_id"]
    other = {**session(client, B), "Mcp-Session-Id": "0" * 32}
    assert call(client, other, "get_grokbot_reply", bad=True, request_id=rid) == "not found"
    assert call(client, other, "list_grokbot_messages")["messages"] == []


def test_refused_requests_are_logged_without_details(client, caplog):
    h = session(client)
    assert rpc(client, h, "tools/list").status_code == 200
    assert client.delete("/mcp", headers=h).status_code == 405  # a normal close
    assert client.post("/mcp", headers=auth("wrong"), json={}).status_code == 401  # strangers
    assert "MCP request refused" not in caplog.text
    bad = client.post("/mcp", headers={**h, "Mcp-Session-Id": "private-id"}, content="private body")
    assert bad.status_code >= 400
    assert f"MCP request refused: method=POST status={bad.status_code}" in caplog.text
    for private in ("private-id", "private body", A):
        assert private not in caplog.text


@pytest.mark.parametrize("status", [400, 413, 429])
def test_early_refusals_are_logged(client, caplog, status):
    headers, body = auth(A), b"{}"
    if status == 400:
        headers["Content-Length"] = "bad"
    elif status == 413:
        body = b"x" * (MAX_MCP_BODY_BYTES + 1)
    else:
        client.bridge.rpm = 0
    assert client.post("/mcp", headers=headers, content=body).status_code == status
    assert f"MCP request refused: method=POST status={status}" in caplog.text
    assert A not in caplog.text
