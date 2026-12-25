import builtins
import json
import os
import urllib.error
import urllib.request

import pytest
from starlette.testclient import TestClient

from claude_grokbot_bridge import notify, server, sessions, tmux
from claude_grokbot_bridge.exclude import repo_is_excluded
from claude_grokbot_bridge.redact import REDACTED, redact, redact_obj
from tests.conftest import TOKEN, claude_records, make_repo, write_jsonl
from tests.test_server import A, HDRS, SEND_TOKEN, _cfg, _rpc
from tests.test_server import fake_tmux as fake_tmux_fixture  # noqa: F401

pytestmark = pytest.mark.usefixtures("blocked")

AUTH = {**HDRS, "authorization": f"Bearer {TOKEN}"}
HOOK_URL = "https://hooks.example.test/receive"


@pytest.fixture
def sdk_client(roots):
    app, _ = server.build_app(_cfg(roots, use_tmux=False))
    with TestClient(app) as client:
        yield client


@pytest.mark.parametrize("value, fragments", [
    ("FIXTURE_PASSWORD=alpha-synthetic\\\n  beta-synthetic", ("alpha-synthetic", "beta-synthetic")),
    ('FIXTURE_PASSWORD="alpha-synthetic\nbeta-synthetic', ("alpha-synthetic", "beta-synthetic")),
    ("ghp_abcdeabcdeabcde\nabcdeabcdeabcdeabcdeabcde", ("ghp_abcde", "abcdeabcdeabcde")),
    ("-----BEGIN RSA PRIVATE\n KEY-----\nfixture-pem-body\n-----END RSA PRIVATE KEY-----", ("fixture-pem-body",)),
    ("-----BE\nGIN RSA PRIVATE KEY-----\nfixture-pem-body\n-----END RSA PRIVATE KEY-----", ("fixture-pem-body",)),
])
def test_wrapped_credentials_are_removed(value, fragments):
    result = redact(value)
    assert REDACTED in result
    assert all(fragment not in result for fragment in fragments)


@pytest.mark.parametrize("opening, closing, fragments", [
    ("-----BEGIN PRIVATE KEY-----\nfixture-top", "fixture-bottom\n-----END PRIVATE KEY-----",
     ("fixture-top", "fixture-bottom")),
    ('FIXTURE_PASSWORD="fixture-top', 'fixture-bottom"', ("fixture-top", "fixture-bottom")),
    ("ghp_abcdeabcdeabcde", "abcdeabcdeabcdeabcdeabcde", ("ghp_abcde", "abcdeabcdeabcde")),
    ("opaque-fixture-", "credential-1234567", ("opaque-fixture-", "credential-1234567")),
])
def test_split_secret_stays_redacted_across_pages_and_listing(roots, tmp_path, opening, closing, fragments):
    repo = make_repo(tmp_path / "app")
    recs = claude_records(str(repo), A, opening, closing)
    write_jsonl(roots[0] / "app" / f"{A}.jsonl", recs)
    app, _ = server.build_app(_cfg(roots, allowed_repos=(str(repo),), use_tmux=False,
                                  send_token="opaque-fixture-credential-1234567"))
    with TestClient(app) as client:
        def call(name, args):
            resp = client.post("/mcp", headers=AUTH, json=_rpc("tools/call", {"name": name, "arguments": args}))
            return resp.json()["result"]["structuredContent"]

        newest = call("read_session", {"session_id": f"claude:{A}", "limit": 1})
        older = call("read_session", {"session_id": f"claude:{A}", "limit": 1, "before": newest["next_before"]})
        listing = call("list_sessions", {})
    for result in (newest, older, listing):
        assert all(fragment not in json.dumps(result) for fragment in fragments)
    assert len(newest["messages"]) == len(older["messages"]) == 1


def test_nested_sensitive_fields_and_secret_keys_are_removed():
    credential_key = "opaque-test-dictionary-key"
    result = redact_obj({"rows": [{"apiKey": "short", "credentials": {"nested": 123},
                                  "Authorization": ["test"], "password": None,
                                  credential_key: "safe", "ghp_" + "x" * 36: "value"}]}, (credential_key,))
    row, = result["rows"]
    assert all(row[field] == REDACTED for field in ("apiKey", "credentials", "Authorization", "password"))
    assert credential_key not in row and not any("ghp_" in key for key in row)
    assert len(row) == 6


def test_serialized_nested_json_redacts_the_whole_credential_value():
    exposed = r'{"nested":{"credenti\u0061ls":{"unlabelled":"fixture-sensitive"}},"message":"safe"}'
    assert json.loads(redact(exposed)) == {"nested": {"credentials": REDACTED}, "message": "safe"}


@pytest.mark.parametrize("which", ["host", "origin", "content-type", "mcp-protocol-version",
                                   "unknown-tool", "invalid-envelope", "trailing-slash"])
def test_sdk_does_not_echo_unclassified_inputs(sdk_client, caplog, which):
    caplog.set_level("DEBUG")
    marker = "opaque-fixture-value"
    headers = dict(AUTH)
    body = _rpc("tools/list")
    if which in {"host", "origin", "content-type", "mcp-protocol-version"}:
        headers[which] = marker
    elif which == "trailing-slash":
        headers["host"] = marker
    elif which == "unknown-tool":
        body = _rpc("tools/call", {"name": marker})
    else:
        body["jsonrpc"] = marker
    path = "/mcp/" if which == "trailing-slash" else "/mcp"
    response = sdk_client.post(path, headers=headers, json=body, follow_redirects=False)
    assert marker not in response.text
    assert marker not in str(response.headers)
    assert marker not in caplog.text
    assert response.status_code in {200, 400, 403, 404, 415, 421}


def hook_setup(tmp_path, monkeypatch):
    repo = make_repo(tmp_path / "app")
    project = tmp_path / "projects"
    project.mkdir()
    monkeypatch.setenv("SESSION_BRIDGE_ALLOWED_REPOS", str(repo))
    monkeypatch.setenv("SESSION_BRIDGE_CLAUDE_DIRS", str(project))
    return repo, project


@pytest.mark.parametrize("case", ["missing-cwd", "cwd-symlink", "transcript-symlink", "excluded-field"])
def test_hook_rejects_before_transcript_read(tmp_path, monkeypatch, case):
    repo, project = hook_setup(tmp_path, monkeypatch)
    inside = write_jsonl(project / f"{A}.jsonl", claude_records(str(repo), A, "hi", "bye"))
    outside = write_jsonl(tmp_path / "outside" / f"{A}.jsonl", claude_records(str(repo), A, "hi", "bye"))
    data = {"cwd": str(repo), "transcript_path": str(inside), "session_id": A, "hook_event_name": "Stop"}
    if case == "missing-cwd":
        del data["cwd"]
    elif case == "cwd-symlink":
        other = make_repo(tmp_path / "other")
        (repo / "jump").symlink_to(other, target_is_directory=True)
        data["cwd"] = str(repo / "jump")
    elif case == "transcript-symlink":
        inside.unlink()
        inside.symlink_to(outside)
    else:
        data["session_id"] = "projectcodename"
    reads = []

    def watch(open_file):
        def capture(path, *args, **kwargs):
            if str(path).endswith(".jsonl"):
                reads.append(path)
            return open_file(path, *args, **kwargs)
        return capture

    monkeypatch.setattr(builtins, "open", watch(builtins.open))
    monkeypatch.setattr(os, "open", watch(os.open))
    assert notify.build_event("claude", data) is None
    assert reads == []


def test_hook_rejects_excluded_transcript_history(tmp_path, monkeypatch):
    repo, project = hook_setup(tmp_path, monkeypatch)
    records = claude_records(str(repo), A, "hi", "all done")
    records.insert(1, {"type": "system", "cwd": str(tmp_path / ("projectcodename"))})
    path = write_jsonl(project / f"{A}.jsonl", records)
    assert notify.build_event("claude", {"cwd": str(repo), "transcript_path": str(path),
                                         "session_id": A, "hook_event_name": "Stop"}) is None


def test_hook_redacts_every_field_before_post(tmp_path, monkeypatch):
    repo, project = hook_setup(tmp_path, monkeypatch)
    secret = "opaque-fixture-hook"
    records = claude_records(str(repo), A, "hi", f"Opened https://github.com/{secret}/app/pull/42")
    path = write_jsonl(project / f"{A}.jsonl", records)
    seen = []
    monkeypatch.setattr(notify, "post", lambda *args, **kw: seen.append(args[2]))
    monkeypatch.setenv("SESSION_BRIDGE_HOST_LABEL", secret)
    data = {"cwd": str(repo), "transcript_path": str(path), "session_id": "ghp_" + "x" * 36,
            "hook_event_name": "Stop"}
    notify.run(["claude"], stdin_text=json.dumps(data), env={
        notify.URL_ENV: HOOK_URL, notify.SECRET_ENV: secret, "GROKBOT_SESSION_WEBHOOK_ALLOWED_URLS": HOOK_URL,
        "SESSION_BRIDGE_ALLOWED_REPOS": str(repo), "SESSION_BRIDGE_CLAUDE_DIRS": str(project),
        "SESSION_BRIDGE_HOST_LABEL": secret,
    })
    event, = seen
    assert secret not in json.dumps(event)
    assert "ghp_" not in json.dumps(event)


def test_hook_rejects_unapproved_https_destination(tmp_path, monkeypatch):
    repo, project = hook_setup(tmp_path, monkeypatch)
    path = write_jsonl(project / f"{A}.jsonl", claude_records(str(repo), A, "hi", "done"))
    sent = []
    monkeypatch.setattr(notify, "post", lambda *args, **kw: sent.append(args))
    data = {"cwd": str(repo), "transcript_path": str(path), "session_id": A, "hook_event_name": "Stop"}
    notify.run(["claude"], stdin_text=json.dumps(data), env={
        notify.URL_ENV: "https://unapproved.example.test/receive", notify.SECRET_ENV: "fixture",
        "GROKBOT_SESSION_WEBHOOK_ALLOWED_URLS": HOOK_URL,
        "SESSION_BRIDGE_ALLOWED_REPOS": str(repo), "SESSION_BRIDGE_CLAUDE_DIRS": str(project),
    })
    assert sent == []


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_hook_refuses_redirects_without_network(monkeypatch, code):
    handlers = []
    monkeypatch.setenv("GROKBOT_SESSION_WEBHOOK_ALLOWED_URLS", HOOK_URL)

    def build_opener(*installed):
        handlers.extend(installed)
        redir = next(handler for handler in installed if isinstance(handler, urllib.request.HTTPRedirectHandler))

        class Opener:
            def open(self, request, timeout):
                assert redir.redirect_request(request, None, code, "Redirect", {},
                                              "https://other.example.test/receive") is None
                raise urllib.error.HTTPError(request.full_url, code, "Redirect", None, None)

        return Opener()

    monkeypatch.setattr(urllib.request, "build_opener", build_opener)
    monkeypatch.setattr(urllib.request, "urlopen", lambda *args, **kwargs: pytest.fail("default opener used"))
    with pytest.raises(urllib.error.HTTPError):
        notify.post(HOOK_URL, "fixture", {"summary": "synthetic"})
    assert any(isinstance(handler, urllib.request.ProxyHandler) and not handler.proxies for handler in handlers)


def test_post_rejects_unapproved_without_opening(monkeypatch):
    monkeypatch.setenv("GROKBOT_SESSION_WEBHOOK_ALLOWED_URLS", HOOK_URL)
    monkeypatch.setattr(urllib.request, "build_opener", lambda *a: pytest.fail("unexpected opener"))
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: pytest.fail("unexpected outbound request"))
    with pytest.raises(ValueError):
        notify.post("https://unapproved.example.test/receive", "fixture", {})


@pytest.mark.parametrize("config", [
    None, "[core]\n\tbare = false\n", '[remote "origin"]\n\turl = unclassified\n',
    '[extensions]\n\tworktreeConfig = true\n[remote "origin"]\n\turl = https://git.example.test/fixture/app.git\n',
])
def test_unknown_git_identity_is_excluded(tmp_path, config):
    (tmp_path / ".git").mkdir()
    if config is not None:
        (tmp_path / ".git" / "config").write_text(config)
    assert repo_is_excluded(str(tmp_path))


def test_cfg_exclusion_hash_detects_changed_remote(tmp_path, monkeypatch):
    repo = make_repo(tmp_path / "app", "https://git.example.test/fixture/ok-app.git")
    cfg = repo / ".git" / "config"
    info = cfg.stat()
    original_fstat, original_stat = os.fstat, os.stat

    def fstat(fd):
        st = original_fstat(fd)
        return info if (st.st_dev, st.st_ino) == (info.st_dev, info.st_ino) else st

    def stat(path, **kw):
        return info if str(path) == str(cfg) else original_stat(path, **kw)

    monkeypatch.setattr(os, "fstat", fstat)
    monkeypatch.setattr(os, "stat", stat)
    assert not repo_is_excluded(str(repo))
    cfg.write_text(cfg.read_text().replace("ok-app", "zebra-app"))
    assert repo_is_excluded(str(repo))


def test_exclusion_rechecked_for_list_and_send_after_same_size_edit(roots, tmp_path, fake_tmux):
    repo = make_repo(tmp_path / "app")
    state, sent = fake_tmux
    state["panes"] = [tmux.Pane("panel:0.0", 1, str(repo), "claude", 2, str(repo),
                                agent_cmdline=f"claude --resume {A}")]
    recs = claude_records(str(repo), A, "hi", "done")
    filler = [{"type": "attachment", "attachment": {"type": "other", "content": "x" * 4096}}] * 100
    recs = recs[:2] + filler + [{"type": "user", "message": {"content": "zebr4"}}] + filler + recs[1:]
    path = write_jsonl(roots[0] / "app" / f"{A}.jsonl", recs)
    app, _ = server.build_app(_cfg(roots, allowed_repos=(str(repo),), enable_send=True, send_token=SEND_TOKEN))
    with TestClient(app) as client:
        def call(name, **args):
            response = client.post("/mcp", headers={**AUTH, server.SEND_TOKEN_HEADER: SEND_TOKEN},
                                   json=_rpc("tools/call", {"name": name, "arguments": args}))
            return response.json()["result"]

        assert call("list_sessions")["structuredContent"]["sessions"]
        st = path.stat()
        path.write_bytes(path.read_bytes().replace(b"zebr4", b"zebra"))
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
        assert path.stat().st_size == st.st_size
        result = call("send_to_session", session_id=f"claude:{A}", text="Please continue.")
        listing = call("list_sessions")["structuredContent"]["sessions"]
        assert result["isError"] and listing == [] and sent == []


def test_exclusion_decodes_escaped_cwd(roots, tmp_path):
    repo = make_repo(tmp_path / "app")
    recs = claude_records(str(repo), A, "hi", "done")
    middle = [r'{"type":"system","c\u0077d":"/outside-fixture"}']
    pad = [json.dumps({"type": "system", "padding": "x" * 4096})] * 100
    path = roots[0] / "app" / f"{A}.jsonl"
    path.parent.mkdir()
    path.write_text("\n".join([json.dumps(recs[0]), *pad, *middle, *pad, *map(json.dumps, recs[1:])]) + "\n")
    assert sessions.list_sessions([roots[0]], [], None, repos=(str(repo),)) == []


def test_send_rechecks_exclusion_after_pane_selection(roots, tmp_path, fake_tmux, monkeypatch):
    repo = make_repo(tmp_path / "app")
    state, sent = fake_tmux
    state["panes"] = [tmux.Pane("panel:0.0", 1, str(repo), "claude", 2, str(repo),
                                agent_cmdline=f"claude --resume {A}")]
    write_jsonl(roots[0] / "app" / f"{A}.jsonl", claude_records(str(repo), A, "hi", "done"))
    attach = sessions.attach_panes

    def change_remote(selected, panes):
        attach(selected, panes)
        make_repo(repo, "https://git.example.test/fixture/zebra-app.git")

    monkeypatch.setattr(sessions, "attach_panes", change_remote)
    app, _ = server.build_app(_cfg(roots, allowed_repos=(str(repo),), enable_send=True, send_token=SEND_TOKEN))
    headers = {**AUTH, server.SEND_TOKEN_HEADER: SEND_TOKEN}
    body = _rpc("tools/call", {"name": "send_to_session", "arguments": {
        "session_id": f"claude:{A}", "text": "Please continue.",
    }})
    with TestClient(app) as client:
        assert client.post("/mcp", headers=headers, json=body).json()["result"]["isError"]
    assert sent == []
