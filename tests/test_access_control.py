"""Folder allowlist, blocklist, host names, events and the send switch."""

import json
import os
import subprocess

import pytest
from starlette.testclient import TestClient

from claude_grokbot_bridge import config as C
from claude_grokbot_bridge import server as srv
from claude_grokbot_bridge import sessions as S
from claude_grokbot_bridge.config import Config, ConfigError
from claude_grokbot_bridge.exclude import in_repo, path_excluded
from claude_grokbot_bridge.tmux import Pane
from tests.conftest import TOKEN, make_claude, make_codex, make_repo, write_jsonl
from tests.test_server import (
    A, HDRS, INIT, SEND_TOKEN, WSECRET, _cfg, _rpc, _send_tool, _signed, fake_tmux as tmux_fixture,  # noqa: F401
)

pytestmark = pytest.mark.usefixtures("blocked")

B = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUTH = {**HDRS, "authorization": f"Bearer {TOKEN}"}


def _repo(path):
    return make_repo(path)


def _env(tmp_path, **extra):
    env = {"SESSION_BRIDGE_TOKEN": TOKEN,
           "SESSION_BRIDGE_CLAUDE_DIRS": str(tmp_path / "c"),
           "SESSION_BRIDGE_CODEX_DIRS": str(tmp_path / "x"),
           "SESSION_BRIDGE_ALLOWED_REPOS": str(_repo(tmp_path / "repo"))}
    env.update(extra)
    return {k: v for k, v in env.items() if v is not None}


def _call(client, name, args, id_=9):
    client.post("/mcp", json=INIT, headers=AUTH)
    r = client.post("/mcp", json=_rpc("tools/call", {"name": name, "arguments": args}, id_), headers=AUTH)
    assert r.status_code == 200, r.text
    return r.json()["result"]


def _payload(result):
    assert not result.get("isError"), result
    return json.loads(result["content"][0]["text"])


# ---------------- explicit dir allowlists

@pytest.mark.parametrize("missing", ["SESSION_BRIDGE_CLAUDE_DIRS", "SESSION_BRIDGE_CODEX_DIRS"])
def test_dirs_are_required(tmp_path, missing):
    with pytest.raises(ConfigError, match=missing):
        Config.from_env(_env(tmp_path, **{missing: None}))


def test_no_implicit_dirs_even_with_profile_env(tmp_path):
    env = _env(tmp_path, CLAUDE_CONFIG_DIR="/srv/profiles/one/claude", CODEX_HOME="/srv/profiles/one/codex")
    cfg = Config.from_env(env)
    assert cfg.claude_dirs == [tmp_path / "c"]
    assert cfg.codex_dirs == [tmp_path / "x"]
    assert not any("/srv/profiles" in str(d) for d in cfg.claude_dirs + cfg.codex_dirs)
    assert not hasattr(C, "default_claude_dirs") and not hasattr(C, "default_codex_dirs")


def test_empty_means_none_and_relative_refused(tmp_path):
    cfg = Config.from_env(_env(tmp_path, SESSION_BRIDGE_CODEX_DIRS=""))
    assert cfg.codex_dirs == []
    with pytest.raises(ConfigError, match="absolute"):
        Config.from_env(_env(tmp_path, SESSION_BRIDGE_CLAUDE_DIRS="relative/projects"))


def test_sessions_outside_listed_dirs_are_invisible(tmp_path):
    make_repo(tmp_path)
    listed, other = tmp_path / "listed", tmp_path / "shared-profile"
    make_claude(listed, str(tmp_path / "p"), A, "hi", "yo")
    make_claude(other, str(tmp_path / "p"), B, "hi", "yo")
    cfg = Config(token=TOKEN, claude_dirs=[listed], codex_dirs=[], allowed_repos=(str(tmp_path),), use_tmux=False)
    with TestClient(srv.build_app(cfg)[0]) as c:
        ids = {s["id"] for s in _payload(_call(c, "list_sessions", {}))["sessions"]}
        assert ids == {f"claude:{A}"}
        assert _call(c, "read_transcript", {"session_id": f"claude:{B}"}, 10).get("isError")


# ---------------- explicit tmux_target must own the session

@pytest.fixture
def pane_repo(tmp_path):
    subprocess.run(["git", "init", "-q", "--template=", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "remote", "add", "origin",
                    "https://git.example.test/fixture/app.git"], check=True)
    return tmp_path


def _one_session(roots, tmp_path):
    make_claude(roots[0], str(tmp_path / "proj"), A, "x", "y")
    (tmp_path / "proj").mkdir(exist_ok=True)
    (tmp_path / "elsewhere").mkdir(exist_ok=True)
    return str(tmp_path / "proj")


def test_explicit_target_in_other_cwd_refused(roots, tmp_path, fake_tmux):
    state, sent = fake_tmux
    cwd = _one_session(roots, tmp_path)
    other = str(tmp_path / "elsewhere")
    state["panes"] = [Pane("mine:0.0", 1, cwd, "claude", None, cwd),
                      Pane("other:0.0", 2, other, "claude", None, other)]
    fn = _send_tool(roots, None, sent)
    with pytest.raises(ValueError, match="does not belong"):
        fn(session_id=f"claude:{A}", text="hi", tmux_target="other:0.0")
    assert sent == []


def test_explicit_target_resumed_for_other_session_refused(roots, tmp_path, fake_tmux):
    state, sent = fake_tmux
    cwd = _one_session(roots, tmp_path)
    state["panes"] = [Pane("x:0.0", 1, cwd, "claude", None, cwd, agent_cmdline=f"claude --resume {B}")]
    fn = _send_tool(roots, None, sent)
    with pytest.raises(ValueError, match="does not belong"):
        fn(session_id=f"claude:{A}", text="hi", tmux_target="x:0.0")
    assert sent == []


def test_explicit_target_other_agent_refused(roots, tmp_path, fake_tmux):
    state, sent = fake_tmux
    cwd = _one_session(roots, tmp_path)
    state["panes"] = [Pane("c:0.0", 1, cwd, "claude", None, cwd), Pane("x:0.0", 2, cwd, "codex", None, cwd)]
    fn = _send_tool(roots, None, sent)
    with pytest.raises(ValueError):
        fn(session_id=f"claude:{A}", text="hi", tmux_target="x:0.0")
    assert sent == []


def test_explicit_target_matching_cwd_and_id_allowed(roots, tmp_path, fake_tmux):
    state, sent = fake_tmux
    cwd = _one_session(roots, tmp_path)
    state["panes"] = [Pane("a:0.0", 1, cwd, "claude", None, cwd),
                      Pane("b:0.0", 2, cwd, "claude", None, cwd, agent_cmdline=f"claude --resume {A}")]
    fn = _send_tool(roots, None, sent)
    fn(session_id=f"claude:{A}", text="go", tmux_target="b:0.0")
    assert sent == [("b:0.0", "go")]


def test_pane_belongs_to_unit(pane_repo):
    cwd = str(pane_repo)
    s = S.Session(id=f"claude:{A}", source="claude", path="", cwd=cwd, title=None, updated=0)
    assert srv.pane_belongs_to(Pane("a:0.0", 1, cwd, "claude", None, cwd), s)
    assert not srv.pane_belongs_to(Pane("a:0.0", 1, "/", "claude", None, "/"), s)
    assert not srv.pane_belongs_to(Pane("a:0.0", 1, cwd, "codex", None, cwd), s)
    # the agent's own cwd counts, not the shell's
    assert not srv.pane_belongs_to(Pane("a:0.0", 1, cwd, "claude", None, "/elsewhere"), s)


def test_pane_is_rejected_after_remote_removal(pane_repo):
    cwd = str(pane_repo)
    session = S.Session(id=f"claude:{A}", source="claude", path="", cwd=cwd, title=None, updated=0)
    pane = Pane("a:0.0", 1, cwd, "claude", None, cwd)
    assert srv.pane_belongs_to(pane, session)

    subprocess.run(["git", "-C", cwd, "remote", "remove", "origin"], check=True)

    assert not srv.pane_belongs_to(pane, session)


# ---------------- blocked dirs and repos

@pytest.mark.parametrize("p", [
    "/home/you/repos/zebra-notes", "/home/you/repos/zebra_kitchen/src", "/home/you/repos/zebra",
    "/home/you/repos/Zebra-Garden", "-home-you-repos-zebra-notes",
    "https://github.com/example-org/zebra-garden.git", "git@github.com:example-org/zebra-kitchen.git",
    "https://github.com/example-org/zebra/pull/3", "zebra-notes:0.1",
])
def test_blocked_paths_excluded(p):
    assert path_excluded(p)


@pytest.mark.parametrize("p", [
    "/home/you/repos/swift-app", "/home/you/repos/software", "/home/you/answers",
    "/home/you/repos/claude-grokbot-bridge", "-home-you-repos-claude-grokbot-bridge", "/srv/profiles/one",
])
def test_other_paths_allowed(p):
    assert not path_excluded(p)


def _git(path, remote):
    (path / ".git").mkdir(parents=True)
    (path / ".git" / "config").write_text(f'[remote "origin"]\n\turl = {remote}\n')
    return path


def test_blocked_sessions_never_listed_or_read(roots, tmp_path):
    claude, codex = roots
    make_claude(claude, str(tmp_path / "zebra-notes"), A, "hi", "yo")
    make_codex(codex, str(tmp_path / "zebra_kitchen" / "app"), B, "hi", "yo")
    # innocent dir name, but the remote is a blocked repo
    repo = _git(tmp_path / "plain-copy", "git@github.com:example-org/zebra-garden.git")
    make_claude(claude, str(repo), "cccccccc-cccc-cccc-cccc-cccccccccccc", "hi", "yo")
    make_claude(claude, str(tmp_path / "fine"), "dddddddd-dddd-dddd-dddd-dddddddddddd", "hi", "yo")
    repos = (str(tmp_path), str(repo))
    ids = {s.id for s in S.list_sessions([claude], [codex], None, repos=repos)}
    assert ids == {"claude:dddddddd-dddd-dddd-dddd-dddddddddddd"}
    for sid in (f"claude:{A}", f"codex:{B}", "claude:cccccccc-cccc-cccc-cccc-cccccccccccc"):
        assert S.find_session(sid, [claude], [codex], repos) is None


def test_blocked_encoded_project_dir_skipped(roots, tmp_path):
    claude, codex = roots
    p = make_claude(claude, str(tmp_path / "fine"), A, "hi", "yo")
    p.parent.rename(claude / "-home-you-repos-zebra-notes")
    assert S.list_sessions([claude], [codex], None, repos=(str(tmp_path),)) == []


def test_blocked_pane_dropped(monkeypatch, pane_repo):
    from claude_grokbot_bridge import tmux
    blocked_cwd = pane_repo / "zebra-notes"
    ok_cwd = pane_repo / "ok"
    blocked_cwd.mkdir()
    ok_cwd.mkdir()
    monkeypatch.setattr(tmux, "tmux_available", lambda: True)

    run = subprocess.run

    def run_with_fake_panes(cmd, *args, **kwargs):
        if cmd[:2] == ["tmux", "list-panes"]:
            stdout = (f"zebra-notes:0.0\t111\t{blocked_cwd}\t%1\t0\t0\n"
                      f"ok:0.0\t222\t{ok_cwd}\t%2\t0\t0\n")
            return subprocess.CompletedProcess(cmd, 0, stdout=stdout)
        return run(cmd, *args, **kwargs)

    monkeypatch.setattr(tmux.subprocess, "run", run_with_fake_panes)
    monkeypatch.setattr(tmux, "_proc_children", lambda: {})
    monkeypatch.setattr(tmux, "_find_agent", lambda pid, kids: ("claude", pid))
    monkeypatch.setattr(tmux, "_cmdline", lambda pid: ["claude"])
    monkeypatch.setattr(tmux, "_start_time", lambda pid: None)
    monkeypatch.setattr(tmux, "_agent_cwd", lambda pid: str({111: blocked_cwd, 222: ok_cwd}[pid]))
    assert [p.target for p in tmux.list_agent_panes()] == ["ok:0.0"]


# ---------------- env-driven host allowlist

def test_extra_host_from_env(tmp_path):
    cfg = Config.from_env(_env(tmp_path, SESSION_BRIDGE_ALLOWED_HOSTS="bridge.example.com, bridge2.example.com:443"))
    assert cfg.extra_hosts == ["bridge.example.com", "bridge2.example.com:443"]
    assert "bridge.example.com" in srv.allowed_hosts(cfg)


def test_extra_host_accepted_only_when_configured(roots):
    for extra, ok in (([], False), (["bridge.example.com"], True)):
        app, _ = srv.build_app(_cfg(roots, use_tmux=False, extra_hosts=extra))
        with TestClient(app) as c:
            r = c.post("/mcp", json=INIT, headers={**AUTH, "host": "bridge.example.com"})
            assert (r.status_code == 200) is ok, (extra, r.status_code)


@pytest.mark.parametrize("bad", ["*", "evil.com/path", "a b", "http://x.com", "x.com:99999999"])
def test_bad_host_entries_refused(tmp_path, bad):
    with pytest.raises(ConfigError):
        Config.from_env(_env(tmp_path, SESSION_BRIDGE_ALLOWED_HOSTS=bad))


def test_config_without_repos_serves_nothing(roots, tmp_path):
    claude, codex = roots
    make_claude(claude, str(tmp_path / "p"), A, "hi", "yo")
    make_codex(codex, str(tmp_path / "p"), B, "hi", "yo")
    cfg = Config(token=TOKEN, claude_dirs=[claude], codex_dirs=[codex], use_tmux=False)
    assert cfg.allowed_repos == ()
    with TestClient(srv.build_app(cfg)[0]) as c:
        assert _payload(_call(c, "list_sessions", {}))["sessions"] == []
        assert _call(c, "read_transcript", {"session_id": f"claude:{A}"}, 10).get("isError")


def test_only_sessions_in_repos(roots, tmp_path):
    claude, codex = roots
    make_claude(claude, str(tmp_path / "allowed" / "sub"), A, "hi", "yo")
    make_claude(claude, str(tmp_path / "allowed-not" / "sub"), B, "hi", "yo")  # prefix trick
    make_codex(codex, str(tmp_path / "private"), "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee", "hi", "yo")
    repos = (str(tmp_path / "allowed"),)
    assert {s.id for s in S.list_sessions([claude], [codex], None, repos=repos)} == {f"claude:{A}"}
    assert S.find_session(f"claude:{B}", [claude], [codex], repos) is None


def test_symlink_out_of_repo_denied(tmp_path):
    (tmp_path / "repo").mkdir()
    (tmp_path / "outside").mkdir()
    (tmp_path / "repo" / "link").symlink_to(tmp_path / "outside")
    repos = (str(tmp_path / "repo"),)
    assert not in_repo(str(tmp_path / "repo" / "link"), repos)
    assert in_repo(str(tmp_path / "repo" / "sub"), repos)
    assert not in_repo("relative/path", repos)
    assert not in_repo(str(tmp_path / "repo"), ())


def test_session_that_moves_outside_repo_is_hidden(roots, tmp_path):
    claude, codex = roots
    p = make_claude(claude, str(tmp_path / "allowed"), A, "hi", "yo")
    with open(p, "a") as f:
        f.write(json.dumps({"type": "user", "cwd": "/etc", "message": {"role": "user", "content": "next"}}) + "\n")
    assert S.list_sessions([claude], [codex], None, repos=(str(tmp_path / "allowed"),)) == []


@pytest.mark.parametrize("bad", ["/", "relative/dir"])
def test_bad_repos_refused(tmp_path, bad):
    with pytest.raises(ConfigError):
        Config.from_env(_env(tmp_path, SESSION_BRIDGE_ALLOWED_REPOS=bad))


def test_include_tools_ignored_over_http(roots, tmp_path):
    claude, _ = roots
    cwd = str(tmp_path / "p")
    marker = "TOOL-OUTPUT-MARKER"
    write_jsonl(claude / cwd.replace("/", "-") / f"{A}.jsonl", [
        {"type": "user", "cwd": cwd, "message": {"role": "user", "content": "list files"}},
        {"type": "assistant", "cwd": cwd, "message": {"role": "assistant", "content": [
            {"type": "text", "text": "running ls"},
            {"type": "tool_use", "id": "t", "name": "Bash", "input": {"command": f"cat {marker}"}}]}},
        {"type": "user", "cwd": cwd, "message": {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "t", "content": f"{marker} contents"}]}},
        {"type": "assistant", "cwd": cwd, "message": {"role": "assistant", "content": [{"type": "text", "text": "done"}]}},
    ])
    app, _ = srv.build_app(_cfg(roots, use_tmux=False))
    with TestClient(app) as c:
        out = _payload(_call(c, "read_transcript", {"session_id": f"claude:{A}", "include_tools": True}))
    texts = [m["text"] for m in out["messages"]]
    assert "running ls" in texts and "done" in texts
    assert marker not in json.dumps(out)


# ---------------- /events checks every field

@pytest.fixture
def ev(roots, tmp_path):
    make_claude(roots[0], str(tmp_path / "proj"), A, "hi", "yo")
    make_claude(roots[0], str(tmp_path / "zebra-notes"), B, "hi", "yo")
    app, mcp = srv.build_app(_cfg(roots, use_tmux=False, webhook_secret=WSECRET))
    with TestClient(app) as c:
        yield c, mcp


BASE_EV = {"source": "claude", "host": "server-one", "session": A, "event": "finished",
           "summary": "all good", "pr_url": "https://github.com/example-org/claude-grokbot-bridge/pull/1",
           "time": "2026-12-06T12:00:00Z"}


def _post(c, body):
    raw, h = _signed(body)
    r = c.post("/events", content=raw, headers=h)
    assert r.status_code == 200, r.text
    return r.json()["stored"]


def test_clean_event_stored(ev):
    assert _post(ev[0], BASE_EV) is True


@pytest.mark.parametrize("field,value", [
    ("summary", "merged the ProjectCodename fix"),
    ("summary", "pushed /home/you/repos/zebra-notes"),
    ("pr_url", "https://github.com/example-org/projectcodename-app/pull/4"),
    ("pr_url", "https://github.com/example-org/zebra-garden/pull/4"),
    ("session", "projectcodename-" + A),
    ("host", "projectcodename-box"),
    ("host", "zebra-box"),
    ("time", "projectcodename"),
])
def test_every_field_checked(ev, field, value):
    c, mcp = ev
    assert _post(c, {**BASE_EV, field: value}) is False
    assert len(mcp._bridge_events) == 0


def test_event_for_unlisted_session_not_stored(ev):
    c, mcp = ev
    assert _post(c, {**BASE_EV, "session": B}) is False  # session lives in a blocked folder
    assert _post(c, {**BASE_EV, "session": "ffffffff-ffff-ffff-ffff-ffffffffffff"}) is False  # unknown
    assert len(mcp._bridge_events) == 0


def test_non_string_fields_rejected(ev):
    raw, h = _signed({**BASE_EV, "summary": {"nested": "x"}})
    assert ev[0].post("/events", content=raw, headers=h).status_code == 400


def test_hook_drops_blocked_fields(tmp_path, monkeypatch):
    from claude_grokbot_bridge import notify
    monkeypatch.setenv("SESSION_BRIDGE_HOST_LABEL", "server-one")
    projects = tmp_path / "projects"
    transcript = make_claude(projects, str(make_repo(tmp_path)), A, "hi", "done")
    monkeypatch.setenv("SESSION_BRIDGE_CLAUDE_DIRS", str(projects))
    monkeypatch.setenv("SESSION_BRIDGE_ALLOWED_REPOS", str(tmp_path))
    base = {"session_id": A, "cwd": str(tmp_path), "hook_event_name": "Notification", "message": "waiting",
            "transcript_path": str(transcript)}
    assert notify.build_event("claude", base) is not None
    assert notify.build_event("claude", {**base, "cwd": str(tmp_path / "zebra-notes")}) is None
    assert notify.build_event("claude", {**base, "transcript_path": "/p/-home-you-repos-zebra-x/a.jsonl"}) is None
    assert notify.build_event("claude", {**base, "session_id": "projectcodename"}) is None
    monkeypatch.setenv("SESSION_BRIDGE_HOST_LABEL", "zebra-host")
    assert notify.build_event("claude", base) is None


# ---------------- send off by default, hard-disable

def test_send_off_by_default(tmp_path):
    assert Config(token=TOKEN).enable_send is False
    cfg = Config.from_env(_env(tmp_path))
    assert not cfg.send_enabled
    names = {t.name for t in srv.build_mcp(cfg)._tool_manager.list_tools()}
    assert "send_message" not in names


def test_env_example_defaults_off():
    text = open(os.path.join(REPO, ".env.example")).read()
    assert "SESSION_BRIDGE_ENABLE_SEND=0" in text
    assert "SESSION_BRIDGE_ENABLE_SEND=1" not in text


@pytest.mark.parametrize("extra,on", [
    ({"SESSION_BRIDGE_ENABLE_SEND": "1"}, False),  # no send token
    ({"SESSION_BRIDGE_ENABLE_SEND": "1", "SESSION_BRIDGE_SEND_TOKEN": SEND_TOKEN}, True),
    ({"SESSION_BRIDGE_ENABLE_SEND": "1", "SESSION_BRIDGE_SEND_TOKEN": SEND_TOKEN,
      "SESSION_BRIDGE_DISABLE_SEND": "1"}, False),  # hard kill switch wins
    ({"SESSION_BRIDGE_ENABLE_SEND": "yes please", "SESSION_BRIDGE_SEND_TOKEN": SEND_TOKEN}, False),
])
def test_send_enable_matrix(tmp_path, extra, on):
    cfg = Config.from_env(_env(tmp_path, **extra))
    assert cfg.send_enabled is on
    names = {t.name for t in srv.build_mcp(cfg)._tool_manager.list_tools()}
    assert ("send_message" in names) is on


def test_deploy_files_do_not_turn_send_on():
    out = subprocess.run(["grep", "-rnE", r"^[^#]*SESSION_BRIDGE_ENABLE_SEND=1", os.path.join(REPO, "deploy")],
                         capture_output=True, text=True).stdout
    assert out == ""
