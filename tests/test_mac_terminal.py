import os
from types import SimpleNamespace
import subprocess

import pytest
from starlette.testclient import TestClient

from claude_grokbot_bridge import mac_terminal as mac, server, tmux
from tests.conftest import make_claude
from tests.test_connector import SEND_AUTH, call
from tests.test_server import A, SEND_TOKEN, _cfg
from tests.test_server import fake_tmux as tmux_fixture  # noqa: F401

TTY = "/dev/ttys012"
TEXT = """Please check '" \\ $(echo hi); & `date`
next line ✓"""


@pytest.fixture
def live(monkeypatch, roots, tmp_path):
    path = make_claude(roots[0], str(tmp_path), A, "hello", "answer")
    session = server.S.find_session(
        "claude:" + A, *roots_as_dirs(roots), (str(tmp_path),)
    )
    state = SimpleNamespace(
        session=session,
        repos=(str(tmp_path),),
        device=TTY,
        stat="S+",
        exe="claude",
        argv=["claude", "--resume", A],
        calls=[],
        path=path,
    )
    monkeypatch.setattr(
        tmux,
        "_ps",
        lambda *a: f"12 12 12 {os.geteuid()} {state.device} {state.stat}"
        if "tpgid=" in a[-1]
        else f"12 1 12 {os.geteuid()} {state.device} {state.stat} {state.exe}",
    )
    monkeypatch.setattr(tmux, "_foreground", lambda pid: True)
    monkeypatch.setattr(tmux, "_cmdline", lambda pid: state.argv)
    monkeypatch.setattr(tmux, "_agent_cwd", lambda pid: str(tmp_path))
    monkeypatch.setattr(tmux, "_start_time", lambda pid: 123)
    return state


def roots_as_dirs(roots):
    return [roots[0]], [roots[1]]


@pytest.mark.parametrize("bundle,app,script", mac._APPS)
def test_terminal_delivery(live, monkeypatch, bundle, app, script):
    def run(args, **kw):
        assert args[0] == "/usr/bin/osascript" and not kw.get("shell")
        live.calls.append(args)
        return subprocess.CompletedProcess(
            args, 0, [bundle, "found", "sent"][len(live.calls) - 1], ""
        )

    monkeypatch.setattr(subprocess, "run", run)
    assert mac.send(live.session, live.repos, TEXT, True)["terminal"] == app
    identity = "claude" if app == "Terminal.app" else "12"
    assert live.calls == [
        ["/usr/bin/osascript", "-l", "JavaScript", "-e", mac._RUNNING],
        ["/usr/bin/osascript", "-e", script, TTY, identity, ""],
        [
            "/usr/bin/osascript",
            "-e",
            script,
            TTY,
            identity,
            "\x1b[200~" + TEXT + "\x1b[201~",
        ],
    ]
    assert "is not running" in script and "is wanted" in script
    assert (
        "do script payload in t"
        if app == "Terminal.app"
        else "tell s to write text payload"
    ) in script
    assert "activate" not in script and "System Events" not in script


@pytest.mark.parametrize(
    "device", ["??", "/dev/tty0", "/dev/ttys0;id", "/dev/ttys１２", "/dev/ttys1/.."]
)
def test_bad_device(live, device):
    live.device = device
    assert mac._target(live.session, live.repos) is None


@pytest.mark.parametrize(
    "exe,stat",
    [
        ("bash", "S+"),
        ("zsh", "S+"),
        ("vim", "R+"),
        ("ssh", "S+"),
        ("claude", "S"),
        ("claude", "T+"),
    ],
)
def test_foreground_refusal(live, exe, stat):
    live.exe, live.stat = exe, stat
    assert mac._target(live.session, live.repos) is None


@pytest.mark.parametrize("node", [True, False])
def test_codex_identity(live, node):
    live.session.source = "codex"
    live.argv = (["node", "/opt/bin/codex.js"] if node else ["codex"]) + ["resume", A]
    live.exe = live.argv[0]
    assert mac._target(live.session, live.repos) == (TTY, 12, 123, live.exe, "12")
    live.argv[-1] = "wrong"
    assert mac._target(live.session, live.repos) is None


@pytest.mark.parametrize(
    "error", ["-1743", "Not authorized to send Apple events", "-25211"]
)
def test_permissions(live, monkeypatch, error):
    monkeypatch.setattr(
        subprocess, "run", lambda *a, **k: subprocess.CompletedProcess([], 1, "", error)
    )
    msg = mac.send(live.session, live.repos, TEXT, True)["error"]
    assert "System Settings -> Privacy & Security -> Automation" in msg
    assert "Accessibility" in msg and "Python" in msg


@pytest.mark.parametrize("found", [True, False])
def test_probe_recheck(live, monkeypatch, found):
    def script(*args):
        if args[-1] == mac._RUNNING:
            return "com.apple.Terminal"
        assert args[-1] == ""
        live.exe = "bash"
        return "found" if found else "missing"

    monkeypatch.setattr(mac, "_script", script)
    assert mac.send(live.session, live.repos, TEXT, True)["code"] == (
        "changed" if found else "unmatched_tty"
    )


@pytest.mark.usefixtures("blocked")
@pytest.mark.parametrize("cwd", ["projectcodename-project", "outside"])
def test_denied_before_discovery(roots, tmp_path, monkeypatch, cwd):
    make_claude(roots[0], str(tmp_path / cwd), A, "hello", "answer")
    repos = (str(tmp_path if cwd != "outside" else tmp_path / "allowed"),)
    app, _ = server.build_app(
        _cfg(roots, allowed_repos=repos, enable_send=True, send_token=SEND_TOKEN)
    )
    with TestClient(app) as client:
        monkeypatch.setattr(server, "sys", SimpleNamespace(platform="darwin"))
        monkeypatch.setattr(
            subprocess, "run", lambda *a, **k: pytest.fail("unexpected process")
        )
        monkeypatch.setattr(
            tmux, "tmux_available", lambda: pytest.fail("unexpected discovery")
        )
        assert call(
            client, "send_to_session", SEND_AUTH, session_id="claude:" + A, text="hello"
        )["isError"]


def test_mac_http(live, roots, monkeypatch):
    app, _ = server.build_app(
        _cfg(roots, use_tmux=False, enable_send=True, send_token=SEND_TOKEN)
    )
    with TestClient(app) as client:
        monkeypatch.setattr(server, "sys", SimpleNamespace(platform="darwin"))
        live.exe = "bash"

        def send(text):
            return call(
                client,
                "send_to_session",
                SEND_AUTH,
                session_id="claude:" + A,
                text=text,
            )

        for text in (
            "hi\0",
            "hi\n!shell",
            "hi\x1b",
            "exit",
            ":q", ":q!", ":wq", ":wq!",
            "hi\n :Q ", " :Q! ", " :WQ ", " :WQ! \nnext",
            "QUIT  ",
            " Exit ",
            "quit\nid",
            "hi\nexit",
        ):
            assert send(text)["isError"]
        assert "structuredContent" in send("check the exit code and quit behavior of :q! and :wq")
        result = send(TEXT)["structuredContent"]
        assert not result["ok"] and all(
            x in result["error"] for x in ("tmux", "Terminal.app", "iTerm2", "desktop")
        )
        live.exe = "claude"
        replies = iter(["com.apple.Terminal", "found", "sent"])
        monkeypatch.setattr(mac, "_script", lambda *a: next(replies))
        assert send(TEXT)["structuredContent"]["ok"]


def test_open_transcript(live, monkeypatch):
    live.argv = ["claude"]

    def run(args, **kw):
        assert args[0] == "/usr/sbin/lsof" and args[-1] == str(live.path)
        return subprocess.CompletedProcess(args, 0, f"p12\nn{live.path}\n", "")

    monkeypatch.setattr(subprocess, "run", run)
    assert mac._target(live.session, live.repos) == (TTY, 12, 123, live.exe, "12")


def test_tmux_first(live, roots, monkeypatch, fake_tmux):
    state, sent = fake_tmux
    cwd = live.repos[0]
    state["panes"] = [
        tmux.Pane("panel:0.0", 1, cwd, "claude", 2, cwd, f"claude --resume {A}")
    ]
    app, _ = server.build_app(_cfg(roots, enable_send=True, send_token=SEND_TOKEN))
    with TestClient(app) as client:
        monkeypatch.setattr(server, "sys", SimpleNamespace(platform="darwin"))
        monkeypatch.setattr(mac, "send", lambda *a: pytest.fail("unexpected fallback"))
        args = dict(session_id="claude:" + A, text="continue")
        assert call(client, "send_to_session", SEND_AUTH, **args)["structuredContent"][
            "ok"
        ]
        assert call(
            client, "send_to_session", SEND_AUTH, **args, tmux_target="wrong:0.0"
        )["isError"]
    assert sent == [("panel:0.0", "continue")]


@pytest.mark.parametrize(
    "path,valid",
    [
        ("~/.local/share/claude/versions/2.1.45", True),
        ("/usr/local/bin/claude", True),
        ("/other/versions/2.1.45", False),
        ("/bin/sh", False),
    ],
)
def test_versioned_claude(live, path, valid):
    live.exe = "2.1.45"
    live.argv[0] = path
    assert bool(mac._target(live.session, live.repos)) == valid


@pytest.mark.parametrize(
    "parent,group,unique", [(12, 12, True), (1, 12, False), (12, 13, False)]
)
def test_codex_tree(live, monkeypatch, parent, group, unique):
    live.session.source = "codex"
    uid = os.geteuid()
    rows = f"12 1 12 {uid} {TTY} S+ node\n13 {parent} {group} {uid} {TTY} S+ codex-aarch64-ap"
    monkeypatch.setattr(tmux, "_ps", lambda *a: rows)
    monkeypatch.setattr(
        tmux,
        "_cmdline",
        lambda pid: (
            (
                ["node", "/opt/bin/codex.js"]
                if pid == 12
                else ["/opt/bin/codex-aarch64-apple-darwin"]
            )
            + ["resume", A]
        ),
    )
    target = mac._target(live.session, live.repos)
    assert target == ((TTY, 13, 123, "codex-aarch64-ap", "12") if unique else None)


@pytest.mark.parametrize("bundle,app,script", mac._APPS)
def test_job_mismatch(live, monkeypatch, bundle, app, script):
    check, write = (
        ("processes of t", "do script")
        if app == "Terminal.app"
        else ('variable named "jobPid"', "write text")
    )
    assert script.index(check) < script.index('return "mismatch"') < script.index(write)
    replies = iter([bundle, "found", "mismatch"])
    monkeypatch.setattr(mac, "_script", lambda *args: next(replies))
    assert mac.send(live.session, live.repos, TEXT, True)["code"] == "changed"


def test_invalid_index(live, monkeypatch):
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: subprocess.CompletedProcess([], 1, "", "Invalid index (-1719)"),
    )
    assert mac.send(live.session, live.repos, TEXT, True)["code"] == "unconfirmed"


def test_probe_fallback(live, monkeypatch):
    def script(*args):
        if args[-1] == mac._RUNNING:
            return "\n".join(row[0] for row in mac._APPS)
        if args[1] == mac._TERMINAL:
            assert not args[-1]
            raise PermissionError
        return "sent" if args[-1] else "found"

    monkeypatch.setattr(mac, "_script", script)
    assert mac.send(live.session, live.repos, TEXT, True)["terminal"] == "iTerm2"


def test_symlink_transcript(live, monkeypatch, tmp_path):
    link = tmp_path / "linked"
    link.symlink_to(live.path.parent)
    live.session.path = str(link / live.path.name)
    live.argv = ["claude"]
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: subprocess.CompletedProcess([], 0, f"n{live.path}\n", ""),
    )
    assert mac._target(live.session, live.repos)


@pytest.mark.parametrize("job,allowed", [("12", True), ("13", True), ("1", False), ("14", False)])
def test_iterm_foreground_job(live, monkeypatch, job, allowed):
    original_ps = tmux._ps
    uid = os.geteuid()

    def ps(*args):
        if "tpgid=" not in args[-1]:
            return original_ps(*args)
        return (
            f"12 12 12 {uid} {TTY} S+\n"  # CLI
            f"13 12 12 {uid} ttys012 S+\n"  # caffeinate
            f"1 1 12 {uid} {TTY} S\n"  # shell
            f"14 12 12 {uid} ttys013 S+"
        )

    def script(*args):
        if args[-1] == mac._RUNNING:
            return "com.googlecode.iterm2"
        if not args[-1]:
            return "found"
        assert "(currentJob as text) is not in jobPids" in args[1]
        return "sent" if job in args[-2].splitlines() else "mismatch"

    monkeypatch.setattr(tmux, "_ps", ps)
    monkeypatch.setattr(mac, "_script", script)
    result = mac.send(live.session, live.repos, TEXT, True)
    assert result["ok"] is allowed
    if not allowed:
        assert result["code"] == "changed"


def test_iterm_cli_lost_foreground(live, monkeypatch):
    replies = iter(["com.googlecode.iterm2", "found"])
    monkeypatch.setattr(mac, "_script", lambda *args: next(replies))
    original_ps = tmux._ps
    monkeypatch.setattr(
        tmux, "_ps", lambda *args: original_ps(*args).replace("12 12 12 ", "12 12 1 ")
    )
    assert mac.send(live.session, live.repos, TEXT, True)["code"] == "changed"
