import asyncio
import errno
import io
import json
import os
import select
import sys
import threading
import time
import tty
from pathlib import Path
from unittest.mock import Mock

import httpx
import pytest
from mcp.server.fastmcp.exceptions import ToolError

from claude_grokbot_bridge import cloud, exclude, server
from claude_grokbot_bridge.config import Config
from claude_grokbot_bridge.federation import Peer, SEND_TOKEN_HEADER
from .conftest import key, make_repo, TOKEN

pytestmark = pytest.mark.usefixtures("blocked")


@pytest.fixture
def cfg(tmp_path):
    return Config(
        token=TOKEN,
        host_label="server-one",
        login="alice",
        enable_cloud=True,
        enable_send=True,
        send_token=key("s"),
        allowed_repos=(str(make_repo(tmp_path)),),
    )


@pytest.fixture
def run(monkeypatch):
    runner = Mock()
    monkeypatch.setattr(cloud, "run", runner)
    return runner


@pytest.mark.parametrize("env", [None, "env_1"])
def test_claude(cfg, run, env):
    svc = cloud.Service(cfg)
    url = cloud.CLAUDE + "session_01ABCDEF123456789098765432"
    run.return_value = "Started " + url + "\n"
    assert (
        svc.call("claude_cloud_start", prompt="task", env_id=env, cwd=cfg.allowed_repos[0])["session_id"]
        == "session_01ABCDEF123456789098765432"
    )
    assert run.call_args.args[0] == ["claude", "--cloud", "task"] + (
        ["--environment", env] if env else []
    )
    run.return_value = json.dumps(
        dict(ok=True, session_id="session_01ABCDEF123456789098765432", url=url + "?from=cli")
    )
    for sid in ("session_01ABCDEF123456789098765432", url):
        result = svc.call("claude_cloud_steer", session_id=sid, prompt="next")
        assert result == dict(status="queued", session_id=url.rsplit("/", 1)[1], url=url)
        assert run.call_args.args[0] == [
            "claude",
            "-p",
            "next",
            "--cloud",
            "session_01ABCDEF123456789098765432",
            "--output-format",
            "json",
        ]


@pytest.mark.parametrize("env", [None, "env-123"])
@pytest.mark.parametrize("resume", [False, True])
def test_codex(cfg, run, env, resume):
    url = "https://chatgpt.com/codex/tasks/thread_1"
    run.side_effect = [
        "codex-cli 0.179.0",
        "\n".join(
            map(
                json.dumps,
                [
                    dict(type="thread.started", thread_id="thread_1", url=url),
                    dict(
                        type="item.completed",
                        item=dict(type="agent_message", text="done"),
                    ),
                    dict(type="turn.completed"),
                ],
            )
        ),
    ]
    result = cloud.Service(cfg).call(
        "codex_cloud_resume" if resume else "codex_cloud_start",
        prompt="test $literal",
        env_id=env,
        session_id="thread_1" if resume else None,
    )
    assert "-c" not in run.call_args.args[0]
    warning = result.pop("warning")
    assert "local Grok Bot MCP" in warning and "report back automatically" in warning
    assert result == dict(
        session_id="thread_1", url=url, message="done", status="completed"
    )
    assert run.call_args.args[0] == ["codex", "exec"] + (
        ["resume"] if resume else []
    ) + ["--cloud", "--json"] + (["--env", env] if env else []) + (
        ["thread_1"] if resume else []
    ) + ["--", "test $literal"]


@pytest.mark.parametrize("version", ["codex-cli 0.174.9", "unknown"])
def test_version(run, version):
    run.return_value = version
    with pytest.raises(ValueError, match="0.175.0"):
        cloud.cloud("/", False, "test")
    assert run.call_count == 1


@pytest.mark.parametrize(
    "bad",
    [
        "--flag",
        "a;b",
        "x\n",
        "https://evil.test/code/x",
        cloud.CLAUDE + "id?x",
        "project-codename",
        "x|sh",
        "../x",
    ],
)
def test_ids(run, bad):
    for claude in (True, False):
        for arg in ("env_id", "session_id"):
            with pytest.raises(ValueError):
                cloud.cloud("/", claude, "task", **{arg: bad})
    run.assert_not_called()


def test_paths(cfg, run, tmp_path):
    nested = make_repo(tmp_path / "nested")
    named = tmp_path / "zebra-app"
    named.mkdir()
    link = tmp_path / "link"
    link.symlink_to(tmp_path.parent)
    for cwd in (nested, named, link, tmp_path.parent):
        for tool in ("claude_remote_start", "codex_cloud_start"):
            with pytest.raises(ValueError):
                cloud.Service(cfg).call(tool, cwd=str(cwd))
    with pytest.raises(ValueError):
        cloud.cloud("/", True, "--help")
    run.assert_not_called()


@pytest.mark.parametrize(
    "args",
    [
        dict(spawn="bad"),
        dict(permission_mode="bypassPermissions"),
        dict(name="--flag"),
        dict(settings="/etc/passwd"),
        dict(session_id="x", continue_session=True),
    ],
)
def test_bad_options(cfg, args):
    with pytest.raises(ValueError):
        cloud.remote_args(cfg, **args)


def test_remote(cfg, tmp_path, monkeypatch):
    settings = tmp_path / "trusted.json"
    settings.write_text("{}")
    cfg.remote_settings = str(settings)
    proc = Mock(pid=123, stdout=io.BytesIO(b"https://claude.ai/code/session_1\n"))
    proc.poll.return_value = None
    launch = Mock(return_value=proc)
    monkeypatch.setattr(cloud, "launch", launch)
    kill = Mock()
    monkeypatch.setattr(cloud.os, "killpg", kill)
    svc = cloud.Service(cfg)
    row = svc.call(
        "claude_remote_start",
        cwd=str(tmp_path),
        settings=str(settings),
        session_id="session_1",
        spawn="session",
        permission_mode="plan",
        name="Test",
        session_name_prefix="Example",
    )
    assert launch.call_args.args[0] == [
        "claude",
        "remote-control",
        "--session-id",
        "session_1",
        "--name",
        "Test",
        "--remote-control-session-name-prefix",
        "Example",
        "--spawn",
        "session",
        "--permission-mode",
        "plan",
        "--settings",
        str(settings),
    ]
    assert "--continue" in cloud.remote_args(cfg, continue_session=True)
    assert row["status"] == "running" and row["url"] == cloud.CLAUDE + "session_1"
    assert svc.call("claude_remote_list")["sessions"] == [row]
    assert svc.call("claude_remote_status", handle=row["handle"]) == row
    with pytest.raises(ValueError):
        svc.call("claude_remote_stop", handle="123")
    kill.assert_not_called()
    svc.call("claude_remote_stop", handle=row["handle"])
    kill.assert_called_once_with(123, cloud.signal.SIGTERM)
    assert not svc.call("claude_remote_list")["sessions"]


@pytest.mark.parametrize(
    "script,error",
    [
        ("import time;time.sleep(3)", "timed out"),
        ("exit(3)", "failed"),
        ("print('x'*1100000)", "too large"),
    ],
)
def test_runner(tmp_path, script, error, monkeypatch):
    monkeypatch.setenv("SESSION_BRIDGE_TOKEN", TOKEN)
    with pytest.raises(ValueError, match=error) as exc:
        cloud.run(
            [sys.executable, "-c", f"print('{TOKEN}');" + script],
            tmp_path,
            0.2 if "sleep" in script else 3,
        )
    assert TOKEN not in str(exc.value)
    assert (
        cloud.run(
            [
                sys.executable,
                "-c",
                "import os;print(os.getenv('SESSION_BRIDGE_TOKEN'))",
            ],
            tmp_path,
        )
        == "None\n"
    )


def test_registration(cfg, monkeypatch, run):
    mcp = server.build_mcp(cfg)
    args = dict(prompt="hello", cwd=cfg.allowed_repos[0])
    with pytest.raises(Exception, match="Send-Token"):
        asyncio.run(mcp.call_tool("claude_cloud_start", args))
    monkeypatch.setattr(server, "_send_token_ok", lambda *_: True)
    run.return_value = cloud.CLAUDE + "session_1"
    asyncio.run(mcp.call_tool("claude_cloud_start", args))
    run.assert_called_once()
    peer = Peer("server-one", "bob", "http://localhost", TOKEN, key("w"))
    assert (
        peer._request("claude_remote_stop", {})[0][SEND_TOKEN_HEADER] == peer.send_token
    )
    cfg.peers = (peer,)
    call = Mock(return_value={"status": "submitted"})
    monkeypatch.setattr(Peer, "call", call)
    asyncio.run(server.build_mcp(cfg).call_tool("claude_cloud_start", dict(args, worker=peer.label)))
    call.assert_called_once_with(
        "claude_cloud_start", dict(args, env_id=None)
    )
    with pytest.raises(ToolError, match="unconfigured worker"):
        asyncio.run(server.build_mcp(cfg).call_tool("claude_cloud_start", dict(args, worker="server-one/carol")))
    cfg.enable_cloud = False
    assert not cloud.TOOLS.intersection(
        t.name for t in asyncio.run(server.build_mcp(cfg).list_tools())
    )


def test_task_links_and_errors(cfg, run):
    sid = "task_" + "ab" * 16
    url = "https://chatgpt.com/codex/tasks/" + sid
    data = dict(session_id=sid, url=url)
    assert cloud.safe_result(data, cfg.credentials) == data
    assert (
        cloud.safe_result({"url": cloud.CLAUDE + TOKEN}, cfg.credentials)["url"] is None
    )
    run.side_effect = [
        "codex-cli 0.180.0",
        json.dumps({"type": "turn.failed", "error": TOKEN}),
    ]
    with pytest.raises(ValueError, match="turn failed") as exc:
        cloud.Service(cfg).call("codex_cloud_start", prompt="task")
    assert TOKEN not in str(exc.value)


def test_settings_escape(cfg, tmp_path):
    outside = tmp_path.parent / "outside.json"
    outside.write_text("{}")
    link = tmp_path / "settings.json"
    link.symlink_to(outside)
    for path in (outside, link):
        cfg.remote_settings = str(path)
        with pytest.raises(ValueError):
            cloud.remote_args(cfg, settings=str(path))


def test_excluded_worker(cfg):
    cfg.login = "project-codename"
    assert not cloud.TOOLS.intersection(
        t.name for t in asyncio.run(server.build_mcp(cfg).list_tools())
    )


def test_codex_minimum_version(cfg, run):
    run.side_effect = [
        "codex-cli 0.175.0",
        json.dumps(dict(type="thread.started", thread_id="thread_1")),
    ]
    result = cloud.Service(cfg).call("codex_cloud_start", prompt="task")
    assert result["session_id"] == "thread_1"
    assert [call.args[0][:2] for call in run.call_args_list] == [
        ["codex", "--version"],
        ["codex", "exec"],
    ]


def test_remote_handle_limit_and_exit(cfg, monkeypatch):
    processes = [Mock(stdout=io.BytesIO()) for _ in range(17)]
    for proc in processes:
        proc.poll.return_value = None
    launch = Mock(side_effect=processes)
    monkeypatch.setattr(cloud, "launch", launch)
    svc = cloud.Service(cfg)

    def start():
        return svc.call("claude_remote_start", cwd=cfg.allowed_repos[0])

    rows = [start() for _ in range(16)]
    assert len({row["handle"] for row in rows}) == 16
    with pytest.raises(ValueError, match="stop a managed session first"):
        start()
    assert launch.call_count == 16
    assert svc.call("claude_remote_list")["sessions"] == rows

    handle = rows[0]["handle"]
    processes[0].poll.return_value = 0
    assert svc.call("claude_remote_status", handle=handle)["status"] == "exited"
    svc.call("claude_remote_stop", handle=handle)
    with pytest.raises(ValueError, match="unknown managed session"):
        svc.call("claude_remote_status", handle=handle)
    replacement = start()
    assert replacement["status"] == "running"
    assert svc.call("claude_remote_list")["sessions"] == rows[1:] + [replacement]


def test_cloud_message_truncation(cfg, run):
    prefix = "word " * 3199 + "café!"
    assert len(prefix) == 16000
    run.side_effect = [
        "codex-cli 0.180.0",
        json.dumps(dict(type="result", result=prefix + "overflow")),
    ]
    result = cloud.Service(cfg).call(
        "codex_cloud_resume", session_id="thread_1", prompt="next"
    )
    assert result["message"] == prefix


def test_gateway_codex_upgrade_and_timeout(cfg, monkeypatch):
    peer = Peer("server-one", "bob", "http://localhost", TOKEN, key("w"))
    cfg.peers = (peer,)
    monkeypatch.setattr(server, "_send_token_ok", lambda *_: True)
    timeouts = {}

    def respond(client, request, **kwargs):
        tool = json.loads(request.content)["params"]["name"]
        timeouts[tool] = request.extensions["timeout"]["read"]
        error = dict(isError=True, content=[dict(type="text", text=cloud.CODEX_UPGRADE)])
        return httpx.Response(200, request=request, json={"result": error})

    monkeypatch.setattr(httpx.Client, "send", respond)
    args = dict(worker="server-one/bob", prompt="task")
    with pytest.raises(ToolError) as exc:
        asyncio.run(server.build_mcp(cfg).call_tool("codex_cloud_start", args))
    assert cloud.CODEX_UPGRADE in str(exc.value)
    with pytest.raises(ValueError) as direct:
        peer.call("recent_events", {})
    assert str(direct.value) == "worker refused the session operation"
    assert timeouts == {"codex_cloud_start": 140, "recent_events": 15}


def test_cloud_preserves_repo_prompt_and_profile_exclusions(cfg, monkeypatch, tmp_path):
    real_launch = cloud.launch
    launch = Mock()
    monkeypatch.setattr(cloud, "launch", launch)
    svc = cloud.Service(cfg)
    with pytest.raises(ValueError, match="outside the allowed folders"):
        svc.call("claude_remote_start", cwd=str(tmp_path.parent))
    with pytest.raises(ValueError, match="invalid cloud prompt"):
        svc.call("claude_cloud_start", prompt="Work on Project Codename", cwd=cfg.allowed_repos[0])
    launch.assert_not_called()
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "project-codename"))
    popen = Mock()
    monkeypatch.setattr(cloud.subprocess, "Popen", popen)
    with pytest.raises(ValueError, match="excluded CLI profile"):
        real_launch(["codex", "--version"], cfg.allowed_repos[0])
    popen.assert_not_called()


def test_cli_keeps_provided_codex_home(tmp_path, monkeypatch):
    monkeypatch.setenv("CODEX_HOME", str(tmp_path))
    assert cloud.run([
        sys.executable, "-c", "import os; print(os.environ['CODEX_HOME'])",
    ], tmp_path).strip() == str(tmp_path)


@pytest.mark.parametrize("outcome", ["link", "no link", "echo", "local id", "sign-in", "timeout"])
def test_claude_start_uses_bounded_pty(cfg, tmp_path, monkeypatch, outcome):
    cli = tmp_path / "claude"
    cli.write_text(f"""#!{sys.executable}
import json
import os
import sys
import time
assert all(os.isatty(fd) for fd in (0, 1, 2))
assert sys.argv[1] == "--cloud"
outcome = {outcome!r}
if outcome == "link":
    print("https://claude.ai/code/session_", end="", flush=True)
    time.sleep(0.03)
    print("abc123?from=cli", flush=True)
    time.sleep(5)
elif outcome == "echo":
    print(sys.argv[2])
elif outcome == "local id":
    print(json.dumps({{"type": "result", "session_id": "session_local"}}))
elif outcome == "sign-in":
    print("You must be logged in to use Claude Code", file=sys.stderr)
    sys.exit(1)
elif outcome == "timeout":
    time.sleep(5)
""")
    cli.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path) + ":/usr/bin:/bin")
    run = cloud.run
    def bounded(argv, cwd, **kwargs):
        return run(argv, cwd, 0.5, **kwargs)
    monkeypatch.setattr(cloud, "run", bounded)
    svc = cloud.Service(cfg)
    prompt = "Read https://claude.ai/code/session_echo123" if outcome == "echo" else "task"
    if outcome == "link":
        assert svc.call("claude_cloud_start", prompt=prompt, cwd=cfg.allowed_repos[0]) == {
            "status": "submitted",
            "session_id": "session_abc123",
            "url": cloud.CLAUDE + "session_abc123",
        }
    else:
        expected = {"sign-in": cloud.SIGN_IN, "timeout": cloud.CLI_TIMEOUT}.get(
            outcome, cloud.NO_CLOUD_LINK
        )
        with pytest.raises(ValueError, match=expected):
            svc.call("claude_cloud_start", prompt=prompt, cwd=cfg.allowed_repos[0])


@pytest.mark.parametrize(("event", "message"), [
    (dict(type="result", session_id="session_1"), cloud.NO_CLOUD_ACK),
    (dict(ok=True, session_id="session_2", url=cloud.CLAUDE + "session_2"), cloud.NO_CLOUD_ACK),
    (dict(ok=True, session_id="session_1", url="https://example.test/"), cloud.NO_CLOUD_ACK),
    (dict(ok=False, session_id="session_1", error="session not found " + TOKEN),
     "cloud session is unavailable or archived"),
])
def test_claude_steer_requires_cloud_ack(cfg, run, event, message):
    run.return_value = json.dumps(event)
    with pytest.raises(ValueError) as exc:
        cloud.Service(cfg).call("claude_cloud_steer", session_id="session_1", prompt="next")
    assert str(exc.value) == message


@pytest.mark.parametrize(("stderr", "expected"), [
    ("Cloud requires sign-in", cloud.SIGN_IN),
    ("--cloud requires an interactive terminal", cloud.INTERACTIVE),
    ("Branch branch-123 is not on GitHub", "current branch is unavailable on GitHub"),
    ("network failure", cloud.CLI_FAILED),
])
def test_stderr_maps_to_fixed_cli_error(tmp_path, stderr, expected):
    with pytest.raises(ValueError) as exc:
        cloud.run([
            sys.executable, "-c",
            f"import sys; sys.stderr.write({stderr + ' ' + TOKEN!r}); sys.exit(1)",
        ], tmp_path)
    assert str(exc.value) == expected


def test_worker_and_federation_keep_only_fixed_errors(cfg, monkeypatch, tmp_path):
    original_run = cloud.run
    monkeypatch.setattr(server, "_send_token_ok", lambda *_: True)
    peer = Peer("server-one", "bob", "http://localhost", TOKEN, key("w"))
    mcp = server.build_mcp(cfg)
    tool = "claude_cloud_start"
    args = dict(prompt="task", cwd=cfg.allowed_repos[0])
    for reason in (cloud.SIGN_IN, cloud.INTERACTIVE, cloud.CLI_TIMEOUT, cloud.NO_CLOUD_LINK):
        monkeypatch.setattr(cloud, "run", Mock(side_effect=ValueError(reason)))
        with pytest.raises(ToolError) as worker:
            asyncio.run(mcp.call_tool(tool, args))
        assert str(worker.value) == reason
        for text in (reason, f"Error executing tool {tool}: {reason}", reason + " " + TOKEN):
            def respond(client, request, **kwargs):
                result = dict(isError=True, content=[dict(type="text", text=text)])
                return httpx.Response(200, request=request, json={"result": result})
            monkeypatch.setattr(httpx.Client, "send", respond)
            with pytest.raises(ValueError) as gateway:
                peer.call(tool, args)
            assert str(gateway.value) == (
                "worker refused the session operation" if TOKEN in text else reason
            )
    with pytest.raises(ToolError) as worker:
        asyncio.run(mcp.call_tool(tool, dict(args, cwd=str(tmp_path.parent))))
    assert str(worker.value) == "working directory outside the allowed folders"

    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(ValueError) as missing:
        original_run(["nonexistent-test-cli"], cfg.allowed_repos[0])
    assert str(missing.value) == cloud.CLI_MISSING


TRUST_ERROR = "folder not trusted by Claude yet: choose a trusted folder"


@pytest.mark.parametrize(("first", "last"), [
    ("Trust this ", "folder?"),
    ("Trust\x1b[1Cthis\x1b[1C", "folder?"),
    ("Quick safety check: is this a project you created ", "or one you trust?"),
])
def test_trust_dialog_stops_pty_cli_without_answering(cfg, tmp_path, monkeypatch, first, last):
    cli = tmp_path / "claude"
    stopped = tmp_path / "stopped"
    cli.write_text(f"""#!{sys.executable}
import os
from pathlib import Path
import select
import signal
import sys
import time
import tty
tty.setraw(0)
def stop(*args):
    Path({str(stopped)!r}).write_text(f"{{os.getpid()}} {{bool(select.select([0], [], [], 0)[0])}}")
    sys.exit(0)
signal.signal(signal.SIGTERM, stop)
print({first!r} + "\\x1b[1m", end="", flush=True)
time.sleep(0.03)
print({last!r} + "\\x1b[0m\\r", flush=True)
time.sleep(30)
""")
    cli.chmod(0o700)
    monkeypatch.setenv("PATH", str(tmp_path) + ":/usr/bin:/bin")
    run = cloud.run
    monkeypatch.setattr(cloud, "run", lambda argv, cwd, **kw: run(argv, cwd, 2, **kw))
    start = time.monotonic()
    with pytest.raises(ValueError) as exc:
        cloud.Service(cfg).call("claude_cloud_start", prompt="task", cwd=cfg.allowed_repos[0])
    assert str(exc.value) == TRUST_ERROR
    assert time.monotonic() - start < 1.5
    pid, answered = stopped.read_text().split()
    assert answered == "False"
    with pytest.raises(ProcessLookupError):
        os.kill(int(pid), 0)


def test_trust_error_passes_worker_and_federation(cfg, monkeypatch):
    monkeypatch.setattr(server, "_send_token_ok", lambda *_: True)
    monkeypatch.setattr(cloud, "run", Mock(side_effect=ValueError(TRUST_ERROR)))
    tool = "claude_cloud_start"
    args = dict(prompt="task", cwd=cfg.allowed_repos[0])
    with pytest.raises(ToolError) as worker:
        asyncio.run(server.build_mcp(cfg).call_tool(tool, args))

    def respond(client, request, **kwargs):
        result = dict(isError=True, content=[dict(type="text", text=str(worker.value))])
        return httpx.Response(200, request=request, json={"result": result})

    monkeypatch.setattr(httpx.Client, "send", respond)
    peer = Peer("server-one", cfg.login, "http://localhost", TOKEN, key("w"))
    with pytest.raises(ValueError) as gateway:
        peer.call(tool, args)
    assert str(gateway.value) == TRUST_ERROR


FOLDER_REQUIRED = "choose a folder: no repository was given"


@pytest.mark.parametrize("cwd_args", [{}, {"cwd": None}])
def test_claude_start_requires_folder_before_launch(cfg, tmp_path, monkeypatch, run, cwd_args):
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path))
    (tmp_path / ".claude.json").write_text(json.dumps({"projects": {
        cfg.allowed_repos[0]: {"hasTrustDialogAccepted": True}
    }}))
    run.return_value = cloud.CLAUDE + "session_test"
    with pytest.raises(ValueError, match=FOLDER_REQUIRED):
        cloud.Service(cfg).call("claude_cloud_start", prompt="task", **cwd_args)
    run.assert_not_called()


def test_missing_folder_passes_worker_and_federation(cfg, monkeypatch, run):
    monkeypatch.setattr(server, "_send_token_ok", lambda *_: True)
    run.return_value = cloud.CLAUDE + "session_test"
    tool = "claude_cloud_start"
    args = dict(prompt="task", cwd=None)
    with pytest.raises(ToolError, match=FOLDER_REQUIRED) as worker:
        asyncio.run(server.build_mcp(cfg).call_tool(tool, args))
    run.assert_not_called()

    def respond(client, request, **kwargs):
        result = dict(isError=True, content=[dict(type="text", text=str(worker.value))])
        return httpx.Response(200, request=request, json={"result": result})

    monkeypatch.setattr(httpx.Client, "send", respond)
    peer = Peer("server-one", cfg.login, "http://localhost", TOKEN, key("w"))
    with pytest.raises(ValueError) as gateway:
        peer.call(tool, args)
    assert str(gateway.value) == FOLDER_REQUIRED


def test_other_operations_keep_default_folder(cfg, tmp_path, monkeypatch, run):
    first = cfg.allowed_repos[0]
    explicit = str(make_repo(tmp_path / "explicit"))
    cfg.allowed_repos += (explicit,)
    svc = cloud.Service(cfg)
    sid = "session_test"
    url = cloud.CLAUDE + sid
    run.return_value = url
    svc.call("claude_cloud_start", prompt="task", cwd=explicit)
    assert run.call_args.args[1] == explicit
    run.return_value = json.dumps(dict(ok=True, session_id=sid, url=url))
    svc.call("claude_cloud_steer", prompt="task", session_id=sid)
    assert run.call_args.args[1] == first
    for action, args in [("start", {}), ("resume", {"session_id": "thread_1"})]:
        run.side_effect = ["codex-cli 0.180.0", '{"thread_id":"thread_1"}']
        svc.call(f"codex_cloud_{action}", prompt="task", **args)
        assert run.call_args.args[1] == first
    remote = Mock()
    remote.return_value.info.return_value = {"status": "running"}
    monkeypatch.setattr(cloud, "Remote", remote)
    svc.call("claude_remote_start", cwd=None)
    assert remote.call_args.args[1] == first


def assert_gone(*pids):
    deadline = time.monotonic() + 3
    while alive := [pid for pid in pids if process_running(pid)]:
        assert time.monotonic() < deadline, f"left running: {alive}"
        time.sleep(0.01)


def process_running(pid):
    try:
        # An exited orphan stays a zombie until the host's init collects it.
        return Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0] != "Z"
    except (FileNotFoundError, ProcessLookupError):
        return False


@pytest.fixture
def terminal(monkeypatch):
    """Record PTY descriptors and whether the CLI side had input when the bridge closed it."""
    opened = []
    unread = []
    real_openpty, real_close = cloud.pty.openpty, os.close

    def openpty():
        master, slave = real_openpty()
        tty.setraw(slave)
        opened.append((master, slave, os.dup(slave)))
        return master, slave

    def close(fd):
        # Closing the master discards queued input, so look just before that.
        for master, _, spare in opened:
            if fd == master:
                unread.append(bool(select.select([spare], [], [], 0.1)[0]))
        real_close(fd)

    monkeypatch.setattr(cloud.pty, "openpty", openpty)
    monkeypatch.setattr(os, "close", close)
    yield opened, unread
    for *_, spare in opened:
        real_close(spare)


def assert_terminal_untouched_and_closed(terminal):
    [(master, slave, _)], unread = terminal
    assert unread == [False]
    for fd in (master, slave):
        with pytest.raises(OSError) as closed:
            os.fstat(fd)
        assert closed.value.errno == errno.EBADF


def fake_cli(tmp_path, ending):
    """A CLI that starts a child in its process group, reports both PIDs, then ends."""
    cli = tmp_path / "fake-cli"
    pids = tmp_path / "pids"
    cli.write_text(f"""#!{sys.executable}
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
quiet = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
def child(**options):
    process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], **options)
    Path({str(pids)!r}).write_text(f"{{os.getpid()}} {{process.pid}}")
{ending}
""")
    cli.chmod(0o700)
    return [str(cli)], lambda: [int(pid) for pid in pids.read_text().split()]


@pytest.mark.parametrize("prompt", [None, "task"], ids=["pipes", "terminal"])
@pytest.mark.parametrize("ending", [
    "child(**quiet); time.sleep(30)",
    "signal.signal(signal.SIGTERM, signal.SIG_IGN); child(**quiet); time.sleep(30)",
], ids=["stops", "ignores-sigterm"])
def test_timeout_stops_cli_process_group(tmp_path, terminal, prompt, ending):
    argv, pids = fake_cli(tmp_path, ending)
    with pytest.raises(ValueError) as exc:
        cloud.run(argv, tmp_path, 1, cloud_start_prompt=prompt)
    assert str(exc.value) == cloud.CLI_TIMEOUT
    assert_gone(*pids())
    if prompt:
        assert_terminal_untouched_and_closed(terminal)


@pytest.mark.parametrize("prompt", [None, "task"], ids=["pipes", "terminal"])
@pytest.mark.parametrize("problem", ["missing", "not executable"])
def test_failed_launch_leaves_no_process_or_terminal(tmp_path, monkeypatch, terminal, prompt, problem):
    cli = tmp_path / "fake-cli"
    if problem == "not executable":
        cli.write_text("#!/bin/sh\n")
        cli.chmod(0o600)
    stopped = Mock()
    monkeypatch.setattr(cloud, "terminate", stopped)
    with pytest.raises(ValueError) as exc:
        cloud.run([str(cli)], tmp_path, 1, cloud_start_prompt=prompt)
    assert str(exc.value) == cloud.CLI_MISSING
    stopped.assert_not_called()
    children = Path(f"/proc/self/task/{threading.get_native_id()}/children")
    assert not children.read_text().split()
    if prompt:
        assert_terminal_untouched_and_closed(terminal)


@pytest.mark.parametrize("prompt", [None, "task"], ids=["pipes", "terminal"])
@pytest.mark.parametrize(("ending", "error"), [
    ("child(**quiet); sys.exit(3)", cloud.CLI_FAILED),
    ("child(**quiet)", None),
    ("child()", cloud.CLI_TIMEOUT),
], ids=["cli-failed", "cli-succeeded", "child-holds-output"])
def test_child_left_by_exited_cli_is_stopped(tmp_path, prompt, ending, error):
    argv, pids = fake_cli(tmp_path, ending)
    if prompt and error == cloud.CLI_TIMEOUT:
        # Ignore the hangup sent when the PTY session leader exits.
        argv, pids = fake_cli(tmp_path, "signal.signal(signal.SIGHUP, signal.SIG_IGN); " + ending)
    if error:
        with pytest.raises(ValueError) as exc:
            cloud.run(argv, tmp_path, 1, cloud_start_prompt=prompt)
        assert str(exc.value) == error
    else:
        cloud.run(argv, tmp_path, 1, cloud_start_prompt=prompt)
    assert_gone(*pids())


@pytest.mark.parametrize("prompt", [None, "task"], ids=["pipes", "terminal"])
def test_descendants_ignoring_sigterm_are_killed_after_cli_exits(tmp_path, prompt):
    pids = tmp_path / "pids"
    ignore = "import signal; signal.signal(signal.SIGTERM, signal.SIG_IGN); signal.signal(signal.SIGHUP, signal.SIG_IGN); "
    grandchild = ignore + "print(1, flush=True); import time; time.sleep(30)"
    child = ignore + f"""
import os, subprocess, sys, time
process = subprocess.Popen([sys.executable, "-c", {grandchild!r}], stdout=subprocess.PIPE)
process.stdout.readline()
print(os.getpid(), process.pid, flush=True)
time.sleep(30)
"""
    # The CLI exits only once both descendants ignore the signal.
    cli = f"""
import subprocess, sys
from pathlib import Path
process = subprocess.Popen(
    [sys.executable, "-c", {child!r}],
    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
)
Path({str(pids)!r}).write_bytes(process.stdout.readline())
"""
    cloud.run([sys.executable, "-c", cli], tmp_path, 10, cloud_start_prompt=prompt)
    left = [int(pid) for pid in pids.read_text().split()]
    assert len(left) == 2
    try:
        assert_gone(*left)
    finally:
        for pid in left:
            if process_running(pid):
                try:
                    os.kill(pid, cloud.signal.SIGKILL)
                except ProcessLookupError:
                    pass


@pytest.mark.parametrize("path", ["local_123", "session123", "session_ok/more", "session_ok/"])
def test_start_refuses_other_code_links(cfg, run, path):
    run.return_value = f"Started {cloud.CLAUDE}{path}\n"
    with pytest.raises(ValueError) as exc:
        cloud.Service(cfg).call("claude_cloud_start", prompt="task", cwd=cfg.allowed_repos[0])
    assert str(exc.value) == cloud.NO_CLOUD_LINK


def test_start_accepts_cse_link(cfg, run):
    run.return_value = f"Started {cloud.CLAUDE}cse_123\n"
    assert cloud.Service(cfg).call(
        "claude_cloud_start", prompt="task", cwd=cfg.allowed_repos[0]
    ) == {"status": "submitted", "session_id": "cse_123", "url": cloud.CLAUDE + "cse_123"}


@pytest.mark.parametrize("change", [
    {"ok": None},
    {"session_id": "session_2"},
    {"url": cloud.CLAUDE + "session_2"},
], ids=["missing-ok", "wrong-session-id", "url-for-another-session"])
def test_steer_is_queued_only_for_a_complete_ack(cfg, run, change):
    ack = dict(ok=True, session_id="session_1", url=cloud.CLAUDE + "session_1")
    svc = cloud.Service(cfg)
    run.return_value = json.dumps(ack)
    assert svc.call("claude_cloud_steer", session_id="session_1", prompt="next")["status"] == "queued"
    # Only one field is wrong, so each check has to do its own work.
    run.return_value = json.dumps({k: v for k, v in (ack | change).items() if v is not None})
    with pytest.raises(ValueError) as exc:
        svc.call("claude_cloud_steer", session_id="session_1", prompt="next")
    assert str(exc.value) == cloud.NO_CLOUD_ACK


def test_unlisted_worker_error_is_generic(cfg, monkeypatch):
    monkeypatch.setattr(server, "_send_token_ok", lambda *_: True)
    path = "/home/you/.claude/private.json"
    monkeypatch.setattr(cloud, "run", Mock(side_effect=ValueError(f"cannot read {path} with {TOKEN}")))
    with pytest.raises(ToolError) as exc:
        asyncio.run(server.build_mcp(cfg).call_tool("claude_cloud_start", dict(
            prompt="task", cwd=cfg.allowed_repos[0],
        )))
    assert str(exc.value) == "worker refused the session operation"
    assert path not in str(exc.value) and TOKEN not in str(exc.value)


def trust_dialog(question="Trust this folder?", answer="Yes, I trust this folder"):
    """The screen Claude 2.1.357 draws, with cursor moves in place of spaces."""
    def line(text, column=2):
        moves = []
        for word in text.split():
            moves.append(f"\x1b[{column}G{word}")
            column += len(word) + 1
        return "".join(moves) + "\r\r\n"
    return (
        "\x1b[?25l\r\r\n" + "\u2500" * 160 + "\r\r\n" + line(question) + "\r\r\n"
        + line("/home/you/project") + "\r\r\n" + line("Files here can run code without asking.")
        + "\r\r\n" + line("\u276f No, exit") + line(answer, 4) + "\r\r\n"
        + line("enter to confirm \u00b7 esc to cancel")
    )


@pytest.fixture
def start_claude(cfg, tmp_path, monkeypatch):
    """Start a cloud session with a Claude CLI that prints these chunks, then waits."""
    def start(prompt, *chunks):
        cli = tmp_path / "claude"
        cli.write_text(f"""#!{sys.executable}
import sys
import time
for chunk in {chunks!r}:
    sys.stdout.buffer.write(chunk.encode())
    sys.stdout.buffer.flush()
    time.sleep(0.03)
time.sleep(30)
""")
        cli.chmod(0o700)
        monkeypatch.setenv("PATH", str(tmp_path) + ":/usr/bin:/bin")
        real = cloud.run
        with monkeypatch.context() as patch:
            patch.setattr(cloud, "run", lambda argv, cwd, **kw: real(argv, cwd, 5, **kw))
            return cloud.Service(cfg).call("claude_cloud_start", prompt=prompt, cwd=cfg.allowed_repos[0])
    return start


STARTED = f"Started {cloud.CLAUDE}session_abc123\r\n"


@pytest.mark.parametrize(("prompt", "chunks"), [
    ("Explain the Trust this folder? message", ["> Explain the Trust this folder? message\r\n"]),
    ("Explain the Trust this repository? message", ["> Explain the Trust this repository? message\r\n"]),
    ("Trust this folder?", ["> Trust this folder?\r\n"]),
    ("Trust this folder? Say why", ["Trust this folder?", " Say why\r\n"]),
    ("Why does it ask Trust this repository? Say why",
     ["\u2502 > Why does it ask \u2502\r\n\u2502 Trust this repository? \u2502\r\n\u2502 Say why \u2502\r\n"]),
    ("Explain Trust this folder? now",
     ["\x1b[2GExplain\x1b[10GTrust\x1b[16Gthis\x1b[21Gfolder?\x1b[29Gnow\r\r\n"]),
    ("Trust this repository?", ["\x1b[2GTrust\x1b[8Gthis\x1b[13Grepository?\r\r\n"]),
    ("Why Quick safety check: is this a project you created or one you trust? Say",
     ["Why Quick safety check: is this a project you created or one you trust? Say\r\n"]),
    ("task", ['Docs: Claude asks "Trust this folder?" in a new folder.\r\n']),
    ("task", ["In a new folder Claude asks: Trust this folder?\r\n"]),
    ("task", ['"Trust this repository?" is explained in the docs.\r\n']),
    ("task", ["Docs:\x1b[7GTrust\x1b[13Gthis\x1b[18Gfolder?\x1b[26Gis\x1b[29Ga\x1b[31Gprompt.\r\r\n"]),
], ids=["folder", "repository", "whole-prompt", "split-echo", "wrapped-box", "cursor-spaced-folder",
        "cursor-spaced-repository", "safety-check", "docs-folder", "docs-line-end", "docs-repository", "docs-cursor-spaced"])
def test_quoted_trust_question_does_not_block_a_valid_link(start_claude, prompt, chunks):
    assert start_claude(prompt, *chunks, STARTED) == {
        "status": "submitted", "session_id": "session_abc123", "url": cloud.CLAUDE + "session_abc123",
    }


@pytest.mark.parametrize("echoed", [False, True], ids=["dialog-only", "after-echo"])
@pytest.mark.parametrize(("prompt", "dialog"), [
    ("task", trust_dialog()),
    ("this", trust_dialog()),
    ("Explain the Trust this folder? message", trust_dialog()),
    ("Trust this folder?", trust_dialog()),
    ("Yes, I trust this folder", trust_dialog()),
    ("Trust this repository?", trust_dialog("Trust this repository?", "Yes, I trust this repository")),
    ("task", trust_dialog("Trust this repository and your home folder?",
                          "Yes, I trust this repository and my home folder")),
    ("Explain Trust this folder? to me", "Trust this folder?\r\n"),
    ("Explain Trust this repository? to me", "Trust this repository?\r\n"),
], ids=["plain", "part-of-question", "quoted", "same-question", "same-answer", "same-repository",
        "home-folder", "heading-only-folder", "heading-only-repository"])
def test_real_trust_dialog_is_refused_whatever_the_prompt_says(start_claude, prompt, dialog, echoed):
    start = time.monotonic()
    with pytest.raises(ValueError) as exc:
        start_claude(prompt, *([f"> {prompt}\r\n"] if echoed else []), dialog)
    assert str(exc.value) == TRUST_ERROR
    assert time.monotonic() - start < 3


def test_group_disappears_during_kill(monkeypatch):
    proc = Mock(pid=123)
    proc.poll.return_value = None
    proc.wait.side_effect = [cloud.subprocess.TimeoutExpired("cli", 3), 0]
    monkeypatch.setattr(cloud.os, "killpg", Mock(side_effect=[None, ProcessLookupError(), ProcessLookupError()]))
    cloud.stop_group(proc)
    assert proc.wait.call_count == 2


@pytest.mark.parametrize("action", ["start", "resume"])
def test_static_warning_bypasses_blocklist(cfg, run, action):
    exclude.set_blocklist(exclude.Blocklist.build(["connector"]))
    run.side_effect = ["codex-cli 0.180.0", '{"thread_id":"thread_1"}']
    args = {"session_id": "thread_1"} if action == "resume" else {}
    result = cloud.Service(cfg).call(f"codex_cloud_{action}", prompt="task", **args)
    assert result["session_id"] == "thread_1"
    assert "connector" in result["warning"]
