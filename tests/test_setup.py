"""./setup.sh, doctor and uninstall, run for real in a throwaway home folder."""

import hmac
import json
import os
import pty
import re
import select
import signal
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import httpx
import pytest

from claude_grokbot_bridge import doctor as doctor_module
from claude_grokbot_bridge import setup as installer
from tests.conftest import make_claude, make_repo

ROOT = Path(__file__).resolve().parents[1]
A = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
HOOK = "https://hooks.example.com/my-bot"


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Home:
    def __init__(self, path):
        self.path = path
        self.config = path / ".config/claude-grokbot-bridge"
        self.units = path / ".config/systemd/user"
        self.ports = (free_port(), free_port())
        tools = path / "bin"
        tools.mkdir(parents=True)
        self.tool("systemctl", f"exec {sys.executable} {ROOT}/tests/fake_systemctl.py \"$@\"")
        self.tool("loginctl", 'echo "$@" >> "$HOME/loginctl.log"; '
                  '[ "$1" = show-user ] && { [ -e "$HOME/linger" ] && echo yes || echo no; exit 0; }; '
                  '[ -e "$HOME/no-linger" ] && exit 1; touch "$HOME/linger"')
        self.tool("claude", 'printf "%s\\n" "$*" >> "$HOME/claude.log"')
        self.app = make_repo(path / "projects/app")
        make_claude(path / ".claude/projects", str(self.app), A, "hello", "answer")

    def tool(self, name, body):
        file = self.path / "bin" / name
        file.write_text(f"#!/bin/sh\n{body}\n")
        file.chmod(0o755)

    def run(self, *args, **extra):
        env = {"HOME": str(self.path), "PATH": f"{self.path}/bin:/usr/local/bin:/usr/bin:/bin",
               "XDG_RUNTIME_DIR": str(self.path), **extra}
        return subprocess.run([str(ROOT / "setup.sh"), *map(str, args)], env=env, capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=90)

    def setup(self, *args, **extra):
        return self.run("--yes", "--no-install", "--sessions-port", self.ports[0], "--messages-port", self.ports[1],
                        *args, **extra)

    def files(self):
        return {str(p.relative_to(self.path)): (p.read_bytes() if p.is_file() else None, p.stat().st_mode)
                for p in sorted(self.path.rglob("*")) if not p.name.endswith((".log", ".pid"))}

    def keys(self):
        return {p.stem: p.read_text().strip() for p in (self.config / "keys").glob("*.key")}

    def log(self, name):
        path = self.path / f"{name}.log"
        return path.read_text() if path.exists() else ""


@pytest.fixture
def home(tmp_path):
    home = Home(tmp_path / "home" / "you")
    yield home
    for pid in home.path.glob("*.pid"):
        try:
            os.kill(int(pid.read_text()), signal.SIGKILL)
        except ProcessLookupError:
            pass


def test_dry_run_changes_nothing(home):
    before = home.files()
    # Without --no-install too: a dry run must not install anything either.
    result = home.run("--yes", "--dry-run", "--folder", home.app, "--allow-send", "--bot", "my-bot",
                      "--webhook-url", HOOK, "--connect-claude")
    assert result.returncode == 0, result.stderr
    assert "would create" in result.stdout and "Nothing was changed" in result.stdout
    assert "would run: uv sync" in result.stdout
    assert home.files() == before
    assert "enable" not in home.log("systemctl") and "enable-linger" not in home.log("loginctl")
    assert not home.log("claude")


def test_full_setup_doctor_rerun_rotate_and_uninstall(home):
    result = home.setup("--folder", home.app, "--allow-send", "--events", "--bot", "my-bot", "--webhook-url", HOOK,
                        "--connect-claude", "--connect-codex")
    assert result.returncode == 0, result.stdout + result.stderr
    keys = home.keys()
    assert set(keys) == {"sessions", "send", "events", "reply", "claude-claude", "webhook-my-bot"}
    assert len(set(keys.values())) == 6 and all(re.fullmatch("[0-9a-f]{64}", k) for k in keys.values())
    # Private files, private folders, no key on screen or in any log or command.
    for path in home.config.rglob("*"):
        mode = path.stat().st_mode & 0o777
        assert mode == (0o700 if path.is_dir() or path.name.startswith("claude-headers") else 0o600), path
    assert home.config.stat().st_mode & 0o777 == 0o700
    seen = result.stdout + result.stderr + home.log("systemctl") + home.log("claude")
    seen += "".join(p.read_text() for p in home.units.glob("*"))
    assert not any(k in seen for k in keys.values())
    assert "keys/sessions.key" in result.stdout
    assert "enable-linger" in home.log("loginctl")

    # Claude Code gets its header from the private file.
    entry = json.loads(re.search(r"mcp add-json --scope user grokbot (\{.*\})", home.log("claude"))[1])
    header = subprocess.run(["sh", "-c", entry["headersHelper"]], capture_output=True, text=True, check=True).stdout
    assert json.loads(header) == {"Authorization": f"Bearer {keys['claude-claude']}"}
    assert entry["url"] == f"http://127.0.0.1:{home.ports[1]}/mcp"

    # Both services run, refuse strangers, and the doctor agrees.
    for port in home.ports:
        assert httpx.post(f"http://127.0.0.1:{port}/mcp", json={}).status_code == 401
    doctor = home.run("doctor")
    assert doctor.returncode == 0, doctor.stdout
    assert "Codex MCP server 'grokbot' is configured" in doctor.stdout
    for line in ("1 session(s) visible in 1 allowed folder(s)", "typing needs its own second key",
                 "account 'claude' may write to: my-bot", "the reply path works here", "No problems found."):
        assert line in doctor.stdout
    assert not any(k in doctor.stdout + doctor.stderr for k in keys.values())

    # Running again keeps every key and earlier answer.
    before = home.files()
    again = home.run("--yes", "--no-install")
    assert again.returncode == 0 and home.files() == before

    rotated = home.run("--yes", "--no-install", "--rotate-keys")
    assert rotated.returncode == 0 and "The keys are new" in rotated.stdout
    assert "signing secret is new too, for: my-bot" in rotated.stdout and "NOT replaced" not in rotated.stdout
    new = home.keys()
    assert set(new) == set(keys) and not set(new.values()) & set(keys.values())
    assert not any(k in rotated.stdout + rotated.stderr for k in (*keys.values(), *new.values()))
    # The settings the services read hold the new secrets too.
    targets = json.loads((home.config / "messages.json").read_text())["targets"]
    assert targets["my-bot"]["webhook_secret"] == new["webhook-my-bot"]
    assert new["events"] in (home.config / "hooks.env").read_text()
    assert home.run("doctor").returncode == 0

    shown = home.run("--yes", "--no-install", "--show-keys")
    assert home.keys()["sessions"] in shown.stdout

    preview = home.run("uninstall", "--dry-run")
    assert preview.returncode == 0 and home.config.exists() and "would remove" in preview.stdout
    removed = home.run("uninstall", "--yes")
    assert removed.returncode == 0, removed.stderr
    assert not home.config.exists() and not list(home.units.glob("*"))
    assert not (home.path / ".local/state/claude-grokbot-bridge").exists()
    assert "mcp remove --scope user grokbot" in home.log("claude")
    assert (ROOT / "src").exists() and home.app.exists()
    for port in home.ports:
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", port), 1)


def test_defaults_are_closed(home):
    result = home.setup("--no-service")
    assert result.returncode == 0, result.stderr
    text = (home.config / "sessions.env").read_text()
    assert "SESSION_BRIDGE_ENABLE_SEND=0" in text and "SESSION_BRIDGE_ALLOWED_REPOS=\n" in text
    assert "send" not in home.keys() and "events" not in home.keys()
    assert json.loads((home.config / "messages.json").read_text())["targets"] == {}
    assert "No folder is allowed" in result.stdout and "Typing into sessions: off" in result.stdout
    assert not home.units.exists() and "NOT installed" in result.stdout


def test_changing_answers_removes_what_is_no_longer_needed(home):
    assert home.setup("--no-service", "--folder", home.app, "--allow-send", "--events", "--bot", "my-bot",
                      "--webhook-url", HOOK, "--address", "bridge.example.com").returncode == 0
    assert "SESSION_BRIDGE_ALLOWED_HOSTS=bridge.example.com\n" in (home.config / "sessions.env").read_text()
    assert "PUBLIC_URL=https://bridge.example.com\n" in (home.config / "messages.env").read_text()
    assert home.run("--yes", "--no-install", "--no-send", "--no-events", "--local-only").returncode == 0
    assert set(home.keys()) == {"sessions", "reply", "claude-claude", "webhook-my-bot"}
    assert not (home.config / "hooks.env").exists()
    assert home.run("--yes", "--no-install", "--direction", "sessions").returncode == 0
    assert set(home.keys()) == {"sessions"} and not (home.config / "messages.json").exists()


def test_two_accounts_stay_apart(home):
    assert home.setup("--no-service", "--account", "claude", "--account", "work", "--bot", "my-bot",
                      "--webhook-url", HOOK, "--allow-account", "work").returncode == 0
    config = json.loads((home.config / "messages.json").read_text())
    assert config["targets"]["my-bot"]["allowed_accounts"] == ["work"]
    assert config["accounts"]["claude"]["token"] != config["accounts"]["work"]["token"]


def test_webhook_secret_from_a_file(home):
    secret = home.path / "secret.txt"
    secret.write_text("whsec_" + "9fK2mQ7xR4tB8vN1\n")
    args = ("--no-service", "--bot", "my-bot", "--webhook-url", HOOK, "--webhook-secret-file", secret)
    result = home.setup(*args)
    assert result.returncode == 0 and "9fK2mQ" not in result.stdout + result.stderr
    assert home.keys()["webhook-my-bot"] == "whsec_" + "9fK2mQ7xR4tB8vN1"
    secret.write_text("changeme-changeme")
    result = home.setup(*args)
    assert result.returncode == 1 and "placeholder" in result.stderr


GIVEN = "whsec_" + "9fK2mQ7xR4tB8vN1"
GIVEN_2 = "whsec_" + "3hT6wZ1pL8cY5dJ0"


def supplied_bot(home):
    """One bot whose secret came from Grok Bot, and one whose secret setup made."""
    file = home.path / "secret.txt"
    file.write_text(GIVEN)
    assert home.setup("--no-service", "--bot", "given-bot", "--webhook-url", HOOK,
                      "--webhook-secret-file", file).returncode == 0
    assert home.run("--yes", "--no-install", "--bot", "made-bot", "--webhook-url", HOOK).returncode == 0
    return file


def test_rotate_keeps_a_supplied_secret_and_says_so(home):
    file = supplied_bot(home)
    before, files = home.keys(), home.files()
    preview = home.run("--yes", "--no-install", "--rotate-keys", "--dry-run")
    assert "NOT replaced: the signing secret for given-bot" in preview.stdout and home.files() == files

    result = home.run("--yes", "--no-install", "--rotate-keys")
    assert result.returncode == 0, result.stderr
    after = home.keys()
    assert {name for name in before if before[name] == after[name]} == {"webhook-given-bot"}
    assert "signing secret is new too, for: made-bot." in result.stdout
    assert "NOT replaced: the signing secret for given-bot" in result.stdout
    assert "--bot given-bot --webhook-secret-file FILE" in result.stdout and GIVEN not in result.stdout

    # The printed way to change it works, also together with --rotate-keys.
    file.write_text(GIVEN_2)
    result = home.run("--yes", "--no-install", "--rotate-keys", "--bot", "given-bot", "--webhook-secret-file", file)
    assert result.returncode == 0 and "NOT replaced" not in result.stdout
    assert home.keys()["webhook-given-bot"] == GIVEN_2
    targets = json.loads((home.config / "messages.json").read_text())["targets"]
    assert targets["given-bot"]["webhook_secret"] == GIVEN_2


def test_a_secret_of_unknown_origin_is_kept(home):
    assert home.setup("--no-service", "--bot", "my-bot", "--webhook-url", HOOK).returncode == 0
    saved = home.config / "setup.json"
    choices = json.loads(saved.read_text())
    del choices["bots"]["my-bot"]["secret_from"]
    saved.write_text(json.dumps(choices))
    before = home.keys()
    result = home.run("--yes", "--no-install", "--rotate-keys")
    assert result.returncode == 0 and "NOT replaced: the signing secret for my-bot" in result.stdout
    assert home.keys()["webhook-my-bot"] == before["webhook-my-bot"] and home.keys()["reply"] != before["reply"]


@pytest.mark.parametrize("damage, reason", [
    (lambda key: key.unlink(), "is missing"),
    (lambda key: key.write_text("changeme-changeme"), "looks like a placeholder"),
])
def test_a_bad_supplied_secret_stops_before_any_change(home, damage, reason):
    """Setup cannot make this one, so it must not swap in its own or stop halfway through new keys."""
    file = supplied_bot(home)
    damage(home.config / "keys/webhook-given-bot.key")
    before = home.files()
    result = home.run("--yes", "--no-install", "--rotate-keys")
    assert result.returncode == 1 and reason in result.stderr and home.files() == before
    assert "--bot given-bot --webhook-secret-file FILE" in result.stderr and "changeme" not in result.stderr
    assert home.run("--yes", "--no-install", "--bot", "given-bot", "--webhook-secret-file", file).returncode == 0


@pytest.mark.parametrize("args, reason", [
    (("--folder", "/"), "too broad"),
    (("--folder", "/nonexistent/app"), "not a folder"),
    (("--address", "http://bridge.example.com"), "must look like https"),
    (("--address", "https://bridge.example.com/mcp"), "must look like https"),
    (("--bot", "my-bot", "--webhook-url", "http://hooks.example.com"), "must start with https"),
    (("--bot", "bad name", "--webhook-url", HOOK), "not a usable name"),
    (("--bot", "my-bot"), "needs --webhook-url"),
    (("--webhook-url", HOOK), "need --bot"),
    (("--remove-bot", "nobody"), "no bot named"),
])
def test_bad_answers_stop_before_any_change(home, args, reason):
    result = home.setup(*args)
    assert result.returncode == 1 and reason in result.stderr
    assert not home.config.exists()


def test_weak_or_shared_key_files_are_handled(home):
    assert home.setup("--no-service").returncode == 0
    key = home.config / "keys/sessions.key"
    key.chmod(0o644)
    result = home.run("--yes", "--no-install")
    assert result.returncode == 0 and "other logins may have read" in result.stdout
    assert key.stat().st_mode & 0o777 == 0o600
    key.write_text("changeme" * 8)
    result = home.run("--yes", "--no-install")
    assert result.returncode == 1 and "--rotate-keys" in result.stderr and "changeme" not in result.stderr
    assert home.run("--yes", "--no-install", "--rotate-keys").returncode == 0


def test_questions_need_a_terminal(home):
    result = home.run()
    assert result.returncode == 1 and "--yes" in result.stderr and not home.config.exists()
    assert "--yes" in home.run("uninstall").stderr


def test_answering_the_questions(home):
    """The same setup typed by hand, including a wrong folder and a hidden secret."""
    secret = "whsec_" + "9fK2mQ7xR4tB8vN1"
    answers = [("Which way", "both"), ("project folders", "/nonexistent"), ("project folders", str(home.app)),
               ("type into your sessions", "y"), ("https address", "bridge.example.com"), ("Webhook address", HOOK),
               ("Short name", "my-bot"), ("Signing secret", secret)]
    env = {"HOME": str(home.path), "PATH": f"{home.path}/bin:/usr/local/bin:/usr/bin:/bin", "TERM": "dumb"}
    pid, terminal = pty.fork()
    if pid == 0:
        os.execve(ROOT / "setup.sh", ["setup.sh", "--no-service", "--no-install"], env)
    seen, start = "", 0
    while select.select([terminal], [], [], 30)[0]:
        try:
            chunk = os.read(terminal, 4096)
        except OSError:
            break
        if not chunk:
            break
        seen += chunk.decode(errors="replace")
        if answers and (at := seen.find(answers[0][0], start)) >= 0 and seen.rstrip(" ").endswith(":"):
            start = max(at + 1, len(seen))
            os.write(terminal, answers.pop(0)[1].encode() + b"\n")
    os.close(terminal)
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0, seen
    assert not answers and "is not a folder" in seen and secret not in seen
    assert home.keys()["webhook-my-bot"] == secret and "send" in home.keys()
    assert "Connector address: https://bridge.example.com/mcp" in seen


def test_says_so_when_services_cannot_start(home):
    (home.path / "no-systemd").touch()
    result = home.setup()
    assert result.returncode == 1 and "cannot reach its own systemd" in result.stdout
    assert (home.config / "sessions.env").exists() and not home.units.exists()


def test_says_when_sudo_is_needed(home):
    (home.path / "no-linger").touch()
    result = home.setup()
    assert result.returncode == 0 and "sudo loginctl enable-linger" in result.stdout


def test_uninstall_keeps_files_it_did_not_make(home):
    assert home.setup("--no-service").returncode == 0
    (home.config / "mine.txt").write_text("keep")
    result = home.run("uninstall", "--yes")
    assert result.returncode == 0 and (home.config / "mine.txt").read_text() == "keep"
    assert [p.name for p in home.config.iterdir()] == ["mine.txt"]


def test_local_settings_survive_and_apply(home):
    assert home.setup("--no-service", "--folder", home.app).returncode == 0
    local = home.config / "local.env"
    local.write_text("BRIDGE_BLOCKED_WORDS=project-codename\n")
    assert home.run("--yes", "--no-install").returncode == 0
    assert local.read_text() == "BRIDGE_BLOCKED_WORDS=project-codename\n"
    blocked = make_repo(home.path / "projects/project-codename")
    result = home.run("--yes", "--no-install", "--folder", blocked)
    assert result.returncode == 1 and "blocklist" in result.stderr


def test_port_in_use_is_avoided():
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        port = busy.getsockname()[1]
        assert installer.free_port(port, set()) != port


def test_unit_files_match_the_examples(tmp_path):
    for service, unit in installer.UNITS.items():
        text = installer.unit_text(service, tmp_path / "with space 100%")
        assert "/home/you" not in text and f'claude-grokbot-bridge" {service}' in text
        assert 'space 100%%"' in text and "NoNewPrivileges=yes" in text


# ---------------------------------------------------------------- doctor

def test_doctor_before_setup(home):
    result = home.run("doctor")
    assert result.returncode == 1 and "run ./setup.sh" in result.stdout


def test_doctor_explains_problems(home):
    assert home.setup("--no-service", "--folder", home.app).returncode == 0
    result = home.run("doctor")
    assert result.returncode == 1
    assert "nothing answers on 127.0.0.1" in result.stdout and "How to fix: start it" in result.stdout
    (home.config / "keys/reply.key").write_text("short")
    result = home.run("doctor")
    assert "GROKBOT_BRIDGE_REPLY_TOKEN" in result.stdout or "the reply key is too short" in result.stdout
    (home.config / "sessions.env").chmod(0o644)
    assert "0600" in home.run("doctor").stdout


def test_doctor_notices_no_folder_and_old_key(home):
    assert home.setup("--direction", "sessions").returncode == 0
    assert "no folder is allowed" in home.run("doctor").stdout
    (home.config / "keys/sessions.key").write_text(installer.new_key())
    result = home.run("doctor")
    assert result.returncode == 1 and "may still use an old key" in result.stdout


def test_doctor_points_a_bad_key_straight_to_rotate(home):
    supplied_bot(home)
    key = home.config / "keys/sessions.key"
    key.write_text("changeme" * 8)
    key.chmod(0o600)
    result = home.run("doctor")
    assert result.returncode == 1 and "looks like a placeholder" in result.stdout
    assert "How to fix: ./setup.sh --yes --rotate-keys" in result.stdout and "changeme" not in result.stdout
    # Rotating cannot replace a secret from Grok Bot, so that one gets other advice.
    config = home.config / "messages.json"
    config.write_text(config.read_text().replace(GIVEN, "changeme-changeme"))
    assert "--bot given-bot --webhook-secret-file FILE" in home.run("doctor").stdout


def test_doctor_accepts_the_rate_limit_as_a_refusal(home):
    """Many calls without a key, from doctor itself or strangers behind a tunnel, get 429. That is not an open server."""
    assert home.setup("--folder", home.app).returncode == 0
    url = f"http://127.0.0.1:{home.ports[0]}/mcp"
    assert [httpx.post(url, json={}).status_code for _ in range(12)][-1] == 429
    result = home.run("doctor")
    assert "answered without a key" not in result.stdout and "stop it now" not in result.stdout
    assert "callers without a key are refused" in result.stdout and "The right key still works" in result.stdout
    assert "1 session(s) visible" in result.stdout


class Answers(BaseHTTPRequestHandler):
    """Gives one status to callers without a key and another to callers with one."""

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(self.server.keyed if self.headers["Authorization"] else self.server.keyless)
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture
def answers():
    server = HTTPServer(("127.0.0.1", 0), Answers)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    server.address = f"http://127.0.0.1:{server.server_port}"
    yield server
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("keyless, keyed, problems, text", [
    (401, 200, 0, "works from outside and refuses callers without a key"),
    (429, 200, 0, "The right key still works"),
    (429, 429, 1, "refused the right key"),
    (200, 200, 1, "answered HTTP 200 instead of asking for a key"),
    (502, 502, 1, "answered HTTP 502"),
])
def test_doctor_judges_the_public_address(answers, capsys, keyless, keyed, problems, text):
    answers.keyless, answers.keyed = keyless, keyed
    check = doctor_module.Doctor()
    check.public(answers.address, "/mcp", "POST", 200, "a-key", {}, "/mcp to here")
    assert check.problems == problems and text in capsys.readouterr().out


@pytest.mark.parametrize("service", ["sessions", "messages"])
@pytest.mark.parametrize("keyless, text", [
    (200, "server answered without a key"), (202, "server answered without a key"),
    (400, "server answered without a key"), (503, "not working properly (HTTP 503)"),
])
def test_doctor_still_reports_an_open_local_server(home, answers, monkeypatch, capsys, service, keyless, text):
    port = "--sessions-port" if service == "sessions" else "--messages-port"
    assert home.setup("--no-service", "--direction", service, port, answers.server_port).returncode == 0
    monkeypatch.setenv("CLAUDE_GROKBOT_BRIDGE_CONFIG", str(home.config))
    answers.keyless = answers.keyed = keyless
    assert doctor_module.main([]) == 1
    out = capsys.readouterr().out
    assert text in out and "callers without a key are refused" not in out
    assert ("stop it now" in out) == (keyless < 500)


class Bot(BaseHTTPRequestHandler):
    """A local stand-in for a Grok Bot webhook routine: checks the signature, then replies."""

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        expected = "sha256=" + hmac.digest(self.server.secret.encode(), body, "sha256").hex()
        good = hmac.compare_digest(expected, self.headers["X-Webhook-Signature"])
        self.send_response(200 if good else 401)
        self.end_headers()
        if good:
            data = json.loads(body)
            self.server.received.append(data)
            httpx.post(data["reply_url"], json={"reply": "received", "final": True},
                       headers={"Authorization": f"Bearer {self.server.reply_key}"})

    def log_message(self, *args):
        pass


def test_round_trip_through_a_mock_bot(home):
    """setup -> service -> signed webhook -> bot -> reply path -> Claude, with doctor as the client."""
    server = HTTPServer(("127.0.0.1", 0), Bot)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        assert home.setup("--direction", "messages", "--bot", "my-bot", "--webhook-url", HOOK).returncode == 0
        keys = home.keys()
        server.secret, server.reply_key, server.received = keys["webhook-my-bot"], keys["reply"], []
        # Setup only accepts https webhooks, so point the finished settings at the local bot by hand.
        config = home.config / "messages.json"
        config.write_text(config.read_text().replace(HOOK, f"http://127.0.0.1:{server.server_port}/"))
        (home.config / "local.env").write_text("GROKBOT_BRIDGE_ALLOW_LOOPBACK_WEBHOOK=1\n")
        subprocess.run([str(home.path / "bin/systemctl"), "--user", "restart", installer.UNITS["messages"]],
                       env={"HOME": str(home.path), "PATH": os.environ["PATH"]}, check=True)
        assert installer.wait_for_port(home.ports[1])
        result = home.run("doctor", "--send-test", "my-bot")
        assert result.returncode == 0 and "my-bot received the message and answered" in result.stdout, result.stdout
        message, = server.received
        assert "Send `final: true` on your last reply." in message["message"]
        assert message["source_account"] == "claude" and "untrusted" in message["policy_notice"]
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("custom", [False, True])
def test_connect_codex(home, custom):
    import tomllib

    folder = home.path / ("custom home" if custom else ".codex")
    env = {"CODEX_HOME": str(folder)} if custom else {}
    config = folder / "config.toml"
    original = ""
    if custom:
        folder.mkdir(exist_ok=True)
        original = ('# keep me\nmodel = "example"\nnotes = """\n[mcp_servers.grokbot]\n"""\n'
                    '[mcp_servers.other]\ncommand = "example"\n')
        config.write_text(original + '[mcp_servers.grokbot]\nurl = "old"\n[features]\nexample = true\n')
        original += '[features]\nexample = true\n'
    args = ("--no-service", "--connect-codex", "--account", "one", "--account", "two")
    before = home.files()
    assert home.setup(*args, "--dry-run", **env).returncode == 0
    assert home.files() == before
    result = home.setup(*args, **env)
    assert result.returncode == 0, result.stderr
    text = config.read_text()
    servers = tomllib.loads(text)["mcp_servers"]
    saved = json.loads((home.config / "setup.json").read_text())
    assert saved["codex_connected"] == ["grokbot", "grokbot-two"]
    for name, account in zip(saved["codex_connected"], ("one", "two")):
        helper = home.config / f"claude-headers-{account}"
        assert servers[name] == {"url": json.loads(installer.claude_server(home.config, saved, account))["url"],
                                 "http_headers_helper": str(helper)}
        assert helper.stat().st_mode & 0o777 == 0o700
    keys = home.keys()
    assert all(value not in text for value in keys.values())
    assert home.setup(*args, **env).returncode == 0
    assert config.read_text() == text
    assert home.setup("--no-service", "--rotate-keys", **env).returncode == 0
    assert home.keys()["claude-one"] != keys["claude-one"]
    assert config.read_text() == text
    assert home.run("uninstall", "--dry-run").returncode == 0
    assert config.read_text() == text
    assert home.run("--uninstall", "--yes").returncode == 0
    assert config.read_text() == original


def test_headers_helper_strict(tmp_path):
    key = tmp_path / "key"
    helper = tmp_path / "helper"
    helper.write_text(installer.headers_script(key))
    helper.chmod(0o700)

    def run():
        return subprocess.run([helper], capture_output=True)

    for suffix in (b"", b"\n", b"\r\n"):
        key.write_bytes(b"synthetic" + suffix)
        key.chmod(0o600)
        assert json.loads(run().stdout) == {"Authorization": "Bearer synthetic"}
    for token in (b"", b"\n", b"synthetic\n\n", b"synthetic\nsecond", b"synthetic\r"):
        key.write_bytes(token)
        result = run()
        assert result.returncode and not result.stdout
    key.write_bytes(b"synthetic")
    key.chmod(0o644)
    assert run().returncode
    key.chmod(0o600)
    key.symlink_to(key.rename(tmp_path / "target"))
    assert run().returncode


@pytest.mark.parametrize("inline", [True, False])
def test_codex_requires_standalone_table_before_uninstall(home, inline):
    args = ("--no-service", "--connect-codex")
    assert home.setup(*args).returncode == 0
    config = home.path / ".codex/config.toml"
    original = config.read_text()
    fields = original.splitlines()[1:]
    if inline:
        edited = "mcp_servers.grokbot = { " + ", ".join(fields) + " }\n"
    else:
        edited = "".join(f"mcp_servers.grokbot.{field}\n" for field in fields)
    config.write_text(edited)
    reconnect = home.setup(*args)
    unit = home.units / installer.UNITS["messages"]
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("existing unit")
    before = home.log("systemctl")
    removal = home.run("uninstall", "--yes")
    assert removal.returncode == 1 and "standalone" in removal.stderr
    assert home.log("systemctl") == before
    assert unit.read_text() == "existing unit"
    assert config.read_text() == edited
    assert reconnect.returncode == 1 and "standalone" in reconnect.stderr
    config.write_text(original)
    assert home.run("uninstall", "--yes").returncode == 0
    assert not unit.exists()
