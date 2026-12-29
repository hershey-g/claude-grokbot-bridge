"""Check both directions and explain each fix in plain English. Never prints a key.

Standard library only. Nothing is sent to a bot unless ``--send-test BOT`` is given.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .config import (
    MESSAGES_FILE, SESSIONS_FILE, ConfigError, config_dir, folder_problem, install_blocklist, secret_value, settings,
)
from .setup import (
    codex_server, mcp_name, parse_codex_config, read_codex,
    ROOT, UNITS, SetupError, from_grokbot, has_user_systemd, lingering, load_choices, new_secret_steps, tilde,
)

ACCEPT = "application/json, text/event-stream"
# How the bridge turns away a caller without a key: 401, or 429 after too many such calls. Behind a tunnel
# all callers without a key share one count, so strangers can cause the 429 too.
REFUSED = (401, 429)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect could carry a key to another address."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http(method: str, url: str, key: str = "", body=None, headers=None, timeout: float = 10):
    """Return (status, text, headers). Status 0 means there was no answer."""
    request = urllib.request.Request(url, method=method, data=None if body is None else json.dumps(body).encode())
    request.add_header("Accept", ACCEPT)
    request.add_header("User-Agent", "claude-grokbot-bridge-doctor")
    if body is not None:
        request.add_header("Content-Type", "application/json")
    if key:
        request.add_header("Authorization", f"Bearer {key}")
    for name, value in (headers or {}).items():
        request.add_header(name, value)
    handlers = [_NoRedirect()]
    if urllib.parse.urlsplit(url).hostname == "127.0.0.1":
        handlers.append(urllib.request.ProxyHandler({}))
    try:
        with urllib.request.build_opener(*handlers).open(request, timeout=timeout) as response:
            return response.status, response.read(2_000_000).decode(errors="replace"), response.headers
    except urllib.error.HTTPError as exc:
        with exc:
            return exc.code, exc.read(10_000).decode(errors="replace"), exc.headers
    except (OSError, ValueError):
        return 0, "", {}


def rpc(method: str, **params) -> dict:
    body = {"jsonrpc": "2.0", "method": method, "params": params}
    return body if method.startswith("notifications/") else {**body, "id": 1}


def tool_result(text: str) -> dict:
    result = json.loads(text)["result"]
    if result.get("isError"):
        raise ValueError(result["content"][0]["text"])
    if "structuredContent" in result:
        return result["structuredContent"]
    return json.loads(result["content"][0]["text"])


class Doctor:
    def __init__(self):
        self.problems = self.notes = 0

    def ok(self, text: str) -> None:
        print(f"  [ok]   {text}")

    def note(self, text: str) -> None:
        self.notes += 1
        print(f"  [note] {text}")

    def bad(self, text: str, fix: str) -> None:
        self.problems += 1
        print(f"  [FIX]  {text}\n         How to fix: {fix}")

    # ---------------------------------------------------------- shared checks

    def tools(self, choices: dict) -> None:
        print("This machine")
        if shutil.which("tmux"):
            self.ok("tmux is installed")
        elif choices["send"]:
            self.bad("tmux is missing, so nothing can be typed into a session", "sudo apt install tmux")
        else:
            self.note("tmux is missing. You only need it to type into sessions")
        if not (ROOT / ".venv/bin/claude-grokbot-bridge").exists():
            self.bad("the program is not installed in this folder", "run ./setup.sh")
        if choices["service"] and sys.platform.startswith("linux"):
            if not has_user_systemd():
                self.bad("this login cannot reach its own systemd",
                         "log in directly (for example with ssh, not su or sudo) and run ./setup.sh doctor again")
            elif not lingering():
                self.bad("the services stop when you log out", f"sudo loginctl enable-linger {_login()}")
            else:
                self.ok("the services stay on after you log out")

    def service(self, service: str, port: int, choices: dict) -> bool:
        program = ROOT / ".venv/bin/claude-grokbot-bridge"
        if program.exists():
            result = subprocess.run([str(program), service, "--check"], capture_output=True, text=True, timeout=60)
            if result.returncode:
                reason = next((line for line in result.stderr.splitlines() if line.startswith("config error:")),
                              "the settings could not be loaded")
                self.bad(reason, _settings_fix(reason, choices))
                return False
            self.ok("the settings and keys are valid")
        with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", port), 3):
            self.ok(f"it is running on 127.0.0.1:{port}")
            return self.private(port)
        self.bad(f"nothing answers on 127.0.0.1:{port}",
                 f"systemctl --user restart {UNITS[service]}, then look at: journalctl --user -u {UNITS[service]} -n 30"
                 if choices["service"] else f"start it: .venv/bin/claude-grokbot-bridge {service}")
        return False

    def private(self, port: int) -> bool:
        if open_listeners(port):
            self.bad(f"port {port} is open to other machines", "stop whatever opened it. This bridge only listens on "
                     "127.0.0.1, so another program is using the port")
            return False
        return True

    def keyless(self, status: int, service: str) -> bool:
        """Judge the answer to a local call without a key. True if it was refused."""
        unit = UNITS[service]
        if status in REFUSED:
            self.ok("callers without a key are refused")
            if status == 429:
                self.limited()
            return True
        if status == 0 or status >= 500:
            self.bad(f"the {service} server is not working properly ({f'HTTP {status}' if status else 'no answer'})",
                     f"systemctl --user restart {unit}, then look at: journalctl --user -u {unit} -n 30")
        else:
            self.bad(f"the {service} server answered without a key", f"stop it now: systemctl --user stop {unit}")
        return False

    def limited(self) -> None:
        self.note("there were many calls without a key, so those now get HTTP 429 for up to 15 minutes. "
                  "That is the limit doing its job. The right key still works")

    def public(self, address: str, path: str, method: str, good: int, key: str, body, what: str) -> None:
        """Check the outside address: refused without the key, accepted with it."""
        status, _, _ = http(method, address + path, body=body)
        if status in (301, 302, 303, 307, 308, 403):
            self.note(f"{address} asks for its own sign-in first (HTTP {status}). "
                      "Grok Bot must be able to pass it too")
            return
        if status not in REFUSED:
            why = "does not answer" if status == 0 else f"answered HTTP {status} instead of asking for a key"
            self.bad(f"{address}{path} {why}",
                     f"check that your tunnel is running and sends {what}. A temporary (quick tunnel) address "
                     "changes at every restart: save the new one with ./setup.sh --address")
            return
        limited = status == 429
        status, _, _ = http(method, address + path, key, body)
        if status == good:
            self.ok(f"{address} works from outside and refuses callers without a key")
            if limited:
                self.limited()
        elif status == 421:
            self.bad(f"{address} reaches the bridge, but the bridge does not know that name",
                     f"./setup.sh --yes --address {address}")
        else:
            self.bad(f"{address}{path} refused the right key (HTTP {status})",
                     "make sure the tunnel passes the Authorization header and points to this machine")

    # ---------------------------------------------------------- directions

    def sessions(self, choices: dict) -> None:
        print("\nGrok Bot -> your sessions")
        env = settings(SESSIONS_FILE)
        install_blocklist(env)
        port = int(env.get("SESSION_BRIDGE_PORT") or 8765)
        if not self.service("sessions", port, choices):
            return
        base = f"http://127.0.0.1:{port}"
        key = secret_value(env, "SESSION_BRIDGE_TOKEN")
        listing = rpc("tools/list")
        if not self.keyless(http("POST", f"{base}/mcp", body=listing)[0], "sessions"):
            return
        status, text, _ = http("POST", f"{base}/mcp", key, listing)
        if status != 200:
            self.bad(f"the saved key was refused (HTTP {status})",
                     f"the service may still use an old key: systemctl --user restart {UNITS['sessions']}")
            return
        names = {tool["name"] for tool in json.loads(text)["result"]["tools"]}
        folders = [f for f in (env.get("SESSION_BRIDGE_ALLOWED_REPOS") or "").split(os.pathsep) if f]
        for folder in folders:
            if problem := folder_problem(folder):
                self.bad(f"the folder {tilde(folder)} {problem}", "choose the folders again: ./setup.sh")
        roots = [d for name in ("SESSION_BRIDGE_CLAUDE_DIRS", "SESSION_BRIDGE_CODEX_DIRS")
                 for d in (env.get(name) or "").split(os.pathsep) if d]
        if not any(os.path.isdir(d) for d in roots):
            self.note("no Claude Code or Codex history was found for this login yet")
        if not folders:
            self.bad("no folder is allowed, so Grok Bot sees nothing", "./setup.sh --yes --folder /home/you/projects/app")
        else:
            try:
                status, text, _ = http("POST", f"{base}/mcp", key,
                                       rpc("tools/call", name="list_sessions", arguments={"limit": 500}), timeout=60)
                found = tool_result(text)
                count = len(found["sessions"])
                if count:
                    self.ok(f"{count}{' or more' if found['next_cursor'] else ''} session(s) visible "
                            f"in {len(folders)} allowed folder(s)")
                else:
                    self.note("no session is visible. Start Claude Code or Codex inside an allowed folder. A separate "
                              "git project inside an allowed folder needs its own --folder")
                for worker in found["unavailable"]:
                    self.bad(f"the second machine {worker} does not answer", "see docs/second-machine.md")
            except (ValueError, KeyError, TypeError):
                self.bad("listing sessions failed", f"journalctl --user -u {UNITS['sessions']} -n 30")
        if "send_to_session" in names:
            self.note("typing into sessions is ON. Whoever holds both keys can run anything those sessions can")
            status, text, _ = http("POST", f"{base}/mcp", key, rpc(
                "tools/call", name="send_to_session", arguments={"session_id": "claude:doctor-check", "text": "check"}))
            if "X-Session-Bridge-Send-Token" in text:
                self.ok("typing needs its own second key")
            else:
                self.bad("the second key was not asked for", "./setup.sh --yes --no-send")
        else:
            self.ok("typing into sessions is off")
        if choices["sessions_address"]:
            self.public(choices["sessions_address"], "/mcp", "POST", 200, key, listing, f"/mcp to {base}")
        else:
            self.note("no public address is saved, so Grok Bot cannot connect from outside yet (docs/https.md)")

    def messages(self, choices: dict, send_test: str | None) -> None:
        print("\nClaude Code and Codex -> Grok Bot")
        self.note("Claude Code: " + (", ".join(choices["claude_connected"]) or "optional, use --connect-claude"))
        if choices["codex_connected"]:
            servers = parse_codex_config(read_codex(Path(choices["codex_config"]))).get("mcp_servers", {})
            folder = config_dir().absolute()
            for account in choices["accounts"]:
                name = mcp_name(choices, account)
                helper = folder / f"claude-headers-{account}"
                if (servers.get(name) == codex_server(folder, choices, account)
                        and not helper.is_symlink() and helper.is_file() and helper.stat().st_mode & 0o777 == 0o700):
                    self.ok(f"Codex MCP server '{name}' is configured")
                else:
                    self.bad(f"Codex MCP server '{name}' needs repair", "./setup.sh --yes --connect-codex")
        else:
            self.note("Codex: optional, use --connect-codex")
        env = settings(MESSAGES_FILE)
        port = int(env.get("GROKBOT_BRIDGE_PORT") or 8791)
        if not self.service("messages", port, choices):
            return
        base = f"http://127.0.0.1:{port}"
        config = json.loads(Path(env["GROKBOT_BRIDGE_CONFIG"]).read_text())
        if not self.keyless(http("POST", f"{base}/mcp", body=rpc("tools/list"))[0], "messages"):
            return
        for account, details in config["accounts"].items():
            try:
                with McpSession(f"{base}/mcp", details["token"]) as session:
                    bots = session.call("list_grokbot_targets")["targets"]
                    names = [bot["target_id"] for bot in bots]
                    if names:
                        self.ok(f"account '{account}' may write to: {', '.join(names)}")
                    else:
                        self.bad(f"account '{account}' has no bot to write to",
                                 "make a webhook routine in Grok Bot, then run ./setup.sh --bot my-bot --webhook-url URL")
                    if send_test and send_test in names:
                        self.test_message(session, send_test)
                        send_test = None
            except (ValueError, KeyError, TypeError):
                self.bad(f"account '{account}' could not connect",
                         f"the service may still use an old key: systemctl --user restart {UNITS['messages']}")
        if send_test:
            self.bad(f"there is no bot named {send_test!r}", "use one of the names listed above")
        # An unknown request id proves the reply path and its key without touching any message.
        reply_key = secret_value(env, "GROKBOT_BRIDGE_REPLY_TOKEN")
        path, body = "/api/reply/doctor-check", {"reply": "check", "final": True}
        refused = http("POST", base + path, body=body)[0]
        accepted = http("POST", base + path, reply_key, body)[0]
        if refused in REFUSED and accepted == 404:
            self.ok("the reply path works here and refuses callers without the reply key")
        else:
            self.bad(f"the reply path is not working (HTTP {accepted})",
                     f"systemctl --user restart {UNITS['messages']}")
        if choices["replies_address"]:
            self.public(choices["replies_address"], path, "POST", 404, reply_key, body, f"/api/reply/ to {base}")
        else:
            self.note("no public address is saved, so bots can receive messages but cannot answer (docs/https.md)")

    def test_message(self, session: "McpSession", bot: str) -> None:
        print(f"  ...sending one test message to {bot} and waiting up to 25 seconds")
        result = session.call("send_to_grokbot", target_bot=bot, wait_seconds=25,
                              message="Test from the bridge's doctor command. Please reply with the word: received. "
                              "Send `final: true` on your last reply. Replies without it count as progress "
                              "and the request stays open until it expires.")
        if result["status"] == "replied":
            self.ok(f"{bot} received the message and answered")
        elif result["status"] == "queued":
            self.note(f"{bot} accepted the message but has not answered yet. If no answer comes, check the reply "
                      "address and reply key saved in the routine")
        else:
            self.bad(f"the message did not reach {bot}", "check the webhook address, and that the routine is switched on")


class McpSession:
    """The smallest MCP client that can call a tool."""

    def __init__(self, url: str, key: str):
        self.url, self.key, self.headers = url, key, {}

    def __enter__(self):
        status, _, headers = http("POST", self.url, self.key, rpc(
            "initialize", protocolVersion="2025-06-18", capabilities={},
            clientInfo={"name": "doctor", "version": "1"}))
        if status != 200 or not headers.get("Mcp-Session-Id"):
            raise ValueError("no session")
        self.headers = {"Mcp-Session-Id": headers["Mcp-Session-Id"]}
        http("POST", self.url, self.key, rpc("notifications/initialized"), self.headers)
        return self

    def __exit__(self, *exc):
        http("DELETE", self.url, self.key, headers=self.headers)

    def call(self, name: str, **arguments) -> dict:
        _, text, _ = http("POST", self.url, self.key, rpc("tools/call", name=name, arguments=arguments),
                          self.headers, timeout=45)
        return tool_result(text)


def open_listeners(port: int) -> bool:
    """True if something listens on ``port`` on more than loopback (Linux only)."""
    loopback = {"0100007F", "00000000000000000000000001000000", "0000000000000000FFFF00000100007F"}
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        with contextlib.suppress(OSError), open(table) as rows:
            for row in list(rows)[1:]:
                fields = row.split()
                address, _, number = fields[1].partition(":")
                if fields[3] == "0A" and int(number, 16) == port and address not in loopback:
                    return True
    return False


def _settings_fix(reason: str, choices: dict) -> str:
    if not re.search(r"looks like a placeholder|is too short|is too simple", reason):
        return "correct that setting, then run ./setup.sh --yes"
    if "a webhook_secret" in reason and (bots := from_grokbot(choices)):
        return new_secret_steps(bots[0] if len(bots) == 1 else "NAME")
    return "./setup.sh --yes --rotate-keys, then put the new keys in Grok Bot"


def _login() -> str:
    import getpass
    return getpass.getuser()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="./setup.sh doctor", description="Check both directions and explain any fix.")
    ap.add_argument("--send-test", metavar="BOT", help="also send one real test message to this bot")
    args = ap.parse_args(argv)
    doctor = Doctor()
    folder = config_dir()
    try:
        if not (folder / "setup.json").exists():
            doctor.bad("the bridge is not set up on this login", "run ./setup.sh")
            return 1
        choices = load_choices(folder)
        doctor.tools(choices)
        if choices["direction"] != "messages":
            doctor.sessions(choices)
        if choices["direction"] != "sessions":
            doctor.messages(choices, args.send_test)
        elif args.send_test:
            doctor.bad("the messages direction is off", "./setup.sh --yes --direction both")
    except (ConfigError, SetupError) as exc:
        doctor.bad(str(exc), "correct that, then run ./setup.sh --yes")
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        doctor.bad("a settings file is missing or damaged", "run ./setup.sh --yes to write it again")
    if doctor.problems:
        print(f"\n{doctor.problems} thing(s) to fix.")
    else:
        print("\nNo problems found." + (" Read the notes above: something may still be left to do." if doctor.notes else ""))
    return 1 if doctor.problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
