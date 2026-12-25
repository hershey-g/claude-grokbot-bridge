"""Set up, change, repair and remove the bridge. Standard library only.

Runs from ``./setup.sh`` with the system's Python before anything is installed, so
``--dry-run`` really changes nothing. Keys are made here, saved in private files, and
never printed unless ``--show-keys`` is passed.
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

from .config import (
    LOCAL_FILE, MESSAGES_FILE, SESSIONS_FILE, ConfigError, config_dir, folder_problem, install_blocklist,
    read_env_file, read_secret_file,
)
from .keys import new_key, weakness

ROOT = Path(__file__).resolve().parents[2]
UNITS = {"sessions": "claude-grokbot-sessions.service", "messages": "claude-grokbot-messages.service"}
PORTS = {"sessions": 8765, "messages": 8791}
UV_VERSION = "0.13.7"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,40}")
MCP_NAME = "grokbot"
DEFAULTS = {
    "direction": "both", "folders": [], "send": False, "events": False,
    "sessions_address": "", "replies_address": "", "accounts": ["claude"], "bots": {},
    "sessions_port": 0, "messages_port": 0, "claude_dirs": [], "codex_dirs": [],
    "service": True, "made": [], "claude_connected": [], "codex_connected": [], "codex_config": "",
}
LOCAL_TEMPLATE = """\
# Your own extra settings. ./setup.sh never changes this file, except to remove it on uninstall.
# After a change, run ./setup.sh --yes to check it and restart the services.
#
# Never show or pass on anything that mentions these words, or lives in these folders.
# Pick distinctive words: they also match inside longer words.
# BRIDGE_BLOCKED_WORDS=project-codename,another-codename
# BRIDGE_BLOCKED_PATHS=/srv/private-example
#
# See docs/settings.md for everything else.
"""


class SetupError(RuntimeError):
    """Plain-English text that is safe to print."""


def systemd_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return Path(base) / "systemd" / "user"


def state_dir() -> Path:
    base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    return Path(base) / "claude-grokbot-bridge"


def tilde(path) -> str:
    home, path = os.path.expanduser("~"), str(path)
    return "~" + path[len(home):] if path.startswith(home + os.sep) else path


def load_choices(folder: Path) -> dict:
    path = folder / "setup.json"
    if not path.exists():
        return json.loads(json.dumps(DEFAULTS))
    try:
        saved = json.loads(path.read_text())
        if not isinstance(saved, dict):
            raise ValueError
    except (OSError, ValueError):
        raise SetupError(f"{tilde(path)} is damaged. Move it away and run ./setup.sh again") from None
    return {**json.loads(json.dumps(DEFAULTS)), **{k: v for k, v in saved.items() if k in DEFAULTS}}


class Changes:
    """Every change goes through here, so a dry run can list them and do none."""

    def __init__(self, dry_run: bool):
        self.dry_run = dry_run
        self.count = 0

    def _say(self, verb: str, what: str) -> None:
        self.count += 1
        print(f"  {'would ' if self.dry_run else ''}{verb} {what}")

    def folder(self, path: Path) -> None:
        if path.is_dir():
            if not self.dry_run:
                path.chmod(0o700)
            return
        self._say("create", f"folder {tilde(path)}")
        if not self.dry_run:
            path.mkdir(parents=True, mode=0o700)
            path.chmod(0o700)

    def write(self, path: Path, text: str, mode: int = 0o600, note: str = "") -> None:
        if path.is_symlink():
            raise SetupError(f"{tilde(path)} is a link. Remove it and run ./setup.sh again")
        exists = path.exists()
        if exists and path.read_text() == text:
            if path.stat().st_mode & 0o777 != mode:
                self._say("fix", f"permissions on {tilde(path)}")
                if not self.dry_run:
                    path.chmod(mode)
            return
        self._say("update" if exists else "create", tilde(path) + note)
        if self.dry_run:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.new")
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, mode)
        with os.fdopen(fd, "w") as stream:
            os.fchmod(fd, mode)
            stream.write(text)
        os.replace(temporary, path)

    def remove(self, path: Path) -> None:
        if not path.is_symlink() and not path.exists():
            return
        self._say("remove", tilde(path))
        if self.dry_run:
            return
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink()

    def remove_empty(self, path: Path) -> None:
        if self.dry_run or not path.is_dir():
            return
        try:
            path.rmdir()
        except OSError:
            print(f"  kept {tilde(path)}: it has files setup did not make")

    def run(self, what: str, argv: list[str], *, check: bool = True) -> bool:
        self._say("run:", what)
        if self.dry_run:
            return True
        result = quiet(argv)
        if check and result != 0:
            raise SetupError(f"this command failed: {what}")
        return result == 0


def quiet(argv: list[str], timeout: int = 600) -> int:
    """Run a command and hide its output, which could hold private paths or values."""
    try:
        return subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=timeout).returncode
    except (OSError, subprocess.SubprocessError):
        return 127


# ---------------------------------------------------------------- questions

def ask(question: str, default: str = "") -> str:
    shown = f" [{default}]" if default else ""
    try:
        return input(f"{question}{shown}: ").strip() or default
    except EOFError:
        raise SetupError("no answer was given. Use --yes with flags to run without questions") from None


def ask_yes(question: str, default: bool) -> bool:
    while True:
        answer = ask(f"{question} (y/n)", "y" if default else "n").lower()
        if answer in ("y", "yes", "n", "no"):
            return answer.startswith("y")
        print("  Please answer y or n.")


def clean_folder(value: str) -> str:
    path = os.path.realpath(os.path.expanduser(value.strip()))
    if os.pathsep in path or not path.isprintable():
        raise SetupError(f"{value!r} has a character that cannot be used here")
    if problem := folder_problem(path):
        raise SetupError(f"folder {value!r} {problem}")
    return path


def clean_address(value: str) -> str:
    """https://host only. Never plain http, a path, or a login inside the address."""
    value = value.strip().rstrip("/")
    if not value:
        return ""
    if "://" not in value:
        value = "https://" + value
    try:
        url = urllib.parse.urlsplit(value)
        ok = (url.scheme == "https" and url.hostname and url.username is None and not url.path
              and not url.query and not url.fragment and (url.port is None or url.port > 0)
              and re.fullmatch(r"[A-Za-z0-9.-]+", url.hostname))
    except ValueError:
        ok = False
    if not ok:
        raise SetupError("the address must look like https://bridge.example.com, with nothing after it")
    return value.lower()


def clean_webhook(value: str) -> str:
    try:
        url = urllib.parse.urlsplit(value.strip())
        ok = (url.scheme == "https" and url.hostname and url.username is None and not url.fragment
              and value.strip().isascii() and not re.search(r"\s", value.strip()))
    except ValueError:
        ok = False
    if not ok:
        raise SetupError("the webhook address must start with https://")
    return value.strip()


def clean_name(value: str) -> str:
    if not NAME.fullmatch(value):
        raise SetupError(f"{value!r} is not a usable name. Use letters, digits, dash and underscore")
    return value


def questions(choices: dict) -> str:
    """Ask the few real questions. Returns a pasted webhook secret, or an empty string."""
    print("Press Enter to accept the answer in [brackets].\n")
    while True:
        answer = ask("Which way should messages go? both, sessions (Grok Bot reads your sessions), "
                     "or messages (Claude Code or Codex writes to Grok Bot)", choices["direction"])
        if answer in ("both", "sessions", "messages"):
            choices["direction"] = answer
            break
        print("  Please type both, sessions or messages.")
    if choices["direction"] != "messages":
        while True:
            answer = ask("Which project folders may Grok Bot see? Full paths with commas between them. "
                         "Leave empty to show nothing yet", ", ".join(choices["folders"]))
            try:
                choices["folders"] = [clean_folder(f) for f in answer.split(",") if f.strip()]
                break
            except SetupError as exc:
                print(f"  {exc}.")
        print("\nA bot that can type into a coding session can do anything that session can do.")
        choices["send"] = ask_yes("Let Grok Bot type into your sessions?", choices["send"])
    while True:
        answer = ask("Your public https address, if you have one (see docs/https.md). Leave empty for now",
                     choices["sessions_address"] or choices["replies_address"])
        try:
            address = clean_address(answer)
        except SetupError as exc:
            print(f"  {exc}.")
            continue
        if answer != (choices["sessions_address"] or choices["replies_address"]):
            choices["sessions_address"] = choices["replies_address"] = address
        break
    if choices["direction"] != "sessions" and not choices["bots"]:
        while answer := ask("Webhook address from your Grok Bot routine. Leave empty for now"):
            try:
                url, name = clean_webhook(answer), clean_name(ask("Short name for this bot", "my-bot"))
            except SetupError as exc:
                print(f"  {exc}.")
                continue
            choices["bots"][name] = {"webhook_url": url, "accounts": [], "secret_from": "setup"}
            print("If Grok Bot showed a signing secret, paste it now. It stays hidden. "
                  "Press Enter to have a new one made.")
            return getpass.getpass("Signing secret: ").strip()
    return ""


# ---------------------------------------------------------------- pieces

def free_port(wanted: int, taken: set[int]) -> int:
    for port in range(wanted, wanted + 50):
        if port in taken:
            continue
        with socket.socket() as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise SetupError("no free port was found. Choose one with --sessions-port or --messages-port")


def key_path(folder: Path, name: str) -> Path:
    return folder / "keys" / f"{name}.key"


def from_grokbot(choices: dict) -> list[str]:
    """Bots whose signing secret the person supplied. Setup keeps those: only Grok Bot can change them."""
    return [name for name, bot in choices["bots"].items() if bot.get("secret_from") != "setup"]


def new_secret_steps(bot: str) -> str:
    return (f"get a new one in Grok Bot, save it in a private file, then run:\n"
            f"  ./setup.sh --yes --bot {bot} --webhook-secret-file FILE")


def check_supplied_secrets(folder: Path, choices: dict, given: dict[str, str]) -> None:
    """Stop before any change if a secret that setup cannot make itself is missing or weak."""
    if "messages" not in active_services(choices):
        return
    for name in from_grokbot(choices):
        if name in given:
            continue
        try:
            problem = weakness(key_path(folder, f"webhook-{name}").read_text().strip(), 16)
        except (OSError, UnicodeError):
            problem = "is missing"
        if problem:
            raise SetupError(f"the signing secret from Grok Bot for {name} {problem}. To fix it, {new_secret_steps(name)}")


def ensure_key(changes: Changes, path: Path, rotate: bool, advice: str = "Consider --rotate-keys") -> str:
    """Keep a good key, or make one. A dry run never makes a key."""
    if path.exists() and not rotate:
        try:
            if path.stat().st_mode & 0o777 != 0o600:
                changes.write(path, path.read_text())
                print(f"  note: other logins may have read {tilde(path)}. {advice}")
                if changes.dry_run:
                    return ""
            value = read_secret_file(str(path))
        except ConfigError as exc:
            raise SetupError(f"{tilde(path)}: {exc}") from None
        if problem := weakness(value, 16 if path.name.startswith("webhook-") else 32):
            raise SetupError(f"the key in {tilde(path)} {problem}. Run ./setup.sh --yes --rotate-keys")
        return value
    if changes.dry_run:
        changes.write(path, "", note=" (a new random key)")
        return ""
    value = new_key()
    changes.write(path, value + "\n", note=" (a new random key)")
    return value


def env_text(values: dict[str, object]) -> str:
    lines = ["# Written by ./setup.sh. Put your own changes in local.env, not here."]
    for key, value in values.items():
        value = str(value)
        if not value.isprintable():
            raise SetupError(f"{key} has a character that cannot be saved")
        lines.append(f"{key}={value}")
    return "\n".join(lines) + "\n"


def unit_quote(value) -> str:
    """Quote one systemd ExecStart/Environment word."""
    value = str(value)
    if not value.isprintable() or any(c in value for c in "$\"'\\"):
        raise SetupError("the install path has a character systemd cannot use. Move this folder and try again")
    return '"' + value.replace("%", "%%") + '"'


def unit_text(service: str, folder: Path) -> str:
    template = (ROOT / "deploy" / "systemd" / UNITS[service]).read_text()
    environment = f"CLAUDE_GROKBOT_BRIDGE_CONFIG={folder}"
    return (template
            .replace("/home/you/claude-grokbot-bridge/.venv/bin/claude-grokbot-bridge",
                     unit_quote(ROOT / ".venv/bin/claude-grokbot-bridge"))
            .replace("CLAUDE_GROKBOT_BRIDGE_CONFIG=/home/you/.config/claude-grokbot-bridge",
                     unit_quote(environment)))


def headers_script(key: Path) -> str:
    return f"""#!{sys.executable} -I
import json
import os
import stat

try:
    fd = os.open({str(key)!r}, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_uid != os.geteuid() or info.st_size > 4096):
            raise SystemExit(1)
        token = stream.read(4097).decode("ascii")
except (OSError, UnicodeError):
    raise SystemExit(1)
if token.endswith("\\r\\n"):
    token = token[:-2]
else:
    token = token.removesuffix("\\n")
if not token or not token.isprintable() or " " in token:
    raise SystemExit(1)
print(json.dumps({{"Authorization": "Bearer " + token}}))
"""


def claude_server(folder: Path, choices: dict, account: str) -> str:
    return json.dumps({"type": "http", "url": f"http://127.0.0.1:{choices['messages_port']}/mcp",
                       "headersHelper": shlex.quote(str(folder / f"claude-headers-{account}"))})


def mcp_name(choices: dict, account: str) -> str:
    return MCP_NAME if account == choices["accounts"][0] else f"{MCP_NAME}-{account}"


def transcript_dirs() -> tuple[list[str], list[str]]:
    claude = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.expanduser("~/.claude")
    codex = os.environ.get("CODEX_HOME") or os.path.expanduser("~/.codex")
    return [f"{claude}/projects"], [f"{codex}/sessions", f"{codex}/archived_sessions"]


def find_uv() -> str | None:
    for candidate in (shutil.which("uv"), os.path.expanduser("~/.local/bin/uv"), ROOT / ".tools/bin/uv"):
        if candidate and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def install(changes: Changes, choices: dict, interactive: bool) -> None:
    """Make .venv in this folder from the locked, hash-checked package list."""
    uv = find_uv()
    if not uv:
        if interactive and not ask_yes(f"The tool 'uv' is missing. Install a private copy in {tilde(ROOT / '.tools')}?",
                                       True):
            raise SetupError("uv is needed. See https://docs.astral.sh/uv/ and run ./setup.sh again")
        if ".tools" not in choices["made"]:
            choices["made"].append(".tools")
        with contextlib.suppress(SetupError):
            changes.run("python3 -m venv .tools", [sys.executable, "-m", "venv", str(ROOT / ".tools")])
            changes.run(f"pip install uv=={UV_VERSION} (inside .tools)",
                        [str(ROOT / ".tools/bin/python"), "-m", "pip", "install", f"uv=={UV_VERSION}"])
            uv = str(ROOT / ".tools/bin/uv")
        if not uv:
            shutil.rmtree(ROOT / ".tools", ignore_errors=True)
            raise SetupError("could not install uv. On Ubuntu or Debian run: sudo apt install python3-venv\n"
                             "or install uv from https://docs.astral.sh/uv/ and run ./setup.sh again")
    if ".venv" not in choices["made"] and not (ROOT / ".venv").exists():
        choices["made"].append(".venv")
    changes.run("uv sync --locked --no-dev (installs into .venv in this folder)",
                [uv, "sync", "--locked", "--no-dev", "--project", str(ROOT)])


def prepare_systemd_env() -> None:
    """A login made with ``su`` has no runtime folder set, though one may exist."""
    runtime = f"/run/user/{os.getuid()}"
    if not os.environ.get("XDG_RUNTIME_DIR") and os.path.isdir(runtime):
        os.environ["XDG_RUNTIME_DIR"] = runtime


def has_user_systemd() -> bool:
    prepare_systemd_env()
    return bool(shutil.which("systemctl")) and quiet(["systemctl", "--user", "show-environment"], 15) == 0


def lingering() -> bool:
    try:
        out = subprocess.run(["loginctl", "show-user", str(os.getuid()), "--property=Linger", "--value"],
                             capture_output=True, text=True, timeout=15).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return out.strip() == "yes"


def active_services(choices: dict) -> list[str]:
    return [s for s in UNITS if choices["direction"] in ("both", s)]


# ---------------------------------------------------------------- setup

def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="./setup.sh", formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Set up the bridge, or change an existing setup. Safe to run again: it keeps your keys\n"
                    "and earlier answers. No sudo is needed for setup itself.",
        epilog="other commands:\n  ./setup.sh doctor      check both directions\n"
               "  ./setup.sh uninstall   remove what setup installed")
    ap.add_argument("-y", "--yes", action="store_true", help="ask nothing; use the flags, earlier answers and safe defaults")
    ap.add_argument("--dry-run", action="store_true", help="show what would change and change nothing")
    ap.add_argument("--direction", choices=("both", "sessions", "messages"),
                    help="sessions: Grok Bot reads your sessions. messages: Claude Code or Codex writes to Grok Bot")
    ap.add_argument("--folder", action="append", metavar="PATH",
                    help="a project folder Grok Bot may see (repeat for more; replaces the earlier list)")
    ap.add_argument("--no-folders", action="store_true", help="show no folders")
    ap.add_argument("--allow-send", dest="send", action="store_true", default=None,
                    help="let Grok Bot type into your sessions (off unless you ask for it)")
    ap.add_argument("--no-send", dest="send", action="store_false", help="turn typing off")
    ap.add_argument("--address", metavar="URL", help="public https address for both directions")
    ap.add_argument("--sessions-address", metavar="URL", help="public address for sessions only")
    ap.add_argument("--replies-address", metavar="URL", help="public address for bot replies only")
    ap.add_argument("--local-only", action="store_true", help="forget the public addresses")
    ap.add_argument("--bot", metavar="NAME", help="add or change a Grok Bot (use with --webhook-url)")
    ap.add_argument("--webhook-url", metavar="URL", help="the https address of that bot's webhook routine")
    ap.add_argument("--webhook-secret-file", metavar="FILE",
                    help="file with the signing secret Grok Bot shows; without it a new one is made")
    ap.add_argument("--allow-account", action="append", metavar="NAME",
                    help="accounts that may use that bot (default: all)")
    ap.add_argument("--remove-bot", metavar="NAME", help="forget a bot")
    ap.add_argument("--account", action="append", metavar="NAME",
                    help="messages accounts, each with its own key and history (default: claude)")
    ap.add_argument("--events", dest="events", action="store_true", default=None,
                    help="accept 'finished' and 'waiting' events from Claude and Codex hooks")
    ap.add_argument("--no-events", dest="events", action="store_false", help="turn events off")
    ap.add_argument("--claude-dir", action="append", metavar="PATH", help="Claude transcript folder")
    ap.add_argument("--codex-dir", action="append", metavar="PATH", help="Codex transcript folder")
    ap.add_argument("--sessions-port", type=int, metavar="N")
    ap.add_argument("--messages-port", type=int, metavar="N")
    ap.add_argument("--connect-codex", action="store_true", help="add the messages server to Codex on this login")
    ap.add_argument("--connect-claude", action="store_true", help="add the messages server to Claude Code on this login")
    ap.add_argument("--rotate-keys", action="store_true", help="replace every key and signing secret this setup made (one from Grok Bot is kept)")
    ap.add_argument("--show-keys", action="store_true", help="print the keys at the end (careful: they stay on screen)")
    ap.add_argument("--no-service", dest="service", action="store_false", default=None,
                    help="write the settings but do not install or start services")
    ap.add_argument("--service", dest="service", action="store_true", help="install and start services again")
    ap.add_argument("--no-install", action="store_true", help="skip installing packages into .venv")
    ap.add_argument("--allow-untested-mac", action="store_true", help="write settings on a Mac (nobody has tested this)")
    return ap


def apply_flags(args, choices: dict) -> None:
    if args.direction:
        choices["direction"] = args.direction
    if args.folder and args.no_folders:
        raise SetupError("use --folder or --no-folders, not both")
    if args.folder:
        choices["folders"] = list(dict.fromkeys(clean_folder(f) for f in args.folder))
    elif args.no_folders:
        choices["folders"] = []
    for name in ("send", "events", "service"):
        if getattr(args, name) is not None:
            choices[name] = getattr(args, name)
    if args.local_only:
        choices["sessions_address"] = choices["replies_address"] = ""
    if args.address is not None:
        choices["sessions_address"] = choices["replies_address"] = clean_address(args.address)
    for name in ("sessions_address", "replies_address"):
        if getattr(args, name) is not None:
            choices[name] = clean_address(getattr(args, name))
    if args.account:
        choices["accounts"] = list(dict.fromkeys(clean_name(a) for a in args.account))
        for bot in choices["bots"].values():
            bot["accounts"] = [a for a in bot["accounts"] if a in choices["accounts"]]
    if args.remove_bot:
        if choices["bots"].pop(args.remove_bot, None) is None:
            raise SetupError(f"there is no bot named {args.remove_bot!r}")
    if args.bot:
        name = clean_name(args.bot)
        bot = choices["bots"].get(name, {"webhook_url": "", "accounts": [], "secret_from": "setup"})
        if args.webhook_url:
            bot["webhook_url"] = clean_webhook(args.webhook_url)
        if not bot["webhook_url"]:
            raise SetupError("--bot needs --webhook-url the first time")
        if args.allow_account:
            if unknown := set(args.allow_account) - set(choices["accounts"]):
                raise SetupError(f"unknown account {sorted(unknown)[0]!r}. Add it with --account")
            bot["accounts"] = args.allow_account
        choices["bots"][name] = bot
    elif args.webhook_url or args.webhook_secret_file or args.allow_account:
        raise SetupError("--webhook-url, --webhook-secret-file and --allow-account need --bot NAME")
    for name in ("sessions_port", "messages_port"):
        if (port := getattr(args, name)) is not None:
            if not 1024 <= port <= 65535:
                raise SetupError("ports must be between 1024 and 65535")
            choices[name] = port
    claude, codex = transcript_dirs()
    for name, given, default in (("claude_dirs", args.claude_dir, claude), ("codex_dirs", args.codex_dir, codex)):
        if given:
            choices[name] = [os.path.abspath(os.path.expanduser(d)) for d in given]
        elif not choices[name]:
            choices[name] = default


def read_webhook_secret(path: str) -> str:
    try:
        value = Path(path).expanduser().read_text().strip()
    except (OSError, UnicodeError):
        raise SetupError("could not read the file given to --webhook-secret-file") from None
    return check_webhook_secret(value)


def check_webhook_secret(value: str) -> str:
    if problem := weakness(value, 16):
        raise SetupError(f"the webhook signing secret {problem}")
    if not value.isascii() or not value.isprintable() or " " in value:
        raise SetupError("the webhook signing secret has characters that cannot be used")
    return value


def write_config(changes: Changes, folder: Path, choices: dict, rotate: bool, secrets: dict[str, str]) -> None:
    keys = folder / "keys"
    changes.folder(folder)
    changes.folder(keys)
    services = active_services(choices)
    if not (folder / LOCAL_FILE).exists():
        changes.write(folder / LOCAL_FILE, LOCAL_TEMPLATE)
    # Saved first, so that uninstall knows what to remove even if a later step fails.
    changes.write(folder / "setup.json", json.dumps(choices, indent=2) + "\n")
    if "sessions" in services:
        ensure_key(changes, key_path(folder, "sessions"), rotate)
        values = {
            "SESSION_BRIDGE_PORT": choices["sessions_port"],
            "SESSION_BRIDGE_TOKEN_FILE": key_path(folder, "sessions"),
            "SESSION_BRIDGE_ALLOWED_REPOS": os.pathsep.join(choices["folders"]),
            "SESSION_BRIDGE_CLAUDE_DIRS": os.pathsep.join(choices["claude_dirs"]),
            "SESSION_BRIDGE_CODEX_DIRS": os.pathsep.join(choices["codex_dirs"]),
            "SESSION_BRIDGE_ALLOWED_HOSTS": urllib.parse.urlsplit(choices["sessions_address"]).netloc,
            "SESSION_BRIDGE_ENABLE_SEND": int(choices["send"]),
        }
        if choices["send"]:
            ensure_key(changes, key_path(folder, "send"), rotate)
            values["SESSION_BRIDGE_SEND_TOKEN_FILE"] = key_path(folder, "send")
        if choices["events"]:
            secret = ensure_key(changes, key_path(folder, "events"), rotate)
            values["SESSION_BRIDGE_WEBHOOK_SECRET_FILE"] = key_path(folder, "events")
            url = f"http://127.0.0.1:{choices['sessions_port']}/events"
            changes.write(folder / "hooks.env", env_text({
                "GROKBOT_SESSION_WEBHOOK_URL": url, "GROKBOT_SESSION_WEBHOOK_ALLOWED_URLS": url,
                "GROKBOT_SESSION_WEBHOOK_SECRET": secret,
                **{k: values[k] for k in ("SESSION_BRIDGE_ALLOWED_REPOS", "SESSION_BRIDGE_CLAUDE_DIRS",
                                          "SESSION_BRIDGE_CODEX_DIRS")},
            }))
        else:
            changes.remove(folder / "hooks.env")
        changes.write(folder / SESSIONS_FILE, env_text(values))
    if "messages" in services:
        ensure_key(changes, key_path(folder, "reply"), rotate)
        accounts, targets = {}, {}
        for name in choices["accounts"]:
            path = key_path(folder, f"claude-{name}")
            accounts[name] = {"token": ensure_key(changes, path, rotate)}
            changes.write(folder / f"claude-headers-{name}", headers_script(path), 0o700)
        for name, bot in choices["bots"].items():
            path = key_path(folder, f"webhook-{name}")
            own = name not in from_grokbot(choices)
            advice = "Consider --rotate-keys" if own else f"To replace it, {new_secret_steps(name)}"
            if name in secrets:
                changes.write(path, secrets[name] + "\n", note=" (the signing secret you gave)")
            targets[name] = {
                "description": f"Grok Bot {name}", "allowed_accounts": bot["accounts"] or choices["accounts"],
                "webhook_url": bot["webhook_url"],
                "webhook_secret": secrets.get(name) or ensure_key(changes, path, rotate and own, advice),
            }
        changes.write(folder / "messages.json", json.dumps({"accounts": accounts, "targets": targets}, indent=2) + "\n")
        changes.folder(state_dir())
        changes.write(folder / MESSAGES_FILE, env_text({
            "GROKBOT_BRIDGE_PORT": choices["messages_port"],
            "GROKBOT_BRIDGE_CONFIG": folder / "messages.json",
            "GROKBOT_BRIDGE_DB": state_dir() / "messages.sqlite3",
            "GROKBOT_BRIDGE_REPLY_TOKEN_FILE": key_path(folder, "reply"),
            "GROKBOT_BRIDGE_PUBLIC_URL": choices["replies_address"] or f"http://127.0.0.1:{choices['messages_port']}",
        }))
    # Drop files for accounts, bots and directions that are no longer used.
    for path in stale_files(folder, choices):
        changes.remove(path)


def stale_files(folder: Path, choices: dict) -> list[Path]:
    services = active_services(choices)
    wanted = set()
    if "sessions" in services:
        wanted |= {"sessions", *(["send"] if choices["send"] else []), *(["events"] if choices["events"] else [])}
    if "messages" in services:
        wanted |= {"reply", *(f"claude-{a}" for a in choices["accounts"]), *(f"webhook-{b}" for b in choices["bots"])}
    stale = [p for p in our_keys(folder) if p.stem not in wanted]
    stale += [p for p in sorted(folder.glob("claude-headers-*"))
              if "messages" not in services or p.name.removeprefix("claude-headers-") not in choices["accounts"]]
    if "sessions" not in services:
        stale += [folder / SESSIONS_FILE, folder / "hooks.env"]
    if "messages" not in services:
        stale += [folder / MESSAGES_FILE, folder / "messages.json"]
    return stale


def our_keys(folder: Path) -> list[Path]:
    return [p for p in sorted((folder / "keys").glob("*.key"))
            if re.fullmatch(r"sessions|send|events|reply|claude-.+|webhook-.+", p.stem)]


def check_config(changes: Changes, folder: Path, choices: dict) -> None:
    program = ROOT / ".venv/bin/claude-grokbot-bridge"
    for service in active_services(choices):
        changes._say("check", f"the {service} settings")
        if changes.dry_run:
            continue
        result = subprocess.run([str(program), service, "--check"], capture_output=True, text=True, timeout=60,
                                env={**os.environ, "CLAUDE_GROKBOT_BRIDGE_CONFIG": str(folder)})
        if result.returncode:
            reason = next((line for line in result.stderr.splitlines() if line.startswith("config error:")),
                          "config error: the program could not start")
            raise SetupError(reason)


def start_services(changes: Changes, folder: Path, choices: dict) -> None:
    services = active_services(choices)
    for service, unit in UNITS.items():
        path = systemd_dir() / unit
        if service in services:
            changes.write(path, unit_text(service, folder), 0o644)
        elif path.exists():
            changes.run(f"systemctl --user disable --now {unit}", ["systemctl", "--user", "disable", "--now", unit],
                        check=False)
            changes.remove(path)
    changes.run("systemctl --user daemon-reload", ["systemctl", "--user", "daemon-reload"])
    for service in services:
        unit = UNITS[service]
        changes.run(f"systemctl --user enable {unit}", ["systemctl", "--user", "enable", unit])
        changes.run(f"systemctl --user restart {unit}", ["systemctl", "--user", "restart", unit])
    if changes.dry_run:
        return
    for service in services:
        if not wait_for_port(choices[f"{service}_port"]):
            raise SetupError(f"{UNITS[service]} did not start. See why with:\n"
                             f"  journalctl --user -u {UNITS[service]} -n 30")


def wait_for_port(port: int, seconds: float = 15) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", port), 1):
            return True
        time.sleep(0.2)
    return False


def keep_running(changes: Changes) -> str:
    """Services of a login stop at logout unless lingering is on."""
    if lingering():
        return ""
    if changes.run("loginctl enable-linger (keeps the services on after you log out)",
                   ["loginctl", "enable-linger"], check=False):
        return ""
    return ("One step needs sudo, so the services keep running after you log out:\n"
            f"  sudo loginctl enable-linger {getpass.getuser()}")


def codex_path() -> Path:
    return Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex").expanduser().absolute() / "config.toml"


def codex_server(folder, choices, account):
    entry = json.loads(claude_server(folder, choices, account))
    return {"url": entry["url"], "http_headers_helper": entry["headersHelper"]}


def codex_section(name, entry):
    return f"[mcp_servers.{name}]\n" + "".join(
        f"{key} = {json.dumps(value, ensure_ascii=False)}\n" for key, value in entry.items()
    )


def parse_codex_config(text):
    try:
        import tomllib
    except ImportError:
        raise SetupError("Connecting Codex requires Python 3.11 or newer") from None
    try:
        data = tomllib.loads(text)
        if not isinstance(data.get("mcp_servers", {}), dict):
            raise ValueError
        return data
    except ValueError:
        raise SetupError("Check the TOML and MCP server tables in Codex config.toml") from None


def read_codex(path):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise SetupError("Codex config.toml must be a regular file, not a link")
    try:
        return path.read_bytes().decode() if path.exists() else ""
    except (OSError, UnicodeError):
        raise SetupError("Cannot read Codex config.toml") from None


def edit_codex(text, name, entry):
    """Edit a standalone table only. Validate the entire resulting document before writing."""
    expected = parse_codex_config(text)
    servers = expected.setdefault("mcp_servers", {})
    section = codex_section(name, entry) if entry else ""
    if name in servers:
        if servers[name] == entry:
            return text
        # A bracket inside a multiline string or array has an incomplete TOML prefix.
        start = None
        end = len(text)
        for match in re.finditer(r"(?m)^[ \t]*\[.*", text):
            try:
                parse_codex_config(text[:match.start()])
            except SetupError:
                continue
            if start is not None:
                end = match.start()
                break
            if parse_codex_config(match.group()) == {"mcp_servers": {name: {}}}:
                start = match.start()
        if start is None:
            raise SetupError(f"Use a standalone [mcp_servers.{name}] table in Codex config.toml")
        # Leave comments and blank lines preceding the next table intact.
        tail = re.search(r"(?m)(?:^[ \t]*(?:#.*)?\r?\n)*\Z", text[start:end]).group()
        text = text[:start] + section + tail + text[end:]
        del servers[name]
    elif entry:
        text += ("\n" if text and not text.endswith("\n") else "") + section
    if entry:
        servers[name] = entry
    actual = parse_codex_config(text)
    actual.setdefault("mcp_servers", {})
    if actual != expected:
        raise SetupError("Cannot safely edit nested Codex MCP settings")
    return text


def connect_codex(changes, folder, choices):
    path = Path(choices["codex_config"]) if choices["codex_config"] else codex_path()
    text = read_codex(path)
    wanted = {mcp_name(choices, a): codex_server(folder, choices, a) for a in choices["accounts"]}
    if "messages" not in active_services(choices):
        wanted.clear()
    for name in choices["codex_connected"]:
        if name not in wanted:
            text = edit_codex(text, name, None)
    for name, entry in wanted.items():
        text = edit_codex(text, name, entry)
    if text or path.exists():
        changes.write(path, text)
    choices["codex_connected"] = list(wanted)
    choices["codex_config"] = str(path) if wanted else ""
    changes.write(folder / "setup.json", json.dumps(choices, indent=2) + "\n")


def connect_claude(changes: Changes, folder: Path, choices: dict) -> None:
    program = shutil.which("claude")
    if not program:
        raise SetupError("the 'claude' command was not found on this login, so it cannot be connected here")
    for account in choices["accounts"]:
        name = mcp_name(choices, account)
        if name in choices["claude_connected"]:
            changes.run(f"claude mcp remove --scope user {name}",
                        [program, "mcp", "remove", "--scope", "user", name], check=False)
        if not changes.run(f"claude mcp add-json --scope user {name} ...",
                           [program, "mcp", "add-json", "--scope", "user", name, claude_server(folder, choices, account)],
                           check=False):
            raise SetupError(f"Claude Code did not accept the server '{name}'. If you already have one with that "
                             f"name, remove it with: claude mcp remove {name}")
        if name not in choices["claude_connected"]:
            choices["claude_connected"].append(name)
    changes.write(folder / "setup.json", json.dumps(choices, indent=2) + "\n")


def rotation_note(choices: dict, given: dict[str, str], dry_run: bool) -> None:
    if not dry_run:
        print("\nThe keys are new. Put the new ones in Grok Bot, or it cannot connect.")
    if "messages" not in active_services(choices):
        return
    made = [name for name in choices["bots"] if name not in from_grokbot(choices)]
    if made and not dry_run:
        print(f"The signing secret is new too, for: {', '.join(made)}. A routine goes on trusting the old one until you"
              "\nsave the new one in its private settings, so do that now.")
    for name in from_grokbot(choices):
        if name not in given:
            print(f"\nNOT replaced: the signing secret for {name}. It came from Grok Bot, so only Grok Bot can change it."
                  f"\nIf it leaked, {new_secret_steps(name)}")


def summary(folder: Path, choices: dict, show_keys: bool) -> None:
    services = active_services(choices)

    def key(label: str, name: str) -> None:
        path = key_path(folder, name)
        print(f"  {label}: {read_secret_file(str(path)) if show_keys else 'saved in ' + tilde(path)}")

    print("\nWhat to do next")
    if "sessions" in services:
        address = choices["sessions_address"]
        print("\nGrok Bot -> your sessions")
        print(f"  Connector address: {address + '/mcp' if address else 'none yet. See docs/https.md, then run ./setup.sh --address https://YOUR-ADDRESS'}")
        print(f"  Tunnel to: http://127.0.0.1:{choices['sessions_port']} (path /mcp)")
        key("Key for the header 'Authorization: Bearer KEY'", "sessions")
        if choices["send"]:
            key("Key for the header 'X-Session-Bridge-Send-Token: KEY'", "send")
        print(f"  Typing into sessions: {'ON' if choices['send'] else 'off'}")
        if not choices["folders"]:
            print("  No folder is allowed, so no session is shown. Add one: ./setup.sh --folder /home/you/projects/app")
        if choices["events"]:
            print("  Events: add the hook from deploy/hooks to Claude Code or Codex (see docs/settings.md)")
    if "messages" in services:
        print("\nClaude Code and Codex -> Grok Bot")
        address = choices["replies_address"]
        print(f"  Bots: {', '.join(choices['bots']) or 'none yet. Run ./setup.sh --bot my-bot --webhook-url https://...'}")
        print(f"  Tunnel to: http://127.0.0.1:{choices['messages_port']} (path /api/reply/)")
        if not address:
            print("  Replies: no public address yet, so a bot cannot answer. See docs/https.md")
        key("Key the bot uses to reply", "reply")
        for name in choices["bots"]:
            key(f"Signing secret for {name}", f"webhook-{name}")
        for account in choices["accounts"]:
            name = mcp_name(choices, account)
            if name in choices["claude_connected"]:
                print(f"  Claude Code is connected as '{name}'. Start a new Claude session to use it")
            else:
                print(f"  Connect Claude Code ({account}):\n    claude mcp add-json --scope user {name} "
                      f"{shlex.quote(claude_server(folder, choices, account))}")
            if name in choices["codex_connected"]:
                print(f"  Codex is configured as '{name}'. Start a new Codex session to use it")
            else:
                print(f"  Connect Codex ({account}) with --connect-codex or add to {tilde(codex_path())}:")
                print(codex_section(name, codex_server(folder, choices, account)))
    if not show_keys:
        print("\nKeys are not printed here. To copy one, show its file in your own terminal: cat FILE"
              "\nPaste it only into the field that asks for it, never into a chat.")
    print("\nCheck it any time: ./setup.sh doctor")


def setup(args) -> int:
    if os.geteuid() == 0:
        raise SetupError("do not run this as root or with sudo. Make a normal login for it, for example:\n"
                         "  sudo adduser bridge\nthen log in as that user and run ./setup.sh")
    mac = sys.platform == "darwin"
    if mac and not args.allow_untested_mac:
        raise SetupError("nobody has tested this on a Mac. See docs/mac.md, or add --allow-untested-mac to go on")
    folder = config_dir().absolute()
    choices = load_choices(folder)
    changes = Changes(args.dry_run)
    interactive = not args.yes
    if interactive and not sys.stdin.isatty():
        raise SetupError("this is not an interactive terminal. Add --yes and use flags (see ./setup.sh --help)")
    install_blocklist({**read_env_file(folder / LOCAL_FILE), **os.environ})
    apply_flags(args, choices)
    secrets = {args.bot: read_webhook_secret(args.webhook_secret_file)} if args.webhook_secret_file else {}
    if interactive:
        before = set(choices["bots"])
        if pasted := questions(choices):
            secrets[(set(choices["bots"]) - before).pop()] = check_webhook_secret(pasted)
    for name in secrets:
        choices["bots"][name]["secret_from"] = "grokbot"
    check_supplied_secrets(folder, choices, secrets)
    for path in choices["folders"]:
        if problem := folder_problem(path):
            raise SetupError(f"folder {path!r} {problem}. Choose the folders again with --folder or --no-folders")
    taken = set()
    for service in UNITS:
        name = f"{service}_port"
        if not choices[name]:
            choices[name] = free_port(PORTS[service], taken)
        taken.add(choices[name])
    if len(taken) != len(UNITS):
        raise SetupError("the two ports must be different")

    if mac:
        choices["service"] = False
    services_wanted = choices["service"]
    can_start = services_wanted and has_user_systemd()
    if not shutil.which("tmux"):
        print("Note: tmux is missing. Reading sessions works without it, but typing into them does not.\n"
              "  Install it with: sudo apt install tmux")
    print("Dry run. Nothing will be changed:" if args.dry_run else "Working:")
    if not args.no_install:
        install(changes, choices, interactive)
    write_config(changes, folder, choices, args.rotate_keys, secrets)
    if args.dry_run or not args.no_install or (ROOT / ".venv/bin/claude-grokbot-bridge").exists():
        check_config(changes, folder, choices)
    hint = ""
    if can_start:
        start_services(changes, folder, choices)
        hint = keep_running(changes)
    if args.connect_claude and "messages" in active_services(choices):
        connect_claude(changes, folder, choices)
    if choices["codex_connected"] or (args.connect_codex and "messages" in active_services(choices)):
        connect_codex(changes, folder, choices)
    if args.dry_run:
        if args.rotate_keys:
            rotation_note(choices, secrets, True)
        print("\nDry run finished. Nothing was changed.")
        return 0
    if not changes.count:
        print("  nothing to change")
    summary(folder, choices, args.show_keys)
    if args.rotate_keys:
        rotation_note(choices, secrets, False)
    if hint:
        print("\n" + hint)
    if not can_start:
        print("\nThe services are NOT installed. To run them yourself, keep each of these running:")
        for service in active_services(choices):
            print(f"  {shlex.quote(str(ROOT / '.venv/bin/claude-grokbot-bridge'))} {service}")
        if services_wanted:
            print("This login cannot reach its own systemd. Log in directly (for example with ssh, not su or sudo)\n"
                  f"or run: sudo loginctl enable-linger {getpass.getuser()}\nThen run ./setup.sh again.")
            return 1
    return 0


# ---------------------------------------------------------------- uninstall

def uninstall(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="./setup.sh uninstall", description="Stop the bridge and remove what setup installed.")
    ap.add_argument("-y", "--yes", action="store_true", help="do not ask")
    ap.add_argument("--dry-run", action="store_true", help="show what would be removed")
    args = ap.parse_args(argv)
    try:
        return _uninstall(args)
    except (SetupError, ConfigError) as exc:
        print(f"Stopped: {exc}", file=sys.stderr)
        return 1


def _uninstall(args) -> int:
    folder = config_dir().absolute()
    choices = load_choices(folder)
    if not args.dry_run and not args.yes:
        if not sys.stdin.isatty():
            raise SetupError("add --yes to remove without asking")
        if not ask_yes("Remove the bridge, its keys and its message history?", False):
            print("Nothing was removed.")
            return 0
    changes = Changes(args.dry_run)
    prepare_systemd_env()
    units = [u for u in UNITS.values() if (systemd_dir() / u).exists()]
    for unit in units:
        if not changes.run(f"systemctl --user disable --now {unit}",
                           ["systemctl", "--user", "disable", "--now", unit], check=False):
            print(f"  note: {unit} could not be stopped here. It may still be running until the next restart")
        changes.remove(systemd_dir() / unit)
    if units:
        changes.run("systemctl --user daemon-reload", ["systemctl", "--user", "daemon-reload"], check=False)
    if choices["codex_connected"]:
        connect_codex(changes, folder, {**choices, "direction": "sessions"})
    if choices["claude_connected"] and (program := shutil.which("claude")):
        for name in choices["claude_connected"]:
            changes.run(f"claude mcp remove --scope user {name}",
                        [program, "mcp", "remove", "--scope", "user", name], check=False)
    for path in our_keys(folder):
        changes.remove(path)
    changes.remove_empty(folder / "keys")
    for path in (*sorted(folder.glob("claude-headers-*")), folder / "hooks.env", folder / SESSIONS_FILE,
                 folder / MESSAGES_FILE, folder / "messages.json", folder / LOCAL_FILE, folder / "setup.json"):
        changes.remove(path)
    changes.remove_empty(folder)
    for suffix in ("", "-wal", "-shm"):
        changes.remove(state_dir() / f"messages.sqlite3{suffix}")
    changes.remove_empty(state_dir())
    for name in (".venv", ".tools"):
        if name in choices["made"]:
            changes.remove(ROOT / name)
    if args.dry_run:
        print("\nDry run finished. Nothing was removed.")
        return 0
    print("\nRemoved." if changes.count else "Nothing was installed.")
    print("Still yours to remove:\n"
          "  - the connector and the webhook routine in Grok Bot, and the keys saved there\n"
          "  - the tunnel or web address\n"
          "  - any hook you added to Claude Code or Codex settings\n"
          f"  - this folder: {tilde(ROOT)}")
    if lingering():
        print(f"  - lingering, if nothing else needs it: loginctl disable-linger {getpass.getuser()}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return setup(args)
    except (SetupError, ConfigError) as exc:
        print(f"Stopped: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nStopped. Run ./setup.sh again to continue.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
