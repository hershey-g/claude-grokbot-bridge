"""Find tmux panes that host a live Claude Code / Codex process, and type into them.

Only send-keys is used. No kill, no window/pane management.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass

from .exclude import path_excluded, repo_is_excluded

AGENT_NAMES = {"claude": "claude", "codex": "codex"}
_TARGET_RE = re.compile(r"^[A-Za-z0-9_.\-]+:\d+\.\d+$")
_PANE_ID = re.compile(r"%\d+")
_SEND_LOCK = threading.Lock()


@dataclass
class Pane:
    target: str  # session:window.pane
    pane_pid: int
    cwd: str
    agent: str | None = None  # "claude" | "codex" | None
    agent_pid: int | None = None
    agent_cwd: str | None = None
    agent_cmdline: str = ""
    agent_started: float | None = None  # epoch seconds
    pane_id: str | None = None  # tmux server's stable %id

    @property
    def excluded(self) -> bool:
        return (path_excluded(self.target, self.cwd, self.agent_cwd)
                or repo_is_excluded(self.cwd) or repo_is_excluded(self.agent_cwd))


def tmux_available() -> bool:
    return shutil.which("tmux") is not None


def _proc_children() -> dict[int, list[int]]:
    kids: dict[int, list[int]] = {}
    if sys.platform == "darwin":
        try:
            for line in _ps("-ax", "-o", "pid=,ppid=,uid=").splitlines():
                pid, ppid, uid = map(int, line.split())
                if uid == os.geteuid():
                    kids.setdefault(ppid, []).append(pid)
        except (OSError, ValueError, subprocess.SubprocessError):
            return {}
        return kids
    for name in os.listdir("/proc") if os.path.isdir("/proc") else []:
        if not name.isdigit():
            continue
        try:
            if os.stat(f"/proc/{name}").st_uid != os.geteuid():
                continue
            with open(f"/proc/{name}/stat") as f:
                stat = f.read()
            ppid = int(stat.rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            continue
        kids.setdefault(ppid, []).append(int(name))
    return kids


def _cmdline(pid: int) -> list[str]:
    try:
        if sys.platform == "darwin":
            return shlex.split(_ps("-ww", "-p", str(pid), "-o", "command="))
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return [a.decode(errors="replace") for a in f.read().split(b"\0") if a]
    except (OSError, ValueError, subprocess.SubprocessError):
        return []


def _agent_of(argv: list[str]) -> str | None:
    if not argv:
        return None
    executable = os.path.basename(argv[0])
    agent = AGENT_NAMES.get(executable)
    args = argv[1:]
    if not agent and executable == "node" and len(argv) > 1:
        script = argv[1]
        if re.search(r"/(?:@anthropic-ai/claude-code/.+|claude)(?:\.js)?$", script):
            agent = "claude"
        elif re.search(r"/(?:@openai/codex/.+|codex)(?:\.js)?$", script):
            agent = "codex"
        args = argv[2:]
    if agent == "claude" and any(arg in {"-p", "--print"} for arg in args):
        return None
    if agent == "codex" and args and args[0] in {"exec", "e", "app-server", "mcp-server", "review"}:
        return None
    return agent


def _ps(*args: str) -> str:
    return subprocess.run(["/bin/ps", *args], capture_output=True, text=True, timeout=5,
                          check=True, env={**os.environ, "LC_ALL": "C"}).stdout


def _foreground(pid: int) -> bool:
    try:
        if sys.platform == "darwin":
            group, tty_group, uid = map(int, _ps("-p", str(pid), "-o", "pgid=,tpgid=,uid=").split())
            return uid == os.geteuid() and group == tty_group and group > 0
        if os.stat(f"/proc/{pid}").st_uid != os.geteuid():
            return False
        with open(f"/proc/{pid}/stat") as f:
            fields = f.read().rsplit(")", 1)[1].split()
        return fields[0] not in {"Z", "T", "t", "X"} and fields[2] == fields[5] and int(fields[2]) > 0
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return False


def _agent_cwd(pid: int) -> str | None:
    try:
        if sys.platform == "darwin":
            out = subprocess.run(["/usr/sbin/lsof", "-a", "-p", str(pid), "-d", "cwd", "-Fn"],
                                 capture_output=True, text=True, timeout=5, check=True).stdout
            return next((line[1:] for line in out.splitlines() if line.startswith("n/")), None)
        return os.readlink(f"/proc/{pid}/cwd")
    except (OSError, subprocess.SubprocessError):
        return None


def _find_agent(pid: int, kids: dict[int, list[int]], depth: int = 0) -> tuple[str, int] | None:
    agent = _agent_of(_cmdline(pid))
    if agent and _foreground(pid):
        return agent, pid
    if depth > 6:
        return None
    for c in kids.get(pid, []):
        hit = _find_agent(c, kids, depth + 1)
        if hit:
            return hit
    return None


def list_agent_panes(*, include_excluded: bool = False) -> list[Pane]:
    """Panes on this user's tmux server that run claude/codex. Blocklisted panes are dropped."""
    if not tmux_available():
        return []
    try:
        out = subprocess.run(
            ["tmux", "list-panes", "-a", "-F",
             "#{session_name}:#{window_index}.#{pane_index}\t#{pane_pid}\t#{pane_current_path}"
             "\t#{pane_id}\t#{pane_dead}\t#{pane_in_mode}"],
            capture_output=True, text=True, timeout=5, check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    kids = _proc_children()
    panes: list[Pane] = []
    for line in out.splitlines():
        parts = line.split("\t")
        if (len(parts) != 6 or not parts[1].isdigit() or not _PANE_ID.fullmatch(parts[3])
                or parts[4:] != ["0", "0"]):
            continue
        pane = Pane(target=parts[0], pane_pid=int(parts[1]), cwd=parts[2], pane_id=parts[3])
        hit = _find_agent(pane.pane_pid, kids)
        if not hit:
            continue
        pane.agent, pane.agent_pid = hit
        pane.agent_cwd = _agent_cwd(pane.agent_pid)
        if not pane.agent_cwd:
            continue
        pane.agent_cmdline = " ".join(_cmdline(pane.agent_pid))
        pane.agent_started = _start_time(pane.agent_pid)
        if not include_excluded and pane.excluded:
            continue
        panes.append(pane)
    return panes


def _start_time(pid: int) -> float | None:
    try:
        if sys.platform == "darwin":
            started = _ps("-p", str(pid), "-o", "lstart=").strip()
            return time.mktime(time.strptime(started, "%a %b %d %H:%M:%S %Y"))
        with open(f"/proc/{pid}/stat") as f:
            ticks = int(f.read().rsplit(")", 1)[1].split()[19])
        with open("/proc/stat") as f:
            btime = next(int(line.split()[1]) for line in f if line.startswith("btime"))
        return btime + ticks / os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError, StopIteration, subprocess.SubprocessError):
        return None


def send_keys(target: str, text: str, press_enter: bool = True, *, pane: Pane | None = None) -> None:
    """Type ``text`` literally into ``target`` and optionally press Enter."""
    if not _TARGET_RE.fullmatch(target):
        raise ValueError("invalid tmux target")
    with _SEND_LOCK:
        if pane:
            # Recheck the stable pane and its process after acquiring the send lock.
            if pane not in list_agent_panes():
                raise ValueError("tmux pane changed")
            target = pane.pane_id
        # A semicolon at the end of a tmux argv element is command syntax.
        literal = text[:-1] + r"\;" if text.endswith(";") else text
        command = ["tmux", "send-keys", "-t", target, "-l", "--", literal]
        if press_enter:
            command.extend([";", "send-keys", "-t", target, "Enter"])
        subprocess.run(command, capture_output=True, check=True, timeout=5)
