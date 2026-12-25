"""Target a live Mac CLI only after the worker authorizes its transcript. Untested on a real Mac here."""

import os
from pathlib import Path
import re
import subprocess
import threading

from . import sessions, tmux
from .exclude import cwd_allowed

_LOCK = threading.Lock()
_TTY = re.compile(r"/dev/ttys[0-9]+")
_SUPPORTED = "Supported targets include tmux, a live macOS Terminal.app tab or a live macOS iTerm2 session."
_RUNNING = """ObjC.import('AppKit')
const bundles = ['com.apple.Terminal', 'com.googlecode.iterm2']
bundles.filter(id => $.NSRunningApplication.runningApplicationsWithBundleIdentifier(id).count > 0).join('\\n')"""
_TERMINAL = """
on run argv
    set wanted to item 1 of argv
    set targetProc to item 2 of argv
    set payload to item 3 of argv
    if application "Terminal" is not running then return "missing"
    tell application "Terminal"
        repeat with w in windows
            repeat with t in tabs of w
                if tty of t is wanted then
                    if payload is "" then return "found"
                    if targetProc is not in (processes of t) then return "mismatch"
                    do script payload in t
                    return "sent"
                end if
            end repeat
        end repeat
    end tell
    return "missing"
end run
"""
_ITERM = """
on run argv
    set wanted to item 1 of argv
    set jobPids to paragraphs of (item 2 of argv)
    set payload to item 3 of argv
    if application "iTerm2" is not running then return "missing"
    tell application "iTerm2"
        repeat with w in windows
            repeat with t in tabs of w
                repeat with s in sessions of t
                    if tty of s is wanted then
                        if payload is "" then return "found"
                        tell s to set currentJob to variable named "jobPid"
                        if (currentJob as text) is not in jobPids then return "mismatch"
                        tell s to write text payload
                        return "sent"
                    end if
                end repeat
            end repeat
        end repeat
    end tell
    return "missing"
end run
"""
_APPS = (
    ("com.apple.Terminal", "Terminal.app", _TERMINAL),
    ("com.googlecode.iterm2", "iTerm2", _ITERM),
)


_CODEX = ("codex-aarch64-apple-darwin", "codex-x86_64-apple-darwin")


def _matches_cli(source, exe, argv):
    if not argv:
        return False
    name = os.path.basename(argv[0])
    if exe in (source, "node"):
        return name == exe and tmux._agent_of(argv) == source
    if source == "claude":
        valid = re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", exe) and (
            name == source or argv[0].endswith("/claude/versions/" + exe)
        )
    else:
        valid = source == "codex" and any(
            exe in (binary, binary[:15], binary[:16]) and name in (source, binary)
            for binary in _CODEX
        )
    return valid and tmux._agent_of([source, *argv[1:]]) == source


def _target(session, repos):
    # Require an explicit CLI identity or an open transcript. File age and
    # a shared project directory cannot distinguish a desktop conversation.
    rows = tmux._ps("-axww", "-o", "pid=,ppid=,pgid=,uid=,tty=,stat=,ucomm=")
    matches = {}
    parents = {}
    for row in rows.splitlines():
        pid, parent, group, uid, device, state, executable = row.split(None, 6)
        tty = device if device.startswith("/") else "/dev/" + device
        if (
            int(uid) != os.geteuid()
            or not _TTY.fullmatch(tty)
            or "+" not in state
            or state[0] in "TZX"
        ):
            continue
        pid = int(pid)
        parents[pid] = (int(parent), tty, group)
        if (
            executable not in (session.source, "node")
            and not executable.startswith("codex-")
            and not executable[:1].isdigit()
        ):
            continue
        argv = tmux._cmdline(pid)
        if not _matches_cli(session.source, executable, argv) or not tmux._foreground(
            pid
        ):
            continue
        cwd = tmux._agent_cwd(pid)
        if not cwd_allowed(cwd, repos) or os.path.realpath(cwd) != os.path.realpath(
            session.cwd
        ):
            continue
        args = argv[2 if executable == "node" else 1 :]
        sid = session.id.split(":", 1)[1]
        flags = (
            ("--resume", "-r", "--session-id")
            if session.source == "claude"
            else ("resume",)
        )
        explicit = len(args) >= 2 and args[0] in flags and args[1] == sid
        if "--fork-session" in args or (args and args[0] in flags and not explicit):
            continue
        if not explicit:
            files = subprocess.run(
                ["/usr/sbin/lsof", "-a", "-p", str(pid), "-Fn", session.path],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if files.returncode or not any(
                line.startswith("n/")
                and os.path.realpath(line[1:]) == os.path.realpath(session.path)
                for line in files.stdout.splitlines()
            ):
                continue
        started = tmux._start_time(pid)
        if started is not None:
            matches[pid] = (tty, pid, started, executable, group)

    # Ignore matching ancestors only within the same foreground job.
    leaves = set(matches)
    for pid, (tty, _, _, _, group) in matches.items():
        seen = {pid}
        parent = parents[pid][0]
        while parent in parents and parents[parent][1:] == (tty, group):
            if parent in seen:
                return None
            seen.add(parent)
            leaves.discard(parent)
            parent = parents[parent][0]
    return matches[leaves.pop()] if len(leaves) == 1 else None


def _foreground_pids(target):
    tty, _, _, _, group = target
    rows = tmux._ps("-axww", "-o", "pid=,pgid=,tpgid=,uid=,tty=,stat=")
    members = []
    for row in rows.splitlines():
        pid, pgid, tpgid, uid, device, state = row.split()
        if (
            pgid == tpgid == group
            and int(group) > 0
            and int(uid) == os.geteuid()
            and os.path.join("/dev", device) == tty
            and state[0] not in "TZX"
        ):
            members.append(pid)
    return members


def _script(*args):
    result = subprocess.run(
        ["/usr/bin/osascript", *args], capture_output=True, timeout=5, text=True
    )
    if result.returncode:
        if any(
            s in result.stderr.lower()
            for s in (
                "-1743",
                "-25211",
                "not authorized",
                "assistive access",
                "accessibility",
            )
        ):
            raise PermissionError
        raise OSError
    return result.stdout.strip()


def _error(code, reason):
    return {"ok": False, "code": code, "error": f"{reason} {_SUPPORTED}"}


def send(session, repos, text, press_enter):
    if not press_enter:
        return _error("submit_required", "Mac terminal sends require Enter.")
    if not text or not text.replace("\n", "").isprintable():
        return _error("invalid_prompt", "Invalid terminal input.")
    app = "Terminal.app or iTerm2"
    try:
        with _LOCK:
            target = _target(session, repos)
            if not target:
                return _error(
                    "no_live_cli",
                    "No unique verified foreground CLI. Idle logs and desktop apps have no addressable input.",
                )
            tty = target[0]
            running = _script("-l", "JavaScript", "-e", _RUNNING).splitlines()
            failure = None
            for bundle, app, script in _APPS:
                if bundle not in running:
                    continue
                identity = target[3] if script == _TERMINAL else str(target[1])
                try:
                    if _script("-e", script, tty, identity, "") != "found":
                        continue
                except (OSError, subprocess.SubprocessError) as exc:
                    failure = (app, exc)
                    continue
                # A permission dialog can delay the probe. Check again afterwards.
                if (
                    not sessions.transcript_allowed(Path(session.path), repos)
                    or _target(session, repos) != target
                ):
                    return _error("changed", "Session or foreground process changed.")
                if script == _ITERM:
                    members = _foreground_pids(target)
                    if str(target[1]) not in members:
                        return _error("changed", "Foreground CLI changed.")
                    identity = "\n".join(members)
                # Both verbs append Return. Keep embedded LF inside one bracketed paste.
                payload = "\x1b[200~" + text + "\x1b[201~"
                if _script("-e", script, tty, identity, payload) != "sent":
                    return _error("changed", "Terminal target changed.")
                return {"ok": True, "terminal": app, "chars": len(text)}
            if failure:
                app, error = failure
                raise error
            return _error(
                "unmatched_tty", "No running supported terminal owns the verified TTY."
            )
    except PermissionError:
        return _error(
            "permission",
            f"In System Settings -> Privacy & Security -> Automation allow the bridge (Python) to control {app}. Check Accessibility there if required.",
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return _error(
            "unconfirmed",
            "Could not verify the terminal or confirm delivery. Check before retrying.",
        )
