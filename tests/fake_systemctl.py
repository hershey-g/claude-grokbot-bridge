"""Stands in for ``systemctl --user`` in tests: starts and stops what the unit files say."""

import os
import shlex
import signal
import subprocess
import sys
from pathlib import Path

home = Path(os.environ["HOME"])
units = home / ".config/systemd/user"
args = [a for a in sys.argv[1:] if not a.startswith("--")]
with open(home / "systemctl.log", "a") as log:
    log.write(" ".join(sys.argv[1:]) + "\n")
if (home / "no-systemd").exists():
    sys.exit(1)


def stop(unit):
    pid = home / f"{unit}.pid"
    if pid.exists():
        os.kill(int(pid.read_text()), signal.SIGKILL)
        pid.unlink()


if args[0] in ("restart", "disable"):
    stop(args[1])
if args[0] == "restart":
    env = {"HOME": str(home)}
    for line in (units / args[1]).read_text().splitlines():
        name, _, value = line.partition("=")
        if name == "Environment":
            variable, _, setting = shlex.split(value)[0].replace("%h", str(home)).partition("=")
            env[variable] = setting
        if name == "ExecStart":
            command = shlex.split(value)
    process = subprocess.Popen(command, env=env, cwd=home, start_new_session=True, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    (home / f"{args[1]}.pid").write_text(str(process.pid))
