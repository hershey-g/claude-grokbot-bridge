"""``claude-grokbot-bridge COMMAND``. Each command loads only what it needs."""

from __future__ import annotations

import sys

COMMANDS = {
    "sessions": "run the Grok Bot -> Claude/Codex server",
    "messages": "run the Claude -> Grok Bot server",
    "setup": "set up, change or repair the bridge (use ./setup.sh)",
    "doctor": "check both directions and explain any fix",
    "uninstall": "remove what setup installed",
    "notify": "send one Claude/Codex hook event",
}


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    command = argv[0] if argv else ""
    if command == "sessions":
        from .server import main as run
    elif command == "messages":
        from .reverse import main as run
    elif command in ("setup", "uninstall"):
        from . import setup

        run = setup.main if command == "setup" else setup.uninstall
    elif command == "doctor":
        from .doctor import main as run
    elif command == "notify":
        from .notify import main as run
    else:
        print("usage: claude-grokbot-bridge COMMAND\n")
        print("\n".join(f"  {name:10} {text}" for name, text in COMMANDS.items()))
        return 0 if command in ("-h", "--help") else 2
    return run(argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
