# Mac (untested)

Nobody has run this project on a Mac. The parts for it are here because they are generic, and automated tests cover
their logic, but expect problems.

```sh
./setup.sh --allow-untested-mac
```

This writes the settings and keys but starts nothing. Either keep the commands it prints running, or adapt the
[launchd example](../deploy/mac/com.example.claude-grokbot-sessions.plist), copy it to `~/Library/LaunchAgents/` and load it:

```sh
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.example.claude-grokbot-sessions.plist
```

Uninstall does not remove a launchd file. Unload it with `launchctl bootout` and delete it yourself.

## Typing into Terminal and iTerm2

With typing on, the bridge can also type into a running Terminal.app tab or iTerm2 session without tmux. It does so
only if exactly one live `claude` or `codex` in an allowed folder matches the session. Start it with
`claude --resume SESSION-ID` or `codex resume SESSION-ID`. macOS asks once for permission under
System Settings, Privacy & Security, Automation. It never types into whichever window is in front.
