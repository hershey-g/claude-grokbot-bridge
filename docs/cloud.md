# Cloud and Remote Control tools

Off by default, and **experimental**. They run the `claude` and `codex` commands with the login you already have
on this machine. They were tested with stand-ins for those commands, not with real cloud accounts, and the
commands may change. You need a recent Claude Code with `--cloud` and `remote-control`, and Codex CLI 0.175.0 or
newer.

They need typing to be on, because they start work on your account. Your plan's limits and costs apply.

```sh
./setup.sh --yes --allow-send
echo 'SESSION_BRIDGE_ENABLE_CLOUD=1' >> ~/.config/claude-grokbot-bridge/local.env
./setup.sh --yes
```

| Tool | What it does |
|---|---|
| `claude_cloud_start`, `claude_cloud_steer` | start a Claude cloud session, or send it a follow-up |
| `codex_cloud_start`, `codex_cloud_resume` | the same for a Codex cloud task |
| `claude_remote_start`, `_list`, `_status`, `_stop` | run Claude Remote Control in an allowed folder |

- `cwd` must be an allowed folder that Claude already trusts. Open it once in Claude yourself first. The bridge
  never answers the trust question for you.
- Prompts are one line, up to 8000 characters. Other programs on the machine can see them while the command starts,
  so keep secrets out.
- If a start times out, look in the app before trying again. It may have started.
- Restarting the service ends the Remote Control sessions it started. Cloud tasks carry on.
- The allowed-folder check covers the folder a task starts from. It cannot check what a cloud environment can reach.
- For a [second machine](second-machine.md), turn this on there too and pass `worker` as `HOST/LOGIN`.

## Local messages and cloud tasks

Grok Bot can start Claude Code and Codex cloud sessions through the tools above.
For messages back to Grok Bot from local Claude Code and Codex sessions, use
`./setup.sh --yes --connect-claude --connect-codex` (see [settings](settings.md)).
Codex rejects local MCP overrides with `--cloud`. Both start and resume omit those overrides
and return a `warning`. The cloud session cannot report back automatically through this bridge.
Check the task directly in Codex.
