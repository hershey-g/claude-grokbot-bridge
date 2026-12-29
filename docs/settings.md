# Settings

`./setup.sh --help` lists every flag. Setup writes these private files in `~/.config/claude-grokbot-bridge/`:

| File | What it is |
|---|---|
| `setup.json` | your answers |
| `sessions.env`, `messages.env`, `messages.json`, `hooks.env` | made from your answers. Do not edit them |
| `local.env` | yours. Anything here wins. Setup never changes it |
| `keys/` | one key per file |

After you change `local.env`, run `./setup.sh --yes`. It checks the settings and restarts the services.
[.env.example](../.env.example) explains every setting, with fake values.

## Blocked words and folders

Off unless you set it. Use it for something that must never be shown to a bot or sent to one, even by mistake:

```sh
# in ~/.config/claude-grokbot-bridge/local.env
BRIDGE_BLOCKED_WORDS=project-codename,another-codename
BRIDGE_BLOCKED_PATHS=/srv/private-example
```

- A word matches in any letter case, with spaces or punctuation between its letters, percent-encoded, accented or
  in full-width letters. `Project Codename`, `project_codename` and `project%2Dcodename` all match.
- It also matches inside longer words. Pick distinctive words of three letters or more.
- A session is hidden if its folder, title, git remote or text matches. Neither client can send a message that matches.
- **When unsure it refuses.** With the list on, every allowed folder must be a git project with an
  ordinary remote address, because that is how its identity is checked.
- It catches names, not meaning, and does not check a bot's replies.

## Events: know when a session finishes

```sh
./setup.sh --yes --events
```

Then add the hook. Merge [deploy/hooks/claude-settings.json](../deploy/hooks/claude-settings.json) into
`~/.claude/settings.json`, or the line in [deploy/hooks/codex-config.toml](../deploy/hooks/codex-config.toml) into
`~/.codex/config.toml`, with your own path. Your bot can then call `recent_events`. The last 500 events are kept
in memory. A hook never stops Claude or Codex: if it cannot send, it gives up quietly.

## Local messages from Claude Code and Codex

The sessions server lets Grok Bot read allowed Claude Code and Codex sessions and optionally send prompts.
For the other direction, connect either or both clients to the messages server on this login.

```sh
./setup.sh --yes --connect-claude --connect-codex
./setup.sh doctor
```

Omit either flag to skip that client. Codex setup requires Python 3.11+ and a Codex CLI supporting
`http_headers_helper`. Setup manages `[mcp_servers.grokbot]` in `$CODEX_HOME/config.toml`
(default `~/.codex/config.toml`) and uses `grokbot-ACCOUNT` for additional accounts.
Move any unrelated server using those names first. Setup remembers the file for updates and uninstall.
Both clients use the same mode-0700 helper per account. It reads a private mode-0600 key at request
time, so rotating keys needs no inline token. Restart clients after setup or rotation.
Codex `--cloud` cannot use the local connector or report back automatically. Check the task directly in Codex.

## More than one messages account

Each account has its own key, limits and history, and cannot see the others:

```sh
./setup.sh --yes --account claude --account work
./setup.sh --yes --bot team-bot --webhook-url https://ADDRESS --allow-account work
```

## Tools the bot gets

| Tool | What it does |
|---|---|
| `list_sessions` | sessions in the allowed folders, newest first |
| `read_session` | one session's messages, secrets masked, page by page |
| `recent_events` | finished, waiting, blocked and pull-request events |
| `send_to_session` | types a prompt into a live session. Only with typing on, and the second key |

`read_transcript` and `send_message` are older names that still work.

If `target_bot` is omitted, null or blank, the bridge uses the only bot allowed
for that account. If several bots are available, choose one explicitly using
`list_grokbot_targets`.

Claude Code and Codex get `list_grokbot_targets`, `send_to_grokbot`, `get_grokbot_reply` and `list_grokbot_messages`.
A message or reply can be up to 32,768 bytes. Each key allows 60 requests a minute in this direction.

**Existing clients** should update even single-answer callbacks.
Send `final: true` on your last reply. Replies without it count as progress
and the request stays open until it expires.

Only a reply from the target bot sets `acknowledged` to `true`. For a queued message, poll
`get_grokbot_reply` with its `request_id`. Webhook failures raise a tool error immediately.
Set `GROKBOT_ACK_TIMEOUT_SECONDS` to a positive finite number of seconds (default 120).
After that interval, polling or listing marks a still-queued message as an error.
Polling raises a tool error and `list_grokbot_messages` shows the reason.

## Doing it without setup

Set the values from `.env.example` as environment variables, run `uv sync --locked --no-dev`, and start
`.venv/bin/claude-grokbot-bridge sessions` or `messages`. Example service files are in
[deploy/systemd](../deploy/systemd), and an example `messages.json` is in [deploy/examples](../deploy/examples).
Use one process per server: limits, events and waiting replies live in memory.
