# Add a second machine

Your bot can use one address and see sessions on several machines or logins. The first machine asks the
others. This was tested between two bridges on one Linux machine.

1. **On the second machine,** set up the bridge with its own folders and keys, and give it a different name:

   ```sh
   ./setup.sh --yes --direction sessions --folder /home/you/projects/app
   echo 'SESSION_BRIDGE_HOST_LABEL=laptop' >> ~/.config/claude-grokbot-bridge/local.env
   ./setup.sh --yes
   ```

2. **Give the first machine a private way to reach it.** Either an https address of its own, or an SSH tunnel
   that you keep running on the first machine:

   ```sh
   ssh -N -L 127.0.0.1:8766:127.0.0.1:8765 you@laptop.example.com
   ```

3. **Copy its key.** Move the second machine's `keys/sessions.key` to the first machine by a private route such as
   `scp`, into `~/.config/claude-grokbot-bridge/peers/`, and run `chmod 600` on it.

4. **On the first machine,** list it in `~/.config/claude-grokbot-bridge/peers.json`. Start from
   [the example](../deploy/examples/peers.example.json). `login` is the login name on the second machine. The
   endpoint must be `https://HOST/mcp` or `http://127.0.0.1:PORT/mcp`. Then add to `local.env`:

   ```sh
   SESSION_BRIDGE_PEERS_FILE=/home/you/.config/claude-grokbot-bridge/peers.json
   ```

5. Run `./setup.sh --yes` and `./setup.sh doctor`.

For typing, turn it on for both machines and add `send_token_file` to the entry, with a copy of the second
machine's `send.key`. Each machine still checks its own folder list, blocklist and keys.

With a second machine, the list covers the last day unless the bot asks for more.
A machine that is off is named under `unavailable`. Up to 16 can be added.
Uninstall leaves `peers.json` and `peers/` in place, because you made them. Delete them yourself.
