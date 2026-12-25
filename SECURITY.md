# Security

## Report a problem

Please report it privately on GitHub: open the **Security** tab of
<https://github.com/hershey-g/claude-grokbot-bridge> and choose **Report a vulnerability**.
Do not open a public issue, and do not include real keys or private transcripts.

This is a volunteer project with no promised response time. Only the latest version gets fixes.

## What counts

Reaching a session, file or message without the right key. Seeing a folder that was not allowed.
Typing into a session when typing is off. A key shown on screen, in a log or to a bot. A way past the
blocklist when it is on.

## What is already known

- A bot you gave both keys to can do anything the session it types into can do.
- Masking secrets in transcripts is best effort. A new kind of secret that gets through is a welcome
  bug report, but not a security hole.
- The blocklist catches names, not meaning. It does not catch look-alike letters from other alphabets,
  and it does not check a bot's replies.
- Anyone who can already act as your login on the machine can read the keys.

## If a key leaks

Run `./setup.sh --yes --rotate-keys` and put the new keys in Grok Bot. This replaces every key and every signing
secret that setup made. Until you save the new signing secret in your routine, the routine still trusts the old one.

A signing secret that Grok Bot gave you is kept, and setup says so. Get a new one in Grok Bot, save it in a private
file, and run `./setup.sh --yes --bot my-bot --webhook-secret-file FILE`.
