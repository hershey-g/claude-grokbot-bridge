"""Runtime configuration, from environment variables or private settings files.

Everything that widens what the bridge exposes is explicit and off by default:
- ``SESSION_BRIDGE_CLAUDE_DIRS`` / ``SESSION_BRIDGE_CODEX_DIRS`` list the transcript
  directories to scan. Nothing else is ever scanned.
- ``SESSION_BRIDGE_ALLOWED_REPOS`` lists the folders whose sessions may be served.
  Empty means nothing is served.
- ``SESSION_BRIDGE_CF_ACCESS_TEAM`` + ``SESSION_BRIDGE_CF_ACCESS_AUD`` (optional)
  make every MCP request also carry a valid Cloudflare Access JWT.
- Sending exists only with ``SESSION_BRIDGE_ENABLE_SEND=1`` *and* a separate
  ``SESSION_BRIDGE_SEND_TOKEN``; ``SESSION_BRIDGE_DISABLE_SEND=1`` turns it off
  whatever else is set.
- ``BRIDGE_BLOCKED_WORDS`` / ``BRIDGE_BLOCKED_PATHS`` (optional) are never served.
"""

from __future__ import annotations

import logging
import os
import pwd
import re
import socket
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .oauth import Settings as OAuthSettings
    from .federation import Peer

from .exclude import Blocklist, BlocklistError, normalize_repos, path_excluded, repo_is_excluded, set_blocklist
from .project_context import Settings as ContextSettings
from .keys import KeyProblem, require_strong

log = logging.getLogger("claude-grokbot-bridge")

TOKEN_ENV = "SESSION_BRIDGE_TOKEN"
SEND_TOKEN_ENV = "SESSION_BRIDGE_SEND_TOKEN"
WEBHOOK_SECRET_ENV = "SESSION_BRIDGE_WEBHOOK_SECRET"
CLAUDE_DIRS_ENV = "SESSION_BRIDGE_CLAUDE_DIRS"
CODEX_DIRS_ENV = "SESSION_BRIDGE_CODEX_DIRS"
REPOS_ENV = "SESSION_BRIDGE_ALLOWED_REPOS"
CF_TEAM_ENV = "SESSION_BRIDGE_CF_ACCESS_TEAM"
CF_AUD_ENV = "SESSION_BRIDGE_CF_ACCESS_AUD"
HOSTS_ENV = "SESSION_BRIDGE_ALLOWED_HOSTS"
CONFIG_DIR_ENV = "CLAUDE_GROKBOT_BRIDGE_CONFIG"
SESSIONS_FILE, MESSAGES_FILE, LOCAL_FILE = "sessions.env", "messages.env", "local.env"

# hostname, IPv4, or [IPv6], with an optional :port or :* (Starlette's port wildcard)
_DOMAIN_RE = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62}\.)+[A-Za-z]{2,63})$")
_HOST_RE = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62}\.)*[A-Za-z0-9\-]{1,63}|\[[0-9A-Fa-f:]+\])(?::(?:\d{1,5}|\*))?$")
_TRUE = ("1", "true", "yes", "on")


class ConfigError(RuntimeError):
    pass


def _split(val: str | None) -> list[str]:
    return [p for p in (val or "").split(os.pathsep) if p.strip()]


def _flag(env, name: str) -> bool:
    return (env.get(name) or "").strip().lower() in _TRUE


def required_dirs(env, name: str) -> list[Path]:
    """An explicit, absolute dir allowlist. Unset is an error; set-but-empty means none."""
    if name not in env:
        raise ConfigError(f"{name} must be set to an explicit {os.pathsep}-separated list of directories "
                          "(no defaults; set it empty to read none)")
    dirs = []
    for p in _split(env[name]):
        if not os.path.isabs(p):
            raise ConfigError(f"{name}: {p!r} is not an absolute path")
        if not path_excluded(p):
            dirs.append(Path(os.path.realpath(p)))
    return list(dict.fromkeys(dirs))


def allowed_repos(env) -> tuple[str, ...]:
    """The folders whose sessions may be served. Empty is allowed and serves nothing."""
    raw = [p.strip() for p in _split(env.get(REPOS_ENV))]
    if not raw:
        log.warning("%s is empty: no session will be shown", REPOS_ENV)
    for p in raw:
        if problem := folder_problem(p):
            raise ConfigError(f"{REPOS_ENV}: {p!r} {problem}")
    return normalize_repos(raw)


def folder_problem(path: str) -> str | None:
    """Why ``path`` cannot go on the allowlist, or None."""
    if not os.path.isabs(path):
        return "is not an absolute path"
    real = os.path.realpath(path)
    if not os.path.isdir(real):
        return "is not a folder"
    if real == os.path.realpath(os.path.expanduser("~")) or len(Path(real).parts) < 3:
        return "is too broad (list the project folders instead)"
    if path_excluded(path, real) or repo_is_excluded(real):
        return "is on the blocklist, or its git identity cannot be checked against it"
    return None


def cf_access(env) -> tuple[str, str]:
    """Optional Cloudflare Access check: (team domain, audience tag), both or neither."""
    team = (env.get(CF_TEAM_ENV) or "").strip().lower()
    aud = (env.get(CF_AUD_ENV) or "").strip()
    if bool(team) != bool(aud):
        raise ConfigError(f"set both {CF_TEAM_ENV} and {CF_AUD_ENV}, or neither")
    if team:
        team = team.removeprefix("https://").rstrip("/")
        if not _DOMAIN_RE.match(team):
            raise ConfigError(f"{CF_TEAM_ENV}: {team!r} is not a domain (e.g. yourteam.cloudflareaccess.com)")
        if not re.fullmatch(r"[A-Za-z0-9]{16,128}", aud):
            raise ConfigError(f"{CF_AUD_ENV} does not look like an Access application AUD tag")
    return team, aud


def allowed_hosts(env) -> list[str]:
    """Extra Host header values accepted by DNS-rebinding protection (e.g. a tunnel hostname)."""
    out = []
    for h in (env.get(HOSTS_ENV) or "").replace(",", " ").split():
        if not _HOST_RE.match(h):
            raise ConfigError(f"{HOSTS_ENV}: {h!r} is not a hostname[:port]")
        out.append(h)
    return out


def check_bind_host(host: str) -> None:
    if host != "127.0.0.1":
        raise ConfigError("refusing to bind: SESSION_BRIDGE_HOST must be 127.0.0.1")


def read_secret_file(path: str) -> str:
    """Open a private regular file owned by the service user, without following symlinks."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_uid != os.geteuid()):
                raise ConfigError("key file must be owned by the service user and have mode 0600")
            return stream.read(4097).decode("ascii").removesuffix("\n")
    except (OSError, UnicodeError) as exc:
        raise ConfigError("could not read key file") from exc


def secret_value(env, name: str) -> str:
    value, file = env.get(name, ""), env.get(name + "_FILE", "")
    if value and file:
        raise ConfigError(f"set either {name} or {name}_FILE")
    if file:
        value = read_secret_file(file)
    if value and (len(value) > 4096 or not value.isascii() or not value.isprintable()
                  or any(char.isspace() for char in value)):
        raise ConfigError(f"{name} must be a single printable ASCII credential")
    return value


def valid_label(value: str) -> bool:
    return bool(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", value)
                and not path_excluded(value))


def strong_key(name: str, value: str) -> str:
    try:
        return require_strong(name, value)
    except KeyProblem as exc:
        raise ConfigError(str(exc)) from None


def load_token(env: dict[str, str] | None = None) -> str:
    env = os.environ if env is None else env
    return strong_key(TOKEN_ENV, secret_value(env, TOKEN_ENV))


def config_dir(env=None) -> Path:
    env = os.environ if env is None else env
    if env.get(CONFIG_DIR_ENV):
        return Path(env[CONFIG_DIR_ENV])
    base = env.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return Path(base) / "claude-grokbot-bridge"


def read_env_file(path: Path) -> dict[str, str]:
    """KEY=VALUE lines from a private file. A missing file is empty; a loose one is refused."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {}
    except OSError:
        raise ConfigError(f"could not read {path}") from None
    with os.fdopen(fd, encoding="utf-8", errors="replace") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_uid != os.geteuid()):
            raise ConfigError(f"{path} must be owned by you and have mode 0600 (run: chmod 600 {path})")
        lines = stream.read().splitlines()
    out = {}
    for line in lines:
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            value = value.strip()
            if len(value) > 1 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            out[key.strip().removeprefix("export ").strip()] = value
    return out


def settings(service_file: str, env=None) -> dict[str, str]:
    """The service's file, then local.env on top, then real environment variables."""
    env = dict(os.environ if env is None else env)
    folder = config_dir(env)
    return {**read_env_file(folder / service_file), **read_env_file(folder / LOCAL_FILE), **env}


def install_blocklist(env) -> None:
    try:
        set_blocklist(Blocklist.from_env(env))
    except BlocklistError as exc:
        raise ConfigError(str(exc)) from None


def oauth_settings(env) -> OAuthSettings | None:
    # setup.sh loads config before the server dependencies are installed.
    if not any(k.startswith("SESSION_MCP_OAUTH_") and v for k, v in env.items()):
        return None
    from .oauth import settings

    return settings(env)


@dataclass
class Config:
    token: str = field(repr=False)
    host: str = "127.0.0.1"
    port: int = 8765
    host_label: str = field(default_factory=lambda: os.environ.get("SESSION_BRIDGE_HOST_LABEL") or socket.gethostname())
    login: str = field(default_factory=lambda: pwd.getpwuid(os.geteuid()).pw_name)
    claude_dirs: list[Path] = field(default_factory=list)
    codex_dirs: list[Path] = field(default_factory=list)
    allowed_repos: tuple[str, ...] = ()  # deny by default
    extra_hosts: list[str] = field(default_factory=list)
    enable_send: bool = False
    send_token: str = field(default="", repr=False)
    webhook_secret: str = field(default="", repr=False)
    use_tmux: bool = field(default_factory=lambda: sys.platform.startswith(("linux", "darwin")))
    cf_access_team: str = ""  # with cf_access_aud: require a valid Cf-Access-Jwt-Assertion
    cf_access_aud: str = ""
    enable_cloud: bool = False
    remote_settings: str = ""
    peers: tuple[Peer, ...] = ()

    oauth: OAuthSettings | None = field(default_factory=lambda: oauth_settings(os.environ), repr=False)

    project_context: ContextSettings | None = None

    def __post_init__(self) -> None:
        if self.oauth:
            values = [self.token, self.oauth.key, self.oauth.owner]
            values.extend(x for x in (self.oauth.secret, self.send_token, self.webhook_secret) if x)
            if len(set(values)) != len(values):
                raise ConfigError("OAuth credentials must be distinct")
        check_bind_host(self.host)
        self.allowed_repos = normalize_repos(self.allowed_repos)
        if self.webhook_secret and hmac_equal(self.webhook_secret, self.token):
            raise ConfigError(f"{WEBHOOK_SECRET_ENV} must differ from {TOKEN_ENV}")
        if self.send_token and (hmac_equal(self.send_token, self.token)
                                or (self.webhook_secret and hmac_equal(self.send_token, self.webhook_secret))):
            raise ConfigError(f"{SEND_TOKEN_ENV} must differ from {TOKEN_ENV} and {WEBHOOK_SECRET_ENV}")
        strong_key(TOKEN_ENV, self.token)
        if self.webhook_secret:
            strong_key(WEBHOOK_SECRET_ENV, self.webhook_secret)
        if self.send_token:
            strong_key(SEND_TOKEN_ENV, self.send_token)
        if any(peer.label == f"{self.host_label}/{self.login}" for peer in self.peers):
            raise ConfigError("a second machine has the same name and login as this one; "
                              "set SESSION_BRIDGE_HOST_LABEL to different names")

    @property
    def send_enabled(self) -> bool:
        """send_message is registered only when explicitly enabled and a send token exists."""
        return bool(self.enable_send and self.send_token)

    @property
    def credentials(self) -> tuple[str, ...]:
        values = {self.token, self.send_token, self.webhook_secret}
        if self.oauth:
            values.update((self.oauth.key, self.oauth.owner, self.oauth.secret))
        for peer in self.peers:
            values.update((peer.token, peer.send_token))
        return tuple(sorted(values - {""}, key=len, reverse=True))

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "Config":
        env = os.environ if env is None else env
        install_blocklist(env)
        host = env.get("SESSION_BRIDGE_HOST") or "127.0.0.1"
        check_bind_host(host)
        token = load_token(env)
        host_label = env.get("SESSION_BRIDGE_HOST_LABEL") or socket.gethostname()
        login = pwd.getpwuid(os.geteuid()).pw_name
        if not valid_label(host_label) or not valid_label(login):
            raise ConfigError("the host label and login may use only letters, digits, dot, dash and "
                              "underscore, and must not be on the blocklist")
        try:
            port = int(env.get("SESSION_BRIDGE_PORT") or "8765")
        except ValueError:
            raise ConfigError("invalid SESSION_BRIDGE_PORT") from None
        if not 1 <= port <= 65535:
            raise ConfigError("invalid SESSION_BRIDGE_PORT")
        claude_dirs = required_dirs(env, CLAUDE_DIRS_ENV)
        codex_dirs = required_dirs(env, CODEX_DIRS_ENV)
        peers = ()
        if peers_file := env.get("SESSION_BRIDGE_PEERS_FILE"):
            from .federation import load_peers

            peers = load_peers(peers_file)
        enable_send = _flag(env, "SESSION_BRIDGE_ENABLE_SEND") and not _flag(env, "SESSION_BRIDGE_DISABLE_SEND")
        send_token = secret_value(env, SEND_TOKEN_ENV)
        if enable_send and not send_token:
            log.warning("SESSION_BRIDGE_ENABLE_SEND=1 but %s is unset: send_message stays off", SEND_TOKEN_ENV)
        cf_team, cf_aud = cf_access(env)
        try:
            context = ContextSettings.from_env(env)
        except ValueError as exc:
            raise ConfigError(str(exc)) from exc
        cfg = cls(
            project_context=context,
            token=token,
            host=host,
            port=port,
            host_label=host_label,
            login=login,
            claude_dirs=claude_dirs,
            codex_dirs=codex_dirs,
            allowed_repos=allowed_repos(env),
            extra_hosts=allowed_hosts(env),
            enable_send=enable_send,
            send_token=send_token if enable_send else "",
            webhook_secret=secret_value(env, WEBHOOK_SECRET_ENV),
            cf_access_team=cf_team,
            cf_access_aud=cf_aud,
            enable_cloud=_flag(env, "SESSION_BRIDGE_ENABLE_CLOUD"),
            remote_settings=env.get("SESSION_BRIDGE_REMOTE_SETTINGS", ""),
            oauth=oauth_settings(env),
            peers=peers,
        )
        return cfg


def hmac_equal(a: str, b: str) -> bool:
    import hmac
    return hmac.compare_digest(a.encode(), b.encode())
