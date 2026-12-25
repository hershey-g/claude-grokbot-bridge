"""What the bridge may serve: an explicit folder allowlist plus an optional blocklist.

A session is served only if every cwd it ever recorded resolves inside one of the
allowed folders (``SESSION_BRIDGE_ALLOWED_REPOS``, deny by default) and not inside a
different git checkout nested in it.

The blocklist is an extra deny layer on top of that, never the only gate. It is empty
by default. ``BRIDGE_BLOCKED_WORDS`` (comma separated) and ``BRIDGE_BLOCKED_PATHS``
(colon separated absolute paths) turn it on. Once it is on it fails closed:

- a word matches in any letter case, with any spaces or punctuation between its
  letters, in full-width or accented forms, and percent-encoded;
- it is checked in paths, project folder names, titles, prompts, messages, tmux names,
  and the git remotes of the folder a session ran in;
- a folder whose git identity cannot be read is refused.

Over-excluding is the intended failure mode.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import subprocess
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from pathlib import PurePath
from typing import Iterable
from urllib.parse import unquote

BLOCKED_WORDS_ENV = "BRIDGE_BLOCKED_WORDS"
BLOCKED_PATHS_ENV = "BRIDGE_BLOCKED_PATHS"
MIN_BLOCKED_LETTERS = 3
_MAX_DECODES = 8


class BlocklistError(ValueError):
    pass


def _fold(value: str) -> str:
    """Case, width and accents removed."""
    value = unicodedata.normalize("NFKD", value).casefold()
    return "".join(c for c in unicodedata.normalize("NFKD", value) if not unicodedata.combining(c))


def _compact(folded: str) -> str:
    return "".join(c for c in folded if c.isalnum())


def _compact_ascii(folded: str) -> str:
    return re.sub("[^a-z0-9]", "", folded)


@dataclass(frozen=True)
class Blocklist:
    """Compact needles plus resolved folders. Empty means the feature is off."""

    needles: tuple[str, ...] = ()
    folders: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.needles or self.folders)

    @classmethod
    def build(cls, words: Iterable[str] = (), paths: Iterable[str] = ()) -> "Blocklist":
        needles, folders = [], []
        for word in words:
            if not word.strip():
                continue
            needle = _compact(_fold(word))
            if len(needle) < MIN_BLOCKED_LETTERS:
                raise BlocklistError(
                    f"{BLOCKED_WORDS_ENV}: each word needs at least {MIN_BLOCKED_LETTERS} letters or digits")
            needles.append(needle)
        for path in paths:
            if not path.strip():
                continue
            path = path.strip()
            if not os.path.isabs(path) or len(PurePath(os.path.normpath(path)).parts) < 3:
                raise BlocklistError(
                    f"{BLOCKED_PATHS_ENV}: use absolute paths at least two folders deep, such as /srv/private-example")
            for form in (os.path.normpath(path), os.path.realpath(path)):
                folders.append(form)
                needle = _compact(_fold(form))
                if len(needle) < MIN_BLOCKED_LETTERS:
                    raise BlocklistError(f"{BLOCKED_PATHS_ENV}: a path is too short to match safely")
                needles.append(needle)
        return cls(tuple(dict.fromkeys(needles)), tuple(dict.fromkeys(folders)))

    @classmethod
    def from_env(cls, env) -> "Blocklist":
        return cls.build((env.get(BLOCKED_WORDS_ENV) or "").split(","),
                         (env.get(BLOCKED_PATHS_ENV) or "").split(os.pathsep))

    def names(self, value: str) -> bool:
        """True if ``value`` mentions a blocked word or path, or cannot be checked."""
        if not self.needles:
            return False
        for _ in range(_MAX_DECODES):
            folded = _fold(value)
            forms = (_compact(folded), _compact_ascii(folded))
            if any(needle in form for needle in self.needles for form in forms):
                return True
            decoded = unquote(value) if "%" in value else value
            if decoded == value:
                return False
            value = decoded
        return True  # still encoded after many rounds: refuse what cannot be read

    def contains(self, path: str) -> bool:
        """True if an absolute ``path`` resolves inside a blocked folder."""
        if not self.folders or not os.path.isabs(path) or "\0" in path:
            return False
        return any(p == f or p.startswith(f.rstrip(os.sep) + os.sep)
                   for p in (os.path.normpath(path), os.path.realpath(path)) for f in self.folders)


_blocklist = Blocklist()


def set_blocklist(blocklist: Blocklist) -> None:
    """Install the process-wide blocklist. Called once when configuration is loaded."""
    global _blocklist
    _blocklist = blocklist


def blocklist() -> Blocklist:
    return _blocklist


def is_excluded(*values: str | PurePath | None) -> bool:
    """True if any given text mentions something on the blocklist."""
    return bool(_blocklist) and any(_blocklist.names(str(v)) for v in values if v)


def path_excluded(*paths: str | PurePath | None) -> bool:
    """True if any path, folder name, repo name or remote URL is on the blocklist."""
    return bool(_blocklist) and any(
        _blocklist.names(str(p)) or _blocklist.contains(str(p)) for p in paths if p)


# ---------------------------------------------------------------- allowed folders

def normalize_repos(repos: Iterable[str | PurePath] | None) -> tuple[str, ...]:
    """Absolute, symlink-resolved folder paths. Relative entries are dropped."""
    out = []
    for r in repos or ():
        s = str(r)
        if s and os.path.isabs(s):
            out.append(os.path.realpath(s))
    return tuple(dict.fromkeys(out))


def has_git(d: str) -> bool:
    """True if ``d`` is the top of a git checkout (``.git`` dir, or a worktree's ``.git`` file)."""
    return os.path.lexists(os.path.join(d, ".git"))


def in_repo(path: str | PurePath | None, repos: tuple[str, ...]) -> bool:
    """Deny by default: True only if ``path`` resolves inside one of ``repos`` and
    not inside another git checkout nested in it (a clone or worktree inside an
    allowed repo is a different repo and needs its own allowlist entry)."""
    if not path or not repos:
        return False
    s = str(path)
    if not os.path.isabs(s):
        return False
    rp = os.path.realpath(s)
    for repo in repos:
        if rp == repo:
            return True
        prefix = repo.rstrip(os.sep) + os.sep
        if not rp.startswith(prefix):
            continue
        d = rp
        while d != repo and d.startswith(prefix):
            if has_git(d):
                break  # inside a nested checkout: only its own entry (if any) can allow it
            d = os.path.dirname(d)
        else:
            return True
    return False


# ---------------------------------------------------------------- git remotes

def _git_config_for(start: str) -> str | None:
    """Path of the git config governing ``start`` (handles worktrees / .git files)."""
    d = os.path.realpath(start)
    for _ in range(40):
        dotgit = os.path.join(d, ".git")
        if os.path.isdir(dotgit):
            return os.path.join(dotgit, "config")
        if os.path.isfile(dotgit):
            try:
                with open(dotgit) as f:
                    line = f.read(4096).strip()
            except OSError:
                return None
            if line.startswith("gitdir:"):
                gitdir = os.path.join(d, line.split(":", 1)[1].strip())
                common = os.path.join(gitdir, "commondir")
                try:
                    with open(common) as f:
                        target = f.read(4097).strip()
                        if not target or len(target) > 4096:
                            return None
                        gitdir = os.path.join(gitdir, target)
                except FileNotFoundError:
                    pass
                except OSError:
                    return None
                return os.path.join(gitdir, "config")
            return None
        if os.path.lexists(dotgit):
            return None
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent
    return None


_REMOTE_KEY = re.compile(r"remote\..+\.(url|pushurl)\Z")
_REMOTE_URL = re.compile(
    r"(?:(?:https?|ssh|git)://(?:[\w.-]+@)?[\w.-]+(?::\d+)?/|(?:[\w.-]+@)?[\w.-]+:)"
    r"[\w./%~+-]+", re.ASCII,
)


def repo_is_excluded(cwd: str | None) -> bool:
    """With a blocklist, refuse unknown checkout identities and check the git remotes.

    Without one there is nothing to look for, so any folder passes.
    """
    if not _blocklist:
        return False
    if not cwd:
        return True
    try:
        cfg = _git_config_for(cwd)
        if not cfg or path_excluded(resolved := os.path.realpath(cfg)):
            return True
        with open(resolved, "rb", opener=_open_git_config) as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode):
                return True
            data = f.read(65537)
            if len(data) > 65536 or _file_key(info) != _file_key(os.fstat(f.fileno())):
                return True
        return _config_excluded(_blocklist, resolved, _file_key(info), hashlib.sha256(data).digest(), data)
    except (OSError, ValueError):
        return True


def _file_key(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _open_git_config(path, flags):
    return os.open(path, flags | os.O_NONBLOCK | os.O_NOFOLLOW)


@lru_cache(maxsize=4096)
def _config_excluded(_rules: Blocklist, _cfg: str, _identity: tuple[int, ...], _digest: bytes,
                     data: bytes) -> bool:
    """Parse only the bytes checked by the cache. Local includes and rewrites are ambiguous."""
    try:
        config = subprocess.run(
            ["git", "config", "--file", "-", "--no-includes", "--null", "--list"],
            input=data, capture_output=True, check=True, timeout=2,
        ).stdout.decode()
    except (OSError, ValueError, subprocess.SubprocessError):
        return True
    if is_excluded(config):
        return True
    has_remote = False
    for item in config.split("\0"):
        key, _, value = item.partition("\n")
        if key == "extensions.worktreeconfig" or key.startswith(("include.", "includeif.", "url.")):
            return True
        if match := _REMOTE_KEY.fullmatch(key):
            if not _REMOTE_URL.fullmatch(value) or path_excluded(unquote(value)):
                return True
            has_remote |= match[1] == "url"
    return not has_remote


def session_excluded(cwd: str | None = None, *texts: str | PurePath | None) -> bool:
    """Blocklist check for a session: cwd as a path, ``texts`` as prose, plus git remotes."""
    return path_excluded(cwd) or is_excluded(*texts) or repo_is_excluded(cwd)


def cwd_allowed(cwd, repos: tuple[str, ...]) -> bool:
    """A recorded cwd is servable only inside an allowed folder and not on the blocklist."""
    if not isinstance(cwd, str) or not in_repo(cwd, repos):
        return False
    return not (path_excluded(cwd, os.path.realpath(cwd)) or repo_is_excluded(cwd))
