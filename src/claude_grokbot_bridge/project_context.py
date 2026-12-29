"""Validate and atomically replace a gateway project summary."""

import os
import re
import tempfile
import unicodedata
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

PREFIX_ENV = "SESSION_BRIDGE_PROJECT_CONTEXT_"
SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")


@dataclass(frozen=True)
class Settings:
    directory: Path
    projects: frozenset[str]
    restricted: frozenset[str]
    timezone: ZoneInfo

    @classmethod
    def from_env(cls, env: dict[str, str]) -> "Settings | None":
        directory = env.get(PREFIX_ENV + "DIR", "").strip()
        if not directory:
            return None

        def slugs(key):
            return frozenset(s.strip() for s in env.get(PREFIX_ENV + key, "").split(",") if s.strip())

        projects = slugs("PROJECTS")
        restricted = slugs("RESTRICTED")
        if not projects or not all(SLUG.fullmatch(s) for s in projects):
            raise ValueError("configure a nonempty list of valid project slugs")
        if not restricted <= projects:
            raise ValueError("restricted projects must be allowed projects")
        try:
            timezone = ZoneInfo(env.get(PREFIX_ENV + "TIMEZONE") or "UTC")
        except (ValueError, ZoneInfoNotFoundError) as exc:
            raise ValueError("invalid project context time zone") from exc
        return cls(Path(directory), projects, restricted, timezone)


UPDATED = re.compile(r"\s*updated\s*:.*", re.I)
PATCH = re.compile(r"^[ \t]*(?:diff --git\b|@@(?:\s|$)|(?:---|\+\+\+)(?:[ \t]|[ab]/))", re.M)
REPO = re.compile(r"\b(?:github(?:usercontent)?\.com|gitlab\.com|bitbucket\.org)\b|git@|\.git\b", re.I)
# Unicode DerivedCoreProperties.txt, Default_Ignorable_Code_Point.
DEFAULT_IGNORABLE = re.compile(
    r"[\u00ad\u034f\u061c\u115f-\u1160\u17b4-\u17b5\u180b-\u180f"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f"
    r"\ufeff\uffa0\ufff0-\ufff8\U0001bca0-\U0001bca3"
    r"\U0001d173-\U0001d17a\U000e0000-\U000e0fff]"
)
EMAIL = re.compile(r"[^\s@]@[^\s@]+\.[\w-]+")
PHONE = re.compile(
    r"\+[1-9](?:[ .()-]*\d){6,14}|"
    r"(?<!\d)(?:1[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]*\d{3}[ .-]?\d{4}(?!\d)|"
    r"(?<![\d-])\d{3}[-. ]\d{4}(?!\d)"
)
PERSON = re.compile(r"- ([^()]{1,60}) \(([^\W\d_][\w &.,/'-]{0,39})\)")
LINK = re.compile(r"<!--|\[|<a\b|\b(?:[a-z][\w+.-]*://|www\.|[\w-]+\.[a-z]{2,}\b)", re.I)
# Consume 1–4 padding spaces. With 5 or more, leave all but one for the code check.
LIST_MARKER = re.compile(r"(?:[-*+]|([0-9]{1,9})[.)]) (?: {0,3}(?! ))?")
THEMATIC_BREAK = re.compile(r"(?:- *){3,}|(?:\* *){3,}|(?:_ *){3,}")
PREFIX = re.compile(rf" {{0,3}}(?:> ?|{LIST_MARKER.pattern})")


def _valid_person(line: str) -> bool:
    match = PERSON.fullmatch(line)
    if not match:
        return False
    name, role = match.groups()
    return (
        name[0].isalpha()
        and name == name.rstrip()
        and all(c.isalpha() or c in " .’'-" for c in name)
        and ". " not in role
    )


def _check_blocks(lines: list[str]) -> None:
    minus: set[int] = set()
    plus: set[int] = set()
    content_columns: list[int] = []
    paragraph = False
    for line in lines:
        if not line:
            paragraph = False
            continue
        line = line.expandtabs(4)
        content = line.lstrip(" ")
        indent = len(line) - len(content)
        while content_columns and indent < content_columns[-1]:
            content_columns.pop()
            paragraph = False
        parent = content_columns[-1] if content_columns else 0
        depth = len(content_columns)
        marker = LIST_MARKER.match(content)
        # Only nonempty bullets and ordered starts of 1 interrupt paragraphs.
        if marker and paragraph and (
            not content[marker.end() :].strip()
            or (marker[1] is not None and int(marker[1]) != 1)
        ):
            marker = None
        boundary = THEMATIC_BREAK.fullmatch(content)
        if paragraph and re.fullmatch(r"=+|-+", content):
            boundary = True
        if marker and indent - parent < 4 and not boundary:
            content_columns.append(indent + marker.end())
            line = content
            content = content[marker.end() :]
        else:
            line = line[parent:]
        # A quote or ATX heading leaves no open paragraph in its parent.
        paragraph = not boundary and not re.match(r">|#{1,6}(?: |$)", content)
        # Check each nesting level so stripping a list marker cannot hide a change.
        while True:
            if re.match(r" {4}| {0,3}\t", line):
                raise ValueError("indented code blocks are not allowed")
            if PATCH.match(line):
                raise ValueError("diffs and patches are not allowed")
            if re.match(r" *-(?!-).", line):
                minus.add(depth)
            if re.match(r" *\+(?!\+).", line):
                plus.add(depth)
            prefix = PREFIX.match(line)
            if not prefix:
                break
            if ">" not in prefix.group():
                depth += 1
            line = line[prefix.end() :]
        if "```" in line or "~~~" in line:
            raise ValueError("code fences are not allowed")
    if minus & plus:
        raise ValueError("diffs and patches are not allowed")


def _check_restricted(lines: list[str]) -> None:
    if (
        not 3 <= len(lines) <= 22
        or len(lines[0]) > 200
        or LINK.search(lines[0])
        or re.match(r"[#>*+-]|\d+\. |people:?$", lines[0], re.I)
        or not re.fullmatch(r"(?:#{1,6} +People:?|People:)", lines[1], re.I)
        or not all(_valid_person(line) for line in lines[2:])
    ):
        raise ValueError("restricted project requires one description line, People: and - Name (role) bullets only")


def _render(settings: Settings, project: str, markdown: str) -> bytes:
    if DEFAULT_IGNORABLE.search(markdown) or any(unicodedata.category(c) == "Cf" for c in markdown):
        raise ValueError("Unicode format characters are not allowed")
    lines = [line.rstrip() for line in markdown.splitlines() if not UPDATED.fullmatch(line)]
    body = "\n".join(lines).strip()
    if not body or "\0" in body:
        raise ValueError("provide a plain-language description")
    stamp = datetime.now(settings.timezone).strftime("Updated: %Y-%m-%d %-I:%M %p") + f" {settings.timezone}"
    data = f"{body}\n\n{stamp}\n".encode()
    if len(data) > 4096:
        raise ValueError("summary including Updated line exceeds 4096 UTF-8 bytes")
    lines = [unicodedata.normalize("NFKC", line) for line in lines]
    _check_blocks(lines)
    body = "\n".join(lines)
    if REPO.search(body):
        raise ValueError("repository links are not allowed")
    if EMAIL.search(body):
        raise ValueError("email addresses are not allowed")
    if PHONE.search(body):
        raise ValueError("phone numbers are not allowed")
    if project in settings.restricted:
        _check_restricted([line.strip() for line in lines if line.strip()])
    return data


def write(settings: Settings, project: str, markdown: str) -> int:
    if project not in settings.projects or not SLUG.fullmatch(project):
        raise ValueError("unknown project")
    directory = settings.directory
    data = _render(settings, project, markdown)
    target = directory / f"{project}.md"
    dir_fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
    try:
        # mkstemp uses O_EXCL. Set permissions explicitly despite the service umask.
        fd, temp = tempfile.mkstemp(dir=directory)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fchmod(fd, 0o664)
                os.fsync(fd)
            if target.is_symlink():
                raise ValueError("refusing to replace a symlink")
            os.replace(temp, target)
        except BaseException:
            Path(temp).unlink(missing_ok=True)
            raise
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    return len(data)
