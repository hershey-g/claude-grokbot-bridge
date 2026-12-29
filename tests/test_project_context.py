import logging
import stat
from datetime import datetime, timezone
from unittest.mock import patch

import pytest
from starlette.testclient import TestClient

from claude_grokbot_bridge import project_context as pc, server
from tests.test_connector import call
from tests.test_server import _cfg

MINIMAL = "Client onboarding.\n\nPeople:\n- Jo Smith (lead)"
PROJECTS = tuple(f"example-{letter}" for letter in "abcdefgh")


def settings(directory):
    return pc.Settings.from_env(
        {
            "SESSION_BRIDGE_PROJECT_CONTEXT_DIR": str(directory),
            "SESSION_BRIDGE_PROJECT_CONTEXT_PROJECTS": ",".join(PROJECTS),
            "SESSION_BRIDGE_PROJECT_CONTEXT_RESTRICTED": "example-b",
            "SESSION_BRIDGE_PROJECT_CONTEXT_TIMEZONE": "America/New_York",
        }
    )


def write(directory, project, markdown):
    return pc.write(settings(directory), project, markdown)


@pytest.mark.parametrize("project", PROJECTS)
def test_projects(tmp_path, project):
    tmp_path.chmod(0o2775)
    size = write(tmp_path, project, MINIMAL)
    path = tmp_path / f"{project}.md"
    assert size == path.stat().st_size
    assert path.read_text().startswith(MINIMAL)
    assert stat.S_IMODE(path.stat().st_mode) == 0o664
    assert path.stat().st_gid == tmp_path.stat().st_gid


@pytest.mark.parametrize(
    "project",
    [
        "",
        "EXAMPLE-A",
        "example-a ",
        "other",
        "../example-a",
        "/example-a",
        "a/example-a",
        "example-a.md",
        "example-a\0",
    ],
)
def test_name(tmp_path, project):
    with pytest.raises(ValueError, match="project"):
        write(tmp_path, project, "Description")
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "text",
    [
        "```py",
        "~~~",
        "diff --git a/x b/x",
        "@@ -1 +1 @@",
        "+++ b/file",
        "--- a/file",
        "- old\n+ new",
        "-old\n+new",
        "https://github.com/x/y",
        "GitLab.com/a",
        "bitbucket.org/a",
        "git@host:x",
        "ssh://example.org/a.git",
        "a+b" + "@" + "example.invalid",
        "+" + "4" * 12,
        "xxxxxxxxxx".replace("x", "5"),
        "(xxx) xxx-xxxx".replace("x", "5"),
        "x-xxx-xxx-xxxx".replace("x", "5"),
        "xxx.xxx.xxxx".replace("x", "5"),
        "xxx xxx xxxx".replace("x", "5"),
        "xxx-xxxx".replace("x", "5"),
    ],
)
def test_bad_content(tmp_path, text):
    with pytest.raises(ValueError, match="not allowed"):
        write(tmp_path, "example-a", "Summary\n" + text)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "text",
    [
        "Description",
        "People:\n- Jo (lead)",
        "Description\nPeople:",
        "Extra\n" + MINIMAL,
        MINIMAL + "\nNotes",
        MINIMAL + "\n- Jo",
        MINIMAL + "\n- Pat (lead) extra",
        MINIMAL.replace("People:", "Notes:"),
        MINIMAL + "\n- (role)",
    ],
)
def test_minimal_only(tmp_path, text):
    with pytest.raises(ValueError, match="restricted project"):
        write(tmp_path, "example-b", text)
    assert not list(tmp_path.iterdir())


def test_heading(tmp_path):
    write(
        tmp_path,
        "example-b",
        MINIMAL.replace("People:", "## People") + "\n- Anne-Marie O'Neil (PM)",
    )


@pytest.mark.parametrize("month,expected", [(1, "11:05 AM"), (7, "12:05 PM")])
def test_stamp_and_limit(tmp_path, month, expected):
    instant = datetime(2026, month, 5, 16, 5, tzinfo=timezone.utc)
    suffix = f"\n\nUpdated: 2026-{month:02}-05 {expected} America/New_York\n"
    body = "é" + "x" * (4096 - len(suffix) - 2)
    with patch.object(pc, "datetime") as clock:
        clock.now.side_effect = instant.astimezone
        assert write(tmp_path, "example-a", f"Updated: stale\r\n{body}\r\n updated: old") == 4096
        with pytest.raises(ValueError, match="4096"):
            write(tmp_path, "example-a", body + "x")
    assert (tmp_path / "example-a.md").read_text() == body + suffix


@pytest.mark.parametrize("failure", ["replace", "fsync"])
def test_atomic_failure(tmp_path, failure):
    path = tmp_path / "example-a.md"
    path.write_text("before")
    with patch.object(pc.os, failure, side_effect=OSError), pytest.raises(OSError):
        write(tmp_path, "example-a", "after")
    assert list(tmp_path.iterdir()) == [path]
    assert path.read_text() == "before"


def test_symlink(tmp_path):
    path = tmp_path / "example-a.md"
    victim = tmp_path / "victim"
    victim.write_text("before")
    path.symlink_to(victim)
    with pytest.raises(ValueError, match="symlink"):
        write(tmp_path, "example-a", "after")
    assert path.is_symlink() and victim.read_text() == "before"


def test_gateway(roots, tmp_path, caplog):
    app, _ = server.build_app(_cfg(roots, project_context=settings(tmp_path)))
    body = "Private summary about GitHub, https://example.org, 2026-01-02\n---\n- One"
    with caplog.at_level(logging.INFO), TestClient(app) as client:
        for content in [body, body + " ~~~"]:
            result = call(client, "update_project_context", project="example-a", markdown=content)
            assert result["isError"] == (content != body)
    size = (tmp_path / "example-a.md").stat().st_size
    assert f"project=example-a bytes={size}" in caplog.text
    assert "Private summary" not in caplog.text


@pytest.mark.parametrize(
    "project,text",
    [
        ("example-a", "> @@ -1 +1 @@\n> -x\n> +y"),
        ("example-a", "https://raw.githubusercontent.com/x/y/main/a.py"),
        ("example-a", "Summary\n\n    print(42)"),
        ("example-a", "9" * 3 + "\u200b" + "5" * 7),
        (
            "example-b",
            "Work.\nPeople:\n- Jo (lead. " + "We discussed the budget. " * 20 + "Done)",
        ),
        ("example-a", "jo" + "＠" + "example.invalid"),
        ("example-a", "https://git\u200bhub.com/x/y"),
    ],
    ids=["quoted", "raw", "indent", "phone", "notes", "fullwidth", "hidden-host"],
)
def test_qa_regressions(tmp_path, project, text):
    with pytest.raises(ValueError):
        write(tmp_path, project, text)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "text",
    [
        ">> 1. - @@ -1 +1 @@",
        "> - old\n> + new",
        "    code",
        "> -     code",
        "\tcode",
        "Updated: stale\u2066\nWork.",
        "https://objects.githubusercontent.com/x",
        "https://codeload.github.com/x",
        "sub.gitlab.com",
        "sub.bitbucket.org",
    ],
)
def test_nested_and_disallowed_content(tmp_path, text):
    with pytest.raises(ValueError):
        write(tmp_path, "example-a", text)


@pytest.mark.parametrize(
    "text",
    [
        "x" * 201 + "\nPeople:\n- Jo (lead)",
        "Work <!-- note -->\nPeople:\n- Jo (lead)",
        "[Work](plan)\nPeople:\n- Jo (lead)",
        "Work.\nPeople:" + "\n- Jo (lead)" * 21,
        "Work.\nPeople:\n* Jo (lead)",
        "Work.\nPeople:\n- " + "A" * 61 + " (lead)",
        "Work.\nPeople:\n- Jo (" + "a" * 41 + ")",
        "Work.\nPeople:\n- Jo (lead. Notes)",
    ],
)
def test_people_limits(tmp_path, text):
    with pytest.raises(ValueError):
        write(tmp_path, "example-b", text)


def test_people_at_limits(tmp_path):
    entry = "\n- " + "A" * 60 + " (" + "a" * 40 + ")"
    write(tmp_path, "example-b", "x" * 200 + "\nPeople:" + entry * 20)


@pytest.mark.parametrize(
    "text",
    [
        "- Planning\n  - Drafts\n    - Review copy",
        "- Planning\n    - Review drafts",
        "* Planning\n  * Drafts\n    * Review\n      * Publish",
        "+ Planning\n    1. Drafts\n        1) Review\n            + Publish",
        "- Planning\n    Review drafts",
        "-    Planning\n\n      - Drafts",
        "- Planning\n  + Drafts",
        "> Quote\n2. Planning\n\n    Next step",
        "- # Heading\n  2. Planning\n\n      Next step",
        "- Heading\n  ===\n  2. Planning\n\n      Next step",
    ],
)
def test_nested_lists(tmp_path, text):
    write(tmp_path, "example-a", text)
    assert (tmp_path / "example-a.md").read_text().startswith(text)


@pytest.mark.parametrize(
    "text",
    [
        "Summary\n\n    print(42)",
        "Summary\n\n\tprint(42)",
        "Summary\n    - No parent",
        "- - -\n\n    print(42)",
        "- Planning\n\n      print(42)",
        "- Planning\n\n      - print(42)",
        "- Planning\n\n\t  * print(42)",
        "- Planning\n    - Drafts\n\n          1. print(42)",
        "- Planning\n    - Drafts\n          print(42)",
        "- Planning\nSummary\n\n    print(42)",
    ],
)
def test_indented_code(tmp_path, text):
    with pytest.raises(ValueError, match="indented code"):
        write(tmp_path, "example-a", text)
    assert not list(tmp_path.iterdir())


def test_disabled_without_directory(roots):
    import asyncio

    assert pc.Settings.from_env({}) is None
    tools = asyncio.run(server.build_mcp(_cfg(roots)).list_tools())
    assert "update_project_context" not in {tool.name for tool in tools}


@pytest.mark.parametrize(
    "key,value",
    [
        ("PROJECTS", "../example-a"),
        ("PROJECTS", ""),
        ("RESTRICTED", "example-b"),
        ("TIMEZONE", "Invalid/Zone"),
    ],
)
def test_bad_settings(tmp_path, key, value):
    env = {
        "SESSION_BRIDGE_PROJECT_CONTEXT_DIR": str(tmp_path),
        "SESSION_BRIDGE_PROJECT_CONTEXT_PROJECTS": "example-a",
    }
    env["SESSION_BRIDGE_PROJECT_CONTEXT_" + key] = value
    with pytest.raises(ValueError):
        pc.Settings.from_env(env)


@pytest.mark.parametrize("marker", ["2. Planning", "0) Planning", "*", "+ ", "1. "])
def test_paragraph_continuation_is_not_list_parent(tmp_path, marker):
    text = f"Summary\n{marker}\n\n    print(42)"
    with pytest.raises(ValueError, match="indented code"):
        write(tmp_path, PROJECTS[0], text)


@pytest.mark.parametrize("prefix", ["", "Summary\n\n", "# Heading\n", "1. First\n"])
def test_ordered_list_parent(tmp_path, prefix):
    write(tmp_path, PROJECTS[0], prefix + "2. Planning\n\n    Next step")


@pytest.mark.parametrize("hidden", ["\ufe0f", "\u034f", "\u115f", "\u180b", "\u3164", "\uffa0", "\U000e0100"])
def test_hidden_phone(tmp_path, hidden):
    with pytest.raises(ValueError, match="not allowed"):
        write(tmp_path, PROJECTS[0], f"Call 21255{hidden}51234")
