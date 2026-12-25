"""The docs must match the program."""

import re
from pathlib import Path

import pytest

from claude_grokbot_bridge import setup as installer

ROOT = Path(__file__).resolve().parents[1]
DOCS = [ROOT / "README.md", ROOT / "SECURITY.md", *sorted((ROOT / "docs").glob("*.md"))]


@pytest.mark.parametrize("doc", DOCS, ids=lambda p: p.name)
def test_links_and_flags_exist(doc):
    text = doc.read_text()
    for link in re.findall(r"\]\((?!https?://)([^)#]+)", text):
        assert (doc.parent / link).exists(), link
    known = set(re.findall(r"--[a-z][a-z-]+", installer.parser().format_help())) | {"--send-test"}
    for line in re.findall(r"\./setup\.sh[^\n`]*", text):
        for flag in re.findall(r"--[a-z][a-z-]+", line.split("#")[0]):
            assert flag in known, (flag, line)


def test_every_documented_setting_is_read_by_the_code():
    code = "".join(p.read_text() for p in (ROOT / "src").rglob("*.py"))
    for name in re.findall(r"^#? ?([A-Z_]{8,})=", (ROOT / ".env.example").read_text(), re.M):
        assert name.removesuffix("_FILE") in code, name


def test_readme_opens_with_the_prompt_and_says_it_is_unofficial():
    text = (ROOT / "README.md").read_text()
    assert "Not affiliated" in text and text.index("```text") < text.index("## Or do it yourself")
    assert "Never ask me to paste a key" in text


def test_docs_say_what_rotating_keys_replaces():
    """A supplied signing secret is kept, so no text may promise that every key is replaced."""
    shown = " ".join(installer.parser().format_help().split())
    assert "signing secret this setup made (one from Grok Bot is kept)" in shown
    for name in ("README.md", "SECURITY.md"):
        text = (ROOT / name).read_text()
        assert "--rotate-keys" in text and "--webhook-secret-file FILE" in text, name


@pytest.mark.parametrize("name", ["README.md", "docs/settings.md", "docs/cloud.md"])
def test_clients_and_cloud_limit(name):
    text = (ROOT / name).read_text()
    assert "Claude Code and Codex" in text
    assert "--connect-claude" in text and "--connect-codex" in text
    assert "--cloud" in text and "report back automatically" in text
    if name == "README.md":
        assert "--connect-codex" in text.split("```text")[1].split("```")[0]
        assert "messages server <-- Claude Code and Codex" in text
