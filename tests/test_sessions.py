import json

import pytest

from claude_grokbot_bridge import sessions as S
from claude_grokbot_bridge.tmux import Pane
from tests.conftest import make_claude, make_codex

A = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
B = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"


def test_status_running_waiting_done(roots, tmp_path):
    claude, codex = roots
    make_claude(claude, str(tmp_path), A, "do it", "working", open_turn=True)
    make_codex(codex, str(tmp_path / "x"), B, "go", "done", complete=True, age=4000)
    found = {s.id: s for s in S.list_sessions([claude], [codex], [], repos=(str(tmp_path),))}
    assert found[f"claude:{A}"].status == S.RUNNING
    assert found[f"codex:{B}"].status == S.DONE


def test_waiting_when_pane_alive(roots, tmp_path):
    claude, codex = roots
    make_claude(claude, str(tmp_path), A, "do it", "finished, what next?", age=600)
    pane = Pane(target="work:0.0", pane_pid=1, cwd=str(tmp_path), agent="claude", agent_cwd=str(tmp_path))
    (s,) = S.list_sessions([claude], [codex], [pane], repos=(str(tmp_path),))
    assert s.status == S.WAITING
    assert s.tmux_target == "work:0.0"
    assert s.pane_match == "heuristic"


def test_ambiguous_when_two_panes_share_cwd(roots, tmp_path):
    claude, codex = roots
    make_claude(claude, str(tmp_path), A, "one", "x", age=100)
    make_claude(claude, str(tmp_path), B, "two", "y", age=50)
    panes = [Pane(target=f"w{i}:0.0", pane_pid=i, cwd=str(tmp_path), agent="claude", agent_cwd=str(tmp_path))
             for i in (1, 2)]
    found = S.list_sessions([claude], [codex], panes, repos=(str(tmp_path),))
    assert {s.pane_match for s in found} == {"ambiguous"}


def test_exact_match_from_resume_cmdline(roots, tmp_path):
    claude, codex = roots
    make_claude(claude, str(tmp_path), A, "one", "x", age=100)
    make_claude(claude, str(tmp_path), B, "two", "y", age=50)
    panes = [Pane(target="w1:0.0", pane_pid=1, cwd=str(tmp_path), agent="claude", agent_cwd=str(tmp_path),
                  agent_cmdline=f"claude --resume {A}")]
    found = {s.id: s for s in S.list_sessions([claude], [codex], panes, repos=(str(tmp_path),))}
    assert found[f"claude:{A}"].tmux_target == "w1:0.0"
    assert found[f"claude:{A}"].pane_match == "exact"


def test_read_transcript_is_redacted(roots, tmp_path):
    claude, codex = roots
    leak = "ghp_" + "q" * 36
    make_claude(claude, str(tmp_path), A, f"use token {leak}", "ok I will not print OPENAI_API_KEY=sk-abcdefabcdefabcdefabcdef")
    s = S.find_session(f"claude:{A}", [claude], [codex], (str(tmp_path),))
    msgs = S.read_transcript(s)
    joined = str(msgs)
    assert leak not in joined
    assert "sk-abcdefabcdefabcdefabcdef" not in joined
    assert [m["role"] for m in msgs] == ["user", "assistant"]


def test_codex_transcript(roots, tmp_path):
    claude, codex = roots
    make_codex(codex, str(tmp_path), B, "hello", "hi there")
    s = S.find_session(B, [claude], [codex], (str(tmp_path),))
    assert s.id == f"codex:{B}"
    assert [m["text"] for m in S.read_transcript(s)] == ["hello", "hi there"]


def test_find_session_rejects_path_tricks(roots, tmp_path):
    claude, codex = roots
    assert S.find_session("claude:../../etc/passwd", [claude], [codex], (str(tmp_path),)) is None
    assert S.find_session("codex:*", [claude], [codex], (str(tmp_path),)) is None
    assert S.find_session("claude:[a-z]*", [claude], [codex], (str(tmp_path),)) is None


def test_public_view_hides_path(roots, tmp_path):
    claude, codex = roots
    make_claude(claude, str(tmp_path), A, "x", "y")
    (s,) = S.list_sessions([claude], [codex], None, repos=(str(tmp_path),))
    assert "path" not in s.public()


def test_unreadable_or_missing_dirs_are_skipped(roots, tmp_path):
    claude, codex = roots
    make_claude(claude, str(tmp_path), A, "x", "y")
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        found = S.list_sessions([claude, locked, tmp_path / "missing"], [codex, locked], None, repos=(str(tmp_path),))
        assert [s.id for s in found] == [f"claude:{A}"]
    finally:
        locked.chmod(0o700)


def test_last_message_found_behind_large_trailing_records(roots, tmp_path):
    claude, codex = roots
    p = make_claude(claude, str(tmp_path), A, "do it", "the answer")
    with open(p, "a") as f:
        for _ in range(2):
            f.write(json.dumps({"type": "attachment", "attachment": {"type": "x", "content": "z" * 300_000}}) + "\n")
    (s,) = S.list_sessions([claude], [codex], None, repos=(str(tmp_path),))
    assert s.last_message == "assistant: the answer"


@pytest.mark.parametrize(("kind", "field"), [("ai-title", "aiTitle"), ("custom-title", "customTitle")])
def test_claude_title_survives_conversation_beyond_tail(roots, tmp_path, kind, field):
    claude, codex = roots
    path = make_claude(claude, str(tmp_path), A, "do it", "the answer")
    repos = (str(tmp_path),)
    assert S.list_sessions([claude], [codex], None, repos=repos)[0].title == "Test title"

    def append_conversation(title):
        message = {"type": "assistant", "message": {"content": "More conversation. " * 512}}
        with path.open("a") as out:
            out.write(json.dumps({"type": kind, field: title}) + "\n")
            for _ in range(S.TAIL_BYTES // len(json.dumps(message)) + 2):
                out.write(json.dumps(message) + "\n")

    for title in ("Initial fixture name", "Updated fixture name"):
        append_conversation(title)
        assert all(record.get(field) != title for record in S._tail(path))
        for _ in range(2):
            session, = S.list_sessions([claude], [codex], None, repos=repos)
            assert session.public()["name"] == title
