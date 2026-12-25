import pytest

from claude_grokbot_bridge import sessions as S
from claude_grokbot_bridge.exclude import is_excluded
from tests.conftest import make_claude, make_codex

pytestmark = pytest.mark.usefixtures("blocked")


@pytest.mark.parametrize("p", [
    "/home/you/repos/projectcodename", "/home/you/ProjectCodename-app/src", "/srv/project-codename",
    "-home-you-repos-projectcodename-api", "project_codename", "/a/projectcodename2/b",
])
def test_projectcodename_paths_excluded(p):
    assert is_excluded(p)


@pytest.mark.parametrize("p", ["/home/you/repos/grokbot", "/home/you/codename", "project", None, ""])
def test_other_paths_allowed(p):
    assert not is_excluded(p)


def test_blocked_sessions_never_listed_or_read(roots, tmp_path):
    claude, codex = roots
    make_claude(claude, str(tmp_path / "repos/projectcodename-portal"), "11111111-1111-1111-1111-111111111111", "hi", "yo")
    make_claude(claude, str(tmp_path / "repos/ok"), "22222222-2222-2222-2222-222222222222", "hi", "yo")
    make_codex(codex, str(tmp_path / "ProjectCodename"), "33333333-3333-3333-3333-333333333333", "hi", "yo")
    make_codex(codex, str(tmp_path / "fine"), "44444444-4444-4444-4444-444444444444", "hi", "yo")
    found = S.list_sessions([claude], [codex], None, repos=(str(tmp_path),))
    ids = {s.id for s in found}
    assert ids == {"claude:22222222-2222-2222-2222-222222222222", "codex:44444444-4444-4444-4444-444444444444"}
    assert S.find_session("claude:11111111-1111-1111-1111-111111111111", [claude], [codex], (str(tmp_path),)) is None
    assert S.find_session("codex:33333333-3333-3333-3333-333333333333", [claude], [codex], (str(tmp_path),)) is None


def test_blocked_cwd_inside_other_dir(roots, tmp_path):
    """cwd recorded inside the transcript is checked, not just the directory name."""
    claude, codex = roots
    p = make_claude(claude, str(tmp_path / "ok"), "55555555-5555-5555-5555-555555555555", "hi", "yo")
    text = p.read_text().replace(str(tmp_path / "ok"), str(tmp_path / "repos/projectcodename"))
    p.write_text(text)
    assert S.list_sessions([claude], [codex], None, repos=(str(tmp_path),)) == []


def _git_repo(path, remote):
    (path / ".git").mkdir(parents=True)
    (path / ".git" / "config").write_text(f'[remote "origin"]\n\turl = {remote}\n')
    return path


def test_repo_remote_excludes_innocent_dir_name(roots, tmp_path):
    from claude_grokbot_bridge.exclude import repo_is_excluded
    claude, codex = roots
    repo = _git_repo(tmp_path / "work" / "zebra-notes", "https://github.com/example-org/projectcodename-app.git")
    (repo / "sub").mkdir()
    ok = _git_repo(tmp_path / "work" / "other", "https://github.com/example-org/grokbot.git")
    assert repo_is_excluded(str(repo / "sub"))
    assert not repo_is_excluded(str(ok))
    make_claude(claude, str(repo / "sub"), "66666666-6666-6666-6666-666666666666", "hi", "yo")
    make_claude(claude, str(ok), "77777777-7777-7777-7777-777777777777", "hi", "yo")
    make_codex(codex, str(repo), "88888888-8888-8888-8888-888888888888", "hi", "yo")
    # both allowlisted: the remote check still denies the blocked one
    ids = {s.id for s in S.list_sessions([claude], [codex], None, repos=(str(ok), str(repo)))}
    assert ids == {"claude:77777777-7777-7777-7777-777777777777"}


def test_worktree_git_file(tmp_path):
    from claude_grokbot_bridge.exclude import repo_is_excluded
    main = _git_repo(tmp_path / "main", "git@github.com:example-org/ProjectCodename.git")
    wt_gitdir = main / ".git" / "worktrees" / "wt"
    wt_gitdir.mkdir(parents=True)
    (wt_gitdir / "commondir").write_text("../..\n")
    wt = tmp_path / "wt"
    wt.mkdir()
    (wt / ".git").write_text(f"gitdir: {wt_gitdir}\n")
    assert repo_is_excluded(str(wt))


def test_session_text_mentioning_blocked_excluded(roots, tmp_path):
    claude, codex = roots
    make_claude(claude, str(tmp_path / "x"), "99999999-9999-9999-9999-999999999999",
                "Read BRIEF.md for example-org/projectcodename-app", "ok")
    make_codex(codex, str(tmp_path / "y"), "12121212-1212-1212-1212-121212121212", "hi",
               "merged https://github.com/example-org/ProjectCodename-audit/pull/7")
    assert S.list_sessions([claude], [codex], None, repos=(str(tmp_path),)) == []
    assert S.find_session("claude:99999999-9999-9999-9999-999999999999", [claude], [codex], (str(tmp_path),)) is None


def test_transcript_with_blocked_mid_session_refused(roots, tmp_path):
    import json
    import pytest
    claude, codex = roots
    p = make_claude(claude, str(tmp_path / "z"), "13131313-1313-1313-1313-131313131313", "hi", "yo")
    # bury the mention far from head/tail scans
    with open(p, "a") as f:
        f.write(json.dumps({"type": "assistant", "message": {"role": "assistant", "content": "project-codename notes"}}) + "\n")
        for _ in range(3):
            f.write(json.dumps({"type": "user", "message": {"role": "user", "content": "x" * 100_000}}) + "\n")
    s = S.find_session("claude:13131313-1313-1313-1313-131313131313", [claude], [codex], (str(tmp_path),))
    if s is not None:
        with pytest.raises(PermissionError):
            S.read_transcript(s)


def test_global_context_mentions_do_not_exclude(roots, tmp_path):
    """Memory / skill listings / system reminders mention the name in every session; ignore them."""
    import json
    claude, codex = roots
    cwd = tmp_path / "proj"
    sid = "14141414-1414-1414-1414-141414141414"
    name = "ProjectCodename"
    recs = [
        {"type": "attachment", "cwd": str(cwd), "attachment": {"type": "instructions", "files": [
            {"path": str(tmp_path / "global-config" / "CLAUDE.md"), "type": "Project", "content": f"never touch {name}"}]}},
        {"type": "attachment", "cwd": str(cwd), "attachment": {"type": "skill_listing", "content": f"{name} skill"}},
        {"type": "api-request-blob", "message": {"content": [{"type": "text", "text": name}]}},
        {"type": "user", "cwd": str(cwd), "message": {"role": "user", "content": [
            {"type": "text", "text": f"<system-reminder>memory: {name}</system-reminder>"},
            {"type": "text", "text": "fix the build"}]}},
        {"type": "assistant", "cwd": str(cwd), "message": {"role": "assistant", "stop_reason": "end_turn",
                                                           "content": [{"type": "text", "text": "done"}]}},
    ]
    from tests.conftest import write_jsonl
    write_jsonl(claude / "-proj" / f"{sid}.jsonl", recs)
    (s,) = S.list_sessions([claude], [codex], None, repos=(str(tmp_path),))
    msgs = S.read_transcript(s)
    assert name not in json.dumps(msgs)
    assert msgs[0]["text"].strip() == "fix the build"


def test_project_claude_md_in_cwd_excludes(roots, tmp_path):
    claude, codex = roots
    cwd = tmp_path / "zebra-thing"
    sid = "15151515-1515-1515-1515-151515151515"
    recs = [
        {"type": "attachment", "cwd": str(cwd), "attachment": {"type": "instructions", "files": [
            {"path": str(cwd / "CLAUDE.md"), "type": "Project", "content": "# projectcodename-app"}]}},
        {"type": "user", "cwd": str(cwd), "message": {"role": "user", "content": "Read BRIEF.md"}},
    ]
    from tests.conftest import write_jsonl
    write_jsonl(claude / "-zebra-thing" / f"{sid}.jsonl", recs)
    assert S.list_sessions([claude], [codex], None, repos=(str(tmp_path),)) == []


def test_tool_output_mention_is_omitted_not_leaked(roots, tmp_path):
    import json
    claude, codex = roots
    cwd = tmp_path / "ops"
    sid = "16161616-1616-1616-1616-161616161616"
    recs = [
        {"type": "user", "cwd": str(cwd), "message": {"role": "user", "content": "list repos"}},
        {"type": "assistant", "cwd": str(cwd), "message": {"role": "assistant", "content": [
            {"type": "tool_use", "name": "Bash", "input": {"command": "ls ~/repos"}}]}},
        {"type": "user", "cwd": str(cwd), "message": {"role": "user", "content": [
            {"type": "tool_result", "content": "grokbot\nprojectcodename-app\n"}]}},
        {"type": "assistant", "cwd": str(cwd), "message": {"role": "assistant", "content": "two repos"}},
    ]
    from tests.conftest import write_jsonl
    write_jsonl(claude / "-ops" / f"{sid}.jsonl", recs)
    (s,) = S.list_sessions([claude], [codex], None, repos=(str(tmp_path),))
    out = json.dumps(S.read_transcript(s, include_tools=True)).lower()
    assert "projectcodename" not in out and "omitted" in out
