"""The optional blocklist: off by default, and refusing when unsure once it is on."""

import pytest

from claude_grokbot_bridge import exclude as X
from claude_grokbot_bridge import sessions as S
from claude_grokbot_bridge.config import Config, ConfigError
from tests.conftest import TOKEN, make_claude, make_repo

A = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"


def turn_on(words=(), paths=()):
    X.set_blocklist(X.Blocklist.build(words, paths))


def env(**extra):
    return {"SESSION_BRIDGE_TOKEN": TOKEN, "SESSION_BRIDGE_CLAUDE_DIRS": "", "SESSION_BRIDGE_CODEX_DIRS": "", **extra}


def test_off_by_default(tmp_path):
    Config.from_env(env())
    assert not X.blocklist()
    assert not X.is_excluded("project-codename") and not X.path_excluded("/srv/private-example/app")
    # Without a blocklist, a plain folder and a checkout with no remote are both fine.
    (tmp_path / "plain").mkdir()
    assert not X.repo_is_excluded(str(tmp_path / "plain"))


@pytest.mark.parametrize("text", [
    "project-codename", "PROJECT CODENAME", "project_codename", "project...codename", "p-r-o-j-e-c-t codename",
    "projectcodename", "project\u200bcodename", "project\u00adcodename", "project\ncodename", "ｐｒｏｊｅｃｔcodename",
    "projéct codename", "project%20codename", "project%2520codename", "%70%72%6f%6a%65%63%74codename",
    "https://github.com/example-org/Project-Codename.git", "xprojectcodenamex",
])
def test_every_spelling_is_caught(text):
    turn_on(["project-codename"])
    assert X.is_excluded(f"see {text} now") and X.path_excluded(text)


@pytest.mark.parametrize("text", ["project", "codename", "code name project", "100% of the project", "", None])
def test_other_text_passes(text):
    turn_on(["project-codename"])
    assert not X.is_excluded(text)


def test_deeply_encoded_text_is_refused_as_unreadable():
    turn_on(["project-codename"])
    assert X.is_excluded("%" + "25" * 50 + "41")


def test_words_in_other_alphabets():
    turn_on(["проект"])
    assert X.is_excluded("ПРО ЕКТ") and not X.is_excluded("project")


@pytest.mark.parametrize("words", ["ab", "--", "ok-word,x"])
def test_words_too_short_to_match_safely_stop_the_start(words):
    with pytest.raises(ConfigError, match="BRIDGE_BLOCKED_WORDS"):
        Config.from_env(env(BRIDGE_BLOCKED_WORDS=words))


@pytest.mark.parametrize("path", ["/", "/srv", "relative/path"])
def test_paths_too_broad_stop_the_start(path):
    with pytest.raises(ConfigError, match="BRIDGE_BLOCKED_PATHS"):
        Config.from_env(env(BRIDGE_BLOCKED_PATHS=path))


def test_blocked_folder_and_links_into_it(tmp_path):
    private = tmp_path / "private-example"
    (private / "app").mkdir(parents=True)
    (tmp_path / "innocent").symlink_to(private / "app")
    turn_on(paths=[str(private)])
    assert X.path_excluded(private / "app") and X.path_excluded(tmp_path / "innocent")
    assert X.path_excluded(str(private).replace("/", "-"))  # Claude's name for the project folder
    assert X.is_excluded(f"open {private}/notes.txt")
    assert not X.path_excluded(tmp_path / "other")


def test_blocked_folder_cannot_be_allowed(tmp_path):
    repo = make_repo(tmp_path / "private-example" / "app")
    with pytest.raises(ConfigError, match="blocklist"):
        Config.from_env(env(BRIDGE_BLOCKED_PATHS=str(tmp_path / "private-example"),
                            SESSION_BRIDGE_ALLOWED_REPOS=str(repo)))


def test_unreadable_git_identity_is_refused_once_on(tmp_path):
    plain = tmp_path / "plain"
    plain.mkdir()
    allowed = env(SESSION_BRIDGE_ALLOWED_REPOS=str(plain))
    assert Config.from_env(allowed).allowed_repos == (str(plain),)
    with pytest.raises(ConfigError, match="blocklist"):
        Config.from_env({**allowed, "BRIDGE_BLOCKED_WORDS": "project-codename"})


def test_turning_it_on_rescans_cached_sessions(roots, tmp_path):
    claude, _ = roots
    make_claude(claude, str(tmp_path / "x"), A, "about project codename", "ok")

    def listed():
        return S.list_sessions([claude], [], None, repos=(str(tmp_path),))

    assert len(listed()) == 1
    turn_on(["project-codename"])
    assert listed() == []
