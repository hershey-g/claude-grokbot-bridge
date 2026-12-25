"""The folder allowlist, every cwd in a transcript, Cloudflare Access and other scopes."""

import asyncio
import json
import os
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.testclient import TestClient

from claude_grokbot_bridge import server as srv
from claude_grokbot_bridge import sessions as S
from claude_grokbot_bridge.config import Config, ConfigError
from claude_grokbot_bridge.exclude import blocklist, path_excluded
from tests.conftest import TOKEN, claude_records, make_claude, make_codex, write_jsonl
from tests.test_server import A, HDRS, INIT, WSECRET, _signed

pytestmark = pytest.mark.usefixtures("blocked")

B = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
C_ = "cccccccc-cccc-cccc-cccc-cccccccccccc"
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUTH = {**HDRS, "authorization": f"Bearer {TOKEN}"}


def git_repo(path, remote="https://github.com/example-org/grokbot.git"):
    (path / ".git").mkdir(parents=True, exist_ok=True)
    (path / ".git" / "config").write_text(f'[remote "origin"]\n\turl = {remote}\n')
    return path


@pytest.fixture
def dirs(tmp_path):
    claude, codex = tmp_path / "claude" / "projects", tmp_path / "codex" / "sessions"
    claude.mkdir(parents=True)
    codex.mkdir(parents=True)
    return claude, codex


def env_for(tmp_path, **extra):
    env = {"SESSION_BRIDGE_TOKEN": TOKEN,
           "SESSION_BRIDGE_CLAUDE_DIRS": "", "SESSION_BRIDGE_CODEX_DIRS": "",
           "BRIDGE_BLOCKED_WORDS": "project-codename,zebra",
           "SESSION_BRIDGE_ALLOWED_REPOS": str(git_repo(tmp_path / "repos" / "app"))}
    env.update(extra)
    return {k: v for k, v in env.items() if v is not None}


def ids(dirs, repos):
    claude, codex = dirs
    return {s.id for s in S.list_sessions([claude], [codex], None, repos=tuple(repos))}


@pytest.mark.parametrize("bad", ["/", "relative/app", "/nonexistent/repo-xyz"])
def test_bad_entries_refused(tmp_path, bad):
    with pytest.raises(ConfigError):
        Config.from_env(env_for(tmp_path, SESSION_BRIDGE_ALLOWED_REPOS=bad))


@pytest.mark.parametrize("name,remote", [
    ("zebra-notes", "https://github.com/example-org/notes.git"),
    ("project-codename-app", "https://github.com/example-org/app.git"),
    ("innocent", "git@github.com:example-org/projectcodename-app.git"),
    ("innocent", "https://github.com/example-org/Project-Codename.git"),
    ("innocent", "git@github.com:example-org/client-zebra-kitchen.git"),
    ("innocent", "https://github.com/example-org/zebra-garden"),
    ("innocent", "https://github.com/example-org/clientzebra-kitchen.git"),
    ("myzebra-tools", "https://github.com/example-org/tools.git"),
])
def test_flagged_repo_refused_at_startup(tmp_path, name, remote):
    repo = git_repo(tmp_path / name, remote)
    with pytest.raises(ConfigError, match="blocklist"):
        Config.from_env(env_for(tmp_path, SESSION_BRIDGE_ALLOWED_REPOS=str(repo)))


def test_repos_are_resolved(tmp_path):
    repo = git_repo(tmp_path / "real")
    (tmp_path / "link").symlink_to(repo)
    two = git_repo(tmp_path / "two")
    cfg = Config.from_env(env_for(tmp_path, SESSION_BRIDGE_ALLOWED_REPOS=f"{tmp_path / 'link'}:{two}"))
    assert cfg.allowed_repos == (os.path.realpath(repo), os.path.realpath(two))


def test_sibling_repo_in_same_parent_not_served(dirs, tmp_path):
    # A sibling checkout stays hidden unless it is listed itself.
    app = git_repo(tmp_path / "repos" / "app")
    other = git_repo(tmp_path / "repos" / "other-app", "https://github.com/example-org/other-app.git")
    make_claude(dirs[0], str(app), A, "hi", "yo")
    make_claude(dirs[0], str(app / "src"), C_, "hi", "yo")
    make_claude(dirs[0], str(other), B, "hi", "yo")
    make_codex(dirs[1], str(other / "web"), "dddddddd-dddd-dddd-dddd-dddddddddddd", "hi", "yo")
    assert ids(dirs, [str(app)]) == {f"claude:{A}", f"claude:{C_}"}
    assert S.find_session(f"claude:{B}", [dirs[0]], [dirs[1]], (str(app),)) is None


def test_nested_checkout_inside_allowed_repo_denied(dirs, tmp_path):
    app = git_repo(tmp_path / "app")
    nested = git_repo(app / "scratch" / "clone", "https://github.com/example-org/other.git")
    make_claude(dirs[0], str(nested / "src"), A, "hi", "yo")
    make_claude(dirs[0], str(app / "scratch"), B, "hi", "yo")
    assert ids(dirs, [str(app)]) == {f"claude:{B}"}
    # listing the nested checkout itself makes it servable
    assert ids(dirs, [str(app), str(nested)]) == {f"claude:{A}", f"claude:{B}"}


def test_remote_changed_later_is_denied(dirs, tmp_path):
    app = git_repo(tmp_path / "app")
    make_claude(dirs[0], str(app), A, "hi", "yo")
    assert ids(dirs, [str(app)]) == {f"claude:{A}"}
    cfg = app / ".git" / "config"
    cfg.write_text('[remote "origin"]\n\turl = git@github.com:example-org/zebra-kitchen.git\n')
    later = time.time() + 5
    os.utime(cfg, (later, later))
    assert ids(dirs, [str(app)]) == set()


def test_heuristic_still_denies_inside_allowed_repo(dirs, tmp_path):
    app = git_repo(tmp_path / "app")
    make_claude(dirs[0], str(app / "zebra-notes"), A, "hi", "yo")
    make_claude(dirs[0], str(app / "docs"), B, "hi", "the Project Codename portal is down")
    make_claude(dirs[0], str(app / "ok"), C_, "hi", "yo")
    assert ids(dirs, [str(app)]) == {f"claude:{C_}"}


@pytest.mark.parametrize("value,hit", [
    ("git@github.com:example-org/client-zebra-kitchen.git", True),
    ("/Users/you/repos/my-zebra-fork", True),
    ("https://github.com/example-org/Zebra-Garden", True),
    ("/home/you/repos/project_codename", True),
    ("git@github.com:example-org/clientzebra-kitchen.git", True),  # "zebra-" after a letter
    ("/home/you/repos/repo_zebra-x", True),                 # ... or an underscore
    ("https://github.com/example-org/my2zebra-tools", True),     # ... or a digit
    ("/home/you/repos/claude-grokbot-bridge", False),
    ("/home/you/repos/answers", False),
    ("git@github.com:example-org/swift-tools.git", False),
])
def test_blocked_dash_anywhere_in_paths_and_remotes(value, hit):
    assert path_excluded(value) is hit


def test_no_repos_means_nothing_even_with_sessions(dirs, tmp_path):
    app = git_repo(tmp_path / "app")
    make_claude(dirs[0], str(app), A, "hi", "yo")
    assert ids(dirs, []) == set()
    assert S.find_session(f"claude:{A}", [dirs[0]], [dirs[1]], ()) is None


# ---------------- every cwd in the whole transcript

def _filler(cwd, sid, n, size=2000):
    return [{"type": "user" if i % 2 == 0 else "assistant", "cwd": cwd, "sessionId": sid,
             "message": {"role": "user" if i % 2 == 0 else "assistant",
                         "content": [{"type": "text", "text": f"step {i} " + "x" * size}]}}
            for i in range(n)]


def _claude_with_middle(dirs, good, bad_record, sid=A):
    """A transcript whose bad record is past the head (60 lines) and before the tail window."""
    recs = claude_records(good, sid, "start", "ok")
    recs += _filler(good, sid, 100, 50)
    recs.append(bad_record)
    recs += _filler(good, sid, 400, 2000)  # ~800 KB: more than the 256 KB tail window
    path = write_jsonl(dirs[0] / good.replace("/", "-") / f"{sid}.jsonl", recs)
    bad = json.dumps(bad_record)
    # the record is really outside what the old head/tail check looked at
    assert bad not in json.dumps(S._head(path)) and bad not in json.dumps(S._tail(path))
    return path


def test_control_long_clean_transcript_is_served(dirs, tmp_path):
    app = git_repo(tmp_path / "app")
    _claude_with_middle(dirs, str(app), {"type": "user", "cwd": str(app / "src"), "sessionId": A,
                                         "message": {"role": "user", "content": "cd src"}})
    assert ids(dirs, [str(app)]) == {f"claude:{A}"}


def test_claude_cwd_outside_repo_in_the_middle(dirs, tmp_path):
    app = git_repo(tmp_path / "app")
    elsewhere = tmp_path / "elsewhere"
    _claude_with_middle(dirs, str(app), {"type": "user", "cwd": str(elsewhere), "sessionId": A,
                                         "message": {"role": "user", "content": "cd elsewhere"}})
    assert ids(dirs, [str(app)]) == set()
    assert S.find_session(f"claude:{A}", [dirs[0]], [dirs[1]], (str(app),)) is None


def test_claude_flagged_cwd_in_the_middle(dirs, tmp_path):
    app = git_repo(tmp_path / "app")
    _claude_with_middle(dirs, str(app), {"type": "user", "cwd": str(app / "zebra-scratch"), "sessionId": A,
                                         "message": {"role": "user", "content": "look here"}})
    assert ids(dirs, [str(app)]) == set()


def test_claude_cwd_in_nested_flagged_clone(dirs, tmp_path):
    app = git_repo(tmp_path / "app")
    clone = git_repo(app / "tmp" / "copy", "git@github.com:example-org/projectcodename-app.git")
    _claude_with_middle(dirs, str(app), {"type": "system", "cwd": str(clone), "sessionId": A})
    assert ids(dirs, [str(app), str(clone)]) == set()  # denied even if someone listed it


def test_codex_turn_context_in_the_middle(dirs, tmp_path):
    app = git_repo(tmp_path / "app")
    sid = B
    recs = [{"type": "session_meta", "timestamp": "2026-12-04T12:00:00Z", "payload": {"id": sid, "cwd": str(app)}}]
    recs += [{"type": "turn_context", "payload": {"cwd": str(app)}}] * 10
    recs.append({"type": "turn_context", "payload": {"cwd": str(tmp_path / "private")}})
    recs += [{"type": "response_item", "payload": {"type": "message", "role": "assistant",
                                                    "content": [{"type": "output_text", "text": "y" * 2000}]}}] * 400
    recs.append({"type": "turn_context", "payload": {"cwd": str(app)}})
    path = write_jsonl(dirs[1] / "2026" / "12" / "04" / f"rollout-2026-12-04T12-00-00-{sid}.jsonl", recs)
    assert "private" not in json.dumps(S._head(path, 5)) + json.dumps(S._tail(path))
    assert ids(dirs, [str(app)]) == set()
    assert S.find_session(f"codex:{sid}", [dirs[0]], [dirs[1]], (str(app),)) is None


@pytest.mark.parametrize("bad", [123, ["/x"], {"p": 1}, ""])
def test_non_string_or_empty_cwd_denies(dirs, tmp_path, bad):
    app = git_repo(tmp_path / "app")
    p = make_claude(dirs[0], str(app), A, "hi", "yo")
    with open(p, "a") as f:
        f.write(json.dumps({"type": "system", "cwd": bad}) + "\n")
    assert ids(dirs, [str(app)]) == set()


def test_session_without_any_cwd_denied(dirs, tmp_path):
    app = git_repo(tmp_path / "app")
    write_jsonl(dirs[0] / "x" / f"{A}.jsonl", [{"type": "user", "message": {"role": "user", "content": "hi"}}])
    assert ids(dirs, [str(app)]) == set()


def test_scan_is_incremental_and_sees_appends(dirs, tmp_path):
    app = git_repo(tmp_path / "app")
    p = make_claude(dirs[0], str(app), A, "hi", "yo")
    assert ids(dirs, [str(app)]) == {f"claude:{A}"}
    offset = S._HISTORY_CACHE[(str(p), blocklist())][3]
    assert offset == p.stat().st_size
    with open(p, "a") as f:
        f.write(json.dumps({"type": "user", "cwd": "/etc", "message": {"role": "user", "content": "x"}}) + "\n")
    assert ids(dirs, [str(app)]) == set()
    # a rewritten file (new inode, smaller) is rescanned from the start
    tmp = p.with_suffix(".new")
    write_jsonl(tmp, claude_records(str(app), A, "hi", "yo"))
    os.replace(tmp, p)
    assert ids(dirs, [str(app)]) == {f"claude:{A}"}


def test_file_rewritten_in_place_is_rescanned(dirs, tmp_path):
    app = git_repo(tmp_path / "app")
    p = make_claude(dirs[0], str(app), A, "hi", "yo")
    assert ids(dirs, [str(app)]) == {f"claude:{A}"}
    ino = p.stat().st_ino
    bad = claude_records("/etc", A, "hi", "yo") + claude_records(str(app), A, "hi", "y" * 500)
    with open(p, "r+") as f:  # same inode, larger, different start
        f.truncate(0)
        f.write("\n".join(json.dumps(r) for r in bad) + "\n")
    assert p.stat().st_ino == ino
    assert ids(dirs, [str(app)]) == set()


def test_partial_last_line_counted_once_complete(dirs, tmp_path):
    app = git_repo(tmp_path / "app")
    p = make_claude(dirs[0], str(app), A, "hi", "yo")
    line = json.dumps({"type": "user", "cwd": "/etc", "message": {"role": "user", "content": "x"}})
    with open(p, "a") as f:
        f.write(line[:30])
    assert "/etc" not in S.all_cwds(p)
    with open(p, "a") as f:
        f.write(line[30:] + "\n")
    assert "/etc" in S.all_cwds(p)
    assert ids(dirs, [str(app)]) == set()


def test_read_transcript_rechecks_every_record(dirs, tmp_path):
    app = git_repo(tmp_path / "app")
    p = make_claude(dirs[0], str(app), A, "hi", "yo")
    s = S.find_session(f"claude:{A}", [dirs[0]], [dirs[1]], (str(app),))
    assert s
    # the session leaves the repo between find_session and read_transcript
    with open(p, "a") as f:
        f.write(json.dumps({"type": "assistant", "cwd": str(tmp_path / "private"),
                            "message": {"role": "assistant", "content": [{"type": "text", "text": "secret plan"}]}}) + "\n")
    with pytest.raises(PermissionError):
        S.read_transcript(s, repos=(str(app),))


def test_over_http(dirs, tmp_path):
    app = git_repo(tmp_path / "app")
    _claude_with_middle(dirs, str(app), {"type": "user", "cwd": "/etc", "sessionId": A,
                                         "message": {"role": "user", "content": "x"}})
    make_claude(dirs[0], str(app), B, "hi", "yo")
    cfg = Config(token=TOKEN, claude_dirs=[dirs[0]], codex_dirs=[dirs[1]], allowed_repos=(str(app),), use_tmux=False)
    with TestClient(srv.build_app(cfg)[0]) as c:
        c.post("/mcp", json=INIT, headers=AUTH)
        r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                 "params": {"name": "list_sessions", "arguments": {}}}, headers=AUTH)
        listed = {s["id"] for s in json.loads(r.json()["result"]["content"][0]["text"])["sessions"]}
        assert listed == {f"claude:{B}"}
        r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                 "params": {"name": "read_transcript", "arguments": {"session_id": f"claude:{A}"}}},
                   headers=AUTH)
        assert r.json()["result"]["isError"]


# ---------------- Cloudflare Access JWT

TEAM, AUD = "example.cloudflareaccess.com", "a" * 64


class FakeJWKS:
    def __init__(self, key):
        self.key, self.fail = key, False

    def get_signing_key_from_jwt(self, token):
        if self.fail:
            raise jwt.PyJWKClientError("fetch failed")
        return type("K", (), {"key": self.key})()


@pytest.fixture(scope="module")
def rsa_keys():
    return (rsa.generate_private_key(public_exponent=65537, key_size=2048),
            rsa.generate_private_key(public_exponent=65537, key_size=2048))


def _jwt(key, **over):
    now = int(time.time())
    claims = {"aud": [AUD], "iss": f"https://{TEAM}", "iat": now, "exp": now + 300, "email": "h@example.com"}
    claims.update(over)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm="RS256")


@pytest.fixture
def cf(rsa_keys, dirs, tmp_path):
    good, _ = rsa_keys
    app_repo = git_repo(tmp_path / "app")
    make_claude(dirs[0], str(app_repo), A, "hi", "yo")
    cfg = Config(token=TOKEN, claude_dirs=[dirs[0]], codex_dirs=[dirs[1]], allowed_repos=(str(app_repo),),
                 use_tmux=False, webhook_secret=WSECRET, cf_access_team=TEAM, cf_access_aud=AUD)
    app, mcp = srv.build_app(cfg)
    assert isinstance(app.cf_access, srv.CfAccess)
    fake = FakeJWKS(good.public_key())
    app.cf_access = srv.CfAccess(TEAM, AUD, jwks_client=fake)
    with TestClient(app) as c:
        yield c, mcp, fake


def test_cf_access_valid_jwt_and_bearer_needed(cf, rsa_keys):
    c, _, _ = cf
    good, _ = rsa_keys
    hdr = {srv.CF_JWT_HEADER.decode(): _jwt(good)}
    assert c.post("/mcp", json=INIT, headers=AUTH).status_code == 401  # bearer alone is not enough
    assert c.post("/mcp", json=INIT, headers={**HDRS, **hdr}).status_code == 401  # JWT alone neither
    assert c.post("/mcp", json=INIT, headers={**AUTH, **hdr}).status_code == 200


@pytest.mark.parametrize("bad", ["wrong_aud", "wrong_iss", "expired", "other_key", "no_exp", "garbage", "alg_none"])
def test_cf_access_bad_jwts_refused(cf, rsa_keys, bad):
    c, _, _ = cf
    good, other = rsa_keys
    tok = {
        "wrong_aud": lambda: _jwt(good, aud=["b" * 64]),
        "wrong_iss": lambda: _jwt(good, iss="https://evil.cloudflareaccess.com"),
        "expired": lambda: _jwt(good, iat=int(time.time()) - 7200, exp=int(time.time()) - 3600),
        "other_key": lambda: _jwt(other),
        "no_exp": lambda: _jwt(good, exp=None),
        "garbage": lambda: "not.a.jwt",
        "alg_none": lambda: jwt.encode({"aud": [AUD], "iss": f"https://{TEAM}", "exp": int(time.time()) + 300,
                                        "iat": int(time.time())}, None, algorithm="none"),
    }[bad]()
    r = c.post("/mcp", json=INIT, headers={**AUTH, srv.CF_JWT_HEADER.decode(): tok})
    assert r.status_code == 401


def test_cf_access_key_fetch_failure_denies(cf, rsa_keys):
    c, _, fake = cf
    fake.fail = True
    r = c.post("/mcp", json=INIT, headers={**AUTH, srv.CF_JWT_HEADER.decode(): _jwt(rsa_keys[0])})
    assert r.status_code == 401


def test_cf_access_does_not_block_signed_events(cf):
    c, mcp, _ = cf
    raw, h = _signed({"source": "claude", "host": "h", "session": A, "event": "finished",
                      "summary": "ok", "pr_url": None, "time": "2026-12-07T00:00:00Z"})
    assert c.post("/events", content=raw, headers=h).json()["stored"]


def test_cf_access_config(tmp_path):
    with pytest.raises(ConfigError, match="both"):
        Config.from_env(env_for(tmp_path, SESSION_BRIDGE_CF_ACCESS_TEAM=TEAM))
    with pytest.raises(ConfigError, match="both"):
        Config.from_env(env_for(tmp_path, SESSION_BRIDGE_CF_ACCESS_AUD=AUD))
    with pytest.raises(ConfigError):
        Config.from_env(env_for(tmp_path, SESSION_BRIDGE_CF_ACCESS_TEAM="not a domain", SESSION_BRIDGE_CF_ACCESS_AUD=AUD))
    cfg = Config.from_env(env_for(tmp_path, SESSION_BRIDGE_CF_ACCESS_TEAM=f"https://{TEAM}/",
                                  SESSION_BRIDGE_CF_ACCESS_AUD=AUD))
    assert (cfg.cf_access_team, cfg.cf_access_aud) == (TEAM, AUD)
    assert "cf-access=on" in srv.describe(cfg)
    assert Config.from_env(env_for(tmp_path)).cf_access_team == ""


# ---------------- non-http scopes

def _drive(scope):
    called, sent = [], []

    async def inner(scope, receive, send):
        called.append(scope["type"])

    async def receive():
        return {"type": "websocket.connect"}

    async def send(msg):
        sent.append(msg)

    asyncio.run(srv.BearerAuth(inner, TOKEN)(scope, receive, send))
    return called, sent


def test_websocket_refused_even_with_token():
    scope = {"type": "websocket", "path": "/mcp", "client": ("127.0.0.1", 1),
             "headers": [(b"authorization", f"Bearer {TOKEN}".encode())]}
    called, sent = _drive(scope)
    assert called == [] and sent == [{"type": "websocket.close", "code": 1008}]


def test_unknown_scope_type_dropped():
    called, sent = _drive({"type": "webtransport", "path": "/mcp", "headers": []})
    assert called == [] and sent == []


def test_lifespan_passes_through():
    called, _ = _drive({"type": "lifespan"})
    assert called == ["lifespan"]


# ---------------- docs

def test_env_example_documents_tunnel_host():
    text = open(os.path.join(REPO, ".env.example")).read()
    assert "SESSION_BRIDGE_ALLOWED_HOSTS=bridge.example.com" in text
    assert "SESSION_BRIDGE_ALLOWED_REPOS=" in text


def test_pyjwt_pinned():
    assert '"pyjwt[crypto]==' in open(os.path.join(REPO, "pyproject.toml")).read()


