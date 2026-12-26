from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import re
import time
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from starlette.testclient import TestClient

from claude_grokbot_bridge import oauth as o, server
from claude_grokbot_bridge.config import ConfigError
from tests.test_server import _cfg, HDRS, INIT, TOKEN, make_claude, A, _rpc

BASE = "https://sessions.example"
URI = "https://chatgpt.com/connector/oauth/123"
OWNER = "owner-passphrase"
KEY = "dedicated-secret" * 3
VERIFIER = "x" * 43
PARAMS = dict(
    client_id="static",
    redirect_uri=URI,
    response_type="code",
    code_challenge_method="S256",
    code_challenge=o.b64(hashlib.sha256(VERIFIER.encode()).digest()),
    state="<script>&",
    scope="mcp:tools offline_access",
    resource=BASE + "/mcp",
)
POST = dict(
    grant_type="authorization_code",
    client_id="static",
    client_secret="confidential",
    redirect_uri=URI,
    code_verifier=VERIFIER,
    resource=BASE + "/mcp",
)


@pytest.fixture
def cfg(roots, tmp_path, monkeypatch):
    for k, v in dict(
        PUBLIC_BASE_URL=BASE,
        SIGNING_KEY=KEY,
        APPROVAL_SECRET=OWNER,
        STATIC_CLIENT_ID="static",
        STATIC_CLIENT_SECRET="confidential",
        STATIC_REDIRECT_URIS=URI,
        STATE_DIR=str(tmp_path / "private"),
    ).items():
        monkeypatch.setenv(o.PREFIX + k, v)
    return _cfg(roots, use_tmux=False)


@pytest.fixture
def c(cfg):
    with TestClient(server.build_app(cfg)[0], follow_redirects=False) as client:
        yield client


def form(c, **kwargs):
    r = c.get(o.AUTHORIZE, params={**PARAMS, **kwargs})
    assert r.status_code == 200 and "<script>" not in r.text
    assert (
        r.headers["cache-control"] == "no-store"
        and r.headers["x-frame-options"] == "DENY"
    )
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    csrf = re.search('name="csrf_token" value="([^"]+)"', r.text)[1]
    return dict(csrf_token=csrf, approval_secret=OWNER, decision="approve")


def code(c, **kwargs):
    r = c.post(o.AUTHORIZE, data=form(c, **kwargs))
    assert r.status_code == 303
    q = parse_qs(urlsplit(r.headers["location"]).query)
    assert q["state"] == [PARAMS["state"]]
    return q["code"][0]


def mcp(c, token, body=INIT):
    return c.post(
        "/mcp", headers={**HDRS, "authorization": "Bearer " + token}, json=body
    )


@pytest.mark.parametrize("claims", [None, {"sub": "owner"}])
def test_cf_access_oauth_challenge(cfg, monkeypatch, claims):
    cfg.cf_access_team = "example"
    cfg.cf_access_aud = "audience"
    verify = Mock(return_value=claims)
    monkeypatch.setattr(server.CfAccess, "verify", verify)
    headers = {"cf-access-jwt-assertion": "assertion"}
    if claims is None:
        # Even a valid bearer token must not bypass Cloudflare Access.
        headers["authorization"] = "Bearer " + TOKEN
    with TestClient(server.build_app(cfg)[0]) as client:
        response = client.get("/mcp", headers=headers)
    verify.assert_called_once_with("assertion")
    assert response.status_code == 401
    expected = f'Bearer resource_metadata="{BASE}{o.RESOURCE}"'
    assert response.headers["www-authenticate"] == expected


@pytest.mark.parametrize("assertion", ["invalid", "valid", ""])
def test_cf_access_oauth_probe_lockout(cfg, monkeypatch, assertion):
    cfg.cf_access_team = "example"
    cfg.cf_access_aud = "audience"
    verify = Mock(side_effect=lambda token: {"sub": "owner"} if token == "valid" else None)
    monkeypatch.setattr(server.CfAccess, "verify", verify)
    header = "cf-access-jwt-assertion"
    headers = {header: assertion} if assertion else {}
    expected = f'Bearer resource_metadata="{BASE}{o.RESOURCE}"'
    with TestClient(server.build_app(cfg)[0], follow_redirects=False) as client:
        for _ in range(10):
            response = client.post("/mcp", headers=headers)
            assert response.status_code == 401
            assert response.headers["www-authenticate"] == expected
        if assertion == "invalid":
            assert client.post("/mcp", headers=headers).status_code == 429
            return
        assert client.post("/mcp", headers=headers).status_code == 401
        client.headers[header] = "valid"
        assert client.get(o.RESOURCE).status_code == 200
        assert client.post(o.TOKEN, data=dict(POST, code=code(client))).status_code == 200


def test_discovery(c):
    for path in [o.RESOURCE, o.RESOURCE + "/mcp"]:
        assert c.get(path).json() == dict(
            resource=BASE + "/mcp",
            authorization_servers=[BASE],
            bearer_methods_supported=["header"],
            scopes_supported=o.SCOPES,
        )
    meta = c.get(o.DISCOVERY).json()
    assert meta["issuer"] == BASE and meta["code_challenge_methods_supported"] == [
        "S256"
    ]
    assert (
        meta["grant_types_supported"] == o.GRANTS
        and meta["token_endpoint_auth_methods_supported"] == o.METHODS
    )
    for name in ("registration", "authorization", "token"):
        assert meta[name + "_endpoint"].startswith(BASE + "/oauth/")
    expected = f'Bearer resource_metadata="{BASE}{o.RESOURCE}"'
    assert c.get("/mcp").headers["www-authenticate"] == expected
    assert (
        mcp(c, "bad").headers["www-authenticate"]
        == expected + ', error="invalid_token"'
    )


@pytest.fixture
def client(roots):
    with TestClient(server.build_app(_cfg(roots))[0]) as client:
        yield client


def test_disabled(client):
    for path in ("/mcp", o.DISCOVERY, o.AUTHORIZE):
        assert client.get(path).headers["www-authenticate"] == "Bearer"
    assert mcp(client, TOKEN).status_code == 200


@pytest.mark.parametrize(
    "key,value",
    [
        ("SIGNING_KEY", ""),
        ("APPROVAL_SECRET", ""),
        ("SIGNING_KEY", TOKEN),
        ("PUBLIC_BASE_URL", "http://example.org"),
    ],
)
def test_config(cfg, roots, monkeypatch, key, value):
    monkeypatch.setenv(o.PREFIX + key, value)
    with pytest.raises(ConfigError):
        _cfg(roots)


@pytest.mark.parametrize(
    "uri",
    [
        URI.replace("https", "http"),
        URI.replace(".com", ".com.evil"),
        URI.replace(".com", ".com:443"),
        URI.replace("chat", "me@chat"),
        URI + "#frag",
        URI + "/../a",
        URI + "/%2e%2E/a",
        URI + "/%252e%252e/a",
        URI + "\\a",
        URI + "?evil",
        next(iter(o.DEFAULTS)) + "suffix",
    ],
)
def test_redirect(c, uri):
    assert c.post(o.REGISTER, json={"redirect_uris": [URI, uri]}).status_code == 400
    assert c.get(o.AUTHORIZE, params={**PARAMS, "redirect_uri": uri}).status_code == 400


@pytest.mark.parametrize(
    "bad",
    [
        {"redirect_uris": []},
        {"redirect_uris": [1]},
        {"client_name": ""},
        {"client_name": 1},
        {"token_endpoint_auth_method": "bad"},
        {"grant_types": ["implicit"]},
        {"response_types": ["token"]},
    ],
)
def test_metadata(c, bad):
    assert c.post(o.REGISTER, json={"redirect_uris": [URI], **bad}).status_code == 400



@pytest.mark.parametrize(
    "bad",
    [
        {"response_type": "token"},
        {"code_challenge_method": "plain"},
        {"code_challenge_method": None},
        {"code_challenge": None},
        {"code_challenge": "bad"},
        {"resource": BASE},
        {"scope": "admin"},
        {"client_id": "unknown"},
        {"redirect_uri": next(iter(o.DEFAULTS))},
    ],
)
def test_authorize(c, bad):
    params = {k: v for k, v in {**PARAMS, **bad}.items() if v is not None}
    r = c.get(o.AUTHORIZE, params=params)
    assert r.status_code == 400 and "location" not in r.headers


def test_csrf(c):
    p = form(c)
    assert c.post(o.AUTHORIZE, data={**p, "csrf_token": "bad"}).status_code == 400
    assert c.post(o.AUTHORIZE, data={**p, "scope": "admin"}).status_code == 400
    assert c.post(o.AUTHORIZE, data=p).status_code == 400
    p = form(c)
    r = c.post(o.AUTHORIZE, data={**p, "decision": "deny"})
    assert "error=access_denied" in r.headers["location"]
    assert c.post(o.AUTHORIZE, data=p).status_code == 400


def test_lockout(c, caplog):
    for i in range(5):
        r = c.post(o.AUTHORIZE, data={**form(c), "approval_secret": "sensitive-wrong"})
        assert r.status_code == 403 and "sensitive-wrong" not in r.text + caplog.text
    assert c.post(o.AUTHORIZE, data=form(c)).status_code == 429


@pytest.mark.parametrize(
    "bad",
    [
        {"code_verifier": "y" * 43},
        {"code_verifier": "x" * 42},
        {"code_verifier": "x" * 129},
        {"redirect_uri": next(iter(o.DEFAULTS))},
        {"resource": None},
        {"resource": BASE},
        {"client_secret": "wrong"},
        {"client_id": "unknown"},
    ],
)
def test_exchange_errors(c, bad, caplog):
    params = {**POST, "code": code(c), **bad}
    r = c.post(o.TOKEN, data=params)
    assert r.status_code == 400 and r.headers["pragma"] == "no-cache"
    for secret in [
        OWNER,
        KEY,
        params["code"],
        params["code_verifier"],
        params["client_secret"],
    ]:
        assert secret not in r.text + caplog.text


@pytest.mark.parametrize(
    "kwargs",
    [
        {"auth": ("unknown", "confidential")},
        {"auth": ("static", "wrong")},
        {"headers": {"Authorization": "Basic"}},
        {"headers": {"Authorization": "Basic !!!"}},
        {"headers": {"Authorization": "Basic /w=="}},
        {"headers": {"Authorization": "basic bm9jb2xvbg=="}},
    ],
)
def test_basic_auth_failure(c, kwargs):
    r = c.post(o.TOKEN, data={"grant_type": "authorization_code"}, **kwargs)
    assert r.status_code == 401
    assert r.json()["error"] == "invalid_client"
    assert r.headers["www-authenticate"] == 'Basic realm="oauth"'
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["pragma"] == "no-cache"


def test_basic_auth_success(c):
    data = {**POST, "code": code(c)}
    auth = (data.pop("client_id"), data.pop("client_secret"))
    r = c.post(o.TOKEN, data=data, auth=auth)
    assert r.status_code == 200
    assert r.json()["access_token"]


def test_client_secret_post_failure(c):
    r = c.post(o.TOKEN, data={**POST, "client_secret": "wrong"})
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_client"
    assert "www-authenticate" not in r.headers


@pytest.mark.parametrize("method", o.METHODS)
def test_dynamic(c, cfg, method):
    client = c.post(
        o.REGISTER, json=dict(redirect_uris=[URI], token_endpoint_auth_method=method)
    ).json()
    cid = client["client_id"]
    p = {**POST, "client_id": cid, "code": code(c, client_id=cid, scope="mcp:tools")}
    del p["client_secret"]
    args = {}
    if method != "none":
        secret = client["client_secret"]
        assert c.post(o.TOKEN, data=p).status_code == 400
        raw = (cfg.oauth.directory / "state.json").read_text()
        assert secret not in raw and o.digest(secret) in raw
        if method == "client_secret_basic":
            args["auth"] = (cid, secret)
        else:
            p["client_secret"] = secret
    result = c.post(o.TOKEN, data=p, **args).json()
    assert (
        "refresh_token" not in result
        and mcp(c, result["access_token"]).status_code == 200
    )


def test_rotate_replay(c, cfg):
    p = dict(POST, code=code(c))
    r = c.post(o.TOKEN, data=p)
    assert r.headers["cache-control"] == "no-store"
    assert c.post(o.TOKEN, data=p).json()["error"] == "invalid_grant"
    refresh = r.json()["refresh_token"]
    path = cfg.oauth.directory / "state.json"
    assert (
        path.stat().st_mode & 0o777 == 0o600
        and path.parent.stat().st_mode & 0o777 == 0o700
    )
    assert refresh not in path.read_text() and o.digest(refresh) in path.read_text()
    p = dict(
        grant_type="refresh_token",
        client_id="static",
        client_secret="confidential",
        refresh_token=refresh,
    )
    with TestClient(server.build_app(cfg)[0]) as restarted:
        assert restarted.post(o.TOKEN, data={**p, "scope": "admin"}).status_code == 400
        result = restarted.post(o.TOKEN, data=p).json()
        assert result["refresh_token"] != refresh
        assert mcp(restarted, result["access_token"]).status_code == 200
        assert restarted.post(o.TOKEN, data=p).json()["error"] == "invalid_grant"
        p["refresh_token"] = result["refresh_token"]
        assert restarted.post(o.TOKEN, data=p).json()["error"] == "invalid_grant"
        assert mcp(restarted, result["access_token"]).status_code == 401


def test_access_and_exclusion(c, roots, tmp_path, blocked):
    make_claude(roots[0], str(tmp_path / "project-codename"), A, "blocked-content", "blocked-content")
    token = c.post(o.TOKEN, data=dict(POST, code=code(c))).json()["access_token"]
    for bearer in [TOKEN, token]:
        assert mcp(c, bearer).status_code == 200
        r = mcp(
            c,
            bearer,
            _rpc(
                "tools/call",
                {"name": "read_session", "arguments": {"session_id": "claude:" + A}},
            ),
        )
        assert r.json()["result"]["isError"] and "blocked-content" not in r.text
    claims = jwt.decode(token, KEY, algorithms=["HS256"], audience=BASE + "/mcp")
    assert claims["exp"] - claims["iat"] == 3600
    for bad in [
        dict(iss="evil"),
        dict(aud="elsewhere"),
        dict(scope="offline_access"),
        dict(iat=int(time.time()) + 600),
        dict(exp=0),
    ]:
        assert (
            mcp(c, jwt.encode({**claims, **bad}, KEY, algorithm="HS256")).status_code
            == 401
        )
    assert mcp(c, token[:-3] + "xxx").status_code == 401


def test_expiration(c):
    p = form(c)
    c.app.provider.pending[o.digest(p["csrf_token"])]["expires"] = 0
    assert c.post(o.AUTHORIZE, data=p).status_code == 400
    value = code(c)
    c.app.provider.codes[o.digest(value)]["expires"] = 0
    assert (
        c.post(o.TOKEN, data=dict(POST, code=value)).json()["error"] == "invalid_grant"
    )


def test_concurrent_code(c):
    p = dict(POST, code=code(c))
    with ThreadPoolExecutor(2) as pool:
        results = list(
            pool.map(lambda _: c.post(o.TOKEN, data=p).status_code, range(2))
        )
    assert sorted(results) == [200, 400]


def test_private_storage(cfg, tmp_path):
    directory = cfg.oauth.directory
    directory.mkdir(mode=0o700)
    path = directory / "state.json"
    path.symlink_to(tmp_path / "missing")
    with pytest.raises(OSError):
        server.build_app(cfg)
    path.unlink()
    directory.chmod(0o755)
    with pytest.raises(ValueError):
        server.build_app(cfg)


def test_extra_callback(cfg, roots, monkeypatch):
    uri = "https://approved.example/callback"
    monkeypatch.setenv(o.PREFIX + "ALLOWED_REDIRECT_URIS", uri)
    with TestClient(server.build_app(_cfg(roots))[0]) as client:
        assert client.post(o.REGISTER, json={"redirect_uris": [uri]}).status_code == 201
        assert (
            client.post(
                o.REGISTER, json={"redirect_uris": [uri + "/extra"]}
            ).status_code
            == 400
        )


def test_form_only(c):
    assert c.post(o.TOKEN, json=POST).status_code == 400
    assert (
        c.get(
            o.AUTHORIZE + "?client_id=bad",
            params=[*PARAMS.items(), ("client_id", "bad")],
        ).status_code
        == 400
    )


def register(c):
    response = c.post(o.REGISTER, json={"redirect_uris": [URI]})
    assert response.status_code == 201
    return response.json()["client_id"]


def test_registration_eviction(c):
    ids = [register(c) for _ in range(100)]
    latest = register(c)
    assert list(c.app.provider.data["clients"]) == ids[1:] + [latest]


def test_approved_capacity(c, monkeypatch):
    monkeypatch.setattr(o, "MAX_CLIENTS", 2)
    approved = register(c)
    code(c, client_id=approved)
    register(c)
    latest = register(c)
    assert list(c.app.provider.data["clients"]) == [approved, latest]
    monkeypatch.setattr(o, "MAX_CLIENTS", 3)
    monkeypatch.setattr(o, "REGISTRATION_TTL", 0)
    latest = register(c)
    assert list(c.app.provider.data["clients"]) == [approved, latest]
    code(c, client_id=latest)
    monkeypatch.setattr(o, "MAX_CLIENTS", 2)
    assert c.post(o.REGISTER, json={"redirect_uris": [URI]}).status_code == 429


def test_discovery_probes(c):
    for _ in range(15):
        assert c.post("/mcp").status_code == 401
    for path in (o.RESOURCE, o.DISCOVERY):
        assert c.get(path).status_code == 200
    cid = register(c)
    data = dict(POST, client_id=cid, code=code(c, client_id=cid))
    del data["client_secret"]
    assert c.post(o.TOKEN, data=data).status_code == 200


def test_invalid_credentials_lock_out(c):
    for _ in range(10):
        assert mcp(c, "invalid").status_code == 401
    assert mcp(c, "invalid").status_code == 429


def test_example_secrets():
    lines = (Path(__file__).parents[1] / ".env.example").read_text().splitlines()
    for name in ("SIGNING_KEY", "APPROVAL_SECRET", "STATIC_CLIENT_SECRET"):
        assert f"# {o.PREFIX}{name}=" in lines


@pytest.mark.parametrize("name", ["SIGNING_KEY", "APPROVAL_SECRET"])
@pytest.mark.parametrize("value", ["  # " + "comment" * 8, "   "])
def test_secret_validation(name, value):
    env = {o.PREFIX + "SIGNING_KEY": KEY, o.PREFIX + "APPROVAL_SECRET": OWNER}
    env[o.PREFIX + name] = value
    with pytest.raises(ValueError, match=name):
        o.Settings(env)


def test_refresh_limits(c, monkeypatch):
    monkeypatch.setattr(o, "MAX_FAMILIES", 2)
    monkeypatch.setattr(o, "MAX_USED", 2)
    tokens = [c.post(o.TOKEN, data=dict(POST, code=code(c))).json()["refresh_token"]
              for _ in range(3)]
    token = tokens[-1]
    history = []
    for _ in range(3):
        history.append(o.digest(token))
        data = dict(POST, grant_type="refresh_token", refresh_token=token)
        token = c.post(o.TOKEN, data=data).json()["refresh_token"]
    families = c.app.provider.data["families"]
    assert list(families) == [t.split(".")[0] for t in tokens[1:]]
    assert families[token.split(".")[0]]["used"] == history[-2:]


def test_duplicate_scope(c):
    scope = "offline_access" + " mcp:tools" * 400
    result = c.post(o.TOKEN, data=dict(POST, code=code(c, scope=scope))).json()
    assert result["scope"] == "offline_access mcp:tools"
    assert len(result["access_token"]) < 4096
    assert mcp(c, result["access_token"]).status_code == 200
