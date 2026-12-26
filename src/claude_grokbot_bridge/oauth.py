"""Owner-approved OAuth for the single-process session bridge."""

import base64
import fcntl
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import stat
import tempfile
import threading
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, unquote_plus

import jwt
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

PREFIX = "SESSION_MCP_OAUTH_"
RESOURCE = "/.well-known/oauth-protected-resource"
DISCOVERY = "/.well-known/oauth-authorization-server"
REGISTER = "/oauth/register"
AUTHORIZE = "/oauth/authorize"
TOKEN = "/oauth/token"
PATHS = {RESOURCE, RESOURCE + "/mcp", DISCOVERY, REGISTER, AUTHORIZE, TOKEN}
SCOPES = ["mcp:tools", "offline_access"]
METHODS = ["none", "client_secret_post", "client_secret_basic"]
GRANTS = ["authorization_code", "refresh_token"]
DEFAULTS = {
    "https://chatgpt.com/connector_platform_oauth_redirect",
    "https://chatgpt.com/api/aip/p/oauth/callback",
}
MAX_CLIENTS = 100
REGISTRATION_TTL = 86400
MAX_FAMILIES = 100
MAX_USED = 100
CACHE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
Record = dict[str, Any]


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def random_token() -> str:
    return secrets.token_urlsafe(32)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def urls(raw: str) -> list[str]:
    return [s.strip() for s in raw.split(",") if s.strip()]


def safe_url(uri: str) -> bool:
    # Only literal paths. Reject encoded delimiters and double encoding too.
    return bool(
        re.fullmatch(r"https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?/[A-Za-z0-9~_./-]*", uri)
        and ".." not in uri
        and "/./" not in uri
        and "//" not in uri[8:]
        and urlsplit(uri).port != 0
    )


class Invalid(Exception):
    def __init__(self, error: str = "invalid_request", status: int = 400):
        self.error, self.status = error, status


def check(ok: object, error: str = "invalid_request") -> None:
    if not ok:
        raise Invalid(error)


class Settings:
    def __init__(self, env: dict[str, str]):
        self.base = env.get("SESSION_MCP_OAUTH_PUBLIC_BASE_URL", "").rstrip("/")
        self.key = env.get("SESSION_MCP_OAUTH_SIGNING_KEY", "")
        self.owner = env.get("SESSION_MCP_OAUTH_APPROVAL_SECRET", "")
        for name, value in (("SIGNING_KEY", self.key), ("APPROVAL_SECRET", self.owner)):
            if not value.strip() or value.strip().startswith("#"):
                raise ValueError(f"{PREFIX}{name} must be nonblank and cannot start with #")
        self.extra = urls(env.get("SESSION_MCP_OAUTH_ALLOWED_REDIRECT_URIS", ""))
        self.client = env.get("SESSION_MCP_OAUTH_STATIC_CLIENT_ID", "")
        self.secret = env.get("SESSION_MCP_OAUTH_STATIC_CLIENT_SECRET", "")
        self.redirects = urls(env.get("SESSION_MCP_OAUTH_STATIC_REDIRECT_URIS", ""))
        self.directory = Path(env.get("SESSION_MCP_OAUTH_STATE_DIR", "~/.session-mcp-oauth")).expanduser()
        if (
            not safe_url(self.base + "/")
            or urlsplit(self.base).path
            or len(self.key.strip().encode()) < 32
            or not self.directory.is_absolute()
            or not all(map(safe_url, self.extra))
        ):
            raise ValueError
        if self.client or self.secret or self.redirects:
            if (
                not re.fullmatch(r"[A-Za-z0-9_.~-]{1,128}", self.client)
                or not self.redirects
                or not all(map(self.allowed, self.redirects))
            ):
                raise ValueError

    def allowed(self, uri: str) -> bool:
        return safe_url(uri) and (
            uri in DEFAULTS
            or uri in self.extra
            or uri.startswith("https://chatgpt.com/connector/oauth/")
        )


def settings(env: Mapping[str, str]) -> Settings | None:
    opts = {k: v for k, v in env.items() if k.startswith(PREFIX) and v}
    if not opts:
        return None
    try:
        return Settings(opts)
    except ValueError:
        from .config import ConfigError

        raise ConfigError(
            "Invalid OAuth configuration: check HTTPS origin, secrets and redirects"
        ) from None


def fields(raw: bytes) -> dict[str, str]:
    pairs = parse_qsl(
        raw.decode(), keep_blank_values=True, errors="strict", max_num_fields=32
    )
    check(len(dict(pairs)) == len(pairs))
    return dict(pairs)


class OAuth:
    def __init__(self, cfg: Settings):
        self.cfg = cfg
        self.resource = cfg.base + "/mcp"
        self.lock = threading.Lock()
        self.pending: dict[str, Record] = {}
        self.codes: dict[str, Record] = {}
        self.failures: list[float] = []
        directory = cfg.directory
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = directory.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise ValueError("OAuth requires a private 0700 state directory")
        self.path = directory / "state.json"
        with self.transaction():
            # A refresh family proves approval for legacy registrations.
            families = self.data["families"]
            approved = {f["client_id"] for f in families.values()}
            changed = False
            now = int(time.time())
            for cid, client in self.data["clients"].items():
                if "created_at" not in client:
                    client["created_at"] = now
                    if cid in approved:
                        client["approved_at"] = now
                    changed = True
            while len(families) > MAX_FAMILIES:
                del families[next(iter(families))]
                changed = True
            for record in families.values():
                if len(record["used"]) > MAX_USED:
                    record["used"] = record["used"][-MAX_USED:]
                    changed = True
            if changed:
                self.save(self.data)
            if cfg.client in self.data["clients"]:
                raise ValueError("OAuth client ID collision")

    @contextmanager
    def transaction(self) -> Iterator[None]:
        # Lock the directory since replacement changes the state file inode.
        with self.lock:
            fd = os.open(self.path.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                self.load()
                yield
            finally:
                os.close(fd)

    def load(self) -> None:
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            self.data: Record = {"clients": {}, "families": {}}
            self.save(self.data)
        else:
            with os.fdopen(fd) as f:
                info = os.fstat(fd)
                if (
                    not stat.S_ISREG(info.st_mode)
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_uid != os.geteuid()
                ):
                    raise ValueError("OAuth requires private 0600 state")
                self.data = json.load(f)

    def save(self, data: Record) -> None:
        # Publish in memory only after the atomic replacement succeeds.
        with tempfile.NamedTemporaryFile(
            dir=self.path.parent, mode="w", delete=False
        ) as f:
            try:
                os.fchmod(f.fileno(), 0o600)
                json.dump(data, f)
                f.flush()
                os.fsync(f.fileno())
                os.replace(f.name, self.path)
            finally:
                Path(f.name).unlink(missing_ok=True)
        self.data = data

    def metadata(self, path: str) -> Record:
        base = self.cfg.base
        if path != DISCOVERY:
            return dict(
                resource=self.resource,
                authorization_servers=[base],
                bearer_methods_supported=["header"],
                scopes_supported=SCOPES,
            )
        return dict(
            issuer=base,
            authorization_endpoint=base + AUTHORIZE,
            token_endpoint=base + TOKEN,
            registration_endpoint=base + REGISTER,
            response_types_supported=["code"],
            grant_types_supported=GRANTS,
            code_challenge_methods_supported=["S256"],
            token_endpoint_auth_methods_supported=METHODS,
            scopes_supported=SCOPES,
        )

    async def handle(self, request: Request) -> Response:
        path = request.scope["path"]
        try:
            if request.method == "GET" and path in {
                RESOURCE,
                RESOURCE + "/mcp",
                DISCOVERY,
            }:
                return JSONResponse(self.metadata(path))
            if request.method == "GET" and path == AUTHORIZE:
                raw = request.scope["query_string"]
                check(len(raw) <= 8192)
                params = fields(raw)
            else:
                check(request.method == "POST" and path in {REGISTER, AUTHORIZE, TOKEN})
                media = (
                    request.headers.get("content-type", "")
                    .split(";")[0]
                    .strip()
                    .lower()
                )
                check(
                    media
                    == (
                        "application/json"
                        if path == REGISTER
                        else "application/x-www-form-urlencoded"
                    )
                )
                body = bytearray()
                async for chunk in request.stream():
                    check(len(body) + len(chunk) <= 16384)
                    body.extend(chunk)
                params = json.loads(body.decode()) if path == REGISTER else fields(body)
                check(isinstance(params, dict))
            auth = request.headers.getlist("authorization")
            check(len(auth) <= 1)
            return await run_in_threadpool(
                self.dispatch, path, request.method, params, auth
            )
        except Invalid as exc:
            if (
                path == TOKEN
                and exc.error == "invalid_client"
                and re.match(r"basic(?:\s|$)", request.headers.get("authorization", ""), re.I)
            ):
                return JSONResponse(
                    {"error": exc.error},
                    401,
                    headers={**CACHE, "WWW-Authenticate": 'Basic realm="oauth"'},
                )
            return JSONResponse({"error": exc.error}, exc.status, headers=CACHE)
        except (ValueError, RecursionError):
            return JSONResponse({"error": "invalid_request"}, 400, headers=CACHE)
        except OSError:
            return JSONResponse({"error": "server_error"}, 503, headers=CACHE)

    def dispatch(self, path: str, method: str, p: Record, auth: list[str]) -> Response:
        with self.transaction():
            now = int(time.time())
            for cache in (self.pending, self.codes):
                for key in list(cache):
                    if cache[key]["expires"] <= now:
                        del cache[key]
            if path == REGISTER:
                return self.register(p, now)
            if path == AUTHORIZE:
                return self.form(p, now) if method == "GET" else self.approve(p, now)
            return self.exchange(p, auth, now)

    def register(self, p: Record, now: int) -> Response:
        redirects = p.get("redirect_uris")
        check(
            isinstance(redirects, list)
            and redirects
            and all(isinstance(u, str) and self.cfg.allowed(u) for u in redirects),
            "invalid_redirect_uri",
        )
        method = p.get("token_endpoint_auth_method", "none")
        grants = p.get("grant_types", GRANTS)
        name = p.get("client_name", "MCP client")
        check(
            method in METHODS
            and isinstance(grants, list)
            and "authorization_code" in grants
            and all(g in GRANTS for g in grants)
            and len(grants) == len(set(grants))
            and p.get("response_types", ["code"]) == ["code"]
            and isinstance(name, str)
            and 0 < len(name) <= 128
            and name.strip()
            and name.isprintable(),
            "invalid_client_metadata",
        )
        clients = self.data["clients"].copy()
        # JSON preserves registration order even for same-second arrivals.
        pending = []
        for cid, client in self.data["clients"].items():
            if "approved_at" in client:
                continue
            if client["created_at"] + REGISTRATION_TTL <= now:
                del clients[cid]
            else:
                pending.append(cid)
        if len(clients) >= MAX_CLIENTS:
            if not pending:
                raise Invalid("temporarily_unavailable", 429)
            del clients[pending[0]]
        cid = random_token()
        secret = random_token() if method != "none" else ""
        client = dict(
            redirect_uris=redirects,
            token_endpoint_auth_method=method,
            grant_types=grants,
            response_types=["code"],
            client_name=name,
            client_id=cid,
        )
        self.save(
            {
                **self.data,
                "clients": {**clients, cid: {**client, "created_at": now, "hash": digest(secret)}},
            }
        )
        if secret:
            client.update(client_secret=secret, client_secret_expires_at=0)
        return JSONResponse(client, 201, headers=CACHE)

    def client(self, cid: str) -> Record:
        if cid and cid == self.cfg.client:
            return dict(
                redirect_uris=self.cfg.redirects,
                hash=digest(self.cfg.secret),
                token_endpoint_auth_method="static" if self.cfg.secret else "none",
                grant_types=GRANTS,
            )
        if cid not in self.data["clients"]:
            raise Invalid("invalid_client")
        return self.data["clients"][cid]

    def form(self, p: dict[str, str], now: int) -> Response:
        client = self.client(p.get("client_id", ""))
        uri = p.get("redirect_uri", "")
        check(uri in client["redirect_uris"] and self.cfg.allowed(uri))
        check(
            p.get("response_type") == "code"
            and p.get("code_challenge_method") == "S256"
            and re.fullmatch(r"[A-Za-z0-9_-]{43}", p.get("code_challenge", ""))
        )
        check(p.get("resource", self.resource) == self.resource, "invalid_target")
        scope = " ".join(dict.fromkeys(p.get("scope", "mcp:tools").split(" ")))
        check(
            "mcp:tools" in scope.split(" ") and set(scope.split(" ")) <= set(SCOPES),
            "invalid_scope",
        )
        check(
            "offline_access" not in scope or "refresh_token" in client["grant_types"],
            "invalid_scope",
        )
        check(len(p.get("state", "")) <= 2048 and p.get("state", "").isprintable())
        check(len(self.pending) < 512)
        csrf = random_token()
        self.pending[digest(csrf)] = dict(expires=now + 300, params=p, scope=scope)
        page = f"""<!doctype html><meta charset="utf-8"><title>Session bridge</title>
        <h1>Allow access to session tools?</h1>
        <p>Client {html.escape(p["client_id"])} at {html.escape(uri)}</p>
        <p>Permissions: {html.escape(scope)}</p>
        <form method="post" action="/oauth/authorize">
        <input type="hidden" name="csrf_token" value="{csrf}">
        <label>Owner passphrase <input type="password" name="approval_secret"></label>
        <button name="decision" value="approve">Approve</button>
        <button name="decision" value="deny">Deny</button></form>"""
        return HTMLResponse(
            page,
            headers={
                **CACHE,
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
            },
        )

    def approve(self, p: dict[str, str], now: int) -> Response:
        key = digest(p.get("csrf_token", ""))
        match = next((k for k in self.pending if hmac.compare_digest(k, key)), None)
        if match is None:
            raise Invalid()
        entry = self.pending.pop(match)
        params = entry["params"]
        check(
            all(
                k in {"csrf_token", "approval_secret", "decision"} or params.get(k) == v
                for k, v in p.items()
            )
        )
        check(p.get("decision") in {"approve", "deny"})
        query = {"state": params["state"]} if "state" in params else {}
        if p["decision"] == "deny":
            query["error"] = "access_denied"
        else:
            self.failures = [t for t in self.failures if t > now - 300]
            if len(self.failures) >= 5:
                raise Invalid("temporarily_unavailable", 429)
            if not hmac.compare_digest(
                digest(p.get("approval_secret", "")), digest(self.cfg.owner)
            ):
                self.failures.append(now)
                raise Invalid("access_denied", 403)
            self.failures.clear()
            cid = params["client_id"]
            client = self.client(cid)
            if cid != self.cfg.client and "approved_at" not in client:
                clients = self.data["clients"].copy()
                clients[cid] = {**client, "approved_at": now}
                self.save({**self.data, "clients": clients})
            code = random_token()
            self.codes[digest(code)] = {**entry, "expires": now + 90}
            query["code"] = code
        return RedirectResponse(
            params["redirect_uri"] + "?" + urlencode(query), 303, headers=CACHE
        )

    def authenticate(self, p: dict[str, str], auth: list[str]) -> str:
        cid = p.get("client_id", "")
        method = "client_secret_post" if "client_secret" in p else "none"
        secret = p.get("client_secret", "")
        if auth:
            check(
                method == "none" and auth[0][:6].lower() == "basic ", "invalid_client"
            )
            try:
                raw = base64.b64decode(auth[0][6:], validate=True).decode()
            except ValueError as exc:
                raise Invalid("invalid_client") from exc
            user, sep, password = raw.partition(":")
            check(sep and (not cid or cid == unquote_plus(user)), "invalid_client")
            cid, secret, method = (
                unquote_plus(user),
                unquote_plus(password),
                "client_secret_basic",
            )
        client = self.client(cid)
        expected = client["token_endpoint_auth_method"]
        check(
            (expected == method or (expected == "static" and method != "none"))
            and hmac.compare_digest(client["hash"], digest(secret)),
            "invalid_client",
        )
        return cid

    def exchange(self, p: dict[str, str], auth: list[str], now: int) -> Response:
        cid = self.authenticate(p, auth)
        families = self.data["families"]
        family = ""
        used: list[str] = []
        if p.get("grant_type") == "authorization_code":
            entry = self.codes.pop(digest(p.get("code", "")), None)
            if not entry:
                raise Invalid("invalid_grant")
            params = entry["params"]
            verifier = p.get("code_verifier", "")
            check(
                cid == params["client_id"]
                and p.get("redirect_uri") == params["redirect_uri"]
                and p.get("resource", self.resource) == self.resource
                and ("resource" not in params or "resource" in p)
                and re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", verifier)
                and hmac.compare_digest(
                    b64(hashlib.sha256(verifier.encode()).digest()),
                    params["code_challenge"],
                ),
                "invalid_grant",
            )
            scope = entry["scope"]
            if "offline_access" in scope.split():
                family = random_token()
        elif p.get("grant_type") == "refresh_token":
            token = p.get("refresh_token", "")
            family = token.partition(".")[0]
            record = families.get(family)
            if not record or record["client_id"] != cid:
                raise Invalid("invalid_grant")
            hashed = digest(token)
            if not hmac.compare_digest(record["hash"], hashed):
                if any(hmac.compare_digest(old, hashed) for old in record["used"]):
                    remaining = families.copy()
                    del remaining[family]
                    self.save({**self.data, "families": remaining})
                raise Invalid("invalid_grant")
            scope = " ".join(dict.fromkeys(record["scope"].split()))
            check(
                p.get("resource", self.resource) == record["resource"], "invalid_grant"
            )
            check(
                set(p.get("scope", scope).split()) == set(scope.split()),
                "invalid_scope",
            )
            used = [*record["used"], hashed][-MAX_USED:]
        else:
            raise Invalid("unsupported_grant_type")
        claims = dict(
            iss=self.cfg.base,
            aud=self.resource,
            sub="owner",
            client_id=cid,
            scope=scope,
            iat=now,
            exp=now + 3600,
            jti=random_token(),
        )
        result: Record = dict(scope=scope, token_type="Bearer", expires_in=3600)
        if family:
            claims["sid"] = family
            refresh = family + "." + random_token()
            record = dict(
                client_id=cid,
                scope=scope,
                resource=self.resource,
                hash=digest(refresh),
                used=used,
            )
            updated = {**families, family: record}
            if len(updated) > MAX_FAMILIES:
                del updated[next(iter(updated))]
            self.save({**self.data, "families": updated})
            result["refresh_token"] = refresh
        result["access_token"] = jwt.encode(claims, self.cfg.key, algorithm="HS256")
        return JSONResponse(result, headers=CACHE)

    def valid(self, header: bytes) -> bool:
        if not header.lower().startswith(b"bearer ") or len(header) > 4096:
            return False
        token = header[7:]
        try:
            claims = jwt.decode(
                token,
                self.cfg.key,
                algorithms=["HS256"],
                issuer=self.cfg.base,
                audience=self.resource,
                options={
                    "strict_aud": True,
                    "require": [
                        "iss",
                        "aud",
                        "iat",
                        "exp",
                        "sub",
                        "client_id",
                        "scope",
                        "jti",
                    ],
                },
            )
            signature = token.rsplit(b".", 1)[1]
            return (
                b64(base64.urlsafe_b64decode(signature + b"==")).encode() == signature
                and claims["sub"] == "owner"
                and isinstance(claims["scope"], str)
                and "mcp:tools" in claims["scope"].split()
                and ("sid" not in claims or claims["sid"] in self.data["families"])
            )
        except (
            jwt.InvalidTokenError,
            ValueError,
            TypeError,
            OverflowError,
            RecursionError,
        ):
            return False
