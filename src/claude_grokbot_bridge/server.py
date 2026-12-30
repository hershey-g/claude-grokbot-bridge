"""Session bridge MCP server (streamable HTTP).

Tools: list_sessions, read_session, recent_events, and (only when explicitly
enabled with a separate send token) send_to_session. Cloud and Remote Control require additional opt-in.
MCP accepts the static bearer or an optional OAuth access token (and,
when configured, a valid Cloudflare Access JWT). TCP binds to 127.0.0.1 only.
"""

from __future__ import annotations

import argparse
import asyncio
import collections
import hashlib
import hmac
import json
import logging
import math
import os
import re
import secrets
import sys
import time
from contextvars import ContextVar
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import Context, FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from . import sessions as S
from . import mac_terminal, tmux, oauth, project_context
from .cloud import SAFE_ERRORS, TOOLS as CLOUD_TOOLS, Service, safe_result
from .config import SESSIONS_FILE, Config, ConfigError, settings, valid_label
from .exclude import cwd_allowed, is_excluded, path_excluded, session_excluded
from .federation import EVENT_RETENTION, SEND_TOKEN_HEADER, events_from_peers, list_from_peers
from .notify import sign
from .redact import redact, redact_obj, redact_truncate

log = logging.getLogger("claude-grokbot-bridge")
_MCP_REQUEST = ContextVar("bridge_mcp_request", default=False)


class _MCPLogFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        # SDK records can contain the entire request, including validation inputs and traces.
        if _MCP_REQUEST.get():
            record.msg = "MCP request diagnostic"
            record.args = ()
            record.exc_info = record.exc_text = record.stack_info = None
        return True


_MCP_LOG_FILTER = _MCPLogFilter()
_MCP_REQUEST_LOGGERS = (
    "mcp.server.transport_security", "mcp.server.streamable_http", "mcp.server.streamable_http_manager",
    "mcp.server.lowlevel.server", "mcp.server.session", "mcp.server.fastmcp.server", "mcp.shared.session",
)


class _MCPDiagnostics:
    """Keep attacker-controlled SDK diagnostics out of errors and service logs."""

    def __init__(self, app: ASGIApp, path: str):
        self.app, self.path = app, path
        for logger in _MCP_REQUEST_LOGGERS:
            logging.getLogger(logger).addFilter(_MCP_LOG_FILTER)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"] != self.path:
            await self.app(scope, receive, send)
            return
        start = None

        async def safe_send(message):
            nonlocal start
            if message["type"] == "http.response.start":
                headers = dict(message["headers"])
                if headers.get(b"content-type", b"").startswith(b"application/json"):
                    start = message
                    return
            elif start is not None and message["type"] == "http.response.body":
                # The stateless SDK sends JSON envelopes in a single response body.
                body = message.get("body", b"")
                if body:
                    envelope = json.loads(body)
                    if isinstance(envelope, dict) and isinstance(error := envelope.get("error"), dict):
                        envelope["error"] = {"code": error.get("code", -32603), "message": "MCP request failed"}
                        body = json.dumps(envelope).encode()
                        headers = [(k, v) for k, v in start["headers"] if k != b"content-length"]
                        headers.append((b"content-length", str(len(body)).encode()))
                        start = {**start, "headers": headers}
                        message = {**message, "body": body}
                await send(start)
                start = None
            await send(message)

        token = _MCP_REQUEST.set(True)
        try:
            await self.app(scope, receive, safe_send)
        finally:
            _MCP_REQUEST.reset(token)

MAX_SEND_CHARS = 8000
DEFAULT_FEDERATED_MAX_AGE_DAYS = 1
EVENTS_PATH = "/events"
EVENT_TYPES = {"finished", "waiting", "blocked", "pr_opened"}
EVENT_SOURCES = {"claude", "codex"}
EVENT_MAX_AGE_S = 300
EVENT_MAX_BYTES = 64 * 1024
EVENT_FIELDS = ("source", "host", "session", "event", "summary", "pr_url", "time")

# Per caller identity: at most RATE_LIMIT requests per RATE_WINDOW_S; after
# AUTH_FAIL_LIMIT failed auths within AUTH_FAIL_WINDOW_S that identity gets 429
# for LOCKOUT_S. The identity is the presented bearer credential (a keyed hash of
# it), or the client IP when none is presented. Behind cloudflared every client is
# loopback, so keying on IP would let anyone lock the real token out; keyed on the
# credential, a valid token never accumulates failures.
RATE_LIMIT = 120
RATE_WINDOW_S = 60
AUTH_FAIL_LIMIT = 10
AUTH_FAIL_WINDOW_S = 600
LOCKOUT_S = 900
_MAX_TRACKED = 10_000

CF_JWT_HEADER = b"cf-access-jwt-assertion"
_ID_SALT = secrets.token_bytes(16)



class Limiter:
    """In-memory per-identity rate limit and failed-auth lockout."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self._hits: dict[str, collections.deque] = {}
        self._fails: dict[str, collections.deque] = {}
        self._locked: dict[str, float] = {}

    def _prune(self) -> None:
        if len(self._hits) + len(self._fails) + len(self._locked) < _MAX_TRACKED:
            return
        now = self.clock()
        self._locked = {k: v for k, v in self._locked.items() if v > now}
        self._hits = {k: q for k, q in self._hits.items() if q and q[-1] > now - RATE_WINDOW_S}
        self._fails = {k: q for k, q in self._fails.items() if q and q[-1] > now - AUTH_FAIL_WINDOW_S}

    def locked(self, key: str) -> bool:
        until = self._locked.get(key)
        return bool(until and until > self.clock())

    def blocked(self, key: str) -> bool:
        """Count a request; True if ``key`` is locked out or over the rate limit."""
        if self.locked(key):
            return True
        return self.rate_limited(key)

    def rate_limited(self, key: str) -> bool:
        """Count a request against ``key``'s rate limit only."""
        now = self.clock()
        self._prune()
        q = self._hits.setdefault(key, collections.deque())
        while q and q[0] <= now - RATE_WINDOW_S:
            q.popleft()
        if len(q) >= RATE_LIMIT:
            return True
        q.append(now)
        return False

    def fail(self, key: str) -> None:
        now = self.clock()
        q = self._fails.setdefault(key, collections.deque())
        while q and q[0] <= now - AUTH_FAIL_WINDOW_S:
            q.popleft()
        q.append(now)
        if len(q) >= AUTH_FAIL_LIMIT:
            self._locked[key] = now + LOCKOUT_S
            q.clear()
            log.warning("locking out %s for %ss after repeated auth failures", key, LOCKOUT_S)


def _client_ip(scope: Scope) -> str:
    c = scope.get("client")
    return c[0] if c else "?"


def _header(scope: Scope, name: bytes) -> bytes:
    for k, v in scope.get("headers", []):
        if k == name:
            return v
    return b""


def caller_key(scope: Scope) -> str:
    """Limiter identity: a keyed hash of the presented bearer credential (never the
    credential itself), else the client IP."""
    got = _header(scope, b"authorization")
    if got:
        return "tok:" + hashlib.blake2b(got, key=_ID_SALT, digest_size=8).hexdigest()
    return "ip:" + _client_ip(scope)


class CfAccess:
    """Verifies the Cf-Access-Jwt-Assertion header Cloudflare Access adds behind a tunnel:
    RS256, signed by the team's published keys, matching audience and issuer, not expired."""

    def __init__(self, team: str, aud: str, jwks_client=None):
        import jwt

        self._jwt = jwt
        self.team, self.aud = team, aud
        self.issuer = f"https://{team}"
        self._jwks = jwks_client or jwt.PyJWKClient(f"{self.issuer}/cdn-cgi/access/certs",
                                                    cache_keys=True, lifespan=3600, timeout=10)

    def verify(self, token: str) -> dict | None:
        if not token:
            return None
        try:
            key = self._jwks.get_signing_key_from_jwt(token).key
            return self._jwt.decode(token, key, algorithms=["RS256"], audience=self.aud, issuer=self.issuer,
                                    options={"require": ["exp", "iat", "aud", "iss"]}, leeway=30)
        except Exception as e:  # any failure (bad token, key fetch error) denies
            log.info("Cloudflare Access JWT rejected: %s", type(e).__name__)
            return None


async def _respond(send: Send, status: int, body: bytes, extra: list | None = None) -> None:
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), *(extra or [])]})
    await send({"type": "http.response.body", "body": body})


class BearerAuth:
    """Pure ASGI middleware in front of everything.

    http: rate limit and lockout (per caller identity), then the Cloudflare Access
    JWT when configured, then a constant-time bearer check. HMAC-signed paths
    (/events) skip the bearer and Access checks; their handler verifies the
    signature. lifespan passes through. Every other scope type (websocket, or
    anything a future server adds) is refused: this bridge serves none.
    """

    def __init__(self, app: ASGIApp, token: str, hmac_paths: frozenset[str] = frozenset(),
                 limiter: Limiter | None = None, cf_access: CfAccess | None = None,
                 provider: oauth.OAuth | None = None):
        if not token:
            raise ValueError("token required")
        self.app = app
        self._expected = f"Bearer {token}".encode()
        # Paths that authenticate with an HMAC signature instead (checked by the handler).
        self._hmac_paths = hmac_paths
        self.limiter = limiter or Limiter()
        self.cf_access = cf_access
        self.provider = provider

    @staticmethod
    def _challenge(provider: oauth.OAuth | None, invalid_token: bool = False) -> bytes:
        challenge = b"Bearer"
        if provider:
            challenge += f' resource_metadata="{provider.cfg.base}{oauth.RESOURCE}"'.encode()
            if invalid_token:
                challenge += b', error="invalid_token"'
        return challenge

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        kind = scope["type"]
        if kind == "lifespan":
            await self.app(scope, receive, send)
            return
        if kind != "http":
            if kind == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return
        hmac_path = scope.get("method") == "POST" and scope.get("path") in self._hmac_paths
        if hmac_path:
            # Signed hook POSTs: rate limit only here. A valid signature is never refused
            # because someone else's bad signatures locked the (shared, loopback) IP.
            if self.limiter.rate_limited("events:" + _client_ip(scope)):
                await _respond(send, 429, b'{"error":"too many requests"}', [(b"retry-after", b"60")])
                return
            await self.app(scope, receive, send)
            return
        key = caller_key(scope)
        if self.limiter.blocked(key):
            await _respond(send, 429, b'{"error":"too many requests"}', [(b"retry-after", b"60")])
            return
        path = scope.get("path")
        provider = self.provider if path == "/mcp" else None
        probe = provider is not None and not any(
            name.lower() == b"authorization" for name, _ in scope.get("headers", [])
        )
        if self.cf_access is not None:
            jwt_ = _header(scope, CF_JWT_HEADER).decode("latin-1")
            if await run_in_threadpool(self.cf_access.verify, jwt_) is None:
                if jwt_ or not probe:
                    self.limiter.fail(key)
                extra = [(b"www-authenticate", self._challenge(provider))] if provider else None
                await _respond(send, 401, b'{"error":"unauthorized"}', extra)
                return
        if self.provider and path in oauth.PATHS:
            response = await self.provider.handle(Request(scope, receive))
            await response(scope, receive, send)
            return
        header = _header(scope, b"authorization")
        if not hmac.compare_digest(header, self._expected) and not (provider and provider.valid(header)):
            challenge = self._challenge(provider, invalid_token=bool(header))
            if not probe:
                self.limiter.fail(key)
            await _respond(send, 401, b'{"error":"unauthorized"}', [(b"www-authenticate", challenge)])
            return
        await self.app(scope, receive, send)


def allowed_hosts(cfg: Config) -> list[str]:
    """Host header values accepted by DNS-rebinding protection: the bind address,
    loopback, and anything in SESSION_BRIDGE_ALLOWED_HOSTS (e.g. a tunnel hostname)."""
    base = [f"{cfg.host}:{cfg.port}", f"localhost:{cfg.port}", f"127.0.0.1:{cfg.port}",
            cfg.host, "localhost", "127.0.0.1"]
    return list(dict.fromkeys(base + list(cfg.extra_hosts)))


def _send_token_ok(ctx: Context | None, expected: str) -> bool:
    try:
        got = ctx.request_context.request.headers.get(SEND_TOKEN_HEADER, "")
    except (AttributeError, LookupError, ValueError):
        return False
    return bool(expected) and hmac.compare_digest(got.encode(), expected.encode())


def pane_belongs_to(pane: tmux.Pane, s: S.Session) -> bool:
    """A pane may receive input for ``s`` only if it runs the same agent in the session's cwd
    and was not started for a different session id (``--resume <other id>``)."""
    return not pane.excluded and S.identity_matches(pane, s)


_LIST_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


def _session_ref(ref: str) -> tuple[str, str, str]:
    parts = ref.split("/")
    if len(parts) != 3 or not all(valid_label(part) for part in parts[:2]) or not S.valid_session_id(parts[2]):
        raise ValueError("session not found")
    return tuple(parts)


def _list_key(row: dict) -> tuple[str, str]:
    return row["last_activity"], row["qualified_id"]


class SessionMCP(FastMCP):
    def __init__(self, *, credentials: tuple[str, ...], **settings):
        super().__init__("claude-grokbot-bridge", **settings)
        self.credentials = credentials

    async def call_tool(self, name: str, arguments: dict):
        if self._tool_manager.get_tool(name) is None:
            raise ToolError("unknown tool")
        try:
            return await super().call_tool(name, arguments)
        except ToolError as exc:
            if isinstance(exc.__cause__, ValidationError):
                raise ToolError("invalid tool arguments") from None
            if name in CLOUD_TOOLS:
                reason = str(exc.__cause__) if isinstance(exc.__cause__, ValueError) else ""
                raise ToolError(reason if reason in SAFE_ERRORS else "worker refused the session operation") from None
            raise ToolError(redact(str(exc), self.credentials)) from None


def build_mcp(cfg: Config, limiter: Limiter | None = None) -> FastMCP:
    limiter = limiter or Limiter()
    repos = cfg.allowed_repos
    send_on = cfg.send_enabled
    local_label = f"{cfg.host_label}/{cfg.login}"
    local_ok = valid_label(cfg.host_label) and valid_label(cfg.login)
    peers = {peer.label: peer for peer in cfg.peers}
    credentials = cfg.credentials
    mcp = SessionMCP(
        credentials=credentials,
        instructions=(
            "List Claude Code and Codex sessions and read redacted transcripts."
            + (" Send prompts to verified live CLI sessions with the send token." if send_on else "")
        ),
        host=cfg.host,
        port=cfg.port,
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=allowed_hosts(cfg), allowed_origins=[]),
    )

    events: collections.deque[dict] = collections.deque(maxlen=EVENT_RETENTION)
    seen_sigs: dict[str, float] = {}  # replay cache: signature -> expiry
    mcp._bridge_events = events  # for tests

    def _panes():
        if not cfg.use_tmux or not tmux.tmux_available():
            return None  # unknown liveness: status falls back to file age
        return tmux.list_agent_panes(include_excluded=True)

    def _find(session_id: str, panes: list[tmux.Pane] | None = None):
        if not local_ok:
            return None
        s = S.find_session(session_id, cfg.claude_dirs, cfg.codex_dirs, repos)
        return s if s and redact(s.id, credentials) == s.id and not S.excluded_by_pane(s, panes or []) else None

    def _session_data(s: S.Session):
        row = s.public(host=cfg.host_label, login=cfg.login, repos=repos, credentials=credentials)
        row["qualified_id"] = f"{local_label}/{s.id}"
        return row

    def _resolve(session_id: str):
        if "/" not in session_id:
            return None, session_id
        host, login, raw = _session_ref(session_id)
        label = f"{host}/{login}"
        if label == local_label:
            return None, raw
        peer = peers.get(label)
        if not peer:
            raise ValueError("session not found")
        return peer, raw

    def _allowed_row(row: dict) -> bool:
        return (isinstance(row.get("last_activity"), str) and _LIST_TIME.fullmatch(row["last_activity"])
                and isinstance(row.get("qualified_id"), str)
                and not path_excluded(*(row.get(k) for k in (
                    "id", "host", "login", "repo", "cwd", "name", "title", "tmux_target")))
                and redact(row["qualified_id"], credentials) == row["qualified_id"])

    if context := cfg.project_context:
        @mcp.tool()
        async def update_project_context(project: str, markdown: str) -> dict[str, Any]:
            """Replace an allowed project's plain-language summary (4096 bytes including timestamp).
            No code blocks, patches, repository links, emails or phones.
            Restricted projects require one description line, People: and - Name (role) bullets.
            """
            size = await asyncio.to_thread(project_context.write, context, project, markdown)
            log.info("project=%s bytes=%d", project, size)
            return {"project": project, "bytes": size}

    @mcp.tool()
    def list_sessions(status: str | None = None, max_age_days: float | None = None,
                      limit: int = 50, cursor: str | None = None) -> dict[str, Any]:
        """List eligible Claude Code and Codex sessions across configured hosts.

        Status filters: running, idle, finished. Use next_cursor to page back.
        When max_age_days is omitted, all ages are listed, or only the last day if a
        second machine is connected. Pass 0 to include all recorded ages explicitly.
        """
        names = {public: old for old, public in S.PUBLIC_STATUS.items()}
        if status is not None and status not in names and status not in S.PUBLIC_STATUS:
            raise ValueError("status must be running, idle or finished")
        if max_age_days is not None and (not math.isfinite(max_age_days) or max_age_days < 0):
            raise ValueError("max_age_days must be nonnegative and finite")
        boundary = None
        if cursor is not None:
            stamp, sep, ref = cursor.partition("|")
            if not sep or not _LIST_TIME.fullmatch(stamp):
                raise ValueError("invalid cursor")
            _session_ref(ref)
            boundary = (stamp, ref)
        limit = max(1, min(int(limit), 500))
        rows, unavailable, more = [], [], False
        if peers:
            max_age_days = DEFAULT_FEDERATED_MAX_AGE_DAYS if max_age_days is None else max_age_days
            args = {"status": status, "max_age_days": max_age_days, "limit": limit, "cursor": cursor}
            rows, unavailable, more = list_from_peers(cfg.peers, args)
        if local_ok:
            found = S.list_sessions(cfg.claude_dirs, cfg.codex_dirs, _panes(), repos=repos,
                                    max_age_days=max_age_days or 0, status_filter=names.get(status, status), limit=None)
            rows += [_session_data(s) for s in found]
        rows = [row for row in rows if _allowed_row(row) and (boundary is None or _list_key(row) < boundary)]
        unique = {_list_key(row): row for row in rows}
        page = sorted(unique.values(), key=_list_key, reverse=True)[:limit]
        next_cursor = "|".join(_list_key(page[-1])) if page and (more or len(unique) > limit) else None
        return redact_obj({"host": cfg.host_label, "sessions": page, "next_cursor": next_cursor,
                           "unavailable": unavailable}, credentials)

    def _read(session_id: str, max_messages: int, before: int | None):
        if before is not None and before < 1:
            raise ValueError("before must be a positive message cursor")
        peer, raw = _resolve(session_id)
        max_messages = max(1, min(int(max_messages), 500))
        if peer:
            result = peer.call("read_session", {"session_id": session_id, "limit": max_messages, "before": before})
            row = result.get("session")
            if not isinstance(row, dict) or row.get("qualified_id") != session_id or not _allowed_row(row):
                raise ValueError("session not found")
            row["id"] = session_id
            return redact_obj(result, credentials)
        panes = _panes()
        s = _find(raw, panes)
        if not s:
            raise ValueError("session not found")
        S.attach_panes([s], panes or [])
        s.status = S.derive_status(s, panes_known=panes is not None)
        try:
            msgs, next_before = S.transcript_page(s, max_messages=max_messages, repos=repos,
                                                  before=before, credentials=credentials)
        except (OSError, ValueError):
            raise ValueError("session not found") from None
        return redact_obj({"session": _session_data(s), "messages": msgs, "next_before": next_before}, credentials)

    @mcp.tool()
    def read_session(session_id: str, limit: int = 50, before: int | None = None) -> dict[str, Any]:
        """Read a page of redacted transcript messages in chronological order.

        Pass next_before as before to fetch the preceding page.
        """
        return _read(session_id, limit, before)

    @mcp.tool()
    def read_transcript(session_id: str, max_messages: int = 50, include_tools: bool = False) -> dict:
        """Read the most recent user/assistant messages of a session (secrets redacted).

        session_id: id from list_sessions. include_tools is accepted for compatibility but
        ignored: this bridge never returns tool calls or tool output.
        """
        result = _read(session_id, max_messages, None)
        return {"session": result["session"], "messages": result["messages"]}

    @mcp.tool()
    async def recent_events(since: str | None = None, limit: int = 50) -> dict:
        """Session events (finished / waiting / blocked / pr_opened) posted by the Claude/Codex hooks.

        since: optional ISO receipt time (UTC, e.g. 2026-12-04T20:00:00Z); only newer events are returned.
        Newest last. Each receiver keeps its last 500 events in memory.
        Events from a second machine include the qualified_id used by read_session.
        """
        limit = max(1, min(int(limit), EVENT_RETENTION))
        out = [e for e in events if not since or (e.get("received") or "") > since]
        result = {"host": cfg.host_label}
        if peers:
            rows, unavailable = await events_from_peers(cfg.peers, since)
            for peer, row in rows:
                event = {k: row.get(k) for k in (*EVENT_FIELDS, "received")}
                if any(value is not None and not isinstance(value, str) for value in event.values()):
                    continue
                received = event["received"]
                if (not received or not _LIST_TIME.fullmatch(received) or (since and received <= since)
                        or event["source"] not in EVENT_SOURCES or event["event"] not in EVENT_TYPES
                        or is_excluded(*event.values()) or path_excluded(*event.values())):
                    continue
                session_id = f"{event['source']}:{event['session'] or ''}"
                qualified_id = f"{peer.label}/{session_id}"
                if not S.valid_session_id(session_id) or redact(qualified_id, credentials) != qualified_id:
                    continue
                event["qualified_id"] = qualified_id
                out.append(event)
            out.sort(key=lambda e: e["received"])
            result["unavailable"] = unavailable
        result["events"] = out[-limit:]
        return redact_obj(result, credentials)

    def _redacted_event(ev: dict) -> dict | None:
        """Every field is checked against the blocklist, and the session must be one this
        bridge would list (allowlisted dirs + repos): deny by default."""
        values = [v for v in ev.values() if isinstance(v, str)]
        if is_excluded(*values) or path_excluded(*values):
            return None
        sess = ev.get("session")
        if not isinstance(sess, str) or not sess:
            return None
        s = _find(f"{ev['source']}:{sess}", _panes())
        if not s or session_excluded(s.cwd, s.title):
            return None
        if ev["summary"] is not None:
            ev["summary"] = S.redact_transcript_excerpt(s, ev["summary"], credentials)
        return {k: (redact_truncate(v, 1000, "…", credentials=credentials) if isinstance(v, str) else v)
                for k, v in ev.items()}

    if cfg.webhook_secret:
        @mcp.custom_route(EVENTS_PATH, methods=["POST"])
        async def receive_event(request: Request) -> JSONResponse:
            fail_key = "events-fail:" + (request.client.host if request.client else "?")
            # Cap the body before reading it.
            cl = request.headers.get("content-length")
            if cl is not None and (not cl.isdigit() or int(cl) > EVENT_MAX_BYTES):
                return JSONResponse({"error": "too large"}, status_code=413)
            chunks, size = [], 0
            try:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > EVENT_MAX_BYTES:
                        return JSONResponse({"error": "too large"}, status_code=413)
                    chunks.append(chunk)
            except ClientDisconnect:
                return JSONResponse({"error": "disconnected"}, status_code=400)
            body = b"".join(chunks)
            ts = request.headers.get("x-grokbot-timestamp", "")
            sig = request.headers.get("x-grokbot-signature", "")
            now = time.time()
            if (not ts.isdigit() or abs(now - int(ts)) > EVENT_MAX_AGE_S
                    or not hmac.compare_digest(sig.encode(), sign(cfg.webhook_secret, ts, body).encode())):
                # Bad signatures are counted, and once locked out they get 429; a valid
                # signature is checked first, so it still gets through.
                limiter.fail(fail_key)
                status = 429 if limiter.locked(fail_key) else 401
                return JSONResponse({"error": "unauthorized"}, status_code=status)
            for k in [k for k, exp in seen_sigs.items() if exp < now]:
                del seen_sigs[k]
            if sig in seen_sigs:
                return JSONResponse({"error": "replayed"}, status_code=409)
            seen_sigs[sig] = now + 2 * EVENT_MAX_AGE_S
            try:
                data = json.loads(body)
            except ValueError:
                return JSONResponse({"error": "bad json"}, status_code=400)
            if (not isinstance(data, dict) or data.get("event") not in EVENT_TYPES
                    or data.get("source") not in EVENT_SOURCES):
                return JSONResponse({"error": "bad event"}, status_code=400)
            ev = {k: data.get(k) for k in EVENT_FIELDS}
            if any(v is not None and not isinstance(v, str) for v in ev.values()):
                return JSONResponse({"error": "bad event"}, status_code=400)
            ev = await run_in_threadpool(_redacted_event, ev)
            if ev is None:
                return JSONResponse({"ok": True, "stored": False})
            ev["received"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            events.append(ev)
            log.info("event %s from %s", ev["event"], ev["source"])
            return JSONResponse({"ok": True, "stored": True})

    if send_on:
        def _send(session_id: str, text: str, tmux_target: str | None, press_enter: bool, ctx: Context):
            if not _send_token_ok(ctx, cfg.send_token):
                raise ValueError("send_message requires a valid X-Session-Bridge-Send-Token header")
            if (not text.strip() or len(text) > MAX_SEND_CHARS or not text.replace("\n", "").isprintable()
                    or any(line.lstrip().startswith(("!", "/")) or line.strip().casefold() in {"exit", "quit", ":q", ":q!", ":wq", ":wq!"}
                           for line in text.split("\n"))):
                raise ValueError(f"text must be a printable prompt of 1..{MAX_SEND_CHARS} chars")
            peer, raw = _resolve(session_id)
            if peer:
                if not press_enter:
                    raise ValueError("remote sends always submit the prompt")
                result = peer.call("send_to_session", {"session_id": session_id, "text": text,
                                                       "tmux_target": tmux_target})
                return redact_obj(result, credentials)
            s = _find(raw)
            if (not s or path_excluded(s.path) or not cwd_allowed(s.cwd, repos)
                    or session_excluded(s.cwd, s.title) or not S.transcript_allowed(Path(s.path), repos)):
                raise ValueError("session not found")
            panes = _panes()
            if panes is None and (sys.platform != "darwin" or tmux_target):
                raise ValueError("tmux is not available on this host")
            panes = panes or []
            if S.excluded_by_pane(s, panes):
                raise ValueError("session not found")
            agent_targets = {p.target: p for p in panes}
            matching = [p for p in panes if pane_belongs_to(p, s) and cwd_allowed(p.cwd, repos)]
            S.attach_panes([s], matching)
            if not tmux_target and s.pane_match == "ambiguous":
                raise ValueError("several panes match this session; pass tmux_target explicitly")
            target = tmux_target or s.tmux_target
            if not target and sys.platform == "darwin":
                result = mac_terminal.send(s, repos, text, press_enter)
                return redact_obj({**result, "session_id": session_id}, credentials)
            if not target:
                raise ValueError("finished session or no verified live tmux pane. Supported targets are tmux, live macOS Terminal.app tabs and iTerm2 sessions")
            if "\n" in text:
                raise ValueError("tmux requires a single printable prompt")
            pane = agent_targets.get(target)
            if pane is None:
                raise ValueError("tmux_target is not a pane running claude/codex")
            if pane not in matching:
                raise ValueError("tmux_target does not belong to this session (agent type, cwd or session id differ)")
            if pane.agent_pid is not None and s.pane_match != "exact":
                candidates = S.list_sessions(cfg.claude_dirs, cfg.codex_dirs, None, repos=repos,
                                             max_age_days=0, limit=None)
                if sum(S.identity_matches(pane, candidate) for candidate in candidates) != 1:
                    raise ValueError("tmux session identity is ambiguous")
            if not S.transcript_allowed(Path(s.path), repos) or not cwd_allowed(pane.cwd, repos):
                raise ValueError("session not found")
            try:
                tmux.send_keys(target, text, press_enter=press_enter, **({"pane": pane} if pane.pane_id else {}))
            except (OSError, ValueError, tmux.subprocess.SubprocessError):
                raise ValueError("tmux could not confirm delivery") from None
            log.info("submitted a prompt to a verified tmux pane")
            return redact_obj({"ok": True, "session_id": session_id, "tmux_target": target,
                               "chars": len(text)}, credentials)

        @mcp.tool()
        def send_to_session(session_id: str, text: str, tmux_target: str | None = None,
                            ctx: Context = None) -> dict[str, Any]:
            """Submit a prompt to a verified live Claude Code or Codex CLI session."""
            return _send(session_id, text, tmux_target, True, ctx)

        @mcp.tool()
        def send_message(session_id: str, text: str, tmux_target: str | None = None,
                         press_enter: bool = True, ctx: Context = None) -> dict:
            """Compatibility tool for send_to_session. Local callers may omit Enter."""
            return _send(session_id, text, tmux_target, press_enter, ctx)

    if send_on and cfg.enable_cloud and local_ok:
        service = Service(cfg)

        async def dispatch(tool, ctx, worker, **arguments):
            if not _send_token_ok(ctx, cfg.send_token):
                raise ValueError("cloud tools require X-Session-Bridge-Send-Token")
            if worker is None or worker == local_label:
                return await asyncio.to_thread(service.call, tool, **arguments)
            peer = peers.get(worker)
            if not peer:
                raise ValueError("unconfigured worker")
            result = await asyncio.to_thread(peer.call, tool, arguments)
            return safe_result(result, credentials)

        @mcp.tool()
        async def claude_cloud_start(
            prompt: str,
            env_id: str | None = None,
            cwd: str | None = None,
            worker: str | None = None,
            ctx: Context = None,
        ) -> dict[str, Any]:
            """Start a Claude cloud session. cwd must be an allowed project folder. worker is HOST/LOGIN; omit it for this machine."""
            return await dispatch(
                "claude_cloud_start", ctx, worker, prompt=prompt, env_id=env_id, cwd=cwd
            )

        @mcp.tool()
        async def claude_cloud_steer(
            session_id: str,
            prompt: str,
            cwd: str | None = None,
            worker: str | None = None,
            ctx: Context = None,
        ) -> dict[str, Any]:
            """Send a follow-up prompt to a Claude cloud session. worker is HOST/LOGIN; omit it for this machine."""
            return await dispatch(
                "claude_cloud_steer",
                ctx,
                worker,
                session_id=session_id,
                prompt=prompt,
                cwd=cwd,
            )

        @mcp.tool()
        async def codex_cloud_start(
            prompt: str,
            env_id: str | None = None,
            cwd: str | None = None,
            worker: str | None = None,
            ctx: Context = None,
        ) -> dict[str, Any]:
            """Start a Codex cloud task from an allowed project folder. worker is HOST/LOGIN; omit it for this machine."""
            return await dispatch(
                "codex_cloud_start", ctx, worker, prompt=prompt, env_id=env_id, cwd=cwd
            )

        @mcp.tool()
        async def codex_cloud_resume(
            session_id: str,
            prompt: str,
            env_id: str | None = None,
            cwd: str | None = None,
            worker: str | None = None,
            ctx: Context = None,
        ) -> dict[str, Any]:
            """Send a follow-up prompt to a Codex cloud task. worker is HOST/LOGIN; omit it for this machine."""
            return await dispatch(
                "codex_cloud_resume",
                ctx,
                worker,
                session_id=session_id,
                prompt=prompt,
                env_id=env_id,
                cwd=cwd,
            )

        @mcp.tool()
        async def claude_remote_start(
            cwd: str,
            session_id: str | None = None,
            continue_session: bool = False,
            name: str | None = None,
            session_name_prefix: str | None = None,
            spawn: str | None = None,
            permission_mode: str | None = None,
            settings: str | None = None,
            worker: str | None = None,
            ctx: Context = None,
        ) -> dict[str, Any]:
            """Start Claude Remote Control in an allowed project folder. worker is HOST/LOGIN; omit it for this machine."""
            return await dispatch(
                "claude_remote_start",
                ctx,
                worker,
                cwd=cwd,
                session_id=session_id,
                continue_session=continue_session,
                name=name,
                session_name_prefix=session_name_prefix,
                spawn=spawn,
                permission_mode=permission_mode,
                settings=settings,
            )

        @mcp.tool()
        async def claude_remote_status(
            handle: str, worker: str | None = None, ctx: Context = None
        ) -> dict[str, Any]:
            """Check a Remote Control process started by this bridge. worker is HOST/LOGIN; omit it for this machine."""
            return await dispatch("claude_remote_status", ctx, worker, handle=handle)

        @mcp.tool()
        async def claude_remote_list(worker: str | None = None, ctx: Context = None) -> dict[str, Any]:
            """List Remote Control processes started by this bridge. worker is HOST/LOGIN; omit it for this machine."""
            return await dispatch("claude_remote_list", ctx, worker)

        @mcp.tool()
        async def claude_remote_stop(
            handle: str, worker: str | None = None, ctx: Context = None
        ) -> dict[str, Any]:
            """Stop a Remote Control process started by this bridge. worker is HOST/LOGIN; omit it for this machine."""
            return await dispatch("claude_remote_stop", ctx, worker, handle=handle)

    return mcp


def build_app(cfg: Config):
    limiter = Limiter()
    mcp = build_mcp(cfg, limiter)
    paths = frozenset({EVENTS_PATH}) if cfg.webhook_secret else frozenset()
    cf = CfAccess(cfg.cf_access_team, cfg.cf_access_aud) if cfg.cf_access_team else None
    http_app = mcp.streamable_http_app()
    http_app.router.redirect_slashes = False
    app = _MCPDiagnostics(http_app, mcp.settings.streamable_http_path)
    return BearerAuth(app, cfg.token, paths, limiter, cf, oauth.OAuth(cfg.oauth) if cfg.oauth else None), mcp


def describe(cfg: Config, label: str = "") -> str:
    lines = [
        f"host={cfg.host} port={cfg.port} label={cfg.host_label}{label} "
        f"send={'on' if cfg.send_enabled else 'off'} events={'on' if cfg.webhook_secret else 'off'} "
        f"cf-access={'on (' + cfg.cf_access_team + ')' if cfg.cf_access_team else 'off'}",
        "allowed hosts: " + ", ".join(allowed_hosts(cfg)),
        "allowed folders:" + ("".join(f"\n  {r}" for r in cfg.allowed_repos) or " (none: nothing is served)"),
        "claude dirs:" + ("".join(f"\n  {d}" for d in cfg.claude_dirs) or " (none)"),
        "codex dirs:" + ("".join(f"\n  {d}" for d in cfg.codex_dirs) or " (none)"),
    ]
    return redact("\n".join(lines), cfg.credentials)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="claude-grokbot-bridge sessions", description="Session bridge MCP server")
    ap.add_argument("--check", action="store_true", help="validate config and print what it will serve, then exit")
    args = ap.parse_args(argv)
    os.umask(0o077)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        cfg = Config.from_env(settings(SESSIONS_FILE))
    except (ConfigError, OSError) as e:
        print(f"config error: {e}", file=sys.stderr)
        return 2
    if args.check:
        print(describe(cfg))
        return 0
    import uvicorn

    app, _ = build_app(cfg)
    uvicorn.run(app, host=cfg.host, port=cfg.port, log_level="info", proxy_headers=False,
                server_header=False, access_log=False)
    return 0
