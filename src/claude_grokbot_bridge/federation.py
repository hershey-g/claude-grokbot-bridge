"""MCP calls to explicitly configured workers: the same bridge on another machine or login."""

from __future__ import annotations

import asyncio
import json
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from .cloud import SAFE_ERRORS, TOOLS
from .config import ConfigError, load_token, secret_value, strong_key, valid_label
from .exclude import path_excluded

MAX_PEERS = 16
SEND_TOKEN_HEADER = "x-session-bridge-send-token"
PEER_TIMEOUT = 15
EVENT_RETENTION = 500
# HTTPS to another machine, or loopback HTTP (another login here, or an SSH tunnel).
_ENDPOINT = re.compile(r"https://[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d{1,5})?/mcp|http://127\.0\.0\.1:\d{1,5}/mcp")
_CALL_ERRORS = (httpx.HTTPError, json.JSONDecodeError, KeyError, TypeError, AttributeError)


@dataclass(frozen=True)
class Peer:
    host: str
    login: str
    url: str
    token: str = field(repr=False)
    send_token: str = field(default="", repr=False)

    @property
    def label(self) -> str:
        return f"{self.host}/{self.login}"

    def _request(self, tool: str, arguments: dict) -> tuple[dict, dict]:
        headers = {"Accept": "application/json, text/event-stream", "Authorization": f"Bearer {self.token}"}
        if tool == "send_to_session" or tool in TOOLS:
            if not self.send_token:
                raise ValueError("send is disabled for this worker")
            headers[SEND_TOKEN_HEADER] = self.send_token
        return headers, {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                         "params": {"name": tool, "arguments": arguments}}

    @staticmethod
    def _response_data(response: httpx.Response, *, tool: str, allow_text: bool = False) -> dict:
        response.raise_for_status()
        result = response.json()["result"]
        if result.get("isError"):
            content = result.get("content")
            if tool in TOOLS and isinstance(content, list) and len(content) == 1:
                block = content[0]
                if isinstance(block, dict) and block.get("type") == "text":
                    reason = block.get("text")
                    if isinstance(reason, str):
                        reason = reason.removeprefix(f"Error executing tool {tool}: ")
                        if reason in SAFE_ERRORS:
                            raise ValueError(reason)
            raise ValueError("worker refused the session operation")
        if allow_text and "structuredContent" not in result:
            # Standalone recent_events returns a single JSON text block.
            content = result["content"]
            if not isinstance(content, list) or len(content) != 1 or content[0].get("type") != "text":
                raise TypeError("expected a JSON text response")
            data = json.loads(content[0]["text"])
        else:
            data = result["structuredContent"]
        if not isinstance(data, dict):
            raise TypeError("expected structured MCP response")
        return data

    def call(self, tool: str, arguments: dict) -> dict:
        headers, body = self._request(tool, arguments)
        try:
            with httpx.Client(trust_env=False, timeout=140 if tool in TOOLS else PEER_TIMEOUT) as client:
                return self._response_data(client.post(self.url, headers=headers, json=body), tool=tool)
        except _CALL_ERRORS:
            raise ValueError("session worker unavailable") from None

    async def recent_events(self, since: str | None) -> list[dict]:
        headers, body = self._request("recent_events", {"since": since, "limit": EVENT_RETENTION})
        # Bound the entire call, including a response arriving in many small chunks.
        async with asyncio.timeout(PEER_TIMEOUT):
            async with httpx.AsyncClient(trust_env=False, timeout=PEER_TIMEOUT) as client:
                response = await client.post(self.url, headers=headers, json=body)
                rows = self._response_data(response, tool="recent_events", allow_text=True)["events"]
                if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
                    raise TypeError("invalid event list")
                return rows


def load_peers(path: str) -> tuple[Peer, ...]:
    try:
        entries = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        raise ConfigError("could not read the peers file") from None
    if not isinstance(entries, list) or not entries or len(entries) > MAX_PEERS:
        raise ConfigError(f"peers file must list 1 to {MAX_PEERS} workers")
    peers = []
    seen = set()
    for entry in entries:
        keys = {"host", "login", "endpoint", "token_file", "send_token_file"}
        if (not isinstance(entry, dict) or set(entry) - keys
                or not {"host", "login", "endpoint", "token_file"} <= entry.keys()
                or not all(isinstance(value, str) and value for value in entry.values())):
            raise ConfigError("invalid worker entry")
        host, login, endpoint = (entry[key] for key in ("host", "login", "endpoint"))
        if not valid_label(host) or not valid_label(login) or path_excluded(endpoint):
            raise ConfigError("invalid worker host, login or endpoint")
        if (host, login) in seen:
            raise ConfigError("duplicate worker identity")
        seen.add((host, login))
        if not _ENDPOINT.fullmatch(endpoint):
            raise ConfigError("a worker endpoint must be https://HOST/mcp or http://127.0.0.1:PORT/mcp")
        send_token = secret_value({"SEND_TOKEN_FILE": entry.get("send_token_file", "")}, "SEND_TOKEN")
        peers.append(Peer(
            host, login, endpoint,
            load_token({"SESSION_BRIDGE_TOKEN_FILE": entry["token_file"]}),
            strong_key("the worker send key", send_token) if send_token else "",
        ))
    return tuple(peers)


def list_from_peers(peers: tuple[Peer, ...], arguments: dict) -> tuple[list[dict], list[str], bool]:
    def fetch(peer: Peer) -> tuple[list[dict], str | None, bool]:
        try:
            result = peer.call("list_sessions", arguments)
            rows = result["sessions"]
            if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
                raise TypeError("invalid session list")
            return rows, None, bool(result.get("next_cursor"))
        except (ValueError, KeyError, TypeError):
            return [], peer.label, False

    sessions, unavailable = [], []
    more = False
    with ThreadPoolExecutor(max_workers=len(peers)) as executor:
        for peer, (rows, failure, peer_more) in zip(peers, executor.map(fetch, peers)):
            for row in rows:
                if (row.get("host") == peer.host and row.get("login") == peer.login
                        and row.get("qualified_id") == f"{peer.label}/{row.get('id')}"):
                    sessions.append({**row, "id": row["qualified_id"]})
            more = more or peer_more
            if failure:
                unavailable.append(failure)
    return sessions, unavailable, more


async def events_from_peers(peers: tuple[Peer, ...], since: str | None) -> tuple[list[tuple[Peer, dict]], list[str]]:
    async def fetch(peer: Peer) -> tuple[list[dict], str | None]:
        try:
            return await peer.recent_events(since), None
        except (*_CALL_ERRORS, ValueError, TimeoutError):
            return [], peer.label

    events, unavailable = [], []
    results = await asyncio.gather(*(fetch(peer) for peer in peers))
    for peer, (rows, failure) in zip(peers, results):
        events.extend((peer, row) for row in rows)
        if failure:
            unavailable.append(failure)
    return events, unavailable
