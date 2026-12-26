"""Safe defaults: strong keys only, nothing shown, typing off, this machine only."""

import json
import re
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from claude_grokbot_bridge import reverse, server
from claude_grokbot_bridge.config import Config, ConfigError, read_env_file, settings
from claude_grokbot_bridge.keys import new_key, weakness
from tests.conftest import TOKEN, key, make_claude
from tests.test_server import HDRS, _rpc

ROOT = Path(__file__).resolve().parents[1]
A = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
WEAK = {
    "missing": "",
    "short": "k3J9x2Qp7",
    "placeholder": "REPLACE_WITH_A_LONG_RANDOM_KEY_0123456789",
    "changeme": "changeme-changeme-0123456789-abcdef",
    "example": "example-key-9f8e7d6c5b4a39281706f5e4d3",
    "one letter": "a" * 64,
    "pattern": "0123456789abcdef" * 4,
    "sequence": "abcdefghijklmnopqrstuvwxyz0123456789",
}


def env(**extra):
    return {"SESSION_BRIDGE_TOKEN": TOKEN, "SESSION_BRIDGE_CLAUDE_DIRS": "", "SESSION_BRIDGE_CODEX_DIRS": "", **extra}


@pytest.mark.parametrize("value", WEAK.values(), ids=WEAK)
def test_weak_keys_are_refused_everywhere(value):
    assert weakness(value)
    with pytest.raises(ConfigError) as error:
        Config.from_env(env(SESSION_BRIDGE_TOKEN=value))
    assert not value or value not in str(error.value)
    if value:
        with pytest.raises(ConfigError):
            Config.from_env(env(SESSION_BRIDGE_ENABLE_SEND="1", SESSION_BRIDGE_SEND_TOKEN=value))
        with pytest.raises(ConfigError):
            Config.from_env(env(SESSION_BRIDGE_WEBHOOK_SECRET=value))


def test_new_keys_are_strong_and_different():
    keys = {new_key() for _ in range(200)}
    assert len(keys) == 200 and not any(weakness(k) for k in keys)


@pytest.mark.parametrize("value", WEAK.values(), ids=WEAK)
def test_sessions_server_does_not_start_with_a_weak_key(monkeypatch, tmp_path, capsys, value):
    monkeypatch.setenv("CLAUDE_GROKBOT_BRIDGE_CONFIG", str(tmp_path))
    for name, setting in env(SESSION_BRIDGE_TOKEN=value).items():
        monkeypatch.setenv(name, setting)
    assert server.main([]) == 2
    out = capsys.readouterr()
    assert "SESSION_BRIDGE_TOKEN" in out.err and (not value or value not in out.err + out.out)


@pytest.mark.parametrize("value", WEAK.values(), ids=WEAK)
def test_messages_server_does_not_start_with_a_weak_key(monkeypatch, tmp_path, value):
    config = tmp_path / "messages.json"
    config.write_text(json.dumps({"accounts": {"claude": {"token": key("a")}}, "targets": {}}))
    config.chmod(0o600)
    monkeypatch.setenv("CLAUDE_GROKBOT_BRIDGE_CONFIG", str(tmp_path))
    monkeypatch.setenv("GROKBOT_BRIDGE_CONFIG", str(config))
    monkeypatch.setenv("GROKBOT_BRIDGE_DB", str(tmp_path / "db"))
    monkeypatch.setenv("GROKBOT_BRIDGE_REPLY_TOKEN", value)
    with pytest.raises(SystemExit) as error:
        reverse.main([])
    assert "config error: the reply key" in str(error.value)
    assert not value or value not in str(error.value)


@pytest.mark.parametrize("extra", [
    *({"GROKBOT_ACK_TIMEOUT_SECONDS": value} for value in ("", "bad", "0", "-1", "inf", "nan")),
    {"GROKBOT_BRIDGE_HOST": "0.0.0.0"}, {"GROKBOT_BRIDGE_PORT": "x"}, {"GROKBOT_BRIDGE_PUBLIC_URL": "http://bridge.example.com"},
    {"GROKBOT_BRIDGE_PUBLIC_URL": "https://bridge.example.com/path"}, {"GROKBOT_BRIDGE_CONFIG": ""},
])
def test_messages_server_refuses_unsafe_settings(tmp_path, extra):
    config = tmp_path / "messages.json"
    config.write_text(json.dumps({"accounts": {"claude": {"token": key("a")}}, "targets": {}}))
    config.chmod(0o600)
    good = {"GROKBOT_BRIDGE_CONFIG": str(config), "GROKBOT_BRIDGE_DB": str(tmp_path / "db"),
            "GROKBOT_BRIDGE_REPLY_TOKEN": key("r")}
    bridge, port = reverse.from_env(good)
    assert port == 8791 and bridge.public == "http://127.0.0.1:8791"
    bridge.db.close()
    with pytest.raises(reverse.BridgeConfigError):
        reverse.from_env({**good, **extra})


def test_examples_cannot_be_used_as_they_are(tmp_path):
    config = tmp_path / "messages.json"
    config.write_text((ROOT / "deploy/examples/messages.example.json").read_text())
    config.chmod(0o600)
    with pytest.raises(reverse.BridgeConfigError, match="placeholder"):
        reverse.load_config(config, key("r"))


def test_empty_allowlist_starts_and_shows_nothing(roots, tmp_path):
    make_claude(roots[0], str(tmp_path / "app"), A, "hello", "answer")
    for value in ("", " ", ":", None):
        settings_ = env(SESSION_BRIDGE_CLAUDE_DIRS=str(roots[0]))
        if value is not None:
            settings_["SESSION_BRIDGE_ALLOWED_REPOS"] = value
        cfg = Config.from_env(settings_)
        assert cfg.allowed_repos == () and not cfg.send_enabled and cfg.host == "127.0.0.1"
    with TestClient(server.build_app(cfg)[0]) as client:
        headers = {**HDRS, "authorization": f"Bearer {TOKEN}"}
        reply = client.post("/mcp", headers=headers, json=_rpc("tools/call", {"name": "list_sessions", "arguments": {}}))
        assert reply.json()["result"]["structuredContent"]["sessions"] == []
        names = {t["name"] for t in client.post("/mcp", headers=headers, json=_rpc("tools/list")).json()["result"]["tools"]}
    assert not any("send" in name or "cloud" in name or "remote" in name for name in names)


def test_cloud_tools_need_typing_on_too():
    cfg = Config.from_env(env(SESSION_BRIDGE_ENABLE_CLOUD="1"))
    names = {t.name for t in server.build_mcp(cfg)._tool_manager.list_tools()}
    assert not any("cloud" in name or "remote" in name for name in names)


def test_home_folder_is_too_broad(monkeypatch, tmp_path):
    home = tmp_path / "home" / "you"
    home.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    with pytest.raises(ConfigError, match="too broad"):
        Config.from_env(env(SESSION_BRIDGE_ALLOWED_REPOS=str(home)))


def test_settings_files_must_be_private(tmp_path):
    where = {"CLAUDE_GROKBOT_BRIDGE_CONFIG": str(tmp_path)}
    (tmp_path / "sessions.env").write_text("A=1\nB='two words'\n# C=3\n")
    (tmp_path / "local.env").write_text("export B=local\n")
    for name in ("sessions.env", "local.env"):
        (tmp_path / name).chmod(0o600)
    assert settings("sessions.env", {**where, "A": "real"}) == {**where, "A": "real", "B": "local"}
    (tmp_path / "local.env").chmod(0o640)
    with pytest.raises(ConfigError, match="0600"):
        settings("sessions.env", where)
    (tmp_path / "link.env").symlink_to(tmp_path / "sessions.env")
    with pytest.raises(ConfigError):
        read_env_file(tmp_path / "link.env")


def test_workflow_is_read_only_and_pinned():
    text = (ROOT / ".github/workflows/ci.yml").read_text()
    assert re.search(r"^permissions:\n  contents: read$", text, re.M)
    uses = re.findall(r"uses: (\S+)", text)
    assert uses and all(re.fullmatch(r"[\w/-]+@[0-9a-f]{40}", item) for item in uses)


def test_messages_ack_timeout_from_env(tmp_path):
    config = tmp_path / "messages.json"
    config.write_text(json.dumps({"accounts": {"test": {"token": key("a")}}, "targets": {}}))
    config.chmod(0o600)
    bridge, _ = reverse.from_env({
        "GROKBOT_BRIDGE_CONFIG": str(config),
        "GROKBOT_BRIDGE_DB": str(tmp_path / "db"),
        "GROKBOT_BRIDGE_REPLY_TOKEN": key("r"),
        "GROKBOT_ACK_TIMEOUT_SECONDS": "3.25",
    })
    try:
        assert bridge.ack_timeout == 3.25
    finally:
        bridge.db.close()
