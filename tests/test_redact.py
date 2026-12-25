from base64 import urlsafe_b64encode

import pytest

from claude_grokbot_bridge.redact import REDACTED, redact, redact_obj

def _jwt_part(value: bytes) -> str:
    return urlsafe_b64encode(value).decode().rstrip("=")


SYNTHETIC_JWT = ".".join(map(_jwt_part, (
    b'{"alg":"synthetic","typ":"fixture"}',
    b'{"sub":"fixture","iss":"synthetic"}',
    b"fixture signature",
)))

SECRETS = [
    "sk-ant-api03-" + "a" * 60,
    "sk-proj-" + "B" * 40,
    "xai-" + "c" * 40,
    "ghp_" + "d" * 36,
    "github_pat_" + "E" * 40,
    "glpat-" + "f" * 20,
    "xoxb-1234567890-abcdefghij",
    "AKIA" + "ABCDEFGHIJKLMNOP",
    "AIza" + "g" * 35,
    "sk_live_" + "h" * 24,
    "SK" + "0" * 32,
    "SG." + "i" * 22 + "." + "j" * 30,
    "123456789:" + "k" * 35,
    SYNTHETIC_JWT,
    "tskey-auth-kAbc123CNTRL-xyz",
    "npm_" + "l" * 36,
]


@pytest.mark.parametrize("secret", SECRETS)
def test_known_token_shapes_are_removed(secret):
    out = redact(f"here is the thing: {secret} ok")
    assert secret not in out
    assert REDACTED in out


def test_private_key_block():
    pem = "-----BEGIN OPENSSH " + "PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA\nAAAA\n-----END OPENSSH PRIVATE KEY-----"
    out = redact("key:\n" + pem + "\nafter")
    assert "b3BlbnNzaC1rZXktdjEAAAA" not in out
    assert out.endswith("after")


def test_truncated_private_key_still_redacted():
    out = redact("-----BEGIN RSA PRIVATE KEY-----\nMIIEow" + "x" * 100)
    assert "MIIEow" not in out


@pytest.mark.parametrize("line,secret", [
    ("DATABASE_PASSWORD=hunter2hunter2", "hunter2hunter2"),
    ('"api_key": ' + '"abcd1234efgh"', "abcd1234efgh"),
    ("export GH_TOKEN=somethinglong123", "somethinglong123"),
    ("client_secret: s3cr3tvalue", "s3cr3tvalue"),
    ("SESSION_BRIDGE_TOKEN='zzzzzzzzzzzz'", "zzzzzzzzzzzz"),
    ("WEBHOOK_HMAC=abcdefabcdef", "abcdefabcdef"),
])
def test_secret_assignments(line, secret):
    out = redact(line)
    assert secret not in out, out


@pytest.mark.parametrize("line", [
    'export FIXTURE_PASSWORD="sample prefix op://Example/Item/field sample suffix"',
    'FIXTURE_PASSWORD="sample prefix\nsample suffix"',
    "FIXTURE_PASSWORD=sample prefix sample suffix",
    'FIXTURE_PASSWORD="$EXAMPLE_SAMPLE sample suffix"',
])
def test_secret_assignment_redacts_the_entire_value(line):
    out = redact(line)
    assert REDACTED in out
    assert "sample prefix" not in out
    assert "sample suffix" not in out


def test_secret_assignment_keeps_standalone_references():
    text = 'EXAMPLE_TOKEN="op://Example/Item/field"\nEXAMPLE_KEY=${EXAMPLE_KEY}'
    assert redact(text) == text


def test_bearer_and_basic_headers():
    out = redact("Authorization: Bearer abc.def.ghi-jkl_mno and Authorization: Basic dXNlcjpwYXNzd29yZA==")
    assert "abc.def.ghi-jkl_mno" not in out
    assert "dXNlcjpwYXNzd29yZA==" not in out


def test_url_credentials():
    out = redact("postgres://app:supersecretpw@db.example.com:5432/x")
    assert "supersecretpw" not in out
    assert "db.example.com" in out


def test_env_references_and_plain_text_survive():
    text = "Set GH_TOKEN=$GH_TOKEN then run tests. The token flow is fine."
    assert redact(text) == text


def test_redact_obj_recurses():
    obj = {"a": ["ghp_" + "z" * 36, {"b": "password=letmein123"}], "n": 3}
    out = redact_obj(obj)
    assert "ghp_" + "z" * 36 not in str(out)
    assert "letmein123" not in str(out)
    assert out["n"] == 3
