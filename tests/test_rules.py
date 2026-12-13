import json

import pytest

from unleak.demo import FakeSecrets
from unleak.rules import mask, plausible_secret
from unleak.scanner import find_secrets, redact_text

S = FakeSecrets(seed=3)


def ids(text):
    return [m.rule.id for m in find_secrets(text)]


@pytest.mark.parametrize(
    "secret, rule",
    [
        (S.anthropic, "anthropic"),
        (S.openai, "openai"),
        (S.deepseek, "sk-compatible"),
        (S.github, "github"),
        (S.aws_id, "aws-access-key"),
        (S.stripe, "stripe"),
        (S.hf, "huggingface"),
    ],
)
def test_detects_known_token_formats(secret, rule):
    assert ids(f"here you go: {secret} thanks") == [rule]


def test_aws_secret_only_redacts_the_value():
    text = f"AWS_SECRET_ACCESS_KEY={S.aws_secret}"
    (m,) = find_secrets(text)
    assert m.rule.id == "aws-secret-key"
    assert m.secret == S.aws_secret
    assert redact_text(text, [m]) == "AWS_SECRET_ACCESS_KEY=[REDACTED:aws-secret-key]"


def test_database_url_password():
    (m,) = find_secrets(f"postgres://app:{S.db_password}@db:5432/app")
    assert m.rule.id == "db-url" and m.secret == S.db_password


def test_default_db_passwords_are_ignored():
    assert find_secrets("postgres://postgres:postgres@localhost/db") == []
    assert find_secrets("mysql://root:password@127.0.0.1/app") == []


def test_private_key_in_jsonl_with_escaped_newlines():
    pk = f"-----BEGIN RSA PRIVATE KEY-----\n{S.private_key_body}\n-----END RSA PRIVATE KEY-----"
    line = json.dumps({"output": pk})
    (m,) = find_secrets(line)
    assert m.rule.id == "private-key"
    redacted = redact_text(line, [m])
    assert json.loads(redacted) == {"output": "[REDACTED:private-key]"}


@pytest.mark.parametrize(
    "text",
    [
        "API_KEY=your_api_key_here",
        "OPENAI_API_KEY=sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "password = get_password()",
        "password: hashedPassword123",
        "SECRET_KEY = os.environ['SECRET_KEY']",
        "token=${GITHUB_TOKEN}",
        "api_key: settings.api_key2",
        "the access token expired yesterday",
        "API_KEY=[REDACTED:openai]",
        "ghp_" + "a" * 36,
    ],
)
def test_no_false_positives(text):
    assert find_secrets(text) == []


def test_generic_assignment_in_json():
    line = json.dumps({"content": 'DB_PASSWORD="Hunter2Xq9zLm" ok'})
    (m,) = find_secrets(line)
    assert m.rule.id == "generic" and m.secret == "Hunter2Xq9zLm"
    assert json.loads(redact_text(line, [m]))["content"] == 'DB_PASSWORD="[REDACTED:generic]" ok'


def test_specific_rule_beats_generic():
    assert ids(f"OPENAI_API_KEY={S.openai}") == ["openai"]


def test_redaction_keeps_jsonl_valid():
    line = json.dumps({"a": f"key {S.anthropic}", "b": [f"{S.github} and {S.hf}"]})
    out = redact_text(line, find_secrets(line))
    data = json.loads(out)
    assert data == {"a": "key [REDACTED:anthropic]", "b": ["[REDACTED:github] and [REDACTED:huggingface]"]}


def test_mask_never_reveals_the_secret():
    for secret in (S.anthropic, S.openai, S.github, S.aws_secret, S.db_password, S.deepseek):
        m = mask(secret)
        assert "•" in m
        visible = m.replace("•", "")
        assert len(visible) <= len(secret) // 2


def test_plausible_secret():
    assert plausible_secret("Hunter2024xQ")
    assert not plausible_secret("my_variable_1")
    assert not plausible_secret("https://example.com/a1")
