"""Secret detection rules.

Each rule is a regular expression plus a few cheap keywords. A rule only runs on text
that contains one of its keywords, which keeps scanning gigabytes of logs fast.

Patterns never match quotes or backslashes inside the secret itself, so replacing a
match with ``[REDACTED:...]`` keeps JSON and JSONL files valid.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field

HIGH = "high"
MEDIUM = "medium"


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    pattern: re.Pattern[str]
    keywords: tuple[str, ...]
    severity: str = HIGH
    # Regex group holding the secret. 0 = whole match.
    group: int = 0
    # Extra check for noisy rules (generic assignments).
    needs_entropy: bool = False
    ignore_case_keywords: bool = False
    tags: tuple[str, ...] = field(default=())


def _r(pattern: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(pattern, flags)


RULES: tuple[Rule, ...] = (
    Rule(
        "private-key",
        "Private key",
        _r(
            r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"
            r"[\s\S]{20,8000}?"
            r"-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"
        ),
        ("PRIVATE KEY",),
    ),
    Rule(
        "anthropic",
        "Anthropic API key",
        _r(r"\bsk-ant-(?:api|admin|oat)\d{2}-[A-Za-z0-9_\-]{80,120}"),
        ("sk-ant-",),
    ),
    Rule(
        "openai",
        "OpenAI API key",
        _r(
            r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,200}"
            r"|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b"
        ),
        ("sk-",),
    ),
    Rule(
        "openrouter",
        "OpenRouter API key",
        _r(r"\bsk-or-v1-[a-f0-9]{64}\b"),
        ("sk-or-",),
    ),
    Rule(
        "sk-compatible",
        "LLM API key (DeepSeek etc.)",
        _r(r"\bsk-[A-Za-z0-9]{32,64}\b"),
        ("sk-",),
    ),
    Rule(
        "github",
        "GitHub token",
        _r(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{70,90}\b"),
        ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
    ),
    Rule("gitlab", "GitLab token", _r(r"\bglpat-[A-Za-z0-9_\-]{20,}"), ("glpat-",)),
    Rule("aws-access-key", "AWS access key ID", _r(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), ("AKIA", "ASIA")),
    Rule(
        "aws-secret-key",
        "AWS secret access key",
        _r(r"(?i)aws_?secret_?access_?key[\\\"'\s]*[:=][\\\"'\s]*([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])"),
        ("secret",),
        group=1,
        ignore_case_keywords=True,
    ),
    Rule("google", "Google API key", _r(r"\bAIza[0-9A-Za-z_\-]{35}(?![0-9A-Za-z_\-])"), ("AIza",)),
    Rule("slack", "Slack token", _r(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}"), ("xox",)),
    Rule(
        "slack-webhook",
        "Slack webhook URL",
        _r(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}"),
        ("hooks.slack.com",),
    ),
    Rule(
        "discord-webhook",
        "Discord webhook URL",
        _r(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{60,}"),
        ("/api/webhooks/",),
    ),
    Rule("stripe", "Stripe live key", _r(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}"), ("_live_",)),
    Rule("huggingface", "Hugging Face token", _r(r"\bhf_[A-Za-z0-9]{34,40}\b"), ("hf_",)),
    Rule("npm", "npm token", _r(r"\bnpm_[A-Za-z0-9]{36}\b"), ("npm_",)),
    Rule("pypi", "PyPI token", _r(r"\bpypi-AgE[A-Za-z0-9_\-]{50,}"), ("pypi-AgE",)),
    Rule(
        "sendgrid",
        "SendGrid API key",
        _r(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}(?![A-Za-z0-9_\-])"),
        ("SG.",),
    ),
    Rule("telegram", "Telegram bot token", _r(r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}(?![A-Za-z0-9_\-])"), (":AA",)),
    Rule("alibaba", "Alibaba Cloud AccessKey", _r(r"\bLTAI[A-Za-z0-9]{12,20}\b"), ("LTAI",)),
    Rule("tencent", "Tencent Cloud SecretId", _r(r"\bAKID[A-Za-z0-9]{13,40}\b"), ("AKID",)),
    Rule(
        "db-url",
        "Database URL with password",
        _r(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?)://"
            r"[^\s:/@\"'\\]{1,64}:([^\s@/\"'\\]{3,128})@"
        ),
        ("://",),
        group=1,
    ),
    Rule(
        "jwt",
        "JSON Web Token",
        _r(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
        ("eyJ",),
        severity=MEDIUM,
    ),
    Rule(
        "generic",
        "Password / secret assignment",
        _r(
            r"(?i)\b[A-Z0-9_]*(?:API_?KEY|SECRET(?:_?KEY)?|ACCESS_?TOKEN|AUTH_?TOKEN|PASSWORD|PASSWD|"
            r"PRIVATE_?KEY|CLIENT_?SECRET)[A-Z0-9_]*"
            r"(?:\\?[\"'])?[ \t]*[:=][ \t]*(?:\\?[\"'])?"
            r"([^\s\"'\\,;`<>(){}\[\]$%|]{8,128}+)(?!\()"
        ),
        ("key", "secret", "token", "password", "passwd"),
        severity=MEDIUM,
        group=1,
        needs_entropy=True,
        ignore_case_keywords=True,
    ),
)

RULES_BY_ID = {r.id: r for r in RULES}

_PLACEHOLDER_WORDS = (
    "example",
    "xxxx",
    "your",
    "placeholder",
    "dummy",
    "redacted",
    "changeme",
    "change_me",
    "sample",
    "****",
    "....",
    "<",
    "insert",
    "replace",
    "fake",
    "secret_here",
    "here",
    "abcdef",
    "123456",
    "process.env",
    "os.environ",
    "getenv",
    "undefined",
    "null",
    "none",
    "token",
    "password",
    "secret",
    "apikey",
    "api_key",
)


_DEFAULT_PASSWORDS = frozenset(
    {"password", "pass", "passwd", "secret", "postgres", "root", "admin", "user", "guest", "mysql", "redis", "test"}
)


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def looks_like_placeholder(value: str) -> bool:
    v = value.lower()
    if "[redacted" in v or v in _DEFAULT_PASSWORDS:
        return True
    if any(w in v for w in _PLACEHOLDER_WORDS):
        return True
    # A run of one repeated character ("aaaaaaaa", "00000000").
    return len(set(v)) <= 3 or re.search(r"(.)\1{7,}", v) is not None


def plausible_secret(value: str) -> bool:
    """Filter for the generic rule: drop identifiers, paths and prose."""
    if looks_like_placeholder(value):
        return False
    if value.startswith(("http://", "https://", "/", "./", "~")):
        return False
    has_digit = any(c.isdigit() for c in value)
    has_alpha = any(c.isalpha() for c in value)
    if not (has_digit and has_alpha):
        return False
    # Code identifiers / attribute access, e.g. settings.api_key2, hashedPassword1
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+", value):
        return False
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9]*_[A-Za-z0-9_]*|[a-z]+(?:[A-Z][a-z]+)+\d*", value):
        return False
    # kebab-case settings, e.g. scram-sha-256
    if re.fullmatch(r"[a-z]+(?:-[a-z0-9]+)+", value):
        return False
    # PascalCase type names, e.g. Ed25519PrivateKey
    if len(re.findall(r"[A-Z][a-z]{2,}", value)) >= 2:
        return False
    return entropy(value) >= 3.0


def plausible_private_key(block: str) -> bool:
    """Reject documentation stubs like ``-----BEGIN PRIVATE KEY-----\\nXXXX...``."""
    body = block.split("-----", 2)[-1].rsplit("-----END", 1)[0]
    body = body.replace("\\n", "").replace("\\r", "").replace("[rs]n", "")
    if "xxxx" in body.lower() or "..." in body or re.search(r"(.)\1{7,}", body):
        return False
    return len(re.findall(r"[A-Za-z0-9+/]", body)) >= 64


def mask(secret: str) -> str:
    """Show just enough of a secret to recognise it, never enough to use it."""
    s = secret.replace("\\n", "").replace("\n", "")
    if s.startswith("-----BEGIN"):
        head = s.split("-----")[1].removeprefix("BEGIN ") if s.count("-----") >= 2 else "PRIVATE KEY"
        return head
    if len(s) <= 10:
        return s[:2] + "•" * 6
    sep = max(s.rfind(c, 0, 14) for c in "-_.")
    prefix_len = sep + 3 if sep >= 1 else 4
    prefix_len = min(prefix_len, len(s) // 3)
    return f"{s[:prefix_len]}{'•' * 6}{s[-4:]}"
