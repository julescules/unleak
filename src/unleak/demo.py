"""A fake home directory full of realistic (but random, useless) leaked secrets.

Used by ``unleak --demo`` and by the test suite. Secrets are generated at runtime so no
token-shaped string is ever committed to the repository.
"""

from __future__ import annotations

import json
import random
import sqlite3
import string
from pathlib import Path

ALNUM = string.ascii_letters + string.digits


class FakeSecrets:
    def __init__(self, seed: int = 7) -> None:
        r = random.Random(seed)

        def rand(n: int, alphabet: str = ALNUM) -> str:
            return "".join(r.choice(alphabet) for _ in range(n))

        self.anthropic = "sk-ant-api03-" + rand(93, ALNUM + "-_") + "AA"
        self.openai = "sk-proj-" + rand(48, ALNUM + "-_")
        self.deepseek = "sk-" + rand(32, "0123456789abcdef")
        self.github = "ghp_" + rand(36)
        self.aws_id = "AKIA" + rand(16, string.ascii_uppercase + string.digits)
        self.aws_secret = rand(40, ALNUM + "/+")
        self.db_password = "Pg" + rand(14)
        self.stripe = "sk_" + "live_" + rand(24)
        self.hf = "hf_" + rand(34)
        self.password = "Tr0ub4dor&" + rand(6)
        self.private_key_body = "\n".join(rand(64, ALNUM + "+/") for _ in range(4))


def build(root: Path, seed: int = 7) -> FakeSecrets:
    """Create a fake home under ``root`` that looks like a real developer's machine."""
    s = FakeSecrets(seed)
    pk = f"-----BEGIN OPENSSH PRIVATE KEY-----\n{s.private_key_body}\n-----END OPENSSH PRIVATE KEY-----"

    # Claude Code: a session where the agent ran `cat .env`
    proj = root / ".claude" / "projects" / "-home-dev-shop-api"
    proj.mkdir(parents=True)
    env_dump = (
        f"ANTHROPIC_API_KEY={s.anthropic}\n"
        f"DATABASE_URL=postgres://shop:{s.db_password}@db.internal:5432/shop\n"
        f"STRIPE_SECRET_KEY={s.stripe}\n"
        f"AWS_ACCESS_KEY_ID={s.aws_id}\n"
        f"AWS_SECRET_ACCESS_KEY={s.aws_secret}\n"
    )
    lines = [
        {"type": "user", "message": {"role": "user", "content": "the deploy is failing, can you check the env?"}},
        {
            "type": "assistant",
            "message": {
                "role": "assistant",
                "content": [{"type": "tool_use", "name": "Bash", "input": {"command": "cat .env"}}],
            },
        },
        {"type": "user", "message": {"role": "user", "content": [{"type": "tool_result", "content": env_dump}]}},
        {"type": "assistant", "message": {"role": "assistant", "content": "Found it: STRIPE_SECRET_KEY is set twice."}},
    ]
    (proj / "8c1f0e2a-5b7d-4c4e-9f8e-2d1a6b3c9e01.jsonl").write_text(
        "\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8"
    )
    (root / ".claude" / "history.jsonl").write_text(
        json.dumps({"display": f"use this key for now: {s.anthropic}", "project": "/home/dev/shop-api"}) + "\n",
        encoding="utf-8",
    )
    snaps = root / ".claude" / "shell-snapshots"
    snaps.mkdir(parents=True)
    (snaps / "snapshot-zsh-1765012345.sh").write_text(
        f"export PATH=/usr/local/bin:/usr/bin\nexport GITHUB_TOKEN={s.github}\nexport HF_TOKEN={s.hf}\n",
        encoding="utf-8",
    )
    # The agent's own login file must be ignored.
    (root / ".claude" / ".credentials.json").write_text(
        json.dumps({"claudeAiOauth": {"accessToken": s.anthropic}}), encoding="utf-8"
    )

    # Codex CLI: the agent read an SSH key while debugging a deploy script
    day = root / ".codex" / "sessions" / "2026" / "12" / "01"
    day.mkdir(parents=True)
    events = [
        {
            "type": "response_item",
            "payload": {"type": "message", "role": "user", "content": "why does ssh deploy fail"},
        },
        {"type": "response_item", "payload": {"type": "function_call_output", "output": pk}},
        {"type": "response_item", "payload": {"type": "message", "role": "user", "content": f"try with {s.github}"}},
    ]
    (day / "rollout-2026-12-01T10-22-31.jsonl").write_text(
        "\n".join(json.dumps(x) for x in events) + "\n", encoding="utf-8"
    )

    # Gemini CLI: a pasted DeepSeek key
    gem = root / ".gemini" / "tmp" / "3f9a0c" / "chats"
    gem.mkdir(parents=True)
    (gem / "session-2026-11-28.json").write_text(
        json.dumps({"messages": [{"role": "user", "text": f"call deepseek with key {s.deepseek} and compare"}]}),
        encoding="utf-8",
    )

    # Cursor: chat state lives in SQLite
    cur = root / ".config" / "Cursor" / "User" / "globalStorage"
    cur.mkdir(parents=True)
    conn = sqlite3.connect(cur / "state.vscdb")
    conn.execute("CREATE TABLE ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)")
    conn.execute(
        "INSERT INTO ItemTable VALUES (?, ?)",
        (
            "composerData:1",
            json.dumps({"text": f"set OPENAI_API_KEY={s.openai} and DB_PASSWORD={s.password}"}),
        ),
    )
    conn.execute("INSERT INTO ItemTable VALUES (?, ?)", ("theme", "dark"))
    conn.commit()
    conn.close()
    return s
