import json
import sqlite3
from pathlib import Path

import pytest

from unleak import cli, sources
from unleak.demo import build


@pytest.fixture
def fake_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    secrets = build(home)
    monkeypatch.setenv("UNLEAK_HOME", str(home))
    monkeypatch.setenv("UNLEAK_PLATFORM", "linux")
    monkeypatch.chdir(tmp_path)
    return home, secrets


def run_json(capsys, *args):
    code = cli.main(["--json", *args])
    return code, json.loads(capsys.readouterr().out)


def test_scan_finds_secrets_across_agents(fake_home, capsys):
    code, data = run_json(capsys)
    assert code == 1
    agents = {f["agent"] for f in data["findings"]}
    assert agents == {"Claude Code", "Codex CLI", "Gemini CLI", "Cursor"}
    assert data["unique_secrets"] == 11


def test_json_output_never_contains_raw_secrets(fake_home, capsys):
    home, s = fake_home
    cli.main(["--json"])
    out = capsys.readouterr().out
    for secret in (s.anthropic, s.openai, s.github, s.aws_secret, s.deepseek, s.db_password, s.password):
        assert secret not in out


def test_text_output_never_contains_raw_secrets(fake_home, capsys):
    home, s = fake_home
    assert cli.main(["--no-color", "-v", "--lang", "en"]) == 1
    out = capsys.readouterr().out
    assert "Found 11 unique secret(s)" in out
    for secret in (s.anthropic, s.openai, s.github, s.aws_secret, s.deepseek, s.db_password, s.password):
        assert secret not in out


def test_credential_files_are_ignored(fake_home, capsys):
    home, s = fake_home
    _, data = run_json(capsys)
    assert not any(f["path"].endswith(".credentials.json") for f in data["findings"])


def test_agent_filter(fake_home, capsys):
    _, data = run_json(capsys, "--agent", "codex")
    assert {f["agent"] for f in data["findings"]} == {"Codex CLI"}
    assert {f["rule"] for f in data["findings"]} == {"private-key", "github"}


def test_fix_redacts_everything_and_keeps_files_valid(fake_home, capsys):
    home, s = fake_home
    assert cli.main(["--fix", "--yes", "--no-color"]) == 0
    capsys.readouterr()
    code, data = run_json(capsys)
    assert code == 0 and data["findings"] == []

    for path in home.rglob("*.jsonl"):
        for line in path.read_text(encoding="utf-8").splitlines():
            json.loads(line)
    session = next((home / ".claude" / "projects").rglob("*.jsonl")).read_text(encoding="utf-8")
    assert "[REDACTED:anthropic]" in session
    assert s.anthropic not in session

    # The agent's own login is untouched.
    assert s.anthropic in (home / ".claude" / ".credentials.json").read_text(encoding="utf-8")

    db = home / ".config" / "Cursor" / "User" / "globalStorage" / "state.vscdb"
    conn = sqlite3.connect(db)
    rows = dict(conn.execute("SELECT key, value FROM ItemTable"))
    conn.close()
    assert "[REDACTED:openai]" in rows["composerData:1"]
    assert rows["theme"] == "dark"


def test_fix_without_tty_or_yes_changes_nothing(fake_home, capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    assert cli.main(["--fix", "--no-color"]) == 1
    capsys.readouterr()
    code, _ = run_json(capsys)
    assert code == 1


def test_cursor_login_rows_are_not_touched(fake_home, capsys):
    home, s = fake_home
    db = home / ".config" / "Cursor" / "User" / "globalStorage" / "state.vscdb"
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXZhbHVlLWhlcmU"
    conn = sqlite3.connect(db)
    conn.execute("INSERT INTO ItemTable VALUES (?, ?)", ("cursorAuth/accessToken", jwt))
    conn.commit()
    conn.close()
    cli.main(["--fix", "--yes", "--no-color"])
    conn = sqlite3.connect(db)
    (value,) = conn.execute("SELECT value FROM ItemTable WHERE key='cursorAuth/accessToken'").fetchone()
    conn.close()
    assert value == jwt


def test_extra_path(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("UNLEAK_HOME", str(tmp_path / "empty"))
    notes = tmp_path / "notes"
    notes.mkdir()
    (notes / "chat.md").write_text("aws key AKIAQWERTYUIOPZXCVBN lol", encoding="utf-8")
    code, data = run_json(capsys, "--path", str(notes))
    assert code == 1
    assert data["findings"][0]["rule"] == "aws-access-key"


def test_clean_home_exits_zero(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("UNLEAK_HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    assert cli.main(["--no-color", "--lang", "zh"]) == 0
    assert "没有发现密钥" in capsys.readouterr().out


def test_demo_mode_cleans_up(capsys, monkeypatch):
    monkeypatch.delenv("UNLEAK_HOME", raising=False)
    assert cli.main(["--demo", "--no-color", "--lang", "en"]) == 1
    out = capsys.readouterr().out
    assert "Demo mode" in out and "Claude Code" in out


def test_list_agents(capsys):
    assert cli.main(["--list", "--no-color", "--lang", "en"]) == 0
    out = capsys.readouterr().out
    for name in ("Claude Code", "Codex CLI", "Gemini CLI", "Cursor", "Cline", "Aider"):
        assert name in out


@pytest.mark.parametrize("plat", ["linux", "darwin", "win32"])
def test_editor_paths_per_platform(tmp_path, monkeypatch, plat):
    monkeypatch.setenv("UNLEAK_HOME", str(tmp_path))
    monkeypatch.setenv("UNLEAK_PLATFORM", plat)
    cursor = next(a for a in sources.agents() if a.id == "cursor")
    base = Path(cursor.locations[0][0])
    expected = {"linux": ".config", "darwin": "Application Support", "win32": "Roaming"}[plat]
    assert expected in str(base)


def test_lang_detection(monkeypatch):
    for var in ("UNLEAK_LANG", "LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("LANG", "zh_CN.UTF-8")
    assert cli.detect_lang() == "zh"
    monkeypatch.setenv("LANG", "en_US.UTF-8")
    assert cli.detect_lang() == "en"
