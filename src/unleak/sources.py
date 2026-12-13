"""Where AI coding agents keep their local history.

Every agent stores full transcripts on disk: your prompts, the files the agent read
(``.env`` included), and the output of every shell command it ran. This module knows
where to look for each one on Linux, macOS and Windows.

Files that are *meant* to hold credentials (``.credentials.json``, ``auth.json``,
``oauth_creds.json``) are skipped on purpose: they are the agent's own login, not a leak.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

# Files an agent uses for its own login. Never reported, never touched.
CREDENTIAL_FILES = frozenset(
    {
        ".credentials.json",
        "auth.json",
        "oauth_creds.json",
        "google_accounts.json",
        "installation_id",
        ".env",
        "settings.json",
        "config.toml",
    }
)

BINARY_SUFFIXES = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".pdf",
        ".zip",
        ".gz",
        ".tgz",
        ".xz",
        ".bz2",
        ".7z",
        ".so",
        ".dll",
        ".dylib",
        ".exe",
        ".bin",
        ".pyc",
        ".class",
        ".jar",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".mp3",
        ".mp4",
        ".mov",
        ".wav",
        ".o",
        ".a",
        ".whl",
        ".pb",
        ".wasm",
    }
)
SQLITE_SUFFIXES = frozenset({".vscdb", ".db", ".sqlite", ".sqlite3"})

MAX_FILE_BYTES = 512 * 1024 * 1024
SKIP_DIRS = frozenset({"node_modules", ".git", ".venv", "venv", "__pycache__", "target", "dist", "build"})


@dataclass(frozen=True)
class Agent:
    id: str
    name: str
    # (base directory, glob pattern) pairs. Globs are relative to the base.
    locations: tuple[tuple[Path, str], ...]


def home() -> Path:
    override = os.environ.get("UNLEAK_HOME")
    return Path(override) if override else Path.home()


def _platform() -> str:
    return os.environ.get("UNLEAK_PLATFORM", sys.platform)


def _app_support(h: Path) -> list[Path]:
    """Per-user application data folders for this OS."""
    plat = _platform()
    if plat == "darwin":
        return [h / "Library" / "Application Support"]
    if plat.startswith("win"):
        appdata = os.environ.get("APPDATA") if "UNLEAK_HOME" not in os.environ else None
        return [Path(appdata) if appdata else h / "AppData" / "Roaming"]
    xdg = os.environ.get("XDG_CONFIG_HOME") if "UNLEAK_HOME" not in os.environ else None
    return [Path(xdg) if xdg else h / ".config"]


def _data_home(h: Path) -> Path:
    xdg = os.environ.get("XDG_DATA_HOME") if "UNLEAK_HOME" not in os.environ else None
    return Path(xdg) if xdg else h / ".local" / "share"


# VS Code and its forks keep extension data and chat sessions in the same layout.
EDITORS = ("Code", "Code - Insiders", "Cursor", "Windsurf", "VSCodium", "Trae", "Trae CN", "Kiro")
EXTENSION_TASKS = {
    "cline": ("Cline", "saoudrizwan.claude-dev"),
    "roo-code": ("Roo Code", "rooveterinaryinc.roo-cline"),
    "kilo-code": ("Kilo Code", "kilocode.kilo-code"),
}


def _env_dir(var: str, default: Path) -> Path:
    if "UNLEAK_HOME" in os.environ:
        return default
    value = os.environ.get(var)
    return Path(value) if value else default


def agents() -> list[Agent]:
    h = home()
    claude = _env_dir("CLAUDE_CONFIG_DIR", h / ".claude")
    codex = _env_dir("CODEX_HOME", h / ".codex")
    editor_users = [base / ed / "User" for base in _app_support(h) for ed in EDITORS]

    result = [
        Agent(
            "claude-code",
            "Claude Code",
            (
                (claude, "projects/**/*.jsonl"),
                (claude, "history.jsonl"),
                (claude, "shell-snapshots/*"),
                (claude, "file-history/**/*"),
                (claude, "todos/*.json"),
            ),
        ),
        Agent(
            "codex",
            "Codex CLI",
            (
                (codex, "sessions/**/*.jsonl"),
                (codex, "archived_sessions/**/*.jsonl"),
                (codex, "history.jsonl"),
                (codex, "log/*.log"),
            ),
        ),
        Agent("gemini-cli", "Gemini CLI", ((h / ".gemini", "tmp/**/*.json*"), (h / ".gemini", "history/**/*"))),
        Agent("qwen-code", "Qwen Code", ((h / ".qwen", "tmp/**/*.json*"), (h / ".qwen", "history/**/*"))),
        Agent(
            "cursor",
            "Cursor",
            tuple(
                (base / "Cursor" / "User", pattern)
                for base in _app_support(h)
                for pattern in ("workspaceStorage/*/state.vscdb", "globalStorage/state.vscdb")
            )
            + ((h / ".cursor", "chats/**/*.db"),),
        ),
        Agent(
            "copilot",
            "GitHub Copilot Chat",
            tuple(
                (user, pattern)
                for user in editor_users
                for pattern in (
                    "workspaceStorage/*/chatSessions/*.json",
                    "globalStorage/emptyWindowChatSessions/*.json",
                )
            ),
        ),
    ]
    for agent_id, (name, ext) in EXTENSION_TASKS.items():
        result.append(
            Agent(agent_id, name, tuple((user / "globalStorage" / ext, "tasks/**/*.json") for user in editor_users))
        )
    result += [
        Agent("opencode", "OpenCode", ((_data_home(h) / "opencode", "storage/**/*.json"),)),
        Agent("continue", "Continue", ((h / ".continue", "sessions/*.json"),)),
        Agent(
            "aider",
            "Aider",
            tuple(
                (base, prefix + name)
                for base in dict.fromkeys((h, Path.cwd()))
                for prefix in ("", "*/")
                for name in (".aider.chat.history.md", ".aider.input.history")
            ),
        ),
    ]
    return result


def agent_ids() -> list[str]:
    return [a.id for a in agents()]


def _is_candidate(path: Path) -> bool:
    if path.name in CREDENTIAL_FILES:
        return False
    try:
        if not path.is_file() or path.is_symlink():
            return False
        size = path.stat().st_size
    except OSError:
        return False
    return 0 < size <= MAX_FILE_BYTES


def iter_agent_files(agent: Agent) -> Iterator[Path]:
    seen: set[Path] = set()
    for base, pattern in agent.locations:
        if not base.is_dir():
            continue
        for path in base.glob(pattern):
            if path in seen or not _is_candidate(path):
                continue
            seen.add(path)
            yield path


def iter_path_files(root: Path) -> Iterator[Path]:
    """Files under a user-supplied path (any text or SQLite file)."""
    if root.is_file():
        if _is_candidate(root):
            yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.suffix.lower() not in BINARY_SUFFIXES and _is_candidate(p):
                yield p


def is_sqlite(path: Path) -> bool:
    if path.suffix.lower() not in SQLITE_SUFFIXES:
        return False
    try:
        with path.open("rb") as f:
            return f.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False
