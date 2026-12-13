"""Find secrets in text, files and SQLite databases, and redact them in place."""

from __future__ import annotations

import os
import re
import sqlite3
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from .rules import RULES, Rule, looks_like_placeholder, plausible_private_key, plausible_secret
from .sources import is_sqlite

_LOGIN_KEY = re.compile(r"auth|token|credential|secret|login|account", re.I)

ENCODING = "utf-8"
ERRORS = "surrogateescape"  # round-trips any bytes, so redaction never corrupts a file


@dataclass(frozen=True)
class Match:
    rule: Rule
    start: int
    end: int
    secret: str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    rule_name: str
    severity: str
    secret: str
    agent: str
    path: str
    # "line 12" for text files, "table ItemTable" for databases
    where: str


def find_secrets(text: str) -> list[Match]:
    """All non-overlapping secret matches in ``text``, earliest rule wins on overlap."""
    if not text:
        return []
    lowered: str | None = None
    taken: list[tuple[int, int]] = []
    matches: list[Match] = []
    for rule in RULES:
        if rule.ignore_case_keywords:
            if lowered is None:
                lowered = text.lower()
            if not any(k in lowered for k in rule.keywords):
                continue
        elif not any(k in text for k in rule.keywords):
            continue
        for m in rule.pattern.finditer(text):
            start, end = m.span(rule.group)
            secret = m.group(rule.group)
            if start < 0 or not secret:
                continue
            if rule.needs_entropy and not plausible_secret(secret):
                continue
            if rule.id == "private-key":
                if not plausible_private_key(secret):
                    continue
            elif not rule.needs_entropy and looks_like_placeholder(secret):
                continue
            if any(start < e and s < end for s, e in taken):
                continue
            taken.append((start, end))
            matches.append(Match(rule, start, end, secret))
    matches.sort(key=lambda x: x.start)
    return matches


def redact_text(text: str, matches: Iterable[Match]) -> str:
    out: list[str] = []
    pos = 0
    for m in sorted(matches, key=lambda x: x.start):
        out.append(text[pos : m.start])
        out.append(f"[REDACTED:{m.rule.id}]")
        pos = m.end
    out.append(text[pos:])
    return "".join(out)


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _read_text(path: Path) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None  # binary
    return data.decode(ENCODING, ERRORS)


def _sqlite_connect(path: Path, write: bool) -> sqlite3.Connection:
    uri = path.resolve().as_uri() + ("" if write else "?mode=ro")
    return sqlite3.connect(uri, uri=True, timeout=2)


def _sqlite_cells(conn: sqlite3.Connection) -> Iterable[tuple[str, str, int, str, bool]]:
    """Yield (table, column, rowid, text, was_bytes) for every text-like cell."""
    tables = [
        r[0]
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND sql NOT LIKE '%WITHOUT ROWID%'")
    ]
    for table in tables:
        q = table.replace('"', '""')
        try:
            cur = conn.execute(f'SELECT rowid, * FROM "{q}"')
        except sqlite3.DatabaseError:
            continue
        cols = [d[0] for d in cur.description][1:]
        key_idx = next((i for i, c in enumerate(cols) if c.lower() == "key"), None)
        for row in cur:
            rowid = row[0]
            if key_idx is not None and isinstance(row[1 + key_idx], str) and _LOGIN_KEY.search(row[1 + key_idx]):
                continue  # the app's own login state (e.g. cursorAuth/accessToken), not a leak
            for col, value in zip(cols, row[1:], strict=False):
                if isinstance(value, str):
                    yield table, col, rowid, value, False
                elif isinstance(value, bytes) and len(value) > 8:
                    yield table, col, rowid, value.decode(ENCODING, ERRORS), True


def scan_file(path: Path, agent: str) -> list[Finding]:
    findings: list[Finding] = []
    if is_sqlite(path):
        try:
            conn = _sqlite_connect(path, write=False)
        except sqlite3.Error:
            return findings
        try:
            for table, _col, _rowid, text, _b in _sqlite_cells(conn):
                for m in find_secrets(text):
                    findings.append(
                        Finding(m.rule.id, m.rule.name, m.rule.severity, m.secret, agent, str(path), f"table {table}")
                    )
        except sqlite3.Error:
            pass
        finally:
            conn.close()
        return findings

    text = _read_text(path)
    if text is None:
        return findings
    for m in find_secrets(text):
        findings.append(
            Finding(
                m.rule.id, m.rule.name, m.rule.severity, m.secret, agent, str(path), f"line {_line_of(text, m.start)}"
            )
        )
    return findings


def redact_file(path: Path) -> int:
    """Replace every secret in ``path`` with ``[REDACTED:<rule>]``. Returns the count."""
    if is_sqlite(path):
        return _redact_sqlite(path)
    text = _read_text(path)
    if text is None:
        return 0
    matches = find_secrets(text)
    if not matches:
        return 0
    new = redact_text(text, matches).encode(ENCODING, ERRORS)
    st = path.stat()
    fd, tmp = tempfile.mkstemp(prefix=".unleak-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(new)
        try:
            os.chmod(tmp, st.st_mode & 0o7777)
        except OSError:
            pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return len(matches)


def _redact_sqlite(path: Path) -> int:
    conn = _sqlite_connect(path, write=True)
    count = 0
    try:
        updates = []
        for table, col, rowid, text, was_bytes in _sqlite_cells(conn):
            matches = find_secrets(text)
            if matches:
                new = redact_text(text, matches)
                value: str | bytes = new.encode(ENCODING, ERRORS) if was_bytes else new
                updates.append((table, col, rowid, value))
                count += len(matches)
        with conn:
            for table, col, rowid, value in updates:
                t = table.replace('"', '""')
                c = col.replace('"', '""')
                conn.execute(f'UPDATE "{t}" SET "{c}" = ? WHERE rowid = ?', (value, rowid))
    finally:
        conn.close()
    return count
