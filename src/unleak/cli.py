"""Command line interface."""

from __future__ import annotations

import argparse
import hashlib
import json
import locale
import os
import shutil
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path

from . import __version__, sources
from .rules import HIGH, mask
from .scanner import Finding, redact_file, scan_file

MESSAGES = {
    "en": {
        "tagline": "secrets your AI coding agents saved to disk",
        "scanning": "Scanning {agent}…",
        "scanned": "Scanned {files} files from {agents} agent(s) in {secs:.1f}s",
        "agent_leaks": "{n} secret(s) in {places} place(s)",
        "agent_clean": "clean ({files} files)",
        "not_found": "not found",
        "more": "… and {n} more location(s), use --verbose to list them",
        "summary_bad": "Found {n} unique secret(s) ({high} high risk) in {places} place(s).",
        "summary_ok": "No secrets found. Your agent history looks clean.",
        "next": "What to do now:",
        "step_rotate": "Rotate these keys. They were already sent to the model provider; scrubbing local logs can't undo that.",
        "step_fix": "Run `unleak --fix` to scrub them from your local agent history.",
        "confirm": "Redact {n} secret(s) in {files} file(s)? Files are rewritten in place. [y/N] ",
        "aborted": "Nothing changed.",
        "fixed": "Redacted {n} secret(s) in {files} file(s).",
        "fix_failed": "Could not rewrite {path}: {err}",
        "fix_hint_locked": "Close {agent} and run again; its database is in use.",
        "rotate_reminder": "Don't forget to rotate them.",
        "demo_note": "Demo mode: scanning a fake home directory with randomly generated secrets.",
        "agents_header": "Agents and where unleak looks:",
    },
    "zh": {
        "tagline": "揪出 AI 编程助手偷偷存在你硬盘上的密钥",
        "scanning": "正在扫描 {agent}…",
        "scanned": "扫描了 {agents} 个 AI 助手的 {files} 个文件，用时 {secs:.1f} 秒",
        "agent_leaks": "{n} 个密钥，出现在 {places} 处",
        "agent_clean": "干净（{files} 个文件）",
        "not_found": "未安装",
        "more": "… 还有 {n} 处，加 --verbose 查看全部",
        "summary_bad": "共发现 {n} 个不同的密钥（{high} 个高危），出现在 {places} 处。",
        "summary_ok": "没有发现密钥，你的 AI 助手记录很干净。",
        "next": "接下来：",
        "step_rotate": "立刻轮换（作废并重新生成）这些密钥。它们已经被发送给模型服务商，清理本地记录无法撤回。",
        "step_fix": "运行 `unleak --fix`，把它们从本地对话记录里抹掉。",
        "confirm": "要脱敏 {files} 个文件里的 {n} 个密钥吗？文件会被原地改写。[y/N] ",
        "aborted": "未做任何修改。",
        "fixed": "已脱敏 {files} 个文件里的 {n} 个密钥。",
        "fix_failed": "无法改写 {path}：{err}",
        "fix_hint_locked": "请先关闭 {agent} 再运行一次，它的数据库正在使用中。",
        "rotate_reminder": "别忘了轮换这些密钥。",
        "demo_note": "演示模式：扫描一个装满随机假密钥的虚拟用户目录。",
        "agents_header": "支持的 AI 助手及扫描位置：",
    },
}


def detect_lang() -> str:
    for var in ("UNLEAK_LANG", "LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        value = os.environ.get(var)
        if value:
            return "zh" if value.lower().startswith("zh") else "en"
    try:
        loc = locale.getlocale()[0] or ""
    except ValueError:
        loc = ""
    return "zh" if loc.lower().startswith(("zh", "chinese")) else "en"


class Style:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def _c(self, code: str, s: str) -> str:
        return f"\033[{code}m{s}\033[0m" if self.enabled else s

    def bold(self, s: str) -> str:
        return self._c("1", s)

    def dim(self, s: str) -> str:
        return self._c("2", s)

    def red(self, s: str) -> str:
        return self._c("31", s)

    def green(self, s: str) -> str:
        return self._c("32", s)

    def yellow(self, s: str) -> str:
        return self._c("33", s)

    def cyan(self, s: str) -> str:
        return self._c("36", s)

    def badge(self, s: str) -> str:
        return self._c("1;97;41", s)


def _use_color(stream) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if not (hasattr(stream, "isatty") and stream.isatty()):
        return False
    if sys.platform.startswith("win"):
        os.system("")  # enables ANSI escape handling in the Windows console
    return True


def short_path(path: str, width: int = 60) -> str:
    h = str(sources.home())
    if path.startswith(h):
        path = "~" + path[len(h) :]
    if len(path) <= width:
        return path
    keep = width - 1
    return path[: keep // 3] + "…" + path[-(keep - keep // 3) :]


def fingerprint(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8", "surrogateescape")).hexdigest()[:12]


def collect(agent_filter: list[str] | None, extra_paths: list[Path], out, t) -> tuple[list, dict, int]:
    """Scan everything. Returns (findings, files_per_agent, total_files)."""
    findings: list[Finding] = []
    files_per_agent: dict[str, int] = {}
    progress = out.isatty() if hasattr(out, "isatty") else False
    targets: list[tuple[str, list[Path]]] = []
    for agent in sources.agents():
        if agent_filter and agent.id not in agent_filter:
            continue
        targets.append((agent.name, list(sources.iter_agent_files(agent))))
    for p in extra_paths:
        targets.append((str(p), list(sources.iter_path_files(p))))
    total = 0
    for name, files in targets:
        if not files:
            files_per_agent.setdefault(name, 0)
            continue
        if progress:
            print("\r\033[K  " + t["scanning"].format(agent=name), end="", file=out, flush=True)
        files_per_agent[name] = files_per_agent.get(name, 0) + len(files)
        for f in files:
            findings.extend(scan_file(f, name))
            total += 1
    if progress:
        print("\r\033[K", end="", file=out, flush=True)
    return findings, files_per_agent, total


def print_report(findings, files_per_agent, total_files, secs, args, t, st, out) -> None:
    by_agent: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_agent[f.agent].append(f)

    active = [a for a, n in files_per_agent.items() if n]
    print(st.dim("  " + t["scanned"].format(files=total_files, agents=len(active), secs=secs)), file=out)
    print(file=out)

    missing = [a for a, n in files_per_agent.items() if not n]
    for agent, nfiles in files_per_agent.items():
        items = by_agent.get(agent, [])
        if not nfiles:
            continue
        if not items:
            print(f"  {st.green('✓')}  {st.bold(agent)}  {st.dim(t['agent_clean'].format(files=nfiles))}", file=out)
            continue
        groups: dict[str, list[Finding]] = defaultdict(list)
        for f in items:
            groups[f.secret].append(f)
        print(
            f"  {st.red('✗')}  {st.bold(agent)}  " + st.red(t["agent_leaks"].format(n=len(groups), places=len(items))),
            file=out,
        )
        ordered = sorted(groups.values(), key=lambda g: (g[0].severity != HIGH, -len(g)))
        by_file: dict[str, list[list[Finding]]] = defaultdict(list)
        for g in ordered:
            by_file[g[0].path].append(g)
        for path, file_groups in by_file.items():
            print(f"     {st.dim(short_path(path, 80))}", file=out)
            for g in file_groups:
                first = g[0]
                sev = st.red("HIGH  ") if first.severity == HIGH else st.yellow("MEDIUM")
                count = f"×{len(g)}".ljust(4)
                where = first.where.replace("line ", "L") if first.where.startswith("line") else first.where
                print(
                    f"       {sev}  {first.rule_name[:28].ljust(28)}  {st.cyan(mask(first.secret).ljust(26))}"
                    f"  {count} {st.dim(where)}",
                    file=out,
                )
                if args.verbose:
                    for extra in g[1:]:
                        print(
                            f"       {' ' * 6}  {st.dim('↳ ' + short_path(extra.path, 80) + ' ' + extra.where)}",
                            file=out,
                        )
        print(file=out)

    if missing and args.verbose:
        print(st.dim(f"  ·  {t['not_found']}: {', '.join(missing)}"), file=out)
        print(file=out)

    unique = {f.secret for f in findings}
    if not unique:
        print(f"  {st.green(t['summary_ok'])}", file=out)
        return
    high = {f.secret for f in findings if f.severity == HIGH}
    print(
        "  "
        + st.badge(" LEAK ")
        + " "
        + st.bold(t["summary_bad"].format(n=len(unique), high=len(high), places=len(findings))),
        file=out,
    )
    print(file=out)
    print("  " + st.bold(t["next"]), file=out)
    print(f"   1. {t['step_rotate']}", file=out)
    if not args.fix:
        print(f"   2. {t['step_fix']}", file=out)


def json_report(findings, files_per_agent, total_files) -> str:
    data = {
        "version": __version__,
        "scanned_files": total_files,
        "agents": files_per_agent,
        "unique_secrets": len({f.secret for f in findings}),
        "findings": [
            {
                "rule": f.rule_id,
                "name": f.rule_name,
                "severity": f.severity,
                "agent": f.agent,
                "path": f.path,
                "where": f.where,
                "masked": mask(f.secret),
                "fingerprint": fingerprint(f.secret),
            }
            for f in findings
        ],
    }
    return json.dumps(data, indent=2, ensure_ascii=False)


def run_fix(findings, args, t, st, out) -> int:
    files: dict[str, str] = {}
    for f in findings:
        files.setdefault(f.path, f.agent)
    n = len(findings)
    print(file=out)
    if not args.yes:
        if not sys.stdin.isatty():
            print("  " + t["aborted"] + " (--yes)", file=out)
            return 1
        answer = input("  " + t["confirm"].format(n=n, files=len(files)))
        if answer.strip().lower() not in ("y", "yes", "是", "好"):
            print("  " + t["aborted"], file=out)
            return 1
    done = 0
    done_files = 0
    failed = False
    for path, agent in files.items():
        try:
            c = redact_file(Path(path))
        except Exception as err:  # noqa: BLE001 - report and keep going
            failed = True
            print("  " + st.red(t["fix_failed"].format(path=short_path(path), err=err)), file=out)
            if "locked" in str(err).lower() or "busy" in str(err).lower():
                print("  " + t["fix_hint_locked"].format(agent=agent), file=out)
            continue
        if c:
            done += c
            done_files += 1
    print("  " + st.green("✓ " + t["fixed"].format(n=done, files=done_files)) + " " + t["rotate_reminder"], file=out)
    return 2 if failed else 0


def list_agents(t, st, out) -> None:
    print("  " + st.bold(t["agents_header"]), file=out)
    for agent in sources.agents():
        bases = sorted({str(b) for b, _ in agent.locations})
        found = any(Path(b).is_dir() for b in bases)
        mark = st.green("✓") if found else st.dim("·")
        print(f"\n  {mark} {st.bold(agent.name)} {st.dim('(' + agent.id + ')')}", file=out)
        shown = 0
        for base, pattern in agent.locations:
            if shown >= 4:
                print(st.dim("      …"), file=out)
                break
            print(st.dim(f"      {short_path(str(base / pattern), 90)}"), file=out)
            shown += 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="unleak",
        description="Find (and scrub) API keys, passwords and tokens that AI coding agents "
        "(Claude Code, Codex, Gemini CLI, Cursor, Copilot, Cline, ...) saved in their local history.",
    )
    p.add_argument("--fix", action="store_true", help="redact every secret found, in place")
    p.add_argument("-y", "--yes", action="store_true", help="don't ask for confirmation with --fix")
    p.add_argument("--json", action="store_true", help="machine-readable output (secrets are masked)")
    p.add_argument(
        "-a",
        "--agent",
        action="append",
        metavar="ID",
        choices=sources.agent_ids(),
        help="only scan this agent (repeatable)",
    )
    p.add_argument(
        "-p", "--path", action="append", type=Path, default=[], metavar="PATH", help="also scan this file or folder"
    )
    p.add_argument("--list", action="store_true", help="list supported agents and where their history lives")
    p.add_argument("-v", "--verbose", action="store_true", help="show every location")
    p.add_argument("--demo", action="store_true", help="scan a fake home with fake secrets (safe for screenshots)")
    p.add_argument("--lang", choices=("en", "zh"), help="output language (default: from your locale)")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("-V", "--version", action="version", version=f"unleak {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    t = MESSAGES[args.lang or detect_lang()]
    out = sys.stdout
    st = Style(not args.no_color and not args.json and _use_color(out))

    demo_dir = None
    saved_env = {k: os.environ.get(k) for k in ("UNLEAK_HOME", "UNLEAK_PLATFORM")}
    try:
        if args.demo:
            from .demo import build

            demo_dir = tempfile.mkdtemp(prefix="unleak-demo-")
            build(Path(demo_dir))
            os.environ["UNLEAK_HOME"] = demo_dir
            os.environ["UNLEAK_PLATFORM"] = "linux"

        if not args.json:
            print(file=out)
            print("  " + st.bold("unleak") + st.dim(f" {__version__}  ·  ") + t["tagline"], file=out)
            if args.demo:
                print("  " + st.yellow(t["demo_note"]), file=out)
            print(file=out)

        if args.list:
            list_agents(t, st, out)
            return 0

        start = time.perf_counter()
        findings, files_per_agent, total = collect(args.agent, args.path, out if not args.json else sys.stderr, t)
        secs = time.perf_counter() - start

        if args.json:
            print(json_report(findings, files_per_agent, total), file=out)
        else:
            print_report(findings, files_per_agent, total, secs, args, t, st, out)

        if not findings:
            return 0
        if args.fix:
            return run_fix(findings, args, t, st, out)
        if not args.json:
            print(file=out)
        return 1
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        try:
            sys.stdout = open(os.devnull, "w")  # noqa: SIM115 - silence the flush at exit
        except OSError:
            pass
        return 1
    finally:
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        if demo_dir:
            shutil.rmtree(demo_dir, ignore_errors=True)
