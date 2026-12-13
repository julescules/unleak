"""Render `unleak --demo` output as an animated terminal SVG for the README.

python scripts/demo_svg.py en docs/demo.svg
python scripts/demo_svg.py zh docs/demo-zh.svg
"""

from __future__ import annotations

import html
import io
import os
import re
import sys
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from unleak import cli  # noqa: E402

COLORS = {"31": "#ff5f57", "32": "#28c840", "33": "#febc2e", "36": "#5ccfe6", "97": "#ffffff"}
FG = "#d6deeb"
BG = "#0f1420"
ANSI = re.compile(r"\x1b\[([0-9;]*)m")


def capture(lang: str) -> list[str]:
    os.environ["FORCE_COLOR"] = "1"
    os.environ.pop("NO_COLOR", None)
    buf = io.StringIO()
    buf.isatty = lambda: False  # type: ignore[method-assign]
    with redirect_stdout(buf):
        cli.main(["--demo", "--lang", lang])
    lines = buf.getvalue().rstrip("\n").split("\n")
    # Hide the "demo mode" note so the picture looks like a real run.
    return [ln for ln in lines if "Demo" not in ln and "演示" not in ln]


def line_to_tspans(line: str) -> str:
    out = []
    style: dict[str, str] = {}
    pos = 0
    for m in ANSI.finditer(line + "\x1b[0m"):
        chunk = line[pos : m.start()] if m.start() <= len(line) else line[pos:]
        if chunk:
            attrs = [f'fill="{style.get("fill", FG)}"']
            if style.get("bold"):
                attrs.append('font-weight="700"')
            if style.get("dim"):
                attrs.append('opacity="0.55"')
            if style.get("bg"):
                attrs = [f'fill="{COLORS["31"]}"', 'font-weight="700"']
            out.append(f"<tspan {' '.join(attrs)}>{html.escape(chunk)}</tspan>")
        codes = m.group(1).split(";") if m.group(1) else ["0"]
        for c in codes:
            if c == "0":
                style = {}
            elif c == "1":
                style["bold"] = "1"
            elif c == "2":
                style["dim"] = "1"
            elif c == "41":
                style["bg"] = "1"
            elif c in COLORS:
                style["fill"] = COLORS[c]
        pos = m.end()
    return "".join(out)


def render(lines: list[str]) -> str:
    lh = 19
    top = 56
    width = 900
    lines = ["  $ unleak", *lines]
    height = top + lh * len(lines) + 16
    rows = []
    for i, ln in enumerate(lines):
        delay = 0.25 + i * 0.07 if i else 0
        spans = line_to_tspans(ln) if i else f'<tspan fill="{COLORS["32"]}">{html.escape(ln)}</tspan>'
        rows.append(
            f'<text x="16" y="{top + i * lh}" xml:space="preserve" style="animation-delay:{delay:.2f}s">{spans}</text>'
        )
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">
<style>
text {{ font: 13px 'JetBrains Mono','SFMono-Regular',Menlo,Consolas,'Liberation Mono','Noto Sans Mono CJK SC',monospace; animation: in .25s ease-out backwards; }}
@keyframes in {{ from {{ opacity: 0; }} }}
</style>
<rect width="{width}" height="{height}" rx="10" fill="{BG}"/>
<circle cx="22" cy="20" r="6" fill="#ff5f57"/><circle cx="42" cy="20" r="6" fill="#febc2e"/><circle cx="62" cy="20" r="6" fill="#28c840"/>
<text x="{width // 2}" y="24" text-anchor="middle" fill="#8892a6" style="opacity:1;animation:none">unleak</text>
{chr(10).join(rows)}
</svg>
"""


if __name__ == "__main__":
    lang, dest = sys.argv[1], Path(sys.argv[2])
    dest.write_text(render(capture(lang)), encoding="utf-8")
    print(f"wrote {dest}")
