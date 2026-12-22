#!/usr/bin/env python3
"""md2txt.py - Convert a Markdown document to plain 7-bit ASCII text.

Produces README.TXT-style output suitable for RSX-11M targets: headings are
underlined, emphasis/link markup is stripped, and every non-ASCII character
is transliterated (em dash -> --, curly quotes -> ', checkmarks -> OK, ...)
or replaced with '?' so the result is guaranteed to be 7-bit ASCII.

Usage:
    python3 tools/md2txt.py README.md [readme.txt] [--width 78]

When the output path is omitted the text is written to stdout. Parent
directories of the output path are created as needed.
"""
import argparse
import html
import re
import sys
import textwrap
import unicodedata
from pathlib import Path
from typing import List, Optional

DEFAULT_WIDTH = 78

# Explicit transliterations for characters whose NFKD decomposition is not a
# useful ASCII rendering (dashes, quotes, arrows, symbols, emoji).
TRANSLIT = {
    "‐": "-", "‑": "-", "‒": "-", "–": "-", "—": "--",
    "―": "--", "−": "-",
    "‘": "'", "’": "'", "‚": "'", "′": "'",
    "“": '"', "”": '"', "„": '"', "″": '"',
    "…": "...",
    " ": " ",
    "•": "-", "·": "-", "●": "-", "▪": "-",
    "→": "->", "←": "<-", "↔": "<->", "⇒": "=>",
    "≤": "<=", "≥": ">=", "≠": "!=", "≡": "==",
    "×": "x", "÷": "/", "±": "+/-", "°": " deg",
    "©": "(c)", "®": "(R)", "™": "(TM)",
    "✓": "OK", "✔": "OK", "✅": "OK",
    "❌": "NO", "✗": "NO", "✘": "NO",
    "⚠": "(!)", "❗": "(!)",
    # Zero-width and presentation characters vanish entirely.
    "️": "", "​": "", "‌": "", "‍": "", "﻿": "",
}


def to_ascii(text: str) -> str:
    """Transliterate to 7-bit ASCII; unknown characters become '?'."""
    out: List[str] = []
    for ch in text:
        if ord(ch) < 0x80:
            out.append(ch)
            continue
        mapped = TRANSLIT.get(ch)
        if mapped is not None:
            out.append(mapped)
            continue
        # Fall back to NFKD decomposition (accented letters -> base letter).
        decomposed = unicodedata.normalize("NFKD", ch)
        ascii_part = "".join(c for c in decomposed if ord(c) < 0x80)
        out.append(ascii_part if ascii_part else "?")
    return "".join(out)


IMAGE_RE = re.compile(r"!\[([^\]]*)\]\(([^)]*)\)")
LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]*)\)")
CODE_SPAN_RE = re.compile(r"`([^`]*)`")
BOLD_RE = re.compile(r"\*\*([^*]+)\*\*|__([^_]+)__")
ITALIC_STAR_RE = re.compile(r"(?<![*\w])\*([^*]+)\*(?![*\w])")
ITALIC_UNDER_RE = re.compile(r"(?<![A-Za-z0-9_])_([^_]+)_(?![A-Za-z0-9_])")
STRIKE_RE = re.compile(r"~~([^~]+)~~")
HTML_TAG_RE = re.compile(r"</?[A-Za-z][A-Za-z0-9-]*(?:\s[^>]*)?/?>")


def render_link(match: "re.Match[str]") -> str:
    text, url = match.group(1), match.group(2)
    url = url.strip()
    if not url or url == text or url in (f"./{text}", f"{text}/"):
        return text
    # Keep external URLs visible; relative repo paths add no information a
    # plain-text reader can follow, so only the link text survives.
    if re.match(r"^[a-z][a-z0-9+.-]*://", url, re.IGNORECASE):
        return f"{text} ({url})"
    return text


def convert_inline(text: str) -> str:
    text = html.unescape(text)
    text = IMAGE_RE.sub(lambda m: m.group(1), text)
    text = LINK_RE.sub(render_link, text)
    text = CODE_SPAN_RE.sub(lambda m: m.group(1), text)
    text = BOLD_RE.sub(lambda m: m.group(1) or m.group(2) or "", text)
    text = ITALIC_STAR_RE.sub(lambda m: m.group(1), text)
    text = ITALIC_UNDER_RE.sub(lambda m: m.group(1), text)
    text = STRIKE_RE.sub(lambda m: m.group(1), text)
    text = HTML_TAG_RE.sub("", text)
    return text


FENCE_RE = re.compile(r"^(\s*)(```+|~~~+)\s*(\S*)\s*$")
HEADING_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
HR_RE = re.compile(r"^\s*(?:(?:-\s*){3,}|(?:\*\s*){3,}|(?:_\s*){3,})$")
TABLE_SEP_RE = re.compile(r"^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$")
LIST_ITEM_RE = re.compile(r"^(\s*)([-*+]|\d+[.)])\s+(.*)$")
BLOCKQUOTE_RE = re.compile(r"^\s*>\s?(.*)$")


def wrap_line(text: str, width: int, initial_indent: str, hanging_indent: str) -> List[str]:
    if not text.strip():
        return [""]
    wrapped = textwrap.wrap(
        text,
        width=width,
        initial_indent=initial_indent,
        subsequent_indent=hanging_indent,
        break_long_words=False,
        break_on_hyphens=False,
    )
    return wrapped or [""]


def convert(markdown: str, width: int = DEFAULT_WIDTH) -> str:
    lines = markdown.replace("\r\n", "\n").replace("\t", "    ").split("\n")
    out: List[str] = []
    in_fence = False
    fence_marker: Optional[str] = None

    for raw in lines:
        fence = FENCE_RE.match(raw)
        if fence and (not in_fence or fence.group(2)[0] == (fence_marker or "")[0:1]):
            if not in_fence:
                in_fence = True
                fence_marker = fence.group(2)
            else:
                in_fence = False
                fence_marker = None
            continue

        if in_fence:
            out.append("    " + to_ascii(raw).rstrip())
            continue

        line = to_ascii(raw.rstrip())

        if not line.strip():
            out.append("")
            continue

        heading = HEADING_RE.match(line)
        if heading:
            level = len(heading.group(1))
            text = convert_inline(heading.group(2)).strip()
            if level == 1:
                text = text.upper()
            out.append(text)
            if level == 1:
                out.append("=" * min(len(text), width))
            elif level == 2:
                out.append("-" * min(len(text), width))
            continue

        if HR_RE.match(line) and "|" not in line:
            out.append("-" * min(70, width))
            continue

        stripped = line.strip()
        if stripped.startswith("|") or ("|" in stripped and TABLE_SEP_RE.match(stripped)):
            if TABLE_SEP_RE.match(stripped):
                continue
            out.append(convert_inline(line).rstrip())
            continue

        quote = BLOCKQUOTE_RE.match(line)
        if quote:
            text = convert_inline(quote.group(1)).strip()
            out.extend(wrap_line(text, width, "  ", "  "))
            continue

        item = LIST_ITEM_RE.match(line)
        if item:
            indent, marker, text = item.groups()
            if marker in ("*", "+"):
                marker = "-"
            text = convert_inline(text).strip()
            initial = f"{indent}{marker} "
            out.extend(wrap_line(text, width, initial, indent + " " * (len(marker) + 1)))
            continue

        indent = line[: len(line) - len(line.lstrip())]
        text = convert_inline(line.strip())
        out.extend(wrap_line(text, width, indent, indent))

    # Collapse runs of blank lines and trim trailing blanks.
    collapsed: List[str] = []
    for entry in out:
        if entry == "" and collapsed and collapsed[-1] == "":
            continue
        collapsed.append(entry)
    while collapsed and collapsed[-1] == "":
        collapsed.pop()

    result = "\n".join(collapsed) + "\n"
    return result.encode("ascii", errors="replace").decode("ascii")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Convert Markdown to plain 7-bit ASCII text."
    )
    parser.add_argument("input", help="Markdown input file")
    parser.add_argument("output", nargs="?", help="Text output file (default: stdout)")
    parser.add_argument(
        "--width",
        type=int,
        default=DEFAULT_WIDTH,
        help=f"Wrap column for prose (default: {DEFAULT_WIDTH})",
    )
    args = parser.parse_args(argv)

    input_path = Path(args.input)
    try:
        markdown = input_path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"error: cannot read {input_path}: {exc}", file=sys.stderr)
        return 2

    text = convert(markdown, width=args.width)

    if args.output:
        output_path = Path(args.output)
        try:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(text, encoding="ascii")
        except OSError as exc:
            print(f"error: cannot write {output_path}: {exc}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
