"""Audits meaningful original application lines of code (LOC) and meaningful code comments.

Excludes virtual environments, dependencies, generated data/models, blank lines,
and pure structural delimiter lines so line counts accurately reflect real code.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
INCLUDE_DIRS = ("app", "scripts", "tests")
SOURCE_EXTENSIONS = {".py", ".html", ".css", ".js"}

# Match meaningful comments (excluding bare separator lines or short 1-word tags).
PY_COMMENT_RE = re.compile(r"(?:^|\s)#\s*(.+)$")
JS_CSS_LINE_COMMENT_RE = re.compile(r"(?:^|\s)//\s*(.+)$")
HTML_COMMENT_RE = re.compile(r"<!--\s*(.+?)\s*-->")
TRIVIAL_DELIMITERS = {"{", "}", "[", "]", "(", ")", "),", "},", "],", "pass", "..."}


@dataclass
class FileMetric:
    rel_path: str
    language: str
    meaningful_loc: int
    meaningful_comments: int


def is_meaningful_comment_text(comment_text: str) -> bool:
    stripped = comment_text.strip(" -*=#:;/")
    # Require at least 3 alphabetic words or 18 characters of real explanation.
    words = [w for w in stripped.split() if any(ch.isalpha() for ch in w)]
    return len(words) >= 3 and len(stripped) >= 15


def analyze_file(path: Path, root: Path) -> FileMetric:
    text = path.read_text(encoding="utf-8", errors="replace")
    ext = path.suffix.lower()
    loc = 0
    comments = 0
    in_block_comment = False

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        if ext in {".css", ".js"}:
            if "/*" in line:
                in_block_comment = True
            if in_block_comment:
                cleaned = line.strip("/* ").strip("*/").strip()
                if is_meaningful_comment_text(cleaned):
                    comments += 1
                if "*/" in line:
                    in_block_comment = False
                continue

        if ext == ".py":
            if line.startswith("#"):
                if is_meaningful_comment_text(line[1:]):
                    comments += 1
                continue
            m = PY_COMMENT_RE.search(line)
            if m and not line.startswith(('"', "'")) and is_meaningful_comment_text(m.group(1)):
                comments += 1
        elif ext in {".js", ".css"}:
            m = JS_CSS_LINE_COMMENT_RE.search(line)
            if m and is_meaningful_comment_text(m.group(1)):
                comments += 1
        elif ext == ".html":
            m = HTML_COMMENT_RE.search(line)
            if m and is_meaningful_comment_text(m.group(1)):
                comments += 1
            if line.startswith("<!--") and line.endswith("-->"):
                continue

        if line in TRIVIAL_DELIMITERS:
            continue
        loc += 1

    return FileMetric(
        rel_path=path.relative_to(root).as_posix(),
        language=ext.lstrip("."),
        meaningful_loc=loc,
        meaningful_comments=comments,
    )


def main() -> int:
    metrics: list[FileMetric] = []
    for folder in INCLUDE_DIRS:
        base = PROJECT_ROOT / folder
        if not base.exists():
            continue
        for file_path in sorted(base.rglob("*")):
            if not file_path.is_file() or file_path.suffix.lower() not in SOURCE_EXTENSIONS:
                continue
            if "__pycache__" in file_path.parts or ".venv" in file_path.parts:
                continue
            metrics.append(analyze_file(file_path, PROJECT_ROOT))

    by_lang: dict[str, dict[str, int]] = {}
    by_dir: dict[str, dict[str, int]] = {}
    for m in metrics:
        by_lang.setdefault(m.language, {"files": 0, "loc": 0, "comments": 0})
        by_lang[m.language]["files"] += 1
        by_lang[m.language]["loc"] += m.meaningful_loc
        by_lang[m.language]["comments"] += m.meaningful_comments

        top_dir = m.rel_path.split("/", 1)[0]
        by_dir.setdefault(top_dir, {"files": 0, "loc": 0, "comments": 0})
        by_dir[top_dir]["files"] += 1
        by_dir[top_dir]["loc"] += m.meaningful_loc
        by_dir[top_dir]["comments"] += m.meaningful_comments

    total_loc = sum(m.meaningful_loc for m in metrics)
    total_comments = sum(m.meaningful_comments for m in metrics)

    print("Original Application Source Metrics (excluding .venv, data, models, blank lines)")
    print("=" * 72)
    print(f"{'Directory':<18} {'Files':>8} {'Meaningful LOC':>18} {'Comments':>16}")
    print("-" * 72)
    for d_name, vals in sorted(by_dir.items()):
        print(f"{d_name:<18} {vals['files']:>8} {vals['loc']:>18} {vals['comments']:>16}")
    print("-" * 72)
    print(f"{'Language':<18} {'Files':>8} {'Meaningful LOC':>18} {'Comments':>16}")
    print("-" * 72)
    for lang, vals in sorted(by_lang.items()):
        print(f"{lang:<18} {vals['files']:>8} {vals['loc']:>18} {vals['comments']:>16}")
    print("=" * 72)
    print(f"TOTAL FILES: {len(metrics)} | TOTAL MEANINGFUL LOC: {total_loc} | MEANINGFUL COMMENTS: {total_comments}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
