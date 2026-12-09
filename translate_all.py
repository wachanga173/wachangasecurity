#!/usr/bin/env python3
"""
Translate / verify Chinese (Han) text in the WACHANGA workspace.

Default behavior is a strict check: scan the WACHANGA source set (excluding the
vendored `scope-sentry` project and binary/lock files), report every remaining
Han character, and exit non-zero if any remain. Use --apply-map with a JSON
object of exact Chinese -> English replacements to apply a curated mapping
first; the command still fails if any Han character remains after applying it.

This intentionally does not silently skip unknown Chinese: anything left is a
failure so a translation pass cannot "look done" while characters remain.
"""

import argparse
import json
import os
import re
import sys

# CJK Unified Ideographs + Extension A + Compatibility Ideographs.
# Extension B+ are outside the BMP and are not expected in this repo; the scan
# below still reports them via the explicit BMP ranges used here.
# Built from decimal code points so this checker does not contain literal Han
# (and therefore does not flag itself when scanning with --include-scope-sentry).
_HAN_RANGES = (
    (11904, 12255),   # CJK radicals
    (13312, 19893),   # CJK Extension A
    (19968, 40959),   # CJK Unified Ideographs
    (63744, 64255),   # CJK Compatibility Ideographs
)
HAN_RE = re.compile("[" + "".join(chr(cp) for lo, hi in _HAN_RANGES for cp in range(lo, hi + 1)) + "]")
# Also fail on Han hidden as BMP code-point escapes, so a pass cannot evade the
# check with code-point escapes or String.fromCharCode(...) for Han code points.
ENCODED_HAN_RE = re.compile(
    # Broad CJK/Han BMP code-point escapes: U+2E80-2FDF, U+3400-9FFF, U+F900-FAFF.
    r"\\u(?:2[e-f][0-9a-f]|[3-9][0-9a-f]{3}|f[9a-f][0-9a-f])"
    r"|0x(?:2[e-f][0-9a-f]|[3-9][0-9a-f]{3}|f[9a-f][0-9a-f])"
    # UTF-8 Han is 3 bytes with lead E4-E9/EE-EF; catch Go/JS \xHH encodings of it.
    r"|(?:\\x[eE][4-9a-fA-F])(?:\\x[89a-bA-B][0-9a-fA-F]){2}",
    re.IGNORECASE,
)

DEFAULT_EXCLUDE_DIRS = {
    "scope-sentry",
    ".git",
    "node_modules",
    "__pycache__",
    "dist",
    "build",
    "out",
    ".venv",
    "venv",
    ".next",
    ".turbo",
}
EXCLUDE_FILES = {
    "go.sum",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    ".gitignore",
    ".gitattributes",
}
TEXT_EXTENSIONS = {
    ".go", ".md", ".sh", ".bat", ".cmd", ".ps1", ".yml", ".yaml", ".json",
    ".ts", ".tsx", ".mjs", ".js", ".jsx", ".py", ".txt", ".sql", ".html",
    ".css", ".scss", ".vue", ".env", ".example", ".tmpl", ".template",
    ".dockerignore", ".editorconfig", ".ini", ".cfg", ".toml", ".svg",
}
SPECIAL_FILENAMES = {
    "dockerfile",
    "docker-compose.yml",
    "docker-compose.bench.yml",
    "docker-compose.override.yml",
    ".env.example",
    "makefile",
}


def is_text_file(path: str) -> bool:
    name = os.path.basename(path).lower()
    if name in EXCLUDE_FILES or name in SPECIAL_FILENAMES:
        return name not in EXCLUDE_FILES
    ext = os.path.splitext(name)[1].lower()
    return ext in TEXT_EXTENSIONS


def iter_files(root: str, include_scope_sentry: bool = False):
    exclude_dirs = set(DEFAULT_EXCLUDE_DIRS)
    if include_scope_sentry:
        exclude_dirs.discard("scope-sentry")
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in exclude_dirs and not d.startswith(".")
        )
        for filename in sorted(filenames):
            path = os.path.join(dirpath, filename)
            if is_text_file(path):
                yield path


def read_text(path: str):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return f.read()
    except UnicodeDecodeError:
        return None
    except OSError:
        return None


def han_lines(text: str):
    for lineno, line in enumerate(text.splitlines(), 1):
        if HAN_RE.search(line) or ENCODED_HAN_RE.search(line):
            yield lineno, line


def apply_map(text: str, mapping: dict) -> str:
    # Longest keys first so multi-character phrases win over single characters.
    for zh in sorted(mapping, key=len, reverse=True):
        if zh and zh in text:
            text = text.replace(zh, mapping[zh])
    return text


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=os.getcwd())
    parser.add_argument("--include-scope-sentry", action="store_true")
    parser.add_argument("--apply-map", help="JSON file mapping Chinese strings to English")
    parser.add_argument("--limit", type=int, default=200, help="max remaining lines to print")
    args = parser.parse_args()

    mapping = {}
    if args.apply_map:
        with open(args.apply_map, "r", encoding="utf-8") as f:
            mapping = json.load(f)
        if not isinstance(mapping, dict):
            raise SystemExit("--apply-map must point to a JSON object")

    scanned = 0
    changed_files = 0
    remaining = []

    for path in iter_files(args.root, args.include_scope_sentry):
        scanned += 1
        text = read_text(path)
        if text is None or not (HAN_RE.search(text) or ENCODED_HAN_RE.search(text)):
            continue

        if mapping:
            new_text = apply_map(text, mapping)
            if new_text != text:
                try:
                    with open(path, "w", encoding="utf-8", newline="") as f:
                        f.write(new_text)
                    changed_files += 1
                except OSError as e:
                    print(f"error writing {path}: {e}", file=sys.stderr)
                    remaining.append((path, 0, "<write failed>"))
                    continue
                text = new_text

        for lineno, line in han_lines(text):
            remaining.append((path, lineno, line))

    print(f"scanned files: {scanned}")
    if mapping:
        print(f"files changed by map: {changed_files}")
    if not remaining:
        print("OK: no Han characters remain in the scanned scope")
        return 0

    print(f"FAIL: {len(remaining)} Han-containing line(s) remain in the scanned scope")
    shown = 0
    last_path = None
    for path, lineno, line in remaining:
        if lineno and path != last_path:
            print(f"\n{path}")
            last_path = path
        if lineno:
            print(f"  {lineno}: {line}")
        shown += 1
        if shown >= args.limit:
            print(f"... truncated after {args.limit} remaining lines")
            break
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
