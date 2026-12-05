#!/usr/bin/env python3
"""Archive the 0-byte junk files that a corrupted shell inline heredoc created.

Context (2026-11-07 20:19): an inline python heredoc used to emit
`tmp/mitm/out-loop-r3/rev2-deployed-compare/comparison.md` was mangled by
shell backtick / command substitution. Several words inside backticks were
interpreted as redirect targets, creating empty files in the repository root:

    25, A-5, 判定器版本, 本收据不产生三视角, 本收据**不并入**  (the last
    one contains U+F02A private-use glyphs where the asterisks were)

This script is READ-ONLY with respect to content (it moves, never deletes):
  - enumerates untracked paths from `git status --porcelain -z` (raw bytes,
    so the private-use glyphs need no guessing),
  - refuses to touch anything that is not a 0-byte regular file,
  - moves each one into an evidence directory with an ASCII-safe name,
  - writes a manifest with the original name (unicode-escaped), size, mtime,
  - prints `git status --short` before and after.

It does NOT modify any tracked file, does NOT touch `tmp/` evidence, and does
NOT change the source identity (untracked files are absent from `git archive HEAD`).
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import unicodedata

ROOT = pathlib.Path(__file__).resolve().parents[2]
DEBRIS = ROOT / "tmp" / "mitm" / "root-shell-quoting-debris-20261107"


def git_status() -> str:
    return subprocess.check_output(
        ["git", "status", "--short"], cwd=ROOT, text=True, encoding="utf-8", errors="backslashreplace"
    ).strip()


def untracked_names() -> list[str]:
    raw = subprocess.check_output(["git", "status", "--porcelain", "-z"], cwd=ROOT)
    names: list[str] = []
    for entry in raw.split(b"\x00"):
        if not entry or entry[:2] != b"??":
            continue
        # porcelain -z keeps the path as raw bytes after "?? "
        names.append(os.fsdecode(entry[3:]))
    return names


def main() -> int:
    before = git_status()
    print("=== git status BEFORE ===")
    print(before)

    names = untracked_names()
    print(f"untracked_count={len(names)}")

    # Hard guard: only proceed if every untracked path is an empty regular file.
    for name in names:
        p = ROOT / name
        if not p.is_file() or p.is_symlink():
            raise SystemExit(f"REFUSE: not a plain regular file: {name!r}")
        if p.stat().st_size != 0:
            raise SystemExit(f"REFUSE: non-empty file: {name!r} ({p.stat().st_size} bytes)")

    DEBRIS.mkdir(parents=True, exist_ok=True)
    manifest = {
        "purpose": "evidence of shell backtick/command-substitution quoting corruption at 2026-11-07 20:19",
        "action": "moved (not deleted) from repository root; content was 0 bytes in every case",
        "source_identity_impact": "none: paths were untracked and therefore absent from git archive HEAD",
        "ruler_impact": "none: verdict.py / camo gate / thresholds untouched",
        "items": [],
    }

    for i, name in enumerate(sorted(names), start=1):
        src = ROOT / name
        st = src.stat()
        dst = DEBRIS / f"debris-{i:02d}.empty"
        os.replace(src, dst)
        manifest["items"].append(
            {
                "original_name_unicode_escaped": name.encode("unicode_escape").decode("ascii"),
                "original_name_codepoints": [f"U+{ord(c):04X}" for c in name],
                "size_bytes": st.st_size,
                "mtime": st.st_mtime,
                "archived_as": str(dst.relative_to(ROOT)).replace("\\", "/"),
            }
        )
        print(f"archived: {name.encode('unicode_escape').decode('ascii')} -> {dst.name}")

    (DEBRIS / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    after = git_status()
    print("=== git status AFTER ===")
    print(after if after else "(clean)")
    print(f"ARCHIVED={len(names)} CLEAN={after == ''}")
    return 0 if after == "" else 1


if __name__ == "__main__":
    raise SystemExit(main())
