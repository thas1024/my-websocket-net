#!/usr/bin/env python3
"""2026-11-08 documentation tidy for tmp/mitm/loop-round3.md.

Two changes ONLY, both structural:
  1. insert a navigation/status block after the H1 (no conclusion text changed);
  2. promote four mis-levelled headings `## 10.7` .. `## 10.10` to `###`, so all
     `10.x` sub-sections sit under the single `## 10.` chapter.

Safety:
  - aborts if any expected heading is missing or appears more than once;
  - after the rewrite, asserts that every other line is byte-for-byte identical
    (only the inserted nav block + 4 heading prefixes differ);
  - writes via a scratch file + os.replace, keeps UTF-8 and original newlines;
  - does NOT touch any evidence file, receipt, ruler, or product source.
"""
from __future__ import annotations

import difflib
import os
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
TARGET = ROOT / "tmp" / "mitm" / "loop-round3.md"

NAV = """> **文档导航（2026-11-08 整理：仅加索引与统一标题层级，正文一字未改）**
> 本文件已由单一「第 3 轮」账扩展为 **第 3–6 轮合并循环账**（自 §10.7 起）。
> 当前裁定：**NO-GO**；第 6 轮独立只读复核因平台 429 额度耗尽**未完成**，
> `tmp/mitm/expert-review-round6.md` 零产物，循环协议未闭合（见 §10.13）。
> 唯一验收依据 `docs/CAMO-REMEDIATION-PLAN.md`；文档总索引 `tmp/mitm/INDEX-20261108.md`。
>
> | 章节 | 内容 | 轮次 |
> |---|---|---|
> | §1–§4 | 第 2 轮复核消化、lead 裁决、第 3 轮尺子校准 | 第 3 轮 |
> | §5–§9 | 缺陷清单、尺子验证、三份规格与 R4 事实纠错、R1-d 落地 | 第 3 轮 |
> | §10.1–§10.6 | R2 产品代码批次、三端相位门、第 3 轮复核整改 | 第 3 轮 |
> | §10.7 | 验证性部署 + §5 固定收尾取证（`7b6f2e9`） | 第 3 轮整改后 |
> | §10.8–§10.9 | 第 4 轮补证、第 5 轮「先修尺子」rev2 | 第 4 / 5 轮 |
> | §10.10–§10.12 | 第 6 轮：M1–M5 补正 → A-5 before → 产品整改 / 同源重建 / 部署 / after | 第 6 轮 |
> | §10.13 | 两起失败如实登记、循环协议未闭合 | 第 6 轮收尾 |

"""

HEADINGS = [
    "## 10.7 第 3 轮整改后：验证性部署 + §5 固定收尾取证（2026-11-07 15:14–15:35）",
    "## 10.8 第 4 轮补证（2026-11-07 16:55–17:40，实施方；逐条对应复核 §6 A 类）",
    "## 10.9 第 5 轮：先修尺子（2026-11-07 傍晚，实施方；对应 round4 §2(e) / §5.2 N1–N5 / §5.4 第 1 步）",
    "## 10.10 第 6 轮第 1 步：独立复核 §6.2 M1–M5 补正（尺子措辞 / 账目 / 证据一致性）",
]


def main() -> int:
    original = TARGET.read_text(encoding="utf-8")
    lines = original.splitlines(keepends=True)

    # 1. heading level fixes with strict uniqueness checks
    changed = list(lines)
    for h in HEADINGS:
        hits = [i for i, ln in enumerate(changed) if ln.rstrip("\r\n") == h]
        if len(hits) != 1:
            raise SystemExit(f"REFUSE: expected exactly 1 occurrence of {h!r}, got {len(hits)}")
        i = hits[0]
        changed[i] = "#" + changed[i]

    # 2. insert nav block immediately after the H1 + its following blank line
    if not changed[0].startswith("# 第 3 轮循环验收"):
        raise SystemExit("REFUSE: unexpected H1")
    insert_at = 1
    while insert_at < len(changed) and changed[insert_at].strip() == "":
        insert_at += 1
    changed[insert_at:insert_at] = [NAV]

    new_text = "".join(changed)

    # 3. verify: removing the nav block and reverting 4 prefixes must reproduce
    #    the original byte-for-byte.
    reverted = new_text.replace(NAV, "", 1)
    for h in HEADINGS:
        reverted = reverted.replace("#" + h, h, 1)
    if reverted != original:
        diff = list(difflib.unified_diff(original.splitlines(), reverted.splitlines(), lineterm=""))
        raise SystemExit("REFUSE: unexpected content delta:\n" + "\n".join(diff[:30]))

    scratch = TARGET.with_suffix(".md.tidy-tmp")
    scratch.write_text(new_text, encoding="utf-8", newline="")
    os.replace(scratch, TARGET)

    print(f"H1={changed[0].strip()}")
    print(f"nav_block_lines={len(NAV.splitlines())}")
    print("heading_level_fixes=4 (10.7 / 10.8 / 10.9 / 10.10 -> ###)")
    print(f"lines_before={len(lines)} lines_after={len(changed)}")
    print("byte_identity_check=PASS (only nav insertion + 4 '# ' prefixes differ)")
    print("TIDY_LOOP_ROUND3_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
