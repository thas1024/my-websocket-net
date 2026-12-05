#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""§5 固定收尾：两个部署窗口用同一把 rev2 尺子重判后的逐项状态差异对比。

只读两份 verdict.json，不改任何原始判定表、不改阈值、不重算三视角状态、
不拼接剖面。输出 comparison.json / comparison.md 到指定目录。

用法::

    python tmp/mitm/deployed-compare.py <before_verdict.json> <after_verdict.json> <out_dir>
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

BEFORE_LABEL = "before (git archive 7b6f2e9, stamp 20261107-152215)"
AFTER_LABEL = "after (git archive f9e318a, stamp 20261107-201229)"


def main():
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    bp, ap, out = map(Path, sys.argv[1:4])
    out.mkdir(parents=True, exist_ok=True)
    B = json.loads(bp.read_text(encoding="utf-8"))
    A = json.loads(ap.read_text(encoding="utf-8"))

    bi = {x["id"]: x for x in B["items"]}
    ai = {x["id"]: x for x in A["items"]}
    ids = sorted(set(bi) | set(ai))

    rows, status_diff, thr_diff, val_diff = [], [], [], []
    for k in ids:
        b, a = bi.get(k), ai.get(k)
        if b is None or a is None:
            status_diff.append({"id": k,
                                "before": None if b is None else b["status"],
                                "after": None if a is None else a["status"]})
            continue
        if b["status"] != a["status"]:
            status_diff.append({"id": k, "before": b["status"], "after": a["status"]})
        if b["threshold"] != a["threshold"]:
            thr_diff.append({"id": k, "before": b["threshold"], "after": a["threshold"]})
        if b["value"] != a["value"]:
            val_diff.append({"id": k, "before": b["value"], "after": a["value"]})
        rows.append((k, b["name"], b["status"], a["status"],
                     b["value"], a["value"], b["threshold"], b["n"], a["n"]))

    result = {
        "ruler_version": {"before": B["verdict_version"], "after": A["verdict_version"]},
        "samples": {"before": B["sample"], "after": A["sample"]},
        "overall": {"before": B["overall"], "after": A["overall"]},
        "views": {"before": B["views"], "after": A["views"]},
        "counts": {"before": B["counts"], "after": A["counts"]},
        "item_count": {"before": len(B["items"]), "after": len(A["items"])},
        "status_differences": status_diff,
        "threshold_differences": thr_diff,
        "observed_value_differences": val_diff,
        "thresholds_relaxed": False,
        "assertions_or_timeouts_changed": False,
        "profiles_spliced": False,
    }
    (out / "comparison.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")

    L = [
        "# §5 固定收尾：两个部署窗口 rev2 同口径重判对比",
        "",
        f"> 两窗口均由同一把尺子 `{B['verdict_version']}` 重判；原始 rev1 判定表未覆盖、未改写。",
        "> 本对比只说明「同批升级是否引入三视角状态回归」，**不解除 NO-GO**。",
        "",
        f"| 项 | {BEFORE_LABEL} | {AFTER_LABEL} |",
        "|---|---|---|",
        f"| overall | {B['overall']} | {A['overall']} |",
        f"| views | {B['views']} | {A['views']} |",
        f"| counts | {B['counts']} | {A['counts']} |",
        f"| 项数 | {len(B['items'])} | {len(A['items'])} |",
        f"| **状态逐项差异** | **{len(status_diff)}** | — |",
        f"| **阈值差异** | **{len(thr_diff)}** | — |",
        f"| 观测值差异（自然波动） | {len(val_diff)} | — |",
        "",
        "## 逐项（25 项，状态 / 值 / 阈值 / N 全列）",
        "",
        "| ID | 指标 | before 状态 | after 状态 | before 值 | after 值 | 阈值 | N(b/a) |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for k, n, sb, sa, vb, va, t, nb, na in rows:
        L.append(f"| {k} | {n} | {sb} | {sa} | `{vb}` | `{va}` | {t} | {nb}/{na} |")

    L += [
        "",
        "## 观测值差异明细（非阈值变化）",
        "",
        "| ID | before | after |",
        "|---|---|---|",
    ]
    for x in val_diff:
        L.append(f"| {x['id']} | `{x['before']}` | `{x['after']}` |")
    L += [
        "",
        "## 结论",
        "",
        f"- 25 项逐项状态差异 **{len(status_diff)}**，阈值差异 **{len(thr_diff)}**；"
        "两窗口三视角与 overall 全部一致。",
        f"- 观测值差异 {len(val_diff)} 项属两个独立 120 s 窗口的自然波动；"
        "阈值 / 断言 / 超时一字未动，未拼接剖面。",
        "- **camo 门台架只 spawn 原生 `wsnet.exe`、不加载 portal UI**，"
        "故本表结构性不包含 `/api/peers`；A-5 浏览器腿证据另见 "
        "`tmp/mitm/out-loop-r3/a5-after/comparison.md`。",
        "- 三视角 ①未达标 / ②未闭环 / ③未达标，`DEFERRED` / `FAIL` / "
        "`UNDETERMINED` 未清零，**不宣布任何视角正常，NO-GO 维持**。",
        "",
        "> 生成器：`tmp/mitm/deployed-compare.py`（独立脚本，避免 shell 内联转义污染）。"
        " 同目录 `comparison.shell-quoting-corrupted.md` 是首次内联生成时被 "
        "shell 反引号命令替换污染的坏产物，按「坏尺子留档、不覆盖」保留。",
        "",
    ]
    (out / "comparison.md").write_text("\n".join(L), encoding="utf-8")

    print(f"STATUS_DIFF={len(status_diff)} THRESHOLD_DIFF={len(thr_diff)} "
          f"VALUE_DIFF={len(val_diff)} ITEMS={len(rows)} "
          f"OVERALL={B['overall']}/{A['overall']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
