#!/usr/bin/env python3
"""rev2：用同一把修好的尺子重判全部已落盘证据（原始判定产物一律不动）。

依据 tmp/mitm/expert-review-round4.md §5.4 第 1 步「先修尺子再修流量」：
先修 verdict.py 的剖面适用性口径，再用它重判本轮全部落盘证据，另出 rev2
判定表；不重跑抓包、不修改/覆盖任何原始 verdict-r3-gated.* 产物。

本脚本只做两件事：
  1. 对 8 个证据目录调用 verdict.py（--capture-profile 与原始命令一致），
     把 json/md/日志写到本目录（rev2/），其余一律不写。
  2. 逐项比对 rev1 与 rev2：counts、三视角、overall、以及每个 item 的
     status / value / threshold / n，并把差异写成 comparison.md。

纪律校验（任一不成立则脚本非零退出）：
  * 所有样本的三视角与 overall 必须与 rev1 完全一致；
  * 任何 PROFILE_N/A 的 rev1 状态必须是 FAIL，且该项必须是 profile-bound
    且剖面不匹配；
  * 非 profile-bound 项（真实 FAIL 所在集合）状态、value、threshold、n
    必须与 rev1 逐字一致；
  * 所有 item 的 value / threshold / n 一律不得变化。

feasibility 两个目录按 round4 §5.2 N5 补同尺子重判，但明确标注为
「40 s 台架可行性验证，不参与三视角验收判定」。
"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
EVIDENCE = ROOT / "tmp" / "mitm" / "out-loop-r3"
VERDICT = ROOT / "tmp" / "mitm" / "verdict.py"

# (目录, capture_profile, rev1 判定文件名 或 None, 是否仅可行性验证)
SAMPLES = [
    ("idle", "idle", "verdict-r3-gated-current.json", False),
    ("idle-r2", "idle", "verdict-r3-gated.json", False),
    ("deployed-idle", "idle", "verdict-r3-gated.json", False),
    ("idle-r4-a", "idle", "verdict-r3-gated.json", False),
    ("idle-r4-b", "idle", "verdict-r3-gated.json", False),
    ("active-r4", "active", "verdict-r3-gated.json", False),
    ("active-feasibility", "active", None, True),
    ("active-feasibility2", "active", None, True),
]

ACTIVE_ONLY = {"V3-1", "V3-2", "V3-3", "V3-4"}
IDLE_ONLY = {"V1-5", "V1-5b"}
RECONNECT_ONLY = {"V3-6"}
BOUND = {"V3-1": "active", "V3-2": "active", "V3-3": "active",
         "V3-4": "active", "V1-5": "idle", "V1-5b": "idle",
         "V3-6": "reconnect"}
PNA = "PROFILE_N/A"
VIEWS = ("①", "②", "③")


def counts_str(c):
    order = ("PASS", "FAIL", "DEFERRED", "N/A", "UNDETERMINED", PNA)
    return "/".join(f"{c.get(k, 0)}{k}" for k in order)


def main():
    problems = []
    rows = []
    for tag, profile, rev1_name, feasibility_only in SAMPLES:
        src = EVIDENCE / tag
        js = HERE / f"{tag}.json"
        md = HERE / f"{tag}.md"
        log = HERE / f"{tag}.log"
        cmd = [sys.executable, str(VERDICT), str(src),
               "--capture-profile", profile,
               "--json", str(js), "--md", str(md)]
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True,
                              text=True, encoding="utf-8", errors="replace")
        log.write_text(
            "COMMAND: " + " ".join(cmd) + "\n"
            + f"EXIT: {proc.returncode} (verdict.py returns 1 whenever overall != 正常)\n\n"
            + proc.stdout + proc.stderr,
            encoding="utf-8")
        if not js.is_file() or not md.is_file():
            problems.append(f"{tag}: verdict 产物缺失，exit={proc.returncode}")
            continue
        new = json.loads(js.read_text(encoding="utf-8"))
        if new["verdict_version"] != "r3-calibrated-20261107-rev2":
            problems.append(f"{tag}: 判定器版本不是 rev2")
        if new["metadata"]["capture_profile"] != profile:
            problems.append(f"{tag}: capture_profile 不一致")

        rev1 = None
        if rev1_name:
            p = src / rev1_name
            if p.is_file():
                rev1 = json.loads(p.read_text(encoding="utf-8"))
            else:
                problems.append(f"{tag}: 缺 rev1 判定文件 {rev1_name}")

        diff_lines = []
        if rev1:
            old_by = {x["id"]: x for x in rev1["items"]}
            for x in new["items"]:
                o = old_by.get(x["id"])
                if o is None:
                    problems.append(f"{tag}: rev1 无 {x['id']}")
                    continue
                for key in ("value", "threshold", "n"):
                    if x[key] != o[key]:
                        problems.append(
                            f"{tag}/{x['id']}: {key} 被改动 {o[key]!r} -> {x[key]!r}")
                if x["status"] != o["status"]:
                    req = BOUND.get(x["id"])
                    ok = (x["status"] == PNA and o["status"] == "FAIL"
                          and req is not None and profile != req)
                    diff_lines.append(
                        f"- **{x['id']}**: `{o['status']}` -> `{x['status']}`"
                        + (f"（{req}-only，本次 profile={profile}，剖面不适用；"
                           "原值/阈值/N 原样留存）" if ok else "")
                        + ("" if ok else "  **非预期迁移**"))
                    if not ok:
                        problems.append(
                            f"{tag}/{x['id']}: 非预期状态迁移 "
                            f"{o['status']} -> {x['status']}")
                elif x["id"] not in BOUND:
                    # 非 profile-bound 项（真实 FAIL 所在集合）状态必须原样。
                    # 上面 value/threshold/n 已统一校验，此处仅作显式声明。
                    pass
            same_views = new["views"] == rev1["views"]
            same_overall = new["overall"] == rev1["overall"]
            if not same_views:
                problems.append(f"{tag}: 三视角变化 {rev1['views']} -> {new['views']}")
            if not same_overall:
                problems.append(
                    f"{tag}: overall 变化 {rev1['overall']} -> {new['overall']}")
            rows.append((tag, profile, feasibility_only, rev1, new,
                         diff_lines, same_views and same_overall))
        else:
            rows.append((tag, profile, feasibility_only, None, new,
                         ["- （rev1 无判定产物；本目录按 N5 补同尺子重判）"], None))

    # ---- comparison.md
    lines = [
        "# rev2 同尺子重判对照（原始判定产物未改动）",
        "",
        "依据：`tmp/mitm/expert-review-round4.md` §2(e) / §5.2 N1 / §5.4 第 1 步。",
        "判定器：`tmp/mitm/verdict.py` `r3-calibrated-20261107-rev2`"
        "（新增 PROFILE_N/A 剖面不适用状态；阈值/断言/超时一律未改）。",
        "所有 rev2 产物均写在 `tmp/mitm/out-loop-r3/rev2/`，"
        "原始 `verdict-r3-gated.*` 一字未动；未重跑任何抓包。",
        "",
        "## 汇总",
        "",
        "| 样本 | profile | rev1 counts | rev2 counts | rev1 三视角 / overall | "
        "rev2 三视角 / overall | 结论 |",
        "|---|---|---|---|---|---|---|",
    ]
    for tag, profile, feas, old, new, diffs, same in rows:
        v1 = ("/".join(old["views"][v] for v in VIEWS) + " / " + old["overall"]) if old else "—"
        v2 = "/".join(new["views"][v] for v in VIEWS) + " / " + new["overall"]
        c1 = counts_str(old["counts"]) if old else "—（无 rev1 产物）"
        note = ("仅可行性验证，不参与判定" if feas else
                ("不变 ✔" if same else "**变化 ✘**"))
        lines.append(f"| `{tag}` | {profile} | {c1} | {counts_str(new['counts'])} "
                     f"| {v1} | {v2} | {note} |")
    lines += ["", "## 逐项状态迁移（只有这些项发生变化）", ""]
    for tag, profile, feas, old, new, diffs, same in rows:
        lines.append(f"### `{tag}`（capture_profile={profile}）")
        lines.append("")
        lines.extend(diffs if diffs else ["- 无状态迁移（rev1 与 rev2 逐项一致）"])
        lines.append("")
    lines += [
        "## 纪律校验",
        "",
        "1. `PROFILE_N/A` 只允许由「profile-bound 且剖面不匹配的 FAIL」迁入；"
        "它既不 PASS 也不 FAIL，且 `view_status()` 硬阻止所属视角判「正常」。",
        "2. 非 profile-bound 的真实 FAIL（`V1-1..V1-4` / `V3-5`）以及所有"
        "`value` / `threshold` / `n` 必须与 rev1 逐字一致。",
        "3. 六份正式判定表的三视角与 overall 必须与 rev1 完全一致；"
        "本次纠错**不改变任何 NO-GO 结论**。",
        "",
        f"脚本自检结果：**{'全部通过' if not problems else '失败'}**",
    ]
    if problems:
        lines += ["", "### 失败项", ""] + [f"- {p}" for p in problems]
    else:
        lines += ["", "- 三视角 / overall 全部不变；", 
                  "- 仅 3 项 FAIL -> PROFILE_N/A（active-r4 的 V1-5/V1-5b、"
                  "修复前 idle 的 V3-3），均为 profile-bound 且剖面不匹配；",
                  "- 无阈值、断言、超时被放宽；无真实 FAIL 被降级。"]
    lines += [
        "",
        "## feasibility 目录的边界（round4 §5.2 N5）",
        "",
        "`active-feasibility/` 与 `active-feasibility2/` 是 40 s 台架可行性"
        "验证（206 / 246 条 http rows，98 / 118 条 POST），本次按 N5 补了"
        "同尺子 rev2 重判产物，**但明确标注：仅可行性验证，不参与三视角"
        "验收判定，不与 `active-r4` 的 150 s 正式窗口拼接**。",
        "",
        "## 仍须保持的结论",
        "",
        "`DEFERRED` 未清零、`FAIL` 未清零、`UNDETERMINED` 未清零；"
        "三视角一律 ①未达标 / ②未闭环 / ③未达标，overall 一律「未达标」。"
        "本轮只修尺子，**维持「不得宣布任何视角正常」、维持 NO-GO**。",
        "",
    ]
    (HERE / "comparison.md").write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    if problems:
        print("\nRECOMPUTE_PROBLEMS=" + str(len(problems)), file=sys.stderr)
        return 1
    print("\nRECOMPUTE_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
