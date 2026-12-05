# rev2 同尺子重判对照（原始判定产物未改动）

依据：`tmp/mitm/expert-review-round4.md` §2(e) / §5.2 N1 / §5.4 第 1 步。
判定器：`tmp/mitm/verdict.py` `r3-calibrated-20261107-rev2`（新增 PROFILE_N/A 剖面不适用状态；阈值/断言/超时一律未改）。
所有 rev2 产物均写在 `tmp/mitm/out-loop-r3/rev2/`，原始 `verdict-r3-gated.*` 一字未动；未重跑任何抓包。

## 汇总

| 样本 | profile | rev1 counts | rev2 counts | rev1 三视角 / overall | rev2 三视角 / overall | 结论 |
|---|---|---|---|---|---|---|
| `idle` | idle | 9PASS/7FAIL/6DEFERRED/3N/A/0UNDETERMINED/0PROFILE_N/A | 9PASS/6FAIL/6DEFERRED/3N/A/0UNDETERMINED/1PROFILE_N/A | 未达标/未闭环/未达标 / 未达标 | 未达标/未闭环/未达标 / 未达标 | 不变 ✔ |
| `idle-r2` | idle | 10PASS/5FAIL/6DEFERRED/3N/A/1UNDETERMINED/0PROFILE_N/A | 10PASS/5FAIL/6DEFERRED/3N/A/1UNDETERMINED/0PROFILE_N/A | 未达标/未闭环/未达标 / 未达标 | 未达标/未闭环/未达标 / 未达标 | 不变 ✔ |
| `deployed-idle` | idle | 10PASS/5FAIL/6DEFERRED/3N/A/1UNDETERMINED/0PROFILE_N/A | 10PASS/5FAIL/6DEFERRED/3N/A/1UNDETERMINED/0PROFILE_N/A | 未达标/未闭环/未达标 / 未达标 | 未达标/未闭环/未达标 / 未达标 | 不变 ✔ |
| `idle-r4-a` | idle | 10PASS/5FAIL/6DEFERRED/3N/A/1UNDETERMINED/0PROFILE_N/A | 10PASS/5FAIL/6DEFERRED/3N/A/1UNDETERMINED/0PROFILE_N/A | 未达标/未闭环/未达标 / 未达标 | 未达标/未闭环/未达标 / 未达标 | 不变 ✔ |
| `idle-r4-b` | idle | 10PASS/5FAIL/6DEFERRED/3N/A/1UNDETERMINED/0PROFILE_N/A | 10PASS/5FAIL/6DEFERRED/3N/A/1UNDETERMINED/0PROFILE_N/A | 未达标/未闭环/未达标 / 未达标 | 未达标/未闭环/未达标 / 未达标 | 不变 ✔ |
| `active-r4` | active | 10PASS/7FAIL/5DEFERRED/3N/A/0UNDETERMINED/0PROFILE_N/A | 10PASS/5FAIL/5DEFERRED/3N/A/0UNDETERMINED/2PROFILE_N/A | 未达标/未闭环/未达标 / 未达标 | 未达标/未闭环/未达标 / 未达标 | 不变 ✔ |
| `active-feasibility` | active | —（无 rev1 产物） | 10PASS/5FAIL/5DEFERRED/3N/A/0UNDETERMINED/2PROFILE_N/A | — | 未达标/未闭环/未达标 / 未达标 | 仅可行性验证，不参与判定 |
| `active-feasibility2` | active | —（无 rev1 产物） | 10PASS/5FAIL/5DEFERRED/3N/A/0UNDETERMINED/2PROFILE_N/A | — | 未达标/未闭环/未达标 / 未达标 | 仅可行性验证，不参与判定 |

## 逐项状态迁移（只有这些项发生变化）

### `idle`（capture_profile=idle）

- **V3-3**: `FAIL` -> `PROFILE_N/A`（active-only，本次 profile=idle，剖面不适用；原值/阈值/N 原样留存）

### `idle-r2`（capture_profile=idle）

- 无状态迁移（rev1 与 rev2 逐项一致）

### `deployed-idle`（capture_profile=idle）

- 无状态迁移（rev1 与 rev2 逐项一致）

### `idle-r4-a`（capture_profile=idle）

- 无状态迁移（rev1 与 rev2 逐项一致）

### `idle-r4-b`（capture_profile=idle）

- 无状态迁移（rev1 与 rev2 逐项一致）

### `active-r4`（capture_profile=active）

- **V1-5**: `FAIL` -> `PROFILE_N/A`（idle-only，本次 profile=active，剖面不适用；原值/阈值/N 原样留存）
- **V1-5b**: `FAIL` -> `PROFILE_N/A`（idle-only，本次 profile=active，剖面不适用；原值/阈值/N 原样留存）

### `active-feasibility`（capture_profile=active）

- （rev1 无判定产物；本目录按 N5 补同尺子重判）

### `active-feasibility2`（capture_profile=active）

- （rev1 无判定产物；本目录按 N5 补同尺子重判）

## 纪律校验

1. `PROFILE_N/A` 只允许由「profile-bound 且剖面不匹配的 FAIL」迁入；它既不 PASS 也不 FAIL，且 `view_status()` 硬阻止所属视角判「正常」。
2. 非 profile-bound 的真实 FAIL（`V1-1..V1-4` / `V3-5`）以及所有`value` / `threshold` / `n` 必须与 rev1 逐字一致。
3. 六份正式判定表的三视角与 overall 必须与 rev1 完全一致；本次纠错**不改变任何 NO-GO 结论**。

脚本自检结果：**全部通过**

- 三视角 / overall 全部不变；
- 仅 3 项 FAIL -> PROFILE_N/A（active-r4 的 V1-5/V1-5b、修复前 idle 的 V3-3），均为 profile-bound 且剖面不匹配；
- 无阈值、断言、超时被放宽；无真实 FAIL 被降级。

## feasibility 目录的边界（round4 §5.2 N5）

`active-feasibility/` 与 `active-feasibility2/` 是 40 s 台架可行性验证（206 / 246 条 http rows，98 / 118 条 POST），本次按 N5 补了同尺子 rev2 重判产物，**但明确标注：仅可行性验证，不参与三视角验收判定，不与 `active-r4` 的 150 s 正式窗口拼接**。

## 仍须保持的结论

`DEFERRED` 未清零、`FAIL` 未清零、`UNDETERMINED` 未清零；三视角一律 ①未达标 / ②未闭环 / ③未达标，overall 一律「未达标」。本轮只修尺子，**维持「不得宣布任何视角正常」、维持 NO-GO**。
