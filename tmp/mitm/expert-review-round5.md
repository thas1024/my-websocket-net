# 第 5 轮独立只读复核结论（流量伪装加固验收循环）

> **本次复核为只读复核**：未修改、删除、重命名任何产品代码、测试、文档、判定器、证据日志、判定产物、脚本或账目；未运行 build、未跑 cargo test、未跑 e2e / camo gate、未部署、未改 git 状态（`git diff` / `git status` / `git log` / `git show` 均为只读查询）。
> **唯一写入文件为本文**：`tmp/mitm/expert-review-round5.md`。
> 复核日期：2026-11-07。复核员：`general-purpose-1`（第 5 轮独立只读复核员，未参与前面任何一轮实施）。唯一验收依据：`docs/CAMO-REMEDIATION-PLAN.md`（§5 批次顺序、§6 回归门、§7 度量、§8 顺序约束、§8.4 r08 / carrier_fault 既有 advisory）。
> 第 3 轮 `tmp/mitm/expert-review-round3.md`（228 行）裁定「**不通过（不得部署上线）**」及其 §6 A 类 8 条阻断项，第 4 轮 `tmp/mitm/expert-review-round4.md`（175 行）裁定「**不通过（维持 NO-GO，不得部署上线；仍不得宣布任何视角『正常』）**」并新增 §5.2 N1–N5、核心要求「**先修尺子再修流量**」——**两轮 NO-GO 在本报告写作时仍未被撤销，本报告不撤销、不代写「已闭环」**。
> 长期铁律复核口径：阈值只随基线收紧、绝不放宽断言/超时换绿；0 样本判 `UNDETERMINED`；不得拼接不同负载剖面的 PASS；三视角全部适用项 PASS 且 `DEFERRED` 清零前不得宣布任何视角「正常」；不得靠删测试/挑一次绿换绿；先修尺子再修流量；原始证据不可覆盖。

---

## 0. 总体裁定

**不通过（维持 NO-GO，不得部署上线；仍不得宣布任何视角「正常」）。**

一句话核心依据：本轮严格按 round4 §5.4 第 1 步「先修尺子（不改产品）」执行，N1（判定器 `PROFILE_N/A` + camo 门 profile 感知）、N2（工具 docstring）、N3（三处账目披露 `ACTIVE_GATE_EXIT=1`）、N4（不精确登记）、N5（feasibility 边界）**在尺子 / 台架 / 账目层面基本如实落地**，rev2 同尺子重判经独立逐项复核确认「六份正式判定表三视角与 overall 全部不变、仅 3 项 `FAIL → PROFILE_N/A`、`value/threshold/n` 零改动、非 profile-bound 真实 FAIL 一个未动」；**但这是「修尺子」不是「修流量」**——A-5（5 s `/api/peers` + 三端反例测试 + 真实浏览器 ≥120 s Idle 抓包）仍**完全未闭环**、A-1 概率性全绿、A-4 业务成功率 0（尺子修正后 active 门 `ACTIVE_GATE_EXIT` 由 1→0，但同窗口 driver 仍 47/47 全失败）、A-3 `N=3` 结构性疑虑未消；`DEFERRED` / `FAIL` / `UNDETERMINED` 均未清零，六份判定表三视角一律 **①未达标 / ②未闭环 / ③未达标**、overall 一律「未达标」。

按 `verdict.py:618-649`（`view_status`）、`:783-794`（overall 兜底）、`docs/CAMO-REMEDIATION-PLAN.md:6,129-140,161-168`，**维持「不得宣布任何视角正常」、维持「不得部署上线」**。上一轮 NO-GO 继续有效。本轮 git HEAD `6b588b4`（父 `7b6f2e9`）只改 `web/e2e/test-camo-regression.cjs` 的剖面标注，产品源码未动；线上三件仍是 `7b6f2e9` 导出树产物（验证性部署 `stamp=20261107-152215`），本轮未重新构建 / 未重新部署。

---

## 1. §6 A 类 8 条逐条结论（相对 round4 是否有实质变化）

本轮只改尺子 / 台架 / 账目，**无产品源码改动、无新抓包、无新 workspace 测试、未重新构建 / 部署**（`git status --short` 空；`git diff --stat HEAD^ HEAD` 与 `git diff --stat 7b6f2e9 HEAD` 均只 `web/e2e/test-camo-regression.cjs` +87/-21）。故 A 类状态相对 round4 **无实质变化**。

| 条 | round4 状态 | 本轮变化 / 证据 | 本轮结论 | 是否仍阻断 |
|---|---|---|---|---|
| **A-1** workspace 全量测试闭环并如实登记 | 部分闭环（概率性全绿） | 本轮无任何新 workspace 测试 / r08 单跑落盘。独立复核：`r08-repeat-after-active.log` 10 次独立单跑 **6 ok / 4 FAILED**（outlier `797.0302/843.8171/854.3157/938.5155 ms`）；`workspace-test-round4.log` **75 `Running` / 0 `FAILED` / 0 `panicked`**、`14 passed; 0 failed`、`zero_credit... ok`，但**无 `EXIT=0` 行、无 18m49s 总耗时**；`workspace-test-serial-lowload.log` `13 passed; 1 failed` / `SERIAL_TEST_EXIT=101` | **维持「部分闭环、不可转为通过」**。按铁律「不得靠挑一次绿换绿」与 §8.4，只能如实记为既有 flake，不得写成「稳定闭环」 | 是 |
| **A-2** §5 固定收尾（部署→≥90 s 真实二进制→三视角表→before/after 同口径重算→打开断言→交独立只读 review） | 已闭环（取证）；复核由 round4 承接 | 本轮 round5 复核承接「整改后复核」动作，但只修尺子、不涉及部署收尾；`_net/wsnet-release-20261107.md §10:248-251` 明写「第 5 轮整改后复核仍待发起」 | 维持「取证已落盘 + 本轮复核已发起」，按职责分离**不代写 A-2 验收关闭** | 否（须复核） |
| **A-3** `V1-5b` 临界值多轮复采 | 部分闭环（`N=3` 结构性） | 无新 idle 抓包；四轮 idle 仍各 `N=3` 条 TLS 连接，连接角色 / 方向标注、逐 gap 标注仍未做 | 维持「部分闭环」，单次临界偶然性已消除、`N=3` 结构性疑虑未消 | 是（须补正） |
| **A-4** active 剖面补足负载 | 部分闭环（业务成功率 0、非 P0′ 基线、原 gate exit=1） | 尺子修正后 active 门变 `ACTIVE_GATE_EXIT=0`，但 driver 仍全失败（见 §3 问 4）；无业务成功率 >0 的真实负载重采；`V3-1`/`V3-4` 仍 DEFERRED | 维持「部分闭环」。**gate 变绿 ≠ A-4 闭环** | 是 |
| **A-5** 三端 + web 层定时上行源清零证据 | **未闭环（仍阻断）** | `uplink-source-audit.md:12,15,68,106-115,125-126`：S6 `web/portal/main.js:1197` 5 s `fetch('/api/peers')` 是唯一不经 `LiabilityPhase` 的真实浏览器→Hub 定时上行；`expose_peers=false` 只改响应不改请求（:61）；真实浏览器 ≥120 s Idle 解密抓包、wasm 腿 / node supervisor / Hub supervisor 反例测试「磁盘文件上均不存在」（:68）。`loop-round3.md §10.8:554-558` / §10.9:634-635 自认「本轮不改 portal、不重新部署」。本轮无任何新证据落盘 | **仍完全未闭环**，核心阻断 | **是（核心）** |
| **A-6** `liability_force_phase` 证据力边界声明 | 已闭环（就字面要求） | 无变化，`_net/wsnet-release-20261107.md:205-206`、`docs/DESIGN.md:201` 仍在 | 维持「已闭环（文字层面）」；真实 driver + 真实分类器下三端一致进 Idle 仍未复现 | 否 |
| **A-7** Idle 可用性代价措辞 | 已闭环 | 无变化，`docs/DESIGN.md:201`、`loop-round3.md §10.5`、收据 §7(10) 同步 | 维持 | 否 |
| **A-8** 账目一致性补正 | 部分闭环 | 本轮新增 `loop-round3.md §10.9:609-620`、`round4-evidence-index.md §8.3:160-170`、`_net/wsnet-release-20261107.md §10:267-268` 补正登记；但另有若干须补正项（见 §6.2 M1–M5） | 维持「部分闭环」 | 否（须补正） |

**仍阻断部署**：A-5（完全未闭环，核心）、A-1（概率性全绿）、A-4（业务成功率 0）、A-3（`N=3`）；A-2 复核部分由本报告承接但不改变 NO-GO。

---

## 2. N1–N5 逐条结论

### N1 判定器（`tmp/mitm/verdict.py`，`VERDICT_VERSION = "r3-calibrated-20261107-rev2"`）

- **`PROFILE_N/A` 实现**：`PROFILE_NA = "PROFILE_N/A"`（`:77-81`）；`apply_profile_gate`（`:191-244`）按 `ACTIVE_ONLY={V3-1,V3-2,V3-3,V3-4}` / `IDLE_ONLY={V1-5,V1-5b}` / `RECONNECT_ONLY={V3-6}`（`:92-94`）判适用性；不匹配 + `FAIL` → `PROFILE_N/A`（`:224-235`，原值 / 阈值 / N 保留、note 留存原 FAIL 供复算）、不匹配 + `PASS` → `DEFERRED`（`:236-240`，rev1 行为逐字不变）、其余状态原样保留 + `[profile-gate]` 标注（`:241-243`）；`profile=="unspecified"` 门控全部 profile-bound 项（`:205,214-215,218`）。
- **「先判适用性再形成结论」是否属实？——结果属实、过程性声称不精确（须补正 M1）。** 文件头 rev2 说明（`:60-61`）称「`evaluate()` 只提取数值、不产生结论；故等价于『在计算指标之前先判适用性』」，但 `evaluate()` 内 `record()`（`:175-178`）已把 status 置为 `PASS/FAIL/UNDETERMINED`（如 `V1-5` 的 `ok` 在 `:477` 算出），`apply_profile_gate` 在 `main():781` 于 `evaluate()` **之后**运行，把已形成的 FAIL **改写**为 PNA。即实现是「先算出 FAIL 再改写」，比 round4 §2(e) 批评的「先算出 FAIL 再保持」结果更好（不再记实质不达标），但**未严格做到「计算指标之前先判适用性」**，且「evaluate 不产生结论」与代码不符。属**过程性披露不精确**，非方向性假绿（最终 status 与守卫均正确）。
- **`view_status()` / overall 双重硬守卫是否真的阻止换绿？属实。** `view_status`（`:618-649`）把 PNA 排除出 FAIL/UNDETERMINED/DEFERRED 计数（`:622-623`），但 `:641-642` 硬守卫「视角存在 PNA → 至少『未闭环』」；`main()`（`:791-794`）另设兜底「`overall=="正常"` 且存在 PNA → 改『未闭环』」。`ruler-selftest.log` S1（all-PASS + PNA → 未闭环）、S2（real-FAIL + PNA → 未达标）、S3（no-PNA all-PASS → 正常）佐证（**自测均不参与验收判定**）。
- **非 profile-bound 真实 FAIL 一个未动**：`V1-1..V1-4` / `V3-5` 不在门控集合（`req is None` → `continue`，`:218`）；独立 python 逐项比对六表，全部 `FAIL → FAIL`（§3 问 3 / §4）。
- **阈值 / 断言 / 超时是否放宽、真实 FAIL 是否降级？没有。** 常量（CH `1790–2125` / `18–19`、`IDLE_MIN_MS=10000`、`IDLE_BASELINE_RATIO_MIN=0.50`、`V3-2 ≤0.60`、`V3-3 ≥20`、`V3-4` 三门槛、`V3-5 ≥2`、`V3-6 ≥0.40/N≥5`）与 round3/round4 引用一致；`record()` / `evaluate()` 逻辑未改；六表 `value/threshold/n` 改动总数 **0**。
- **结论**：N1 判定器**基本闭环**（结果正确、双重守卫真实、真实 FAIL 未动、无放宽），但「先判适用性再形成结论」的过程性声称与代码不符，须按 M1 补正措辞。

### N1 camo 门（`web/e2e/test-camo-regression.cjs`）

- **git 逐字比对**：`git diff 7b6f2e9 HEAD -- web/e2e/test-camo-regression.cjs` 仅此一文件（+87/-21），当前 729 行 / 旧版 663 行。默认 idle 分支 `check('4. idle-window max_idle ≥ 10 s', gaps.length>0 && maxIdleMs>=10_000, ...)` 与 `check('4b. ...', gaps.length>=3 && clusterFraction<0.5 && maxIdleMs>=30_000, ...)` 的**参数逐字不变**（diff 仅缩进包裹进 `if (IS_IDLE_PROFILE)`）；`10 s` / `30 s` / `cluster<0.5` / `gaps≥3` / 全部超时一行未改；`process.exit(failures > 0 ? 1 : 0)` 不变。
- 新增 `CAMO_PROFILE`（默认 `idle`）/ `--capture-profile`，非法 profile 拒收 exit 2（`gate-profile-arg-check.log`：`unknown capture profile: bogus (expected idle|active|reconnect)`）；新增 `profileSkip()` 只 `profileSkips+=1` + 打印 `N/A ... [profile-inapplicable]`，**不调用 `pass()`、不增 pass 计数、不减 `failures`**；末尾 provenance 行 `capture_profile=... profile_skips=... failures=...`。
- **4/4b 在 active 标 `profile-inapplicable` 是「放宽断言」还是「剖面适用性纠错」？——是纠错，不是放宽。** 4/4b 自陈为 "idle-window" 节拍判据，密集 active 负载下相邻请求间隔物理不可能 ≥10 s / ≥30 s（`active-ruler-check-gate.log:3089-3090 max_gap=1.25s`），原 FAIL 是系统性假红；idle 分支阈值逐字不变、四轮 idle 同门仍全绿（`gate-idle-ruler-check.log:283-284 ok 4 / ok 4b max_gap=37.98s`）。**但须明确**：`profileSkip` 把 4/4b 从 `failures` 计数移出，使 active 门 `ACTIVE_GATE_EXIT` 由 `1`→`0`（`:3097 profile_skips=2 failures=0`）；该 exit 0 只代表「本剖面适用断言通过」，**不等于 active 剖面验收通过、不等于 A-4 闭环、不等于三视角正常**（camo 门与 verdict.py 是两套独立守卫）。
- **`profile_skips` 是否可能被误当作 pass？** 代码层不会（不调 `pass()`、provenance 行明写 `profile_skips`、注释「NEVER counted as a pass」、verdict.py 侧 PNA 硬阻止视角正常）；但 gate 日志 `failures=0` 单独看易被误读为「门全绿」，账目已在 `round4-evidence-index.md §8.4:183-188` 主动澄清，属**须保持披露**而非缺陷。
- **断言 13 文本已修正**：`this ${CAMO_PROFILE} window is ${CAMO_SECS}s`（原 `this idle window`），active 门实测 `:3091 this active window is 95s`；并把「90–120 s」改「90–150 s」「any profile」，表述更准确。
- **结论**：N1 camo 门**闭环**（默认 idle 逐字不变、纠错非放宽、断言 13 修正）。

### N2（`active-capture.py` / `active-driver.py` docstring / 注释更正）

- `active-capture.py:10-20` 已更正：承认 rev1 是 `FAIL kept as-is` 而非「降级 DEFERRED」、rev2 为 `PROFILE_N/A`、披露 `ACTIVE_GATE_EXIT=1`、10 s/30 s 线在 idle 不变；`active-driver.py:10-24` 已更正：`none of those bodies reached the tunnel`、`76/76 REP=1`、业务成功率 0、下行最大 859 B、**非 P0′ 基线**、`V3-1/V3-4` 不得据此判 PASS、163 个去重长度来自产品 padding + carrier 封装而非 driver body；`:44-55`（`find_socks_port`）与 `:168-175`（尺寸计算注释）同步更正并注明「Kept for reproducibility only; do not cite it as evidence」。
- 「原始证据不可覆盖」守卫（`active-capture.py:30-32,42-48`）：同名 `OUT` / `GATE_LOG` / `DRIVER_LOG` 已存在则拒跑（除非 `ACTIVE_ALLOW_OVERWRITE=1`）；`--capture-profile=active` 传参（`:66-68`）；默认 TAG 改 `active-ruler-check`（`:32`）；`EXE` 指向 7b6f2e9 导出树 release 件（`:34`）。
- **结论**：N2 **闭环**。

### N3（三处账目披露 `ACTIVE_GATE_EXIT=1`）

- `loop-round3.md §10.9:603-607`、`round4-evidence-index.md §8.3:156-159`、`_net/wsnet-release-20261107.md §10:257-262` **三处齐备**：均记 `active-r4-orchestrator.log:1 ACTIVE_GATE_EXIT=1 ACTIVE_DRIVER_EXIT=0 elapsed=151.9s`、`active-r4-gate.log:4777-4778 FAIL 4/4b max_gap=1.25s`，并写明「该窗口不是『门全绿』、不是产品回归也不是放宽、历史日志保留不改」。
- **结论**：N3 **闭环**。

### N4（不精确登记）

- 三处账目登记了 **3 类**：(1) 索引 §1「四轮 4/4b 全部通过」不精确——`idle-r2-gate.log:19` 仅 `ok 4`，4b 自 `deployed-idle-gate.log:296` 起才有，准确说法是 `deployed-idle` / `idle-r4-a` / `idle-r4-b` 三轮 4/4b 全绿、`idle-r2` 仅断言 4；(2) 必读清单第 9 项不精确——`active-feasibility{,2}/` 目录内只有 `active-driver.jsonl / clienthello.jsonl / http.log / wire.log`，**无 verdict 判定产物、无目录内 gate.log**（顶层为 `active-feasibility*-gate.log`）；(3) 「exit 0 / 18m49s」不能从 `workspace-test-round4.log` 独立核验——独立复核确认该日志 75 `Running` / 0 `FAILED` / 0 `panicked`、**无 `EXIT=0` 行、无 18m49s**（仅 `:36 Finished ... in 4m 15s` 为编译耗时），按「存疑须澄清」标注、不改写 §1–§8 / §10.8 历史陈述、不作有利/不利推定。
- **数量差异（M2）**：任务称「四项不精确」，三处账目落盘为 **3 类**；round4 §5.2 N4 原文亦为 3 个主项（第 3 项含 §3 / §10.8 两处来源）。**第四项具体所指无法从落盘证据唯一判定，按「存疑须澄清」处理**，不臆断、不作有利或不利推定。登记已覆盖 round4 §5.2 N4 的全部实质内容。
- **结论**：N4 **实质闭环（3 类登记到位）**，数量表述存疑须澄清。

### N5（feasibility 边界是否清晰）

- `rev2/comparison.md §汇总:17-18` / `§67-69`、`recompute.py:22-23,43-44,192-195`、`loop-round3.md §10.9:622-624`、`round4-evidence-index.md §8.3:171-173` 均明确「仅台架可行性验证、不参与三视角验收判定、不与 `active-r4` 150 s 正式窗口拼接」；两份 rev2 产物 counts `10P/5F/5D/3NA/0U/2PNA`、overall 未达标、未计入六表、原始目录内容未改。feasibility 目录内**确实只有** `active-driver.jsonl / clienthello.jsonl / http.log / wire.log`（无 verdict 产物、无目录内 gate.log，与必读清单第 8 项一致）。
- **但（M3）**：`rev2/active-feasibility{,2}.{json,md,log}` **产物内部无任何「不参与判定」显式标注**，`.md` 标题仍为「# 三视角验收判定：active-feasibility」；命中的「不参与」只是渲染模板「PROFILE_N/A 不参与 FAIL 计数」，「仅」只是指标备注（V1-6 / §3.2 N=10）。若脱离 `comparison.md` 单独打开产物，边界不够清晰。
- **结论**：对照表层闭环、产物内标注缺失 → **须补正（非阻断：overall 仍「未达标」、未计六表、未拼接、不造成假绿）**。

---

## 3. 六问式复核

### 问 1｜N1 判定器：`PROFILE_N/A` 是否真「先判适用性再形成结论」？硬守卫是否真阻止换绿？真实 FAIL / 阈值是否未动？
**结果正确、守卫真实、真实 FAIL 未动、零放宽；但「先判适用性再形成结论」是「先算 FAIL 再改写 PNA」的结果等价，`evaluate()` 已产生 status，过程性声称与代码不符（M1）。** 详见 §2 N1 判定器。独立 python 比对：六表 `value/threshold/n` 改动 **0**、`V1-1..V1-4`/`V3-5` 全部 `FAIL→FAIL`、状态迁移恰好 3 项、三视角 / overall 全部一致。

### 问 2｜N1 camo 门：默认 idle 是否逐字不变？4/4b 标 `profile-inapplicable` 是放宽还是纠错？`profile_skips` 会否被当 pass？断言 13 是否修正？git show 对比结果？
默认 idle `check()` 参数逐字不变（10 s / 30 s / cluster / gaps / 超时一行未改）；4/4b 标 N/A 是**剖面适用性纠错**（非放宽）；`profile_skips` 代码层不会被当 pass，但 `failures=0` 须配合披露防误读；断言 13 已改 `this active window is 95s`；`git diff 7b6f2e9 HEAD` 只改此一文件、`git status` 空。详见 §2 N1 camo 门。

### 问 3｜rev2 重判：`comparison.md`「六表三视角 / overall 全不变、仅 3 项 FAIL→PNA」是否属实？feasibility 标注是否正确？原始产物是否未改？
**属实。** 独立 python 逐表逐项比对（不采信索引）：六份正式判定表三视角 / overall **全部一致**；状态迁移恰好 **3 项** `FAIL → PROFILE_N/A`——`idle` 的 `V3-3`、`active-r4` 的 `V1-5`/`V1-5b`，均为 profile-bound 且剖面不匹配；`value/threshold/n` 改动 **0**。`recompute.py`（`:35-45,70-137,139-210`）只写 `rev2/`、逐一校验版本 / profile / value/threshold/n / 状态迁移 / 三视角 / overall，`recompute.log:76 RECOMPUTE_OK`。**原始六表** `verdict_version` 仍为 `r3-calibrated-20261107`、无 PNA、counts 与 round4 §3 完全一致 → **未被 rev2 覆盖**；`idle` 用 `verdict-r3-gated-current.json` 与 SAMPLES 一致。feasibility 两份无原始产物、在汇总表标「仅可行性验证，不参与判定」，产物内标注缺失见 M3。
**须如实登记（M5）**：修复前 `idle` 的 `V3-3 FAIL 14 (N=20)` 是 before 样本里唯一 N≥20、原被判实质 FAIL 的 V3-3 数值，rev2 按「active-only 在 idle 剖面不适用」改 PNA；这是纠错的一致结果，但也使 before/after 对照失去一个可比 V3-3 数值，须明写「非尺寸分布改善、非流量退化」，不改变 NO-GO。

### 问 4｜尺子自测：idle 95 s 与 active 95 s 两次真实二进制门是否可信？`ACTIVE_GATE_EXIT=1→0` 是否只是尺子修正？能否据此说 A-4 闭环？
- **idle 95 s 门可信**：`gate-idle-ruler-check.log:283-289` 4/4b **真实 PASS**（`max_gap=37.98s`、`cluster_frac=0.000`）、`profile_skips=0 failures=0`、13 DEFER、5/6 skip、15 `query=101 forged=404`，默认剖面行为逐字不变。
- **active 95 s 门可信但须正确解读**：`active-ruler-check-gate.log:3089-3097` 4/4b 为 `N/A [profile-inapplicable: capture_profile=active] max_gap=1.25s`、`profile_skips=2 failures=0`、13 文本 `this active window is 95s`；`active-ruler-check-orchestrator.log:1 ACTIVE_GATE_EXIT=0 ACTIVE_DRIVER_EXIT=0 elapsed=97.0s`。
- **关键结论**：driver `active-ruler-check/active-driver.jsonl` **47/47 全 `ERR RuntimeError: SOCKS connect refused`**（driver.log:7 `done: 47 requests`），`active-r4/active-driver.jsonl` **76/76 全失败**，业务成功率 **0**。`ACTIVE_GATE_EXIT=1→0` **纯粹是尺子修正**（4/4b 从 `failures` 计数移出），不是产品流量改善；窗口仍是 P0-1 出口节点离线下的失败重试、非 P0′「持续活跃浏览」基线、`V3-1`/`V3-4` 仍 DEFERRED。**不能据此说 A-4 闭环。** 自测 verdict（`rev2-smoke/active-ruler-check-verdict.md`）三视角仍 ①未达标 / ②未闭环 / ③未达标、overall 未达标、`V1-5/V1-5b = PROFILE_N/A`、`V3-3 PASS 133`、`V3-5 FAIL 1`。全部尺子自测**不参与验收判定**（`round4-evidence-index.md §8.4:175-188` 明示）。

### 问 5｜N2/N3/N4/N5 是否逐条闭环？
N2 **闭环**（三处 docstring / 注释如实更正 + 守卫 + 传参 + TAG）；N3 **闭环**（三处账目齐备披露 `ACTIVE_GATE_EXIT=1`）；N4 **实质闭环**但「四项」数量存疑须澄清（M2）；N5 对照表层闭环、产物内标注缺失须补正（M3）。详见 §2。

### 问 6｜A-1..A-8 是否有实质变化？六表账目有无新的不实披露？
**无实质变化**（本轮只修尺子 / 台架 / 账目）：A-5 仍完全未闭环、A-1 概率性全绿、A-4 业务成功率 0、A-3 `N=3`。六表账目核对见 §4。主要数字（3 项迁移、六表 counts、三视角 / overall、`value/threshold/n`、driver 47/47 全失败、`ACTIVE_GATE_EXIT=1`、95 s 门 37.98s / 1.25s、非 profile-bound FAIL 保留）与落盘证据一致，**无方向性假绿**；新发现 4 类须补正见 §6.2 M1/M3/M4/M5（M2 为数量存疑）。

---

## 4. 判定表账目核对表（六份正式判定表 + rev2 同尺子重判）

数据来源：各目录 `verdict-r3-gated.json`（`idle` 取 `verdict-r3-gated-current.json`）+ `rev2/*.json`，只读 python 逐项提取；counts 记法 `P/F/D/NA/U/PNA`。

| 样本 | 判定文件 | verdict_version（orig → rev2） | profile | counts（orig → rev2） | 三视角（六表一致） | overall | 关键指标（orig → rev2） |
|---|---|---|---|---|---|---|---|
| `idle`（修复前） | `verdict-r3-gated-current.json` | `r3-calibrated-20261107` → `…-rev2` | idle | 9/7/6/3/0/0 → **9/6/6/3/0/1** | ①未达标 ②未闭环 ③未达标 | 未达标 | `V1-5` PASS 20004；`V1-5b` **FAIL 0.337×**；`V3-2` DEFERRED 0.379 [PG]；**`V3-3` FAIL 14(N=20) → PROFILE_N/A**；`V3-5` FAIL 1 |
| `idle-r2` | `verdict-r3-gated.json` | `…-rev2` | idle | 10/5/6/3/1/0 → **不变** | 同上 | 未达标 | `V1-5` 31002；`V1-5b` **PASS 0.523×**；`V3-2` DEFERRED 0.24 [PG]；`V3-3` UNDETERMINED 15(N=16)；`V3-5` FAIL 1 |
| `deployed-idle` | `verdict-r3-gated.json` | `…-rev2` | idle | 10/5/6/3/1/0 → 不变 | 同上 | 未达标 | `V1-5` 30731；`V1-5b` 0.518×；`V3-3` UNDET 14(N=16) |
| `idle-r4-a` | `verdict-r3-gated.json` | `…-rev2` | idle | 10/5/6/3/1/0 → 不变 | 同上 | 未达标 | `V1-5` 33002；`V1-5b` 0.556×；`V3-3` UNDET 15(N=16) |
| `idle-r4-b` | `verdict-r3-gated.json` | `…-rev2` | idle | 10/5/6/3/1/0 → 不变 | 同上 | 未达标 | `V1-5` 35003；`V1-5b` 0.590×；`V3-3` UNDET 13(N=15) |
| `active-r4` | `verdict-r3-gated.json` | `…-rev2` | active | 10/7/5/3/0/0 → **10/5/5/3/0/2** | 同上 | 未达标 | **`V1-5`/`V1-5b` FAIL 1248 / 0.021× → PROFILE_N/A**；`V3-2` PASS 0.051(N=376)；`V3-3` PASS 163(N=367)；`V3-1` DEFERRED 7.203；`V3-4` DEFERRED 0(N=744)；`V3-5` FAIL 1 |

（注：`active-feasibility` / `active-feasibility2` **无** `verdict-r3-gated.*` 原始判定产物；rev2 两份 counts `10/5/5/3/0/2`、overall 未达标、PNA 项为 `V1-5`/`V1-5b`，标「仅可行性验证、不参与判定」，**不列入六份判定表**。）

**不实披露核对**：`rev2/comparison.md` 汇总表与「纪律校验 / 脚本自检」所列 counts、三视角、overall、3 项迁移与落盘 json 逐项吻合；`loop-round3.md §10.9:592-594`、`round4-evidence-index.md §8.2`、`_net/wsnet-release-20261107.md §10:272-277` 对 counts 变化（`active-r4 10P/7F→10P/5F/2PNA`、`idle 9P/7F→9P/6F/1PNA`）的记载与落盘一致。**未发现新的方向性假绿**；须补正项见 §6.2。

---

## 5. 仍须保持 FAIL / DEFERRED / UNDETERMINED 的项（确认没有被偷偷翻绿）

逐表核对六份原始 json + 八份 rev2 json：下列项状态一致保持，无一项从 FAIL / DEFERRED / UNDETERMINED 被改成 PASS（唯一合法例外仍是 `active-r4` 在**匹配剖面**下对 `V3-2`/`V3-3` 的 PASS，round4 已确认合法且不外推）。

- **FAIL（四轮 idle 口径 5 项，六表全部保持）**：`V1-1`(231 B)、`V1-2`(`[10,10,10]`)、`V1-3`(GREASE 0/3)、`V1-4`(PQ 0/3) —— 属 §6 断言 6 / R4，**须重写断言而非改阈值**；`V3-5`(每连接最大在途 1) —— 后续批次。`active-r4` 原额外 2 个「剖面不适用假红」`V1-5`/`V1-5b` 已按 rev2 改 `PROFILE_N/A`（**既非 PASS 也非 FAIL**，硬阻止视角「正常」，不是删除、不是翻绿）。
- **DEFERRED**：`V2-8`（第二会话 + gate key 共享声明）、`V2-9`（生产 h2 头形，subject「② 正常」硬绑定此 PASS，本地 h1.1 台架不可判定，**不得提前判 PASS**）、`V3-1`（熵阈值待 P0′，`active-r4` 7.203 bit 仍 DEFERRED，不得与 §3.2 的 N=10 基线 2.65 bit 直接比较）、`V3-2`（idle 剖面被 [PG] 降级 DEFERRED；active PASS 0.051 不得外推、不得与 idle 0.24 拼接）、`V3-4`（下行最大 859 B，无大下载场景）、`V3-6`（需 ≥5 次真实重连 / ≥250 s 窗口且不得人为制造断连，8 份 gate.log 均显式 DEFER）。
- **UNDETERMINED**：四轮 idle 的 `V3-3`（N=16/16/16/15 <20）保持；active 剖面 PASS 163 是新窗口判定，**不消除 idle 窗口的 UNDETERMINED**。
- **PROFILE_N/A（新状态，3 项）**：不参与 FAIL 计数、硬阻止所属视角「正常」、`value/threshold/n` 原样留存，**不构成换绿通道**。
- **总体**：`DEFERRED` / `FAIL` / `UNDETERMINED` 均未清零；六表三视角一律 ①未达标 / ②未闭环 / ③未达标、overall 一律「未达标」。**维持「不得宣布任何视角正常」**（`verdict.py:618-649`、`:783-794`；`loop-round3.md §10.9:636`）。

---

## 6. 新阻断项 / 须补正项 + 下一循环建议顺序

### 6.1 仍阻断部署的核心（承接 round3 §6 / round4 §5.1，本轮无变化）
- **A-5 完全未闭环（核心）**：5 s `fetch('/api/peers')` 未处置、wasm 腿 / node supervisor / Hub supervisor 反例测试与真实浏览器 ≥120 s Idle 解密抓包全缺（`uplink-source-audit.md:68,106-115`）；本轮未动 portal、未重新部署、无新证据。
- **A-1 概率性全绿**：10 次单跑 6 ok / 4 FAILED、outlier 797–938.5 ms；`workspace-test-round4.log` 75 `Running` / 0 `FAILED` / 0 `panicked` 但无 `EXIT=0`、无 18m49s；不得写成「稳定闭环」。
- **A-4 业务成功率 0**：`active-r4` 76/76、`active-ruler-check` 47/47 全 `SOCKS connect refused`；非 P0′ 基线；gate exit 0 只是尺子修正。
- **A-3 `N=3` 结构性**：连接角色 / 方向标注未做。
- 另：`P0-1 online=[]` 未变；`V1-1..V1-4`/`V3-5` FAIL；`V2-8/V2-9/V3-1/V3-4/V3-6` DEFERRED；R4 / `R4-p` 待用户裁决、断言 5 待 P0′、门 6 待 R4（重写断言）、`V3-6` ≥250 s 长窗口、`V2-9` 生产 h2 头形。

### 6.2 本轮新增须补正项（均非产品代码、非阻断、属尺子 / 账目 / 证据一致性）
- **M1（N1 判定器过程性声称）**：`verdict.py:60-61` 称「`evaluate()` 只提取数值、不产生结论、等价于计算指标之前先判适用性」，与 `evaluate()` 内 `record()` 已生成 PASS/FAIL/UNDETERMINED、`apply_profile_gate` 在 `main():781` 之后运行的实现不符。建议改写为「先按原逻辑形成初判，再由 `apply_profile_gate` 在结论用于 `view_status`/overall **之前**改写不适用项」——结果正确，措辞须补正。
- **M2（N4 数量）**：任务称「四项不精确」，三处账目落盘为 3 类；round4 §5.2 N4 原文亦为 3 个主项。第四项所指无法从落盘证据判定，**按「存疑须澄清」登记，不臆断**。
- **M3（N5 产物内标注）**：`rev2/active-feasibility{,2}.{json,md,log}` 产物内无「仅可行性验证、不参与判定」显式标注、`.md` 标题仍为「三视角验收判定」；建议在产物抬头 / 元数据补一行边界声明，避免脱离 `comparison.md` 被误读为正式判定表。
- **M4（`GATE_IDLE_RULER_EXIT` 可核验性）**：`loop-round3.md §10.9:584` 与 `round4-evidence-index.md §8.4:179` 引用 `GATE_IDLE_RULER_EXIT=0`，但该标签在 `gate-idle-ruler-check.log` 及 `out-loop-r3` 任一 `.log` 中**不存在**（全仓 Grep 仅命中 `round4-evidence-index.md`）；日志里可独立核验的是末尾 `capture_profile=idle window=95s profile_skips=0 failures=0`。按「存疑须澄清」标注或改用可核验表述（`failures=0` + `process.exit(failures>0?1:0)` 可推出 exit 0，非编造）。
- **M5（修复前 `idle` 的 `V3-3` PNA 化须显式记账）**：`FAIL 14 (N=20) → PROFILE_N/A` 是 3 项迁移之一，也是 before 样本里唯一 N≥20 的 V3-3 数值；改 PNA 后 before/after 对照失去该实质结论，建议账目明写「此为剖面适用性纠错，非尺寸分布改善、非流量退化」，不改变 NO-GO。

### 6.3 须保持的披露（非缺陷，防止误读）
`ACTIVE_GATE_EXIT=1→0` 只是尺子修正、不是 A-4 闭环（三处账目已主动澄清，`round4-evidence-index.md §8.4:183-188` 最完整：driver 47/47 全失败、`V3-3 PASS 133` 仍是失败重试窗口 padding + carrier 长度去重数、非 P0′ 基线、不参与任何三视角验收判定、不替换 `active-r4` 证据）；camo 门 `profile_skips` / `failures=0` 不等于「门全绿 / 三视角正常」；`PROFILE_N/A` 既非 PASS 也非 FAIL。

### 6.4 下一循环建议顺序（按 §5 / §6 / §8 顺序约束）
1. **先完成本轮须补正项 M1–M5**（纯尺子 / 账目措辞，属收紧 / 纠错，**禁止放宽阈值 / 断言 / 超时、禁止把真实 FAIL 降级**），并交基线裁定官确认「修尺子」这一步可告一段落；本步不涉及产品流量。
2. **补 A-5（真正阻断项）**：处置 `web/portal/main.js:1197` 5 s 轮询（改产品 + 同批升级 + 重新导出 / 部署，或给出「测量期间不打开 portal UI」的运维硬证据）；补 wasm 腿 / node supervisor / Hub supervisor 的 Idle 零上行反例测试；补一条真实浏览器打开 `/portal/` 的 ≥120 s Idle 解密 C>S 抓包。
3. **补 A-1 稳定性证据**：对 `r08_tcp_saturation...` 做足量独立单跑并如实登记 flake 率；不得用「一次全量全绿」宣称闭环；保持 `CONTROL_DEADLINE=100ms` 与 §8.4 台账。
4. **补 A-4 真实负载**：在业务成功率 >0 的 active 剖面（需 P0-1 出口节点在线或等价可用出口）重采，作为 P0′「持续活跃浏览」基线；`V3-1`/`V3-4` 仍按各自门槛判，不借本轮失败重试窗口外推。
5. **补 A-3 连接维度**：增加连接角色 / 方向标注与逐 gap 标注，或把「camo 门结构性 N=3」作为该判据的已知证据力边界正式记账并交基线裁定官裁决。
6. 之后才按 §5 顺序推进 R3（尺寸 / 下行，需 P0′）、R4（ClientHello 画像，需重写断言）、`V3-6` 长窗口、`V2-9` 生产 h2 头形；每一步仍走「部署 → 同一台架 ≥90 s 真实二进制 → 出三视角表与 before/after 同口径重算 → 打开对应断言 → 提交 → 交独立只读 review」固定收尾。**本轮未重新构建 / 部署，线上三件仍是 `7b6f2e9` 导出树产物（`stamp=20261107-152215`）；若后续从新 HEAD 重建发布件，须按 `git archive HEAD` 重新导出并重取 md5（`crates/wsnet-hub/build.rs` 会注入新 `BUILD_LAST_MODIFIED`）。**

---

## 7. 复核边界声明

- 本次复核**严格只读**：未修改、删除、重命名任何产品代码、测试、文档、判定器、证据日志、判定产物、脚本或账目；未运行 build、未跑 `cargo test`、未跑 e2e / camo gate、未部署、未改 git 状态（`git diff` / `git status` / `git log` / `git show` 均为只读查询）。**唯一写入文件为本文** `tmp/mitm/expert-review-round5.md`；`tmp/` 与 `_net/` 均被 `.gitignore` 忽略，未纳入提交。
- 所有结论均基于磁盘上已落盘的文件内容；数字经只读 python 直接读取 `.json` / JSONL（`active-driver.jsonl`）/ 文本日志（`gate`/`orchestrator`/`driver`/`workspace-test`/`r08` 日志）统计复核，**未采信证据索引或循环账的结论**。
- 对无法从落盘证据判定的情形——N4「第四项」具体所指、`GATE_IDLE_RULER_EXIT=0` 标签来源、账目「exit 0 / 18m49s」与日志是否同一批次运行、生产浏览器是否打开 portal UI、47 / 76 次失败 CONNECT 的内部状态机细节——均按「**存疑须澄清**」处理，未作有利或不利推定。
- 本报告**只判定、不整改**：不修改任何文件（除本文）、不代实施方写「已闭环」、**不撤销 round3 / round4 的 NO-GO 裁定**。三视角全部适用项仍未 PASS 且 `DEFERRED` / `FAIL` / `UNDETERMINED` 未清零，**维持「不得宣布任何视角正常」、维持「不得部署上线」**；补齐 §6.1 / §6.2 全部条目后应重新提交独立只读复核。
