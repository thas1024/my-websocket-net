# 第 3 轮复核整改后补证索引（round 4，2026-11-07 下午）

> 性质：实施方账目索引，**不是复核结论**。唯一验收依据仍是 `docs/CAMO-REMEDIATION-PLAN.md`；
> 上一轮独立只读复核 `tmp/mitm/expert-review-round3.md` 的 **NO-GO 裁定在本文件写作时仍然成立**，
> 三视角不得宣布任何视角「正常」，`DEFERRED` 未清零。
> 本轮未修改任何 tracked 源码、测试、判定器阈值、断言或超时；HEAD 仍为 `7b6f2e9`，工作树干净，
> 生产仍为上一轮验证性部署（`stamp=20261107-152215`）。新增文件全部位于被 gitignore 的 `tmp/` 证据树。

---

## 0. 源码身份与二进制同源

- HEAD `7b6f2e9`（`feat(camo): R1-d enter tickets and R2 dual-clock idle phase`），父提交 `0c65fe1`。
- 源码包 `tmp/wsnet-7b6f2e9.tgz`：4,878,382 B / md5 `7523fd91dc6fadafc2ef175425b0e497`，由 `git archive --format=tar.gz HEAD` 产出，无 `.git`。
- 本轮所有抓包都用 `HUB_EXE=tmp/export-7b6f2e9/release/wsnet-0.2.0-x86_64-pc-windows-gnu.exe`
  （md5 `eb27b8bd6354cfa0b8a8da89aa605e06`），即与线上 Hub 同源的导出树 release 件。
- 交叉印证：每轮 gate 断言 9 的 `last-modified: Sat, 07 Nov 2026 06:57:58 GMT` 与从该 exe 二进制提取的
  `WSNET_BUILD_HTTP_DATE` 一致（见 `_net/wsnet-release-20261107.md`）。

## 1. 对应复核 §6 A-3：`V1-5b` 临界值多轮复采

新增两轮**独立** ≥120 s idle 剖面（同一把尺子 `verdict.py r3-calibrated-20261107`、
`--capture-profile idle`、同一 release 件、证据目录独立、原始日志未覆盖）：

| 轮次 | 目录 | gate | requests | max_gap | V1-5 (ms) | V1-5b | idles |
|---|---|---|---|---|---|---|---|
| 修复前 | `idle/` | 全绿 | 25 | 20.007 s | 20004 | **FAIL 0.337×** | [33002, 20004, 20] |
| 修复后 | `idle-r2/` | 全绿 | 21 | 54.052 s | 31002 | PASS 0.523× | [54049, 31002, 5] |
| 部署后 | `deployed-idle/` | 全绿 | 21 | 46.09 s | 30731 | PASS 0.518× | [46085, 30731, 17] |
| 本轮 A | `idle-r4-a/` | 全绿 | 21 | 51.50 s | 33002 | PASS 0.556× | [51499, 33002, 6] |
| 本轮 B | `idle-r4-b/` | 全绿 | 20 | 49.98 s | 35003 | PASS 0.590× | [49977, 35003, 6] |

- 修复后 4 轮独立窗口的 `V1-5b` = `0.523 / 0.518 / 0.556 / 0.590×`，**全部 ≥ 0.50**，最小余量 0.018（3.6%），
  且无一轮跌回修复前的 `0.337×`。4 轮 `V1-5` 均 ≥ 30 s，断言 4（10 s 线未动）与 4b（30 s 收紧线）全部通过，
  `cluster_frac=0.000`。
- 累计连接级静默样本 12 条（4 轮 × N=3），跨轮合并中位数约 32 s（≈0.54×）；
  **合并统计仅为稳定性观察，不替代单窗口判定，也不与 active 剖面拼接**。
- 边界：每轮仍是 N=3 条 TLS 连接（camo 门结构性），轮次样本已由 1 增至 4，但**连接角色/方向未增加**，
  复核若要求逐 gap 标注连接角色仍需另做。判定表：`idle-r4-{a,b}/verdict-r3-gated.{json,md}`。

## 2. 对应复核 §6 A-4：active 剖面补足负载

- 台架：`tmp/mitm/out-loop-r3/active-capture.py` + `active-driver.py`（**仅 ignored 证据工具，未改 tracked 源码**），
  启动未修改的 `web/e2e/test-camo-regression.cjs`（`CAMO_SECS=150`、`CAMO_EXPORT_DIR=active-r4`），
  并发从外部经该门自己的 SOCKS5 监听注入负载；证据由未修改的 `web/e2e/lib/camo-export.cjs` 从真实 TLS 流导出。
- 两次台架可行性验证：`active-feasibility/`（40 s）与 `active-feasibility2/`（40 s），日志与产物均保留。
- 正式窗口 `active-r4/`：150 s、372 条解密请求、367 条 `POST /api/events`、163 个去重 `content-length`。
- **判定（`--capture-profile active`）**：`V3-3` 由 `UNDETERMINED` → **PASS 163（N=367）**，
  `V3-2 PASS 0.051`，`V3-1` 熵 7.203 bit 仍 **DEFERRED**（阈值待 P0′ 重定，不得与 §3.2 的 N=10 基线直接比较），
  `V3-4` 仍 **DEFERRED**（下行最大记录 859 B，无大下载场景）。总体仍「未达标」，三视角 ①未达标/②未闭环/③未达标。
- **必须披露的负载局限**：`[router] final = "server"` 下 Hub 是出口，本地台架无可用出口节点（与 P0-1 一致），
  76 次 SOCKS CONNECT 全部被回 `REP=1 GeneralFailure`，**业务请求成功率为 0**；
  这些连接尝试经真实事件分类器把隧道保持在 `LiabilityPhase::Active`，从而产生真实的 `/api/events` carrier 上行。
  `active-r4/active-driver.jsonl` 与 `active-r4-driver.log` 逐条记录了全部失败，无伪造、无回放、无人工构造 `http.log`。
  因此该窗口**不是 P0′「持续活跃浏览」基线**，`V3-1`/`V3-4` 不得据此判 PASS。
- **剖面不适用说明**：gate 断言 4 / 4b 在密集负载下报 `FAIL max_gap=1.25s`，这是 idle-only 节拍断言在 active 剖面的
  预期不适用，**不是产品回归**；判定器对 `V1-5`/`V1-5b` 亦标 `[profile-gate] idle-only; capture_profile=active mismatch;
  status FAIL kept as-is (no green upgrade)`。四轮 idle 剖面的同一门仍全绿。阈值、断言、超时一行未改。
- `idle-r2` 的 `V3-2 PASS 0.24` 是 **idle 剖面参考值**，不参与 active/验收闭环，不与本窗口拼接。

## 3. 对应复核 §6 A-1：`r08` 负载敏感失败如实取证

- 新增 `r08-repeat-after-active.log`：同一用例 `r08_tcp_saturation_keeps_control_under_100ms_and_releases_to_baseline`
  **10 次独立单跑 = 6 通过 / 4 失败**；失败时 `enqueue_to_peer` outlier 为 `797.0 / 843.8 / 854.3 / 938.5 ms`，
  同一次运行的另外两个样本仍为 `2–50 ms`。呈间歇性调度抖动，不是确定性回归。
- 静态因果核对：`git diff --stat HEAD^ HEAD -- crates/wsnet-node/tests/r08_residency_fairness.rs crates/wsnet-socks/
  crates/wsnet-forward/ crates/wsnet-stream/ crates/wsnet-transport/` **为空**；
  `CONTROL_DEADLINE = Duration::from_millis(100)` 未改动（`r08_residency_fairness.rs:122`），无断言/超时放宽。
  R2 改动限于 `wsnet-{config,crypto,hub,node,session,web}` 的相位/票据路径，未触碰 r08 的饱和数据面。
- 计划 §8.4 既有裁决：「`r08_residency_fairness` 在 Linux 侧本就有未解决的失败，别把它算成 R2 引入的红，也别借机掩盖」；
  `carrier_fault` 亦为已知负载敏感 flake。本轮按此**如实登记为既有 flake，不掩盖、不算绿、不放宽**。
- R2 真实语义回归 `recovery.rs::zero_credit_backpressure_is_not_missing_data` 已在上一轮修复
  （`LiabilityRuntime::business_state_active()` 把责任池 / active debt 纳入 Active），全量日志中该用例为 `ok`。
- **A-1 的「`cargo test --workspace` 全绿」形式要求本次达成，但不得据此宣称 flake 已根治**：
  `workspace-test-round4.log` = `cargo test --workspace --no-fail-fast --offline -- --test-threads=1`，
  18 m 49 s、**exit 0、75 个 test target、全日志 0 个 `FAILED` / 0 个 `panicked`**；
  `r08_residency_fairness` 为 `14 passed; 0 failed`（含 `r08_tcp_saturation... ok`，25.46 s），
  `zero_credit_backpressure_is_not_missing_data ... ok`，`r2_dual_clocks` C0–C3 四例全 `ok`。
- **概率性必须同时披露**：同一 `r08_tcp_saturation` 用例 10 次独立单跑为 6 通过 / 4 失败，
  且上一轮 `workspace-test-serial-lowload.log` 中该 target 为 `13 passed; 1 failed`。
  所以这次全绿是「本次未触发 outlier」，**不是稳定全绿、不是修复、不是放宽**；
  `CONTROL_DEADLINE` 仍 100 ms。是否接受「既有 flake 口径 + 一次全量全绿」交独立复核裁决。
  实施方不把一次概率性全绿写成「A-1 稳定闭环」。

## 4. 对应复核 §6 A-5：三端 / web 定时上行源

- 既有静态逐源审计 `tmp/mitm/uplink-source-audit.md`（S1–S10）仍为当前最佳证据，本轮未推翻任何一条。
- 本轮新增 4 个窗口（idle-r4-a/b、active-r4、以及两次可行性窗口）的 `http.log` 中
  `/api/peers` 与 `/portal/*` 出现次数均为 0，与审计结论一致：camo 门**结构上不加载 portal UI**。
- **仍未闭环**：S6（`web/portal/main.js:1197` 的 5 s `refreshPeers → GET /api/peers`）是唯一不经相位门的真实
  浏览器→Hub 定时上行；真实浏览器台架的 ≥120 s Idle 解密抓包、以及 wasm 腿 / node supervisor /
  Hub supervisor 的 Idle 零上行**反例测试**仍缺。部署收据须写明「空闲取证窗口不打开 portal UI」这一限制。
- 处置选择（改产品 + 同批升级 + 重新导出/部署，或先交复核裁决）**尚未执行**，本轮不动 tracked 源码以保持
  取证与部署的源码身份一致。该项保持开放。

## 5. 对应复核 §6 A-2 / A-6 / A-7 / A-8

- A-2（§5 固定收尾）已在上一轮完成：`_net/wsnet-release-20261107.md` 记载部署、≥90 s 真实二进制抓包、
  三视角表、before/after 同口径重算（逐项状态差异 0）、断言已开、31 项验收 29 PASS/0 FAIL/2 DEFER。
  **整改后独立只读复核仍未发起**，见下节。
- A-6（`force_phase` 证据力边界）、A-7（Idle 可用性代价措辞）、A-8（账目一致性）已在上一轮的
  `DESIGN.md §5.3`、`loop-round3.md §10.5/§10.6` 与部署收据中更正；本轮未再改动。

## 6. 本轮明确保持开放（不得宣布正常）

- `DEFERRED` 未清零；`V1-1..V1-4` 仍 FAIL（R4，需重写断言不是改阈值；`R4-p` POC 仍待用户裁决）；
  `V2-8` / `V2-9`（生产 h2 头形，② 正常硬绑定）/ `V3-1` / `V3-4` / `V3-6` 仍 DEFERRED；
  `V3-5` 仍 FAIL；`V3-6` 需 ≥5 次真实重连 + ≥250 s 长窗口且**不得人为制造断连**，本轮未采。
- P0-1 出口节点仍离线（`online=[]`），客户端 #29/#30 仍 DEFER。
- 三视角：**①未达标 / ②未闭环 / ③未达标**。

## 7. 待办：整改后独立只读复核

按复核 §6 A-2 与 §4 边界声明，在所有补证落盘后须派**独立只读复核员**按 8 条 A 类阻断项重新核对，
产出 `tmp/mitm/expert-review-round4.md`。实施方不得代写复核结论。

---

## 8. 第 5 轮「先修尺子」后的账目补正（对应 `expert-review-round4.md` §2(f) / §5.2 N1–N5）

> **§1–§7 是 2026-11-07 第 4 轮补证当时的原始陈述，保留不改**；本节只登记后续补正，
> 不回写、不覆盖任何历史陈述与原始证据。补正依据：第 4 轮独立复核裁定 **NO-GO 仍成立**，
> 并要求「先修尺子再修流量」。详细循环账见 `tmp/mitm/loop-round3.md §10.9`。

### 8.1 N1 尺子口径缺陷已修（不改阈值 / 断言 / 超时）

- `tmp/mitm/verdict.py` → `r3-calibrated-20261107-rev2`：新增 `PROFILE_N/A`（剖面不适用）。
  profile-bound 项在不匹配剖面下**既不 PASS 也不 FAIL**；原 FAIL 不再记为实质「不达标」，
  原 PASS 仍按 rev1 降级 DEFERRED。`view_status()` + `overall` 双重硬守卫：存在 `PROFILE_N/A`
  时所属视角至少「未闭环」、overall 不得「正常」。
- 非 profile-bound 的真实 FAIL（`V1-1..V1-4` / `V3-5`）与全部 `value/threshold/n` 一字未动。
  自测 `rev2-smoke/ruler-selftest.log`（S1–S6 全通过）。
- `web/e2e/test-camo-regression.cjs` 增加 `--capture-profile=idle|active|reconnect` /
  `CAMO_PROFILE`，默认 **idle**（既有调用路径逐字不变）；非 idle 剖面把断言 4/4b 记为
  `profile-inapplicable`（既不计 pass 也不计 failure），断言 13 文本按实际剖面输出。
  10 s 线 / 30 s 收紧线 / `cluster < 0.5` / `gaps >= 3` 守卫 / 超时**一行未改**。

### 8.2 rev2 同尺子重判（原始产物未动）

- `rev2/recompute.py` 对 8 个目录重判，`rev2/comparison.md` 为对照表；
  **原始 `verdict-r3-gated.*` 一字未动，未重跑任何抓包**。
- 六份正式判定表**三视角与 overall 全部不变**；唯一状态迁移 3 项 `FAIL → PROFILE_N/A`：
  `active-r4` 的 `V1-5/V1-5b`、修复前 `idle` 的 `V3-3`（全部 profile-bound 且剖面不匹配）。
  counts 变化仅 `active-r4 10P/7F/5D/3NA → 10P/5F/5D/3NA/2PNA`、
  修复前 `idle 9P/7F/6D/3NA → 9P/6F/6D/3NA/1PNA`；四轮修复后 idle 逐项完全一致。
  **修尺子不改变任何 NO-GO / 三视角结论，无真实 FAIL 被降级。**

### 8.3 N2 / N3 / N4 / N5 逐条补正

1. **N2 docstring**（已改）：`active-capture.py:9-13` 原写「verdict 把 V1-5/V1-5b 降级 DEFERRED」
   是错的（rev1 实为 `FAIL kept as-is`，rev2 为 `PROFILE_N/A`）；`active-driver.py:32-40` 原写
   「指向本地 Hub 能产生真正成功的业务请求和真实下行字节」与 76/76 `REP=1`、下行最大 859 B
   矛盾；`:153-156` 原暗示 163 个去重长度由 driver body 驱动，实际 body 全未进隧道。
   三处均改为如实披露。另加「原始证据不可覆盖」守卫、`--capture-profile=active` 传参，
   默认 TAG 改为 `active-ruler-check`（不再指向历史证据目录）。
2. **N3 `ACTIVE_GATE_EXIT=1` 披露**：`active-r4-orchestrator.log:1` 为
   `ACTIVE_GATE_EXIT=1 ACTIVE_DRIVER_EXIT=0 elapsed=151.9s`，`active-r4-gate.log:4777-4778`
   为 `FAIL 4/4b max_gap=1.25s`。**该窗口不是「门全绿」**；4/4b 是修尺子前 idle-only 断言在
   active 剖面的系统性假红，既不是产品回归也不是放宽。历史日志保留不改。
3. **N4 索引不精确项**：
   - §1「修复后 4 轮断言 4 与 4b 全部通过」不精确：`idle-r2-gate.log:19` 只有 `ok 4`，
     4b 自 `deployed-idle-gate.log:296` 起才有。准确说法：`deployed-idle` / `idle-r4-a` /
     `idle-r4-b` 三轮 4/4b 全绿，`idle-r2` 仅断言 4。
   - 派发复核时附带的「必读清单第 9 项」不精确：`active-feasibility{,2}/` 目录内只有
     `active-driver.jsonl / clienthello.jsonl / http.log / wire.log`，**无 verdict 判定产物、
     无目录内 gate.log**（顶层为 `active-feasibility*-gate.log`）。
   - §3「exit 0 / 18 m 49 s」来自后台任务运行记录，**不能从 `workspace-test-round4.log`
     独立核验**（日志无 `EXIT=0` 行、无 18m49s 总耗时；`:36` 的 `4m 15s` 是编译耗时）。
     按「存疑须澄清」标注，不作有利 / 不利推定；日志内可核验的是 75 个 `Running`、
     0 `FAILED` / 0 `panicked`、r08 `14 passed; 0 failed`。A-1 仍按「概率性全绿、未稳定闭环」。
4. **N5 feasibility 边界**：`rev2/active-feasibility{,2}.{json,md,log}` 已补同尺子重判，
   但**明确标注：40 s 台架可行性验证，不参与三视角验收判定，不与 `active-r4` 150 s
   正式窗口拼接**；原始目录内容未改。

### 8.4 尺子自测（真实二进制，不参与验收判定）

| 自测 | 日志 | 结果 |
|---|---|---|
| idle 剖面 95 s 门回归 | `rev2-smoke/gate-idle-ruler-check.log` | 日志末尾 `:289` 可独立核验 `capture_profile=idle window=95s profile_skips=0 failures=0`，配合 `web/e2e/test-camo-regression.cjs:728` 的 `process.exit(failures>0?1:0)` 可推出 exit 0（非编造）；**日志内无 `GATE_IDLE_RULER_EXIT` 标签**，先前账目该标签不可从落盘证据独立核验，按「存疑须澄清」更正（见 §8.6 M4）。其余：4 `max_gap=37.98s`、4b `cluster_frac=0.000 / 37.98s`、15 `query=101 forged=404`、13 DEFER —— 默认剖面行为逐字不变 |
| active 剖面 95 s 台架 | `rev2-smoke/active-ruler-check-orchestrator.log`、`active-ruler-check-gate.log` | `ACTIVE_GATE_EXIT=0`、`profile_skips=2`、`failures=0`；4/4b 输出 `N/A [profile-inapplicable: capture_profile=active] max_gap=1.25s`，13 文本改为 `this active window is 95s`；其余 15 项断言全 ok |
| 同窗口 rev2 重判 | `rev2-smoke/active-ruler-check-verdict.{json,md,log}` | `overall=未达标`、三视角 ①未达标/②未闭环/③未达标、`10P/5F/5D/3NA/2PNA`；`V1-5/V1-5b = PROFILE_N/A`、`V3-3 PASS 133`、`V3-5 FAIL 1` |

**关键披露（不得误读）**：active 门从 `ACTIVE_GATE_EXIT=1` 变 `0` **只是尺子修正的结果，
不是流量改善，更不是 A-4 闭环**。该尺子自测窗口的 driver 仍是 **47/47 全部 `REP=1`、
业务成功率 0**（`active-ruler-check/active-driver.jsonl`），与 `active-r4` 的 76/76 全失败同因
（P0-1 出口节点离线）。`V3-3 PASS 133` 仍是失败重试窗口里 padding + carrier 封装的长度去重数，
**不是 P0′「持续活跃浏览」基线**；`V3-1` / `V3-4` 仍 DEFERRED。此窗口仅用于验证 profile 感知
分支，**不参与任何三视角验收判定、不替换 `active-r4` 证据**。

### 8.5 仍须保持的结论

A-5 未闭环（5 s `/api/peers` 与三端反例测试、真实浏览器 ≥120 s Idle 抓包仍缺）、
A-1 概率性全绿、A-4 非真实负载、A-3 连接角色 / 方向标注未做；`DEFERRED` / `FAIL` /
`UNDETERMINED` 均未清零，三视角 ①未达标 / ②未闭环 / ③未达标。
**维持「不得宣布任何视角正常」、维持 NO-GO、不得部署上线。** 下一步交第 5 轮独立只读复核。

### 8.6 第 6 轮第 1 步 M4 / M5 补正登记（承接 `expert-review-round5.md §6.2`）

> 本节补齐 §8.4 表格「见 §8.6 M4」与 `loop-round3.md §10.10 M5` 所引用的同义登记。
> 第 6 轮第 1 步实施 worker 在写完主体后因平台 429 中断，本节由 team-lead 按
> 「原始证据不可覆盖、存疑须澄清」补正；M1–M3 完整补正见 `loop-round3.md §10.10`。

**M4（`GATE_IDLE_RULER_EXIT=0` 可核验性）**：§8.4 表格已改用可独立核验的表述——
`rev2-smoke/gate-idle-ruler-check.log` 末尾 `:289` 的
`capture_profile=idle window=95s profile_skips=0 failures=0`，配合
`web/e2e/test-camo-regression.cjs:728` 的 `process.exit(failures > 0 ? 1 : 0)`
可推出该门 exit 0（非编造）；**日志内不存在 `GATE_IDLE_RULER_EXIT` 标签**，
先前账目该标签不可从落盘证据独立核验，按「存疑须澄清」更正。历史 gate 日志本身未改动；
`_net/wsnet-release-20261107.md` 内无该标签，无需改。同义登记见
`tmp/mitm/loop-round3.md §10.10 M4`。

**M5（修复前 `idle` 的 `V3-3` PNA 化显式记账）**：rev2 重判 3 项
`FAIL → PROFILE_N/A` 迁移之一为修复前 `idle` 的 `V3-3 FAIL 14 (N=20) → PROFILE_N/A`
（见 `rev2/idle.json`、`rev2/comparison.md`、`expert-review-round5.md §3 问 3 / §4`），
也是 before 样本里唯一 N≥20 的 V3-3 数值。这是**剖面适用性纠错**（active-only 的
V3-3 在 idle 剖面不适用），`value / threshold / n` 原样留存可逐字复算；改为
`PROFILE_N/A` 后 before/after 对照**失去一个可比 V3-3 数值**。
**此为纠错，非尺寸分布改善、非流量退化，不改变 NO-GO**。同义登记见
`tmp/mitm/loop-round3.md §10.10 M5` 与 `_net/wsnet-release-20261107.md §10(6)`。

**边界**：本节只补 M4/M5 同义登记；本步不闭环 A-5、不宣布任何视角正常、不撤销 NO-GO，
`DEFERRED` / `FAIL` / `UNDETERMINED` 均未清零，三视角仍 ①未达标 / ②未闭环 / ③未达标。
