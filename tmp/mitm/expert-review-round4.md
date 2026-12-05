# 第 4 轮独立只读复核结论（流量伪装加固验收循环）

> **本次复核为只读复核**：未修改、删除、重命名任何产品代码、测试、文档、判定器、证据日志、判定产物、脚本或账目；未运行 build、未跑 cargo test、未跑 e2e / camo gate、未部署、未改 git 状态（`git diff` / `git status` / `git log` 均为只读查询）。
> **唯一写入文件为本文**：`tmp/mitm/expert-review-round4.md`。
> 复核日期：2026-11-07。复核员：独立只读复核员（未参与前 3 轮实施）。唯一验收依据：`docs/CAMO-REMEDIATION-PLAN.md`（§5 批次顺序、§6 回归门、§7 度量、§8 顺序约束、§8.4 r08 / carrier_fault 既有 advisory）。
> 上一轮 `tmp/mitm/expert-review-round3.md`（228 行）裁定「**不通过（不得部署上线）**」及其 §6 A 类 8 条阻断项，在本报告写作时仍未被撤销；本报告不撤销、不代写「已闭环」。
> 长期铁律复核口径：阈值只随基线收紧、绝不放宽断言/超时换绿；0 样本判 `UNDETERMINED`；不得拼接不同负载剖面的 PASS；三视角全部适用项 PASS 且 `DEFERRED` 清零前不得宣布任何视角「正常」；不得靠删测试/挑一次绿换绿。

---

## 0. 总体裁定

**不通过（维持 NO-GO，不得部署上线；仍不得宣布任何视角「正常」）。**

一句话核心依据：本轮补证把 `V1-5b` 从单次 N=3 临界值扩成 4 轮独立 idle 全 ≥0.50×，并在 active 剖面让 `V3-3` 按 N≥20 守卫由 `UNDETERMINED` 判 `PASS`，但三条阻断项未闭环——**A-1**（r08 10 次单跑 6 通过 / 4 失败，全量全绿系概率性）、**A-4**（active 窗口 76/76 SOCKS CONNECT 全失败、业务成功率 0、`ACTIVE_GATE_EXIT=1`、非真实负载）、**A-5**（5 s `/api/peers` 未处置、三端反例测试全缺）——且判定器在 active 剖面把 idle-only 的 `V1-5`/`V1-5b` 记为 `FAIL` 构成新的尺子口径缺陷；`DEFERRED` 未清零，六份判定表三视角一律 **①未达标 / ②未闭环 / ③未达标**，overall 一律「未达标」。

按 `verdict.py:575-598`（`view_status`）与 `:717-724`（overall）、`:666-674`（渲染备注），以及 `docs/CAMO-REMEDIATION-PLAN.md:6,129-140,161-168`，**维持「不得宣布任何视角正常」、维持「不得部署上线」**。上一轮 NO-GO 继续有效。

---

## 1. §6 A 类 8 条逐条结论

| 条 | 结论 | 证据（文件:行号 / 数字） | 缺口 |
|---|---|---|---|
| **A-1** workspace 全量测试闭环并如实登记 | **部分闭环（不可转为通过）** | `workspace-test-round4.log`：75 条 `Running`、0 个 `FAILED`、0 个 `panicked`、`:1175` `r08_residency_fairness ... 14 passed; 0 failed ... 25.46s`、`:1240` `zero_credit_backpressure_is_not_missing_data ... ok`、`:1744-1747` C0/C1/C2(+C3) 全 ok。`git diff --stat HEAD^ HEAD -- r08_residency_fairness.rs wsnet-{socks,forward,stream,transport}/` 为空；`CONTROL_DEADLINE=100ms`（`r08_residency_fairness.rs:122`）未改；HEAD `7b6f2e9` / 父 `0c65fe1`、`git status --short` 空。R2 真实语义回归已修：`liability.rs:3007-3008` `business_state_active` 短路 `phase_at`、`docs/DESIGN.md:199` | `r08-repeat-after-active.log` 10 次 REPEAT **6 ok / 4 FAILED**（`:242,262,282,326` FAILED；`:295,307,339,351,363,375` ok），outlier `797.0302/843.8171/854.3157/938.5155 ms`；对照 `workspace-test-serial-lowload.log:1152` `13 passed; 1 failed`、`:2095` `SERIAL_TEST_EXIT=101`；`r08-flake-characterization.log:10-17` `TCP_ALONE_EXIT=101` / `REPEAT_1-3_EXIT=0`；`r08-serial-after-state-fix.log:11,38` `R08_SINGLE_EXIT=0` / `R08_TARGET_EXIT=101`。一次 `exit 0` 是「本次未触发 outlier」的概率性全绿，不是稳定闭环（索引 §3:79-83、§10.8:551-552 自认）。按 §8.4 可如实记为「既有 flake、不算 R2 引入的红、不掩盖」，但按铁律不得写成「A-1 稳定闭环」或据此解除 NO-GO |
| **A-2** §5 固定收尾（部署 → ≥90 s 真实二进制 → 三视角表 → before/after 同口径重算 → 打开断言 → 交独立只读 review） | **已闭环（取证部分）；复核部分由本报告承接** | `_net/wsnet-release-20261107.md` §4 `stamp=20261107-152215`、§5 `29 PASS/0 FAIL/2 DEFER`、§6 `CAMO_SECS=120` `HUB_EXE=导出树同源件`、§6.1 同口径重判「逐项状态差异 0」；`deployed-idle-gate.log:294-297` ok15 / ok4 46.09s / ok4b / DEFER13；`deployed-idle/verdict-r3-gated.json` `r3-calibrated-20261107` idle `10P/5F/6D/3NA/1U` | 收据 §7(2)（`:194-195`）明写「整改后再次独立只读复核尚未发起」；本轮 round4 复核即该动作。按职责分离，本报告只确认「取证已落盘 + 复核已发起」，不代写「A-2 验收关闭」 |
| **A-3** `V1-5b` 临界值多轮复采 | **部分闭环** | 四轮独立 idle：`idle-r2 0.523× / deployed-idle 0.518× / idle-r4-a 0.556× / idle-r4-b 0.590×`，全 ≥0.50，最小余量 0.018（3.6%），无一轮回到修复前 `idle/verdict-r3-gated-current.json:32` 的 `0.337× FAIL`；`V1-5` 31002/30731/33002/35003 ms 均 ≥30 s；`idle-r2-gate.log:19` 54.05s、`deployed-idle-gate.log:295-296` 46.09s、`idle-r4-a-gate.log:295-296` 51.50s、`idle-r4-b-gate.log:283-284` 49.98s，4/4b 全绿、`cluster_frac=0.000`。索引 §1 表格 5 行数字与 4 份 json 逐项吻合 | 每轮仍 **N=3 条 TLS 连接**、未增加连接角色/方向标注、未逐 gap 标注（索引 §1:36-39 自认「合并中位数约 32 s 仅作稳定性观察，不替代单窗口判定」）。§6 A-3 原文「增加连接与轮次样本」只做到「轮次」；单窗口中位数对 3 个样本中的单点仍敏感（如 `idle-r2` 第三条连接仅 5 ms，round3 §2(a)）。单次临界偶然性基本消除，`N=3` 结构性疑虑未完全消除 |
| **A-4** active 剖面补足负载 | **部分闭环（V3-3 PASS 有条件合法，负载真实性不足）** | `active-r4/verdict-r3-gated.json`：`capture_profile=active`、`V3-3 PASS 163 (N=367)`、`V3-2 PASS 0.051 (N=376)`、`V3-1 DEFERRED 7.203`、`V3-4 DEFERRED 0 (N=744)`、counts `10P/7F/5D/3NA/0U`；`active-r4/http.log` 只读统计：372 请求 / 367 POST `/api/events` / 163 去重 content-length / `/api/peers`=0 / `/portal`=0；`active-r4/active-driver.jsonl` 76 行全 `ERR ... SOCKS connect refused`；`active-r4-driver.log:10` `done: 76 requests, 76 distinct body sizes`；`active-r4-orchestrator.log:1` **`ACTIVE_GATE_EXIT=1`**；`active-r4-gate.log:4777-4778` `FAIL 4/4b max_gap=1.25s` | 不是「拼接剖面」（单一 active 窗口、同口径；`idle-r2` 的 `V3-2 PASS 0.24` 明确标注不参与，索引 §2:59、§10.8:542）；V3-3 在判定器字面口径内合法（`verdict.py:489-499` N=367≥20 守卫、uniq=163≥20、真实 TLS 导出解密 POST、value/threshold/N 未改）。但：**业务成功率 0**（76/76 全 `REP=1 GeneralFailure`），窗口是失败重试而非 P0′「持续活跃浏览」基线，V3-1/V3-4 不得据此判 PASS（索引 §2:51-55、§10.8:537-540 自认）；`active-driver.py:32-40` docstring 声称「produces genuinely successful business requests and real downlink bytes」与全失败、下行最大 859 B 矛盾；`:153-156` 刻意构造「确定性变化 payload」以抬升 V3-3 distinct，但该 body 实际全未进入隧道（163 个去重长度来自产品 padding + 真实 carrier 封装）；gate 本身 exit=1。③ 仍「未达标」 |
| **A-5** 三端 + web 层定时上行源清零证据 | **未闭环（仍阻断）** | `tmp/mitm/uplink-source-audit.md` S1–S10：S6 `web/portal/main.js:995,1003,1196-1197` 5 s `fetch('/api/peers')` 是唯一不经 `LiabilityPhase` 的真实浏览器→Hub 定时上行；`:61`「`expose_peers=false` 只改响应不改请求」；`:110-115` wasm 腿 / node supervisor / Hub supervisor 反例测试全缺；`:68,123-125` 真实浏览器 ≥120 s Idle 解密抓包与运维证据「磁盘文件上均不存在」。本轮 8 个 http.log 只读统计 `/api/peers`=0、`/portal/*`=0（含 6 个窗口 + 2 个 feasibility） | http.log 全 0 只印证 **camo 门结构上不加载 portal UI**（`uplink-source-audit.md:12,36`），不能证明生产浏览器打开门户时无 5 s 上行。索引 §4:90-94、§10.8:554-558 自认「仍未闭环」「处置尚未执行，本轮不动 tracked 源码」。保持取证与部署源码身份一致的理由可理解，但按 §6 A-5 的验收要求无任何新证据落盘 |
| **A-6** `liability_force_phase` 证据力边界声明 | **已闭环（就 §6 A-6 字面要求）** | `_net/wsnet-release-20261107.md:205-206`「`force_phase` 证据边界：C0/C1/C2/C3 用强制相位，不得据此声称真实三端进入 Idle」；`docs/DESIGN.md:201`；`liability.rs:3003-3015` `phase_at()` 中 `if let Some(phase) = self.forced { return phase; }` 短路真实 `quiet` 计算，`:2985-2988` `#[doc(hidden)]` test-only | 声明是文字层面的；「真实 driver + 真实 `is_business_activity()` 分类器下三端一致进入 Idle」仍未复现（round3 §4(d)）。§6 A-6 本身只要求「部署收据须写明边界」，已达成 |
| **A-7** Idle 可用性代价措辞 | **已闭环** | `docs/DESIGN.md:201` 现行措辞：「Idle 期主动探测式判死与全部绝对时间边界全部停摆；对端静默消失（无本地载体 EOF）的发现延迟无上界……但被动路径不受相位门影响、在 Idle 下仍运行：`Wake::CarrierGone` → `Degraded` → grace 10 s → `give_up_degraded` 与 `SessionState::Closed`……『Idle 期本端没有任何判死路径』属过度绝对，已按上述改写；原稿『断线发现从约 2 秒退化到几十秒』则是不实披露，已更正」；`loop-round3.md §10.5`（:351-375）、收据 §7(10)（:212-214）同步 | 无 |
| **A-8** 账目一致性补正 | **部分闭环** | `loop-round3.md §10.4`（:325-350）已作「版本错位更正」；收据 §3、§6.1 与四轮 idle counts / `V1-5b` / `V3-3` 逐项吻合；`r08-repeat-PATH-MISCONFIG.log`（10 次 `REPEAT_EXIT=127`）与 `extension-disguise-unminified.zip` 降级件均保留未删，符合「不删证据」纪律 | 本轮新增 4 类不精确，详见 §2(f)：(1) `active-capture.py:9-13` docstring 与判定器实际行为矛盾；(2) `active-driver.py:32-40,153-156` docstring 与落盘证据矛盾；(3) `ACTIVE_GATE_EXIT=1` 未披露；(4) 索引 §1:33-35 / 必读清单第 9 项 / §3:75-78「exit 0 / 18m49s」可核验性问题。均非方向性假绿，但须按 round3 §5(f) 诚实标准登记补正 |

---

## 2. 六问式复核

### (a) A-3 多轮复采是否足以消除「N=3 临界」疑虑

**部分消除，不足以完全消除。** 4 轮独立 120 s idle、4 个不同 `V1-5b`（0.518–0.590×）、最小余量 0.018（3.6%）、无一轮回到 0.337×，且 4 轮 `V1-5` 均 ≥30 s、断言 4/4b 全绿、`cluster_frac=0.000`——「单次 N=3 临界值」的偶然性疑虑基本消除，且索引 §1:36-37 主动声明「跨轮合并中位数约 32 s 仅作稳定性观察，不替代单窗口判定、不与 active 剖面拼接」，口径诚实。

但每轮仍是 camo 门结构性 **N=3 条 TLS 连接**，未增加连接角色/方向标注、未逐 gap 标注（索引 §1:38-39 自认）；§6 A-3 原文「增加连接与轮次样本」只完成轮次一半。单窗口中位数仍对 3 个样本中的单点敏感（`idle-r2` 的 `idles=[54049,31002,5]`，第三连接仅 5 ms）。故判「部分闭环」，保留「N=3 结构性证据力边界」为须补正项。

### (b) A-4 active 窗口的证据力边界与 `V3-3` PASS 合法性

**边界**：`final="server"` 下 Hub 是出口，本地台架无出口节点（与 P0-1 一致）；`active-r4/active-driver.jsonl` 76 行全部 `ERR RuntimeError: SOCKS connect refused`，`active-r4-driver.log:10` 记录 `76 requests`，`active-r4-orchestrator.log:1` 记录 gate exit=1。窗口里的「活跃」是 76 次失败连接尝试经真实事件分类器把相位保持在 `LiabilityPhase::Active`，从而产生真实的 `/api/events` carrier 上行；**业务请求成功率为 0**，V3-4 下行最大记录 859 B（`active-r4/verdict-r3-gated.md:47` 同族备注），无大下载场景。因此该窗口**不是** §3.2 / §6 断言 5 所需的 P0′「持续活跃浏览」基线；`V3-1`（7.203 bit）/ `V3-4` 不得据此判 PASS（索引 §2:55、§10.8:539-540 自认）。

**`V3-3` PASS 合法性**：在判定器字面口径内**合法**。`verdict.py:67` `ACTIVE_ONLY={"V3-1","V3-2","V3-3","V3-4"}` 与 `capture_profile=active` 匹配；`:489-499` N=367≥20 守卫通过、`uniq=163≥20`；数据源为 `camo-export.cjs` 从真实 TLS 流导出的解密 POST `content-length`（`http.log` 只读复核 372/367/163 一致），无伪造、无回放、无人工构造 http.log；value/threshold/N 未改。**不是「拼接剖面」**：单一 active 窗口内同口径算出，`idle-r2` 的 `V3-2 PASS 0.24` 明确标注为 idle 剖面参考值不参与（索引 §2:59、§10.8:542），无跨窗口 PASS 拼接。

**是否「用非真实负载换绿」**：不是伪造，但属于**以达标为目的人造非业务负载**。`active-driver.py:153-156` 明写「Deterministic, strictly varying payload sizes. V3-3 counts DISTINCT carrier POST content-lengths, so a constant body would only ever add one distinct value」，设计意图即抬升 distinct；而该 body 因 76/76 CONNECT 全失败**根本未进入隧道**，163 个去重长度实际来自产品 padding（sealed envelope AEAD 密文内，`verdict.py:479-488` v33_note）+ 真实 carrier 封装。故该 PASS 只能证明「在真实二进制持续 Active 的失败重试窗口里，padding 后 carrier POST 长度去重数 ≥20」，**不能外推**为「持续活跃浏览尺寸分布达标」「③ 尺寸维度闭环」「P0′ 基线已补」。且 gate 本身 `ACTIVE_GATE_EXIT=1`，取证窗口不是「门全绿」。综合判「部分闭环」。

### (c) gate 断言 4 / 4b 在 active 下 FAIL 的定性

事实：`active-r4-gate.log:4777-4778`、`active-feasibility-gate.log:1341-1342`、`active-feasibility2-gate.log:1581-1582` 均为 `FAIL 4 ... max_gap=1.25s` / `FAIL 4b`；`active-r4-orchestrator.log:1` `ACTIVE_GATE_EXIT=1`。`test-camo-regression.cjs:596-629` 断言 4/4b 自陈为 "idle-window" 节拍判据（`:631-635`「4 and 4b are regression guards on HTTP request timestamps only ... NOT sufficient evidence for R2 acceptance」）；该文件**无 `--capture-profile` 参数、无剖面门控**，`check()`（`:72-76`）把 FAIL 计入 `failures`，`:662` `process.exit(failures > 0 ? 1 : 0)`。

定性：**不是产品回归**（密集 active 负载下相邻请求间隔物理上不可能 ≥10 s / ≥30 s，是剖面不适用的系统性假红）；**也不是放宽/挑绿**（10 s 线、30 s 收紧线、cluster 判据一行未改，四轮 idle 同门仍全绿）。但**不能简单「忽略」**：(i) 该次 gate 以非零退出码结束，与「四轮 idle 同门全绿」不是同一口径的通过；(ii) 断言 13 的 DEFER 文本（`:4779`）在 active 窗口仍写「this idle window is 150s」，台架缺剖面标注；(iii) 按 §7「同口径 / 台架可信」，须显式披露「active 窗口 gate exit=1、4/4b 为剖面不适用假红」，既不算产品红，也不算门绿。它与判定器层对 V1-5/V1-5b 的「FAIL kept as-is」同源，共同指向 (e)。

### (d) A-1 概率性全绿可否接受

**不可接受为「稳定闭环 / 通过」。** 证据：`r08-repeat-after-active.log` 10 次独立单跑 6 ok / 4 FAILED（outlier 797.0302 / 843.8171 / 854.3157 / 938.5155 ms）；`workspace-test-serial-lowload.log:1152` `13 passed; 1 failed`、`:2095` `SERIAL_TEST_EXIT=101`；`r08-flake-characterization.log`、`r08-serial-after-state-fix.log` 均呈「单跑通过、target 全量失败」。实施方自己定性为「概率性全绿，不是稳定全绿、不是修复、不是放宽」（索引 §3:79-83、§10.8:551-552）。按铁律「不得靠挑一次绿换绿」与 §6 A-1「全绿闭环」，不能接受为闭环，也不能据此解除 NO-GO。

**可接受的部分**：按 §8.4 既有 advisory，r08 属「Linux 侧本就有未解决的失败 / 已知负载敏感 flake」，不算 R2 引入的红、不掩盖；R2 真实语义回归 `zero_credit_backpressure_is_not_missing_data` 已修（`liability.rs:3007-3008`、`docs/DESIGN.md:199`、`workspace-test-round4.log:1240` ok）；全量日志如实、`git diff --stat` 为空、`CONTROL_DEADLINE=100ms` 未改、测试未删。可接受的是「按既有 flake 台账如实记账」，不可接受的是「A-1 已闭环」。

### (e) profile gate 对 `FAIL` 保持原状是否属尺子缺陷、是否需要「先修尺子再修流量」

**是尺子口径缺陷（本项只评估，未改任何文件）；需要「先修尺子再修流量」，但仅限尺子/台架层面，不涉及产品流量改动。**

事实：`verdict.py:67-69` `ACTIVE_ONLY / IDLE_ONLY={V1-5,V1-5b} / RECONNECT_ONLY`；`apply_profile_gate`（`:166-201`）对不匹配剖面且 PASS 降级 DEFERRED（`:190-195`，收紧），对 FAIL/UNDETERMINED/DEFERRED/N/A **状态原样保留、只追加警告**（`:196-200`）。在 `capture_profile=active` 下，`V1-5`/`V1-5b`（idle-only）仍按 `:426-444` 的 TLS 静默公式算出 `1248 ms / 0.021×`，判 FAIL 并 kept as-is —— `active-r4/verdict-r3-gated.md:31-32,61-62`、counts `10P/7F/5D/3NA`，比四轮 idle 凭空多 2 个 FAIL。

定性理由：
1. `docs/DESIGN.md:201` 末句明定「取证口径按负载剖面分离：idle 剖面判静默类指标，active 剖面判长度/熵/并发类指标」；§7 要求「同口径 / 台架可信」。静默类指标在 active 剖面按设计本就**不适用**，不应被计算出「不达标」这一实质结论。
2. 把「不适用」记成 FAIL，会被 `view_status()`（`:578-579`）计入「① 未达标」、被 counts 计入 FAIL，污染逐项判定与 before/after 对照语义。尽管本轮 ① 因 `V1-1..V1-4` 四个真实 FAIL 本就「未达标」、overall 仍「未达标」，**不改变本轮 NO-GO 结论**，但数字失真。
3. 设计者「绝不把红变宽」（`:172`）的顾虑可理解，但正确做法应是**在计算指标之前**先判剖面适用性：不适用则记「N/A（剖面不适用）」或专门 `NOT_APPLICABLE_PROFILE`，既不 PASS 也不 FAIL、不参与 view_status 的 FAIL 计数；而不是先算出 FAIL 再「保持」。当前实现把「防止洗白 FAIL」与「正确标注不适用」混为一谈。
4. 自相矛盾的证据坐实这是口径不一致而非有意设计：`active-capture.py:9-13` docstring 预期「verdict.py ... **downgrades V1-5 / V1-5b to DEFERRED**」，而索引 §2:57-58 与 `active-r4/verdict-r3-gated.md:61-62` 是「**FAIL kept as-is**」。

**建议顺序**：先修 `apply_profile_gate`（引入「剖面不适用」状态）+ 给 camo gate 的 4/4b 增加 profile 感知或明确限定「仅 idle 剖面适用」并修正断言 13 文本 + 更正两个 ignored 工具 docstring；再用**同一把修好的尺子**重判本轮全部落盘证据（不重跑、不改原始判定产物，另出 rev2 判定表），确认 counts/三视角语义正确后，再谈流量补证。修尺子不得放宽任何阈值/断言/超时，不得把真实 FAIL（`V1-1..V1-4`、`V3-5`）借机降级——属「收紧/纠错」，符合 §6 批次纪律与铁律。

### (f) 账目数字与落盘日志是否一致、有无新的不实披露

**一致的部分（经只读 python 直接读 json / JSONL / 文本统计复核，未采信索引结论）**：六份判定表的 counts、三视角、`verdict_version`、`capture_profile`、`V1-5/V1-5b/V3-1/V3-2/V3-3/V3-4/V3-5/V3-6` 数值与 `.json`/`.md` 逐项吻合；`372/367/163`、76 次 REP=1、10 次单跑 6/4、outlier 797–938.5 ms、75 targets / 0 FAILED / 0 panicked / r08 `14 passed` / `zero_credit ok` / C0–C3 ok、`13 passed; 1 failed` / `SERIAL_TEST_EXIT=101`、`git diff` 为空、`CONTROL_DEADLINE=100ms`、8 个 http.log 中 `/api/peers`=0 `/portal/*`=0——全部对得上。索引 §1 表格 5 行数字全部正确。

**新的不实 / 不精确披露（均非方向性假绿，须登记补正）**：
1. `active-capture.py:9-13` docstring 与判定器实际行为（`FAIL kept as-is`，`verdict.py:196-200`）矛盾；同批证据里索引 §2:57-58 又说对了，两处自相矛盾。
2. `active-driver.py:32-40` docstring 声称「指向本地 Hub 能产生真正成功的业务请求和真实下行字节」，与 76/76 全失败、`V3-4` 下行最大 859 B 矛盾；`:153-156` 暗示 V3-3 distinct 由 driver body size 驱动，实际 body 全未进隧道。
3. `ACTIVE_GATE_EXIT=1`（`active-r4-orchestrator.log:1`）未在索引 / `loop-round3.md §10.8` 中披露；账目只说「4/4b FAIL 是剖面不适用，不是回归也不是放宽」，未说明 gate 以非零退出结束。
4. 索引 §1:33-35「断言 4 与 4b 全部通过」对 `idle-r2` 不精确：`idle-r2-gate.log` 只有 `ok 4`（:19），**无 4b**（4b 为后续新增收紧守卫，自 `deployed-idle-gate.log:296` 起才有）。
5. 必读清单第 9 项称 `active-feasibility/` / `active-feasibility2/` 「各自 verdict-r3-gated.md / .json、gate.log、http.log」，实际两目录只有 `active-driver.jsonl / clienthello.jsonl / http.log / wire.log`，**无 verdict 判定产物、无目录内 gate.log**（gate.log 在顶层 `active-feasibility*-gate.log`）。
6. 索引 §3:75-78 / §10.8:548-550 的「exit 0 / 18m49s」无法从 `workspace-test-round4.log` 独立核验：日志开头为 `Compiling ...`、结尾为 Doc-tests 汇总，**无 `EXIT=0` 行、无 18m49s 总耗时**（只有 `:36` `Finished test profile ... in 4m 15s` 为编译耗时）。按「存疑须澄清」处理，不作有利或不利推定。

**正面诚实项**：`r08-repeat-PATH-MISCONFIG.log`（10 次 `REPEAT_EXIT=127`，路径配置错误）与 `extension-disguise-unminified.zip` 降级件均保留未删，坏实验 / 坏件未被抹掉；索引 §3:83、§10.8:552 主动写明「概率性全绿、不是稳定闭环」；索引 §2:51-55 主动披露业务成功率 0 且「不是 P0′ 基线」——这些符合「不删证据、不掩盖」的纪律，予以确认。

---

## 3. 账目核对表（六份判定表）

数据来源：各目录 `verdict-r3-gated.json` / `.md`，只读提取；`idle` 取 `verdict-r3-gated-current.json`（15:33 用当前尺子重算，与 `verdict-r3-gated.json` 内容一致，仅 command 路径绝对/相对之别）。

| 样本 | 判定文件 | verdict_version | capture_profile | counts (P/F/D/NA/U) | 三视角 | overall | V1-5 / V1-5b | V3-2 | V3-3 |
|---|---|---|---|---|---|---|---|---|---|
| `idle`（修复前，当前尺子重算） | `verdict-r3-gated-current.json` | `r3-calibrated-20261107` | `idle` | 9/7/6/3/0 | ①未达标 ②未闭环 ③未达标 | 未达标 | PASS 20004 / **FAIL 0.337×** | DEFERRED 0.379 [PG] | **FAIL 14 (N=20)** |
| `idle-r2` | `verdict-r3-gated.json` | `r3-calibrated-20261107` | `idle` | 10/5/6/3/1 | ①未达标 ②未闭环 ③未达标 | 未达标 | PASS 31002 / **PASS 0.523×** | DEFERRED 0.24 [PG] | UNDETERMINED 15 (N=16) |
| `deployed-idle` | `verdict-r3-gated.json` | `r3-calibrated-20261107` | `idle` | 10/5/6/3/1 | ①未达标 ②未闭环 ③未达标 | 未达标 | PASS 30731 / **PASS 0.518×** | DEFERRED 0.28 [PG] | UNDETERMINED 14 (N=16) |
| `idle-r4-a` | `verdict-r3-gated.json` | `r3-calibrated-20261107` | `idle` | 10/5/6/3/1 | ①未达标 ②未闭环 ③未达标 | 未达标 | PASS 33002 / **PASS 0.556×** | DEFERRED 0.24 [PG] | UNDETERMINED 15 (N=16) |
| `idle-r4-b` | `verdict-r3-gated.json` | `r3-calibrated-20261107` | `idle` | 10/5/6/3/1 | ①未达标 ②未闭环 ③未达标 | 未达标 | PASS 35003 / **PASS 0.590×** | DEFERRED 0.292 [PG] | UNDETERMINED 13 (N=15) |
| `active-r4` | `verdict-r3-gated.json` | `r3-calibrated-20261107` | `active` | **10/7/5/3/0** | ①未达标 ②未闭环 ③未达标 | 未达标 | **FAIL 1248 / FAIL 0.021× [PG: FAIL kept as-is]** | **PASS 0.051 (N=376)** | **PASS 163 (N=367)** |

（注：`active-feasibility/` 与 `active-feasibility2/` **无** `verdict-r3-gated.*` 落盘判定产物，只有 `http.log / wire.log / active-driver.jsonl / clienthello.jsonl`；其 `gate.log` 在顶层，均为 `FAIL 4/4b max_gap=1.25s` + `ok 15` + `DEFER 13`，未做 verdict 重判。故不列入六份判定表。）

### 状态迁移的真实归因

1. **`V3-2` 在 idle 剖面 PASS → DEFERRED 是尺子版本迁移（收紧），不是流量退化**。`idle/verdict-r3.json` 与 `idle-r2/verdict-r3.json` 仍为旧版 `r3-calibrated-20261106`（`idle-r2` 计 `11P/5D/5F/3NA/1U`，V3-2 = PASS 0.24）；新版 `r3-calibrated-20261107` 的 `apply_profile_gate` 把 ACTIVE_ONLY 项在不匹配 idle 剖面的 PASS 降级 DEFERRED（`verdict.py:190-195`、`idle-r2/verdict-r3-gated.md:46`）。这正是 round3 复核 §5(a)「11P/5D/5F/3NA/1U」与收据 §6.1「10P/6D/5F/3NA/1U」差额的**唯一**来源（V3-2 一项）。方向为收紧，符合铁律，不是偷偷翻绿。
2. **`V3-3` 的三跳是三种不同原因**：修复前 `idle FAIL 14 (N=20)` → 修复后四轮 idle `UNDETERMINED`（N=16/16/16/15 <20，`verdict.py:489-495` N<20 守卫，round3 §2(d) 已定性「样本变少造成的记账变化，不是尺寸分布改善」）→ `active-r4 PASS 163 (N=367)`（**在 active 剖面另取窗口**、N≥20 使阈值物理可达后按同一阈值 `>=20` 判 PASS）。第三跳是**跨剖面的新判定，不是把 idle 窗口的 UNDETERMINED 翻绿**；两窗口各自记账，按铁律不得拼接。四轮 idle 的 `V3-3` 至今仍是 `UNDETERMINED`。
3. **`V1-5 / V1-5b` 在 active-r4 由 idle 的 PASS 变 FAIL，不是产品回归**：idle-only 静默指标在密集 active 负载下按公式算出 `1248 ms / 0.021×` 后判 FAIL，`apply_profile_gate` 对 FAIL「kept as-is」（`verdict.py:196-200`、`active-r4/verdict-r3-gated.md:61-62`）。这 2 个 FAIL 就是 active-r4 counts 比四轮 idle 多 2 个 FAIL 的全部来源。属 §2(e) 的尺子口径缺陷。
4. **四轮 idle 之间 counts 完全相同（10/5/6/3/1）、三视角全同、逐项状态差异 0**；收据 §6.1 已确认 `idle-r2` vs `deployed-idle`「部署未引入流量回归」。本轮 `idle-r4-a/b` 延续同一形态。指标仅在正常波动内（`V1-5` 31002→30731→33002→35003 ms、`V1-5b` 0.523→0.518→0.556→0.590×）。

---

## 4. 仍须保持 FAIL / DEFERRED / UNDETERMINED 的项（确认没有被偷偷翻绿）

逐表核对六份 json：下列项状态在六份表中一致保持，无一项从 FAIL/DEFERRED/UNDETERMINED 被改成 PASS（唯一例外是 `active-r4` 在**匹配剖面**下对 `V3-2`/`V3-3` 的合法 PASS）。

**FAIL（四轮 idle 口径 5 项）**
- `V1-1` ClientHello 尺寸 231 B、`V1-2` 扩展数 `[10,10,10]`、`V1-3` GREASE 0/3、`V1-4` PQ 0/3 —— 属 §6 断言 6 / R4，**须重写断言而非改阈值**（`CAMO-REMEDIATION-PLAN.md:150`），`R4-p` 仍待用户裁决。
- `V3-5` 每连接最大在途请求 = 1 —— 后续批次，与本轮无关。
- `active-r4` 额外 2 个 FAIL：`V1-5`/`V1-5b`（剖面不适用假红，见 §2(e)）。**不得据此判产品回归，也不得删除**；应按「剖面不适用」补正尺子后重判。

**DEFERRED（idle 口径 6 项 / active 口径 5 项）**
- `V2-8` 第二会话 Bearer 样本 + gate key 共享声明（`verdict.py:277-283`）。
- `V2-9` 生产 h2 头形证据 —— subject 角色下「② 正常」硬绑定此 PASS（`verdict.py:594-597`），本地 h1.1 台架不可判定，**不得提前判 PASS**。
- `V3-1` 上行记录长度熵 —— 阈值待 P0′ 持续活跃浏览基线后重定；`active-r4` 7.203 bit 仍 DEFERRED，不得与 §3.2 的 N=10 基线 2.65 bit 直接比较。
- `V3-2` —— idle 剖面被 [PG] 降级 DEFERRED；active 剖面 PASS 0.051 但不得外推、不得与 idle 的 0.24 拼接。
- `V3-4` 下行大响应 —— 本次下行最大记录 859 B，无大下载场景，三门槛（≥6 条 / ≥100 KiB / 峰值 ≥8000 B）未满足。
- `V3-6` 重连间隔抖动 —— 需 ≥5 次真实重连 / ≥250 s 窗口且不得人为制造断连；断言 13 在全部 8 份 gate.log 中均显式 `DEFER`（含 `active-r4-gate.log:4779`）。

**UNDETERMINED**
- `V3-3` 在四轮 idle 仍 `UNDETERMINED`（N=16/16/16/15 <20）；active 剖面的 PASS 是新窗口判定，**不消除 idle 窗口的 UNDETERMINED**。

**总体**：`DEFERRED` 未清零，`FAIL` 未清零，`UNDETERMINED` 未清零；三视角一律 ①未达标 / ②未闭环 / ③未达标，overall 一律「未达标」。**维持「不得宣布任何视角正常」**（`verdict.py:618-626`、`:666-674`；`loop-round3.md:4`）。

---

## 5. 新的阻断项或须补正项 + 下一循环建议顺序

### 5.1 仍阻断部署的核心（承接 round3 §6 A 类）
- **A-5 未闭环**（唯一不经相位门的 5 s `/api/peers` 未处置、wasm 腿 / node supervisor / Hub supervisor 反例测试与真实浏览器 ≥120 s Idle 抓包全缺）——本轮无新证据，仍阻断。
- **A-1 部分闭环**（概率性全绿、未稳定闭环）——不得写成「已闭环」。
- **A-4 部分闭环**（业务成功率 0、非 P0′ 基线、gate exit=1）——`V3-3` PASS 证据力受限。
- **A-3 部分闭环**（连接角色/方向标注未做）。

### 5.2 本轮新增须补正项（均非产品代码，属尺子 / 账目 / 证据工具）
- **N1 尺子口径缺陷**：`apply_profile_gate` 对不匹配剖面 FAIL「kept as-is」把不适用项记为 FAIL；camo gate 4/4b 无 profile 感知导致 active 窗口系统性假红 + `ACTIVE_GATE_EXIT=1`。**先修尺子再修流量**（详见 §2(e)）。
- **N2 证据工具 docstring 与判定器 / 落盘证据矛盾**：`active-capture.py:9-13`、`active-driver.py:32-40,153-156`，须更正或标注「历史意图、未生效」。
- **N3 `ACTIVE_GATE_EXIT=1` 须在账目 / 收据中披露**；不得把 active 窗口表述为「门全绿」。
- **N4 索引不精确项**：§1「四轮 4/4b 全部通过」（`idle-r2` 无 4b）、必读清单第 9 项（feasibility 目录无 verdict 产物）、§3 / §10.8「exit 0 / 18m49s」不可从日志独立核验（按存疑须澄清标注）。
- **N5 `active-feasibility*/` 缺 verdict 判定产物**：若拟作为证据，须补同尺子重判或明确标注「仅可行性验证、不参与判定」。

### 5.3 仍开放（round3 §6 B + 索引 §6）
`V2-8/V2-9/V3-1/V3-4/V3-6` DEFERRED；`V1-1..V1-4/V3-5` FAIL；`V3-6` ≥250 s 长窗口；P0-1 生产 `/api/state` `online=[]`（收据 §7(9)、客户端 #29/#30 DEFER）；R4 / `R4-p` 待用户裁决；断言 5 待 P0′；门 6 待 R4（重写断言）。

### 5.4 下一循环建议顺序（按 §5 / §6 / §8 顺序约束）
1. **先修尺子（不改产品）**：判定器引入「剖面不适用」状态并用同一把修好的尺子重判全部落盘证据（另出 rev2 判定表，原始产物不动）；camo gate 增加 `--capture-profile` 感知或把 4/4b 明确限定「仅 idle 剖面适用」并修正断言 13 文本；更正 N2/N3/N4/N5。全部为收紧 / 纠错，**禁止放宽阈值、断言、超时，禁止把真实 FAIL 降级**。
2. **补 A-5（真正阻断项）**：处置 `web/portal/main.js:1197` 5 s 轮询（改产品 + 同批升级 + 重新导出/部署，或给出「测量期间不打开 portal UI」的运维硬证据）；补 wasm 腿 / node supervisor / Hub supervisor 的 Idle 零上行反例测试；补一条真实浏览器打开 `/portal/` 的 ≥120 s Idle 解密 C>S 抓包。
3. **补 A-1 稳定性证据**：对 `r08_tcp_saturation...` 做足量独立单跑并如实登记 flake 率；不得用「一次全量全绿」宣称闭环；保持 `CONTROL_DEADLINE=100ms` 与 §8.4 台账。
4. **补 A-4 真实负载**：在业务成功率 >0 的 active 剖面（需 P0-1 出口节点在线或等价可用出口）重采，作为 P0′「持续活跃浏览」基线；`V3-1`/`V3-4` 仍按各自门槛判，不借本轮失败重试窗口外推。
5. **补 A-3 连接维度**：增加连接角色 / 方向标注与逐 gap 标注，或把「camo 门结构性 N=3」作为该判据的已知证据力边界正式记账并交基线裁定官裁决。
6. 之后才按 §5 顺序推进 R3（尺寸 / 下行，需 P0′）、R4（ClientHello 画像，需重写断言）、`V3-6` 长窗口、`V2-9` 生产 h2 头形；每一步仍走「部署 → 同一台架 ≥90 s 真实二进制 → 出三视角表与 before/after 同口径重算 → 打开对应断言 → 提交 → 交独立只读 review」固定收尾。

---

## 6. 复核边界声明

- 本次复核**严格只读**：未修改、删除、重命名任何产品代码、测试、文档、判定器、证据日志、判定产物、脚本或账目；未运行 build、未跑 `cargo test`、未跑 e2e / camo gate、未部署、未改 git 状态（`git diff --stat` / `git status --short` / `git log` 均为只读查询）。**唯一写入文件为本文** `tmp/mitm/expert-review-round4.md`。
- 所有结论均基于磁盘上已落盘的文件内容；数字经只读 python 直接读取 `.json` / JSONL `http.log` / `active-driver.jsonl` / 文本日志统计复核，未采信证据索引或循环账的结论。
- 对无法从落盘证据判定的情形——`workspace-test-round4.log` 的 `exit 0` / `18m49s`（日志无对应行）、账目与日志是否同一批次运行、生产浏览器是否打开 portal UI、76 次失败 CONNECT 的内部状态机细节——均按「**存疑须澄清**」处理，未作有利或不利推定。
- 本报告**只判定、不整改**：不修改任何文件（除本文）、不代实施方写「已闭环」、不撤销 round3 的 NO-GO 裁定。三视角全部适用项仍未 PASS 且 `DEFERRED` 未清零，**维持「不得宣布任何视角正常」、维持「不得部署上线」**；补齐 §5.1 / §5.2 全部条目后应重新提交独立只读复核。
