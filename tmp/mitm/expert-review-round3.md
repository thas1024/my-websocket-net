# R2 双时钟 / R1-d 短时票据 批次 —— 独立只读复核结论（round 3）

复核员：`general-purpose-1`（独立只读复核员）
复核日期：2026-11-07
工作目录：`C:\Users\Administrator\Desktop\workspace\my-websocket-net`
复核性质：**只读**。本次复核未修改任何产品代码、测试、文档、判定器；唯一写入文件为本文 `tmp/mitm/expert-review-round3.md`。
唯一验收依据：`docs/CAMO-REMEDIATION-PLAN.md` §5 批次顺序、§6 回归门、§7 度量要求、§8 顺序约束。
机器口径：`tmp/mitm/verdict.py`（`VERDICT_VERSION = "r3-calibrated-20261106"`，25 项）。
长期铁律：阈值只随基线收紧、绝不放宽断言/超时换绿；0 样本判 `UNDETERMINED`；不得拼接不同负载剖面的 PASS；三视角全部适用项 PASS 且 `DEFERRED` 清零前不得宣布任何视角「正常」。

---

## 0. 总体裁定

**不通过（当前证据不足以通过 R2 验收，不得部署上线）。**

分层说明：

- **取证与批次纪律基本诚实、基本合规**：判定器如实、账目数字与 `verdict-r3.json` 完全一致、断言 13 的 `DEFER` 与断言 5/6 的 `skip` 符合 §6 批次顺序、`V3-3` 的 `UNDETERMINED` 符合 N<20 守卫、文档已把「退化到几十秒」的不实披露主动更正为「无上界」。
- **但存在两处必须纠正的账目/披露问题**：(a) `loop-round3.md §10.3` 对 workspace 测试失败用例的记载与落盘日志不符，且漏记了一个与 R2 语义直接相关的真实 FAILED；(b) `DESIGN.md §5.3` / `loop-round3.md §10.5` 的「Idle 期本端**无任何**判死路径」措辞过度绝对，与代码中仍在运行的被动载体路径不符。
- **且存在阻断级证据缺口**：workspace 全量测试有 1 个 FAILED 未闭环；`V1-5b` 是 N=3 的临界通过未复采；active 剖面完全未取证、`V3-3` 仍 `UNDETERMINED`；三端 + web 层的定时上行源未完成清零证据；§5 固定收尾（真实二进制 ≥90 s、三视角表、before/after 同口径重算、打开断言）未全部落盘。
- 按铁律，当前 `5 FAIL + 5 DEFERRED + 1 UNDETERMINED`，三视角为 ①未达标 / ②未闭环 / ③未达标（`idle-r2/verdict-r3.md:5-11`），**不允许宣布任何视角「正常」**（`verdict.py:527-550`、`:618-626`；`loop-round3.md:4`）。

补齐第 6 节「阻断部署」全部条目后，可申请转为「有条件通过」并重新提交独立复核；本轮不作此判定。

---

## 1. 复核范围与逐个核对的证据

| # | 文件 / 证据 | 核对动作 |
|---|---|---|
| 1 | `docs/CAMO-REMEDIATION-PLAN.md:6,33,34,37,129-140,144-157,161-168,171-178` | 基准线、批次顺序、回归门、度量、顺序约束 |
| 2 | `docs/DESIGN.md §5.3`（`:186-203`，重点 `:196/:198/:199/:201/:203`） | 双时钟相位、三 challenger、Idle 代价披露 |
| 3 | `tmp/mitm/loop-round3.md:4,47-63,65-71,93-106,158-159,232-263,295-338` | 裁决 A/B、尺子校准、§9 R1-d、§10 R2 代码与账目 |
| 4 | `tmp/mitm/verdict.py`（`:378-396,:422-426,:441-451,:497-513,:527-550,:618-626`） | 25 项阈值、N<20 守卫、视图状态、渲染备注 |
| 5 | `tmp/mitm/out-loop-r3/idle/{verdict-r3.md,verdict-r3.json,http.log,wire.log,clienthello.jsonl}` + `idle-gate.log` | 修复前 120 s idle 剖面 |
| 6 | `tmp/mitm/out-loop-r3/idle-r2/{verdict-r3.md,verdict-r3.json,http.log,wire.log,clienthello.jsonl}` + `idle-r2-gate.log` | 修复后 120 s idle 剖面 |
| 7 | `web/e2e/test-camo-regression.cjs:25-33,55,58-76` | camo 门断言 4/13/5/6 开关 |
| 8 | `crates/wsnet-session/tests/r2_dual_clocks.rs:4-9,21-22,74-95,142-314` | C0/C1/C2/C3 双引擎活证据 |
| 9 | `crates/wsnet-session/src/liability.rs`、`engine.rs:540-563,5300-5329` | 相位原语、事件分类器、force 注入 |
| 10 | `crates/wsnet-node/src/hub.rs:101-112,1720-1880,2345-2377,2409-2445` | Node driver：Idle Ping、CarrierGone、grace、黑洞、issuance gate |
| 11 | `crates/wsnet-node/src/node.rs:52-62,799-848` | 第四 metronome 修复、supervisor Idle 跳过 |
| 12 | `crates/wsnet-hub/src/hub.rs:2842-2848,2994-3007`；`crates/wsnet-hub/src/server.rs:770-777,1014-1019` | Hub challenger、SSE keepalive |
| 13 | `crates/wsnet-web/src/session.rs:286-289` + `tick()` | 浏览器 wasm 腿 challenger |
| 14 | `web/portal/session-link.js:34,153-165`；`web/extension/shared/session-link.js`；`web/portal/main.js:744-757,995-1007,1197`；`web/README.md:409` | web 层定时源全局分类 |
| 15 | `tmp/mitm/out-loop-r3/workspace-test.log:978-997,1217-1256,1750-1756,2105-2125`；`crates/wsnet-node/tests/recovery.rs:1200-1258` | workspace 测试全绿性与账目一致性 |

---

## 2. 六问逐条结论

### 问题 1：总体裁定

**不通过（不得部署上线）。** 详见第 0 节。核心依据：`idle-r2/verdict-r3.md:5-11` 总体「未达标」、三视角 ①未达标/②未闭环/③未达标；`verdict.py:618-626` 规定「三视角全部适用项 PASS 且 DEFERRED 清零」才可宣布正常；`docs/CAMO-REMEDIATION-PLAN.md:6` 禁止靠放宽断言/超时换绿、`:129-140` 规定固定收尾未闭环不得提交。

### 问题 2：`V1-5b`、断言 4、`V3-2`、`V3-3`

**(a) `V1-5b = 0.523×` 属临界通过，必须复采。**
- 数值：`idle-r2/verdict-r3.md:32` `0.523× (med=31002 ms / baseline 59317 ms)`，阈值 `>= 0.5`（`verdict.py` `IDLE_BASELINE_RATIO_MIN=0.50`、`BASELINE_IDLE_MEDIAN_MS=59_317`）。`31002/59317 = 0.5226`，阈值等价 `>= 29658.5 ms`，**余量仅约 1343.5 ms（约 4.5%）**。
- 样本极薄：`idle-r2/verdict-r3.md:61` `idles=[54049, 31002, 5]`，`N=3`；中位数取 `31002`，对单个样本高度敏感，第三个连接静默仅 `5 ms`（`idle-r2/verdict-r3.md:60` `sizes=[231,231,530]` 亦显示样本混杂）。任一连接 idle 略短即跌破阈值。
- 结论：符合「阈值只随基线收紧」的判定是**如实**的，但按 §7「台架可信 / 同口径 / 独立复核」与铁律，**不能凭一次 N=3 临界值宣布达标**；必须多轮 ≥120 s idle、增加连接与轮次样本复采，确认中位数稳定 ≥0.50×。且 `V1-5/V1-5b` 双过只代表 ① 的「静默维度」闭环（`idle-r2/verdict-r3.md:62`），① 整体仍因 `V1-1/V1-2/V1-3/V1-4` 四个 ClientHello 项 FAIL 而「未达标」，不得混同。

**(b) 断言 4（`max_idle >= 10 s`）在 120 s idle 窗口区分力不足。**
- `web/e2e/test-camo-regression.cjs` 断言 4 用 `requests.slice(1)` 相邻 `t` 差值的最大值判 `>= 10_000 ms`；`idle-r2-gate.log:19` `ok 4 ... max_gap=54.05s over 21 requests / 120s`。
- 但修复前 `idle/http.log` 的 `gaps_ms` 含 `[..., 20007, 20004, 20006, ...]`，`max_gap_s=20.007`、`N_req=25`、固定 20 s 周期——**修复前就已满足 `>= 10 s`**（`idle-gate.log:19-21` 当时断言 4 仍 `skip`，`TODO: enable with C3.1, capture ≥ 90 s`）。即断言 4 无法区分「固定 20 s 周期」与「45–75 s 抖动」。
- 真正体现改善的是 `V1-5b 0.337×→0.523×`（`idle/verdict-r3.md:32` → `idle-r2/verdict-r3.md:32`）与 `max_gap 20.007 s→54.052 s`。且断言 4 的「HTTP 请求相邻间隔」与 `verdict.py:378-396` 的「每连接 TLS 静默中位数」口径不同，证据力弱，**不得单独作为 R2 达标依据**。合规打开（§6 断言 4 归 R2），但不构成充分证据。

**(c) `V3-2` 属 active 剖面却在 idle 窗口判 PASS，构成「拼接剖面」口径隐患（若被计入验收）。**
- `loop-round3.md:47-63` 裁决 A 明确 `V3-1/V3-2/V3-3/V3-4` 应在 **active** 剖面取证，`V1-5/V1-5b` 在 idle，`V3-6` 在 ≥250 s 长窗口；`idle-r2/verdict-r3.md:79-81` 亦声明「禁止拼接不同窗口的 PASS」。
- `idle-r2/verdict-r3.md:35` `V3-2 PASS 0.24 (N=25)` 是在 `capture_profile=idle`（`:71`）窗口算出的。文件本身如实标注了剖面，**不是隐藏拼接**；但该 PASS **不得用于 active 剖面闭环，也不得与 active 窗口的 PASS 拼接**去宣布 ③ 或总体改善。处置：保留判定器原结果（不改账目），在验收时把该值标注为「idle 剖面参考值，不参与 active/验收闭环」。

**(d) `V3-3` 从 FAIL 变 `UNDETERMINED` 是 POST 样本变少触发 N<20 守卫，不是真实改善。**
- 修复前 `idle/verdict-r3.md:36` `V3-3 FAIL 14 (N=20)`；修复后 `idle-r2/verdict-r3.md:36` `V3-3 UNDETERMINED 15 (N=16)`。
- `verdict.py:441-451`：`len(cl) < 20` 判 `UNDETERMINED`；去重尺寸数上界就是 POST 样本数 N，N=16 时 `>= 20` 阈值物理不可达。`idle-r2/verdict-r3.md:64` 已如实写明「POST 样本仅 16 条，去重数上界即 N，阈值物理不可达；须在 active 剖面补足负载后重采，不判 FAIL 也不判 PASS」。
- 结论：判定**合规**（铁律：样本不足判 UNDETERMINED，不判 PASS 也不判 FAIL），但必须对外明确「这是样本变少造成的记账变化，不是尺寸分布改善」。修复前后 7 FAIL→5 FAIL、10 PASS→11 PASS、0→1 UNDETERMINED 的差额完全由 `V1-5b FAIL→PASS` 与 `V3-3 FAIL→UNDETERMINED` 两项构成，无任何第三项改善。

### 问题 3：Idle 可用性代价与披露是否属实

**(a) 文档「退化到几十秒」的不实披露已被更正——当前磁盘版本不再存在该表述。**
- 用户问题引用的「Idle 下断线发现从约 2 s 退化到几十秒」是**原稿**。`DESIGN.md:201` 现已写明：「原稿『断线发现从约 2 秒退化到几十秒』是**不实披露，已更正**（2026-11-07 独立复核指出）」；`loop-round3.md:329-330` 同步：「断线发现不是『变慢到几十秒』，而是**没有上界**……原稿写『退化到几十秒』属不实披露，2026-11-07 独立复核指出后已更正」。全篇 Grep 已无残留旧表述。
- 现行披露（`DESIGN.md:201`、`loop-round3.md:329-338`）为：**Idle 期间主动判死全部停摆、对端静默消失的发现延迟无上界**，属「用无界故障发现延迟换空闲期无 1 Hz 上行的明码交易」，是已知产品代价、部署收据须逐字写明；是否给 Idle 挂独立宽松判死时钟列为 R2 后续裁决项，本批次不改线格式/不新增定时器/不新增上行节拍。这一更正方向**是诚实的**，应予以确认。

**(b) 但「Idle 下完全没有任何判死/断线检测路径」严格说不成立——被动路径仍在。**
逐条核实：

*主动探测确实全部被相位门关掉（与文档一致）*：
- `crates/wsnet-node/src/hub.rs:1783-1785` `Wake::Keepalive` 仅 Active 发 20 s keepalive；
- `hub.rs:1845-1866` 黑洞 `BLACK_HOLE_AFTER=2s` 分支加 `if !idle`；`:1819` 每次 Idle Ping 清 `ping_since`；
- `hub.rs:1792-1824` Idle 45–75 s `jittered_idle_ping()`（`hub.rs:101-112`）发 legacy Ping 后清 `ping_since`；
- `crates/wsnet-node/src/node.rs:830-831` supervisor `if idle { continue }`，跳过 `:833` `health_check()` 与 `:840` `health().is_healthy()` 主动判死；
- proof round 停发后 `proof_expired` 不再产生（`DESIGN.md:199,201`；`hub.rs:2345-2364` 的 `liability_tick()` 仅在 `tick.proof_expired` 时 `give_up_degraded()`，Idle 下靠 `ProofClock::advance()` 在 `current=None` 时 no-op 不触发——此路径**未显式加 `!idle` 门，依赖 no-op 语义**，属可接受的间接门控但应记录）。

*但以下被动路径在 Idle 下无条件运行，不受相位门影响*：
- `crates/wsnet-node/src/hub.rs:1729-1762` `Wake::CarrierGone(Some(gone))` 无条件处理：`health.carrier_gone()`、置 `uplink=None`、`Degraded`、`spawn_rebind()`。注释 `:1730-1734` 自陈「this is the **only moment** at which the node can tell a dead uplink from a peer that simply has nothing to say」——这是一条**明确的载体断线检测路径**。
- `hub.rs:1825-1828` `if self.health.grace_expired(now) { give_up_degraded(); break; }` 在 StallCheck 中**无条件**执行；`hub.rs:1576-1578` `grace_expired = deadline().is_some_and(now >= deadline)`，`:1580-1584` 该 deadline 由 `degraded_since`（进入载体丢失 episode）锚定，`DESIGN.md:191` 明确 grace=10 s 为绝对 deadline。即「载体已报丢失 → 10 s 内未恢复 → 判死」这条**带绝对时间上界的判死路径仍在 Idle 运行**。
- `crates/wsnet-node/src/node.rs:827` `if session.state() == SessionState::Closed { break; }` 位于 `if idle { continue }`（`:830`）**之前**，Idle 下仍检查会话是否已关闭。

**(c) 判定与文档改法。**
- 「无任何判死路径 / 无时间上界」只在**「对端静默消失、本地 carrier 不产生 EOF」的黑洞场景**下成立：此时 Active 的 2 s due / 12 s expiry / 2 s 黑洞 / 20 s keepalive / health_check 全部停摆，确实无界等待（`DESIGN.md:201`）。
- 但当断线以**本地 carrier EOF / WS close / 会话 Closed** 形式呈现时，`CarrierGone → Degraded → grace 10 s → give_up_degraded` 会立即且带界地发现，`DESIGN.md:201`「对端若在空闲中掉线，本端要等下一次业务活动把相位切回 Active 后才发现」属**过度概括**。
- 因此：`DESIGN.md:201` 与 `loop-round3.md:333` 的「Idle 期本端**无任何**判死路径」应改为精度更高的表述，例如：
  > 「Idle 期**主动探测式**判死与全部绝对时间边界（proof round 2 s due / 12 s expiry、2 s 黑洞、20 s keepalive、supervisor `health_check()`）全部停摆；对端静默消失（无本地载体 EOF）时本端发现延迟**无上界**，须等下一次业务活动切回 Active 才重启边界。但被动的载体丢失路径（`Wake::CarrierGone` → `Degraded` → grace 10 s 绝对 deadline → `give_up_degraded`）与 `SessionState::Closed` 检查不受相位门影响，在 Idle 下仍运行；当断线以本地载体关闭形式呈现时仍会被带界发现。」
- 定性：这是**已知、已在设计里明码标价的产品代价**，不是隐瞒；但「无任何」的绝对措辞与代码不符，属**披露精度缺陷**（非方向性不实），须在部署收据中按上文改写，否则运维会误判「空闲期连本地 socket 断开都发现不了」。
- **附带的实质风险（须升级为阻断项）**：`DESIGN.md:199`/`:203` 的 Idle 判据是「无任何业务 record」，而 `engine.rs:540-563` 的 `is_business_activity()` 显式排除 control/liability/PAGE/COMMIT。`workspace-test.log:1223` 的 `zero_credit_backpressure_is_not_missing_data` 正是「用户仍在等数据、但被流控卡住（`credit=0`、`consumed_offset` 停滞）」的场景，被判为 Idle 后 proof round 停发——即**「用户以为还在用」的场景也会失去主动发现对端消失的能力**，与 `DESIGN.md:196`「空闲会话不需要这个发现速度」的前提不完全吻合。这不是纯文档问题，见问题 4/5 与第 6 节阻断项 1。

### 问题 4：三端同批、第四/第五节拍源、测试覆盖、`liability_force_phase` 边界

**(a) 三个 challenger 的 issuance gate 确实同批加了，但「三端同批」不等于「所有节拍源都覆盖」。**
- `crates/wsnet-node/src/hub.rs:2409-2423`、`crates/wsnet-hub/src/hub.rs:2994-3007`、`crates/wsnet-web/src/session.rs:286-289` + `tick()` 均在 `LiabilityPhase::Active` 才发 proof round；`DESIGN.md:203` 点名这三个 challenger 必须同批；三者共用 `engine.rs:540-563` 的 `is_business_activity()`（`wsnet-hub/src/hub.rs:2842-2848` 用它记业务活动）。**这一点实现与文档一致。**

**(b) 仍有未被相位门覆盖的定时上行节拍源候选（第四/第五节拍源）。**
逐一分类：

| 源 | 位置 | 方向 / 是否受相位门 | 判定 |
|---|---|---|---|
| Node supervisor「fourth metronome」 | `crates/wsnet-node/src/node.rs:52-62`（注释自陈「the **fourth** metronome the first R2 pass missed」） | 原每 20 s 唤醒；已改为 Idle 下 45–75 s 抖动唤醒且不发 probe、跳过 `health_check()`（`:799-848`） | **已修**，属第四节拍源，且是「先前漏掉」的自认 |
| StallCheck / liability / keepalive 三个 driver tick | `hub.rs:1720-1726`（500 ms stall、250 ms liability、keepalive） | 250 ms 驱动周期按 `DESIGN.md:198,203` 刻意保留 | 保留但**不属于新增上行**；Idle Ping 45–75 s 是新增的低频上行，已披露 |
| Hub SSE keepalive | `crates/wsnet-hub/src/server.rs:770-777`（`keepalive_delay` 25–36 s）、`:1014-1019`（`: keep-alive\n\n`） | **下行 S>C**，注释 `:770`「Only this carrier is jittered」 | 非客户端→Hub 上行，不构成上行节拍源；但仍是「定时报文」，应在长窗口证据里说明其不进入上行 profile |
| Portal / 扩展 wasm ticker | `web/portal/session-link.js:34,153-165`、`web/extension/shared/session-link.js:34,153,165`（`TICK_MS=250`，`session_tick(Date.now())` + `pump()`） | JS ticker 自身**不设相位门**；Idle gate 在 Rust `wsnet-web/src/session.rs::tick()` 阻止 issuance；`web/README.md:409`「`session_tick` only *queues* the frames, sends nothing」 | 设计预期（250 ms 驱动保留），但**无反例测试证明 wasm 腿 Idle 下确实零上行** |
| **Portal peers 轮询** | `web/portal/main.js:1197` `setInterval(refreshPeers, PEERS_INTERVAL_MS)`、`:995` `PEERS_INTERVAL_MS = 5000`、`:997-1007` `refreshPeers()` → `fetch('/api/peers', …)`（注释 `:1001-1002` 明示这是 **Hub 提供的 API**，不是 `/portal/api/peers` 静态文件） | **每 5 s 一次浏览器→Hub 的定时 HTTP 请求，完全不经 `LiabilityPhase` 相位门** | **这是明确的第四/第五节拍源候选，当前无任何处置、无反例测试** |
| Portal 后台轮询 | `web/portal/main.js:747-757` `startBgPoll()` 每 2 s `armCtl({op:'session.status'})` | 页面→service worker 的**本地控制消息**（注释 `:744-745`「wake the service worker」），非网络上行 | 归类为本地消息，不计入上行；但需在台架说明里排除 |
| demo 站点定时器 | `web/site/{ai-relay,cdn,netdisk}/app.js` 的 `setInterval`/`setTimeout` | 与伪装隧道链路关系未分类 | 待分类，不能默认无关 |

- 反证与证据力缺口：`idle-r2/http.log` 的 `N_req=21`、`max_gap_s=54.052`、`gaps_ms=[..., 37525, 54052]` 表明**该抓包窗口里没有 5 s 的 `/api/peers` 序列**（否则不可能出现 54 s gap）。这只能说明本轮 MITM 抓包未包含 portal UI 的 peers 轮询，**不能证明该源被相位门关住——它根本不经过相位门**。因此这是一个真实的第四/第五节拍源风险：真实浏览器台架若同时打开 portal UI，5 s 轮询会污染 idle 剖面静默度量，而现有证据无法排除。

**(c) `r2_dual_clocks.rs` 只有 2 个 Session 引擎，wasm 腿与 node supervisor 缺反例测试，证据力被削弱。**
- `crates/wsnet-session/tests/r2_dual_clocks.rs:4-9` 自陈「drive **two real `Session` engines** (one Node, one Hub) … No carrier, no socket, no wall-clock sleeps … only the driver's issuance *condition* is transcribed below」；`:74-95` 的 `gate()` 是**转写**产品 issuance gate，而非调用真实 driver。
- 因此 C0（`:142-194` 单边 Idle）、C1（`:202-234` 双端 Idle 90 s 虚拟时间零 round）、C2（`:238-264` Active 2 s/12 s）、C3（`:269-314` 往返无残留）**只证明 session 引擎层的 issuance/attestor/ProofClock 语义**，不覆盖：
  - 浏览器 wasm 出口（`wsnet-web/src/session.rs`）在真实 250 ms JS ticker + `pump()` 下 Idle 是否零上行；
  - node supervisor（`node.rs:799-848`）在 Idle 下是否真的不发第四次 metronome probe；
  - Hub 独立 250 ms supervisor challenger（`wsnet-hub/src/hub.rs:2994-3007`）的真实运行；
  - `Wake::CarrierGone` / `grace_expired` / SSE keepalive / `refreshPeers` 等运行路径。
- 结论：C0–C3 是**必要的单元级活证据，但不是三端 + web 层「同批升级后真实静默」的充分证据**。§5「同批次升级」与 §7「台架可信」要求的真实二进制端到端门仍缺。

**(d) `liability_force_phase` 绕过真实事件分类器，证据力有明确边界。**
- `crates/wsnet-session/src/liability.rs` 的 `phase_at()` 中 `if let Some(phase) = self.forced { return phase; }` 直接短路 `quiet = now - last_business_ms >= IDLE_ENTER_MS` 与 `!outstanding_round && !pending_control` 的真实计算；`liability.rs:2916-2918` 注明 `forced` 是 test-only、`None` in production；`engine.rs:5300-5329` 的 `liability_force_phase()` 标 `#[doc(hidden)]`、生产不得调用；`r2_dual_clocks.rs:21-22` 明确它是 C0 injection seam。
- 因此 C0 的「单边 Idle」是**人为覆盖相位**，绕过了 `engine.rs:540-563` 的 `SessionEvent::is_business_activity()` 分类器，不能证明「真实事件流下三端会一致进入 Idle」。其合法用途限于构造「单边升级 / 单边改 issuance 不会静默变长、会被对端 attestor 拉回 1 Hz」的 C0 反例（对应 `DESIGN.md:201` 的勘误）。
- **边界声明须写入部署收据**：凡声称「真实三端运行进入 Idle」的证据，必须在真实 driver + 真实事件分类器下复现，不得引用 `force_phase` 结果。

### 问题 5：账目诚实

**(a) `11 PASS / 5 DEFERRED / 5 FAIL / 3 N/A / 1 UNDETERMINED` 应保持不变。**
- 与 `idle-r2/verdict-r3.json` 完全一致（25 项）；逐项核对 `idle-r2/verdict-r3.md:15-39`：
  - **11 PASS**：`V2-1,V2-2,V2-3,V2-4,V2-5a,V2-5b,V2-6,V1-5,V1-5b,V1-6,V3-2`
  - **5 FAIL**：`V1-1`(231 B)、`V1-2`([10,10,10] 扩展)、`V1-3`(GREASE 0/3)、`V1-4`(PQ 0/3)、`V3-5`(每连接最大在途 1) — 全为既有 ClientHello/并发项，与 R2 无关
  - **5 DEFERRED**：`V2-8`(需第二会话样本)、`V2-9`(生产 h2 头形，subject 下「② 正常」硬绑定此 PASS)、`V3-1`(熵阈值待重定，需 P0′)、`V3-4`(下行大响应，需大下载场景)、`V3-6`(≥5 次真实重连 / ≥250 s 窗口)
  - **3 N/A**：`V2-7,V2-5c,V2-5d`（`idle-r2/verdict-r3.md:49-53` 均具备「实测差异 / 已裁决 / 风险台账」三要素，符合 `verdict.py` 对 N/A 的要求）
  - **1 UNDETERMINED**：`V3-3`(N=16)
- 修复前 `idle/verdict-r3.json` 为 `10 PASS / 7 FAIL / 5 DEFERRED / 3 N/A`，差额**恰好**来自 `V1-5b FAIL→PASS` 与 `V3-3 FAIL→UNDETERMINED` 两项，无第三项改善、无阈值改动。**判定器如实，账目不得因 R2 改动任何一项。**

**(b) 必须保持 FAIL / DEFERRED / UNDETERMINED 的项**：见上列 5 + 5 + 1 共 11 项。特别地：
- `V1-1~V1-4` 属 §6 断言 6（R4，需**重写断言**而非改阈值），`V3-5` 属后续批次，均不得在本批次动；
- `V2-9` 是 subject 视角「② 正常」的硬绑定（`verdict.py:527-550`、`idle-r2/verdict-r3.md:78`），本地 h1.1 台架不可判定，不得提前判 PASS；
- `V3-6` 必须保持 DEFERRED（见下）；
- `V3-3` 必须保持 UNDETERMINED，不得因「看起来变好」改判 PASS，也不得改回 FAIL 掩盖样本不足。

**(c) 断言 13 的 DEFER 合规。**
- `web/e2e/test-camo-regression.cjs:64-76` 的 `defer()` 明确标注「Explicitly **NOT** a pass」；`idle-r2-gate.log:20` `DEFER 13 ... needs >=5 real reconnect samples in a >=250 s window; this idle window is 120s and no disconnect was manufactured`；`verdict.py:497-513` `len(gaps) < 5` 判 DEFERRED；`idle-r2/verdict-r3.md:47` 已论证「DEFERRED 与 N=0→UNDETERMINED 不冲突：本项是计划明确要求另开 ≥250 s 窗口的取证前提」。符合 §6「新增 13 条件 ≥5 次重连样本」与 §8「不得人为制造断连」，**合规**。

**(d) 断言 5 / 门 6 的 skip 合规。**
- `docs/CAMO-REMEDIATION-PLAN.md:144-157`：断言 5 归 **R3** 且须「先完成 P0′」；断言 6 归 **R4** 且要求「rewrite the assertion, do not just change a threshold」。`test-camo-regression.cjs:25-33` 的 `skip('5...', 'enable with C3.2')`、`skip('6...', 'enable with R4; rewrite the assertion, do not just change a threshold')` 及 `idle-r2-gate.log:21-22` 的 skip 与批次顺序一致，属「按计划延后打开」而非「放宽换绿」，**合规**。

**(e) 不允许宣布任何视角正常。**
- `verdict.py:527-550`：`DEFERRED → 未闭环`、`N/A` 缺三要素阻止正常、subject 下「② 正常」硬绑定 `V2-9` PASS；`:618-626` 与 `idle-r2/verdict-r3.md:73-81`：三视角全部适用项 PASS 且 DEFERRED 清零才可宣布正常、按负载剖面取证禁止拼接不同窗口的 PASS。当前 `5 FAIL + 5 DEFERRED + 1 UNDETERMINED`，`①未达标 / ②未闭环 / ③未达标`，**一律不得宣布正常**（`loop-round3.md:4` 亦已声明）。

**(f) 两处必须纠正的账目/披露问题（本轮新发现，属诚实性缺陷）。**

*问题 f-1：`loop-round3.md §10.3` 对 workspace 测试结果的记载与落盘日志不符，且漏记真实 FAILED。*
- 账目 `loop-round3.md:306-311` 写：「`wsnet-node` 全量 **233 + 4 + 2 全绿**；`carrier_fault` 15 例中 14 通过，`a_bodyless_http_200_without_an_authenticated_receipt_must_not_false_recover` 全量并行下 1 例失败（`healthy baseline never established its SSE owner`），**单跑通过**（14.29 s …）」。
- 落盘 `workspace-test.log` 实况：
  - `:978` `Running tests\carrier_fault.rs`、`:993` `test a_bodyless_http_200_without_an_authenticated_receipt_must_not_false_recover ... ok`、`:997` `test result: ok. 15 passed; 0 failed` —— 账目所称的那个失败用例**在这份日志里是通过的**，carrier_fault 全 15 绿。
  - `:1217` `Running tests\recovery.rs`、`:1223` `test zero_credit_backpressure_is_not_missing_data ... FAILED`、`:1254` `test result: FAILED. 6 passed; 1 failed`、`:2124-2125` `error: 1 target failed: -p wsnet-node --test recovery` —— **真正失败的用例是 `recovery.rs::zero_credit_backpressure_is_not_missing_data`，账目完全没有记载**。
- 该失败**与 R2 语义高度相关、且呈确定性模式而非 flake**：`:1236-1244` 的 `R06_HOLD_SAMPLE` 显示 `completed_rounds` 在 `elapsed_ms=1001→6010` 由 2 递增到 7（每秒 +1，正常 1 Hz proof round），随后在 `7012 / 8014 / 9016` **精确停在 7**；`crates/wsnet-node/tests/recovery.rs:1246-1249` 的 `last_complete_at.elapsed() <= Duration::from_secs(3)` 断言随之触发 `complete matching PAGECOMMIT proof stopped progressing during hold`。停发时刻 ~6 s 与 `IDLE_ENTER_MS=5000`（`liability.rs`）+ 1 个 round 高度吻合：zero-credit backpressure 下 `credit=0`、`consumed_offset` 停滞、无业务 record，`is_business_activity()` 不触发 → 进 Idle → 停发 proof round。测试本身还要求 `hold >= 13 s`、`completed_rounds >= +5`（`recovery.rs:1256-1258`），与 R2「Idle 停发 round」直接冲突。
- 处置：这属于**取证/披露诚实性问题**，须 (i) 单跑该用例确认是 R2 回归还是测试需按新相位适配；(ii) 修正后 `cargo test --workspace` 全绿；(iii) 在 `loop-round3.md §10.3` 如实登记失败用例名、所在文件、单跑结果与处置结论。当前状态为**阻断部署**。
- 诚实余地：不排除 `workspace-test.log` 与 §10.3 描述的是**不同次运行**（账目写于修正前、日志为最终一次）。但作为独立复核只能依据落盘证据：唯一落盘的 workspace 测试日志存在 1 个 FAILED，账目未如实反映，且该 FAILED 与 R2 直接相关——这本身就构成必须澄清并补证的缺口。

*问题 f-2：`loop-round3.md §10.4` 与落盘证据存在版本错位。*
- `loop-round3.md:317-319`「**C0/C1/C2/C3 集成测试尚未落盘**（Task#25）…… 留待下一轮与取证一并做」；`:322-325`「release 二进制未重建、camo 门断言 4 / 新增 13 未打开、无真实二进制抓包、无 `verdict.py r3` 重判、无独立复核，判定器账目原样不动 `out-loop-r2`」。
- 但 `workspace-test.log:1750-1756` 显示 `r2_dual_clocks.rs` 的 `c0/c1/c2/c3` **四例全部 ok**；用户任务亦把 `r2_dual_clocks.rs` 与 `idle-r2` 剖面列为本批次已落盘证据。
- 判定：「未做」是保守表述、不造成假绿，方向上不违铁律；但账目与证据对不上，须在账目中澄清时间线（§10 写于代码批次当时，取证/测试为后续轮次），否则读者无法判断「本批次到底做了什么」。属**非阻断但须补正**的一致性缺陷。

### 问题 6：部署上线前必补证据清单

#### A. 阻断部署（未全部闭环前不得上线）

1. **workspace 全量测试闭环并如实登记**（对应问题 5 f-1）。单跑 `zero_credit_backpressure_is_not_missing_data`，判定是 R2 引入的语义回归还是测试需按 Idle 相位适配；修正后 `cargo test --workspace` 全绿；把失败用例名、`recovery.rs`、单跑结果、处置结论写入 `loop-round3.md §10.3`。**当前 1 FAILED 且账目记错 = 阻断**。同时须回答产品问题：zero-credit backpressure（用户仍在等数据）被判 Idle 是否符合设计意图，若不符合，须在 `is_business_activity()` / Idle 判据中补「pending delivery debt / 未消费数据」而非放宽测试。
2. **§5 固定收尾的真实二进制端到端门**：部署 → 同一台架抓 ≥90 s → 出三视角表与 before/after 同口径重算 → 打开对应回归断言 → 提交 → 交独立只读 review（`CAMO-REMEDIATION-PLAN.md:129-140,161-168`）。当前 `idle-r2` 为 120 s MITM idle 剖面，`loop-round3.md:322-325` 又记「无真实二进制抓包、无 r3 重判」，二者须澄清并对齐到同一口径的完整收尾。
3. **`V1-5b` 临界值复采**：多轮 ≥120 s idle、增加连接与轮次样本（当前 `N=3`、`idles=[54049,31002,5]`、`0.523×`、余量 ~1343.5 ms），确认中位数稳定 ≥0.50×；不得凭单次临界值宣布 ① 静默维度闭环。
4. **active 剖面补足负载重采**：在 active 剖面取 `V3-1/V3-2/V3-3/V3-4`，使 POST 样本 `N >= 20` 让 `V3-3` 阈值物理可达、消除 `UNDETERMINED`；明确 `idle-r2` 的 `V3-2 PASS 0.24` 只是 idle 剖面参考值，**不得拼接进 active/验收闭环**（`loop-round3.md:47-63`、`idle-r2/verdict-r3.md:79-81`）。
5. **三端 + web 层定时上行源清零证据**：真实浏览器台架逐源确认 Idle 下伪装隧道内无定时上行，重点 `web/portal/main.js:1197` 的 5 s `refreshPeers → /api/peers`（不受相位门）、`session-link.js:153-165` 的 250 ms ticker、`wsnet-hub/src/server.rs:1014-1019` 的 SSE keepalive、`node.rs:52-62` 的第四 metronome；并补 **wasm 腿 / node supervisor / Hub supervisor 的反例测试**，把 C0–C3 从「2 个 Session 引擎 + 转写 gate」提升到真实三端运行（`r2_dual_clocks.rs:4-9,74-95`）。
6. **`liability_force_phase` 证据力边界声明**：部署收据须写明 C0–C3 只证明 session 引擎 issuance/attestor 语义，`force_phase` 绕过 `is_business_activity()`（`liability.rs` `phase_at()`、`engine.rs:5300-5329`）；「真实三端进入 Idle」须在真实 driver + 真实事件分类器下复现，不得引用 force 结果。
7. **Idle 可用性代价的部署收据逐字写明并修正措辞**：按问题 3(c) 把 `DESIGN.md:201` / `loop-round3.md:333` 的「Idle 期本端**无任何**判死路径」改为「主动探测式判死与全部绝对时间边界停摆、对端静默消失发现延迟无上界；但 `CarrierGone → Degraded → grace 10 s → give_up_degraded` 与 `SessionState::Closed` 被动路径仍在」。须包含 zero-credit backpressure 这类「用户仍在等数据却被判 Idle」的边界说明。
8. **账目一致性补正**：澄清 `loop-round3.md §10.4`（C0–C3 未落盘 / 无 r3 重判）与 `workspace-test.log:1750-1756`、`idle-r2` 证据的版本错位；确认 §10.3 更正后与日志一致。

#### B. 部署后下一轮补证（不阻断本批次上线，但须留在 DEFERRED 台账）

- `V3-6` / 断言 13：≥5 次真实重连、≥250 s 长窗口，验证重连间隔无稳定周期（Task#30，`loop-round3.md:320-321`）；90–120 s 窗口物理不可达。
- 断言 5（上行记录长度熵 ≥4 bit）：R3，且须**先完成 P0′** 持续活跃浏览基线后重定阈值；`V3-1` 现为 DEFERRED（`idle-r2/verdict-r3.md:34,45`），不得直接比较 §3.2 的 N=10 基线。
- 门 6 / `V1-1~V1-4`（ClientHello Chrome profile：1790–2125 B、18–19 扩展、GREASE、PQ）：R4，**重写断言**而非改阈值（`CAMO-REMEDIATION-PLAN.md:34,144-157`）。
- `V3-5`（每连接最大在途请求 >= 2）、`V3-4`（下行大响应 >5 KB / ≥102400 B / 峰值 ≥8000 B）、`V2-8`（第二会话 Bearer 样本）、`V2-9`（生产 h2 头形解密抓包，subject ② 正常硬绑定）：按各自批次补证。
- 是否给 Idle 挂独立宽松判死时钟：`DESIGN.md:201` 已列为「R2 后续裁决项」，本批次不改线格式/不新增定时器/不新增上行节拍，留待新设计批次裁决。
- `web/site/*/app.js` demo 站点定时器与伪装隧道链路的关系分类；Hub SSE keepalive 在长窗口证据中的方向标注。

---

## 3. 附：账目 25 项明细（修复前 → 修复后）

| 项 | 修复前 `idle` | 修复后 `idle-r2` | 变化归因 |
|---|---|---|---|
| V1-5 | PASS 20004 ms | PASS 31002 ms | R2 抖动生效（硬线均过） |
| **V1-5b** | **FAIL 0.337×** | **PASS 0.523×** | 量级贴近基线，但 N=3、临界 |
| V1-1/1-2/1-3/1-4 | FAIL | FAIL | 与 R2 无关（R4） |
| V3-2 | PASS 0.379 (N=29) | PASS 0.24 (N=25) | 均为 **idle 剖面**，不参与 active 闭环 |
| **V3-3** | **FAIL 14 (N=20)** | **UNDETERMINED 15 (N=16)** | **N<20 守卫，非真实改善** |
| V3-5 | FAIL | FAIL | 与 R2 无关 |
| V3-1/V3-4/V3-6/V2-8/V2-9 | DEFERRED | DEFERRED | 未闭环 |
| V2-7/V2-5c/V2-5d | N/A | N/A | 已裁决、计入 ② 风险台账 |
| 合计 | 10 PASS / 7 FAIL / 5 DEFERRED / 3 N/A | **11 PASS / 5 FAIL / 5 DEFERRED / 3 N/A / 1 UNDETERMINED** | 差额恰为 V1-5b、V3-3 两项 |

数据来源：`idle/verdict-r3.md:31-39`、`idle/verdict-r3.json`；`idle-r2/verdict-r3.md:15-39,61-64,68-71`、`idle-r2/verdict-r3.json`；`idle/http.log`、`idle-r2/http.log`（相邻请求间隔复算）；`idle-gate.log:19-21`、`idle-r2-gate.log:19-22`。

---

## 4. 复核边界声明

- 本次复核**严格只读**：未修改任何产品代码、测试、文档、判定器、判定产物或日志；唯一写入文件为本文。
- 所有结论均基于磁盘上已落盘的文件内容；对「账目描述的可能与日志为不同次运行」这类无法从落盘证据判定的情形，已按「存疑并须澄清」处理，未作有利或不利的推定。
- 本结论不替代 `docs/CAMO-REMEDIATION-PLAN.md:129-140` 规定的固定收尾与后续独立复核；补齐第 6 节 A 类条目后应重新提交复核。
