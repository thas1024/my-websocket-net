# 第 6 轮补充只读调研：三端 Idle 零上行反例测试的技术可行性

> **性质：只读技术调研留档**，不是验收判定、不是实施、不是复核报告。
> 不参与 `tmp/mitm/verdict.py` 的 25 项三视角判定；未改动任何产品代码、判定器、
> e2e 门、阈值、断言或超时；未拼接负载剖面；未宣布任何视角「正常」。
> 用途：供实施方（team lead）在 round6 独立复核裁定后撰写下一轮实施 spec。
> 与 `tmp/mitm/expert-review-round6.md` **严格分离**：本文件由实施方整理，
> 独立复核员未参与撰写，其裁定也不由本文件推定；本文件不构成验收证据。
> 总体裁定仍为 **NO-GO**（`tmp/mitm/loop-round3.md §10.12`）。

## 0 结论摘要

round4 §5.4 / round5 §6.4 反复点名的「补 wasm 腿 / node supervisor / Hub supervisor
的 Idle 零上行反例测试」至今全缺。两轮只读调研确认：这类测试**可以写，但代价与
证据力必须与验收口径严格区分**——

1. 三端在 Rust 集成测试里可用现有 `outbound` 通道断言「零 C>S 帧/字节」，
   **不需要为断言本身动产品代码**；
2. 但**让真实分类器自然进入 Idle** 有一个决定性障碍：时钟不可注入（§1）。
   不改产品就必须真实墙钟等待 ≥ `IDLE_ENTER_MS = 5_000` 静默 + ≥90 s 观察窗，
   慢且易 flaky；改产品则要在核心引擎加测试专用时钟钩子；
3. 现有 `r2_dual_clocks.rs` 用 `liability_force_phase` **绕过分类器**，只能证明
   「强制 Idle 之后」的行为，**不能**证「自然进入 Idle 且期间零上行」；
4. S6（`web/portal/main.js` 的 JS 轮询）三端测试**全都不覆盖**，只能靠真实浏览器
   + TLS MITM 解密 C>S 抓包；
5. 无论采用哪条路径，这类测试都只是**补充单元 / 集成证据**，硬验收线仍是
   「真实二进制 + TLS MITM 抓包」（`docs/CAMO-REMEDIATION-PLAN.md:6,155`；
   `tmp/mitm/loop-round3.md:3,251`）。**不得拿单测换绿**。

## 1 决定性前提：墙钟不可注入（已逐行核验）

| 事实 | 位置 |
|---|---|
| `LiabilityRuntime::now_ms()` = `self.started.elapsed().as_millis()`，`started: Instant::now()`，**真实墙钟、无注入点** | `crates/wsnet-session/src/engine.rs:2930-2937` |
| `liability_note_business_activity()` / `liability_phase()` 均读该 `now_ms()` | `engine.rs:5320-5324`、`engine.rs:5335-5341` |
| `liability_tick(now_ms)` 只推进 proof / debt / phase flags，不改时间基准 | `engine.rs:5614` |
| 浏览器出口 `tick(&self, _now_ms: u64)` **忽略入参**，改读 `handle.liability_now_ms()` | `crates/wsnet-web/src/session.rs:283-304` |
| `Clock` trait 只服务 `ClientHandshake`，不服务 liability 循环 | `crates/wsnet-web/src/clock.rs:10-15`、`client.rs:50` |
| 进入 Idle 需静默 ≥ `IDLE_ENTER_MS = 5_000` ms | `crates/wsnet-session/src/liability.rs:78` |
| 且须 `!outstanding_round && !pending_control && !business_state_active` | `liability.rs:2996-3015` |

⇒ **不动产品代码时，纯虚拟毫秒步进无法让真实分类器自然进 Idle。**

## 2 三条可选路径（成本 / 风险对比）

| 路径 | 做法 | 代价 | 证据力边界 |
|---|---|---|---|
| **A 真实墙钟** | 注入一次业务活动（`SessionEvent::Data` / `Open`，经 `handle.feed()` 或 `liability_note_business_activity()`）→ 停业务 → 每 250 ms `sleep` 并 `liability_tick(handle.liability_now_ms())`（**须用引擎 now 保持 epoch 一致**）→ 静默 ≥5 s 后 `liability_phase()` 自然转 Idle → 观察 ≥90 s 零帧 | 单测 ≥95 s、三端串行 ≥5 min；依赖 sleep 精度，易与 250 ms 驱动周期 / 505 ms 容差耦合而 flaky | 自然进 Idle，是**补充集成证据**；仍非真实二进制抓包 |
| **B 改产品加测试时钟** | `engine.rs:2930` 的 `started: Instant` 旁加 `test_now_ms: Option<u64>`；`now_ms()` 改 `test_now_ms.unwrap_or_else(\|\| elapsed)`；`impl SessionHandle` 加 `#[doc(hidden)] pub fn liability_test_set_now_ms(&self, now_ms: u64)` | **动核心引擎**，引入测试专用分支到生产代码；需评估对 `Instant` 其它用途的影响 | 同 A，且多一层「测试钩子是否改变行为」的质疑 |
| **C 沿用 force_phase**（现状 `r2_dual_clocks.rs`） | `liability_force_phase(Some(LiabilityPhase::Idle))` 后断言 | 零成本，现成 | **绕过真实分类器**，只证「强制 Idle 之后」；`gate()` 亦为转写（`:74-95`）；**不得作为验收证据**（`uplink-source-audit.md:117`、`loop-round3.md:444-446`） |

**实施方倾向**：若 round6 裁定必须补，优先 A（不改产品），并把「≥90 s 真实墙钟」
的 flake 风险如实登记；B 只在 A 被证明不可稳定执行时才提上议程，且需单独评审。

## 3 三端上行源定位（第一轮调研，已核验）

| 端 | challenger / 相位门 | keepalive / 驱动 | 分类器 | attestor |
|---|---|---|---|---|
| 原生 Node | `wsnet-node/src/hub.rs:2409-2423`（门 `:2411` `phase==Active`、`:2421` `flush_uplink`） | `hub.rs:1703-1845`（20 s 仅 Active `:1783`、黑洞 `!idle` `:1845`、Idle 45–75 s 抖动 `:1802-1820`）；supervisor 第四节拍 `node.rs:799-848`（`:830-832` 跳 `health_check` `:833`） | `hub.rs:2789` | `hub.rs:2882-2889` |
| Hub supervisor | `wsnet-hub/src/hub.rs:3005-3008`（门 `:3007`） | 250 ms 驱动 `hub.rs:1980-2009`、`:154`；505 ms `hub.rs:3818-3825` | `hub.rs:2844-2847` | `hub.rs:2934-2943` |
| 浏览器出口 wasm | `crates/wsnet-web/src/session.rs:283-304`（门 `:290-295`、issue `:299`） | JS ticker `web/portal/session-link.js:34,153-165`（250 ms 只入队） | `session.rs:208-215` | `wasm_bindings.rs:344-354` |
| 核心 | `liability.rs:2891` `LiabilityPhase` | `engine.rs:5335` `liability_phase()`、`engine.rs:6074` | `engine.rs:547` `is_business_activity()`（显式排除 control / liability） | — |

Idle 期间必须关闭的上行源：S1 Node issuance、S2 Hub 反问（否则 Node attestor 1 Hz 应答）、
S3 wasm tick、S4 20 s 探测、S6 `web/portal/main.js` 的 `/api/peers`。

## 4 覆盖矩阵

| 测试 | S1 | S2 | S3 | S4 | S6 |
|---|:--:|:--:|:--:|:--:|:--:|
| `crates/wsnet-web/tests/r2_wasm_idle_uplink.rs`（拟新增） | — | — | ✓ | — | — |
| `crates/wsnet-node/tests/r2_node_supervisor_idle.rs`（拟新增） | ✓ | — | — | ✓ | — |
| `crates/wsnet-hub/tests/r2_hub_challenger_idle.rs`（拟新增） | — | ✓ | — | — | — |
| `web/e2e/test-camo-regression.cjs` 加真实浏览器 `/portal/` 腿 | — | — | — | — | ✓ |

注：Node 测试若只跑 `node.rs:799-848` 循环而不跑真实 driver，会从 S1+S4 退化为仅 S4。
S6 是 JS 层定时器，不经 `LiabilityPhase`，Rust 单测 / 集成测试**结构上不可能**覆盖。

## 5 现有测试设施（可直接复用）

- `crates/wsnet-session/tests/r2_dual_clocks.rs`：`pair()` `:45-67`、`drain()` `:69-72`、
  `exchange()` `:100-133`（已用 `outbound.try_recv()` 数上下行包）、`:210-225`
  `uplink_envelopes` 计数断言；`liability_force_phase` 出现在
  `:146/148/205/207/241/243/276/277`（即路径 C）。
- `crates/wsnet-node/tests/support/mod.rs`：`StubConfig` `:38`、
  `silent_after_auth()` `:132`、`Observed` `:154-171`（`AtomicUsize` 范式 `:168-170`）、
  `StubHub::start()` `:195` / `transport()` `:220` / `endpoint()` `:231` / `url()` `:241`、
  `StubNetwork::new()` `:253`、stub attestor `:510-518`、`write_frame` `:643` /
  `read_frame` `:653`、`within` `:670` / `wait_for` `:678` / `free_port` `:689`。
- `crates/wsnet-web/tests/handshake_roundtrip.rs:39-58`：`ClientHandshake::new(.., &StdClock, ..)` 范式。
- `web/e2e/test-camo-regression.cjs`：spawn 真 `wsnet.exe` `:77,360,371`、TLS MITM `:126`、
  解密数组 `mitm.requests` `:125,383,389`；`web/e2e/lib/camo-export.cjs` 产 `http.log`。
- 现状缺口：无 `wire.log`、无「Idle 上行计数」专用 hook、无浏览器级抓包门。

## 6 产品 hook 判定

- **不改产品即可断言零上行**：`Session.outbound` 是 pub（`engine.rs:1232`），
  `try_recv()` 可数帧/字节；`BrowserClient::pump()` / `poll_outgoing_all()`
  （`wsnet-web/src/session.rs:185-191`）已有该 API；`r2_dual_clocks.rs:219-220` 已证可行。
  局限：`outbound` 是**已加密 envelope**，无法按 `MessageKind` 分类，只能数帧/字节。
- **必须动产品（均可用路径 A 或间接证明规避）**：
  1. 虚拟时钟注入（§2 路径 B，改 `engine.rs:2930-2937` + `impl SessionHandle`）；
  2. `node.rs:833` `health_check()` 无计数 → 最小加
     `pub supervisor_probe_count: Arc<AtomicUsize>`（范式 `node.rs:283,408,1133-1135,1387-1397`），
     于 `:830` 附近递增并暴露 snapshot；或退用 `StubCarrier`（`support/mod.rs:562`）/
     `write_frame`（`:643`）在 stub 侧间接断言「无 20 s POST 串」。
- 分类：**新增测试** = 三个 `tests/*.rs`；**需动产品** = 仅上述 ①②（可规避）。

## 7 易踩的坑（写 spec 时逐条守住）

1. **attestor 四处无条件应答** → 单侧停发只是把 1 Hz 从「client 问」变成
   「Hub 问 + client 答」；禁止写「≤12 s 关闭」这类旧规格断言
   （`r2_dual_clocks.rs:11-19,186-188`）。不得注入 `LiabilityPing` 做「探测」，
   其应答帧应计入违规上行而非噪声。
2. **control 误算业务活动**会把相位重置回 Active，必须走
   `engine.rs:547` 的真实 `is_business_activity()`。
3. **保活必须 legacy `Ping`（空 metadata）**：`engine.rs:5216-5230` `send_ping()` 用
   `crate::message::empty_metadata()`；它由 driver 层 45–75 s 抖动
   （`wsnet-node/src/hub.rs:1802-1820`）发起，**不在 session 引擎层**。只驱动 `tick()`
   的测试可断言窗口零帧；跑真实 driver 的测试须把空 metadata Ping 列白名单或取 <45 s 窗口。
4. **wasm 特有**：`wasm_bindings.rs:340-343` 收到 `SessionEvent::Ping` 会
   `send_pong()` 产生上行 Pong，Idle 窗口内不得 feed Ping。
5. **两个 250 ms 驱动周期绝对不动**（`wsnet-node/src/hub.rs:99` / `wsnet-hub/src/hub.rs:154`），
   505 ms 容差由其相加；20 s / 黑洞 / stall 靠加相位条件解耦，不改数值。
6. 进入 Idle 前须用 attestor 完整结算在途 round，令 `current_round=None`
   （`liability.rs:2996-3015`），否则 `outstanding_round` 会一直把相位钉在 Active。

## 8 口径边界（不得外推）

虚拟时钟 / 手动推进 / stub carrier 仍是**进程内模拟**：看不到真实 TLS / HTTP 封装、
JS portal 定时器、部署侧浏览器。`r2_dual_clocks.rs` 更进一步只是转写 `gate()`
并用 `force_phase` 绕过分类器。故三端新测试**仅作补充单元 / 集成证据**，
不得单独宣称验收通过、不得拿单测换绿、不得放宽任何断言 / 阈值 / 超时。
硬验收线始终为「真实二进制 + TLS MITM 抓包」，S6/S7 尤其必须以真实浏览器
打开 `/portal/`、Idle ≥120 s 的解密 C>S 证据为准
（`tmp/mitm/uplink-source-audit.md:68`：(i) `/api/peers` 请求数为 0，
或 (ii) 部署侧「测量期间绝不打开 portal UI」的配置 / 进程证据）。

## 9 待 round6 独立复核裁定的事项（本文件不预判）

1. 下一轮顺序中，三端反例测试是否优先于 A-5 加载期刷新的产品整改；
2. 是否允许用「调整 Idle 窗口起点 / 窗口定义」代替改产品达成 S6/S7 字面 0；
3. S6/S7 的 (ii) 运维硬证据路径在 round4 §5.4 / round5 §6.4 语境下是否仍成立；
4. 若批准补三端测试，采用路径 A（真实墙钟、不改产品）还是允许路径 B（动核心引擎加时钟钩子）。

> 裁定仍以 `tmp/mitm/expert-review-round6.md` 为唯一依据；在本文件落盘时该报告尚未产出。
