# 周期 / 定时上行源审计（R2 空闲伪装捕获 · 部署收据附件）

> **性质**：只读研究 + 本文件一份新报告。核验对象仅为磁盘上的文件；**未运行任何 build、未运行 e2e / camo gate、未修改除本文件外的任何文件**。
> **基准 GROUND TRUTH**：`tmp/mitm/expert-review-round3.md` §4(b)（行 108–124）。
> **被审抓包**：`tmp/mitm/out-loop-r3/idle-r2/http.log`。来源确认：`tmp/mitm/out-loop-r3/idle-r2-gate.log` 首行 `=== camo regression gate: 21 decrypted requests ===`，且末尾 `=== exported capture evidence: ...\idle-r2 ===`，即由 `web/e2e/test-camo-regression.cjs`（`CAMO_EXPORT_DIR`）导出，窗口 120 s。
> **方向口径**：本捕获中 C = 原生 `wsnet run` 客户端，S = `wsnet hub serve`；`dir:"C>S"` 为上行，`dir:"S>C"` 为下行。

---

## 0. 结论摘要

1. **关键问题（Q2）**：`test-camo-regression.cjs` **既不加载 `web/portal/main.js`，也不打开 portal UI，甚至不驱动扩展/标签页**；它启动的是原生二进制 `wsnet run`（SOCKS→隧道客户端）。因此 5 s `/api/peers` 轮询属于 **(a) 完全在该测试台架之外**，而不是 (b) 存在但被抑制。该结论有双重硬证据：gate 内无浏览器进程，且 `http.log` 中 `/api/peers` 出现 **0 次**、`/portal/*` 出现 **0 次**。
2. round3 §4(b) 把「该抓包窗口没有 5 s `/api/peers` 序列」列为「只能说明本轮 MITM 抓包未包含 portal UI 的 peers 轮询」——本审计进一步坐实：不是「未包含某次轮询」，而是**该 harness 在结构上永远不可能产生这条请求**（无浏览器、portal JS 从不执行）。
3. 三个 Rust challenger 的相位门均**真实存在且核验通过**（行号有小幅偏移，见 §3）。Node supervisor 第四节拍源已按 Idle 分支关闭。Hub SSE keepalive 为下行。demo 站点定时器全为本地 DOM 更新、无网络调用。
4. **仍未被相位门覆盖的真实上行源只有一个**：portal 的 5 s `fetch('/api/peers')`（浏览器→Hub HTTP），它不经 `LiabilityPhase`。其是否被处置、是否被任何测试覆盖，磁盘文件上均**无证据**；不能从「本窗口无此请求」推断「生产测量窗口无此请求」。

---

## 1. 关键问题（Q2）：camo gate 是否加载 portal / 5 s 轮询是否在台架内

**结论：(a) 完全在测试台架之外。**

`web/e2e/test-camo-regression.cjs` 的浏览器 / 页面装配事实：

- 顶部注释 `:1-9`：拓扑是 `wsnet run (native client) --TLS--> mitm :0 --plain--> wsnet hub serve :0`，MITM 只解密并转发请求行/头。
- 依赖 `:53-70`：`node:child_process / fs / http / net / path / tls / crypto`，可选 `./lib/camo-export.cjs`。**无 `puppeteer` / `playwright` / `chrome-launcher` / `newPage` / `page.goto` / `browser`**；全文件对 `Chromium` 的命中仅为 `:41` 注释里的 UA 说明文字，并非启动浏览器。
- 唯一的进程派生 `:322` `spawn(EXE, ['hub','serve',...])` 与 `:333` `spawn(EXE, ['run',...])`，`EXE` 默认 `target/debug/wsnet.exe`（`:62`）。**没有浏览器进程**。
- MITM 解密样本来源 `:88-197`：只有 `clientSocket` 上行字节进入 `requests`（`:131-134`）；`requests` 即后续全部断言与导出 `http.log` 的数据源。
- 客户端配置 `:310-320`：`[transport] page_load_prefix = true`（`:318`）——原生客户端为伪装「一次页面加载」而抓取壳资源（`/`、`/style.css`、`/app.js`、`/favicon.ico`），**没有 JS 引擎执行这些脚本**。
- 访问 `/portal/` 的仅有 `:230-252` `probe()` 与 `:257-270` `rawProbe()`，且 `:227-229`、`:255-256` 明确写「go straight to the Hub's plain listener, **NOT through the mitm**」「so it never enters the decrypted client-traffic sample」。它们是 `http.request`（`:232`、`:259`），只把响应体读成字符串（`:244-246`），**不解析 HTML、不加载 `main.js`、不执行任何 JS**。`rawProbe('/portal/')` 另见 `:581`、`:586`（断言 15）。

因此：portal 页面 `/portal/`（`crates/wsnet-hub/src/server.rs:114-116` 路由到 `portal_index` / `portal_file`）从不在此 harness 中被浏览器打开，`web/portal/main.js` 的 `setInterval(refreshPeers, ...)` 从不运行。

补充对比：`web/e2e/` 下确有会启动浏览器并访问 `/portal/` 的其它门（`browser-via-tunnel.cjs`、`test-hub-portal.cjs`、`test-portal-bootstrap.cjs`、`test-arm-protocol.cjs` 等），但它们**不是**产出 `idle-r2/http.log` 的空闲剖面的门，本审计未运行、也不据其推断。

**http.log 侧反证**：`grep -c "api/peers" → 0`，`/portal/*` 亦为 0（见 §4）。与 round3 §4(b) 的 `N_req=21`、`max_gap=54.052 s` 一致。该 54 s 空档**不是**任何门把 `/api/peers` 关掉的结果，而是「这条请求在本 harness 里根本没有产生者」。

---

## 2. 逐源核验（Q1 验证 + Q3 分类）

分类定义：`uplink C->S` / `downlink S->C` / `local-only (no network)` / `not part of tunnel`。

| # | 源 | 位置（核验后行号） | 方向分类 | 相位门 | Verdict |
|---|---|---|---|---|---|
| S1 | Node challenger issuance | `crates/wsnet-node/src/hub.rs:2409-2423` | uplink C->S | **是**，`liability_phase()==Active`（`:2411`）；满足才 `flush_uplink()`（`:2421`） | 已门控 ✓ |
| S2 | Hub challenger issuance | `crates/wsnet-hub/src/hub.rs:3005-3008`（`if` 条件），注释 `:2994-3004` | downlink S->C（Hub→Node 挑战）；关闭它是抑制 Node attestor 1 Hz **上行**应答的前提（round3 §4(a) `:109`） | **是**，`liability_phase()==Active`（`:3007`） | 已门控 ✓ |
| S3 | Web / wasm challenger | `crates/wsnet-web/src/session.rs:283-295`：`tick()` `:283`、`liability_tick` `:285`、R2 注释 `:286-289`、**门 `:290-295`**（`!active \|\| proof_expired \|\| phase!=Active → return`） | uplink C->S（browser-exit 腿） | **是**（`:290-295`） | 已门控 ✓ |
| S4 | Node supervisor「第四节拍源」 | `crates/wsnet-node/src/node.rs:52-62`（自陈 "the **fourth** metronome"）、`:799-848` | uplink C->S（原固定 20 s 认证 POST 串） | **非 `LiabilityPhase` 门**，而是显式 Idle 分支：`idle = liability_phase()==Idle`（`:808`）、Idle 用 `jittered_supervisor_probe()` 45–75 s（`:809-813`）、`if idle { continue }`（`:830-832`）在 `health_check()`（`:833`）**之前**跳过 | Idle 下不发探测 ✓；范围常量 `wsnet-session/src/liability.rs:82,84` = 45 / 75，证实 45–75 s |
| S5 | Hub SSE keepalive | `crates/wsnet-hub/src/server.rs:778-786`（`keepalive_delay()`，BASE=25 + `%11` → **25–35 s**）、`:1014-1019`（`Bytes::from_static(b": keep-alive\n\n")`，元组含 `downlink` 见 `:1017`）、注释 `:765-777`（`:775` "Only this carrier is jittered"） | **downlink S->C** | 不适用（非上行，无需相位门） | 不构成上行节拍源 ✓ |
| S6 | **Portal peers 轮询** | `web/portal/main.js:995`（`PEERS_INTERVAL_MS=5000`）、`:997-1051`（`fetch('/api/peers',{...})` 在 `:1003`）、`:1196`（`if(!rememberedConfig()?.gateKey) refreshPeers();` 启动即一次）、`:1197`（`setInterval(refreshPeers, PEERS_INTERVAL_MS)` 顶层无条件） | **uplink C->S**：浏览器→Hub 的 `GET /api/peers`（Hub 路由 `server.rs:102`、handler `:2099`；注释 `:1001-1002` 明示不是 `/portal/api/peers` 静态文件） | **否，完全不经 `LiabilityPhase`** | **关键未处置风险**，见下 |
| S7 | Portal / 扩展 wasm ticker | `web/portal/session-link.js:34,153-165`；`web/extension/shared/session-link.js:34,153-165`（`TICK_MS=250`，`session_tick(Date.now())` + `this.pump()`）；`web/README.md:409`「`session_tick` only *queues* the frames」 | **local-only (no network)** 驱动 tick；JS 自身只入队帧、不发送 | ticker 自身**无**相位门；真正的网络出口由 S3 的 Rust `tick()` 相位门把关 | 设计预期；但**无反例测试**证明 wasm 腿 Idle 零上行 |
| S8 | Portal 后台轮询 `startBgPoll()` | `web/portal/main.js:746-757`（每 2000 ms `armCtl({op:'session.status'})`，`:747` 有 `if(bgTimer) return`、`:749` 需 `canRunInBackground()`）、`web/portal/arm.js:60-61`（`window.postMessage`）、`:68`（`armCtl`） | **local-only (no network)**：页面→扩展/service worker 的 `window.postMessage` 控制消息 | 不适用 | 非上行 ✓（round3 归类正确） |
| S9 | Demo 站点定时器 | `web/site/ai-relay/app.js:52`(setTimeout 1400)、`:64`(setInterval 30000)；`web/site/cdn/app.js:15`(7000)、`:21`(15000)；`web/site/netdisk/app.js:51`(setTimeout 1200)；`web/site/forum/app.js:10`(setInterval 9000) | **local-only (no network) / not part of tunnel**：全为 `textContent`、属性、`clipboard`、点击回调 | 不适用 | 纯 DOM；`grep` 全 `web/site/` 无 `fetch/XHR/WebSocket/EventSource/sendBeacon/.src/location` 任何网络调用 ✓ |
| S10 | 隧道上行载体 `POST /api/events`（补充实证） | `http.log`（非源码；见 §4） | uplink C->S | 由 S1–S4 的相位 / 驱动控制 | 窗口内 16 次，gap 由 ~1 s 过渡到 15.5 / 37.5 / 54.0 s 抖动（与 R2 Idle 一致，**但属「与预期一致」而非独立证明**） |

### S6 的关键补充（须写进收据）

- `PEERS_INTERVAL_MS` **确为 5000**，ground truth 无误；`setInterval` 在 `:1197` 为**顶层无条件**注册，另 `:1196` 有一次启动即触发。
- `refreshPeers()` 的 `fetch('/api/peers')`（`:1003`）在函数 `try` 顶部**无任何前置 return**；`:1008-1033` 的 `return` 只处理**响应**（404 / !ok），**不抑制请求本身**。
- 因此即使 `server.gate.expose_peers = false`（默认，`wsnet-config/src/lib.rs:1364`、`wsnet-hub/src/gate.rs:238`），Hub 不挂载 `/api/peers` 路由（`server.rs:102` 由 `hub.gate().peers_active()` 控制）并返回 404，**浏览器侧每 5 s 的请求仍照常发出**。「开关关闭 ⇒ 无轮询」是错误理解；开关只改变响应内容，不改变上行节拍。
- 结论：`main.js` 一旦在真实浏览器中被打开且页面存活，即产生一条 **不经相位门、不受本仓任何 Rust 相位逻辑约束、固定 5 s** 的浏览器→Hub HTTP 上行。

### 证明「零空闲上行」所需证据（逐源）

- **S1–S3**：真实 driver + 真实 `SessionEvent::is_business_activity()` 分类器（**不得**用 `liability_force_phase`，见 §5 / round3 §4(d)）下，三端各自进入 Idle，且出站队列字节计数为 0；外加一条解密 C>S 长窗口抓包。
- **S4**：`node.rs:799-848` 真实 supervisor 循环在 Idle 下 `health_check()` 调用次数 = 0 的测试，以及解密日志中无 20 s POST 串、仅 45–75 s 抖动唤醒。
- **S6 / S7（浏览器腿）**：**一条用真实浏览器打开 `/portal/`、在 Idle 状态持续 ≥120 s 的解密 C>S 抓包**，且须显示 (i) `/api/peers` 请求数为 0，或 (ii) 部署侧「测量期间绝不打开 portal UI」的配置/进程证据。**这两类证据在磁盘文件上均不存在**，故 S6 对真实浏览器部署的污染程度**不可从磁盘证明**。
- **S5 / S8 / S9**：为下行或本地消息/纯 DOM，不构成上行；只需在台架说明中显式排除即可，无需零上行证明。

---

## 3. GROUND TRUTH 更正（Q1）

| # | round3 原文 | 核验结果 | 性质 |
|---|---|---|---|
| C1 | `crates/wsnet-hub/src/hub.rs:2994-3007` 为相位门 | **门的实际 `if` 条件在 `:3005-3008`**（`entry.handle.liability_active() && !tick.proof_expired && entry.handle.liability_phase()==Active`）；`:2994-3004` 是解释性注释。结论不变（已门控），仅为行号精度更正 | 行号偏移 |
| C2 | `crates/wsnet-web/src/session.rs:286-289` 为相位门 | `:286-289` 是 R2 注释；**门是 `:290-295` 的提前 `return`**；`tick()` 在 `:283`、`liability_tick` 在 `:285`。结论不变 | 行号偏移 |
| C3 | `crates/wsnet-hub/src/server.rs:770-777` 为 `keepalive_delay`、25–36 s | `:765-777` 是文档注释；**函数本体 `:778-786`**。精确范围 `25 + (nanos/1000)%11` ∈ **25–35 s**，非 25–36 s；且注释 `:770` 自称 "25–30 s"，三者互不一致。方向仍为 **downlink S->C**，结论不变 | 行号 + 数值精度 |
| C4 | `PEERS_INTERVAL_MS=5000`、条件/禁用待核 | **核验无误，确为 5000**；`setInterval` 顶层无条件；`fetch` 无前置抑制；`expose_peers=false` 只改响应不改请求（见 §2 S6）。**新增**：`:1196` 启动即一次 `refreshPeers()` | 无错 + 补充 |
| C5 | `web/site/{ai-relay,cdn,netdisk}/app.js` | **遗漏 `web/site/forum/app.js:10`（setInterval 9000）**；四个站点定时器已逐一核验，均为本地 DOM、无网络调用 | 遗漏补全 |
| C6 | `http.log` `N_req=21`、`max_gap 54.052 s` | **完全一致**：21 条 `C>S request`、max_gap 54052 ms、gaps 末段 `[15515, 37525, 54052]`；`t_ms` 确为时间戳字段。`grep -c api/peers = 0` | 确认无误 |

---

## 4. `idle-r2/http.log` 请求路径分布（Q4）

字段 `t_ms` 为时间戳；共 42 行 JSON，其中 `dir:"C>S" && kind:"request"` = **21 条**（与 verdict 的 `N=21` 一致）。

| 次数 | 方法 | 路径 |
|---:|---|---|
| 16 | POST | `/api/events` |
| 1 | GET | `/` |
| 1 | GET | `/style.css` |
| 1 | GET | `/app.js` |
| 1 | GET | `/favicon.ico` |
| 1 | GET | `/api/stream` |

- **distinct paths = 6；`/api/peers` = 0；`/portal/*` = 0。**
- `t_ms` 范围 1310 → 112954（span 111644 ms）；`max_gap_ms = 54052`（54.052 s）；全部 gaps_ms = `[6,3,3,12,9,4,10,240,3,1002,4,1007,3,1007,239,769,231,15515,37525,54052]`。
- 时间线：壳加载 4 条（1310–1322）→ `/api/stream` 与早期 `/api/events`（~1 s 间隔的 Active 活动，1334–5862）→ 三条大空档 `21377 / 58902 / 112954`（Idle 抖动）。
- 实证解读：`/api/events` 是本窗口唯一的隧道上行载体记录；**不存在 5 s 周期序列**，与 round3 §4(b) 一致。但须强调：这是「本 harness 无 portal 浏览器」的结果，**不能**外推为「生产浏览器部署的空闲窗口也无 `/api/peers`」。

---

## 5. 反例测试缺口（Q5，仅评估，不写测试）

现有唯一 Idle 相关测试：`crates/wsnet-session/tests/r2_dual_clocks.rs`。其 `:4-9` 自陈「drive **two real `Session` engines** … No carrier, no socket … only the driver's issuance *condition* is transcribed below」；`gate()`（`:74-95`）是**转写**产品 issuance gate，而非调用真实 driver；C0（`:142-194`）用 `liability_force_phase`（test-only，绕过 `is_business_activity()` 分类器，round3 §4(d) `:136-138`）。C0–C3（`:142`、`:202`、`:238`、`:269`）只证明 **session 引擎层** issuance / attestor / ProofClock 语义。全仓 `grep -rln "LiabilityPhase::Idle\|liability_force_phase" crates/ --include=*.rs` 在测试文件中**仅命中 `r2_dual_clocks.rs`**，其余命中均为生产 `src/`。

| 腿 | 需要的具体测试文件 / 函数（建议命名） | 须断言 | 现有测试是否覆盖 |
|---|---|---|---|
| (i) wasm 腿 | 新增 `crates/wsnet-web/tests/r2_wasm_idle_uplink.rs`，函数如 `wasm_session_tick_pump_emits_zero_uplink_when_idle()`：实例化真实 `BrowserClient` / `wsnet-web/src/session.rs::tick()`，按 250 ms 驱动 `session_tick`+`pump` 跑满 ≥90 s Idle 窗口，统计出站通道字节 = 0 | Idle 下 `tick()`/`pump()` 零上行帧 | **否**。`crates/wsnet-web/tests/handshake_roundtrip.rs`（`handshake_and_bidirectional_records` 等）与 `hub_handshake.rs`（`browser_core_authenticates_against_a_real_hub` 等）仅覆盖握手 / 双向 record / 错误 PSK；`grep` 无 `session_tick` / `liability_phase` / `Idle` |
| (ii) node supervisor | 扩 `crates/wsnet-node/tests/supervisor.rs` 或新增 `r2_node_supervisor_idle.rs`，函数如 `idle_supervisor_skips_health_check_and_20s_probe()`：驱动 `node.rs:799-848` 真实循环进入 Idle，断言 `health_check()` 调用数 = 0、无 20 s 认证 POST 串、仅 45–75 s 抖动唤醒 | Idle 下第四节拍源不发探测 | **否**。`supervisor.rs` 现有函数 `a_closed_hub_session_is_re_established_by_the_supervisor`(`:423`)、`a_dead_hub_is_reconnected_by_the_supervisor`(`:497`)、`a_new_flow_fails_over_to_the_second_hub`(`:637`) 全为 §5.5 重连/故障转移；`grep` 无 `idle`/`health_check`/`probe`/`liability_phase` |
| (iii) hub supervisor | 新增 `crates/wsnet-hub/tests/r2_hub_challenger_idle.rs`，函数如 `idle_hub_challenger_issues_no_round()`：驱动 `wsnet-hub/src/hub.rs:3005-3008` 真实 250 ms challenger 在 Idle 下运行，断言 `liability_issue_round` 次数 = 0、无出站挑战 | Idle 下 Hub 独立 challenger 零发 round | **否**。`crates/wsnet-hub/tests/r16_vertical.rs`（注释 `:32-33` 引用 challenger）与 `tests/hub.rs`（`assert_idle_carrier_ends_on_supersession` 等）跑真实 Hub / recovery supervisor，但 `grep` 无 `LiabilityPhase::Idle` / `liability_force_phase`、无「Idle 零上行挑战」断言；其 "idle" 均指**空闲 carrier 的 EOF/取代**，非 `LiabilityPhase::Idle` |
| (iv) 浏览器 / portal 腿（本轮新增风险） | 新增浏览器级门（如 `web/e2e/test-portal-idle-uplink.cjs`），用 puppeteer/playwright 打开 `/portal/`，在 Idle 期间抓 ≥120 s 解密 C>S，断言 `/api/peers` 请求数；或在部署收据中给出「测量期间不打开 portal UI」的运维证据 | 5 s 轮询是否污染真实浏览器空闲剖面 | **否**。camo gate 无浏览器（§1）；其它浏览器门不产出空闲剖面证据且本审计未运行 |

**共同边界**：以上任何测试若用 `liability_force_phase` 构造 Idle，均只能证明「被强制置为 Idle 后」的行为，**不能**证明「真实事件流下三端一致进入 Idle」（round3 §4(d)）；须用真实 `is_business_activity()` 静默期触发 Idle。

---

## 6. 部署收据须写明的边界（不可从磁盘证明的事项）

1. **不可证明**：「生产/真实浏览器部署中，空闲窗口不存在 `/api/peers` 5 s 上行」。磁盘只显示 `main.js` 内含无条件 5 s 轮询且不经相位门；是否有浏览器打开 portal、运维是否在测量期间关闭该页面，属**运行/运维事实**，文件上无证据。round3 §4(b) `:124` 的措辞（「真实浏览器台架若同时打开 portal UI，5 s 轮询会污染 idle 剖面」）是**条件性风险陈述**，本审计确认其成立，但不把它升级为「已发生」或「已被排除」。
2. **不可证明**：`idle-r2/http.log` 的 54 s 空档「证明」了浏览器腿零上行。它只证明**该原生客户端 harness 的 21 条上行**里没有 5 s 序列。
3. **可写入收据的确定项**：S1–S4 已门控 / 已按 Idle 分支关闭；S5 下行、S8 本地消息、S9 本地 DOM，均非上行；S6 为**唯一**未被相位门覆盖、结构上与本仓 Rust 相位逻辑解耦的定时上行源，且被 `test-camo-regression.cjs` 的台架范围**完全排除**（非抑制）。
4. **建议处置方向（供 lead 决策，非本审计改动）**：要么在真实浏览器空闲剖面门中显式加入 portal 打开场景并给出 `/api/peers` 计数证据；要么在部署收据中把「空闲静默指标」的适用范围限定为**未打开 portal UI 的 `wsnet run` 原生客户端**，避免把该结论外推到浏览器扩展/portal 腿。

---

*本文件为唯一新增/改动文件。所有行号均为核验当日磁盘内容；未运行 build、未运行 e2e、未修改任何源码或日志。*
