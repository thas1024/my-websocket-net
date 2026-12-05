# 第 3 轮循环验收：复核结论消化、裁决与尺子校准

> **文档导航（2026-11-08 整理：仅加索引与统一标题层级，正文一字未改）**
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

日期：2026-11-06。协议不变：修复 → 真实二进制抓包 → 同口径重判 → 独立专家复核 → 缺陷清单 → 再修复。
**本轮不宣布任何视角「流量行为验收正常」。**

## 1. 本轮输入

- 第 2 轮独立复核 `tmp/mitm/expert-review-round2.md`（253 行 / 33,838 B，含 §13 增补 v1.1）：总体**未达标、循环继续、不可停止**；不宣布 ①/②/③ 任一视角正常。
- 第 2 轮自动判定 `tmp/mitm/out-loop-r2/verdict.json` = `10 PASS / 7 FAIL / 5 DEFERRED / 3 N/A`，①未达标 ②未闭环 ③未达标。
- `r2-scope` Task#9（R2 dual clocks 设计规格）与三条更正；`r3-padding` 文档收尾、padding 因果排除与取证口径建议。
- 所有 teammate 在本轮开场时因框架 RPC 超时（5 s，`PacRpcClient`）中断；**其已落盘的交付物不受影响**，本文件由 lead 直接接手。

## 2. 撤销一项被误立的缺陷（重要勘误）

第 2 轮取证后，lead 曾依据 `crates/wsnet-protocol/src/record.rs:3-7,155-162` 的
`payload_len:u32be | payload | padding_len:u16be | padding` 帧格式，判断「padding 在 AEAD 之外、
可解密中间盒 ② 能读出并扣掉 padding」，据此新立 **R3-c（把 padding 移入 sealed envelope / 改 record 格式 /
Hub+客户端同批升级）**。独立复核 §7 用源码链与数据反证推翻，lead 逐段复核后**全部撤销**：

| 环节 | 证据 |
|---|---|
| 封包 | `crates/wsnet-session/src/engine.rs:4002-4004` `let plaintext = self.encode_record(...); self.inner.submission.seal_legacy(&plaintext)` |
| 转交 | `crates/wsnet-session/src/recovery_budget/submission.rs:1491-1507` → `wsnet_crypto::envelope::seal` |
| 加密 | `crates/wsnet-crypto/src/envelope.rs:117-143` `ChaCha20Poly1305::encrypt(Payload { msg: plaintext, aad })`，输出 `version\|session_epoch\|packet_no\|ciphertext` |
| 上线路 | `crates/wsnet-node/src/http.rs:1637-1638` POST body 是 **already-sealed envelope bytes**，`PostBody::for_batch` 不 re-seal / re-encode |
| 数据反证 | `out-loop-r2/http.log` 是解密后 HTTP（② 的可见量），POST `content-length` 去重 **110**（28–944 B，N=185，无主导值）；round1 为 9 distinct / top `280×81`。若 ② 能剥离 padding，尺寸应坍缩回少数主导值，实测相反 |

⇒ **padding 本就在 AEAD 密文内部**；`record.rs` 的明文 framing 是 `seal()` 的输入，不是 carrier 最终形态。
撤销三项定性：①「R3-a 对 ② 零长度隐藏」②「NEW product defect：padding 在 AEAD 之外」③「R3-c 协议改造批次」。
**R3-a 对 ①/②/③ 同时可见、同时随机化长度，且对仅解外层 TLS 的观察者不可逆转；V3-2 / V3-3 的 PASS 是真实改善，不是测量伪影。**

真实残留只记为威胁模型边界澄清（adjudicated risk，**非协议缺陷**）：ChaCha20-Poly1305 是流式 AEAD，
`ciphertext_len = plaintext_len + 16`，不隐藏长度；padding 只模糊「长度」这一维，不覆盖时序、包计数、
上下行比、锁步、重连，也不解决 V3-4 大下载负载缺失。

> 区分：§7 撤销的是「R3-c 同批升级」这一**伪需求**；`r2-scope` §13 指出的「R2 dual clocks 两端必须同版升级」
> 是**真实**实现约束（两端都是 challenger），二者不矛盾，不得一并忽略。

## 3. lead 裁决（回应三个并案请求）

### 裁决 A：取证窗口与负载剖面（r2-scope / r3-padding 并案）

`r2-scope` 指出 R2 去节拍化会让 90 s 窗口内 POST 样本数从 N=185 掉到个位数，而 V3-3 要求去重尺寸 ≥20，
「V1-5 要静默」与「V3-2/V3-3 要样本」在**单一 90 s 窗口内物理相反**；`r3-padding` 指出 R2 改记录速率
会同时改变 `ExtraBudget` 单窗 `try_charge` 频次、采样过程与 N，不记 N 无法归因。

**裁决：允许按负载剖面分别取证，但这是收紧，不是放宽，且不得拼窗口换绿。** 五条硬约束：

1. **逐指标绑定负载剖面**：`V1-5 / V1-5b` 在 **idle 剖面**（无业务负载）判定；
   `V3-1 / V3-2 / V3-3 / V3-4` 在 **active 剖面**（持续活跃浏览 + ≥100 KiB 下载）判定；
   `V3-6` 在 **≥250 s 长窗口**判定。依据是真实浏览器基线本身即复合窗口（一次导航 + 一次下载 + 长空闲，
   `max_idle` 59–60 s 与大响应 21 MB 分属不同负载）。
2. **阈值一个都不动**：V1-5 `>=10 s`、V1-5b `>=0.5×`、V3-1 `>=4 bit`（待 P0′ 重定）、
   V3-2 `<=0.60`、V3-3 `>=20`、V3-4 三门槛、V3-6 `>=0.40 / N>=5` 全部原样保留。
3. **N 是硬门槛不是装饰**：每个指标必须记录 N 与负载剖面；`N` 低于该指标阈值物理可达的最小样本数时
   判 `UNDETERMINED`（证据不足），**不得判 PASS，也不得判 FAIL**——避免把「负载没铺够」误记成「伪装没做好」，
   同时杜绝用「样本少所以去重数低」洗白。V3-3 `>=20` 至少需 20 条 POST；V3-6 `N>=5` 至少需 5 次重连。
4. **禁止拼接**：产物元数据必须写明每个指标来自哪个 `capture-profile`；总体判定仍要求三视角全部适用项
   PASS 且 DEFERRED 清零。不同窗口的 PASS 不得合并成一次「未声明来源的正常」。
5. **padding 归因三件套**：active 剖面取证须同时记录 `padding_observation` 的
   `padded` / `record_unfunded` 计数与 `ExtraBudget::available_in_window()`，用于区分
   「采样分布不佳 / 预算拒绝 / 样本不足」；固定默认 `Uniform / 512`，**不得切 `padding_shape = "web"`**
   （`padding.rs:150-173` 在 512 上限下对 208/280 B 小记录 `want≈1100+>512` 恒返 0，会把填充完全关掉）。

### 裁决 B：idle 抖动下限（r2-scope）

`r2-scope` Task#9 原建议 `IDLE_KEEPALIVE_MIN_SECS=30`，但 V1-5b 硬线是 `0.5 × 59317 ≈ 29.7 s`，零余量。
**裁决：不按判定器阈值反推产品常量**（那等于「靠调参换绿」的镜像错误）。产品常量按**真实浏览器基线**定：
抖动区间应覆盖基线 `max_idle 59–60 s` 量级，取 **45–75 s（中位 60 s）**。这同时给 V1-5b 留足余量，
且理由是「对齐真实浏览器」而非「过 0.5×」。若实现时受 `BLACK_HOLE_AFTER = 2 s`、
`STALL_CHECK_INTERVAL = 500 ms` 约束无法保证，须先解耦 keepalive RTT 窗口（见 §5），不得压低静默换连通。

### 裁决 C：V3-5 分类与 h2 双头（复核 §9）

- **V3-5 保留 `FAIL`**，不得改 `DEFERRED` 换绿。计划 §2 把「无稳定锁步」列硬验收线，§4 R3-b 明确
  「逐条锁步、最大在途 1 → 下行聚合 + 50–500 ms 抖动 + 有限并发」；§9「h2/gzip 弱信号不重新立项」
  不能覆盖 §2/§4。per-lane 锁步是防 §7.5 HOL 死锁的**设计说明**，不是「客户端已达标」的证据。
  如确认为 h1.1 捕获拓扑限制，另立 adjudicated risk 台账项，**不删原 FAIL、不换阈值、不把 ③ 改绿**。
- **h2 双头先取证、不先改产品**：删除 `Host` 会让 h1.1 断言 11 失守且仍不构成生产证据；
  `browser_lead()` 在 ALPN 协商前构造 RequestBuilder，无法条件化；fork reqwest/hyper 不可行。
  `V2-9` 升为下一轮 **P0**，保持 `DEFERRED` 直到真实 Rust 客户端 → 生产前置的 **h2 解密 HEADERS 帧**到位
  （含 ALPN 结果、`:authority`、普通 `host` 是否并列、HPACK 头序、与同路径真 Chrome h2 并排对照、N、
  脚本 sha256 / 命令 / 输入规模、`--peer` + `--peer-note`）。本地 h1.1 门全绿**不是**任何生产证据。

### 裁决 D：复核点名的两处账目措辞

- `loop-round2.md:45`「线路级排除」→ 过度声称。`h2-double-host-probe.cjs` 用 Node `http2`，最多证明
  「OpenResty 不拒收同值 `host`+`:authority`」，不证明生产 Rust 客户端链路已排除。
- `loop-round2.md:55`「15 项启用断言全绿」→ 不精确。`gate.log:3-21` 实际是
  **15 个 `ok` 行 = 3 个无编号前导检查 + 12 个编号断言（1/2/3/7/8/9/10/11/12/12b/12c/14）+ 4 个 `skip`（15/4/5/6）**。
- 探针 stdout 一手结果文件不在产物清单，A/B/C = 200/200/400 目前仅循环账转述，记为 evidence gap。

## 4. 第 3 轮尺子校准（全部收紧，不改任何阈值）

`tmp/mitm/verdict.py` → `r3-calibrated-20261106`：

| 改动 | 依据 | 性质 |
|---|---|---|
| `view_status()`：N/A 不再无条件排除；缺少「实测差异 / 已裁决 / 风险台账」三要素的 N/A 视为未裁决差异，阻止该视角判「正常」 | 复核 §4 latent 假绿通道 | 收紧 |
| `view_status()`：subject 角色下「② 正常」硬绑定 `V2-9` 必须为 PASS | 复核 §4 / §9.3，② 不得在承认 3 项未修差异时自称正常 | 收紧 |
| 新增 `--capture-profile <idle\|active\|reconnect>` 写入产物元数据 | 裁决 A.4 | 记账 |
| `V3-3` note 补记账口径：归 ③ 但用 `http.log` 解密 POST 尺寸（② 可见量）；padding 在 sealed envelope 内，②/③ 同时随机化 | 复核 §7.4 + §2 勘误 | 记账 |
| `V3-3`：POST 样本数 `N < 20` 时判 `UNDETERMINED` 而非 `FAIL` | 裁决 A.3 | 收紧口径 |
| `V3-4` note 标注 `>=6 条` 是 adjudicated guard（防单条弱证据翻 PASS），非基线推导 | 复核 §10 | 记账 |
| `V3-6` note 澄清 `N<5` 属取证窗口物理约束，记 `DEFERRED` 而非 `UNDETERMINED` | 复核 §3a 分类一致性 | 记账 |
| changelog / 版本戳 / render 备注同步 | — | 记账 |

**验收条件**：用新尺子重判 `out-loop-r1`、`out-loop-r2` 与真实浏览器基线，
除上述「记账/分类」项外 `PASS`/`FAIL` 计数不得变化；任何 PASS 数上升都必须能逐条归因。

## 5. 第 3 轮缺陷清单（承接复核 §10，按优先级）

### P0（证据缺口，先于任何改产品）
- `[EG][P0]` **V2-9** 生产 h2 解密抓包（最小证据形态见裁决 C）。
- `[EG]` **V2-8** 第二会话样本 + `--peer-note` 声明两会话是否共享部署 gate key。
- `[EG]` `h2-double-host-probe.cjs` stdout 一手结果文件（A/B/C 数值目前仅转述）。

### ① 被动旁路（6 FAIL）
- `[PD]` **V1-1/1-2/1-3/1-4**（4×R4）：CH 231 B / 10 扩展 / GREASE 0-of-3 / PQ `0x11ec` 0-of-3
  vs 基线 1790–2125 B / 18–19 扩展。需自维护 rustls fork 或换 TLS 栈；GREASE 要入五处且进 transcript hash，
  `ring` 无 `0x11ec`，Cargo.lock 官方 rustls 0.23.45 无 `[patch]`/vendor。**本轮不动，先出可行性评估。**
- `[PD]` **V1-5 / V1-5b**（2×R2）：最长静默 1017 ms、`0.017×`。dual clocks 方案
  （`current = None` 时 `ProofClock::advance()` no-op，`liability.rs:976-985`）+ 既有轻量 `send_ping` 抖动；
  两处 issuance gate `wsnet-node/src/hub.rs:2342` 与 `wsnet-hub/src/hub.rs:2993`，无需 protocol version bump，
  **但两端必须同版升级**。
  - **首要反例验收项**（复核 §13.1）：Hub `supervise_recovery` 每 250 ms 自推进 ProofClock，
    注释明写「does not depend on the peer sending anything」；两端 `liability_tick` 在
    `proof_expired` 关闭（Node `hub.rs:2286-2301`、Hub `hub.rs:2957-2963`）。
    ⇒ **只拉长 client 节拍、不改 Hub policy 必假绿或必断连**，必须先有反例测试。
  - 冲突项：`KEEPALIVE_INTERVAL_SECS = 20`（< 30 s，会打断长静默）、
    `BLACK_HOLE_AFTER = 2 s` + `STALL_CHECK_INTERVAL = 500 ms`（keepalive 后 2 s 无回包即误判黑洞）、
    `carrier_fault` 时间常量钉死 2 s/12 s/250 ms（须同批迁移，不得靠放宽超时换绿）。

### ② 可解密中间盒（未闭环）
- `[PD]` **R1-d**：`gate_enter` 仍 `target.push_str("#gate=")` + raw key；`/enter` 303 fragment 应换短时票据。
  须同步门户 `applyBootstrap()` `history.replaceState` / `rememberConfig()` `localStorage` /
  `session-link.js::gateUrl()` query 语义 / `test-gate-key-persist.cjs`。**fragment 是一次性副本，改须当场落盘。**
- `[PD][待抓包定论]` h2 显式 `Host` + `:authority` 双头 = R1-a 引入的新非浏览器指纹。
- `[RD]` `view_status()` N/A 假绿通道（本轮 §4 已修）。
- `[PD][latent]` WS carrier `ws.rs::add_common_headers()` 未纳入 R1-a/R1-b；当前 `decoy_site="ai-relay"`
  + 默认四 profile 不可达。**别照抄 `browser_lead()`**（真实 WS 握手不带 `sec-ch-ua` / `Connection`）。

### ③ 流级分类器
- `[PD]` **V3-5** 逐条锁步 / `max_inflight=1`（N=3）→ R3-b 下行聚合 + 抖动 + 有限并发；保留 FAIL。
- `[EG]` **V3-1** 熵阈值（6.7 bit, N=194）→ P0′ 持续活跃浏览基线后重定，不放宽。
- `[EG][AR]` **V3-4** 大下载（N=382 上 `>5 KB` 0 命中 / 峰值 859 B）→ P0-1 节点在线 + ≥100 KiB 下载场景重采。
- `[EG][RD]` **V3-6** 重连抖动 `N=0 DEFERRED`；90 s 窗口物理给不出 ≥5 gap，须 ≥250 s 长窗口。

### 依赖未闭环的外部前提
- **P0-1**：Mac 出口节点仍离线，`/api/state` `online: []`，SOCKS 502；`tab-helper.zip` wasm 已热替换，重载待人工。
- **P0′**：持续活跃浏览基线未采，V3-1 阈值不得放宽。
- **P0-3**：`CAMO_SECS = 90` 已落地；`V3-6` 需单独 ≥250 s 窗口，不能靠调 `CAMO_SECS` 蒙混。

## 6. 尺子校准验证（同尺子回判，全部通过）

| 样本 | R2 尺子 | R3 尺子 | 结论 |
|---|---|---|---|
| `out-loop-r1` | `8 PASS / 9 FAIL / 5 DEFERRED / 3 N/A`，①未达标 ②未闭环 ③未达标 | **完全相同** | 无退化 |
| `out-loop-r2` | `10 PASS / 7 FAIL / 5 DEFERRED / 3 N/A`，①未达标 ②未闭环 ③未达标 | **完全相同** | 无退化 |
| `out-baseline-headful-20261105 --role baseline` | ①正常 ②正常 ③证据不足 | **完全相同** | N/A 三要素检查未误伤基线 |

`python -m py_compile tmp/mitm/verdict.py` OK。产物：
`out-loop-r1/verdict-r3.{json,md}`、`out-loop-r2/verdict-r3.{json,md}`、
`out-baseline-headful-20261105/verdict-r3.{json,md}`。
`cargo check -p wsnet-session --offline` → `Finished dev profile … 25.91s`，exit 0。

## 7. 本轮已完成 / 待完成

- [x] 撤销 R3-c 误判（本文件 §2、`.workbuddy-ai/memory/MEMORY.md`）
- [x] 四项裁决（本文件 §3）
- [x] 尺子 R3 校准 + 三份样本同尺子回判（§4 / §6）
- [x] `loop-round2.md` 三处勘误（:45 过度声称、:55 15-ok 精确措辞、产物清单「待落盘」→ 已落盘 + 证据缺口）
- [x] `crates/wsnet-session/src/padding.rs` 模块注释 / `docs/DESIGN.md:730` 默认关闭 → 默认 512 + AEAD 边界说明
- [x] R4 可行性评估 → `tmp/mitm/r4-feasibility-20261106.md`（agent 因框架 RPC 超时未回信，lead 直接一手源码核实）
- [x] R2 最小补丁规格（含首要反例验收项）→ `tmp/mitm/r2-spec-20261106.md`
- [x] R1-d 实施规格 → `tmp/mitm/r1-d-spec-20261106.md`
- [x] **R1-d 实施与落地**（2026-11-06 下午，见 §9）
- [ ] **R2 实施**（规格 `tmp/mitm/r2-spec-20261106.md`；需先修订 DESIGN §5.3、先写 C0 反例测试）与 R4-p（需用户裁决构建链，勿擅自触发）
- [ ] 真实二进制双剖面取证 + 第 3 轮独立复核
- [ ] P0 证据缺口：V2-9 生产 h2 解密 HEADERS 帧、V2-8 第二会话样本、h2 探针 stdout 一手结果

## 8. 三份规格与一次 R4 事实纠错（本轮后半）

### 8.1 交付物

| 文件 | 性质 | 关键结论 |
|---|---|---|
| `tmp/mitm/r4-feasibility-20261106.md` | 只读可行性评估 | **NO-GO**（完整 CH 画像对齐不立项），但**理由改写**；新增零 fork 部分路径 R4-p |
| `tmp/mitm/r1-d-spec-20261106.md` | 可实施规格 | 独立 domain 的 HMAC 票据 + Hub 第四类呈递 + 门户零结构改动 + 断言 15 启用 + 过期恢复 |
| `tmp/mitm/r2-spec-20261106.md` | 可实施规格 | dual clocks、两端同批改、C0 反例测试先行、三常量解耦、双剖面取证口径 |

三份均**不改产品代码、不新增 PASS、不减 FAIL、不动任何阈值**。

### 8.2 R4 一手核实推翻了记忆里的两条论断

本机 `Cargo.lock` 锁定的 rustls 0.23.45 源码里：

- `Cargo.toml:70-76` `default` feature 就含 `prefer-post-quantum`；`:83` `prefer-post-quantum = ["aws_lc_rs"]`
- `src/crypto/aws_lc_rs/mod.rs:247-278` 有 `X25519MLKEM768`（`0x11ec`）；
  `src/client/test.rs:653/662/680` 官方测试断言 PQ + X25519 **双 keyshare**（正是 Chrome 形态）
- `src/msgs/handshake.rs:977/1044/1076/1089` 内置 `order_seed` **扩展顺序随机化**
  ⇒ 实测 9/9 个 JA3 不是本项目 shuffle，是 rustls 自带 anti-ossification；已撤销的 R4-a 更确定是错的
- `src/client/ech.rs:189-285` + `hs.rs:403-438` 有 GREASE **ECH**（仅一个扩展）

而项目 `Cargo.toml:115-120` 显式 `default-features = false, features = ["ring",…]`，
`src/crypto/ring/mod.rs:180-181` 的 `ALL_KX_GROUPS` 只有 X25519/SECP256R1/SECP384R1。

⇒ **「rustls 原生不支持 PQ / ring 无 0x11ec 所以必须 fork」不准确**：PQ 是官方 feature，
被本项目的 provider 选择关掉了。真正卡点是 `src/manual/features.rs:64-95`
「custom extensions: We don't support this… we suggest **forking rustls**」——
`ClientExtensionsInput` 是 `pub(crate)`，`ClientExtensions` 字段硬编码，
GREASE 五处 / 18–19 扩展集合 / Chrome 顺序规则都无注入点。

### 8.3 新增 R4-p 及为何本轮仍不执行

仅切 provider（ring → `aws_lc_rs` + `prefer-post-quantum`）即可零 fork 拿到 PQ keyshare 与
~1216 B ML-KEM 公钥，CH 尺寸从 253 B 跃升到接近基线 1790–2125 B 量级，改善 V1-1/V1-4 两项。
但硬阻塞全部是构建链：`Cargo.lock` 无 `aws-lc-*`、离线 registry 无源码、`cmake` 不存在、
项目 `Cargo.toml:127-132` 注释明确记录过「避开 aws-lc-rs 是为不加 C 工具链」、
reqwest/hyper-rustls/tokio-tungstenite/tokio-rustls 需统一 provider 否则两条腿 CH 画像不一致、
主机 4 G 内存编 `aws-lc-sys` 未验证。且只解决四项 FAIL 中的两项。

**裁决**：R4 保持不实施、门 6 保持 skip、V1-1..1-4 四项 FAIL 原样保留；
R4-p 的 POC 列为**需用户裁决的独立事项**（会推翻既有 pure-Rust 构建约束且需联网/新工具链，
不宜由验收循环擅自触发）；计划 §4 R4 行措辞按本文件 §0 勘误，记为下批同步的文档缺陷。

### 8.4 本轮账目状态

`out-loop-r2` 仍是 `10 PASS / 7 FAIL / 5 DEFERRED / 3 N/A`，
①未达标 ②未闭环 ③未达标。**不宣布任何视角「流量行为验收正常」，循环继续。**

## 9. R1-d 落地（2026-11-06 下午）

按 `tmp/mitm/r1-d-spec-20261106.md` 一次性带齐，产品代码改动：

| 文件 | 改动 |
|---|---|
| `crates/wsnet-crypto/src/gate_token.rs` | HMAC 线格式泛化为 `mint_for_domain`/`verify_for_domain`；新增 `enter_ticket` 子模块（`wsnet-enter-ticket-v1`、TTL 86400、`mint_ticket`/`mint_with_ttl`/`verify_ticket`）+ 3 个单测（含双 domain 互拒、真实数值时钟过期边界） |
| `crates/wsnet-crypto/src/lib.rs` | root re-export `enter_ticket` |
| `crates/wsnet-hub/src/gate.rs` | `ticket_matches`/`mint_enter_ticket`；`admits()` Basic 两半均接票据；模块文档整段重写（四种呈递 + R1-d 理由 + adjudicated risk + 「同版本多呈递非双读」）；4 个新单测 |
| `crates/wsnet-hub/src/server.rs` | `gate_enter()` mint 票据（`gate.key()` 从所有响应构造消失，方法已删除）；`front_door()` `?gate=` 接票据；注释同步 |
| `crates/wsnet-hub/tests/gate.rs` | `enter_prompts…` 迁移为票据语义（fragment ≠ key、verify_ticket、两次不同）；新增 `the_enter_ticket_is_accepted_and_expires`（Basic 200 / upgrade 101 / 过期票 404 逐字节同形） |
| `web/portal/main.js` | 注释同步（fragment/rememberConfig/gateKey/gateHeaders）；新增 `gateTicketExpiry()`/`gateTicketStale()`；`refreshPeers`/`askToJoin` 404 分支的票据临期提示 + `/enter` 重入链接（**不自动跳转**——同形 404 设计上不可检测过期，自动跳会误伤 expose_peers 未开启的部署并可能循环）；loadCore 落盘后按剩余小时数 log |
| `web/portal/session-link.js` | `gateUrl()` 注释同步 |
| `web/e2e/test-camo-regression.cjs` | **断言 15 启用**；新增 `upgradeProbe`（真实 WS upgrade 探针——普通 `GET /ws` 由 handler 回同形 404，状态码分不出 gate 拒与 handler 拒，只有 101 能证明中间件放行） |
| `web/e2e/test-gate-key-persist.cjs` | 真实 `/enter` 两次取 303（不再手工塞 GATE 进 fragment）；断言票据 ≠ GATE、两次不同、过期票 404（测试内复刻 HMAC 仅用于造反例，注释声明唯一出处在 Rust）；storage/refill/Ready 断言全部改票据 |
| docs `USAGE.md` / `DESIGN.md §9.3` / `TRAFFIC.md` | 呈递表四行、/enter 流程、票据语义与 adjudicated risk、`?gate=` 段、日志代价段同步 |

**TTL 内可重放为 adjudicated risk 记账，未伪装成已消除**；TTL=24h 的理由（刷新不丢，非一次性）已写进三处文档。

### 验证（全部真实时钟、真实二进制）

- `cargo test -p wsnet-crypto --offline`：47 passed / 0 failed。
- `cargo test -p wsnet-hub --offline`：171 lib + 5 enroll + **15 gate**（含 2 个迁移/新增）+ 61 hub + 3 portal_assets + 2 r16，全绿。
- `cargo check --workspace --offline`：干净。
- camo 门（真实 Hub + 客户端 + MITM，90 s，190 条解密请求）：**16 项启用断言全 ok**，新断言 15 = `303/303、两票不同、不含 GATE、basic=200、query=101、forged=404`。首跑 `query=404` 是探针设计错误（非 upgrade GET），非产品缺陷——Hub 集成测试 `upgrade_with_query(ticket)=101` 已证明线路；探针改为真实 upgrade 后转绿。
- persist 门（真实 Edge + 真实 `/enter`）：**PASS**，10 项 ok。
- `scripts/build-wasm.sh` 已重跑：`web/portal/pkg-web/wsnet_web_bg.wasm`（18:06）晚于 `gate_token.rs`（11:56）；persist 门在重建后的 wasm 上复跑仍 PASS。

### 判定器账目不变

R1-d 修的是部署恒定密钥在 303 fragment 的凭据泄漏，不对应三视角判定器的任何 FAIL 项；
`out-loop-r2` 仍为 10 PASS / 7 FAIL / 5 DEFERRED / 3 N/A，**不新增 PASS、不减 FAIL、不宣布任何视角正常**。

## 10. R2 产品代码批次（2026-11-07 上午，本轮）

协议位置：修复 → **本轮只交付「修复」这一步的产品代码与本机验证**；真实二进制双剖面抓包、
`verdict.py r3` 同口径重判、独立复核仍属下一轮（§7 待完成项），本轮不宣布任何视角正常。

### 10.1 先修尺子：一条规格错误被一手源码推翻

开工前核对 `r2-spec-20261106.md` §1.3 / §3 C0 的推理链，详见规格新增 §8：
**attestor 应答是无条件的**（Node `hub.rs:2805`、Hub `hub.rs:2934`、wasm `wasm_bindings.rs:322`，
收到 `LiabilityPing` 即 `liability_service_attestor`）。只把 client 的 issuance gate 拉长时，
Hub 仍按 1 s gate 发 challenge，client 仍被动回 Pong，Hub 的 round 正常完成，
**会话不会在 12 s 内被 `proof_expired` 关闭**。单边改的真实后果是「上行 1 Hz 节拍不消失，
只是改成 Hub 提问 + client 应答」，`V1-5/1-5b` 仍不达标。

⇒ 原 C0 断言「≤12 s 会话关闭」若照写会变成永远无法变绿的死测试。已改为断言
「上行节拍仍存在 / `max_idle` 仍在 1 s 量级 / 会话存活」，证明的是「两端必须同批」而非「断连」。
并因此新增两条实施约束：① 两端（实为三端）必须同时进 Idle；② Idle 保活必须是 legacy Ping，
误用 liability Ping 会把对端 attestor 拉回应答循环。**此勘误只改规格与断言形态，不改阈值、不减 FAIL。**

### 10.2 本轮产品代码改动（一次带齐）

| 文件 | 改动 |
|---|---|
| `crates/wsnet-session/src/liability.rs` | 新增 `IDLE_ENTER_MS=5000`、`IDLE_PING_MIN_SECS=45`/`MAX=75`、`LiabilityPhase{Active,Idle}`、两端共用 `LiabilityPhaseTracker`（`note_business` / `set_outstanding_round` / `set_pending_control` / `phase_at` / C0 专用 `force`）+ 5 个单测。**PROOF_DUE_MS / PROOF_EXPIRY_MS / PROMPT_MIN_MS 数值一个未动** |
| `crates/wsnet-session/src/engine.rs` | `LiabilityRuntime` 加 `phase` 字段；`SessionEvent::is_business_activity()` 作为两端唯一分类器（**显式排除 Ping/Pong/Progress/liability 记录/StateChanged/Dropped/PeerList/Bye**）；`SessionHandle` 加 `liability_note_business_activity` / `liability_phase` / `liability_force_phase`（doc-hidden，C0 注入点）；`liability_tick()` 从 `current_round` 与 `attest_restart` 刷新 tracker |
| `crates/wsnet-session/src/lib.rs` | root re-export 相位类型与三常量 |
| `crates/wsnet-node/src/hub.rs` | `jittered_idle_ping()`（45–75 s 独立取样）；`run()` 用局部 `idle_ping_at` 挂在既有 500 ms stall tick 上，**不新增定时器/消息**；`Wake::Keepalive` 仅 Active 发；黑洞 `BLACK_HOLE_AFTER` 判定加 `!idle`；Idle Ping 后清 `ping_since`、Idle→Active 转换也清；issuance gate 加相位条件；`on_event` 单一入口记业务活动 |
| `crates/wsnet-hub/src/hub.rs` | `on_session_event` 记业务活动；`liability_tick` issuance gate 加相位条件（Hub 是独立 challenger，必须同批） |
| `crates/wsnet-web/src/session.rs` | **第三个 challenger**：`tick()` 同样加相位 gate；`poll_event` / `open_address` / `open_service` / `send_stream_data` / `close_stream` 记业务活动 |
| `tmp/mitm/r2-spec-20261106.md` | 新增 §8 勘误与三条硬修正 |
| `docs/DESIGN.md §5.3` | 补三端 challenger、control 不计业务活动、Idle Ping 形态与断线发现代价 |

**三常量解耦方式**（规格 §2.4，数值全部原样）：`KEEPALIVE_INTERVAL_SECS=20` 的固定 interval 只在 Active 发；
`BLACK_HOLE_AFTER=2s` 的黑洞分支加 `!idle`；`STALL_CHECK_INTERVAL=500ms` 保留不变并复用为 Idle Ping 调度器；
两个 250 ms 驱动周期完全未动（保住 505 ms 跨端点容差推导）。

### 10.3 验证（全部本机真实构建/测试，无抓包、无放宽断言）

- `cargo check --workspace --offline`：干净，0 warning。
- `wsnet-session` 全量：**228 + 4 + 17 = 249 全绿**（含新增 5 个相位单测）。
- `wsnet-hub` 全量：**171 + 5 + 15 + 61 + 3 + 2 = 257 全绿**。
- `cargo test --workspace --no-fail-fast --offline`（落盘 `tmp/mitm/out-loop-r3/workspace-test.log`，
  约 11m41s）：wrapper 退出 0，但 **`TEST_EXIT=101`，1 例 FAILED**。
  - 真实失败用例：`crates/wsnet-node/tests/recovery.rs::zero_credit_backpressure_is_not_missing_data`。
    单跑可复现（`tmp/mitm/out-loop-r3/recovery-single.log`，9.84 s，`SINGLE_EXIT=101`），
    不是 CPU 余量 flake。日志 `:1236-1244` 显示 `completed_rounds` 在 1→6 s 每秒 +1（2→7），
    随后在 7/8/9 s **精确停在 7**，`recovery.rs:1246-1249` 的
    `last_complete_at.elapsed() <= 3s` 触发 `complete matching PAGECOMMIT proof stopped
    progressing during hold`；停发时刻 ~6 s 与 `IDLE_ENTER_MS=5000` + 1 round 吻合。
  - 性质：**R2 引入的真实语义回归**，不是测试需要放宽。相位判据只看事件；零信用背压下
    `credit=0`、`received=466944`、`consumed=204800`、`debt=None`、`ready=true`、
    无任何业务 record → 误判 Idle → 停发 proof round。修复见 §10.6（判据补类型化活跃状态，
    **不动任何超时/断言/阈值**）。
  - 同一份日志里 `carrier_fault` 全 15 例通过（`:993`/`:997` `15 passed; 0 failed`）。
    旧账目所记 `a_bodyless_http_200_without_an_authenticated_receipt_must_not_false_recover`
    全量并行失败属于**另一次运行**（单跑 14.29 s 通过），按计划 §8.4 既有约定处理仍有效；
    但两次运行不得混记为一次，故本条按落盘日志重写。
- `scripts/build-wasm.sh` 已重跑：`web/portal/pkg-web/wsnet_web_bg.wasm` 08:56 / **602,930 B**
  （R1-d 时为 602,010 B），晚于全部源码改动；session/web 依赖链产物一致。

### 10.4 版本错位更正（2026-11-07 独立复核 §5 f-2）

§10 写于**产品代码批次当时**；下面 1/3/4 条是当时的快照，后续取证轮次已经推进。
独立复核指出账目与落盘证据对不上，此处按时间线澄清，**不改变任何判定、不制造假绿**：

1. ~~C0/C1/C2/C3 集成测试尚未落盘~~ → **已落盘**：`crates/wsnet-session/tests/r2_dual_clocks.rs`
   的 c0/c1/c2/c3 四例在 `workspace-test.log:1750-1756` 全部 ok。但台架是「两个真实 `Session`
   引擎 + 虚拟毫秒时钟 + **转写** issuance gate」（`:4-9`、`:74-95`），且 C0 用
   `liability_force_phase` 绕过 `is_business_activity()`；证据力边界见 §10.6，
   **不得据此声称「真实三端运行进入 Idle」**。
2. **重连周期去节拍化**（Task#30）仍未改。`node.rs::reconnect_jitter` 已有 1–30 s ±25% 独立抖动，
   48–50 s 周期来源未定位；按规格「不得人为制造断连」，须等 ≥250 s reconnect 长窗口取证。
   门 13 在 120 s idle 窗口显式 `DEFER`，保持 DEFERRED。
3. ~~release 二进制未重建 / camo 门断言 4、13 未打开~~ → **已重建 / 已打开**：
   `release/wsnet-0.2.0-x86_64-pc-windows-gnu.exe` 21,331,983 B，md5 `5c48efbaa4bf465f4d223846b760868a`；
   `release/extension-disguise.zip` 679,726 B，md5 `c90e67bbc974b0129192af5f64cb3f16`，
   内部 `pkg/engine.wasm` 602,930 B / md5 `5104cd42b04df48f7f16565ab0712116`。
   断言 4 已启用、断言 13 显式 DEFER、5/6 仍 skip。**若 §10.6 的产品代码修复动到
   wasm 依赖链，这些产物必须再次重建并重校验哈希**（见 §10.6 待办）。
4. ~~无真实二进制抓包 / 无 r3 重判 / 无独立复核~~ → **已有**：`out-loop-r3/idle`（修复前 120 s）
   与 `out-loop-r3/idle-r2`（修复后 120 s）两份真实二进制 idle 剖面；
   `tmp/mitm/expert-review-round3.md` 独立只读复核，裁定 **不通过（不得部署上线）**。
   `out-loop-r2` 的 `10 PASS / 7 FAIL / 5 DEFERRED / 3 N/A` 是**上一轮**账目；
   本轮 `idle-r2` 门控前为 `11 PASS / 5 FAIL / 5 DEFERRED / 3 N/A / 1 UNDETERMINED`，
   剖面门控后见 §10.6。

### 10.5 产品可感知代价（按计划 §8.5；2026-11-07 独立复核 §3(c) 更正措辞）

Idle 相位停发 proof round 后，**断线发现不是「变慢到几十秒」，而是没有上界**：本批次
`docs/DESIGN.md §5.3` 原稿写「退化到几十秒」属不实披露，2026-11-07 独立复核指出后已更正。
逐条核实：`wsnet-node/src/hub.rs:1845` 黑洞分支加 `!idle`，`ping_since` 在每次 Idle Ping
（`:1819`）和 Idle→Active 转换（`:1811`）被清空；`wsnet-node/src/node.rs:830` Idle 跳过
`health_check()`；proof round 停发后 `proof_expired` 不再产生（靠 `ProofClock::advance()`
在 `current=None` 的 no-op 语义间接保证，**未显式加 `!idle` 门**）。

⇒ 精确结论：**Idle 期主动探测式判死与全部绝对时间边界全部停摆**，因此「对端静默消失、
本地 carrier 不产生 EOF」这个黑洞场景要等下一次业务活动把相位切回 Active、重启
2 s due / 12 s expiry 才被发现，等待**无上界**。但**被动路径在 Idle 无条件运行**：
`Wake::CarrierGone`（`hub.rs:1729-1762`）→ `Degraded` → `spawn_rebind()`；StallCheck 的
`health.grace_expired(now)`（`hub.rs:1825-1828`）→ `give_up_degraded()`，`grace=10 s`
是绝对 deadline；`node.rs:827` 的 `session.state() == SessionState::Closed` 位于
`if idle { continue }`（`:830`）**之前**。故断线以本地载体 EOF / WS close / 会话 Closed
呈现时仍被**带界**发现。原写「Idle 期本端**无任何**判死路径」属**过度绝对**的披露精度缺陷
（非方向性不实），已按上文改写，`docs/DESIGN.md §5.3` 同步。

这是用「故障发现延迟无界」换「空闲期无 1 Hz 上行」的明码交易，不是免费收益；Active 相位的
2 s due / 12 s expiry 与断线检测速度一个都没动。另须写明边界：zero-credit backpressure
（流仍活跃、用户仍在等数据）**不得**被判 Idle，见 §10.6 状态判据修复。是否给 Idle 挂独立的
宽松判死时钟属新设计批次，本轮不做、也不记为已完成。取证时 idle 剖面与 active 剖面必须分别记
`--capture-profile` 与 `N`，不同窗口的 PASS 不得拼接。

### 10.6 第 3 轮独立复核（不通过）后的整改批次（2026-11-07）

独立只读复核落盘 `tmp/mitm/expert-review-round3.md`，裁定 **不通过（不得部署上线）**，
8 条阻断项见其 §6 A。本批次按「先修尺子、再修流量、再补账」处理，**不宣布任何视角正常**。

**1）R06 真实语义回归（复核 §6 A-1，已修）**
根因：相位判据只看事件；零信用背压下活跃流 `credit=0`、已收未消费字节排队、
`consumed_offset` 冻结、零业务 record ⇒ 误判 Idle ⇒ 停发 proof round。
修复（**不动任何超时/断言/阈值/线格式**）：
- `crates/wsnet-session/src/liability.rs`：`LiabilityPhaseTracker` 增
  `business_state_active` + `set_business_state_active()` / 只读 getter；
  `phase_at()` 在 `forced` 之后、`quiet` 之前先看类型化状态，状态为真恒 `Active`；
  新增 3 个相位单测（长静默 + 不削弱既有 blocker + C0 override 仍优先）。
- `crates/wsnet-session/src/engine.rs`：`LiabilityRuntime::business_state_active()` =
  `!pool.is_empty() || !debt.active_ids().is_empty()`（责任池活跃责任 / **仅 active** 债务，
  排除 retained history，避免已结清会话永远不能 Idle）；`liability_tick()` 与
  `liability_phase()` 每次刷新该状态，保证 Node driver / Hub supervisor / wasm 腿任一读取
  路径都一致；新增只读诊断 `SessionHandle::liability_business_state_active()`。
- `docs/DESIGN.md §5.3` 同步把 Idle 判据写成「事件 + 类型化状态」两条腿。
验证（`tmp/mitm/out-loop-r3/r2-state-fix-test.log`）：`wsnet-session` 相位单测
**8 passed / SESSION_EXIT=0**；`crates/wsnet-node/tests/recovery.rs::
zero_credit_backpressure_is_not_missing_data` 单跑 **1 passed / 20.66 s / RECOVERY_EXIT=0**
（修复前 9.84 s panic）。`R06_HOLD_SAMPLE` 逐秒 `completed_rounds` =
2,3,4,5,6,7,8,9,10,11,11,12,13，`HOLD_END` = 13 s / 1→13 rounds，
`expired_rounds/late_rounds/stale_proofs/malformed_total/active_debts` 全 0。
修复前是 1→6 s 递增到 7 后**精确停在 7**。

**2）尺子：逐指标绑定取证剖面（复核 §2(c)，已修，只收紧）**
`tmp/mitm/verdict.py` 版本 `r3-calibrated-20261106` → **`r3-calibrated-20261107`**；
新增 `apply_profile_gate(items, profile)` 并在 `main()` 的 compare 之后、views/counts 之前调用：
`ACTIVE_ONLY={V3-1,V3-2,V3-3,V3-4}`、`IDLE_ONLY={V1-5,V1-5b}`、`RECONNECT_ONLY={V3-6}`；
剖面不匹配时 `PASS → DEFERRED`（记原状态），FAIL/UNDETERMINED/DEFERRED/N/A **状态原样保留**
只加 `[profile-gate]` 警告；`unspecified` 门控全部；`value/threshold/n` 一律不改。
重判产物 `verdict-r3-gated.json/.md` 写在新文件名，原件 `verdict-r3.*` 保留不动。
- `idle-r2`（profile=idle）：`V3-2 PASS 0.24 → DEFERRED`，`V3-3 UNDETERMINED(N=16)` 保留，
  `V1-5 PASS 31002` / `V1-5b PASS 0.523×` **不变**；计数 `11/5/5/3/1` →
  **10 PASS / 6 DEFERRED / 5 FAIL / 3 N/A / 1 UNDETERMINED**。
- `idle`（profile=idle）：`V3-2 PASS 0.379 → DEFERRED`，`V3-3 FAIL(N=20)` 保留，
  `V1-5b FAIL 0.337×` 不变；计数 `10/7/5/3` → `9 PASS / 6 DEFERRED / 7 FAIL / 3 N/A`。
- 负对照 `--capture-profile active` on idle-r2：`V1-5/V1-5b` PASS → DEFERRED，
  ACTIVE_ONLY 项不动。所有运行 exit=1 属预期（① 仍有真 FAIL），非脚本失败。

**3）camo 门断言 4 区分力（复核 §2(b)，已修，只收紧）**
`web/e2e/test-camo-regression.cjs` 保留断言 4 原标签 / `10_000` 线 / 样本守卫不动，
新增伴随断言 `4b`：gaps ≥3 守卫 + 20 s±10 % 聚类比例 <0.5 + `max_gap ≥ 30_000 ms`
（30 s 是取修复前 20.007 s / 修复后 54.052 s 实测量级推出的**新收紧守卫**，不是改 4 的 10 s 线）。
离线复算（`http.log` 时间戳字段是 `t_ms`）：`idle` = 24 gaps / 5 clustered / 0.208 /
max 20.007 s ⇒ **4b FAIL**；`idle-r2` = 20 gaps / 0 clustered / 0.000 / max 54.052 s ⇒ **4b PASS**。
复核员预期「pre-fix 聚类比例 ~1.0」经实测**不成立**（首个页面加载突发含 17 个小 gap），
实施 agent 已如实更正；pre-fix 判红实际来自 30 s 守卫。4/4b 已在注释中声明
「仅为 HTTP 时间戳回归守卫，不构成 R2 充分证据，V1-5/V1-5b 仍须 `verdict.py` 同剖面给出」。

**4）全部定时上行源审计（复核 §6 A-5，部分闭环，剩余记为风险）**
`tmp/mitm/uplink-source-audit.md`（130 行只读核查）。关键结论：`test-camo-regression.cjs`
**只 spawn 原生 `wsnet.exe`（hub serve + run），不加载 portal UI、不驱动浏览器/扩展**；
对 `/portal/` 的 `probe()` 直连 Hub、不经 MITM、不解析 HTML、不执行 JS。
故 `idle-r2/http.log` 里 `/api/peers`=0、`/portal/*`=0，**5 s 轮询不是「被相位门关掉」，
而是台架结构上永远没有产生者**。分类：三个 Rust challenger 与 node supervisor 第四节拍源
已门控；Hub SSE keepalive 25–35 s 是 **downlink S>C**；portal/扩展 250 ms ticker 与
`startBgPoll()` 是 local-only；demo 站点定时器与隧道无关。
⇒ **未闭环的真实风险（DEFERRED，不得当作已修）**：`web/portal/main.js:995,1003,1196-1197`
的 5 s `GET /api/peers` 是 uplink C>S、**完全不经 `LiabilityPhase`**；
`expose_peers=false` 只改服务端 404、不阻止请求发出。生产浏览器若同时打开 portal，
idle 剖面会被 5 s 节拍污染，而现有 120 s 抓包无法排除。另 wasm 腿 / node supervisor /
Hub supervisor 的「Idle 零上行」反例测试仍缺（审计 §5 已逐项列名），C0–C3 只是
「两个 Session 引擎 + 虚拟时钟 + 转写 gate」的单元级活证据。

**5）证据力边界声明（复核 §6 A-6）**
`liability_force_phase` / `LiabilityPhaseTracker::force` 是 C0 专用注入，直接短路
`quiet` / `outstanding_round` / `pending_control` 的真实计算，绕过
`SessionEvent::is_business_activity()`。凡声称「真实三端运行进入 Idle」的结论
**不得引用 C0–C3 的 force 结果**，必须在真实 driver + 真实事件分类器下复现。

**6）本轮仍明确未闭环（保持复核裁定，不宣布任何视角正常）**
`V1-5b 0.523×` 仍是 N=3、`idles=[54049,31002,5]`、余量约 4.5 % 的临界值，未多轮复采；
active 剖面未取证、`V3-3` 仍 UNDETERMINED；`V3-6` / 门 13 需 ≥5 次真实重连 + ≥250 s 窗口；
`V1-1..V1-4` 仍 FAIL（R4，需重写断言而非改阈值）；`V2-9` 生产 h2 头形仍 DEFERRED；
`DEFERRED` 未清零。①未达标 / ②未闭环 / ③未达标 的判定不变。

### 10.7 第 3 轮整改后：验证性部署 + §5 固定收尾取证（2026-11-07 15:14–15:35）

**裁定不变**：`expert-review-round3.md` NO-GO 仍成立。本批只补齐 A-2 的取证部分，
**不宣布任何视角正常**、`DEFERRED` 未清零、阈值/断言/超时一行未放宽。

**1）源码与三件同源**：HEAD `7b6f2e9`（工作树干净），`git archive` 包
`7523fd91dc6fadafc2ef175425b0e497`（4,878,382 B，远端 md5 一致、无 `.git`、未 tar 工作区）。
Linux Hub `2b3977c0…` / Windows exe `eb27b8bd…` / zip `643af51c…`；wasm 三处
`e7c0c677…`。

**2）发布件两处问题已修（不改源码身份）**：
- (a) 导出树 `scripts/extension-variant.mjs` 的回退路径
  `ROOT/../.tools/node-tools/node_modules` 在 `tmp/export-7b6f2e9` 下解析到不存在的
  `tmp/.tools/...`，`terser`/`acorn` 静默缺失且 `release.sh` 无 fail-fast →
  764,325 B 未压缩件（`extension-disguise-unminified.zip` 留档）。在相对位置补齐
  4.7 MB 依赖后从同一导出树重生成：`terser: yes`、398 字面量加密、680,990 B，
  与工作区旧件 **md5 逐字节一致** ⇒ 纯构建环境问题、源码无差异。
- (b) exe 差 4,674 B 归因 `crates/wsnet-hub/build.rs:63-67` 注入的
  `BUILD_LAST_MODIFIED`（`04:40:36` → `06:57:58 GMT`）+ 编译布局；部署后真实流量
  `last-modified: Sat, 07 Nov 2026 06:57:58 GMT` 直接印证，也证明取证用的确是同源件。
  wasm / 80 项 web 资产集合 / zip 均一致，排除源码与嵌入资产差异。

**3）尺子先修（全为纠错或收紧，无一处放宽）**：`verify-deploy` 的 `expect()`
参数顺序写反导致 12 个假 FAIL；断言 2 **新增** `expiry.sid.tag` 线格式硬判据
（源码 `gate_token.rs::enter_ticket`）并保留 fresh_sid 两次不同；#19 把页面里
从不存在的 `admin`（源码/线上均 0 次）换成 4 个结构标记、4/4 门槛不变。
客户端 #24 第五键 `kind=client` 改为「四必需键齐全 **且** kind 值断言」，
#27 从 `/api/config` 的 `overlay_path` 动态取路径并收紧为「内容含保存值」。
坏尺子日志全部留档（`*-RULER-BUG.log`、`*-ruler-v2.log`），原始证据不覆盖。

**4）部署 `stamp=20261107-152215`**：三件 md5 预检 → `systemctl stop` → 三件全量备份 →
停机状态旧件/新件 `hub check` 均 exit 0 → 下载件 `.new`+md5+`mv -f` →
active PID 3803374。`trap cleanup EXIT` 保证任何异常自动回滚二进制、下载件并重启服务。
回滚件路径与 md5 见收据 §4。

**5）31 项验收**：服务端 1–19 before `16 PASS / 3 FAIL / 0 DEFER` →
after **`19 / 0 / 0`**；客户端 20–31 **`10 / 0 / 2`**（#29/#30 因 `online=[]`
P0-1 记 DEFER，不假 PASS）；合计 **`29 PASS / 0 FAIL / 2 DEFER`**。
#2 转绿为 `len=108 shape=expiry.sid.tag differ=yes ticket_basic=200 raw_basic=200`。

**6）§5 固定收尾**：camo 门 `CAMO_SECS=120`、`HUB_EXE` 指向导出树同源 release 件、
`CAMO_EXPORT_DIR=deployed-idle`，21 条解密请求、`max_gap=46.09s`；断言 15
`108B` 票据两次不同 + `query=101 forged=404`（真实 WS upgrade 探针）、
4 原 10 s 线未动、4b `clustered@20s±10%=0 cluster_frac=0.000`、13 显式 DEFER、
5/6 skip。导出 `deployed-idle/{wire.log,http.log,clienthello.jsonl}`。

**7）同口径重判**（`r3-calibrated-20261107`、`capture_profile=idle`）：
before `idle` `9P/7F/6D/3NA` → after `deployed-idle` **`10P/5F/6D/3NA/1U`**；
状态迁移仅 `V1-5b` FAIL→PASS（`0.518×`）、`V3-3` FAIL→UNDETERMINED
（N=16 < 20 门槛守卫，**非换绿**）。`idle-r2`（修复后/部署前）vs `deployed-idle`
**逐项状态差异 0**、counts 全同、三视角结论全同（`V1-5` 31002→30731 ms、
`V3-1` 4.374→4.294 bit）⇒ **部署未引入流量回归**。

**8）仍开（保持 NO-GO）**：A-1 `r08` 低负载串行仍 `13 passed; 1 failed`
（`100ms` deadline 未改）；A-2 的「整改后独立只读复核」**尚未发起**；
`V1-5b` 多轮复采与每 gap 角色/方向标注、active 剖面、`V3-6` ≥250 s 重连窗口、
`V2-8`/`V2-9`、portal 5 s `/api/peers` 上行污染、三端反例测试、
`force_phase` 证据边界、R4（`R4-p` 待用户裁决）、P0-1 出口离线 —— 全部保持
DEFERRED / FAIL。三视角仍 ①未达标 / ②未闭环 / ③未达标。

新收据：`_net/wsnet-release-20261107.md`（31 项、三件 md5、回滚、完整证据清单）。

### 10.8 第 4 轮补证（2026-11-07 16:55–17:40，实施方；逐条对应复核 §6 A 类）

**定位**：只补证据，**未改任何 tracked 源码/测试/判定器/阈值/断言/超时**，HEAD 仍 `7b6f2e9`、
工作树干净、生产仍是 `20261107-152215` 验证性部署（三件 md5 复查未变、服务 active PID 3803374、
回滚件齐全）。新增文件全在 ignored `tmp/` 证据树。索引与全部指纹见
`tmp/mitm/out-loop-r3/round4-evidence-index.md`。**NO-GO 裁定仍成立，不宣布任何视角正常。**

**A-3 `V1-5b` 多轮复采**：新增两个独立 120 s idle 窗口 `idle-r4-a`（21 请求 /
`max_gap=51.50s` / `V1-5=33002ms` / `0.556×`）与 `idle-r4-b`（20 请求 / `49.98s` /
`35003ms` / `0.590×`），gate 4/4b/15 全绿。连同 `idle-r2 0.523×`、`deployed-idle 0.518×`，
修复后 4 轮全部 ≥0.50（最小余量 0.018 / 3.6%），修复前 `idle 0.337× FAIL` 未回归。
累计 12 条连接级静默样本，但**每轮仍 N=3 连接、未增加连接角色/方向标注**；
跨轮合并中位数约 32 s 仅作稳定性观察，不替代单窗口判定、不与 active 拼接。

**A-4 active 剖面**：新写两个 ignored 台架工具 `active-capture.py` + `active-driver.py`，
启动**未修改的** `test-camo-regression.cjs`（150 s）并从外部经该门自己的 SOCKS5 注入负载；
`camo-export.cjs` 从真实 TLS 流导出。两次 40 s 可行性验证留档（`active-feasibility{,2}/`）。
正式 `active-r4/`：372 条解密请求、367 条 `POST /api/events`、163 个去重 `content-length`。
`--capture-profile active` 重判：**`V3-3` UNDETERMINED → PASS 163（N=367）**，
`V3-2 PASS 0.051`，`V3-1` 熵 7.203 bit 仍 DEFERRED，`V3-4` 仍 DEFERRED（下行最大 859 B）。
**负载局限必须披露**：`final=server` 下 Hub 是出口、本地台架无可用出口节点（同 P0-1），
76 次 SOCKS CONNECT 全被回 `REP=1`，业务成功率为 0；是连接尝试经真实事件分类器把相位保持在
Active，从而产生真实 carrier 上行。故该窗口**不是 P0′ 持续活跃浏览基线**，
`V3-1`/`V3-4` 不得据此判 PASS。gate 4/4b 在密集负载下 `FAIL max_gap=1.25s` 是 idle-only
断言的剖面不适用（判定器已标 `[profile-gate] ... FAIL kept as-is`），**不是回归也不是放宽**；
四轮 idle 同门仍全绿。`idle-r2` 的 `V3-2 PASS 0.24` 仍是 idle 剖面参考值，不拼接。

**A-1 `r08` 如实取证**：`r08_tcp_saturation...` 10 次独立单跑 = **6 通过 / 4 失败**，
失败 outlier `797.0 / 843.8 / 854.3 / 938.5 ms`，同次运行其余样本仍 2–50 ms ⇒ 间歇调度抖动。
`git diff --stat HEAD^ HEAD -- r08_residency_fairness.rs wsnet-{socks,forward,stream,transport}/`
**为空**，`CONTROL_DEADLINE=100ms` 未动 ⇒ R2 未触碰该饱和数据面。按计划 §8.4 登记为既有 flake，
不掩盖、不算绿、不放宽。整改后完整 `cargo test --workspace --no-fail-fast --offline --
--test-threads=1`（`workspace-test-round4.log`，18 m 49 s）**exit 0 / 75 targets / 0 FAILED /
0 panicked**：r08 target `14 passed; 0 failed`、`zero_credit_backpressure... ok`、
C0–C3 四例全 ok。**但这是概率性全绿**：同一用例 10 次单跑 4 次失败、上一轮串行全量
`13 passed; 1 failed`；不得写成「A-1 稳定闭环」，交复核裁决。

**A-5 仍开放**：`uplink-source-audit.md` S1–S10 结论未被推翻；本轮 6 个窗口 `http.log` 中
`/api/peers` 与 `/portal/*` 均为 0，印证 camo 门结构上不加载 portal UI。但 S6
（`main.js:1197` 5 s 轮询）仍是唯一不经相位门的真实浏览器→Hub 定时上行，真实浏览器台架
≥120 s Idle 解密抓包、wasm 腿 / node supervisor / Hub supervisor 的 Idle 零上行反例测试仍缺。
为保持取证与部署的源码身份一致，本轮**不改 portal、不重新部署**，该项交复核裁决。

**其余保持开放**：`DEFERRED` 未清零；`V1-1..V1-4` FAIL（R4，`R4-p` 待用户裁决）、
`V3-5` FAIL；`V2-8`/`V2-9`/`V3-1`/`V3-4`/`V3-6` DEFERRED；`V3-6` 需 ≥5 次真实重连 +
≥250 s 窗口且不得人为制造断连，本轮未采；P0-1 `online=[]` 未变。三视角仍
**①未达标 / ②未闭环 / ③未达标**。下一步：发起整改后独立只读复核（A-2 收尾）。

### 10.9 第 5 轮：先修尺子（2026-11-07 傍晚，实施方；对应 round4 §2(e) / §5.2 N1–N5 / §5.4 第 1 步）

**定位**：按第 4 轮独立复核「先修尺子再修流量」执行，只改尺子 / 台架 / 账目，**不改任何产品流量**；
未重新部署、未改产品源码；tracked 改动仅 `web/e2e/test-camo-regression.cjs` 的剖面标注，
不含任何阈值 / 断言 / 超时。HEAD `7b6f2e9` 的源码身份不变，生产仍是 `20261107-152215`
验证性部署。**NO-GO 仍成立，不宣布任何视角正常。**

**N1 判定器**：`tmp/mitm/verdict.py` → `r3-calibrated-20261107-rev2`，新增 `PROFILE_N/A`
（剖面不适用）状态：profile-bound 项在不匹配剖面下一律「既不 PASS 也不 FAIL」；原 FAIL 不再记为
实质「不达标」，原 PASS 仍按 rev1 降级 DEFERRED。`view_status()` 与 `overall` 双重硬守卫：
只要存在 `PROFILE_N/A`，所属视角至少「未闭环」、overall 不得「正常」。
非 profile-bound 的真实 FAIL（`V1-1..V1-4` / `V3-5`）与全部 `value/threshold/n` 一字未动。
尺子自测 `rev2-smoke/ruler-selftest.log`（S1–S6 全通过）。

**N1 camo 门**：`web/e2e/test-camo-regression.cjs` 增加
`--capture-profile=idle|active|reconnect` / `CAMO_PROFILE`，默认 `idle`；非 idle 剖面把断言 4/4b
记为 `profile-inapplicable`（既不计 pass 也不计 failure），断言 13 文本按实际剖面输出。
**10 s 线、30 s 收紧线、`cluster < 0.5`、`gaps >= 3` 守卫、全部超时一行未改**；idle 分支的
`check(...)` 参数逐字不变（`git diff` 可核验）。真实二进制 95 s idle 门回归
`rev2-smoke/gate-idle-ruler-check.log`：日志末尾 `:289` 可独立核验
`capture_profile=idle window=95s profile_skips=0 failures=0`，配合
`web/e2e/test-camo-regression.cjs:728` 的 `process.exit(failures > 0 ? 1 : 0)` 可推出
该门 exit 0（非编造）；**日志内无 `GATE_IDLE_RULER_EXIT` 标签**，先前账目所记
`GATE_IDLE_RULER_EXIT=0` 不可从落盘证据独立核验，按「存疑须澄清」更正（见 §10.10 M4）。
其余可核验项：4 `max_gap=37.98s`、4b `cluster_frac=0.000 / max_gap=37.98s`、
15 `query=101 forged=404`、13 显式 DEFER，其余断言全 ok。

**rev2 同尺子重判**：`out-loop-r3/rev2/recompute.py` 对 8 个目录重判，产物全在 `rev2/`，
**原始 `verdict-r3-gated.*` 一字未动、未重跑任何抓包**。`rev2/comparison.md`：六份正式判定表
三视角与 overall **全部不变**；唯一状态迁移是 3 项 `FAIL → PROFILE_N/A`
（`active-r4` 的 `V1-5/V1-5b`、修复前 `idle` 的 `V3-3`），全部 profile-bound 且剖面不匹配。
counts 变化仅 `active-r4 10P/7F/5D/3NA → 10P/5F/5D/3NA/2PNA`、
修复前 `idle 9P/7F/6D/3NA → 9P/6F/6D/3NA/1PNA`；四轮修复后 idle 逐项完全一致。
结论：**修尺子不改变任何 NO-GO / 三视角结论，无真实 FAIL 被降级**。

**N2 工具 docstring 更正**：`active-capture.py` 原写「verdict 把 V1-5/V1-5b 降级 DEFERRED」是错的
（rev1 实为 `FAIL kept as-is`，rev2 为 `PROFILE_N/A`），已改；`active-driver.py` 原写「指向本地 Hub
能产生真正成功的业务请求和真实下行字节」与 76/76 `REP=1`、下行最大 859 B 矛盾，已改为如实披露
业务成功率 0、非 P0′ 基线；`:153-156` 原暗示 V3-3 的 163 个去重长度由 driver body 尺寸驱动，
已注明 body 全未进隧道、该设计意图未生效。另加「原始证据不可覆盖」守卫与
`--capture-profile=active` 传参；默认 TAG 改为 `active-ruler-check`，不再指向历史证据目录。

**N3 `ACTIVE_GATE_EXIT=1` 披露**：`active-r4-orchestrator.log:1` 记
`ACTIVE_GATE_EXIT=1 ACTIVE_DRIVER_EXIT=0 elapsed=151.9s`；`active-r4-gate.log:4777-4778` 为
`FAIL 4/4b max_gap=1.25s`。**该窗口不是「门全绿」**：4/4b 是修尺子前 idle-only 断言在 active
剖面的系统性假红，同时明确不是产品回归、也不是放宽。历史 gate.log / orchestrator.log 保留不改；
后续 active 窗口由 `active-capture.py` 传 `--capture-profile=active` 使 4/4b 正确标注为不适用。

**N4 账目补正**（按「存疑须澄清」登记；不改写 §1–§8 / §10.8 的历史陈述）：
1. 索引 §1「修复后 4 轮断言 4 与 4b 全部通过」不精确：`idle-r2-gate.log:19` 只有 `ok 4`，
   4b 是后续新增收紧守卫，自 `deployed-idle-gate.log:296` 起才有。准确说法：
   `deployed-idle` / `idle-r4-a` / `idle-r4-b` 三轮 4/4b 全绿，`idle-r2` 仅断言 4。
2. 派发复核时附带的「必读清单第 9 项」不精确：`active-feasibility{,2}/` 目录内只有
   `active-driver.jsonl / clienthello.jsonl / http.log / wire.log`，**无 verdict 判定产物、
   无目录内 gate.log**（顶层为 `active-feasibility*-gate.log`）。
3. 索引 §3 / §10.8 的「exit 0 / 18 m 49 s」来自后台任务运行记录，**不能从
   `workspace-test-round4.log` 独立核验**：该日志无 `EXIT=0` 行、无 18m49s 总耗时
   （`:36` 的 `Finished ... in 4m 15s` 是编译耗时）。按存疑须澄清标注，不作有利 / 不利推定；
   日志内可核验的是 75 个 `Running`、0 `FAILED` / 0 `panicked`、r08 `14 passed; 0 failed`。
   A-1 仍按「概率性全绿、未稳定闭环」处理。

**N5 feasibility 边界**：两个 40 s 可行性目录按 N5 补了同尺子 rev2 重判
（`rev2/active-feasibility{,2}.{json,md,log}`），但明确标注 **仅台架可行性验证、
不参与三视角验收判定、不与 `active-r4` 150 s 正式窗口拼接**；原始目录内容未改。

**源码身份边界**：本轮提交 `6b588b4`（父 `7b6f2e9`）**只改 `web/e2e/test-camo-regression.cjs`
的剖面标注**，产品 crate / wasm / 门户源码一字未动；`tmp/` 与 `_net/` 均 ignored、未提交。
线上三件与 `tmp/wsnet-7b6f2e9.tgz`（4,878,382 B / md5 `7523fd91dc6fadafc2ef175425b0e497`）
仍是 `7b6f2e9` 导出树产物，部署收据 `_net/wsnet-release-20261107.md` 的源码身份口径不变；
本轮**未重新构建、未重新部署**。后续若从新 HEAD 重建发布件，须按 `git archive HEAD`
重新导出并重取 md5（`crates/wsnet-hub/build.rs` 会注入新的 `BUILD_LAST_MODIFIED`）。
第 4 轮及本轮全部抓包用的 `HUB_EXE` 仍是 `7b6f2e9` 导出树 release 件。

**仍未闭环（NO-GO 不变）**：A-5（5 s `/api/peers` + 三端反例测试 + 真实浏览器 ≥120 s Idle 抓包）
仍未动；A-1 概率性全绿；A-4 业务成功率 0、非 P0′ 基线；A-3 连接角色 / 方向标注未做。
`DEFERRED` / `FAIL` / `UNDETERMINED` 均未清零，三视角仍 ①未达标 / ②未闭环 / ③未达标。
下一步：交第 5 轮独立只读复核。

### 10.10 第 6 轮第 1 步：独立复核 §6.2 M1–M5 补正（尺子措辞 / 账目 / 证据一致性）

**定位**：承接第 5 轮独立只读复核 `tmp/mitm/expert-review-round5.md §6.2` 的 M1–M5。
本步**只做措辞、标注与账目一致性补正**：不改产品源码、不重新构建 / 部署、
不动任何阈值 / 断言 / 超时、不把真实 FAIL 降级、不删测试换绿、不覆盖原始证据。
HEAD 仍 `6b588b4`，线上三件仍是 `7b6f2e9` 导出树（`stamp=20261107-152215`）。
**NO-GO 不变，不宣布任何视角「正常」，不闭环 A-5。** 以下按「存疑须澄清」登记。

**M1（判定器 `verdict.py` 过程性声称补正）**：文件头 rev2 说明原写
「`evaluate()` 只提取数值、不产生结论；故等价于『计算指标之前先判适用性』」，
`apply_profile_gate()` docstring 亦有同款声称。实际实现是：先由 `evaluate()` /
`record()` 形成初判（`PASS/FAIL/UNDETERMINED`），再由 `apply_profile_gate()` 在
`main()` 中于 `evaluate()` **之后**、结论用于 `view_status()` / overall **之前**，
把不匹配剖面的初判改写（原 FAIL → `PROFILE_N/A`、原 PASS → `DEFERRED`）。
结果与「计算指标之前先判适用性」等价，但实现是**后置改写、非前置短路**，
故已把两处 docstring 改为如实描述。结果正确、双重硬守卫真实，本次只改注释 /
docstring 措辞：未改任何可执行语句、未改 `PROFILE_NA` / `VERDICT_VERSION`
（仍 `r3-calibrated-20261107-rev2`）/ 门控集合 / 阈值 / 守卫 / 渲染逻辑。
逻辑零改动证明（见 `rev2-m1-check/ast_proof.txt`）：剥离 docstring 后
`ast.dump` 完全一致（108303 字符）、剥离 docstring 后字节码指令序列完全一致
（5090 条）、`python -m py_compile` 通过、源码 diff 仅 16 行且全在 docstring 内。
**如实披露**：docstring 净增 6 行，使 `verdict.py` 行号整体偏移（模块 docstring
后 +4、`apply_profile_gate` docstring 后再 +2，其后行号最多 +6）；改前文件 sha256
`ef6b625b…`、改后 `d2a9ac5b…`（仅 docstring 字节变化）。历史账目 / 复核报告对
`verdict.py:60-61 / :175-178 / :191-244 / :618-649 / :783-794` 等行号的引用
指**改前尺子**，按「原始证据不可覆盖」不回写。

**M2（N4 数量存疑，按「存疑须澄清」登记）**：派发任务措辞为「四项不精确」，
本文件 §10.9 N4 段与 `round4-evidence-index.md §8.3` 落盘为 **3 类**，
`expert-review-round4.md §5.2 N4` 原文亦为 **3 个主项**（第 3 项含 §3 /
§10.8 两处来源）。**第四项具体所指无法从落盘证据唯一判定**，不臆断、不编造，
不作有利或不利推定；已登记的 3 类内容覆盖 round4 §5.2 N4 的全部实质内容。
本条只登记数量差异，不改写 §1–§8 / §10.8 / §10.9 的历史陈述。

**M3（N5 产物内 scope 声明 + 原始产物备份）**：`rev2/active-feasibility{,2}.{json,md,log}`
共 6 个产物内部原无任何「仅台架可行性验证、不参与三视角验收判定」显式标注，
`.md` 首行仍为「# 三视角验收判定：active-feasibility{,2}」。本步先**逐字节备份**
这 6 文件到 `rev2/active-feasibility.pre-M3/` 与 `rev2/active-feasibility2.pre-M3/`
（`cmp` 校验一致），再在产物内补 scope：`.md` 标题改为含「仅台架可行性验证，
不参与三视角验收判定」、抬头新增一行边界声明；`.json` 新增一个顶层元数据键
`scope_note`（已核查 `verdict.py` 与 `recompute.py` 均不严格校验判定 json 顶层键集合，
加键不破坏任何校验）；`.log` 是判定器原始 stdout，按「原始证据不可覆盖」
**既有行零改动**，其边界由新增同名 `active-feasibility{,2}.SCOPE.md` 承载
（与样本 basename 同名，一组一份，逐一列明对应三个产物与处理方式）。
**账目登记：M3 仅追加 scope 声明，原始产物已备份**；校验（见 `rev2-m1-check/`）：
`.json` 去掉 `scope_note` 后与备份完全相等、`items/views/overall/counts/
verdict_version` 全一致；`.md` 仅 +3/-1 行（标题 + 边界声明 + 空行，其余逐行一致）；
`.log` 与备份逐字节相同。原有判定数值、状态、counts、三视角、overall 一字不动。

**M4（`GATE_IDLE_RULER_EXIT=0` 可核验性更正）**：本文件 §10.9 N1 camo 门段原记
`GATE_IDLE_RULER_EXIT=0`，`round4-evidence-index.md §8.4:179` 亦同。全仓精确核查
该标签仅命中这两处账目（另见 `expert-review-round5.md §6.2 M4` 的问题陈述），
`gate-idle-ruler-check.log` 及 `out-loop-r3` 任一 `.log` 中**都不存在**。可独立核验的
是日志末尾 `:289` `capture_profile=idle window=95s profile_skips=0 failures=0`，
配合 `web/e2e/test-camo-regression.cjs:728` 的 `process.exit(failures > 0 ? 1 : 0)`
可推出该门 exit 0（非编造）。两处账目已改用上述可核验表述，并显式注明
「日志内无 `GATE_IDLE_RULER_EXIT` 标签，先前账目该标签不可从落盘证据独立核验，
按存疑须澄清更正」。**历史 gate 日志本身未改动**；`_net/wsnet-release-20261107.md`
内无该标签，无需改。

**M5（修复前 `idle` 的 `V3-3` PNA 化须显式记账）**：rev2 重判 3 项
`FAIL → PROFILE_N/A` 迁移之一为修复前 `idle` 的 `V3-3 FAIL 14 (N=20) → PROFILE_N/A`
（见 `rev2/idle.json`、`rev2/comparison.md §逐项状态迁移`、`expert-review-round5.md
§3 问 3 / §4`），也是 before 样本里唯一 N≥20 的 V3-3 数值。这是**剖面适用性纠错**
（active-only 的 V3-3 在 idle 剖面不适用），`value / threshold / n` 原样留存可逐字复算；
改为 `PROFILE_N/A` 后 before/after 对照**失去一个可比 V3-3 数值**。
**此为纠错，非尺寸分布改善、非流量退化，不改变 NO-GO**。为保持账目一致性，
`round4-evidence-index.md §8.6` 与 `_net/wsnet-release-20261107.md §10(6)` 各补一条
同义登记。

**边界重申**：本步不闭环 A-5、不宣布任何视角正常、不撤销 NO-GO；
`DEFERRED` / `FAIL` / `UNDETERMINED` 均未清零，三视角仍 ①未达标 / ②未闭环 / ③未达标。

### 10.11 第 6 轮第 2 步：A-5 before 基线（真实浏览器 `/portal/` ≥120 s Idle 解密 C>S）

按 `expert-review-round5.md §6.4` 的顺序，M1–M5 补正后先补 A-5；A-5 第一件事是
**改产品之前**用当前线上 `7b6f2e9` 验证性部署取 before 基线，不能复用 `idle` /
`deployed-idle`（那两个窗口只 spawn 原生 exe、不加载 portal UI，`/api/peers=0`
是结构性缺席，不是被门控）。

**台架** `tmp/portal-idle-rig/portal-idle-capture.cjs`（新建，非产品、非判定器）：
真实 Edge + `/portal/#gate=` + 复用 `tmp/mitm/proxy.mjs` 的 TLS tee 解密 C>S +
`PORTAL_IDLE_MS=120000` + 统计 `GET /api/peers` 计数/gap；证据独立写 rig 目录，
不污染 `tmp/mitm/`；hosts 原始 Buffer 备份、收尾逐字节复原，六个 `*_proxy` 快照还原。
`node --check` EXIT=0、dry-run EXIT=0。

**三次 `--run`（前两次失败，原始产物全部保留）**：

1. `out-1794050565586-16796`：`proxy.mjs:25` 硬编码上游 `125.121.183.196` 已失效，
   `tls.jsonl` = `connect ETIMEDOUT`；修法 = 运行时 `HUB_HOST` 注入当前 IPv4
   （本机 DNS 现为 `125.121.0.247`），**不改 `proxy.mjs`**。
2. `out-1794050809365-6388`：导航与 TLS 上游均成功，但 `http.log:1-2` 是
   `GET /portal/ HTTP/1.1` → `HTTP/1.1 404 Not Found`（947 B 同形页），
   浏览器只加载了该页引用的 `/style.css`，`main.js` 从未请求 →
   `main_js_200=false, api_peers_get_count=0`。根因：`#gate=` 在 fragment 里
   不随请求发送；`server.rs:189 front_door` → `gate.admits()` 只认 header 中
   Basic/Bearer，无凭据时回**同形 404 而非 401**。真实浏览器是先带 Basic 访问
   `/enter` 并把凭据缓存到该 origin 再经 303 落 `/portal/` 的。
   修法 = 台架侧 `context.setExtraHTTPHeaders({Authorization: Basic <ticket>})`
   等价呈递该 origin 凭据（`gate.rs:296-301` 对 `/enter` 票据同样接受），
   **产品源码 / 闸门 / `proxy.mjs` / `verdict.py` / camo 门断言 / 任何阈值超时一律未改**；
   同时把「portal 文档响应必须 200」加为**更严**的门槛（收紧，不是放宽）。
   另修：stderr / `page.url()` 的 `#gate=` 脱敏 `scrub()`、入口注释警示旧 IP 失效。
3. `out-1794051821606-364`：`CAPTURE_EXIT=0`，四要素成立。

**before 基线观测数值（只陈述，不判定）**：文档 200、`main.js` 200、
`edge_started 156.0.4314.58 headful`；窗口 `[2058, 122064]`（proxy t_ms 轴，
`elapsed_ms=120006`）；`GET /api/peers` 全时段 **26** 次、窗口内 **25** 次，
gap `n=24 min=4685 max=5002 mean=4986.8 median=5000`；26/26 带 `authorization`
（值长 154 = `Basic ` + base64(":"+108B 票据)），`api_peers_response` 26 条均 200。
稳态 5 s 节拍，与 `web/portal/main.js:1197` 无条件 `setInterval(refreshPeers, 5000)`
（`:995`，无 `clearInterval`）一致 ⇒ **Idle 剖面被管理面轮询污染，不经 `LiabilityPhase`**。
收尾 `hosts` 逐字节一致（`cmp -s`）、六个代理还原、`git status --short` 空。

**尺子/账目补正（同批）**：`summary.txt` 里 `api_peers_get_count(全流程)=1` 标签不实
——`load-proof.json` 是导航后 ~20 ms 的**快照**，不是全流程计数；
`gate_key_field_set=false` / `api_peers_last_status=null` 属取值时机：
`main.js:1215` 的 `async loadCore()` 要先 `await import(wasm)` + `await mod.default()`
（`:250-251`）才在 `:259/:287` 填 `#gate-key`，而 `:1196/:1197` 是模块顶层同步语句，
源码 `:288-291` 注释已自述该顺序。**原始证据不可覆盖**：本批次 `summary.txt` /
`load-proof.json` / `http.log` 逐字保留、不重算、不重跑，追加
`WORDING-AND-SCOPE-CORRECTION.md` 承载补正；台架脚本已改标签措辞供 after 使用。

**证据力边界**：① 凭据呈递是台架侧等价补偿，与真实 `/enter` 流程仅呈递路径不同，
该产出**不得用于头形类判定（V2-\* 等）**；② `http.log` 的 `authorization` 无法区分
来自台架补偿头还是 `main.js` 的 `gateHeaders()`，不能用来证明门户自身凭据链正常，
本批次也不需要证明；③ `http.log` 含 24 h 短期票据的 Authorization 头，
证据仅限工作区内、不得外传，不改写不脱敏覆盖；④ 台架无任何阈值/断言，
不产生 PASS/FAIL，不计入三视角表；若要把 `/api/peers` 计数纳入同口径判定，
须另立观测指标并经独立只读复核（当前 `verdict.py` 无该指标）。

**边界重申**：本步只补齐 round4 §5.4 第 2 步所缺的 before 基线，**不闭环 A-5**。
P2 产品整改（`wasm_bindings.rs` 相位查询实例方法 + `main.js:1197` fail-open 相位门）、
`build-wasm.sh` / `release.sh` 重建、`git archive HEAD` 重取 md5、Hub 与客户端同批部署、
after 同口径 ≥120 s 抓包、wasm 腿 / node supervisor / Hub supervisor 的 Idle 零上行
反例测试**全部未完成**。总体裁定仍 **NO-GO**，不得部署上线，不得宣布任何视角正常；
`DEFERRED` / `FAIL` / `UNDETERMINED` 未清零，A-1 / A-3 / A-4 仍部分闭环。

---

### 10.12 第 6 轮第 3 步：A-5 产品整改 + 同源重建 + 同批验证性部署 + after 同口径抓包

完整收据 `_net/wsnet-release-f9e318a.md`。本节只登记循环结论与边界。

**§10.11 措辞补正（须留痕）**：上一节把 P2 写成「`main.js:1197` fail-open 相位门」，
不精确。回读 `uplink-source-audit.md §2 S6/S7` 后纠偏：真实浏览器 `/portal/` Idle
抓包必须 `/api/peers=0`，before 页面本身无活动会话，若 no-session 也 fail-open
则 after 不会变化。落地语义是**无活动会话 ⇒ 静默；有会话 ⇒ 查 `LiabilityPhase`；
仅绑定缺失 / getter 异常 ⇒ fail-open**。原始 §10.11 不改写，本处登记更正。

**落地链条**：

1. HEAD `f9e318a @ R2/A-5: gate the portal peers poll on LiabilityPhase`，
   `15 files changed, 181 insertions(+), 1 deletion(-)`，工作树干净；
   `git archive HEAD` → `tmp/wsnet-f9e318a.tgz`（4,883,156 B /
   `a1fe8a688d8dbda85884bcd52998feb3`），本机 `tmp/export-f9e318a/` 与远端
   `/root/wsnet-f9e318a/`（`NO_GIT=yes`）两份展开树 md5 对齐；
   三处 wasm `f503dbb8…`、`main.js bdc1c3c9…` 与 HEAD 一致。
   **本轮未新增任何 tracked 源码**（三端反例测试若新增会改变 HEAD 并与导出树
   身份错位，按循环顺序留到下一轮）。
2. 三件同源产物：Linux Hub `1d0985c8…`（远端离线 6m32s）、Windows exe
   `28834f78…`（本机 `release.sh` 8m48s，`RELEASE_F9E318A_EXIT=0`）、
   伪装扩展 `88e7cd4e…`（681,464 B）。日志 `terser: yes` /
   `strings: 398 literal(s) encrypted` ⇒ **未复现 minifier 静默降级**。
3. 部署 `stamp=20261107-201229`（`tmp/mitm/deploy-f9e318a.sh`，
   `DEPLOY_SSH_EXIT=0`）：三件 md5 预检 → 全量备份 → stop → 停机旧/新
   `hub check` exit 0 → 原子替换 → start，PID 3935784，`trap cleanup EXIT` 自动回滚。
   回滚件三件齐全（旧件 `2b3977c0… / eb27b8bd… / 643af51c…`）。
   **线上 `GET /portal/main.js` md5 与 `git archive` 导出树逐字节一致**，
   含 `peersPollAllowed` / `session_is_liability_active` 与 `:1233` 门控行。
4. A-5 after 抓包 `out-1794053611758-17956`：与 before **同一台架文件**
   （`ec4af755…`）、同一参数（108 B 票据 / `HUB_HOST=125.121.0.247` /
   `HEADFUL=1` / `PORTAL_IDLE_MS=120000` / 清六个代理）、同一预检
   （`HUB_PROBE=401` / `TICKET_BASIC_API_PEERS_HTTP=200` / `UNAUTH_PORTAL_HTTP=404`），
   `AFTER_CAPTURE_EXIT=0`，hosts 逐字节复原、工作区干净。
5. `tmp/mitm/a5-compare.py`（独立只读对比器，`MET/NOT_MET`，不动 `verdict.py`）
   → `tmp/mitm/out-loop-r3/a5-after/`：`parameter_drift=0`、
   `before_window_peers=25 → after_window_peers=1`、`threshold=0`、
   **`a5_s6s7_literal_gate=NOT_MET`（exit 1）**。自测（before 同时当 before/after）
   输出 `25/25/NOT_MET`，证明对比器不自行换绿。
6. §5 固定收尾：`deployed-idle-f9e318a-gate.log` `CAMO_SECS=120`，
   `capture_profile=idle window=120s profile_skips=0 failures=0`，
   `F9E318A_GATE_EXIT=0`，断言 13 仍 DEFER、5/6 仍 skip。
   当前 rev2 尺子（`verdict.py` md5 `5d66994f…`，**本轮未改一字**）分别重判
   `deployed-idle` 与 `deployed-idle-f9e318a`：`10P/5F/6D/3NA/1U`、
   overall 未达标、三视角 ①未达标/②未闭环/③未达标，**两份完全一致**；
   `deployed-compare.py` → `rev2-deployed-compare/comparison.md`：
   **25 项状态差异 0、阈值差异 0**，8 项观测值自然波动。
   首次内联生成 MD 被 shell 反引号命令替换污染，坏产物留档
   `comparison.shell-quoting-corrupted.md`，改独立脚本重生成；JSON 自始完好未覆盖。

**关键判读（不得粉饰）**：after 全时段仅 2 次 `/api/peers`（`t_ms 2294 / 2584`，
间隔 **290 ms**），分别来自 `main.js:1196` 模块顶层一次性刷新与 `:292` `loadCore()`
完成后的一次性刷新（wasm `2338` 落地后触发）；`setInterval` 已被门控，
无会话 ⇒ `peersPollAllowed()==false`。**5 s 定时节拍确已消除**（25→1、gap n=0、
无 5000 ms 间隔），但第二次落在 Idle 窗口起点 `2469` 之后 115 ms，
属**加载期一次性刷新的窗口边界效应**，窗口内计数为 1 而非 0。
按「不放宽阈值 / 不降级断言 / 不删测试换绿」，S6/S7 字面门槛判 `NOT_MET`，
**A-5 仍未完全闭环**；不改窗口定义、不把「无 5 s 周期」写成「零上行」。

**尺子边界**：`verdict.py` 25 项清单无 `/api/peers` 指标，A-5 是
`uplink-source-audit.md §2 S6/S7` 的**证据项**而非 `V*` 指标项；
硬塞进 25 项会改变三视角状态口径（属动尺子）。故本轮 25 项判定表未改口径，
A-5 另立独立对比器。无阈值放宽、无断言降级、无超时调整、无剖面拼接、
无测试删除、无原始证据覆盖。

**仍缺项**：① S6/S7 字面「0」未达（下一轮须处置 `main.js:292` 并重新
`git archive` → 重建 → 同批部署 → 同口径重抓）；② 三端 Idle 零上行反例测试
（wasm 腿 / node supervisor / Hub supervisor）仍全缺；③ 台架页面无活动会话，
只覆盖「无会话 ⇒ 静默」分支，「有会话且 `LiabilityPhase::Idle` ⇒ 门控」
**未被本抓包证明**；④ 凭据呈递为台架侧等价补偿，不得用于头形类 `V2-*` 判定；
⑤ P0-1 `online=[]`、A-1 flake、A-4 真实 active 负载、A-3 连接维度、
`V2-9` 生产 h2、`V3-6` 长窗口均维持前序未闭环结论。

**裁定：维持 NO-GO，不宣布任何视角「正常」，不视为 A-5 已闭环。**
下一步交独立只读复核（`expert-review-round6.md`），由复核员裁定缺陷清单与下一轮顺序。

### 10.13 第 6 轮收尾补记：两起失败如实登记，循环协议未闭合

**F-1：第 6 轮独立只读复核未完成（硬阻塞，不得推定裁定）**
`round6-reviewer` 运行 **23m46s** 后失败，错误为平台
`429 Credits exhausted`（额度耗尽，非网络瞬断、非证据问题）。
5 步核验中 `#1 源码身份`、`#2 部署合规` 已标记 completed，`#3/#4/#5` 未完成；
`tmp/mitm/expert-review-round6.md` **零产物**（`ls` 无任何 round6 文件 / 部分稿 / 临时稿）。
按职责分离铁律：**实施方不得代写复核报告、不得替复核员给出总体裁定、不得把
「前两步已完成」拼成「复核通过」**。故本轮「独立专家复核」环节**缺失**，
循环协议（修复 → 抓包 → 同口径判定 → 独立复核 → 记账 → 下一轮）**未闭合**。
`expert-review-round6.md` 仍为唯一待产出依据；下一轮顺序、A-5 缺陷清单、
「是否允许调整 Idle 窗口起点代替改产品」的裁决**全部悬空**，不得自行裁定。

**F-2：陈旧后台远端构建任务失败，不影响已核验的部署证据链**
后台任务 `tWperY`（命令为 `ssh -p 5822 root@1.thas.cc` 执行
`/root/wsnet-f9e318a` 的 `cargo build --release -p wsnet --offline`）运行
**13h2m50s** 后 `failed / exit 255`，输出仅
`Read from remote host 1.thas.cc: Connection reset by peer` +
`client_loop: send disconnect`。这是**该后台 ssh 会话的连接中断**，
不是 `LINUX_BUILD_EXIT` 非零、也不是构建失败的证据（日志里没有 `LINUX_BUILD_EXIT`）。
为区分「陈旧任务失败」与「部署结果」，独立重连远端复核线上实况（`SSH_EXIT=0`）：

| 项 | 线上实况 | 与 §10.12 / 收据比对 |
|---|---|---|
| `/usr/local/bin/wsnet` | `1d0985c8b18a9c3ff62669461d3b7e5c` | 一致 |
| `/opt/wsnet/downloads/wsnet-x86_64-pc-windows-gnu.exe` | `28834f78513512254e2794856f5ef2af` | 一致 |
| `/opt/wsnet/downloads/tab-helper.zip` | `88e7cd4edec1275935bb8c9602f26eb1` | 一致 |
| `systemctl is-active wsnet` | `active`，`MainPID=3935784` | 与部署日志一致 |
| 三件 `.bak-20261107-201229` | 齐全 | 与部署日志一致 |

⇒ 该失败**不推翻** `DEPLOY_F9E318A_OK stamp=20261107-201229` 的证据链，
但按「不静默吞失败」如实登记；不得把 `tWperY` 说成成功，也不得用它去补
任何源码身份或构建结论。部署定位仍为**验证性部署**。

**本轮已完成的补充收尾（不依赖复核员）**
1. `git status` 里 5 个 `20:19` 产生的 **0 字节**中文名空文件（shell 内联
   heredoc 反引号命令替换污染的重定向产物：`25` / `A-5` / `判定器版本` /
   `本收据不产生三视角` / `本收据\uf02a\uf02a不并入\uf02a\uf02a`）
   由 `tmp/mitm/archive-root-debris.py` **只归档不删除**到
   `tmp/mitm/root-shell-quoting-debris-20261107/`（含 `manifest.json`，
   逐个校验 0 字节普通文件），`git status` 复干净。它们未跟踪、
   `git archive HEAD` 不含，源码身份与尺子均不受影响。
2. `.workbuddy-ai/memory/2026-11-07.md` 追加第 6 轮完整记账。
3. 两轮**只读**技术调研留档 `tmp/mitm/idle-uplink-test-feasibility-20261107.md`：
   三端 Idle 零上行反例测试的代码定位、覆盖矩阵、产品 hook 判定、坑与口径边界。
   **决定性前提**（已逐行核验）：`crates/wsnet-session/src/engine.rs:2935-2937`
   的 `now_ms()` = `self.started.elapsed()` 真实墙钟、不可注入；
   `crates/wsnet-web/src/session.rs:283` 的 `tick(&self, _now_ms)` 忽略入参。
   故不动产品时虚拟毫秒步进**无法**让真实分类器自然进 Idle；三条路径
   （A 真实墙钟 ≥5 s 静默 + ≥90 s 观察、B 改核心引擎加测试时钟钩子、
   C 沿用 `liability_force_phase` 绕过分类器）中 C **不得作为验收证据**，
   A/B 产出的三端测试也**仅作补充单元/集成证据**，硬验收线仍是
   「真实二进制 + TLS MITM 抓包」。该留档明确标注不参与判定、
   与独立复核报告严格分离、不预判 round6 的下一轮顺序与窗口定义裁决。

**当前状态**：`git` 干净、HEAD 仍 `f9e318a`、`verdict.py` 一字未改、
工作区记忆已记账。**总体裁定维持 NO-GO**：A-5 的 S6/S7 字面「0」仍
`NOT_MET`（25→1），三端 Idle 零上行反例测试仍全缺，「有会话且 Idle」分支未证，
P0-1 / A-1 / A-4 / A-3 / `V2-9` / `V3-6` 未闭环，DEFERRED / FAIL /
UNDETERMINED 未清零。**不宣布任何视角「正常」**；第 6 轮独立复核未完成，
待平台额度恢复后由**独立只读复核员**重跑，或由用户裁决其他合规路径。
