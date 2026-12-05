# wsnet 伪装加固 第 0 轮判定器独立复核报告

- 复核人：general-purpose-1（独立只读复核，未参与前序实现）
- 日期：2026-11-05；性质：**只读**。未改任何产品代码/配置/抓包日志/文档，未启动进程、未改 hosts/client.toml、未连生产主机。本报告是唯一新增文件。
- 依据：`docs/CAMO-REMEDIATION-PLAN.md`（§2/§3.2/§4/§5/§7）、`tmp/mitm/verdict.py`、两份 `verdict*.json`/`*.md`、`c2-analyze.py`、两份 `analysis-stats*.txt`、`wire.log`/`http.log`/`clienthello.jsonl`、源码与 `Cargo.toml`/`Cargo.lock`。
- 口径纪律：所有断言带样本数 N；0 命中一律写「在 N 上 0 命中」，不写「全部合规」；数字只取自日志与 `verdict.json`。

---

## 0. 结论速览（三视角分开，不合并总分）

**数据一致性告警（先于一切结论）**：任务描述给的两组计数与磁盘产物不符，须先澄清以哪个为准。
- 主样本 `verdict-round0.json:5-8` 实为 **3 PASS / 14 FAIL**（`verdict-round0.md:7-23` 同），非「4 PASS / 13 FAIL」。
- 基线 `verdict.json:5-9` 实为 **12 PASS / 2 N/A / 3 UNDETERMINED**（`verdict.md:7-23` 同），非「11 PASS / 3 N/A / 3 UNDETERMINED」。

| 视角 | 主样本 17 项中该视角 | 结论 |
|---|---|---|
| ② 可解密中间盒 | 3 PASS / 3 FAIL（V2-1~6, N=675/674） | 身份层已基本成型；3 条 FAIL 中 **V2-6 是确定误报**，V2-5 与计划「不假声明」冲突，仅 V2-4 是本轮真实缺陷 |
| ① 被动旁路 | **0 PASS / 5 FAIL**（V1-1~5, N=9） | 5 条全 FAIL 且方向真实，但全部指向 TLS 栈（R4）与轮次时钟（R2），本会话不可闭环 |
| ③ 流级分类器 | **0 PASS / 6 FAIL**（V3-1~6, N=685/1367/670/9/6） | 6 条 FAIL 中 **V3-4 是负载场景误报**、V3-1 阈值无基线、V3-6 判据与窗口不自洽；V3-2/V3-3/V3-5 方向真实 |

**总体**：判定器可作「线索生成器」，**不可直接当验收锤**——17 条里至少 3 条误报/口径错误、5 条阈值是计划外自定、3 条存在漏报面。① ③ 两视角在本次会话内均不可能宣布「正常」。

---

## 1. 判定器可信度复核（任务 1）

`verdict.py` 共 17 条：`V2-1~6`(6) + `V1-1~5`(5) + `V3-1~6`(6)。逐项与 §2/§3.2 比对：

### 1.1 判据与计划不一致（按性质归类）

| 类型 | 条目 | 计划 §2/§3.2 | 判定器 | 影响 |
|---|---|---|---|---|
| **阈值放宽**（漏报） | V1-1 | 1790–2125 B | 1700–2200 B | CH 落在 1700–1790/2125–2200 会 PASS 但计划未达标；本轮 N=9、实测 253/552 B 不受影响 |
| **阈值放宽**（漏报） | V1-2 | 18–19 扩展 | 16–21 | 同上；本轮 N=9 全 11 不受影响 |
| **取下限弃基线锚**（漏报） | V1-5 | ≥10 s，基线 59–60 s | ≥10000 ms | max_idle 刚过 10 s 仍远不像浏览器（基线 N=3：60002/59317 ms）会 PASS |
| **计划明标待定却写死**（口径错误） | V3-1 | ≥4 bit 标注「⚠️待重定、先补证据、或换主判据」 | 写死 ≥4.0 并判 FAIL | 见 §1.2 专项 |
| **计划无数值、判定器自定** | V3-2 | 「显著下降」 | ≤0.60 | 0.60 **恰等于基线实测 0.6**（基线 N=10），贴基线反推，稳健性差 |
| 同上 | V3-3 | 「请求体去重 10 → 显著下降」 | ≥20 | =主样本 10 的 2 倍；基线 0 个 POST → UNDETERMINED，无对照 |
| 同上 | V3-4 | 「出现 >5 KB 响应」 | >8000 B 且 ≥1 | 与计划口径（5 KB）不一致，见 §1.2 专项 |
| 同上 | V3-6 | 「抖动化、无稳定周期」 | 窄带外 ≥0.40 | 无基线锚（基线此项 UNDETERMINED），见 §1.2 专项 |
| **未按计划分场景** | V2-4/V2-5 | 导航/子资源两套顺序（§3.2、R1-a/b） | 统一 ≥0.95 覆盖全部请求 | 判据简化；V2-5 还与「不假声明」直接冲突 |
| **漏报面** | V2-2 | 头名/值无产品名 | 排除 host/referer/origin/location | 域名 `wsnet.thas.cc` 在 N=678 条头值里（stats:97）被正当排除，但它是 R5 的真实身份泄漏，17 条判据未覆盖 |
| **漏报面** | V2-3 | Bearer 形态 | 只查 `Bearer ` + 三段 | 不查令牌是否变化；日志 `Authorization` N=671、**唯一值=1**（stats:140，与计划 §1「跨会话变化」措辞不符，口径待澄清），恒定复用会 PASS |

`0 样本守卫`本身正确（`record()` n=0→UNDETERMINED，`verdict.py:73-80`），但**是单向的**：只把基线 N=10 的 V3-1 判 UNDETERMINED，却让主样本 N=685 继续套用无对照的 4 bit 阈值判 FAIL（§1.2）。

### 1.2 四个专项

**① V2-6：1 条载体请求缺 `session=` 是合法 Auth bootstrap（确定误报，铁证）**
- `verdict-round0.json:69` `session=670/671`；`analysis-stats-recheck:150` `Cookie 含 session= 670/674`。差值 4 = 3 个壳子资源（`/style.css`/`/app.js`/`/favicon.ico`，`http.log:4/7/10`）+ 1 条载体。
- 该载体 = `http.log:13`：`t_ms=20989`（全会话**第一条** `/api/events`）、`conn=m2`、`cookie:"sid=af0f...c7f"`（仅站点 sid，无 session=）、**带 `authorization: Bearer ...`**、`content-length:716`。716 B 是 670 个 POST 里**最大且唯一**的（stats:175, `(716,1)`）。
- 代码佐证：`http.rs:452 bind_headers()` **总是**写 `session=`（:483-494），故这条必然没走它；`http.rs:266` 注释明确列出四种请求形态含「**the `Auth` bootstrap**」、`http.rs:271 client_with_gate()` 只带 gate Bearer 默认头。绑定完成前无 `bind_key`、无法构造 `BindProof`。
- 计划 §9 明确「B9 两段式引导……不修，是正常引导」。判定器用全局 `all("session=" in c for c in carriers)`（`verdict.py:148-149`）把设计上必然缺一次的首包判 FAIL——**误报，应改判定器（按 conn 豁免每会话首条），不改产品**。

**② V3-6「窄带外比例」能否识别 48–50 s 周期：能抓单周期，但判据本身不自洽**
- 逻辑（`verdict.py:241-254`）：过滤 <5 s 启动 burst → 取剩余 gap 中位数 `med` → 算落在 `[0.8med,1.2med]` 的 `tight` → `窄带外=1-tight`，`ok = tight<0.60`。
- 实测 `verdict-round0.json:207` gaps=`[49568,49996,48331,48820,48715,15146]`（N=6）。`med≈48767`，5 个 48–50 s 全在带内，`tight=5/6=0.833`，窄带外 0.167 → FAIL。`analysis-stats-recheck:59-65`（c3~c7 存活 47.5–49.2 s）独立印证。**结论：对「单一稳定周期」有效，这一条 FAIL 方向正确。**
- 但三点不可作为验收锤：(a) 用相对中位数 ±20% 带，**不识别具体 48–50 s 数值**，也不识别双峰/多峰规律；稳定 25 s 或 120 s 同样 FAIL，抖动后只要离散就 PASS，量化的是变异系数不是周期性；(b) `0.8/1.2/0.60/0.40` 全为计划外自定，基线此项 UNDETERMINED（`verdict.json:183` gaps=`[101346]`）无锚；(c) **N≥5 门槛与回归窗口不自洽**：P0-3 把 `CAMO_SECS` 设为 90 s（§3.1/§6），按 48–50 s 周期 90 s 窗口只有 1–2 个会话级 gap，扣掉 <5 s 后远 <5 → 恒判 UNDETERMINED。要 ≥5 次重连需窗口 ≥250 s（本次主样本 329.1 s，stats:8）。§6「新增断言 13，≥5 次重连样本」在 90 s 窗口下物理上无法满足。

**③ V3-4「下行 >8000 B 记录」是负载场景差异 + 部署阻塞，不是客户端伪装缺陷（误报）**
- `verdict-round0.json:181-184`：主样本 `big=0, N=1367`；`analysis-stats-recheck:70` S>C app 记录 `n=1367 min=19 max=5147 ... >8000B记录=0`。所有 N=675 个响应 `body_bytes=0`（:172，台架不记录 chunked/编码体）。
- 对照基线 `analysis-stats:40-42`：S>C `n=1317`、**>8000B 记录 1299**（1298 条 16401 B 满记录）、下行合计 21,314,334 B（:36），来自 21,275,616 B 的 `/download/wsnet`（§3.2）。
- 计划自己归因于此：`§3.1 P0-1`「节点不在线，站点可用流量偏少，C3 的大流量段根本抓不到」；`§3.2 勘误 4`「C2 样本 0 条」；`§2` 把大响应列为「负载场景」。根因是**出口节点离线（P0-1 部署动作）+ 无大下载场景**，不是客户端代码能修的缺陷。判定器把它列为本轮 FAIL 会误导修复方向（让人以为要改客户端去「造」大下行；而基线 16401 B 是真实文件分段，客户端无法凭空生成 21 MB 内容）。**归类「需负载场景才有意义」，且依赖 P0-1 节点上线 + P0-2 式大下载抓包。**

**④ V3-1 熵 ≥4 bit 在 N=685 是否站得住：N 够，阈值不站得住**
- `verdict-round0.json:148-153`：主样本 `2.057 bit, N=685` FAIL；`verdict.json:129-133`：基线 `2.646 bit, N=10` UNDETERMINED（守卫生效）。
- **统计效力**：N=685 对离散长度分布（唯一 17 个值、top3 占 90%，stats:67-69）估计熵**完全够**，2.057 bit 这个点估计稳健，抽样误差不是问题。
- **问题在阈值与可比性**：§2 明标 4 bit「⚠️ 阈值待重定、缺基线支撑、不放宽、先补证据」；§3.2 勘误 2 要求先补「持续活跃浏览」基线或**把主判据换成「前 3 长度值占比 / 请求体去重值」**；§7「不同量级样本不得直接比较」。唯一对照是 N=10、2.65 bit 且场景为「一次导航 + 下载 + 95 s 空闲」，与 N=685 的持续心跳不可比。判定器把计划自己存疑的 4 bit 写死并给出确定 FAIL，属程序与 §2/§3.2 不一致。
- **但不冤**：2.06 bit（N=685）远低于 2.646 bit（N=10），且 top3 90%、唯一 17、POST body 去重仅 10（stats:175）——这些是**独立于熵阈值**的强缺陷信号。正确做法：V3-1 标「阈值待定/证据不足」，主判据换 V3-2/V3-3，或完成 P0′ 后重定；不得据此放宽阈值。

### 1.3 误报 / 漏报清单
- **误报（把正常/非缺陷判成缺陷）**：V2-6（Auth bootstrap）、V3-4（负载/部署）、V2-5 中 `accept-encoding`/`connection`（R1-b「**不接受假声明**：前置 nginx 未开 gzip/br 不要凭空加 `accept-encoding`」、§3.2 勘误 3；判定器却强制齐备 ≥0.95 → 遵守计划反而 FAIL）。V3-1 属「阈值口径错误」而非数值误报。
- **漏报（把缺陷判成 PASS）**：V2-2 未覆盖域名产品名（N=678，R5）；V2-3 不查令牌变化（N=671 唯一值=1）；V1-1/V1-2/V1-5 阈值低于计划目标。

---

## 2. 第 1 轮缺陷清单（任务 2）

**分类口径**：按 §5 批次顺序，本轮（R1）只含身份层残留；R2/R3/R4 是后续设计级/独立批次，不属「本轮代码修复」。三类无法覆盖全部 14 条，故补「误报/判据」一列并说明归属，避免强行塞类。

| ID | 实测（带 N） | 分类 | 确切代码落点 |
|---|---|---|---|
| V2-4 | host 首行 0.0，`cookie` 671/`user-agent` 4（N=675） | **A 可本轮代码修复**（R1-a） | `wsnet-node/src/http.rs:452 bind_headers()`、`wsnet-node/src/ws.rs` 绑定头；头序受 `HeaderMap` 迭代顺序影响，需 `transport_policy.rs:18-20` 的 §6.6 约束一并核对 |
| V2-5 | 常见头最低齐备率 0.0（N=675，5 个头各 0.0） | **A（有条件）** R1-b | `wsnet-node/src/transport_policy.rs:51-65`（钉死 UA）、`http.rs:271-285`；**须先裁决「不假声明」**：`accept-encoding` 在前置 nginx 未协商 br/zstd 前不得补 |
| V2-6 | `session=670/671`（N=674 cookies） | **误报 → 改判定器** | `http.rs:266`（Auth bootstrap）、`http.rs:271 client_with_gate`、`http.rs:452 bind_headers`；产品不改（§9 B9） |
| V1-1 | CH 中位 552 B，sizes=[253,552,...]（N=9） | **C 需独立立项（TLS 栈）** R4 | `Cargo.toml:115-125`、`wsnet-node/src/tls.rs:144 ClientConfig::builder()` |
| V1-2 | 扩展数 11×9（N=9） | **C** R4 | 同上；rustls CH 构造 |
| V1-3 | GREASE 0/9（N=9） | **C** R4 | 同上 |
| V1-4 | PQ 0x11ec 0/9（N=9） | **C** R4 | 同上 + ring provider |
| V1-5 | 最长静默中位 977 ms，idles 含 20031（N=9） | **R2 批次（非本轮）** | `wsnet-node/src/hub.rs:1681-1686`（`interval`  trio）、`:63/:76/:99` 常量（500 ms / 20 s / 250 ms）、`wsnet-session/src/liability.rs:47-73,911`、`engine.rs:5312/5379/5430` |
| V3-1 | 2.057 bit（N=685） | **误报/待补证据（P0′）**，方向真实属 R3-a | `wsnet-session/src/padding.rs:33-62`（`PaddingShape::WebRecords` 已实现但 `disabled()` 默认关闭，:78-85） |
| V3-2 | top3 占比 0.898（N=685） | **R3-a 批次（非本轮）** | 同上 `padding.rs`；上行信封/填充 |
| V3-3 | POST 去重 10（N=670） | **R3-a 批次（非本轮）** | 同上 + `transport_policy.rs` profile/codec |
| V3-4 | >8000 B 记录 0（N=1367） | **B 需负载场景**（+ P0-1 部署） | 非客户端缺陷；负载侧是 `wsnet-node/src/hub.rs:1266,1335,1350,1629`（POST/SSE 下行）、前置 nginx 与出口节点 |
| V3-5 | 每连接最大在途 1（N=9） | **R3-b 批次（非本轮）** | `wsnet-node/src/hub.rs:1213,1225,1266,1629,2148`（carrier 调度、FIFO lane、ready_gate_bypasses） |
| V3-6 | 窄带外 0.167（N=6） | **R2 批次（非本轮）+ 窗口不自洽** | `liability.rs`/`engine.rs`（轮次）、`wsnet-node/src/background.rs:229-282`（已有 decoy jitter 2–15 s）、`wsnet-limits/src/lib.rs:254-256,374` |

- **A 类（本轮可修，实为 2 条）**：V2-4、V2-5（后者带前置裁决）。
- **B 类（需负载场景）**：V3-4；另 V3-1/V3-6 需新抓包证据（P0′ / ≥250 s 窗口）才「有意义」。
- **C 类（需独立立项 TLS 栈）**：V1-1~V1-4（4 条，R4）。
- **其余 6 条**属 §5 已排定的 R2/R3 设计级批次，或判定器误报，不应计入「第 1 轮代码修复」。

---

## 3. 最高风险修复可行性（任务 3）

### R2 心跳去节拍化（V1-5 / V3-6）
- **现状不变量**：`liability.rs:47-51` `PROOF_DUE_MS=2 s`、`PROOF_GRACE_MS=10 s`、`PROOF_EXPIRY_MS=12 s`；`:71 PROMPT_MIN_MS=1 s`；`:73 KEEPALIVE_MS=20 s`；`:880/882/911`「2 s 逾期进 Degraded / 12 s 关会话 / 每轮 due=now+2 s, expiry=now+12 s」。`hub.rs:1681-1686` 用 `tokio::time::interval` 驱动 stall_check(500 ms)/keepalive(20 s)/liability(250 ms)；`engine.rs:5312/5430/5509` 每次 `ProofClock::advance(now)`。实测 N=685 上行记录约 2 条/s（stats:74 的每秒直方图以 2 为主）、间隔中位 472 ms、>2 s 间隔 0（stats:73-84）。
- **可行性**：中等偏低。`background.rs:229-282` **已有** decoy jitter 基础设施（`BACKGROUND_JITTER_MIN/MAX_SECS=2/15`），「抖动」不是从零写；但计划目标 15–45 s，需扩上限并让 keepalive 走事件驱动。真正难点是 §4/§8 已指出的：liability 状态机把「2 s/12 s 判定点」**绑定在 1 s 轮次**上，改「字节/事件」时钟会破坏 `BLACK_HOLE_AFTER`、`carrier_fault`、`r06`/`r08`（Linux 侧已知红）语义；断线发现从 ~2 s 退化到几十秒。
- **会破坏**：proof round 的 due/expiry 时序契约、`Degraded`/关闭判定、断线检测延迟、`r08_residency_fairness` 时间敏感断言、FIFO/ready_gate 不变量（`hub.rs:1213`）。必须按 §5 先修订 DESIGN §5.3，保留旧轮次开关做对照，**不可直接删测试或放宽超时**。

### R3 尺寸熵 / 下行聚合 / FIFO（V3-1/2/3/5）
- **R3-a 可行性偏高**：`padding.rs:33-62` 已有 `PaddingShape::WebRecords`（双峰 1400 B / 16384 B、±32 jitter、阈值 8192 B），且 `:23-25` 明确 padding 从「session-independent extra-byte budget」扣，**不动 credit / 10 s 恢复窗口 / 64 KiB burst / control reserve**——预算隔离已设计好，不需动协议/线格式。当前默认 `disabled()`（`:78-85`），故 N=685 熵仅 2.06 bit。**反直觉风险**：把所有小记录 pad 到 1400±32、大记录到 16384，会产生两个新尖峰，可能反而**抬高** V3-2 的 top3 占比、压低 V3-1 熵——而判定器恰用这两个指标验收，启用后需实测 before/after，不能假定「启用即变绿」。带宽代价 §4 估 +30–80%。
- **R3-b 风险最高**：`hub.rs:1213`「changes no budget, credit, **FIFO lane** or deadline」、`:299/807 ready_gate_bypasses`（R10 E1 断言）、`:1266` POST/SSE 双 reader、`:1629` fan-in 单队列。下行聚合 + 50–500 ms 抖动 + 有限并发会直接触碰 **FIFO 不变量**与「控制车道不得借道越过前序业务」（§4 R3-b），影响业务延迟；`carrier_fault` 是已知负载敏感 flake。必须真实二进制端到端门 + 带宽/延迟回归可测。
- **共同约束**：§4 要求 R3-a 与 R3-b **合并一批**、且「与 R2 一起设计，别分两次改尺寸」；门 5 须先过 P0′ 重定阈值，**不许靠降低阈值换开门**。

### R4 rustls 0.23 + ring 能否注入 GREASE/PQ ClientHello（明确判断）
- **配置事实**：`Cargo.toml:115-120` `rustls = { version="0.23", default-features=false, features=["ring","std","tls12","logging"] }`；`:121-125` `tokio-rustls 0.26` 同样 `ring`；`:126-132` 注释说明**刻意选 ring 以避开 aws-lc-rs 的 cmake/C 工具链**。`Cargo.lock:1494-1497` rustls **0.23.45 官方 crates.io**，无 `[patch.crates-io]`、无 vendor、无 fork（已核）。落点 `wsnet-node/src/tls.rs:144`。
- **抓包印证**：主样本 N=9 的 `ciphers` 全为标准值、`groups=[0x001d,0x0017,0x0018]`、`key_share_groups=[0x001d]`、`supported_versions=[0x0304,0x0303]`（stats:22-23）——正是 ring provider 三件套；无 GREASE、无 PQ。基线 N=3 则有 GREASE 套件 `0x3a3a`、GREASE 扩展/组/版本 `0x5a5a/0x8a8a/0xeaea/...`、PQ `0x11ec` 且 key_share 带 PQ 密钥（stats:11-19）。
- **判断：不 fork rustls（或等价替换 TLS 栈 / 自研 CH emit）无法做到 Chrome 的 ClientHello 画像。** 理由：
  1. GREASE 值需出现在 **cipher_suites / extensions / supported_groups / supported_versions / key_share** 五处且随连接变；rustls 的 `ClientConfig.cipher_suites` 只接受库内 `&'static SupportedCipherSuite`，provider 的 `kx_groups`/`versions` 亦为库内静态定义，0x?a?a 不是合法套件/组，**公开 API 无注入点**。
  2. PQ `0x11ec` 需真实 ML-KEM 密钥材料编码进 key_share；**ring 无 ML-KEM**。换 `aws-lc-rs`（rustls 0.23.13+ 才有 X25519MLKEM768）最多补 PQ，仍无 GREASE，且引入 C 工具链，与 `Cargo.toml:127-132` 的设计决策直接冲突，属破坏性依赖变更。
  3. 主样本 9/9 个 JA3（stats:20）来自 rustls 自身的扩展顺序 shuffle，但**扩展集合固定 11 个、套件表 1 种、CH 253/552 B**——§3.2 勘误 1 已定性为「随机化形状不对」。要「集合与顺序随连接变 + GREASE 值随连接变」须改库内 emit。
  4. 必须改**库内** CH emit 让 GREASE 字节进入 transcript hash 计算的那份 buffer；旁路 L3 改写 CH 会破坏 TLS 1.3 transcript → Finished 失败。服务端可不动（GREASE 按 RFC 8701 被忽略、PQ 不支持则回退 0x001d），但需端到端验证会话恢复的 552 B PSK 形态。
- **结论**：§4「全计划最高风险、可能自维护 fork、单独立项与回滚路径」判断成立，且因**当前无 fork 基础**而更重。R4 只能单独立项，本会话不可闭环。

---

## 4. 三视角「验收正常」的条件 & 本会话不可闭环项（任务 4）

### 4.1 宣布正常的实质前提（缺一不可）
1. **先修判定器**：V2-6 按 conn 豁免 Auth bootstrap 首条；V2-5 与「不假声明」裁决对齐；V3-1 标「阈值待定」或换主判据为 V3-2/V3-3；V3-4 改判「需负载场景」；V3-6 把 N≥5 门槛与窗口（≥250 s）写清；V1-1/V1-2 阈值收回计划区间、V1-5 补基线锚；补 V2-2/V2-3 漏报检测。阈值只随证据收紧，不得为变绿临时下调（`verdict.py:9-10` 自身纪律）。
2. **同口径**（§7）：主样本与基线用同一版 `verdict.py`、同一分桶/分母重算；所有 0 命中带 N>0；UNDETERMINED 项须补样本或换判据清零。
3. **② 可解密中间盒**：修正后 V2-1/V2-2/V2-3 保持「N=675 上 0 命中/形态达标」，V2-4 host 首行 ≥0.95、V2-5 在 nginx 协商确认后补齐且 UA-CH 与钉死 Chrome 156 一致（R1-b，N=675）。R5 域名产品名（N=678 条头值）属部署侧决策，需单独记账，不混入代码验收。
4. **① 被动旁路**：V1-1~V1-4 需 R4 交付，与 §3.2 基线 N=3（1790/2125 B、18/19 扩展、GREASE 3/3、PQ 3/3）同口径比对，**不要求 JA3 收敛到 1**；V1-5 需 R2 交付 `max_idle ≥10 s`（基线 N=3：60002/59317 ms）。
5. **③ 流级分类器**：V3-1 先完成 P0′ 重定阈值（或换主判据）；V3-2/V3-3 需 R3-a、V3-5 需 R3-b、V3-6 需 R2 + ≥5 次重连样本（窗口 ≥250 s）；V3-4 需 ≥100 KiB 下载 + P0-1 节点在线。
6. **流程**（§5 每批次固定收尾）：部署 → 同一台架抓 ≥90 s（V3-6 需 ≥250 s）→ before/after 同口径重算 → 打开对应回归断言 → 真实二进制 + TLS MITM 端到端门 → 独立只读 review。三视角各自「全部适用项 PASS」方可分别宣布该视角正常。
7. 关闭结论只在 `docs/DEVELOPMENT-PLAN.md` 记账；本报告不产出关闭结论。

### 4.2 本次会话内**不可能**在不引入新风险前提下闭环的项
- **V1-1~V1-4（R4）**：需 fork/替换 TLS 栈，单独立项 + 回滚路径；本会话只读，改 TLS 栈既越界又会引入 transcript/Fork 维护风险。
- **V2-5 的 `accept-encoding` / `connection`**：须先确认前置 nginx 是否真协商 gzip/br/zstd（§3.2 勘误 3、R1-b）；本会话禁止连生产主机/改配置，无法核实 → 既不能凭空加（假声明），也不该判 PASS。
- **V3-4**：需 P0-1 Mac 节点上线（`§3.1:73-77` 待人工）+ 大下载场景抓包；本会话禁止启动进程/连生产主机。
- **V3-1**：需 P0′「持续活跃浏览」新基线；本会话无新抓包。
- **V3-6**：需 ≥5 次重连、窗口 ≥250 s 的新抓包；且 90 s 回归窗口物理上给不出，判据与窗口冲突未解前无法作为回归断言。
- **R2 / R3 全部**：设计级改动，需 DESIGN §5.3 修订 + 语义迁移测试 + 端到端门 + before/after 对照，不是只读复核能闭环。
- **R5 域名 / P0-1 待人工**：部署侧（证书/DNS/门户引导、Mac 重新加载扩展），本会话禁止改 hosts/配置，且无 macOS 构建链。

---

## 5. 证据边界
- 主样本 `out-c2-20261104`：329.1 s / 9 连接 / 675 请求（stats:6-8,87）；wire 4151 行、http 2694 行、CH 9 条。
- 基线 `out-baseline-headful-20261105`：103.7 s / 3 连接 / 7 请求（stats:6-8,51）；21,275,616 B 下载、wire 下行 21,314,334 B。
- 台架局限（§3.2）：MITM ALPN 固定 h1.1（Chrome 广告 `h2,http/1.1`）、S>C 分段由 Node MITM 决定、`http.log body_end` 不含 chunked/编码体、`/download/wsnet` 的 `Authorization: Basic` 是采集脚本注入、headful UA 带 `Edg/` 后缀。只有客户端→Hub 一条腿、无 TCP/IP 指纹。**结论只覆盖本次样本与三观察者集合，不外推。**
