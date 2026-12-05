# 第 2 轮循环验收：先修尺子、再修流量

日期：2026-11-06。协议不变：修复 → 真实二进制抓包 → 同口径重判 → 独立专家复核 → 缺陷清单 → 再修复。
**本轮结论：未达标，循环继续；不宣布任何视角「流量行为验收正常」。**

## 1. 本轮输入

- 第 1 轮独立复核 `tmp/mitm/expert-review-round1.md`：总体未达标；② 的「正常」只是判定器状态，实质不成立。
- 两个只读调研：`h2-risk`（生产 h2 与 `Connection` 冲突）、`r2-scope`（1 Hz 心跳 / padding 注入点 / 锁步结构）。
- 判定依据 `docs/CAMO-REMEDIATION-PLAN.md` §2 / §3.2 / §8 / §9。
- 判定器 `tmp/mitm/verdict.py` 从 `r1-calibrated-20261105` 升级到 `r2-calibrated-20261106`，**全部改动都是收紧**。

## 2. 先修尺子：R2 判定器校准

| 改动 | 依据 | 效果 |
|---|---|---|
| `view_status()` 含 DEFERRED → 「未闭环」；删掉 `main()` 的「有条件达标」假绿通道 | round1 §2.5 | round1 用新尺子重判，② 由「正常」变为「未闭环」 |
| `V2-5b` 改逐请求校验 UA 主版本 + 品牌自洽，note 按实测样例生成 | §2.7/2.8 | 消除全局集合取交集与模板化 note 的漏报面 |
| `V3-4` 改「条数 ≥6 + 合计 ≥100 KiB + 峰值 ≥8000 B」三门槛，弱证据一律 DEFERRED | §2.2 | C2 的 1 条 5147 B 不再翻 PASS；round1/2 均 DEFERRED |
| 新增 `V1-5b` 静默量级贴近度（≥0.5× 基线 59317 ms） | §2.4 | 堵「硬线 10 s 过、量级差 6 倍」假绿；round2 实测 0.017× FAIL |
| 新增 `V1-6` ClientHello 必须广告 `["h2","http/1.1"]` | 生产 ALPN h2 | round2 3/3 PASS；明确「广告 h2 ≠ 生产 h2 头形已验」 |
| 新增 `V2-5d`（connection 的 h1.1 实测差异）、`V2-9`（生产 h2 头形证据 DEFERRED） | §2.5 | 不许用 N/A 悄悄抹平真实差异 |
| 所有 N/A note 写明「实测差异 → 已裁决不修 → 计入 ② 风险台账」 | §2.5 | 风险台账可审计 |
| `V2-8` 需 `--peer-note` 声明两会话是否共享部署 gate key，否则 DEFERRED | §2.6 | 排除共享密钥这一竞争解释 |
| 产物写入脚本 sha256、生成命令、输入文件规模 | §2.8 | 可逐字复算 |

校准后用**同一把尺子**重判 round1 与真实浏览器基线：
`out-loop-r1/verdict-r2.json` = 8 PASS / 9 FAIL / 5 DEFERRED / 3 N/A，①未达标 ②未闭环 ③未达标；
`out-baseline-headful-20261105 --role baseline` = ①正常 ②正常 ③证据不足（③ 因基线无 POST → N=0 → UNDETERMINED，属正确守卫）。

## 3. 再修流量：本轮代码改动

1. **h2 `Connection` 修复**（`crates/wsnet-node/src/http.rs::browser_lead()`）：删掉
   `headers.insert(CONNECTION, HeaderValue::from_static("keep-alive"))`，移除未用的 `CONNECTION` import，注明生产 h2 + RFC 9113 §8.2.2 原因。未用 `http1_only()`（会把 ALPN 改成单一 h1.1，偏离 Chrome 指纹），也未做 ALPN 条件化（`browser_lead()` 在 ALPN 协商前构造 RequestBuilder，不可行）。
   回归门同步：断言 12 的 `hintNames` 去掉 `connection`；新增启用断言 **12c**，禁止 `connection` / `proxy-connection` / `keep-alive` / `transfer-encoding` / `te` / `upgrade` / `http2-settings`。
2. **R3-a 默认有界填充**（`crates/wsnet-config/src/lib.rs`）：新增 `default_padding_max_bytes() = 512`，`#[serde(default = "...")]`、`Default` impl、单测 `padding_max_bytes_defaults_to_bounded_and_zero_disables`（显式 `0` 仍禁用）；同步 `docs/DESIGN.md`、`TRAFFIC.md`、`USAGE.md`、`USER-GUIDE.md`。填充注入点在 `wsnet-session/src/engine.rs:4074-4080` 封包期写 `record.padding_len`，受共享 `ExtraBudget`（默认 4096 B/s）门控，预算耗尽时 `record_unfunded()` 静默归零。
3. **生产 h2 双头探针**（`tmp/mitm/h2-double-host-probe.cjs`，本地直连 `https://wsnet.thas.cc:8443`，证书链验证通过，`server: openresty`）：

   | 探针 | 头 | `:status` |
   |---|---|---|
   | A 控制 | 仅 `:authority` | 200 |
   | B | `:authority` + 同值 `host` | **200** |
   | C | `:authority` + 异值 `host` | **400** |

   → **勘误（第 2 轮独立复核 §8，2026-11-06）**：原文写「开放 P0『R1-a 打断生产 h2』在线路级排除」，属过度声称。探针用 Node `http2` 而非 reqwest，A/B/C = 200/200/400 最多证明「OpenResty 不拒收同值 `host` + `:authority`」；不证明生产 Rust 客户端链路已排除，更不证明头形像 Chrome。准确表述：**Node 探针层面未观察到拒收，真实 Rust 客户端 h2 HEADERS 帧仍待 `V2-9` 取证**。`browser_lead()` 的 Host 与 hyper 的 `:authority` 同源于 URL authority（含 `:8443`），故理论上等价于探针 B，但未经抓包证实。
   → 但 `h2-0.4.19/src/frame/headers.rs:729/747` 与 `hyper-util-0.1.20/src/client/legacy/client.rs:290-322` 证实：显式 `Host` 在 h2 上会作为**普通字段与 `:authority` 并列编码**，真 Chrome h2 只发 `:authority`。这是 R1-a 引入的**新非浏览器指纹**，仍未修复；探针用的是 Node 而非 reqwest，Rust 客户端真实 HEADERS 帧未捕获。已写入 `V2-9` 的 DEFERRED note。

静态验证：`node --check web/e2e/test-camo-regression.cjs` 0；`cargo check -p wsnet-node --offline --all-targets` 0；`cargo test -p wsnet-config --offline` 62 passed（r15 测试本就显式 `padding_max_bytes: 0`，未放宽任何断言）。
构建：`cargo build -p wsnet --offline --bins` 23.04 s，debug 出件 318,396,299 B。

## 4. 真实二进制取证

命令：`CAMO_EXPORT_DIR=tmp/mitm/out-loop-r2 CAMO_SECS=90 node web/e2e/test-camo-regression.cjs` → `GATE_EXIT=0`，耗时 1 m 32 s。

- 门：**190 条解密请求；`gate.log:3-21` 共 15 个 `ok` 行 = 3 个无编号前导检查（client reached Hub / shell document navigation / carrier accumulated）+ 12 个编号断言（1、2、3、7、8、9、10、11、12、12b、12c、14），另有 4 个 `skip`（15、4、5、6）**（含 12c：190/190 无 connection-specific 头）。**勘误（复核 §8）**：原文「15 项启用断言全绿」措辞不精确，且此门把 ALPN 钉在 h1.1，**不能充当任何生产 h2 证据**。
- 产物：`http.log` 380 行 / 240,962 B，`wire.log` 591 行 / 72,077 B，`clienthello.jsonl` 3 行，`gate.log` 23 行，`verdict.json` / `verdict.md`。
- 指标对照（同源 `http.log`）：

| 指标 | round1 | round2 | 变化 |
|---|---|---|---|
| 解密请求 / POST | 189 / 184 | 190 / 185 | 同量级 |
| POST 体去重尺寸 | 9（28–716 B，top 280×81） | **110**（28–944 B，无主导值） | R3-a 生效 |
| 上行前 3 长度占比 V3-2 | 0.85 FAIL | **0.077 PASS** | 翻绿 |
| 上行记录长度熵 V3-1 | 2.161 bit | **6.7 bit** | 仍 DEFERRED（阈值待 P0′ 重定，不放宽） |
| connection-specific 头 | 189 | **0** | h2-safe |
| 首行 `host` | 189/189 | 190/190 | 保持 |
| Bearer 令牌唯一值 | 1 | 1 | 单会话内稳定（预期） |

## 5. 三视角同口径判定（`out-loop-r2/verdict.md`）

**总体：未达标。① 未达标 / ② 未闭环 / ③ 未达标。10 PASS / 7 FAIL / 5 DEFERRED / 3 N/A（25 项）。**
相对 round1 同尺子（8 PASS / 9 FAIL）净增 2 项 PASS：V3-2、V3-3 由 FAIL 翻 PASS，其余无退化。

- **① 被动旁路（6 FAIL）**：V1-1 CH 231 B（基线 1790–2125）、V1-2 10 扩展（基线 18–19）、V1-3 0/3 GREASE、V1-4 0/3 PQ → **4×R4**（需自维护 rustls fork / 换 TLS 栈）；V1-5 最长静默 1017 ms、V1-5b 0.017× → **2×R2**（心跳去节拍化，设计级改动）。V1-6 ALPN 3/3 PASS。
- **② 可解密中间盒（0 FAIL，2 DEFERRED）**：8 项 PASS；V2-8 缺第二会话 + gate key 共享声明、V2-9 生产 h2 头形未取证，均 DEFERRED → 视角判「未闭环」，**不宣布正常**。N/A 三项（V2-7 域名产品名 R5、V2-5c accept-encoding、V2-5d connection）全部计入风险台账。
- **③ 流级（1 FAIL，3 DEFERRED）**：V3-2 / V3-3 已 PASS；V3-5 每连接最大在途请求 1 FAIL；V3-1 熵阈值、V3-4 大下载、V3-6 重连抖动 DEFERRED。

## 6. 未闭环 / 风险台账

| 项 | 性质 | 下一步 |
|---|---|---|
| V2-8 | 取证前提 | 采第二会话 + `--peer-note` 声明 gate key 是否共享 |
| V2-9 | **P0 证据缺口** | 生产 h2 链路解密抓包；确认 R1-a 双头是否真成指纹 |
| V3-1 | 判据待定 | P0′ 持续活跃浏览基线后重定熵阈值，不放宽 |
| V3-4 | 负载/部署缺失 | P0-1 节点在线 + ≥100 KiB 下载场景重采 |
| V3-6 | 窗口不自洽 | ≥250 s 长窗口取 ≥5 次重连 gap |
| V2-7 / V2-5c / V2-5d | 已裁决不修 | 留在 ② 风险台账，不作验收项 |
| R1-d | 范围遗漏 | `/enter` 303 `#gate=<部署恒定 key>`；短时票据须同步门户 fragment 一次性落盘与 `test-gate-key-persist.cjs` |
| WS carrier | latent | `decoy_site="ai-relay"` + 默认四 profile 不可达；别照抄 `browser_lead()` |
| 陈旧文档 | 已修 3 处，余 2 处待授权 | `docs/DESIGN.md:287`、`docs/TRAFFIC.md:262`、`docs/DEVELOPMENT-PLAN.md:52` 已改（另 `USAGE.md` / `USER-GUIDE.md` / `DESIGN.md` §6.8）；`docs/DESIGN.md:730` §15.1.3 与 `crates/wsnet-session/src/padding.rs:1-5` 模块注释仍写「默认关闭」，第 3 轮收尾 |

## 7. 提交第 2 轮独立复核裁决的三个判断题

1. **V3-5 分类**：只读规格 `agent-50292b2f…` 结论是「h2-only，h1.1 路径无法修复」——`post_lanes.rs:3-7` 的 per-lane 锁步是设计（防 §7.5 控制车道 HOL 死锁），hyper h1 客户端不实现流水线，而计划 §9 明确「h2/gzip 弱信号不重新立项」。该规格建议 V3-5 转 DEFERRED（拓扑限制，非客户端缺陷）。**我未擅自改判据**：本轮仍按同尺子记 FAIL，请独立复核裁决是否可在 R3 重分类，以及怎样记账才不构成「放宽断言换绿」。
2. **h2 双头取舍**：保留显式 `Host`（h1.1 头序正确、生产 h2 多一个非浏览器 `host` 字段）vs 删除（h2 干净、h1.1 `Host` 退到第 5 位、断言 11 失守）vs 需要 fork reqwest/hyper 才能做的协议感知注入。请给出优先级与是否属 R1-a 回归。
3. **V2-9 是否升为下一轮 P0**：本地 h1.1 门全绿是否可被当作任何生产证据；若必须补生产 h2 解密抓包，请给出最小可接受的证据形态。

## 8. 产物清单

`tmp/mitm/loop-round2.md`、`out-loop-r2/{gate.log,http.log,wire.log,clienthello.jsonl,verdict.json,verdict.md}`、
`out-loop-r1/{verdict-r2.json,verdict-r2.md}`（同尺子回判）、`tmp/mitm/h2-double-host-probe.cjs`、
`web/e2e/lib/camo-export.cjs`、`tmp/mitm/verdict.py`。
第 2 轮独立复核报告：`tmp/mitm/expert-review-round2.md`（**已落盘**，253 行 / 33,838 B，含 §13 增补 v1.1）。
证据缺口：`h2-double-host-probe.cjs` 的 stdout 一手结果文件不在产物清单，A/B/C = 200/200/400 目前仅本账 §3 转述。

> **第 3 轮裁决见 `tmp/mitm/loop-round3.md`**：其中 §2 撤销本轮取证后误立的「R3-c / padding 在 AEAD 之外」缺陷；
> V3-5 保留 FAIL 不改 DEFERRED；V2-9 升 P0；三个判断题的答复见 `expert-review-round2.md` §9。
