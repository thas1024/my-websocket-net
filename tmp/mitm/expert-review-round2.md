# 第 2 轮流量伪装独立安全复核报告

- 复核员：`general-purpose-1`（独立复核，不参与前序实现）
- 日期：2026-11-06
- 复核对象：`wsnet` 流量伪装第 2 轮（R2 判定器校准、R3-a padding、h2 `Connection` 修复、生产 h2 双头探针、`out-loop-r2` 抓包）
- **只读纪律**：本报告是唯一写入的文件 `tmp/mitm/expert-review-round2.md`。未修改产品代码、配置、抓包日志、`verdict.py`、计划文档、循环账 `loop-round2.md` 或任何其他文件；未运行任何 build；未启动被测进程、未连生产主机。任务 #6 描述里的"更新 docs / 循环账 / memory"与最新 READ-ONLY 指令冲突，以最新指令为准，**不执行**，所有纠正建议只写在本报告内。
- **不采信任何单一说法**：包括 `team-lead` 的范畴修正与 `loop-round2.md` 的自述。所有数字用 Python 从 `http.log` / `wire.log` / `clienthello.jsonl` / `gate.log` 自行重算，引用 `file:line` 或精确指标值。
- **数字口径**：一律带样本数 `N`；`0` 命中写"在 `N` 上 `0` 命中"；`N=0` 判 `UNDETERMINED` / `DEFERRED`（并单独标注口径不一致处）。
- **不产出关闭结论**。批次关闭只在 `docs/DEVELOPMENT-PLAN.md` 记账。
- 落盘说明：本报告为首次落盘。`expert-review-round0.md`（22,953 B）与 `expert-review-round1.md`（58,952 B）在磁盘；此前"round2 已写 152 行"系误报，工作区全量 glob `**/expert-review-round2.md` 为 0 命中，不存在其它副本路径。

---

## 0. 结论速览

1. **总体：未达标，循环继续；不宣布 ① / ② / ③ 任一视角「流量行为验收正常」。** `verdict.json`：`10 PASS / 7 FAIL / 5 DEFERRED / 3 N/A`（25 项），`overall=未达标`，① 未达标 / ② 未闭环 / ③ 未达标。
2. **R2 判定器未发现「伪装成校准的放宽」**：逐项改动方向全是收紧或新增证据要求，无阈值调松。但发现两处口径问题（`V3-6` 的 `N=0` 分类、`view_status()` 仍排除 `N/A` → 残留假绿通道），须记账。
3. **`view_status()` / `main()` 的「有条件达标」假绿通道确已删除**；当前 `DEFERRED` 会让视角判「未闭环」。但 `N/A` 仍被排除，是 latent 假绿通道（`§4`）。
4. **② 不可称实质正常**：`V2-8` / `V2-9` 仍 `DEFERRED`，h2 `host` + `:authority` 双头指纹仍开放，R1-d / WS carrier 未覆盖，15-green h1.1 门不是生产证据。
5. **【本次核心】`team-lead` 的 padding 长度信道拆分：结论方向采纳一半，机制与缺陷定性不予采纳。** 经独立追 AEAD seal 链并用 `http.log` 反证：**padding 位于 sealed envelope 的 AEAD 密文内部，② 读不到明文 `padding_len`；R3-a 对 ② 的 POST 长度特征同样生效且不可被 ② 逆转。** 因此「② 零长度隐藏」「NEW product defect: padding outside AEAD」「R3-c 把 padding 移入 sealed envelope + 同批 Hub/client 升级」三项定性**均须撤销**。详见 `§7`。
6. **15-green 门精确措辞**：`gate.log` 打印 **15 个 `ok` 行 = 3 个无编号前导检查（:3-5）+ 12 个编号断言（:6-17）**，另有 **4 个 `skip`**（15/4/5/6，:18-21）。不是「16 项断言」；`loop-round2.md:55` 的「15 项启用断言全绿」措辞应精确化，且属本地 h1.1 MITM 台架证据，非生产 h2 证据。
7. **§7 三问裁决**：V3-5 **不得**为换绿改 `DEFERRED`；h2 双头先补 P0 生产 h2 解密抓包再定取舍、不直接 fork；`V2-9` **升为下一轮 P0**，本地全绿不可当生产证据。
8. 拆分（按本报告纠正版）**不改变总体结论**：撤销的是一个被误立的缺陷项，不新增任何 `PASS`。

---

## 1. 复核范围与证据边界

- 已读：`loop-round2.md`、`out-loop-r2/{verdict.json,verdict.md,gate.log,http.log,wire.log,clienthello.jsonl}`、`out-loop-r1/verdict-r2.json`、`tmp/mitm/verdict.py`、`docs/CAMO-REMEDIATION-PLAN.md`、`tmp/mitm/h2-double-host-probe.cjs`、`crates/wsnet-protocol/src/record.rs`、`crates/wsnet-crypto/src/envelope.rs`、`crates/wsnet-session/src/engine.rs`、`crates/wsnet-session/src/recovery_budget/submission.rs`、`crates/wsnet-node/src/http.rs`、`crates/wsnet-config/src/lib.rs`、`web/e2e/test-camo-regression.cjs`（断言）、`web/portal/*`、`crates/wsnet-hub/src/gate.rs`。
- 证据边界：生产 h2 的 `server: openresty`、ALPN、hyper `strip_connection_headers`、h2 双头编码均为**静态/源码级推断或 Node 探针**，不是 reqwest/hyper 客户端真实 HEADERS 帧观测。`h2-double-host-probe.cjs` 的 stdout 一手结果文件未出现在 `loop-round2.md:100-102` 产物清单中，A/B/C 的 `:status=200/200/400` 目前仅有 `loop-round2.md:39-43` 表格转述 → **evidence gap**。
- 不跑 build：`node --check` / `cargo check` / `cargo test`（`loop-round2.md:48`）均为他方静态/编译验证，属源码级，不等于断言行为证据。

---

## 2. 独立重算：原始日志 → 指标

用 Python 从原始产物重算（stdin 脚本，只读），全部与 `verdict.json` / `gate.log` / `loop-round2.md` 一致：

| 指标（带 N） | 重算值 | 对应项 | 判定 |
|---|---|---|---|
| ClientHello `alpn=["h2","http/1.1"]` | `N=3` 全一致 | V1-6 | `3/3 PASS` 成立 |
| ClientHello `extension_count` | `[10,10,10]`，`N=3` | V1-2 | 硬线 18–19 → FAIL |
| GREASE 命中 | 在 `N=3` 上 `0` 命中 | V1-3 | FAIL |
| PQ `0x11ec` 命中 | 在 `N=3` 上 `0` 命中 | V1-4 | FAIL |
| 解密请求 / POST | `190 / 185`（`http.log` 380 行） | gate / ② | 与门一致 |
| POST `content-length` 去重尺寸 | **110**（28–944 B），`N=185`；top 值仅 5 次，无主导值 | V3-3 | `110 PASS`（见 `§7.3`） |
| 首行 `host` | `190/190` | 断言 11 | 成立 |
| connection-specific 头 | 在 `N=190` 上 `0` 命中 | 断言 12c | 成立（h1.1 台架） |
| UA-CH trio 齐备 | `190/190` | 断言 12 | 成立 |
| 上行 C>S `application_data` | `N=194` | V3-1 / V3-2 | — |
| 上行 top-3 长度占比 | `0.0773`（`N=194`） | V3-2 | `0.077 PASS` 成立 |
| 上行长度熵 | `6.7 bit`（`N=194`） | V3-1 | `DEFERRED` 成立 |
| 下行 S>C `application_data` | `N=382` | V3-4 | — |
| 下行 `>5 KB` 条数 / 合计 / 峰值 | 在 `N=382` 上 `0` 命中 / `0 B` / `859 B` | V3-4 | 三门槛全不满足 → `DEFERRED` 正确 |
| gate `ok` / `skip` 行 | `15 / 4`（`gate.log:3-21`） | §6 | 见 `§8` |

`out-loop-r1/verdict-r2.json` 同尺子回判 `8 PASS / 9 FAIL / 5 DEFERRED / 3 N/A`，与 `loop-round2.md:28` 方向一致；净增 2 项 `PASS`（V3-2、V3-3）可复核。

---

## 3. R2 判定器校准审计：是否「伪装成校准的放宽」

逐项核实 `loop-round2.md:15-25` 声明的「全部改动都是收紧」：

- `view_status()`（含 `DEFERRED` → 「未闭环」）、删 `main()` 的「有条件达标」分支：收紧（§4）。
- `V2-5b` 逐请求 UA 主版本 + 品牌自洽：收紧（消除全局取交集漏报）。
- `V3-4` 三门槛 `>=6` 条 / `>=100 KiB` / 峰值 `>=8000 B`：收紧（旧布尔 `if big:` 即 PASS）。
- 新增 `V1-5b`（`>=0.5×59317 ms`）、`V1-6`（ALPN 必须含 `h2`）、`V2-5d`、`V2-9`、`V2-8 --peer-note`：均为新增门槛/证据要求。
- 产物写入 `script_sha256` / command / input sizes：可复算性收紧。

**结论：未发现为变绿而调松阈值或删断言。** 但两处口径问题须记账（非「放宽换绿」，但属尺子缺陷）：

- **(a) `V3-6` 的 `N=0` 分类不一致**：`verdict.py` 的 `V3-6` 在 `len(gaps) < 5` 时用 `deferred(...)`，且 `verdict.json` 中 `V3-6` 为 `DEFERRED, N=0`；而渲染文本与计划 §7 写「`N=0` 判 `UNDETERMINED`」。当前不构成假绿（`DEFERRED` 仍令 ③「未闭环」），但 `DEFERRED` / `UNDETERMINED` 混用会污染计数与视角判定，须统一。
- **(b) `V3-4` 的 `>=6` 条缺 derivation**：三门槛方向是收紧，不算放宽；但 `>=6` 在计划 §2 / 真实 Chromium 基线（1299 条 16401 B 满记录）中无明文推导，属**保守但任意**。裁决：三门槛保留（不放宽），补 derivation 或降级为「证据充分性门槛」而非「行为达标门槛」，记为 **adjudicated guard**。当前实测 `0 条 >5KB / 0 B / 859 B`（`N=382`）三门槛全不满足，`DEFERRED` 正确；V3-4 根因是负载/部署缺失（P0-1），不是判定器问题。

---

## 4. `view_status()` / `main()` 假绿通道复核

`verdict.py`：

```python
def view_status(items, view):
    xs = [x for x in items if x["view"] == view and x["status"] != "N/A"]
    if any(x["status"] == "FAIL" for x in xs): return "未达标"
    if any(x["status"] == "UNDETERMINED" for x in xs): return "证据不足"
    if any(x["status"] == "DEFERRED" for x in xs): return "未闭环"
    return "正常"
```

`main()` 依序「未达标 → 证据不足 → 未闭环 → 正常」，删除了「有条件达标」。

- **假绿通道（旧版）确已删除**：`DEFERRED` 不再与 `N/A` 一起被静默排除，② 由「正常」变「未闭环」。✓
- **残留 latent 假绿通道**：`xs` 仍**排除全部 `N/A`**。`V2-5d` / `V2-7` / `V2-5c` 三项 `N/A` 的 note 均含「实测差异 → 已裁决不修 → 计入 ② 风险台账」。当前 `V2-8` / `V2-9` 两个 `DEFERRED` 顶住 ②，故 ② 未假绿；**但若未来这两个 `DEFERRED` 被错误关闭为 `PASS`，② 可在仍承认 3 项未修差异的情况下被判「正常」**。须点名 `item=V2-5d / V2-7 / V2-5c` + `view_status()` 的 `!= "N/A"`。修法：把「② 正常」硬绑定到 `V2-9` 生产 h2 证据闭环，或令 `N/A` 参与「是否存在未裁决差异」检查。这是尺子缺陷，不是当前已发生的假绿。

---

## 5. ② 视角：能否称「实质正常」

**否。** ② 的 8 项 `PASS` 多为协议无关普通头或本地 h1.1 台架判据（realm 产品名、accept-encoding、域名、UA-CH 自洽、熵等）；未闭环项：

- `V2-8` `DEFERRED`：缺第二会话 + `--peer-note` 声明两会话是否共享部署 gate key（`loop-round2.md:82`）。
- `V2-9` `DEFERRED`：生产 h2 头形未取证（`loop-round2.md:83`）。
- h2 `host` + `:authority` 双头：`loop-round2.md:46` 自认是 R1-a 引入的**新非浏览器指纹、仍未修复**；Node 探针（`h2-double-host-probe.cjs`）用 `http2` 而非 reqwest/hyper，真 Chrome h2 只发 `:authority`，Rust 客户端真实 HEADERS 帧未捕获 → **仍开放**。
- R1-d 未做：`gate_enter` 仍 `target.push_str("#gate=")` + raw key（`wsnet-hub/src/server.rs`）；门户 `applyBootstrap()` / `rememberConfig()` / `session-link.js::gateUrl()` 的一次性副本、`localStorage`、query 语义未迁移（`loop-round2.md:88`）。
- WS carrier：`ws.rs::add_common_headers()` 未调用 `browser_lead()`，`decoy_site="ai-relay"` + 默认四 profile 不可达（`loop-round2.md:89`）。
- 15-green 门是本地 h1.1 MITM 台架，不是生产证据（§8）。

`V2-5b` 的 `PASS` 只证明 UA 与 `sec-ch-ua` **内部自洽**，不证明与真实 headful Edge 基线品牌一致，不得过度解释。

---

## 6. `V1-6` ALPN / N/A 三项的分项裁决

- **`V1-6` 未被判定器过度解释，但循环账存在可被误读的叠加**。重算 `clienthello.jsonl` `N=3` 全为 `alpn=["h2","http/1.1"]` → `3/3 PASS` 成立。`verdict.py` 的 note 与 `loop-round2.md:21` 均写明「广告 h2 ≠ 生产 h2 头形已验」。但 `loop-round2.md:45`「开放 P0『R1-a 打断生产 h2』在线路级**排除**」若与 V1-6 叠加阅读，易被读成「生产 h2 已覆盖」。明确：V1-6 **只证明 ClientHello 广告 h2**，不证明生产 h2 HEADERS / HPACK 头形；后者仍是 `V2-9 DEFERRED`。
- **`V2-5d` / `V2-7` / `V2-5c` 是「已裁决差距」而非「已消失差异」**：`V2-5d` 把 h1.1 台上 `connection` 齐备率 `0.00` vs 基线 `7/7` 裁决为 `N/A`（理由：生产 h2 禁止 connection-specific 头，故不修），属 **adjudicated risk**，不是隐藏差异被抹平；但其成立**依赖 `V2-9` 生产 h2 证据闭环**——若生产并非 h2 或 h2 头形另有要求，此裁决前提即失效。三项均须留在 ② 风险台账，且受 §4 的 `N/A` 假绿通道约束。

---

## 7. 【本次核心】R3-a padding 长度信道拆分裁决

`team-lead` 要求把 padding 发现按「①/③ 被动长度信道真实改善 vs ② 解密中间盒可读明文 `padding_len` 零隐藏」拆分，并据此立 **NEW product defect（padding 在 AEAD 之外 / 明文帧头）→ R3-c（移入 sealed envelope、改 record 格式、同批 Hub+client 升级）**。我独立追代码 + 用其自身数据反证，裁决如下。

### 7.1 采纳的部分（结论方向）
**同意「V3-2 / V3-3 是真实改进，不得 blanket 重判为 `DEFERRED` 测量伪影」**。重算：`wire.log` 上行 top-3 占比 `0.0773`（`N=194`，V3-2）、熵 `6.7 bit`（`N=194`，V3-1）；`http.log` POST 去重 `110`（`N=185`，V3-3）。`loop-round2.md:63-64` 的 `0.85→0.077`、`2.161→6.7 bit` 可复核，是 padding 生效的实测，不是测量伪影。不要抹掉 ③ 的翻绿。

### 7.2 不予采纳的部分（机制与缺陷定性）—— 代码证据链
`team-lead` 的前提是「`record.rs:155-162` 的 `payload_len` / `padding_len` 是明文帧头，任何人看到 carrier 字节即可读，② 可减去 padding」。**这个前提不成立**：

- `crates/wsnet-protocol/src/record.rs:3-7` 帧格式文档、`:155-162` `encode_into()` 写明 `payload_len:u32be` / `padding_len:u16be` + zeros —— 这确是**明文 record framing**，但它是 **`seal()` 的输入 plaintext**，不是 HTTP POST body 的最终形态。
- `crates/wsnet-session/src/engine.rs:4002-4004`：`let plaintext = self.encode_record(...)` → `seal_legacy(&plaintext)`；`:4108-4109`（`seal_message`）同样 `encode_record()` → `seal_legacy()`。`record.padding_len = sample`（`:4078`）与 `record.encode()`（`:4087`）之后，**整体 plaintext 被 AEAD 加密**。
- `crates/wsnet-session/src/recovery_budget/submission.rs:1491-1507`：`seal_legacy()` 调用 `crypto::envelope::seal(..., plaintext)`。
- `crates/wsnet-crypto/src/envelope.rs:117-143` `seal()`：`ChaCha20Poly1305::encrypt(Payload { msg: plaintext, aad })` → `ciphertext`；输出 = `version:u8 | session_epoch | packet_no:u64be | ciphertext`。**整个 `record.encode()` 的明文（含 `payload_len` / `padding_len` / padding zeros）在 ciphertext 内部。**
- `engine.rs:249-250` 注释：cleartext header 只含 `version | session_epoch | packet_no`；`engine.rs:258-259` `sealed_envelope_len = ENVELOPE_HEADER_LEN + plaintext_len + AEAD_TAG_LEN`。**header 不含长度、不含 `padding_len`、不含 `payload_len`。**
- `crates/wsnet-node/src/http.rs:1637-1638`：POST body 是「copies of the **already-sealed envelope bytes**」；`http.rs:1662-1666` `PostBody::for_batch(...)` 只复制 sealed envelope，`post_attempt()` 之后不再 re-seal / re-encode。`engine.rs:3`：engine「consumes *sealed envelopes*」。

⇒ **②（仅能解外层 TLS、不持有 session AEAD key）解开 TLS 后看到的是 sealed envelope = cleartext header + ciphertext + tag，读不到 `payload_len` / `padding_len`，无法「减去 padding」。** `team-lead` 混淆了「解外层 TLS」与「拥有内层会话 AEAD 密钥（会话对端/Hub）」——后者本就不是中间盒，且对 payload 一览无余，padding 从不针对它。

### 7.3 数据反证：`http.log` 110 distinct POST sizes
`http.log` 记录的正是**解密后 HTTP**（`content-length`），即 ② 的可见量。重算：POST `content-length` 去重 **110**（28–944 B，`N=185`），top 值仅 5 次、**无主导值**；`loop-round2.md:62` 对照 round1 为 `9` distinct（top `280×81`）。
若 ② 能读 `padding_len` 并剥离 padding、使尺寸「坍缩回底层固定 payload 分布」，那么**解密后的 POST 尺寸应回到少数主导值**（≈9 distinct）。实测恰恰相反：② 侧解密 POST 尺寸本身已被随机化为 110 个无主导值。**这份 `team-lead` 自己引用的「110 distinct」正是 padding 在 ② 侧生效、且对 ② 不可逆转的证据，不是「② 零隐藏」的证据。**

### 7.4 信道 ↔ 尺子项映射（点名）
| 信道 | 数据源 | 观察者 | 尺子项 | 实测（N） | padding 是否生效 |
|---|---|---|---|---|---|
| 被动长度信道 | `wire.log` 外层 TLS `record_bytes` | ① / ③ | **V3-1**（熵 `6.7 bit`, N=194, DEFERRED）、**V3-2**（top-3 `0.077`, N=194, PASS）、**V3-4**（下行 `>5KB` 在 N=382 上 0 命中/峰值 859 B, DEFERRED） | 见 §2 | **是**（真实随机化） |
| 解密中间盒长度信道 | `http.log` 解密 POST `content-length` | ② | **V3-3**（POST 去重 `110`, N=185, PASS） | 110 无主导值 | **是**（不可逆转） |
| 非长度信道（padding 不覆盖） | 时序 / 包计数 / 上下行比 / 锁步 / 重连 | ① ② ③ | **V3-5**（`max_inflight=1`, N=3, FAIL）、**V3-6**（`N=0`, DEFERRED）、**V2-8**（DEFERRED） | — | 否 |

`team-lead` 问「能否拿出证据表明连被动信道也未受影响」——**不能，也不必**：被动信道**确实受影响且被改善**（V3-2 `0.85→0.077`、V3-1 `2.161→6.7 bit`，我重算佐证）。真正与拆分相矛盾的是 **② 信道也同时被改善**（`§7.3`），所以「①/③ 有效、② 无效」的二分不成立。

> 记账口径可争议点（adjudicated，非新缺陷）：**V3-3 在判定器里归 ③ 视角，但其数据源是 `http.log` 解密 POST 尺寸（② 可见量）**。这不改变任何判定结果，但「③ 的 PASS 用了 ② 的数据」应在尺子文档里注明，避免与 §7 的信道划分混淆。

### 7.5 真实残留与 R3-c 处置
据 `§7.2`–`§7.3`，以下三项定性**均须撤销**：
- ❌「R3-a 对 ② 提供零长度隐藏」——撤销。
- ❌「NEW product defect：padding 在 AEAD 保护之外 / 明文帧头」——撤销；padding **已在** sealed envelope 的 AEAD 密文内部。
- ❌「R3-c：把 padding 移入 sealed envelope、改 record 格式、同批 Hub+client 升级」——**无依据，撤下**，不应据此新建协议改造批次。

**真实残留（诚实记账，不放过也不夸大）**：
- ChaCha20-Poly1305 是流式 AEAD，**不隐藏长度**：`ciphertext_len = plaintext_len + 16`，envelope 长度 `= HEADER + plaintext_len + TAG` 全程线性。padding 随机化的是**「长度」这一单维特征**，对 ① / ② / ③ **同时可见、同时随机化**；没有任何仅解 TLS 的观察者能恢复底层 payload 长度分布。这是 padding 设计目标在密文侧同样成立，**不是缺陷**。
- R3-a **未**关闭的其它侧信道：时序、包计数、上下行比例、锁步、重连周期（`V3-5` / `V3-6` / `V2-8` 范畴）；也**不解决** `V3-4` 大下载负载缺失（P0-1）。若要把「padding 只模糊长度、不模糊时序」记为风险，应作为 **adjudicated risk / 威胁模型边界澄清**，而非 R3-c 协议改造。
- 唯一能读 `padding_len` 的是持有 session AEAD key 的会话对端（Hub / 拿到密钥的端点），已不属「中间盒」威胁模型；若要覆盖需单独澄清，不属本轮 NEW defect。

### 7.6 对总体结论的影响
**不改变**。撤销「NEW defect / R3-c」只是移除一个被误立的缺陷项，**不新增任何 `PASS`**：① 仍 6 FAIL（`V1-1/1-2/1-3/1-4` 4×R4 + `V1-5/1-5b` 2×R2）、③ 仍 `V3-5` FAIL + `V3-1/V3-4/V3-6` DEFERRED、② 仍 `V2-8/V2-9` DEFERRED。`team-lead` 要求「keep your overall conclusion unless the split changes it」——按本报告纠正版，拆分不改变结论，**保持「循环继续，不宣布任何视角正常」**。

---

## 8. `loop-round2.md` 的「生产证据」措辞审计

- **`loop-round2.md:45`「开放 P0『R1-a 打断生产 h2』在线路级排除」——过度声称**。探针 `h2-double-host-probe.cjs` 用 Node `http2`（`loop-round2.md:46` 自认「用的是 Node 而非 reqwest，Rust 客户端真实 HEADERS 帧未捕获」），A/B/C=200/200/400 最多证明「OpenResty 不拒收同值 `host`+`:authority`」，**不证明生产 Rust 客户端链路已排除、更不证明不像 Chrome**。且探针 stdout 一手结果文件不在 `loop-round2.md:100-102` 产物清单（`§1` evidence gap）。应改为「Node 探针层面未观察到拒收，真实 Rust 客户端 HEADERS 帧仍待 `V2-9` 取证」。按只读约束**未改** `loop-round2.md`，仅在此记录。
- **`loop-round2.md:55`「190 条解密请求，15 项启用断言全绿」——措辞不精确**。`gate.log:3-21` 实为 **15 个 `ok` 行 = 3 个无编号前导检查（:3-5：client reached Hub / shell document navigation / carrier accumulated）+ 12 个编号断言（:6-17：1、2、3、7、8、9、10、11、12、12b、12c、14）**，另有 **4 个 `skip`**（15、4、5、6，:18-21）。不是「16 项断言」。本报告全程使用此精确措辞。
- **15-green 门不能当任何生产 h2 证据**：门把 ALPN 钉在 h1.1（计划 §8.6:178），从未走生产 h2 握手；h1.1 头形判据（断言 11 的 `Host` 首行、断言 12 的 `connection` 腿、头序样本）不外推到 h2 / HPACK；`sec-ch-ua*`、12b、accept-encoding、realm / 域名等协议无关普通头判据在 h2 上仍成立、仍是指纹，但**需在 h2 链路上重采**，不能由 h1.1 台架全绿代替。`V1-6` 的 `3/3 PASS` 只证广告 h2（`§6`）。

---

## 9. §7 三个判断题裁决（`loop-round2.md:94-96`）

1. **V3-5 是否可从 FAIL 改 DEFERRED：否，不得为换绿重分类。** 计划 §2 把「无稳定锁步」列为硬验收线，§4 R3-b 明确「逐条锁步、最大在途 1 → 下行聚合 + 50–500 ms 抖动 + 有限并发」；§9 的「h2/gzip 弱信号不重新立项」**不能覆盖 §2 / §4**。`loop-round2.md:94` 引的只读规格（per-lane 锁步是防 §7.5 HOL 死锁的设计、h1.1 客户端不实现流水线）是**拓扑/设计说明**，不是「客户端已达标」的证据。正确记账：**保留同尺子 `V3-5 FAIL`（N=3, 值=1）**；若确认为 h1.1 捕获拓扑限制，另立「topology limitation / adjudicated risk」台账项，记入 `docs/DEVELOPMENT-PLAN.md` 或经批准规格，**不删除原 FAIL、不替换阈值、不把 ③ 改绿**。这直接适用 round1 已确立的「不许靠放宽断言换绿」。
2. **h2 双头取舍：优先级 = 先取证，再决定是否改产品。** (a) 当前「保留显式 `Host`」维持 h1.1 断言 11（`190/190`），但在生产 h2 引入非浏览器普通 `host` 字段（与 `:authority` 并列），是 **R1-a 引入的未修复新指纹**（product defect，待抓包定论），不是已验收；(b) 删除 `Host` 会让 h1.1 `Host` 退到末位、断言 11 失守，且**仍不构成生产证据**；(c) fork reqwest/hyper 做协议感知注入不可行——`browser_lead()` 在 ALPN 协商前构造 `RequestBuilder`，且 `http1_only()` 会把 ALPN 改成单一 h1.1、偏离 Chrome 指纹。**下一步应是 P0 生产 h2 解密抓包（真实 Rust 客户端 HEADERS 帧），不是直接改产品代码。**
3. **`V2-9` 升为下一轮 P0：是，必须升级。** 本地 h1.1 门全绿**不可**当作任何生产证据（`§8`）。最小可接受证据形态：真实 Rust 客户端 → 生产前置的 **h2 解密 HEADERS 帧**、ALPN 协商结果、`:authority` 取值、普通 `host` 是否并列及其与 `:authority` 一致性、connection-specific 头集合、HPACK 普通头顺序、与同路径真 Chrome h2 的并排对照、样本数 `N`、脚本 `sha256` / 生成命令 / 输入文件规模、`--peer` + `--peer-note`（兼顾 `V2-8`）。在此证据到位前，`V2-9` 保持 `DEFERRED`，② 保持「未闭环」。

---

## 10. 第 3 轮缺陷清单（按 ① / ② / ③ 分组，标注性质）

标记：`[PD]` product defect · `[EG]` evidence gap · `[AR]` adjudicated risk · `[RD]` ruler/记账 defect

### ① 被动旁路（TLS / ClientHello / 时序）
- `[PD]` **V1-1/1-2/1-3/1-4** ClientHello 画像：231 B、10 扩展、GREASE 在 `N=3` 上 `0` 命中、PQ `0x11ec` 在 `N=3` 上 `0` 命中（硬线 1790–2125 B / 18–19 扩展 / GREASE / `0x11ec`）→ **4×R4**，自维护 rustls fork 或换 TLS 栈。
- `[PD]` **V1-5/1-5b** 静默量级：最长静默 1017 ms、`0.017×`（硬线 ≥10 s / ≥0.5×59317 ms）→ **2×R2**，心跳去节拍化（设计级）。实现约束（三时钟 / Hub 自推进 / 两端同版升级 / 首要反例验收项）见 **§13 增补**；`V1-5b` 已在本轮接线、不构成尺子缺陷（§3 交叉验证与 §13.2）。
- `[EG]` 生产链路真实 ClientHello / ALPN 协商线观测；`V1-6` `3/3 PASS`（N=3）只证广告 h2。
- `[AR]` `V1-6` 不得过度解释为「生产 h2 头形已验」。

### ② 可解密中间盒（HTTP 头 / 身份层 / gate 凭据）
- `[EG][P0]` **V2-9** 生产 h2 解密抓包（最小证据形态见 `§9.3`）。
- `[EG]` **V2-8** 第二会话 + `--peer-note` gate key 共享声明。
- `[PD][待抓包定论]` h2 显式 `Host` + `:authority` 双头 = R1-a 引入的新非浏览器指纹；Node 探针 A/B/C=200/200/400 仅证 OpenResty 不拒收同值双头。
- `[PD]` **R1-d** `/enter` 303 fragment `#gate=<raw key>` → 短时票据；须同步门户 `applyBootstrap()` `history.replaceState` / `rememberConfig()` `localStorage` / `session-link.js::gateUrl()` query 语义 / `test-gate-key-persist.cjs`。
- `[EG]` 探针 stdout 一手结果文件缺失（A/B/C 数值目前仅 `loop-round2.md:39-43` 转述）。
- `[AR][RD]` `V2-5d / V2-7 / V2-5c` 三项 `N/A` 已裁决不修，但 `view_status()` 的 `!= "N/A"` 构成残留假绿通道（§4）；「② 正常」须硬绑定 `V2-9` 闭环。
- `[PD][latent]` WS carrier（`ws.rs::add_common_headers()`）未纳入 R1-a/R1-b，`decoy_site="ai-relay"` + 默认四 profile 不可达。
- `[RD]` `loop-round2.md:45`「线路级排除」过度声称、`:55`「15 项启用断言全绿」措辞不精确（实为 15 `ok` = 3 前导 + 12 编号 + 4 `skip`），且属 h1.1 台架非生产证据。
- `[AR]` **padding 长度信道**：撤销「② 零隐藏 / padding 在 AEAD 外 / R3-c」三项定性（§7）；保留「padding 只模糊长度、不模糊时序」为威胁模型边界澄清。

### ③ 流级分类器（长度熵 / 锁步 / 上下行比 / 重连）
- `[PD]` **V3-5** 逐条锁步 / `max_inflight=1`（N=3）→ **R3-b** 下行聚合 + 50–500 ms 抖动 + 有限并发；**不得改 DEFERRED 换绿**（§9.1）。
- `[EG]` **V3-1** 熵阈值（6.7 bit, N=194）→ P0′ 持续活跃浏览基线后重定，不放宽。
- `[EG][AR]` **V3-4** 大下载（在 N=382 上 `>5KB` 0 命中 / 0 B / 峰值 859 B）→ P0-1 节点在线 + ≥100 KiB 下载场景重采；三门槛保留但 `>=6` 缺 derivation，记为 adjudicated guard。
- `[EG][RD]` **V3-6** 重连抖动 `N=0 DEFERRED`；90 s 窗口按 48–50 s 周期只能给 1–2 gap，与断言 13「≥5 次」物理不自洽，须 ≥250 s 长窗口；且 `DEFERRED` vs 文本「N=0 判 UNDETERMINED」分类不一致（§3a）。
- `[AR]` V3-3 归 ③ 却用 ② 可见量（解密 POST 尺寸）度量（§7.4 注），尺子文档需注明。

---

## 11. 循环是否可停止 / 最终结论

**不可停止。** ① 6 FAIL（4×R4 + 2×R2）、③ `V3-5` FAIL + `V3-1/V3-4/V3-6` DEFERRED、② `V2-8/V2-9` DEFERRED + 生产 h2 头形证据缺口 + h2 双头指纹开放 + R1-d / WS carrier 未覆盖；`P0′ / P0-1 / P0-3` 是 3 项 DEFERRED 的取证前提，不是 FAIL 修复批次；第 1 轮 8 项 FAIL 归类 `4×R4 / 1×R2 / 2×R3-a / 1×R3-b` 中，R3-a（padding 默认开启）已落地但其信道边界按 §7 重新记账，其余批次未闭环。15-green h1.1 gate 不是生产证据。

**不宣布 ① / ② / ③ 任一视角「流量行为验收正常」；不产出关闭结论。** 本报告唯一落盘文件，未改动其它任何文件，未运行 build。

---

## 12. 证据边界与未决项

- 生产 h2 的 `openresty` / ALPN / hyper `strip_connection_headers` / h2 双头编码均为静态与源码级推断或 Node 探针，不是生产 h2 请求线观测；**生产 h2 解密抓包是 ② 的唯一有效验收证据**（`V2-9`）。
- `h2-double-host-probe.cjs` stdout 一手结果文件未定位；A/B/C `:status` 目前为循环账转述。
- `node --check` / `cargo check` / `cargo test`（`loop-round2.md:48`）是源码级验证，不等于断言行为证据。
- 本报告对 `team-lead` 范畴修正的「不予采纳」部分（§7.2–7.5）基于 `envelope.rs` / `engine.rs` / `submission.rs` / `http.rs` 源码链与 `http.log` 重算；若存在另一条**未 seal** 的 carrier 路径使 `padding_len` 以明文出现在 POST body，请出示该路径的 `file:line` 与抓包证据，我将复核修订。
- 所有数字均可用 `§2` 的 Python 重算复现；判定器版本 `r2-calibrated-20261106`，产物 `script_sha256=dcafb3de…`、`wire.log 72077 B/591 行`、`http.log 240962 B/380 行`、`clienthello.jsonl 2265 B/3 行`。

---

## 13. 增补 v1.1：`r2-scope` 补充判据的独立核实（2026-11-06）

主报告 §0–§12 交付后收到 `r2-scope` 对 Task#6 的补充判据（三时钟 / 去节拍化 / `verdict.py` V1-5 单档）。按「不采信任何单一说法」纪律逐项独立核实，**主结论（§0、§11）不变**：总体未达标、循环继续、不宣布任何视角正常；本增补不改变任何 `PASS` / `FAIL` 计数、不新增 `PASS`。

### 13.1 产品实现层断言：逐项抽查成立，采纳
- **三时钟区分成立**：black-hole（`crates/wsnet-node/src/hub.rs:87-91`，`ping_since + BLACK_HOLE_AFTER = 2 s`，`FeedOutcome::Fresh` 刷新，`hub.rs:2161`）、liability proof（`ProofClock`，`crates/wsnet-session/src/liability.rs:860-864`，2 s due / 12 s expiry 为**绝对边界**，`Data` / other-stream / partial / retransmit / rebind 均不刷新）、delivery-debt（`crates/wsnet-hub/src/hub.rs:3153-3180` `liability_note_delivered`，仅 `Event::Data`）。`ProofClock::advance()` 在 `current = None` 时 `return false`（`liability.rs:976-985`），即 dual-clocks「idle 期不起 proof round」的依据。
- **1 Hz beat 根因成立**：`PROMPT_MIN_MS = 1_000`（`liability.rs:71`）对 `IssueKind::Prompt` 的重发门控（`liability.rs:928`、`engine.rs:5439`），**不是** SSE comment、也不是 proof 本身。
- **[AR][实现约束·首要反例验收项]**：Hub `supervise_recovery` 每 `RECOVERY_SUPERVISOR_INTERVAL_MS = 250`（`wsnet-hub/hub.rs:154`、`:2930-2933`「clocks themselves are advanced by supervise_recovery… a ping-driven tick would miss exactly the failure it has to detect」）自行推进 ProofClock；`liability_tick` 注释 `hub.rs:2948-2952` 明写「the outcome does not depend on the peer sending anything」，冻结 2 s / 12 s 边界。两端 `liability_tick` 均在 `proof_expired` 关闭：Node `wsnet-node/src/hub.rs:2286-2301`（`send_bye` + `give_up_degraded`，注释「2 s + 10 s bound」）、Hub `wsnet-hub/hub.rs:2957-2963`（`close_session`）。⇒ **只拉长 client 节拍、不改 Hub policy 必假绿或必断连**。这应作为第 3 轮 R2 批次（§10 ① 的 `2×R2`）的**首要反例验收项**，先于任何「静默达标」结论。
- **方案与落点（`r2-scope` 规格，供 R3 裁决参考，不替代 team-lead 决定）**：dual clocks（idle 期靠 `current = None` 的 `advance()` no-op 不起 proof round）+ 既有轻量 `send_ping` 保活抖动 30–60 s，只改两处 issuance gate（`wsnet-node/src/hub.rs:2342`、`wsnet-hub/hub.rs:2993`，均为 `if …liability_active() && !tick.proof_expired`），不新增 wire type → 无需 protocol version bump；但两端都是 challenger，**必须同版一起升级**。
- **与 §7 的边界区分**：§7 撤销的「R3-c 把 padding 移入 sealed envelope + 同批 Hub/client 升级」是被误立的伪需求（padding 本就在 AEAD 密文内）；本条 R2 dual clocks 的「两端同版升级」是**真实**实现约束。二者不矛盾，不得因 §7 撤销而一并忽略 R2 的同版要求。

### 13.2 `verdict.py`「V1-5 仍单档」断言：核实为第 1 轮旧状态，R2 已闭环，不构成本轮缺陷
`r2-scope` 称「V1-5 仍只有 `>= 10000 ms` 单档阈值（`:299-303` 无 V1-5b record），10.1 s 即假绿，建议 R2 补贴近度第二档」。独立核实：
- `:299-303` 实为 **`V2-6`（Cookie 形态）** 的 `na()` / `record()` 代码，与 V1-5 无关；V1-5 在 `verdict.py:364`，V1-5b 在 `:371`。
- `verdict.py:67` `BASELINE_IDLE_MEDIAN_MS = 59_317`、`:68` `IDLE_BASELINE_RATIO_MIN = 0.50`、`:370-375` 计算 `ratio = med_idle / baseline` 并 `out.append(record(..., "V1-5b", ..., ratio >= 0.50, ...))`、`:21` changelog 明写「新增 V1-5b 基线贴近度，堵住『硬线 10 s 过、量级仍差 6 倍』的假绿通道」。
- `out-loop-r2/verdict.json:222-231` 有 `"id": "V1-5b"`、`"value": "0.017× (med=1017 ms / baseline 59317 ms)"`、`"threshold": ">= 0.5"`、`"status": "FAIL"`、`"n": 3`，note「两项都过才算 ① 的静默维度闭环」。
⇒ 「10.1 s 即假绿」通道在 R2 **已被堵住**；该提醒对应第 1 轮（当时 `BASELINE_IDLE_MEDIAN_MS` 常量已定义但未接线），R2 已接线。这反而是 §3「R2 判定器未发现放宽换绿、V1-5b 属收紧」的实证，**报告 §3 结论无需修正**。

### 13.3 对交付结论的影响
无。本增补只：(a) 把 §10 ① 的 `2×R2` 条目补充为可实施、含反例验收项的约束；(b) 记录一次队友一手核查的交叉验证结果（产品层采纳、判定器层澄清过时）。所有 `file:line` 均为只读核实，未改任何其它文件、未跑 build。

---

## 14. 增补 v1.2：§7 开放条件项闭合 + `post::encode` 明文长度前缀裁决（2026-11-06）

`r3-padding` 对 §7 的 AEAD 链路作了独立复核，明确回复「手上**没有**任何未 seal 的 carrier 路径能让 `padding_len` 以明文出现在 POST body，因此没有反例 `file:line` 可给」，并给出 `post::encode` / profile 载体 / `send()`→`seal_legacy` 三条链的补强证据。我按纪律独立核实其证据，结论一致；本节闭合 §12 的开放条件项，并主动处理一个最可能被引作反例的细节。

### 14.1 补强证据（独立核实成立）
- `crates/wsnet-transport/src/post.rs:3,46-50`：`post::encode` 只拼 `envelope_len:u32be`（4 字节）+ `envelope.as_ref()`，无 record framing 拆包、无重编码。
- profile 载体 `crates/wsnet-node/src/http.rs:1645-1649`：把同一 `record.envelope.as_ref().to_vec()` 交给 `profile.encode(&envelopes)`，与 `Carrier::Post` 同源。
- seal 调用链同源、无旁路：`engine.rs:4004`（`encode_record → seal_legacy`）、`:4109`（`seal_message`）、`:4436-4438`（另一 `send_data`）、`:4843`（`DataChunk::Legacy` 复用 `chunk.plaintext`），全部 `seal_legacy(&plaintext)` → `submission.rs:1491-1507` → `envelope.rs:117-143`。
- `docs/USAGE.md:821` 文档佐证：「复用既有线协议的 `padding_len` 字段，不改封包格式、不改 nonce」。

### 14.2 主动裁决：明文 `envelope_len` 不构成 `padding_len` 泄露
`post::encode` 的 4 字节 `envelope_len` 长度前缀是**明文**，② 解开外层 TLS 后确能读到每个 envelope 的字节长度 —— 这是 §7 结论最可能被反驳的一点，先行裁决：
- `envelope_len = ENVELOPE_HEADER_LEN + plaintext_len + AEAD_TAG_LEN`（`engine.rs:258-259`）；`plaintext_len = RECORD_OVERHEAD + metadata_len + payload_len + padding_len`（`record.rs:107`）。
- ② 可见的只是 `envelope_len` 这个**总数**；`metadata_len` / `payload_len` / `padding_len` 三项均在 AEAD ciphertext 内（`envelope.rs:128-143`），② 无法把它们从 `plaintext_len` 中分离，更无法读出一个 `padding_len` 来「减去」。
- 且 `plaintext_len` 本身**已含 padding 效应、被随机化**：它正是 V3-3 的 110 distinct（`N=185`，无主导值）envelope 长度序列的来源。长度维对 ② 可见但**不可逆转**，与 §7.3「② 侧长度同样被随机化」一致，不是反例。

### 14.3 开放项闭合与三处「同版本」区分
- §12「若存在未 seal 的 carrier 路径使 `padding_len` 以明文出现在 POST body，请出示 `file:line` 与抓包证据」**已闭合**：`r3-padding` 确认无反例，我独立核实 POST / profile 两载体与全部 `seal_legacy` 调用链均无旁路；§7 的「② 读不到明文 `padding_len` / 撤销 R3-c」定稿，不再保留待复核条件。
- 三处「两端/同版本」是**不同**的事，不得并账：① §7 撤销的「R3-c 把 padding 移入 sealed envelope + 同批 Hub/client 升级」= 被误立的伪需求；② §13.1 的 R2 dual clocks「两端同版升级」= 真实实现约束；③ `docs/USAGE.md:821` 的「上界从 1 KiB 放宽到 16 KiB 是线协议兼容性变更 → 两端必须同版本」= 针对 `padding_max_bytes` **上界**变更，属既有 R3-a 配置语义，非新增协议改造。

### 14.4 影响
无。本节只闭合一个开放条件项、补强 §7.2 证据链、preempt 一处潜在反驳。`r3-padding` 的 #7（默认开启）与 #10（文档修复）方向不变、不受影响；不新增 `PASS`，不改 §0 / §11 总体结论。所有 `file:line` 为只读核实，未改任何其它文件、未跑 build。
