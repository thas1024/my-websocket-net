# R8：P0′ 作证 + 按指标跨剖面合并汇总（2026-11-27）

> 性质：**用户两项裁定下的取证/汇总/记账批次**，无产品源码改动、无阈值改动、
> 无生产变更、无提交/放行。主执行者不自裁阈值。NO-GO 不放行。

## 1 用户裁定（明示留痕）
1. **V3-1 维持 DEFERRED、不放宽**：仍采 P0′ 真浏览器活跃浏览基线作证，但若基线 <4 bit
   则不改阈值、如实记 ③ 未闭环。
2. **按指标合并汇总**：每个指标只从其匹配剖面 + subject 角色 + 证据来源取唯一判定；
   同指标不跨窗口拼接、不取最优；baseline 角色证据只作证、不升级为 subject PASS。

## 2 P0′ 作证（V3-1 不放宽的事实基础）
- 复用两份已 passed 的 300s 真实 Edge 持续活跃浏览基线：
  `tmp/mitm/p0prime-20261108/`、`tmp/mitm/p0prime-20261111/`（普通 reload + 3 次真实下载，
  无伪造 POST、未改配置；`result.json passed=true`，elapsed 302174/302318 ms）。
- 用 `verdict-r8.py::entropy` 同口径离线重算 `raw/wire.log` 的 C>S `record_bytes`：
  | 批次 | N | distinct | 熵 (bit) | 最高频 |
  |---|---|---|---|---|
  | 20261108 | 56 | 10 | **1.484** | 949 B ×43 |
  | 20261111 | 57 | 10 | **1.465** | 949 B ×44 |
- 对照：§2 门 5 阈值 **≥4 bit**（"待重定、先补证据"）；P0-2 静默基线 2.65 bit
  （含握手离线重算 3.156 bit）；wsnet 最终二进制 idle 4.530 bit（idle 剖面被门控不计）。
- **结论**：真实浏览器越持续活跃，上行越集中在少数固定请求长度，熵反而更低。
  "补活跃浏览基线支撑 ≥4 bit"被证据证伪；降阈值到 ≈1.5 属放宽（禁），保 4 则真实
  浏览器自身不达标 → V3-1 只能维持 DEFERRED。落盘 `tmp/r8-work/p0prime-entropy-evidence.md`。

## 3 R8 尺子（版本化，未覆盖历史）
- `tmp/mitm/verdict-r8.py` SHA `d57c29f64ab646b26491843c6ba12d77bc4a475e57d4c1102bdca2d779d2a014`，
  从冻结 R7 派生，逐行 diff 仅 docstring + `ruler` 标签（r7-20261124→r8-20261127）。
  阈值/断言/超时/剖面门/V1-1 下限 1718/V2-9 exe SHA 逐字未动；R7 原尺
  （`7454a17d…c06ed`）、原 `verdict.py`、`r4/r5/r6` 均保留未覆盖。
- R8 idle subject 重判（`tmp/r8-work/idle-r8.json`）：17 PASS / 3 N/A / 4 DEFERRED /
  1 UNDETERMINED，①正常/②正常/③证据不足 —— 与 R7 同口径一致，确认尺子无回归。

## 4 按指标合并汇总
- 汇总器 `tmp/r8-work/aggregate-r8.py` SHA `bc9000a26b1870e9d24cfc1cf46b0bff31729d3c17dd115c7b647c829a940170`。
- ③ 各指标来源（逐项标注剖面/角色/二进制身份）：
  | ID | 判定 | 来源 | 身份 |
  |---|---|---|---|
  | V3-1 | DEFERRED | idle-r8 + P0′ 作证 | 裁定不放宽 |
  | V3-2 | PASS 0.335 | 11-11 `active` r3_metrics | subject 负载 / 旧二进制 |
  | V3-3 | PASS 372 | 11-11 `active` r3_metrics | subject 负载 / 旧二进制 |
  | V3-4 | PASS 770条/8.98MB/16401B | 11-11 `active-buffer` r3_metrics | subject 负载 / 旧二进制 |
  | V3-5 | PASS 3 | idle-r8 h2-inflight | **最终二进制** |
  | V3-6 | DEFERRED | 无匹配证据 | 无 reconnect subject 证据 |
- ①②直接取 idle-r8 subject（profile-free 项 + idle-only 项在 idle 剖面有效）。
  p0prime baseline 的大响应（3903 条/64MB/峰值 16401）仅作证，未升级为 subject PASS。
- **R8 汇总判定**（`tmp/r8-work/r8-aggregate.json` / `.md`）：
  **①正常 / ②正常 / ③未闭环；overall 未闭环；20 PASS / 3 N/A / 2 DEFERRED**，
  0 FAIL、0 UNDETERMINED。相对 R7：③ 由"证据不足"收敛为"未闭环"，UNDETERMINED 清零，
  V3-2/3/4 由 DEFERRED/UNDETERMINED 变为有达标证据。

## 5 自检复核（用户裁定沿用主 Agent 自检，非独立团）
`tmp/r8-work/self-review-r8.md`，登记两项缺口：
1. **旧二进制身份缺口**：V3-2/3/4 达标证据为 11-11 curl SOCKS5 外部负载台架，非最终
   二进制 `d82433f2…`。等价性论证：三项为流级长度分布指标，裁决 B 只改 ClientHello
   cipher 表（①层），不改 TLS 记录长度或 POST body 尺寸分布；但该论证属分析推断，
   严格循环协议仍需最终二进制重抓该剖面。**不是放宽判据，是证据身份未闭环。**
2. **同剖面双窗口合并**：V3-2/3 取 `active` 窗口、V3-4 取 `active-buffer` 窗口，是两个
   不同 120s 窗口。符合用户裁定字面（不同指标、同剖面、非同指标跨窗口拼接），已逐项
   标注来源，透明可见；理想应在单窗口同时铺够 POST 与大下载。

## 6 未闭环 / NO-GO（不放行）
- V3-1：用户裁定 DEFERRED、不放宽（P0′ 已证伪 ≥4 bit 支撑）。
- V3-6：无 ≥250s 自然重连 ≥5 次的 reconnect subject 证据；计划禁人为制造断连。
- V3-2/3/4 最终二进制身份缺口（现为 11-11 旧二进制外部负载）。
- 全批次 W1/W3 独立第三方复核缺失（本轮为主 Agent 自检，round7 仅 D 方法论裁定）。
- 真实域名 h1.1 回退 host 首行 0/20 缺口待裁决立项。
- **未提交、未部署、未更新公开下载、NO-GO 不变**；不宣布任何视角"正常"作为放行依据。
  ①②"正常"仅为各自适用项 PASS 的记账，③ 未闭环且 DEFERRED 未清零。

## 7 现场完整性
- 未改任何产品源码/阈值/断言/超时；未覆盖任何原始证据；R7 原尺未动。
- hosts 无 wsnet 残留；最终 exe SHA 仍 `d82433f2…cb98c51e`；git HEAD 仍 f9e318a；
  未触碰后台客户端任务 SgyyPT。生产服务核验为活（decoy 站点人格 "Relay"，非被替换）。
