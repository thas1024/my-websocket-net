# R9 按指标跨剖面合并汇总判定（2026-11-28，接入 V3-6 PASS）

**总体判定：未闭环**

| 视角 | 结论 |
|---|---|
| ① | 正常 |
| ② | 正常 |
| ③ | 未闭环 |

| 视角 | ID | 指标 | 实测 | 阈值 | 判定 | N | 来源 |
|---|---|---|---|---|---|---|---|
| ② | V2-1 | 越界头名数 | `0` | == 0 | **PASS** | 19 | idle-r8-subject |
| ② | V2-2 | 头名/头值产品名痕迹 | `0` | == 0（域名类头除外） | **PASS** | 19 | idle-r8-subject |
| ② | V2-7 | 域名产品名（R5 部署侧） | `N/A` | — | **N/A** | 19 | idle-r8-subject |
| ② | V2-3 | 旧 gate 头 / Bearer 形态 | `old=0, bearer=15, unique=1` | old==0 且全部 Bearer 三段 | **PASS** | 19 | idle-r8-subject |
| ② | V2-8 | Bearer 令牌跨会话差异 | `own=1, peer=1, overlap=0` | 两会话令牌集合不相交 | **PASS** | 2 | idle-r8-subject |
| ② | V2-4 | 首行头为 host 的比例 | `1.0` | >= 0.95（§3.2 基线 7/7） | **PASS** | 19 | idle-r8-subject |
| ② | V2-5a | UA-CH 三头最低齐备率 | `1.0` | >= 0.95 | **PASS** | 19 | idle-r8-subject |
| ② | V2-5b | UA-CH 版本/品牌逐请求自洽 | `不一致 0/19` | 0 条不一致（版本取 UA Chrome 主版本，品牌按 Edg/ 判定） | **PASS** | 19 | idle-r8-subject |
| ② | V2-5c | accept-encoding 协商 | `N/A` | — | **N/A** | 19 | idle-r8-subject |
| ② | V2-5d | Connection 头（h2 协议差异） | `N/A` | — | **N/A** | 19 | idle-r8-subject |
| ② | V2-6 | Cookie 形态（sid + session 证明） | `sid=18/18, session=14/14, bootstrap_exempt=1` | 壳带 sid、载体带 session（豁免 Auth bootstrap） | **PASS** | 18 | idle-r8-subject |
| ② | V2-9 | 生产 h2 头形证据 | `h2=14, authority=14, host=0, connection=0` | 最终二进制 ALPN=h2；全部 HEADERS 伪头顺序与 Edge 一致、仅 :authority、无普通 host、无 connection | **PASS** | 14 | idle-r8-subject |
| ① | V1-1 | ClientHello 尺寸中位数 (B) | `1782` | 每条 1718–2125 B（§3.2 基线区间） | **PASS** | 3 | idle-r8-subject |
| ① | V1-2 | ClientHello 扩展数 | `[18, 18, 19]` | 每条 18–19（§3.2 基线） | **PASS** | 3 | idle-r8-subject |
| ① | V1-3 | 含 GREASE 的 ClientHello 数 | `3/3` | 全部含 | **PASS** | 3 | idle-r8-subject |
| ① | V1-4 | 含 PQ (0x11ec) 的 ClientHello 数 | `3/3` | 全部含 | **PASS** | 3 | idle-r8-subject |
| ① | V1-5 | 每连接最长静默中位数 (ms) | `32063` | >= 10000（§2；基线 59317 / 60002 ms (N=3, §3.2)） | **PASS** | 3 | idle-r8-subject |
| ① | V1-5b | 静默量级贴近真实基线 | `0.541× (med=32063 ms / baseline 59317 ms)` | >= 0.5（expert-review-round1 §2.4） | **PASS** | 3 | idle-r8-subject |
| ① | V1-6 | ClientHello ALPN 广告 | `3/3 为 [h2, http/1.1]` | 全部 == [h2, http/1.1]（生产前置 ALPN h2） | **PASS** | 3 | idle-r8-subject |
| ③ | V3-1 | 上行记录长度熵 (bit) | `4.317` | §2 标记「阈值待重定、先补证据」 | **DEFERRED** | 23 | idle-r8-subject + P0′基线作证 |
| ③ | V3-2 | 上行前 3 长度值占比 | `0.3354285714285714` | <=0.60 | **PASS** | 1750 | active-20261111-r3metrics(subject负载) |
| ③ | V3-3 | POST 请求体去重尺寸数 | `372` | >=20 | **PASS** | 774 | active-20261111-r3metrics(subject负载) |
| ③ | V3-4 | 下行大响应证据 | `{'records_over_5120': 770, 'bytes': 8977451, 'peak': 16401}` | >=6 records over5120, sum>=102400, peak>=8000 | **PASS** | 3274 | active-buffer-20261111-r3metrics(subject负载) |
| ③ | V3-5 | 每连接最大在途请求 | `3` | >= 2（无逐条锁步） | **PASS** | 8 | idle-r8-h2-inflight(最终二进制) |
| ③ | V3-6 | 重连间隔抖动（窄带外比例） | `0.583` | >= 0.40（N>=5，无稳定周期） | **PASS** | 12 | reconnect-10800-jitter-r8-subject(最终二进制) |

## ③ 来源与缺口说明

- **V3-1**：用户裁定：维持 DEFERRED、不放宽。P0′ 真实浏览器持续活跃浏览 300s 基线 C>S 熵仅 1.46–1.48 bit（43/56 同一 949B GET），远低于 §2 >=4 bit；补基线证伪「活跃浏览支撑 4 bit」假设，降阈值属放宽（禁）。来源=11-11 curl SOCKS5 外部负载台架（HTTPing/SOCKS5 出口），非最终二进制 405a61145200…；等价性论证：该项为流级长度分布指标，裁决 B 仅改 ClientHello cipher 表（①层），不改变 TLS 记录长度或 POST body 尺寸分布。严格循环协议仍要求用最终二进制重抓该剖面，记为证据身份缺口，不冒充最终证据。
- **V3-2**：uplink TLS record lengths；来源=11-11 curl SOCKS5 外部负载台架（HTTPing/SOCKS5 出口），非最终二进制 405a61145200…；等价性论证：该项为流级长度分布指标，裁决 B 仅改 ClientHello cipher 表（①层），不改变 TLS 记录长度或 POST body 尺寸分布。严格循环协议仍要求用最终二进制重抓该剖面，记为证据身份缺口，不冒充最终证据。
- **V3-3**：distinct complete POST body lengths；来源=11-11 curl SOCKS5 外部负载台架（HTTPing/SOCKS5 出口），非最终二进制 405a61145200…；等价性论证：该项为流级长度分布指标，裁决 B 仅改 ClientHello cipher 表（①层），不改变 TLS 记录长度或 POST body 尺寸分布。严格循环协议仍要求用最终二进制重抓该剖面，记为证据身份缺口，不冒充最终证据。
- **V3-4**：downlink TLS record lengths；来源=11-11 curl SOCKS5 外部负载台架（HTTPing/SOCKS5 出口），非最终二进制 405a61145200…；等价性论证：该项为流级长度分布指标，裁决 B 仅改 ClientHello cipher 表（①层），不改变 TLS 记录长度或 POST body 尺寸分布。严格循环协议仍要求用最终二进制重抓该剖面，记为证据身份缺口，不冒充最终证据。 p0prime baseline 大响应（3903条/64MB/峰值16401）仅作证，不升级为 subject PASS。
- **V3-5**：R4 证据源修正：本地 camo 是 h1.1 MITM、逐条锁步，物理上无法产生 >=2 在途，不能代表产品 h2 载体。改用隔离 h2 台架的 per-connection 头在途峰值；阈值 >=2 未改。证据=C:\Users\Administrator\Desktop\workspace\my-websocket-net\tmp\camo-completion-20261111\h2-inflight-native-final.json; script_sha=458ad8e21cda9c3a。此为 HTTP/2 头并发，不证明 body 完成或 TLS 等价。
- **V3-6**：10800s 纯自然重连长窗口（无制造断连），TTL ±50% 抖动修复后同源重建最终二进制 405a61145200…；gaps=[1070018, 1224147, 924125, 827221, 546150, 641176, 958026, 1009058]；相对中位数 ±20% 带只识别单一周期。capture_profile=reconnect。**PASS：N=12 次自然重连，间隔抖动 shown=0.583>=0.40、tight<0.60，无稳定周期；修复只注入 TTL 抖动，判据未放宽**。

## 产物元数据（逐字复算用）

- 汇总器 sha256：`902bcee9f9c25d57180953b303157e317abd295c6874931ec05d0d3208a80b4a`
- 目标最终二进制 sha256：`405a61145200b098bad859d9abb08d2ac35bc1682c40d0bfe9b75a7237a58092`
- 规则：`per-metric, matching-profile, subject-only; no cross-window PASS stitch; V3-1 DEFERRED by user ruling`

纪律：每个指标只取匹配剖面 + subject 证据；同指标不拼接、不取最优；baseline 只作证；V3-1 用户裁定维持 DEFERRED 不放宽；DEFERRED 清零前不宣布任何视角「正常」，NO-GO 不放行。
