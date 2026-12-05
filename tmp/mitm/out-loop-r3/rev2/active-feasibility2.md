# 三视角验收判定：active-feasibility2（仅台架可行性验证，不参与三视角验收判定）

> **边界声明（第 6 轮 M3 追加）**：本产物为 40 s 台架可行性验证的 rev2 同尺子重判结果，**不参与三视角验收判定，不与 active-r4 150 s 正式窗口拼接**；整体 overall「未达标」、counts 与三视角原样留存。判定数值 / 状态 / counts / 三视角 / overall 一字未动，原始产物已逐字节备份至 `active-feasibility2.pre-M3/`。边界全文见 `active-feasibility2.SCOPE.md`。

判定器版本：`r3-calibrated-20261107-rev2`（判据出处 `docs/CAMO-REMEDIATION-PLAN.md` §2 / §3.2）

**总体判定：未达标**

| 视角 | 结论 |
|---|---|
| ① | 未达标 |
| ② | 未闭环 |
| ③ | 未达标 |

| 视角 | ID | 指标 | 实测 | 阈值 | 判定 | N |
|---|---|---|---|---|---|---|
| ② | V2-1 | 越界头名数 | `0` | == 0 | **PASS** | 123 |
| ② | V2-2 | 头名/头值产品名痕迹 | `0` | == 0（域名类头除外） | **PASS** | 123 |
| ② | V2-7 | 域名产品名（R5 部署侧） | `N/A` | — | **N/A** | 123 |
| ② | V2-3 | 旧 gate 头 / Bearer 形态 | `old=0, bearer=119, unique=1` | old==0 且全部 Bearer 三段 | **PASS** | 123 |
| ② | V2-8 | Bearer 令牌跨会话差异 | `own_unique=1` | 需第二会话样本 + gate key 共享声明 | **DEFERRED** | 123 |
| ② | V2-4 | 首行头为 host 的比例 | `1.0` | >= 0.95（§3.2 基线 7/7） | **PASS** | 123 |
| ② | V2-5a | UA-CH 三头最低齐备率 | `1.0` | >= 0.95 | **PASS** | 123 |
| ② | V2-5b | UA-CH 版本/品牌逐请求自洽 | `不一致 0/123` | 0 条不一致（版本取 UA Chrome 主版本，品牌按 Edg/ 判定） | **PASS** | 123 |
| ② | V2-5c | accept-encoding 协商 | `N/A` | — | **N/A** | 123 |
| ② | V2-5d | Connection 头（h2 协议差异） | `N/A` | — | **N/A** | 123 |
| ② | V2-6 | Cookie 形态（sid + session 证明） | `sid=122/122, session=118/118, bootstrap_exempt=1` | 壳带 sid、载体带 session（豁免 Auth bootstrap） | **PASS** | 122 |
| ② | V2-9 | 生产 h2 头形证据 | `本地 h1.1 台架不可判定` | 需生产 h2 链路解密抓包 | **DEFERRED** | 123 |
| ① | V1-1 | ClientHello 尺寸中位数 (B) | `231` | 每条 1790–2125 B（§3.2 基线区间） | **FAIL** | 3 |
| ① | V1-2 | ClientHello 扩展数 | `[10, 10, 10]` | 每条 18–19（§3.2 基线） | **FAIL** | 3 |
| ① | V1-3 | 含 GREASE 的 ClientHello 数 | `0/3` | 全部含 | **FAIL** | 3 |
| ① | V1-4 | 含 PQ (0x11ec) 的 ClientHello 数 | `0/3` | 全部含 | **FAIL** | 3 |
| ① | V1-5 | 每连接最长静默中位数 (ms) | `1250` | >= 10000（§2；基线 59317 / 60002 ms (N=3, §3.2)） | **PROFILE_N/A** | 3 |
| ① | V1-5b | 静默量级贴近真实基线 | `0.021× (med=1250 ms / baseline 59317 ms)` | >= 0.5（expert-review-round1 §2.4） | **PROFILE_N/A** | 3 |
| ① | V1-6 | ClientHello ALPN 广告 | `3/3 为 [h2, http/1.1]` | 全部 == [h2, http/1.1]（生产前置 ALPN h2） | **PASS** | 3 |
| ③ | V3-1 | 上行记录长度熵 (bit) | `6.459` | §2 标记「阈值待重定、先补证据」 | **DEFERRED** | 127 |
| ③ | V3-2 | 上行前 3 长度值占比 | `0.071` | <= 0.60（§3.2 基线锚） | **PASS** | 127 |
| ③ | V3-3 | POST 请求体去重尺寸数 | `88` | >= 20（§2「显著下降」） | **PASS** | 118 |
| ③ | V3-4 | 下行大响应证据 | `0` | >= 6 条 >5 KB 且合计 >= 102400 B 且峰值 >= 8000 B | **DEFERRED** | 251 |
| ③ | V3-5 | 每连接最大在途请求 | `1` | >= 2（无逐条锁步） | **FAIL** | 3 |
| ③ | V3-6 | 重连间隔抖动（窄带外比例） | `0.0` | 需 ≥5 次会话级重连 / 抓包窗口 ≥250 s | **DEFERRED** | 0 |

## 未闭环项（DEFERRED，存在即不宣布「正常」）

- **V2-8 Bearer 令牌跨会话差异**：单样本不可判定；缺第二会话样本（--peer）与 --peer-note 声明；生产 out-c2-20261104-s2 已实证三段跨会话变化，但缺共享声明不能闭环
- **V2-9 生产 h2 头形证据**：本地 MITM 不广告 ALPN，只跑 h1.1；V1-6 仅证明客户端广告 h2。P0 拒收风险已由 tmp/mitm/h2-double-host-probe.cjs 线路级排除：OpenResty 对 :authority + 同值 host 返回 200、异值返回 400，而 browser_lead() 的 Host 与 hyper 的 :authority 同源于 URL authority，故不会 400。但 h2-0.4.19 源码（frame/headers.rs:729/747）证实显式 Host 会作为普通字段与 :authority 并列编码，真 Chrome h2 只发 :authority → 这是 R1-a 引入的新非浏览器指纹，仍未修复；且该探针用的是 Node 而非 reqwest，未捕获 Rust 客户端真实 HEADERS 帧。h1.1 头序/Connection 判据一律不外推到 HPACK
- **V3-1 上行记录长度熵 (bit)**：主判据暂由 V3-2 / V3-3 承担；§3.2 基线仅 N=10（2.646 bit）且场景不同量级，不得直接比较；待 P0′ 持续活跃浏览基线后重定
- **V3-4 下行大响应证据**：本次下行最大记录 859 B，无大下载场景；§3.1 已定性为负载/部署缺失，不是客户端代码缺陷
- **V3-6 重连间隔抖动（窄带外比例）**：gaps=[]；P0-3 的 90 s 窗口按 48–50 s 周期只能给 1–2 个 gap，§6 断言 13 与窗口物理上不自洽，须单独长窗口取证。分类说明（复核 §3a）：DEFERRED 与「N=0 一律 UNDETERMINED」不冲突——0 样本守卫针对「本窗口内应产生样本却为空」的指标，本项是「计划明确要求另开 ≥250 s 窗口才能产生样本」的取证前提，按 deferred() 语义记 DEFERRED [profile-gate] V3-6 is reconnect-only; capture_profile=active; profile-inapplicable; status DEFERRED kept as-is (no green upgrade)

## 剖面不适用项（PROFILE_N/A，既非 PASS 也非 FAIL）

本窗口未判定这些剖面专属指标；**该状态硬阻止所属视角判「正常」**，须在匹配剖面另取窗口取证。不代表达标，也不代表产品回归。

- **V1-5 每连接最长静默中位数 (ms)**：idles=[1251, 1250, 7]；阈值按 §2 取下限，基线锚用于量级对照，不放宽 [profile-gate] V1-5 is idle-only; capture_profile=active; profile-inapplicable; original computed status FAIL (value `1250`, threshold/N unchanged) is NOT an in-profile conclusion; marked PROFILE_N/A and retained verbatim for recomputation; re-capture in the matching profile is still required. No threshold/assertion/timeout relaxed; profile-free real FAILs (V1-1..V1-4 / V3-5) are untouched
- **V1-5b 静默量级贴近真实基线**：V1-5 只卡 10 s 硬线；本项堵「硬线过但量级差 6 倍」的假绿通道，两项都过才算 ① 的静默维度闭环 [profile-gate] V1-5b is idle-only; capture_profile=active; profile-inapplicable; original computed status FAIL (value `0.021× (med=1250 ms / baseline 59317 ms)`, threshold/N unchanged) is NOT an in-profile conclusion; marked PROFILE_N/A and retained verbatim for recomputation; re-capture in the matching profile is still required. No threshold/assertion/timeout relaxed; profile-free real FAILs (V1-1..V1-4 / V3-5) are untouched

## 已裁决不适用项（N/A，均计入 ② 风险台账）

- **V2-7 域名产品名（R5 部署侧）**：实测差异：域名类头命中 0 次，产品名仍出现在 Host/证书/SNI；真实站点基线不含产品名。§4 R5 属 DNS/证书部署决策，本轮已裁决不在代码验收内修；计入 ② 风险台账，须与生产域名一起决策
- **V2-5c accept-encoding 协商**：实测差异：齐备率 0.00，真实 h1.1 基线 7/7；§9「h2/gzip 不重新立项」+ R1-b「不接受假声明」：当前 reqwest 无 gzip/br/zstd 解压 feature，声明却不能解码会破坏 carrier decode，故已裁决不补、不作验收项；计入 ② 风险台账
- **V2-5d Connection 头（h2 协议差异）**：实测差异：齐备率 0.00，本地 h1.1 真实基线 7/7 齐备；但生产前置 nginx 实测 ALPN h2，RFC 9113 §8.2.2 禁 connection-specific 头，hyper h2 会剥离并打 warn，故已裁决按生产协议不发该头、不作验收项；计入 ② 风险台账（本地 h1.1 头形判据不外推到 HPACK，见 V2-9）

## 备注

- **V2-4**：top=[('host', 123)]
- **V2-5a**：{"sec-ch-ua": 1.0, "sec-ch-ua-mobile": 1.0, "sec-ch-ua-platform": 1.0}
- **V2-5b**：逐请求检查 123 条带 sec-ch-ua 的请求，不一致 0 条；实测样例=[]
- **V1-1**：sizes=[231, 231, 530]
- **V1-6**：仅证明客户端广告 h2，不等于生产 h2 头形已验（见 V2-9）；不得把本地 h1.1 门全绿当作生产证据
- **V3-3**：C2 主样本为 10；记账口径（复核 §7.4）：本项归 ③，但数据源是 http.log 解密 POST content-length，属 ② 可见量。R3-a 的 padding 在 sealed envelope 的 AEAD 密文内（engine.rs:4002 → submission.rs:1491 → envelope.rs:117-143 → http.rs:1637-1638），② 读不到 payload_len / padding_len、不能剥离填充，故 ①/②/③ 同时见到被随机化的长度；撤销「② 零长度隐藏 / R3-c 协议改造」误判。active 剖面同时采 padded / record_unfunded 与 available_in_window() 以区分「采样分布不佳 / ExtraBudget 预算拒绝 / 样本数不足」；固定 Uniform 512，不得切 padding_shape=web（512 上限下对小记录恒返 0）

## 产物元数据（逐字复算用）

- 判定器 sha256：`ef6b625b34cbf4ab92d29067f6ba2928bfcbb0c1ecd3289dbfc96660b503ea5e`
- 生成命令：`python.exe verdict.py C:\Users\Administrator\Desktop\workspace\my-websocket-net\tmp\mitm\out-loop-r3\active-feasibility2 --capture-profile active --json C:\Users\Administrator\Desktop\workspace\my-websocket-net\tmp\mitm\out-loop-r3\rev2\active-feasibility2.json --md C:\Users\Administrator\Desktop\workspace\my-websocket-net\tmp\mitm\out-loop-r3\rev2\active-feasibility2.md`
- 输入规模：wire.log 47767 B / 393 行; http.log 151815 B / 246 行; clienthello.jsonl 2265 B / 3 行
- role=`subject` peer=`—` peer_note=`—` capture_profile=`active`

0 样本守卫：N=0 判 UNDETERMINED；总体「正常」要求三视角全部适用项 PASS，
且 DEFERRED 项清零。含 DEFERRED 的视角判「未闭环」。阈值只随基线证据收紧，
不得为变绿临时下调。

R3 口径：N/A 是「已裁决的实测差异」而非差异消失，缺少裁决三要素的 N/A
会阻止该视角判「正常」；subject 下「② 正常」还须 V2-9 生产 h2 证据 PASS。
按负载剖面分别取证时（idle 判静默 / active 判尺寸与大下载 / reconnect 判抖动），
每个阈值原样保留，N 不足物理下限的指标判 UNDETERMINED 而非 FAIL 或 PASS，
且产物必须声明 capture_profile，禁止拼接不同窗口的 PASS。

rev2 剖面适用性（round4 §2(e) / §5.2 N1）：profile-bound 指标在不匹配剖面下
一律既不 PASS 也不 FAIL —— 原 FAIL 记 PROFILE_N/A（不作实质不达标结论，
原值/阈值/N 原样留存供复算），原 PASS 仍降级 DEFERRED，其余状态保留。
PROFILE_N/A 不参与 FAIL 计数，但硬阻止所属视角判「正常」，故不是换绿通道；
非 profile-bound 的真实 FAIL（V1-1..V1-4 / V3-5）一律不受影响。
本次纠错未放宽任何阈值、断言或超时。

剖面门控明细（capture_profile=active）：带 [profile-gate] 标记的项均为 profile-bound 且剖面不匹配；value/threshold/n 不变，status 按上述规则处理。
