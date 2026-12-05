# 三视角验收判定：out-c2-20261104

判定器版本：`r3-calibrated-20261107-rev2`（判据出处 `docs/CAMO-REMEDIATION-PLAN.md` §2 / §3.2）

**总体判定：未达标**

| 视角 | 结论 |
|---|---|
| ① | 未达标 |
| ② | 未达标 |
| ③ | 未达标 |

| 视角 | ID | 指标 | 实测 | 阈值 | 判定 | N |
|---|---|---|---|---|---|---|
| ② | V2-1 | 越界头名数 | `0` | == 0 | **PASS** | 675 |
| ② | V2-2 | 头名/头值产品名痕迹 | `0` | == 0（域名类头除外） | **PASS** | 675 |
| ② | V2-7 | 域名产品名（R5 部署侧） | `N/A` | — | **N/A** | 675 |
| ② | V2-3 | 旧 gate 头 / Bearer 形态 | `old=0, bearer=671, unique=1` | old==0 且全部 Bearer 三段 | **PASS** | 675 |
| ② | V2-8 | Bearer 令牌跨会话差异 | `own=1, peer=1, overlap=0` | 两会话令牌集合不相交 | **PASS** | 2 |
| ② | V2-4 | 首行头为 host 的比例 | `0.0` | >= 0.95（§3.2 基线 7/7） | **FAIL** | 675 |
| ② | V2-5a | UA-CH 三头最低齐备率 | `0.0` | >= 0.95 | **FAIL** | 675 |
| ② | V2-5b | UA-CH 版本/品牌逐请求自洽 | `不一致 0/0` | 0 条不一致（版本取 UA Chrome 主版本，品牌按 Edg/ 判定） | **UNDETERMINED** | 0 |
| ② | V2-5c | accept-encoding 协商 | `N/A` | — | **N/A** | 675 |
| ② | V2-5d | Connection 头（h2 协议差异） | `N/A` | — | **N/A** | 675 |
| ② | V2-6 | Cookie 形态（sid + session 证明） | `sid=674/674, session=670/670, bootstrap_exempt=1` | 壳带 sid、载体带 session（豁免 Auth bootstrap） | **PASS** | 674 |
| ② | V2-9 | 生产 h2 头形证据 | `本地 h1.1 台架不可判定` | 需生产 h2 链路解密抓包 | **DEFERRED** | 675 |
| ① | V1-1 | ClientHello 尺寸中位数 (B) | `552` | 每条 1790–2125 B（§3.2 基线区间） | **FAIL** | 9 |
| ① | V1-2 | ClientHello 扩展数 | `[11, 11, 11, 11, 11, 11, 11, 11]` | 每条 18–19（§3.2 基线） | **FAIL** | 9 |
| ① | V1-3 | 含 GREASE 的 ClientHello 数 | `0/9` | 全部含 | **FAIL** | 9 |
| ① | V1-4 | 含 PQ (0x11ec) 的 ClientHello 数 | `0/9` | 全部含 | **FAIL** | 9 |
| ① | V1-5 | 每连接最长静默中位数 (ms) | `977` | >= 10000（§2；基线 59317 / 60002 ms (N=3, §3.2)） | **FAIL** | 9 |
| ① | V1-5b | 静默量级贴近真实基线 | `0.016× (med=977 ms / baseline 59317 ms)` | >= 0.5（expert-review-round1 §2.4） | **FAIL** | 9 |
| ① | V1-6 | ClientHello ALPN 广告 | `9/9 为 [h2, http/1.1]` | 全部 == [h2, http/1.1]（生产前置 ALPN h2） | **PASS** | 9 |
| ③ | V3-1 | 上行记录长度熵 (bit) | `2.057` | §2 标记「阈值待重定、先补证据」 | **DEFERRED** | 685 |
| ③ | V3-2 | 上行前 3 长度值占比 | `0.898` | <= 0.60（§3.2 基线锚） | **PROFILE_N/A** | 685 |
| ③ | V3-3 | POST 请求体去重尺寸数 | `10` | >= 20（§2「显著下降」） | **PROFILE_N/A** | 670 |
| ③ | V3-4 | 下行大响应证据 | `1 条 / 合计 5147 B / 峰值 5147 B` | >= 6 条 >5 KB 且合计 >= 102400 B 且峰值 >= 8000 B | **DEFERRED** | 1367 |
| ③ | V3-5 | 每连接最大在途请求 | `1` | >= 2（无逐条锁步） | **FAIL** | 9 |
| ③ | V3-6 | 重连间隔抖动（窄带外比例） | `0.167` | >= 0.40（N>=5，无稳定周期） | **PROFILE_N/A** | 6 |

## 未闭环项（DEFERRED，存在即不宣布「正常」）

- **V2-9 生产 h2 头形证据**：本地 MITM 不广告 ALPN，只跑 h1.1；V1-6 仅证明客户端广告 h2。P0 拒收风险已由 tmp/mitm/h2-double-host-probe.cjs 线路级排除：OpenResty 对 :authority + 同值 host 返回 200、异值返回 400，而 browser_lead() 的 Host 与 hyper 的 :authority 同源于 URL authority，故不会 400。但 h2-0.4.19 源码（frame/headers.rs:729/747）证实显式 Host 会作为普通字段与 :authority 并列编码，真 Chrome h2 只发 :authority → 这是 R1-a 引入的新非浏览器指纹，仍未修复；且该探针用的是 Node 而非 reqwest，未捕获 Rust 客户端真实 HEADERS 帧。h1.1 头序/Connection 判据一律不外推到 HPACK
- **V3-1 上行记录长度熵 (bit)**：主判据暂由 V3-2 / V3-3 承担；§3.2 基线仅 N=10（2.646 bit）且场景不同量级，不得直接比较；待 P0′ 持续活跃浏览基线后重定 [profile-gate] V3-1 is active-only; capture_profile=idle; profile-inapplicable; status DEFERRED kept as-is (no green upgrade)
- **V3-4 下行大响应证据**：弱证据不得翻 PASS（expert-review-round1 §2.2）：§2 的 ≥100 KiB 下载场景与 §3.2 基线的连续 16401 B 满记录（1299 条 >8000 B）均未复现；需 P0-1 节点在线 + 大下载负载重采 [profile-gate] V3-4 is active-only; capture_profile=idle; profile-inapplicable; status DEFERRED kept as-is (no green upgrade)

## 剖面不适用项（PROFILE_N/A，既非 PASS 也非 FAIL）

本窗口未判定这些剖面专属指标；**该状态硬阻止所属视角判「正常」**，须在匹配剖面另取窗口取证。不代表达标，也不代表产品回归。

- **V3-2 上行前 3 长度值占比**：[profile-gate] V3-2 is active-only; capture_profile=idle; profile-inapplicable; original computed status FAIL (value `0.898`, threshold/N unchanged) is NOT an in-profile conclusion; marked PROFILE_N/A and retained verbatim for recomputation; re-capture in the matching profile is still required. No threshold/assertion/timeout relaxed; profile-free real FAILs (V1-1..V1-4 / V3-5) are untouched
- **V3-3 POST 请求体去重尺寸数**：C2 主样本为 10；记账口径（复核 §7.4）：本项归 ③，但数据源是 http.log 解密 POST content-length，属 ② 可见量。R3-a 的 padding 在 sealed envelope 的 AEAD 密文内（engine.rs:4002 → submission.rs:1491 → envelope.rs:117-143 → http.rs:1637-1638），② 读不到 payload_len / padding_len、不能剥离填充，故 ①/②/③ 同时见到被随机化的长度；撤销「② 零长度隐藏 / R3-c 协议改造」误判。active 剖面同时采 padded / record_unfunded 与 available_in_window() 以区分「采样分布不佳 / ExtraBudget 预算拒绝 / 样本数不足」；固定 Uniform 512，不得切 padding_shape=web（512 上限下对小记录恒返 0） [profile-gate] V3-3 is active-only; capture_profile=idle; profile-inapplicable; original computed status FAIL (value `10`, threshold/N unchanged) is NOT an in-profile conclusion; marked PROFILE_N/A and retained verbatim for recomputation; re-capture in the matching profile is still required. No threshold/assertion/timeout relaxed; profile-free real FAILs (V1-1..V1-4 / V3-5) are untouched
- **V3-6 重连间隔抖动（窄带外比例）**：gaps=[49568, 49996, 48331, 48820, 48715, 15146]；相对中位数 ±20% 带只识别单一周期 [profile-gate] V3-6 is reconnect-only; capture_profile=idle; profile-inapplicable; original computed status FAIL (value `0.167`, threshold/N unchanged) is NOT an in-profile conclusion; marked PROFILE_N/A and retained verbatim for recomputation; re-capture in the matching profile is still required. No threshold/assertion/timeout relaxed; profile-free real FAILs (V1-1..V1-4 / V3-5) are untouched

## 已裁决不适用项（N/A，均计入 ② 风险台账）

- **V2-7 域名产品名（R5 部署侧）**：实测差异：域名类头命中 678 次，产品名仍出现在 Host/证书/SNI；真实站点基线不含产品名。§4 R5 属 DNS/证书部署决策，本轮已裁决不在代码验收内修；计入 ② 风险台账，须与生产域名一起决策
- **V2-5c accept-encoding 协商**：实测差异：齐备率 0.00，真实 h1.1 基线 7/7；§9「h2/gzip 不重新立项」+ R1-b「不接受假声明」：当前 reqwest 无 gzip/br/zstd 解压 feature，声明却不能解码会破坏 carrier decode，故已裁决不补、不作验收项；计入 ② 风险台账
- **V2-5d Connection 头（h2 协议差异）**：实测差异：齐备率 0.00，本地 h1.1 真实基线 7/7 齐备；但生产前置 nginx 实测 ALPN h2，RFC 9113 §8.2.2 禁 connection-specific 头，hyper h2 会剥离并打 warn，故已裁决按生产协议不发该头、不作验收项；计入 ② 风险台账（本地 h1.1 头形判据不外推到 HPACK，见 V2-9）

## 备注

- **V2-8**：gate key 共享声明：same deployment wsnet.thas.cc:8443, production server.toml uses single gate key_file=/etc/wsnet/gate.key, both sessions share that one gate key; tokens differ by fresh nonce/sid
- **V2-4**：top=[('cookie', 671), ('user-agent', 4)]
- **V2-5a**：{"sec-ch-ua": 0.0, "sec-ch-ua-mobile": 0.0, "sec-ch-ua-platform": 0.0}
- **V2-5b**：无带 sec-ch-ua 的请求 → N=0 → 证据不足
- **V1-1**：sizes=[253, 253, 552, 552, 253, 552, 552, 253]
- **V1-5**：idles=[20031, 1006, 979, 979, 977, 967]；阈值按 §2 取下限，基线锚用于量级对照，不放宽
- **V1-5b**：V1-5 只卡 10 s 硬线；本项堵「硬线过但量级差 6 倍」的假绿通道，两项都过才算 ① 的静默维度闭环
- **V1-6**：仅证明客户端广告 h2，不等于生产 h2 头形已验（见 V2-9）；不得把本地 h1.1 门全绿当作生产证据

## 产物元数据（逐字复算用）

- 判定器 sha256：`d2a9ac5b0d4410ee5d9696ad1e1bc4f276c4772311257486cb8568c635206fed`
- 生成命令：`python.exe verdict.py tmp/mitm/out-c2-20261104 --role subject --capture-profile idle --peer tmp/mitm/out-c2-20261104-s2 --peer-note same deployment wsnet.thas.cc:8443, production server.toml uses single gate key_file=/etc/wsnet/gate.key, both sessions share that one gate key; tokens differ by fresh nonce/sid --json tmp/wreq-sni-20261121/v28-probe.json --md tmp/wreq-sni-20261121/v28-probe.md`
- 输入规模：wire.log 399759 B / 4151 行; http.log 831198 B / 2694 行; clienthello.jsonl 6944 B / 9 行
- role=`subject` peer=`C:\Users\Administrator\Desktop\workspace\my-websocket-net\tmp\mitm\out-c2-20261104-s2` peer_note=`same deployment wsnet.thas.cc:8443, production server.toml uses single gate key_file=/etc/wsnet/gate.key, both sessions share that one gate key; tokens differ by fresh nonce/sid` capture_profile=`idle`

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

剖面门控明细（capture_profile=idle）：带 [profile-gate] 标记的项均为 profile-bound 且剖面不匹配；value/threshold/n 不变，status 按上述规则处理。
