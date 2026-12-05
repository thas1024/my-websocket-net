# 三视角验收判定：export

判定器版本：`r3-calibrated-20261107-rev2`（判据出处 `docs/CAMO-REMEDIATION-PLAN.md` §2 / §3.2）

**总体判定：未达标**

| 视角 | 结论 |
|---|---|
| ① | 未达标 |
| ② | 正常 |
| ③ | 证据不足 |

| 视角 | ID | 指标 | 实测 | 阈值 | 判定 | N |
|---|---|---|---|---|---|---|
| ② | V2-1 | 越界头名数 | `0` | == 0 | **PASS** | 20 |
| ② | V2-2 | 头名/头值产品名痕迹 | `0` | == 0（域名类头除外） | **PASS** | 20 |
| ② | V2-7 | 域名产品名（R5 部署侧） | `N/A` | — | **N/A** | 20 |
| ② | V2-3 | 旧 gate 头 / Bearer 形态 | `old=0, bearer=16, unique=1` | old==0 且全部 Bearer 三段 | **PASS** | 20 |
| ② | V2-8 | Bearer 令牌跨会话差异 | `own=1, peer=1, overlap=0` | 两会话令牌集合不相交 | **PASS** | 2 |
| ② | V2-4 | 首行头为 host 的比例 | `1.0` | >= 0.95（§3.2 基线 7/7） | **PASS** | 20 |
| ② | V2-5a | UA-CH 三头最低齐备率 | `1.0` | >= 0.95 | **PASS** | 20 |
| ② | V2-5b | UA-CH 版本/品牌逐请求自洽 | `不一致 0/20` | 0 条不一致（版本取 UA Chrome 主版本，品牌按 Edg/ 判定） | **PASS** | 20 |
| ② | V2-5c | accept-encoding 协商 | `N/A` | — | **N/A** | 20 |
| ② | V2-5d | Connection 头（h2 协议差异） | `N/A` | — | **N/A** | 20 |
| ② | V2-6 | Cookie 形态（sid + session 证明） | `sid=19/19, session=15/15, bootstrap_exempt=1` | 壳带 sid、载体带 session（豁免 Auth bootstrap） | **PASS** | 19 |
| ② | V2-9 | 生产 h2 头形证据 | `h2=14, authority=14, host=0, connection=0` | 最终二进制 ALPN=h2；全部 HEADERS 伪头顺序与 Edge 一致、仅 :authority、无普通 host、无 connection | **PASS** | 14 |
| ① | V1-1 | ClientHello 尺寸中位数 (B) | `1806` | 每条 1718–2125 B（§3.2 基线区间） | **FAIL** | 3 |
| ① | V1-2 | ClientHello 扩展数 | `[18, 18, 19]` | 每条 18–19（§3.2 基线） | **PASS** | 3 |
| ① | V1-3 | 含 GREASE 的 ClientHello 数 | `3/3` | 全部含 | **PASS** | 3 |
| ① | V1-4 | 含 PQ (0x11ec) 的 ClientHello 数 | `3/3` | 全部含 | **PASS** | 3 |
| ① | V1-5 | 每连接最长静默中位数 (ms) | `30001` | >= 10000（§2；基线 59317 / 60002 ms (N=3, §3.2)） | **PASS** | 3 |
| ① | V1-5b | 静默量级贴近真实基线 | `0.506× (med=30001 ms / baseline 59317 ms)` | >= 0.5（expert-review-round1 §2.4） | **PASS** | 3 |
| ① | V1-6 | ClientHello ALPN 广告 | `3/3 为 [h2, http/1.1]` | 全部 == [h2, http/1.1]（生产前置 ALPN h2） | **PASS** | 3 |
| ③ | V3-1 | 上行记录长度熵 (bit) | `4.387` | §2 标记「阈值待重定、先补证据」 | **DEFERRED** | 24 |
| ③ | V3-2 | 上行前 3 长度值占比 | `0.208` | <= 0.60（§3.2 基线锚） | **DEFERRED** | 24 |
| ③ | V3-3 | POST 请求体去重尺寸数 | `15` | >= 20（§2「显著下降」） | **UNDETERMINED** | 15 |
| ③ | V3-4 | 下行大响应证据 | `0` | >= 6 条 >5 KB 且合计 >= 102400 B 且峰值 >= 8000 B | **DEFERRED** | 50 |
| ③ | V3-5 | 每连接最大在途请求 | `3` | >= 2（无逐条锁步） | **PASS** | 8 |
| ③ | V3-6 | 重连间隔抖动（窄带外比例） | `0.0` | 需 ≥5 次会话级重连 / 抓包窗口 ≥250 s | **DEFERRED** | 0 |

## 未闭环项（DEFERRED，存在即不宣布「正常」）

- **V3-1 上行记录长度熵 (bit)**：主判据暂由 V3-2 / V3-3 承担；§3.2 基线仅 N=10（2.646 bit）且场景不同量级，不得直接比较；待 P0′ 持续活跃浏览基线后重定 [profile-gate] V3-1 is active-only; capture_profile=idle; profile-inapplicable; status DEFERRED kept as-is (no green upgrade)
- **V3-2 上行前 3 长度值占比**：[profile-gate] V3-2 is active-only; capture_profile=idle; profile-inapplicable; PASS downgraded to DEFERRED (original value/threshold unchanged, rev1 behaviour)
- **V3-4 下行大响应证据**：本次下行最大记录 859 B，无大下载场景；§3.1 已定性为负载/部署缺失，不是客户端代码缺陷 [profile-gate] V3-4 is active-only; capture_profile=idle; profile-inapplicable; status DEFERRED kept as-is (no green upgrade)
- **V3-6 重连间隔抖动（窄带外比例）**：gaps=[]；P0-3 的 90 s 窗口按 48–50 s 周期只能给 1–2 个 gap，§6 断言 13 与窗口物理上不自洽，须单独长窗口取证。分类说明（复核 §3a）：DEFERRED 与「N=0 一律 UNDETERMINED」不冲突——0 样本守卫针对「本窗口内应产生样本却为空」的指标，本项是「计划明确要求另开 ≥250 s 窗口才能产生样本」的取证前提，按 deferred() 语义记 DEFERRED [profile-gate] V3-6 is reconnect-only; capture_profile=idle; profile-inapplicable; status DEFERRED kept as-is (no green upgrade)

## 已裁决不适用项（N/A，均计入 ② 风险台账）

- **V2-7 域名产品名（R5 部署侧）**：实测差异：域名类头命中 0 次，产品名仍出现在 Host/证书/SNI；真实站点基线不含产品名。§4 R5 属 DNS/证书部署决策，本轮已裁决不在代码验收内修；计入 ② 风险台账，须与生产域名一起决策
- **V2-5c accept-encoding 协商**：实测差异：齐备率 0.00，真实 h1.1 基线 7/7；§9「h2/gzip 不重新立项」+ R1-b「不接受假声明」：当前 reqwest 无 gzip/br/zstd 解压 feature，声明却不能解码会破坏 carrier decode，故已裁决不补、不作验收项；计入 ② 风险台账
- **V2-5d Connection 头（h2 协议差异）**：实测差异：齐备率 0.00，本地 h1.1 真实基线 7/7 齐备；但生产前置 nginx 实测 ALPN h2，RFC 9113 §8.2.2 禁 connection-specific 头，hyper h2 会剥离并打 warn，故已裁决按生产协议不发该头、不作验收项；计入 ② 风险台账（本地 h1.1 头形判据不外推到 HPACK，见 V2-9）

## 备注

- **V2-8**：gate key 共享声明：same deployment wsnet.thas.cc:8443, single gate key_file=/etc/wsnet/gate.key shared; peer historical pre-wreq C2
- **V2-4**：top=[('host', 20)]
- **V2-5a**：{"sec-ch-ua": 1.0, "sec-ch-ua-mobile": 1.0, "sec-ch-ua-platform": 1.0}
- **V2-5b**：逐请求检查 20 条带 sec-ch-ua 的请求，不一致 0 条；实测样例=[]
- **V2-9**：R5 取证源修正：生产前置 OpenSSL 3.5.7 无 ssl_keylog、无 tshark，TLS1.3 私钥不可解，故未取得生产前置侧解密；改用最终 wsnet 二进制连本地 h2 前置、生产域名语义，抓 ALPN=h2 后真实 Rust 客户端 HEADERS 帧。双头由客户端显式 Host 构造产生，不是前置转发造成；生产 OpenResty 对:authority + 同值 host 返 200，故这是非浏览器指纹而非功能 400。证据=C:\Users\Administrator\Desktop\workspace\my-websocket-net\tmp\v29-fix-20261121\h2-front\h2-headers.json; exe_sha=0a4fd50f95495809369e3f50b0eca0bb78c90820e57babc12f16b9a656db61c8; alpn=h2; server_name=wsnet.thas.cc。h1.1 头序/Connection 判据仍不外推到 HPACK
- **V1-1**：[sni-evidence] sizes=[1806, 1710, 2013]
- **V1-2**：[sni-evidence] 
- **V1-3**：[sni-evidence] 
- **V1-4**：[sni-evidence] 
- **V1-5**：idles=[56492, 30001, 7]；阈值按 §2 取下限，基线锚用于量级对照，不放宽
- **V1-5b**：V1-5 只卡 10 s 硬线；本项堵「硬线过但量级差 6 倍」的假绿通道，两项都过才算 ① 的静默维度闭环
- **V1-6**：[sni-evidence] 仅证明客户端广告 h2，不等于生产 h2 头形已验（见 V2-9）；不得把本地 h1.1 门全绿当作生产证据
- **V3-3**：POST 样本仅 15 条，去重数上界即 N，阈值物理不可达；须在 active 剖面补足负载后重采，不判 FAIL 也不判 PASS。记账口径（复核 §7.4）：本项归 ③，但数据源是 http.log 解密 POST content-length，属 ② 可见量。R3-a 的 padding 在 sealed envelope 的 AEAD 密文内（engine.rs:4002 → submission.rs:1491 → envelope.rs:117-143 → http.rs:1637-1638），② 读不到 payload_len / padding_len、不能剥离填充，故 ①/②/③ 同时见到被随机化的长度；撤销「② 零长度隐藏 / R3-c 协议改造」误判。active 剖面同时采 padded / record_unfunded 与 available_in_window() 以区分「采样分布不佳 / ExtraBudget 预算拒绝 / 样本数不足」；固定 Uniform 512，不得切 padding_shape=web（512 上限下对小记录恒返 0） [profile-gate] V3-3 is active-only; capture_profile=idle; profile-inapplicable; status UNDETERMINED kept as-is (no green upgrade)
- **V3-5**：R4 证据源修正：本地 camo 是 h1.1 MITM、逐条锁步，物理上无法产生 >=2 在途，不能代表产品 h2 载体。改用隔离 h2 台架的 per-connection 头在途峰值；阈值 >=2 未改。证据=C:\Users\Administrator\Desktop\workspace\my-websocket-net\tmp\camo-completion-20261111\h2-inflight-native-final.json; script_sha=458ad8e21cda9c3a。此为 HTTP/2 头并发，不证明 body 完成或 TLS 等价。

## 产物元数据（逐字复算用）

- 判定器 sha256：`ee126a37de982348475485c1eeb9a401596196834807f0304db7a742e7c77397`
- 生成命令：`python.exe verdict-r6.py tmp/v29-fix-20261121/sni-main/export --role subject --capture-profile idle --h2-inflight tmp/camo-completion-20261111/h2-inflight-native-final.json --h2-headers tmp/v29-fix-20261121/h2-front/h2-headers.json --sni-evidence tmp/v29-fix-20261121/realdomain-final/export --peer tmp/mitm/out-c2-20261104-s2 --peer-note same deployment wsnet.thas.cc:8443, single gate key_file=/etc/wsnet/gate.key shared; peer historical pre-wreq C2 --json tmp/v29-fix-20261121/r6-final.json --md tmp/v29-fix-20261121/r6-final.md`
- 输入规模：wire.log 10554 B / 89 行; http.log 28605 B / 40 行; clienthello.jsonl 2766 B / 3 行
- role=`subject` peer=`C:\Users\Administrator\Desktop\workspace\my-websocket-net\tmp\mitm\out-c2-20261104-s2` peer_note=`same deployment wsnet.thas.cc:8443, single gate key_file=/etc/wsnet/gate.key shared; peer historical pre-wreq C2` capture_profile=`idle` sni_evidence=`C:\Users\Administrator\Desktop\workspace\my-websocket-net\tmp\v29-fix-20261121\realdomain-final\export`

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
