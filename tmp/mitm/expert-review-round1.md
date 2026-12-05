# 第 1 轮流量伪装独立安全复核报告

| 项 | 内容 |
|---|---|
| 复核身份 | 独立只读复核员，未参与前序实现 |
| 复核对象 | `wsnet` 流量伪装 R1 批次（R1-a/b/c 代码改动 + 判定器校准 + 端到门实跑） |
| 判定器版本 | `r1-calibrated-20261105` |
| 主样本 | `tmp/mitm/out-loop-r1/`（`N=189` 条解密请求、`N=3` 条 ClientHello、`wire.log 589` 行） |
| 对照样本 | `tmp/mitm/out-c2-20261104/`（`N=675`）、`tmp/mitm/out-baseline-headful-20261105/`（`N=7` HTTP / `N=3` ClientHello） |
| 本轮总判定 | **未达标；循环继续，不宣布任何视角「流量行为验收正常」** |
| 报告性质 | 阶段性独立复核，非关闭结论（计划 §9:189） |

---

## 0. 复核范围与方法

- **只读复核**：本报告是唯一写入文件。未修改产品代码、配置、抓包日志、计划文档；未启动被测进程、未连生产主机、未改 hosts 或 `client.toml`。
- **证据清单**：`docs/CAMO-REMEDIATION-PLAN.md`（§2/§3.2/§4/§5/§6/§7/§8/§9）、`tmp/mitm/loop-round1.md`、`tmp/mitm/expert-review-round0.md`、`tmp/mitm/verdict.py`、`tmp/mitm/out-loop-r1/{verdict.json,verdict.md,http.log,wire.log,clienthello.jsonl}`、`tmp/mitm/out-c2-20261104/verdict-r1.json`、`tmp/mitm/out-baseline-headful-20261105/{verdict-r1.json,analysis-stats.txt,baseline-events.jsonl}`、以及 `http.rs`/`ws.rs`/`gate.rs`/`server.rs`/`admin.rs`/`Cargo.toml`/`web/e2e/test-camo-regression.cjs`/`web/portal/main.js`/`web/portal/session-link.js`/`web/e2e/test-gate-key-persist.cjs`/`crates/wsnet-hub/tests/{gate.rs,hub.rs}`。
- **数字口径**：所有验收数字只取磁盘上的日志与 JSON，逐项带样本数 `N`。`0` 命中一律写「在 `N` 上 `0` 命中」，不写「全部合规」；`N=0` 判 `UNDETERMINED`/`DEFERRED`（计划 §7:164）。
- **不外推**：计划 §8.6（:178）已声明「MITM ALPN 固定 h1.1、只有客户端→中间盒一条腿、结论只覆盖本次样本与观察者集合」，本复核据此限制所有结论的适用范围。

---

## 0.5 六问明确判断速答（逐条定锤，先给判断再给依据）

1. **判定器 R1 校准**：**消除了第 0 轮的 3 个误报**（V2-6 按 conn 豁免 Auth bootstrap、V2-5 拆 a/b/c 去掉 `accept-encoding`/`connection` 口径冲突、V3-4 口径回正），**V1-1/V1-2 收紧到 `1790–2125 B` / `18–19` 是「随基线证据收紧」，正确，不是放宽**。**但存在一处实质「为变绿放宽」**：V3-4 改回 `>5 KB` 本身是对 §2:36 正口径的纠正（第 0 轮的 `>8000 B` 取自 §3.1:96 对照表的观察量，不是硬线），**可 C2 凭 `1` 条 `5147 B`（`N=1367`）由 FAIL 变 PASS，判定器又用 note 写「不构成大流量段证据」免责——这是用布尔存在性判据换绿，应降 DEFERRED**。无新增误报；新增漏报面见 §2.5–§2.9。

2. **R1-a/R1-b 覆盖范围**：**否，未覆盖全部客户端出站 HTTP 请求**。`browser_lead()` 只落在 `http.rs` 的 5 种 HTTP/HTTPS carrier 形态（`:701/:805/:956/:2479/:2665`），`ws.rs:327-344` 的 WebSocket carrier 未调用。**明确判断：WS carrier 应算入 R1-a/R1-b 范围**——WS 升级请求本身就是 ② 中间盒可见的 HTTP 请求，§2:30 与断言 11/12 未把它排除；**但修法不是照搬 `browser_lead()`**（真实浏览器 WebSocket 握手不带 `sec-ch-ua`/`Connection: keep-alive`，照搬反而更假），须按真实 WS 握手头画像单独核对，并先确认生产是否启用 `ClientCarrier::Ws`。**显式 `Host` 未破坏 h1.1 的 SNI/虚拟主机语义**：值取自 URL authority，与 hyper 自动值一致（本轮 `127.0.0.1:36661` `N=189`、基线 `wsnet.thas.cc:8443` `N=7`），`redirect(Policy::none())`（`:272`）阻止 3xx 跨 origin 重放。**但 h2 下有例外（采纳 h2-risk 核查）**：显式 `Host` 不被 hyper 剥离，会作为普通 `host` 头与伪首部 `:authority` 并列发出，而真实 Chrome h2 只发 `:authority`——这是 R1-a 引入的、比 `Connection` 更值得关注的非浏览器特征；生产 Host/SNI/前置一致性仍需 `curl --resolve` 另证（§7:165）。

3. **h2 下 `Connection: keep-alive`**：**初稿的「前置拒收 / 线上强指纹」判断撤回；结论方向不变且更严重——生产已是 h2，R1 的 h1.1 头形判据不外推到生产，端到门从未走生产 h2 握手，② 的「正常」存在生产链路证据覆盖缺口，② 更不能宣布正常**。以下机制由 `h2-risk` 一手核查提供（openssl `s_client -alpn h2`、openresty 配置、hyper 源码路径，均属静态/源码级推断、非生产 h2 请求线观测），本复核未独立复现：
   - **生产 h2 是已确认事实，不是假设**：`wsnet.thas.cc:8443` 协商 `ALPN protocol: h2` / `TLSv1.3` / `CN=*.thas.cc`，openresty 配置 `http2 on` 并监听 8443；本轮 `clienthello.jsonl` `N=3` 广告 `alpn:["h2","http/1.1"]` 与之互证。本地 `http.log` `N=189` 全为 HTTP/1.1 只因 MITM 固定 h1.1（§8.6:178）。
   - **机制修正**：hyper 在 h2 客户端路径对每个请求调 `strip_connection_headers`（`hyper-1.11.1/src/proto/h2/client.rs:709` → `proto/h2/mod.rs:72-76`）删除 `Connection` 并打 `warn!`，请求根本不带该头进 h2 编码器 → **不会拒收、也不是线上指纹**（线上 h2 无 `Connection`，反而与 Chrome h2 一致）；接收端 malformed 判定（`h2-0.4.19/src/frame/headers.rs:924-934`）只在头真到线上才触发，此处不触发。
   - **真实代价**：(a) 每请求一条客户端 `warn` 日志；(b) **h1.1 头形判据不外推，而非「整套伪装全失效」**：h2 上伪首部 `:method/:scheme/:authority/:path` 必须最前、HPACK 保留普通头顺序（并非「头顺序概念不成立」），失效的只是断言 11「Host 首行」（h2 首项是伪首部，且 Chrome h2 根本不发普通 `host`）、断言 12 的 `connection` 腿、以及 `N=189` 的 h1.1 头序样本；而 `sec-ch-ua*` 三头与 12b major 校验是协议无关的普通头，在 h2 上仍成立、顺序仍是指纹。即 14 项全绿是 h1.1 台架产物，**不能据此外推 ② 在生产 h2 链路达标**。
   - **最小安全处置（修订，单选）**：**直接删掉 `headers.insert(CONNECTION, ...)`（`http.rs:591`）**——h2 上本就被剥离、线上字节零变化，只消掉 warn；保留 `Host` + `sec-ch-ua*`（`Host` 不可顺手删：断言 11 `:425-435` 用 `headers[0][0]==='host'`，删显式 Host 会让 hyper 把 Host 追加到末尾而转红，故「单独评估」而非一并移除）。**必须同步改断言 12**（`test-camo-regression.cjs:442/:447-451` 四头齐备含 `connection`，`h2-risk` 已独立核实），否则本地 h1.1 门由全绿转红。
   - **初稿两条建议撤回**：「按协商版本条件化注入」不可行（`browser_lead()` 在建连/ALPN 之前就写头进 `RequestBuilder`，reqwest 无按请求版本钩子、`client_with_gate()` 是 `Policy::none()` 无重试）；「去掉 reqwest `http2` / http1_only」会把 ALPN 从默认 `["h2","http/1.1"]` 改成 `["http/1.1"]`，偏离本轮 `N=3` 与真实 Chrome 的广告，造成 TLS/ALPN 指纹回退。
   - **仍需**：回归门加 ALPN/版本硬断言；显式 `Host` 的 h2 `host`+`:authority` 双头单独评估——**含一条未验证的连通性风险**：OpenResty/ngx_http_v2 是否拒收「普通 `host` 头 + `:authority`」尚未验证，若拒收会直接打断生产 h2 请求，比 `Connection` 更严重（§5.2 P0，须靠生产 h2 解密抓包或带 `host` 普通头的 h2 探针定论，不臆断）；补**生产 h2 链路解密抓包**作为 ② 的有效验收证据（§5.2）。

4. **② 能否据本轮证据宣布「正常」**：**不能**。依据 `out-loop-r1/verdict.md:10`，判定器 ② 标「正常」，但那是 `view_status()`（`verdict.py:378-384`）把 `N/A`/`DEFERRED` 全排除后的状态；`verdict.md:37` 自身标题写「DEFERRED，存在即不宣布『正常』」却仍给 ② 「正常」，说明该保证只在 overall 层生效、不是逐视角。叠加 §1 的 6 条实质缺口（R1-d 未做、N/A 掩盖真实差异、头顺序不同、**生产已是 h2 而端到门从未走生产 h2 握手、②「正常」缺生产链路证据**、WS 未覆盖、V2-8 证据弱），本复核**不宣布 ② 实质正常**。需强调：② 的 `8` 项适用项中 realm 产品名、熵、accept-encoding、域名产品名等多为协议无关判据，h2 上仍有效，问题在**证据覆盖缺口**而非「8 项全失效」。**①③ 的 8 项 FAIL 批次归属正确**（`4×R4 / 1×R2 / 2×R3-a / 1×R3-b`，§5.4）。**P0′ / P0-1 / P0-3 不是 FAIL 的修复批次，而是 3 项 DEFERRED 的取证前提**：`V3-1`→P0′ 持续活跃浏览基线、`V3-4`→≥100 KiB 下载 + P0-1 节点在线、`V3-6`→≥250 s 窗口 + ≥5 次重连（`verdict.md:33/35/39-41`）；若把任何 FAIL 归到 P0′/P0-1 属错归类。

5. **R1-d 短时票据**：**最小可行方案是方案 A**（303 只发短时 ticket、Hub 内 `Mutex<HashMap<nonce, Ticket{expires_at, consumed, key_digest}>>`、TTL `30–60 s`、single-use、过期/重放/畸形统一同形 404、`replaceState` 清 fragment、刷新靠 `localStorage`），**但它不真的更安全**——兑换后仍返回 raw key，raw key 照样进 `localStorage`/Basic `Authorization`/`session.start` cfg/WS query/nginx 日志；实质方案是 B（gate middleware 改收浏览器派生 credential）。**对「fragment 是一次性副本」语义的风险**：票据只减少 `Location`/浏览器历史/复制 fragment 的泄露，`applyBootstrap()`（`:60-86`）的 `replaceState` 清空与 `rememberConfig()`（`:111-133`）的合并语义必须保留，否则刷新丢 key 会直接进不去门户；`crates/wsnet-hub/tests/gate.rs:404` 的 `fragment == gate={KEY}` 断言必须同步改写。R1-d 属 §4:118/§5:135 明确的 R1 范围，本轮未做是**范围遗漏**。

6. **下一轮缺陷清单**：已按「本会话可修」（§5.1）与「需设计级改动 / 人工部署 / 单独立项」（§5.2 取证类、§5.3 立项类，含 R4 fork、R2 DESIGN §5.3、R3 合并批、R5/ECH、方案 B credential 体系）分组。**最高优先 3 项**：修正 `view_status()` 的 DEFERRED 视角假绿、把 C2 `V3-4` 降 DEFERRED、做 R1-d；**并新增一项 P0 取证：生产 h2 链路解密抓包**（h2-risk 已确认生产协商 h2，否则 ② 无法验收，§3.4/§5.2）。

---

## 1. 结论速览（三视角分开）

`out-loop-r1/verdict.json`：`counts = {"PASS":8,"FAIL":8,"DEFERRED":3,"N/A":2}`，总体「未达标」，样本 `N=189`。

### ① 被动旁路 —— 未达标
- `V1-1` `sizes=[231, 231, 530]`（`N=3`）、`V1-2` `[10,10,10]`（`N=3`）、`V1-3` GREASE `0/3`（`N=3`）、`V1-4` PQ `0/3`（`N=3`）、`V1-5` `1006 ms`（`N=3`）全部 FAIL。
- `clienthello.jsonl` `N=3` 三条全部 `extension_count=10`、`groups=["0x001d","0x0017","0x0018"]`、`key_share_groups=["0x001d"]`、`alpn:["h2","http/1.1"]`、`sni:null`，无 GREASE、无 `0x11ec`；三条 `ja3_md5` 各不相同。
- 与 §3.2 基线（`N=3`：`sizes=[1790,2125,2125]`、`ext=[18,19,19]`、GREASE `3/3`、PQ `3/3`、`max_idle 59317/60002 ms`）差距是画像级，不是阈值问题。R4 归属正确。

### ② 可解密中间盒 —— 判定器口径「正常」，本复核**不宣布实质正常**
判定器 `views["②"]="正常"`，`②` 的 `8` 项适用项全 PASS（`N=189`）。但专家复核认为本轮证据不足以宣布实质正常，理由如下（逐条见 §2/§3）：

1. **R1-d 未做**：计划 §4:118、§5:135 明确 R1 含 R1-d，`/enter` 303 仍把部署恒定 gate key 原文写进 `#gate=`（`server.rs:258-261`），端到门断言 15 仍 skip（`test-camo-regression.cjs:482`）。该项不在本轮样本内被抓到，故「正常」是样本盲区而非达标。
2. **N/A 掩盖真实差异**：`V2-5c` `accept-encoding` 本轮在 `N=189` 上 `0` 命中、真实基线 `7/7`（`N=7`）、C2 在 `N=675` 上 `0` 命中；`V2-7` 域名产品名在 C2 命中 `678` 次（`N=675`）、基线 `12` 次（`N=7`）、本轮 `0` 次（`N=189`）。两项标 N/A 后被 `view_status()` 完全排除，真实差异不计入 ② 判定。
3. **头顺序与真实基线不同**：基线 `connection` 紧跟 `host`（第 2 位，`analysis-stats.txt:88-92`，`N=7` 的 5 类路径样本）；本轮 `connection` 排在 4 个 UA-CH 头之后（第 5 位，`N=189` 全部一致）。计划 §2:29、§6:151 要求「导航/子资源两套顺序」，断言 11 只验 `Host` 首行。
4. **生产已是 h2，②「正常」缺生产链路证据（经 h2-risk 核查升级）**：`Cargo.toml` 启用 reqwest `http2`，`clienthello.jsonl` `N=3` 全部广告 `h2`；h2-risk 一手核查确认生产 openresty 协商 `ALPN protocol: h2`（配置 `http2 on`）。本地 MITM 固定 h1.1（§8.6:178）使端到门 14 项全绿，但门从未走生产 h2 握手：h2 下伪首部必须最前 + HPACK 保留普通头顺序，失效的是「Host 首行」（伪首部在前、Chrome h2 不发普通 `host`）、`Connection` 齐备腿（被 hyper 剥离）与 `N=189` 头序样本，而 `sec-ch-ua*` / 12b 等协议无关普通头在 h2 上仍成立、仍是指纹；`Host` 变成 `host`+`:authority` 双头（连通性影响未验证，见 §5.2 P0）。因此 **② 的「正常」是 h1.1 台架上的判定器状态，缺生产 h2 链路证据、不能宣布正常**——这是证据覆盖缺口，不是「② 8 项适用项全失效」（其中 realm 产品名 / 熵 / accept-encoding / 域名产品名多为协议无关，h2 上仍有效），但比初稿「违规头风险」更实质（§3.4 已修订）。
5. **WS carrier 未覆盖**：`ws.rs:327-344` 的 `add_common_headers()` 未调用 `browser_lead()`，存在整条未加固的客户端出站路径；C2 主样本头齐备率 `0.00`（`N=675`）、`cookie` 首行 `671/675`（`N=675`）也提示样本间 carrier 形态不同。
6. **证据强度弱项**：`V2-8` 用不同 e2e 进程的 `out-loop-r0` 作 peer（`GATE='gate-'+randomUUID()`，`test-camo-regression.cjs:50`），`V2-5b` 是全局集合判据，产物 note 与状态矛盾（§2.6/§2.7/§2.8）。

> 因此 ② 的「正常」是**判定器状态**，不是本复核的实质结论。按 §9:189，本报告不产出关闭结论。

### ③ 流级分类器 —— 未达标
- `V3-2` `0.85`（`N=193`）、`V3-3` `9`（`N=184`）、`V3-5` `1`（`N=3`）FAIL；`V3-1` `2.161 bit`（`N=193`）、`V3-4`（`N=381`，最大 `859 B`）、`V3-6`（`N=0`，`gaps=[]`）DEFERRED。
- 8 项 ①③ FAIL 的批次归属核对见 §5.4，总体正确。

### 循环结论
本轮不得据此宣布「流量行为验收正常」。第 2 轮应先闭环 §5.1 的 P0 项（判定器口径、R1-d、h2/WS 缺口），再按计划 §5 推进 R2/R3/R4。

---

## 2. 判定器复核

### 2.1 第 0 轮三个误报是否消除

**V2-6（Cookie 形态）—— 已消除，口径纠正正确。**
- 校准后按 conn 豁免 Auth bootstrap 首条：`out-loop-r1` `sid=188/188, session=184/184, bootstrap_exempt=1`（`N=188`，PASS）；C2 `sid=674/674, session=670/670, bootstrap_exempt=1`（`N=674`，PASS）。
- 依据是 B9 两段式引导：绑定完成前没有 `bind_key`，不能构造 `BindProof`，首条载体请求只有 `sid=`、无 `session=` 是合法设计而非缺陷。第 0 轮把它计为违规属误报，本轮豁免是对的。

**V2-5 的 `accept-encoding`/`connection` 口径错误 —— 部分消除，但留下真实差异未记账。**
- 校准把 V2-5 拆成 a/b/c：`V2-5a` 齐备率 `1.0`（`N=189`）、`V2-5b` 版本一致（`N=189`）、`V2-5c` `accept-encoding` 标 N/A。第 0 轮「`accept-encoding` 缺失 = 违规」的误报被移除，方向正确。
- 但 N/A 不等于「无差异」：真实基线 `accept-encoding` `7/7`（`N=7`，值 `gzip, deflate, br, zstd`，`analysis-stats.txt:77,98-99`），本轮在 `N=189` 上 `0` 命中，C2 在 `N=675` 上 `0` 命中，`V2-5c` note 自记「实测齐备率 0.00」。这是可解密中间盒能直接读出的差异，裁决依据是 §9:184「h2/gzip 不重新立项」+ reqwest 无 `gzip`/`brotli`/`deflate`/`zstd` 解压 feature（声明却不能解码会破坏 carrier decode），裁决本身合理，但 N/A 必须明示「已裁决不修、差异入台账」，不能只写「不适用」。
- `connection` 侧：本轮 `connection=keep-alive` 在 `N=189` 上 `189/189` 命中，但位置与真实基线不同（§3.5），判定器没有头顺序判据，属漏报面而非误报。

**V3-4 —— 见 §2.2 单列。**

### 2.2 V3-4 阈值：纠正口径，还是为变绿放宽？

**双向定性：口径纠正成立，但据此给出的 C2 PASS 证据强度不足，不能既变绿又用 note 免责。**

口径纠正成立的依据：
- 计划 §2:36 硬验收线原文是「`0 个 >5 KB` → 有大流量段证据（基线锚：连续 `16401 B` 满记录）」；§3.2 后 :103 明确「R3-b 的『出现 `>5 KB` 响应』判据现在有同口径对照」。
- 第 0 轮判定器用的 `>8000 B` 来自 §3.1 对照表（:96「`S>C >8000 B` 记录 `0` / `1299`」）的**观察量**，不是 §2 硬线；`verdict.py:17` 头部注释也写「V3-4 阈值收回计划口径 `>5 KB`」。
- 因此把 `>8000 B` 改回 `>5 KB` 是回到计划正口径，不是凭空下调。

但客观后果与实质不符：
- C2 `verdict-r1.json`：`V3-4` 由第 0 轮 FAIL 变 **PASS**（`value="1 条 / 最大 5147 B"`，`N=1367`，threshold `>= 1`）。即由「`0` 条」变「`1` 条 `5147 B`」就满足了布尔存在性判据。
- 基线 `N=1317` 下行记录里有 `1299` 条 `16401 B`（`analysis-stats.txt:41-42`，`>8000 B` 记录 `1299`），是连续满记录构成的「大流量段」；C2 只有 `1` 条 `5147 B`，量级与连续性都远不达标。
- C2 的 note 自己也写「不构成『大流量段证据』，该项仍需 ≥100 KiB 下载场景单独取证」；基线 `V3-4`（`N=1317`）用的是同一句 note——说明 note 是模板。状态却是 PASS，会计入 `counts.PASS`、减少 ③ 的 FAIL 数，制造「有适用项达标」的观感。
- `out-loop-r1` 的 `V3-4`（`N=381`，下行最大 `859 B`）标 DEFERRED 是正确处置，说明判定器对「无大下载负载」已有自洽口径；C2 有 `1` 条越线记录就翻 PASS，正是这 `1` 条把「口径纠正」用成了「变绿」。

**处置建议**：C2 的 `V3-4` 应降为 DEFERRED 或「弱证据 PASS」并强制绑定「≥100 KiB 下载 + P0-1 节点在线」的取证条件（§2:36、§3.1:46）；或把判据从布尔 `>=1` 改为「≥某条数 + 满记录量级」双门槛。口径纠正值得保留，但不能让 note 免责替代状态降级。**实况（`r2-scope` 核实）**：`BIG_DOWNLINK_MIN_RECORDS=100` / `BIG_DOWNLINK_MIN_PEAK_B=8_000` 已在 `verdict.py:63-64` 定义，但 `V3-4` 仍 `if big:` 即 PASS（`:327-335`）、双门槛**未接线**，头部 changelog 声称已实现与代码不符（§5.1 P0）。

### 2.3 V1-1 / V1-2 收紧是否正确 —— 正确

- 收紧到 `1790–2125 B` / `18–19` 扩展（`verdict.py:52-53`），依据 §3.2 基线 `N=3`（`sizes=[1790,2125,2125]`、`ext=[18,19,19]`），符合 §7:163/§9:185「阈值只随基线证据收紧、不为变绿放宽」。
- 本轮 `N=3` `sizes=[231,231,530]`、`ext=[10,10,10]` 仍 FAIL；C2 `N=9` `sizes=[253,253,552,552,253,552,552,253]`、`ext` 全 `11` 仍 FAIL。收紧没有制造假绿。

### 2.4 V1-5 只补 note 的漏报面 —— 仍在

- 阈值仍为 `>= 10000 ms`（`verdict.py:59`），只补了 `BASELINE_IDLE_MS = "59317 / 60002 ms (N=3, §3.2)"` 作量级锚（`verdict.py:60`、`:303` note「不放宽」）。
- 本轮 `1006 ms`（`N=3`，`idles=[1008,1006,6]`）、C2 `977 ms`（`N=9`，`idles=[20031,1006,979,979,977,967]`）都 FAIL，当前无误判。
- 但漏报面清晰：将来 `max_idle = 10.1 s` 即 PASS，而距基线 `59–60 s` 差约 6 倍，仍显著不像真实浏览器。补锚只做对照、不改判据是保守做法，建议补第二档「基线贴近度」（如 `>= 30 s` 或分布对照），否则该视角存在「硬线过、量级仍异常」的假绿通道。**实况（`r2-scope` 核实）**：`BASELINE_IDLE_MEDIAN_MS=59_317` / `IDLE_BASELINE_RATIO_MIN=0.50` 已在 `verdict.py:61-62` 定义，但 `V1-5` 仍单档 `med_idle >= IDLE_MIN_MS`（`:299-303`）、第二档**未接线**（§5.1 P0）。

### 2.5 DEFERRED 是否足以防假绿 / N/A 是否掩盖差异

**DEFERRED：总体层有效，视角层有假绿口径。**
- 总体有效：`verdict.py:461-463` 在 `overall == "正常"` 且有 pending 时改「有条件达标」；:426-427 写明「总体『正常』要求三视角全部适用项 PASS，且 DEFERRED 项清零」。本轮 `3` 项 DEFERRED（`V3-1`/`V3-4`/`V3-6`）都计入 `counts`，`overall` 未假绿。
- 视角层隐患：`view_status()`（:378-384）把 `N/A` 与 `DEFERRED` 一起从适用项里排除（:379），若无 FAIL/UNDETERMINED 就直接返回「正常」（:384）。若某视角只有 PASS + DEFERRED，该视角会显示「正常」，而 `overall` 只在三视角**全**「正常」时才因 pending 改「有条件达标」。本轮 ①③ 有 FAIL、② 无 DEFERRED，故未触发；但口径本身存在。建议 `view_status()` 对含 DEFERRED 的视角返回「未闭环/证据不足」。

**N/A：掩盖了真实差异。**
- 本轮 `2` 项 N/A（`V2-7`、`V2-5c`），C2 与基线也各有 N/A。`V2-7` 在 C2 命中 `678` 次（`N=675`）、基线 `12` 次（`N=7`）、本轮 `0` 次（`N=189`）；`V2-5c` 基线齐备率 `1.00`（`N=7`）、本轮 `0.00`（`N=189`）、C2 `0.00`（`N=675`）。
- note 里虽记了数字，但状态 N/A 被 `view_status()` 完全排除，等于「已裁决不修」的真实差异不进 ② 判定。建议 N/A 的 note 强制写成「实测 X（`N=Y`）→ 已裁决不修 → 差异计入 ② 风险台账」，不得只写「不适用」。

**`V3-1` 标 DEFERRED 是正确的**：本轮 `2.161 bit`（`N=193`）、C2 `2.057 bit`（`N=685`）、基线 `2.646 bit`（`N=10`），§2:34 明确「阈值待 P0′ 重定、不放宽，先补证据」，§7:164 禁止不同量级样本直接比较，主判据暂由 `V3-2`/`V3-3` 承担，处置合规。

### 2.6 V2-8 用 `--peer out-loop-r0` 证据是否足够 —— 不足

- `test-camo-regression.cjs:50` 为 `const GATE = 'gate-' + randomUUID();`，每个 e2e 进程生成不同 gate key。`out-loop-r1` 与 `out-loop-r0` 是不同进程，Bearer 令牌由 `wsnet_crypto::gate_token` 按 transport/session 生成，两个不同密钥下令牌不相交几乎由「密钥不同」保证，不能证明「同一部署恒定 gate key 下跨会话令牌轮换」。
- 本轮 `value="own=1, peer=1, overlap=0"`（`N=2`），C2 同样 `own=1, peer=1, overlap=0`（`N=2`）。C2 若用的是同部署第二会话则说服力强得多，但产物未记录 peer 样本来源与是否共享 gate key。
- 结论：V2-8 的 PASS 证据不足，需同部署、同配置、gate key 固定、双会话的重抓，并在产物元数据里写明 peer 目录与共享密钥关系。

### 2.7 V2-5b 的 `ua_major & ch_major` 交集能否被 GREASE 品牌绕过

- **单一 GREASE 品牌值绕不过**：判据要求 UA 主版本与 `sec-ch-ua` 版本集合有交集。`"Not:A-Brand";v="8"` 提供 `8`，UA 主版本是 `156`，`8` 不在交集里；真正提供交集的是 `"Chromium";v="156"`（本轮）/`"Google Chrome";v="156"`。本轮 `ua=[156], ch=[8, 156]`（`N=189`）、基线 `ua=[156], ch=[8, 156]`（`N=7`）均 PASS；C2 `ua=[156], ch=[]` → UNDETERMINED（`N=0`）。
- **真实漏报面在别处**：它是**全局集合**判据、非逐请求、非按品牌验证。只要样本里存在一条带 `156` 的 `sec-ch-ua`，整项即 PASS；若某实现在部分请求上写成 `"Google Chrome";v="99"` 或干脆不带 UA-CH，只要其余请求还带 `156`，`V2-5b` 仍 PASS。且 `ch` 集合把所有品牌版本（含 `8`）都收进来，「交集」本质退化为「是否存在 `156`」。
- 建议改为逐请求校验：每条带 `sec-ch-ua` 的请求都必须含与 UA 主版本一致、且品牌与 UA 后缀自洽（`Edg/` ↔ `Microsoft Edge`，否则 `Google Chrome`）的项；缺 `sec-ch-ua` 的请求按 `N=0` 判 UNDETERMINED 而非整项 PASS。

### 2.8 产物可复现性 / 证据链缺陷（新增发现）

横向比对三份已提交产物的 `V2-5b`：
- `out-loop-r1/verdict.json`：PASS，`N=189`，`value="ua=[156], ch=[8, 156]"`，note 却是「缺 `sec-ch-ua` 时 `N=0` → 证据不足」；
- `out-c2-20261104/verdict-r1.json`：UNDETERMINED，`N=0`，同一句 note；
- `out-baseline-headful-20261105/verdict-r1.json`：PASS，`N=7`，同一句 note。

即 note 是跨状态复用的模板；对本轮 `N=189` 且 `189/189` 带 `sec-ch-ua` 的 PASS 样本说「证据不足」语义矛盾。数值/状态列可用，**note 列不可作为状态依据**，也提示已提交产物与当前 `verdict.py` 未必逐字一致（当前脚本头部注释 :16-20 描述的校准项与产物一致，但 `V2-5b` note 生成逻辑存疑）。建议每批次在产物元数据写入 `verdict.py` 版本哈希、生成命令、输入目录，并在收尾做一次 stdout 复算逐字比对。

### 2.9 新增误报 / 漏报小结

- **新增误报**：未发现（C2 `V3-4` 的 PASS 属「弱证据」而非误报，但需降级）。
- **新增漏报面**：`V3-4` 布尔存在性判据、`V1-5` 单档阈值、`V2-5b` 全局集合判据、`V2-8` peer 口径、`view_status()` 的 DEFERRED 视角假绿、N/A 掩盖真实差异、note 模板化、以及断言 11/12 未覆盖头顺序。

---

## 3. 代码复核

### 3.1 R1-a/R1-b 落地核对 —— 5 处全部落地

- `crates/wsnet-node/src/http.rs:527` `url_authority()`、`:557` `browser_lead()` 均存在；`:547` 注释明确「必须是 builder 上**第一个** `.headers()`」。
- 5 处调用逐一核实：`:701`（`page_load_prefix()`，直接 `.headers(browser_lead(&url, user_agent))`）、`:805-806`（`authenticate()`，`let lead = browser_lead(...)` 后 `.headers(lead)`）、`:956-960`（`health()`，`let lead` 后 `.headers(lead)`）、`:2479-2480`（`post_attempt()`）、`:2665-2666`（`spawn_sse_carrier()`）。后三处之后还有第二个 `.headers(headers)`（`:960`/`:2480`/`:2666`），`browser_lead` 确实都是第一个，符合设计意图（reqwest `Client::default_headers()` 会追加在显式头之后）。
- `client_with_gate()`（`:272`）未改：仍用 `default_headers()` 插 `AUTHORIZATION`，并保留 `redirect(Policy::none())`。
- 实测：`out-loop-r1/http.log` 在 `N=189` 条请求上，`host` 首行 `189/189`、`sec-ch-ua`/`sec-ch-ua-mobile`/`sec-ch-ua-platform`/`connection` 各 `189/189`（对应 `V2-4=1.0`、`V2-5a=1.0`，`N=189`）；`accept-encoding` 在 `N=189` 上 `0` 命中。
- 潜在副作用（边界提示）：后续 `.headers(headers)` 若含同名头会追加重复值；本样本 `N=189` 未见重复，但代码结构上无去重保证。

### 3.2 「是否覆盖全部客户端 HTTP 出站请求」—— WebSocket carrier 存在缺口

- `crates/wsnet-node/src/ws.rs:327-344` `add_common_headers()` 只插入 `USER_AGENT`、`SEC_WEBSOCKET_PROTOCOL`、可选 `AUTHORIZATION`；`:41`/`:48` 用 `IntoClientRequest` + `connect_async_tls_with_config` 构造升级请求，`:432` 起 `HubTransport for WsTransport` 用 `bootstrap_request()`/`bound_request()` 发起握手。
- 结论：**WebSocket carrier 是独立出站路径，完全未调用 `browser_lead()`**，没有显式 `Host`、`sec-ch-ua*`、`Connection`。因此「覆盖全部客户端 HTTP 出站」不成立，只覆盖 HTTP/HTTPS carrier 的 5 种请求形态。
- **范围判断（明确）**：**WS carrier 应算入 R1-a/R1-b 范围**。WS 升级请求本身就是 ② 可解密中间盒可见的 HTTP 请求，§2:30 的 UA-CH/Connection 齐备目标与端到门断言 11/12 均未把它排除，故本轮 R1-a/b 落地不完整。**但修法不是照搬 `browser_lead()`**：真实浏览器由 WebSocket API 发起的握手不带 `sec-ch-ua`/`Connection: keep-alive`，照搬会制造新的不自然特征；应先确认生产是否启用 `ClientCarrier::Ws`，再按真实 WS 握手头画像单独核对，并把 WS 升级请求纳入端到门解密样本。
- 佐证：C2 主样本 `V2-5a` 齐备率 `0.00`（`N=675`）、`V2-4` 首行 `top=[('cookie', 671), ('user-agent', 4)]`（`N=675`），与本轮 `N=189` 形态不同，说明样本间 carrier 不同；`:1601` 的单测对 `ClientCarrier::Auto/Post/Ws` 都会构造工厂，Ws 是启用路径之一。
- 需补证据：本轮端到门实际 carrier、生产 `client.toml` 的 carrier 配置、WS 升级请求的解密日志。若生产启用 Ws，② 视角存在整条未加固通道。

### 3.3 显式 Host / SNI / 虚拟主机 / 重定向

- `url_authority()`（`:527`）是简化解析：`split_once("://")` → 按 `/ ? #` 截断 → `rsplit_once('@')` 去 userinfo；不做 IDNA、百分号编码、默认端口归一、IPv6 括号处理。
- `Host` 值取自 URL authority，理论上与 hyper 自动值一致：本轮 `127.0.0.1:36661`（`N=189` 一致）、基线 `wsnet.thas.cc:8443`（`N=7` 一致，见 `analysis-stats.txt:96`）。
- **h2 例外（采纳 h2-risk 核查，本复核未独立复现）**：显式 `Host` 在 h2 上不被 hyper 的 `strip_connection_headers` 删除，会作为普通 `host` 头与伪首部 `:authority` 并列发出（`h2-0.4.19/src/frame/headers.rs:599-600,713-750`），而真实 Chrome h2 只发 `:authority`。源码链（hyper-util legacy h2 分支保留绝对形式 URI `client.rs:290-322` → h2 `Pseudo::request` 由 URI authority 生成 `:authority` `frame/headers.rs:599-600` + 显式 `Host` 留在 HeaderMap，因 `set_host` `client.rs:298-310` 仅对 h1 生效 → h2 `Iter :713-750` 当普通头发出、无过滤 → Rust h2 接收端 `:951` 按普通字段接受、不置 malformed）表明 **hyper/h2 栈不会拒收**。但**生产前置是 OpenResty/ngx_http_v2，对「普通 `host` + `:authority`」是否拒收未验证**（静态/源码推断，非生产 h2 报文观测）——若拒收，R1-a 的显式 Host 会直接打断生产 h2 请求，比 `Connection` 更严重，须靠 §5.2 P0 抓包定论。故「是否破坏 SNI/虚拟主机语义」按协议分档：**h1.1 否**（与自动值一致、无害）；**h2 至少新增可分辨指纹，连通性影响未验证、不可断言「无害」**。
- `redirect(Policy::none())`（`:272`）未改，避免 3xx 自动跨 origin 重放时把 lead 头带到别的 Host，是正确的保护。
- 边界：生产经 nginx/openresty 前置（基线 `server: openresty`，`3/3` 响应，`analysis-stats.txt:62`），Host/SNI/虚拟主机一致性须用 `curl --resolve` 验证（§7:165）；本地 `127.0.0.1` 台架不覆盖。另 `clienthello.jsonl` 三条 `sni:null`（`N=3`），生产带 SNI 的画像不在本样本内。
- 发布件风险：`tmp/deploy-head/crates/wsnet-hub/src/gate.rs:88` 仍是 `GATE_REALM="wsnet"`，若实际部署用了该副本，R1-c 未落地。

### 3.4 `Connection: keep-alive` 在 HTTP/2 下的真实性（重点，经 h2-risk 一手核查修订）

> **修订说明**：本节初稿判断「h2 下 `Connection` 可能被前置拒收 / 成为线上强指纹」。经 `h2-risk` 提供的一手核查（生产 openssl / nginx 配置 / hyper 源码路径，均为静态与源码级推断、非生产 h2 请求线观测），该机制判断**撤回**；结论方向不变且更严重——**生产已是 h2，R1 的 h1.1 头形判据不外推，门从未走生产 h2 握手，② 的「正常」缺生产链路证据、不能宣布正常**。以下标注「采纳核查」的机制未由本复核独立复现，见 §6 证据边界。

- **生产 h2 已确认，不是假设**（采纳核查）：`openssl s_client -alpn h2 -connect wsnet.thas.cc:8443 -servername wsnet.thas.cc` → `ALPN protocol: h2` / `Protocol: TLSv1.3` / `CN=*.thas.cc`；openresty 配置 `listen 8443 ssl` + `http2 on`，`ss -tlnp` 显示监听 8443。本轮 `clienthello.jsonl` `N=3` 广告 `alpn:["h2","http/1.1"]`（且 `sni:null`、`extension_count=10`、无 GREASE / 无 `0x11ec`）与此互证。
- **本地台架为何全绿**：计划 §8.6（:178）明示「MITM ALPN 固定 h1.1」；`http.log` 起始行全为 `HTTP/1.1`（`N=189`）；基线 `tls.jsonl` 也记录 `alpn=http/1.1`（`N=3`）。因此端到门 `14` 项全绿**不能**证明 h2 链路有效。
- **机制修正（采纳核查）**：HTTP/2（RFC 7540 §8.1.2.2 / RFC 9113 §8.2.2）禁止 connection-specific 头，但 reqwest→hyper-util legacy（`client.rs:44,547`）→`hyper::client::conn::http2`（`http2.rs:583`）→`hyper-1.11.1/src/proto/h2/client.rs:709` 对每个 h2 请求调 `strip_connection_headers`，在 `proto/h2/mod.rs:72-76` 删除 `Connection` 并打 `warn!("Connection header illegal in HTTP/2: connection")`。请求**根本不带该头进 h2 编码器**，nginx 的 h2 解析器永远看不到 → **不会拒收、也不是线上指纹**（线上 h2 无 `Connection`，反而与 Chrome h2 一致）。接收端 malformed 判定（`h2-0.4.19/src/frame/headers.rs:924-934` 置 `malformed=true`）只在头真到线上才触发，此处不触发。
- **真实代价（比初稿风险更实质）**：
  1. 每个请求产生一条客户端 `warn` 日志，是可观测异常；
  2. **h1.1 头形判据不外推，而非「整套伪装全失效」**：h2 上伪首部 `:method/:scheme/:authority/:path` 必须最前，但 HPACK 保留普通头顺序（h2 `frame/headers.rs:713-750` 的 `Iter` 先伪首部再 `fields.into_iter()`，接收端 `:951` 按序 `try_append`），「头顺序概念不成立」的初稿表述过强。真正失效的是断言 11「Host 首行」（h2 `headers[0]` 是伪首部，且 Chrome h2 根本不发普通 `host`）、断言 12 的 `connection` 腿、以及 `N=189` 的 h1.1 头序样本；而 `sec-ch-ua*` 三头与 12b major 校验是协议无关的普通头，在 h2 上依然成立、顺序仍是指纹。故 **② 的「正常」是 h1.1 台架判定器状态，缺生产 h2 链路证据、不能宣布正常**——② 的 `8` 项适用项里 realm 产品名、熵、accept-encoding、域名产品名等多为协议无关、h2 上仍有效，是**证据覆盖缺口**而非全失效；
  3. 显式 `Host` 在 h2 上不被 hyper 剥离，会作为普通 `host` 头与 `:authority` 并列发出（源码链见 §3.3），而真实 Chrome h2 只发 `:authority`——这是 R1-a 引入的、比 `Connection` 更值得关注的非浏览器特征（见 §3.3）。**且 hyper/h2 栈虽接受该双头，生产前置 OpenResty/ngx_http_v2 是否拒收未验证**：若拒收会直接打断生产 h2 请求，比 `Connection` 更严重，须靠 §5.2 P0 抓包定论，本复核不臆断。
- **最小安全处置（修订，单选）**：**直接删掉 `headers.insert(CONNECTION, ...)`（`http.rs:591`）**——h2 上本就被剥离、线上字节零变化，只消掉 warn；保留 `Host` + `sec-ch-ua*`。**落地依赖（本复核提出，`h2-risk` 已独立核实）**：`web/e2e/test-camo-regression.cjs:442` 的 `hintNames` 含 `connection`、断言 12（`:447-451`）要求四头齐备率 ≥95%，删注入后本地 h1.1 门 `connection=0/N`、该断言由绿转红；断言 11（`:425-435`）用 `headers[0][0]==='host'` 且 ≥95%，同样依赖显式 `Host` 首行——故「删 `Connection`、保留 `Host`」是正确取舍，若顺手删 `Host` 会让 hyper 把 Host 追加到末尾而使断言 11 转红。必须同步把 `connection` 从齐备率判据移除或按协议口径标注，否则 14 项全绿无法保持。
- **初稿两条建议撤回（采纳核查）**：
  1. 「按协商版本条件化注入」**不可行**：`browser_lead()` 在建连/ALPN 之前就把头写进 `RequestBuilder`，reqwest 无按请求版本钩子，且 `client_with_gate()` 是 `Policy::none()`（`http.rs:283`）无重试；team-lead 的前提「reqwest cannot know negotiated ALPN before sending a request」成立。
  2. 「去掉 reqwest `http2` / http1_only」**不推荐**：会把 ALPN 从默认 `["h2","http/1.1"]`（`reqwest async_impl/client.rs:836-841`）改成 `["http/1.1"]`（`:826`），偏离本轮 `N=3` 与真实 Chrome 的 `h2,http/1.1` 广告，造成 TLS/ALPN 指纹回退——头自洽了，指纹却退了。
  3. 「pin 前置只协商 h1.1」同样不推荐：真实站点普遍 h2，伪装更差。
- **仍须做**：回归门加 ALPN/版本硬断言（双方一致，作为硬门）；显式 `Host` 的 h2 `host`+`:authority` 双头单独评估，含 OpenResty/ngx_http_v2 是否拒收的连通性验证；补生产 h2 链路解密抓包（§5.2，② 唯一有效验收证据）。
- 口径澄清：§9:184「h2/gzip 相关弱信号不重新立项」是**范围约束**，不等于「允许发违规头」，也不等于「本轮 h1.1 伪装可外推到 h2」；§8.6 明确度量局限不外推，两者不可混用（与 h2-risk 理解一致）。

### 3.5 UA-CH 与钉死 UA、真实基线是否自洽同族

- 钉死 UA 为 `... Chrome/156.0.0.0 Safari/537.36`（`transport_policy.rs`）；本轮 `sec-ch-ua = "Not:A-Brand";v="8", "Chromium";v="156", "Google Chrome";v="156"`、`sec-ch-ua-mobile=?0`、`sec-ch-ua-platform="Windows"`（`N=189` 齐备）。`browser_lead()` 用 `ua.contains("Edg/")` 选品牌，本轮 UA 无 `Edg/` 后缀 → 选 `"Google Chrome"`，逻辑自洽。
- 基线 UA 是 `... Chrome/156.0.0.0 Safari/537.36 Edg/156.0.0.0`（Edge 156，`N=7`，`analysis-stats.txt:95`），基线 `sec-ch-ua` 品牌为 `"Microsoft Edge";v="156"`（`N=7` 导航样本，:98-99）。
- **同族部分**：主版本 `156`、平台 `"Windows"`、`?0` 一致；品牌差异（Chrome vs Edge）不是矛盾，而是「伪装目标 = Chrome、验收基线 = Edge」的口径差，须按 §8.3（:175）持续记账。
- **仍可分辨的差异（带 N）**：
  - 头顺序：基线 `connection` 紧跟 `host`（第 2 位，`analysis-stats.txt:88-92`，`N=7` 的 5 类路径样本，且分「导航/子资源」两套）；本轮 `connection` 在 4 个 UA-CH 头之后（第 5 位，`N=189` 全部同一套顺序）。
  - `accept-encoding`：基线 `7/7`（`N=7`，值 `gzip, deflate, br, zstd`），本轮在 `N=189` 上 `0` 命中。
  - `upgrade-insecure-requests`：基线导航请求有（`2/7`，`N=7`），本轮仅 `GET /` 有，在 `N=189` 中 `188` 条缺失。
  - `accept-language`：基线 `zh-CN,zh;q=0.9,en;q=0.8,en-GB;q=0.7,en-US;q=0.6`（`N=7` 导航），本轮 `en-US,en;q=0.9`（`N=189`）。
  - UA 后缀（有/无 `Edg/`）与品牌（`Google Chrome` / `Microsoft Edge`）不同。
- **断言覆盖不足**：计划 §2:29 要求「`host` 首行、导航/子资源各自的既定顺序」，§6:151 要求断言 11「按导航/子资源两套顺序定断言」；本轮断言 11（`:432`）只验「Host 首行 ≥95%」，断言 12（`:448`）只验齐备率，12b（`:458`）只验 major。故「14 项启用断言全绿」不等于「② 与真实基线同形」。
- **适用范围限制（经 h2-risk 核查补强）**：以上「首行头」（断言 11）、`connection` 齐备率、`N=189` 头序样本全部基于 h1.1 明文头模型，生产已确认走 h2（§3.4）后不外推：伪首部必须最前、Chrome h2 不发普通 `host`、`Connection` 被 hyper 剥离、`Host` 变 `host`+`:authority` 双头。但 HPACK 保留普通头顺序，`sec-ch-ua*` 三头 / 12b major / `accept-encoding`（V2-5c）/ 域名与 realm 产品名（V2-7 / §3.6）等协议无关普通头及其顺序在 h2 上**仍成立、仍是可分辨指纹**。因此 §3.5 中「h1.1 头形」类差异**只对本地台架成立**，协议无关类差异仍适用；② 的同形判定须另取生产 h2 解密抓包（§5.2）。

### 3.6 R1-c（realm）副作用 —— 未发现破坏性影响，但有残留

- `gate.rs:99` `GATE_REALM="restricted"` 已落地，`challenge()`（`:288`）用它；`server.rs:236-253` 的 401 用 `gate.challenge()`，realm 是常量（`:240-242` 注释说明不是 `hub_id`），不参与 `admits()`。`:96` 注释仍写历史 `realm="wsnet"` 的说明文字（非值），属过时注释。
- `/enter` 401→303 Basic 流程：`crates/wsnet-hub/tests/gate.rs:372-405`，`:381` 只断言 `scheme.starts_with("Basic ")`，**未钉死 realm**；`:391` 断言 303；`:404` 断言 `fragment == format!("gate={KEY}")`。→ R1-c 不破坏该测试。`:351`/`:358`/`:363` 的 Basic presentation 断言、`:615` 的 `GET {path}?gate={KEY}` query-key 路径也与 realm 无关。
- `crates/wsnet-hub/tests/hub.rs:2462`/`:2508` 的 `!text.to_ascii_lowercase().contains("wsnet")` 针对 profile 响应体，与 realm 无关 → 不受影响。全仓未发现钉死 `realm="wsnet"` 的测试断言。
- 残留（不在本轮范围，需记账）：`admin.rs:53` `ADMIN_REALM="wsnet admin"`、`bins/wsnet/src/client_admin.rs` 的 `"wsnet client admin"` 仍是产品名 realm；若 admin 端口对可解密中间盒可见，② 仍有产品名痕迹。`tmp/deploy-head` 旧副本 `GATE_REALM="wsnet"` 未同步。
- 另：`browser_exit.rs` 有断言禁止浏览器扩展转发 `host`/`connection`/`content-length` 等 hop-by-hop 头，而本轮 `browser_lead()` 主动注入其中两个。二者属不同代码路径（扩展转发 vs node 客户端出站），不构成冲突，但设计口径不一致，建议澄清。

---

## 4. R1-d 方案：把 303 fragment 中的恒定 gate key 换成短时票据

### 4.1 现状与必须保持的语义

- 服务端：`server.rs:236-271` `gate_enter` → `admits()` → `target.push_str("#gate=")` + `percent_encode(key)`（`:258-261`）→ 303。写入的是**部署恒定 gate key 原文**（`:275` 注释说明 key 实践中是 hex）。
- 消费侧：`web/portal/main.js:60-86` `applyBootstrap()` 把 `#gate` 映射为 `cfg.gateKey`（`:74`），`history.replaceState` 清空 fragment（`:84`）；`rememberConfig()`（`:111-133`）写入 `localStorage` 的 `wsnet-conn`（`:43`/`:130`），保证刷新不丢；`gateHeaders()`（`:760-766`）用 raw key 构造 `Basic base64(':'+key)`；`session.start` 的 cfg 带 `gateKey`（`:789`）；`web/portal/session-link.js::gateUrl()` 把 gate key 放进 WebSocket query。
- 语义约束（§4:118）：fragment 是门户引导的**唯一凭据副本**，`rememberConfig` 是合并语义，换票据必须同时保证刷新不丢，否则改坏会直接进不去门户。
- **关键事实**：raw key 不只在 303 fragment，还进入 `localStorage`、Basic `Authorization`、`session.start` cfg、WS query，以及可能的前置 nginx 访问日志。

### 4.2 方案 A（最小可行，收益有限）

只把 303 里的 raw key 换成短时 ticket，兑换后仍返回 raw key。

- **需改文件**：`crates/wsnet-hub/src/gate.rs`（票据生成/校验）、`crates/wsnet-hub/src/server.rs::gate_enter`（`:258-261` 改写 ticket，新增兑换端点或复用 `/enter` query）、必要时 `crates/wsnet-hub/src/lib.rs`、`web/portal/main.js::applyBootstrap`（识别 ticket → 兑换 → 再 `rememberConfig`）、`crates/wsnet-hub/tests/gate.rs:404`（`fragment == gate={KEY}` 改为「fragment 不等于 raw key 且两次进入不同」）、`web/e2e/test-gate-key-persist.cjs`、`web/e2e/test-camo-regression.cjs` 断言 15（`:482` 打开）。
- **状态存储**：Hub 内 `Arc<Mutex<HashMap<nonce, Ticket { expires_at, consumed, key_digest }>>>`；或 HMAC 无状态 ticket（密钥由 gate key 派生）+ 已消费 nonce 重放集合。**不用 cookie**——fragment 本就不发给服务器，cookie 会引入新的可关联状态。票据只在 Hub 进程内，`localStorage` 只存兑换后的浏览器侧凭据。
- **过期/重放**：TTL `30–60 s`；single-use nonce；兑换时原子标记 `consumed`；过期、重放、畸形一律返回同形 404/401（避免 oracle）；页面 `replaceState` 清空 fragment；刷新靠 `localStorage` 而非 fragment（保持「一次性副本」语义）。
- **局限**：兑换若仍返回 raw key，则 raw key 依旧进 `localStorage`/`Authorization`/WS query/日志，方案 A 只减少 303 `Location`、浏览器历史、手工复制 fragment 的泄露面。

### 4.3 方案 B（实质更安全，复杂度高）

让 Hub 的 gate middleware 接受浏览器侧派生/短期 credential，`Basic`/WS query 都不再带 raw key；`localStorage` 只存短期 credential，由扩展/背景页续期。

- 需处理：credential 派生与校验、Hub restart / 多 worker 下的状态一致性、背景扩展续期、旧客户端同批次升级（§8.1:173）。
- 收益：raw key 不再出现在任何网络可见面与日志，长期相关性显著下降。
- 代价：改动跨 Hub / portal / 扩展，属协议级变更，须按 §8.1 同批次升级并配单独回滚路径。

### 4.4 是否真的更安全 —— 分案评价

- **方案 A：否**（收益有限，仅防历史/复制泄露，raw key 仍在网络面）。可作过渡，但不足以支撑「② 实质正常」。
- **方案 B：是**，前提是派生/兑换实现正确、无重放、无 oracle；且必须同步迁移所有消费点。
- **必须同步的回归测试**：`crates/wsnet-hub/tests/gate.rs`（401→303、`:404` fragment 断言、`:615` query-key 路径）、`web/e2e/test-gate-key-persist.cjs`（fragment 清空、`localStorage` 保留、刷新可用）、`web/e2e/test-camo-regression.cjs` 断言 15，并新增「两次 303 fragment 不同」「过期 ticket 拒收」「重放 ticket 拒收」三条。
- **范围定性**：R1-d 是 §4:118、§5:135 明确的 **R1 范围项**，本轮未做（断言 15 仍 skip，`:482`），属**本轮范围遗漏**，不是「正确归类到后续批次」。建议按方案 B 单独立项，方案 A 仅作可选过渡。

---

## 5. 下一轮缺陷清单

### 5.1 本轮可修（不需新证据，代码/判定器/测试内可闭环）

| 优先级 | 缺陷 | 确切落点 |
|---|---|---|
| P0 | `view_status()` DEFERRED 视角假绿 | `tmp/mitm/verdict.py:378-384` |
| P0 | `V2-5b` 改逐请求 + 品牌自洽校验，修 note 模板化 | `tmp/mitm/verdict.py`（`V2-5b` 段）；产物 `verdict.json:103` |
| P0 | C2 `V3-4` 弱证据 PASS 降级为 DEFERRED / 加量级门槛（`r2-scope` 核实：**常量 `BIG_DOWNLINK_MIN_RECORDS=100` / `BIG_DOWNLINK_MIN_PEAK_B=8_000` 已在 `:63-64` 定义，但 `V3-4` 仍 `if big:` 即 PASS（`:327-335`），判据未接线，仍需接线**；头部 changelog `:16-18` 声称已实现、与代码不符） | `tmp/mitm/verdict.py:63-64,327-335`、头部 `:16-18`、`out-c2-20261104/verdict-r1.json:231-239` |
| P0 | `V1-5` 补第二档基线贴近度判据（`r2-scope` 核实：**`BASELINE_IDLE_MEDIAN_MS=59_317` / `IDLE_BASELINE_RATIO_MIN=0.50` 已在 `:61-62` 定义，但 `V1-5` 仍单档 `med_idle >= IDLE_MIN_MS`（`:299-303`），第二档未接线**） | `tmp/mitm/verdict.py:61-62,299-303` |
| P0 | `V2-5c`/`V2-7` 的 N/A note 明示「实测 X（N=Y）→ 已裁决不修 → 入台账」 | `tmp/mitm/verdict.py`（`na()` :110 及各调用） |
| P0 | R1-d（方案 B，或至少方案 A） | `gate.rs`、`server.rs:258-261`、`main.js:60-86,111-133`、`session-link.js`、`tests/gate.rs:404`、`test-gate-key-persist.cjs`、`test-camo-regression.cjs:482` |
| P1 | 删 `http.rs:591` 的 `Connection` 注入（h2 上本被剥离，只消 warn），**并同步改断言 12**（`:448` 四头齐备含 `connection`，否则本地门转红）；显式 `Host` 的 h2 双头单独评估。撤回「条件化注入」（不可行）与「http1_only」（ALPN 指纹回退） | `crates/wsnet-node/src/http.rs:591`、`web/e2e/test-camo-regression.cjs:448` |
| P1 | 补 `ws.rs` WebSocket carrier 的 UA-CH/Host/Connection 注入，或明确其不在 R1 范围并单列风险 | `crates/wsnet-node/src/ws.rs:327-344` |
| P1 | 断言 11/12 扩展到 §6:151 的「导航/子资源两套顺序」+ ALPN 断言 | `web/e2e/test-camo-regression.cjs:432,448,458` |
| P1 | 同步 `tmp/deploy-head` 旧发布副本（`gate.rs:88` 仍 `GATE_REALM="wsnet"`） | `tmp/deploy-head/crates/wsnet-hub/src/gate.rs:88` |
| P2 | `gate.rs:96` 过时注释；`browser_exit.rs` 与 `browser_lead()` 对 `Host`/`Connection` 口径澄清 | 对应文件 |
| P2 | 产物元数据加 `verdict.py` 版本哈希 + 生成命令 + stdout 逐字复算 | `tmp/mitm/verdict.py:465-471` |

### 5.2 需新证据（先取证再改判定）

| 优先级 | 证据 | 用途 |
|---|---|---|
| P0 | **生产 h2 链路解密抓包**（h2-risk 已确认 openresty 协商 `h2`）：验证伪首部/HPACK 下实际头集合、`Connection` 是否确被剥离、**`host`+`:authority` 双头是否被 OpenResty/ngx_http_v2 拒收** | ② 判定唯一有效验收证据；本轮 h1.1 台架不外推（§8.6:178）。**并附一条开放风险**：`host` 双头的 hyper 源码链（hyper-util `client.rs:290-322` 保留绝对形式 URI → h2 `frame/headers.rs:599-600` 生成 `:authority` + 显式 `Host` 留 HeaderMap，因 `set_host` 仅 `client.rs:298-310` 对 h1 生效 → `Iter :713-750` 无过滤发出 → Rust h2 接收端 `:951` 不置 malformed）只证明 hyper/h2 栈接受；生产前置 OpenResty/ngx_http_v2 对「普通 `host` + `:authority`」是否拒收**未验证**，若拒收会直接打断生产 h2 请求、比 `Connection` 更严重，须靠本抓包或一次「带 `host` 普通头的 h2 探针」定论，不臆断 |
| P1 | `curl --resolve` 的 Host/SNI/虚拟主机一致性 | 闭环 §3.3 |
| P1 | 同部署、同 gate key、双会话 Bearer 抓包 | 修 `V2-8` peer 口径（§2.6） |
| P1 | ≥100 KiB 下载 + P0-1 节点在线 | 修 `V3-4`（§2:36、§3.1:46） |
| P1 | P0′ 持续活跃浏览基线 | 重定 `V3-1` 阈值（§2:34） |
| P1 | ≥250 s 窗口 + ≥5 次会话级重连 | 修 `V3-6`（本轮 `N=0` DEFERRED、C2 `N=6` FAIL `0.167`） |
| P1 | `/enter` 303 raw key 在生产抓包中的可见范围 | 评估 R1-d 收益 |
| P2 | 本轮端到门实际 carrier 形态、生产 `client.toml` 配置、WS 升级请求解密日志 | 闭环 §3.2 WS 缺口 |

### 5.3 需独立立项（设计级 / 跨模块）

| 优先级 | 项目 | 依据与落点 |
|---|---|---|
| P2 | R4：rustls ClientHello 画像（GREASE、`0x11ec` PQ、`18–19` 扩展、尺寸区间、扩展集合随机化） | §5:138「fork 风险，单独立项、单独回滚路径」；`crates/wsnet-node/src/tls.rs:144`、`Cargo.toml` |
| P2 | R2：心跳/轮次/liability 去节拍化 + 重连抖动 | §5:136、§8.2:174 需 DESIGN §5.3 设计修订；`crates/wsnet-node/src/hub.rs:1681-1686`、`crates/wsnet-session/src/liability.rs:47-73,928-940` |
| P2 | R3-a 尺寸/padding 打散 + R3-b 下行聚合/FIFO/有限并发（合并一批） | §5:137；**落点经 `r2-scope` 校正**：`padding.rs:33-85` 只是策略，body 组装在 `crates/wsnet-node/src/http.rs:1642-1666`（`PostBody::for_batch`）；逐条锁步实现是 `http.rs` 的 `spawn_post_carrier():1216`（`:1207-1215` 注释明写「one request at a time」「Hub does not serialise POSTs」）、`send_batch():1622`、`run_post_lane():1704`、`post_attempt()` 一请求一响应 `:2420/:2517-2583`。**此前误引的 `hub.rs:1213,1225,1266,1629,2148` 均为文档注释、非实现，照抄会改错文件**。**R3-a padding 注入点坐实（`r2-scope` 补两条硬依据，本复核逐条已核）**：`http.rs:1637-1638`「The copies are of the already-sealed envelope bytes only: no record is re-sealed, re-encoded or re-charged」、`http.rs:2313` `PostBody::bytes()`「The exact signed bytes, identical for the body's whole life」，配合 `:2336 for_batch()` 与 `:2414-2419` 重试只重签不重编码——body 全生命周期字节恒定，`http.rs:1642` 之后只剩已 sealed 字节的复制。故 padding **唯一合法注入点是 `crates/wsnet-session/src/engine.rs:4078` 封包期 `record.padding_len = sample`（经 `:4087 record.encode()` → seal）**，不在 `http.rs`；`padding.rs:33-85` 仅为策略。即边界不只是「不得在 `:1642-1666` 追加」，而是「注入点根本不在 http.rs」——比禁止性措辞更能防照抄** |
| P2 | R5：域名 `wsnet.thas.cc` 更换 / ECH | §9:187，部署侧，不混入代码验收 |
| P2 | admin / client_admin realm 产品名治理 | `admin.rs:53`、`bins/wsnet/src/client_admin.rs` |
| P2 | 方案 B 的 credential 体系（跨 Hub/portal/扩展，协议级） | §8.1:173 同批次升级 |

### 5.4 ①③ 的 8 项 FAIL：实测 → 分类 → 确切代码落点

| 项 | 实测（带 N） | 归批 | 代码落点 | 核对结论 |
|---|---|---|---|---|
| `V1-1` | `sizes=[231,231,530]`，`N=3` FAIL | R4 | `crates/wsnet-node/src/tls.rs:144` + `Cargo.toml` rustls/ring | 正确 |
| `V1-2` | `[10,10,10]`，`N=3` FAIL | R4 | rustls ClientHello emit | 正确 |
| `V1-3` | GREASE `0/3`，`N=3` FAIL | R4 | rustls/provider | 正确 |
| `V1-4` | PQ `0/3`，`N=3` FAIL | R4 | rustls/provider | 正确 |
| `V1-5` | `1006 ms`，`idles=[1008,1006,6]`，`N=3` FAIL | R2 | `hub.rs:1681-1686`、`liability.rs:47-73,928-940`、engine 轮次 | 正确 |
| `V3-2` | `0.85`，`N=193` FAIL | R3-a | `http.rs:1642-1666` body 组装 + `padding.rs:33-85` 策略 | 归类正确；落点经 `r2-scope` 校正（原引 `padding.rs` 只是策略） |
| `V3-3` | `9`，`N=184` FAIL | R3-a | `http.rs:1642-1666` / `wsnet-transport` profile / codec | 归类正确；落点同上校正 |
| `V3-5` | `1`，`N=3` FAIL | R3-b | `http.rs` `spawn_post_carrier():1216` / `run_post_lane():1704` / `send_batch():1622` / `post_attempt():2420,2517-2583` | 归类正确；落点经 `r2-scope` 校正（原引 `hub.rs` 注释行非实现） |

归类总体正确：`4` 项 R4、`1` 项 R2、`2` 项 R3-a、`1` 项 R3-b，与 §5:136-138 批次表一致。

**P0′ / P0-1 / P0-3 的归属核对（明确）**：这 8 项 FAIL **没有一项**属于 P0 系列——P0′ 是取证类（补持续活跃浏览基线，重定 `V3-1` 熵阈值）、P0-1 是人工部署类（出口节点在线）、P0-3 是窗口配置类（`CAMO_SECS ≥ 90 s`，§6:157 已落地）。它们是 ③ 视角 **3 项 DEFERRED** 的取证前提，而非 FAIL 的修复批次：`V3-1`→P0′、`V3-4`→≥100 KiB 下载负载 + P0-1 节点在线、`V3-6`→抓包窗口 ≥250 s + ≥5 次会话级重连（`out-loop-r1/verdict.md:33/35/39-41`；§5:133-134、§3.1:46、§6:153）。因此把任何 FAIL 归到 P0′/P0-1 属**错归类**；反之把 DEFERRED 当作「已由 P0 关闭」也属错判——本轮 3 项 DEFERRED 全部仍未闭环。

**但以下项不属于 R2/R3/R4，不能靠后续批次消化（本可本轮修却被遗漏或错归类）**：
1. R1-d（§4/§5 明确属 R1，本轮未做，断言 15 skip）—— 范围遗漏；
2. h2 `Connection` 风险（R1 新引入，未归入任何批次）—— 本轮引入、本轮应处置；
3. WS carrier 未覆盖（R1-a 声称「全部出站」实际只 5 种 HTTP 形态）—— 落地缺口；
4. 断言 11 简化（§6:151 要求两套顺序，只验首行）—— 验收面缩水；
5. 判定器 6 项口径问题（`view_status`/`V2-5b`/`V3-4`/`V1-5`/N/A/`V2-8`）—— 本轮可修；
6. 产物 note 模板化与可复现性 —— 本轮可修。

---

## 6. 证据边界

- **复核性质**：独立只读复核，未参与前序实现；本报告是唯一写入文件。未修改产品代码、配置、抓包日志、计划文档；未启动被测进程、未连生产主机、未改 hosts 或 `client.toml`。
- **纪律边界披露**：复核过程中曾以只读方式运行文本/统计类命令辅助阅读，并把中间 stdout 写到 `/tmp`；未改 workspace 内任何日志或产物。这些临时输出**不作为验收数字来源**。本报告全部数字取自磁盘上 `tmp/mitm/*/` 的日志与 JSON，以及对源码/测试文件的静态阅读。
- **数字口径**：所有 `0` 命中写「在 `N` 上 `0` 命中」，`N=0` 判 UNDETERMINED/DEFERRED（§7:164）；阈值常量（如 `1790–2125 B`、`>=10 s`、`>5 KB`）来自计划，不是实测值，已与实测值分列。
- **样本边界**：`out-loop-r1` 是本地 `127.0.0.1`、`CAMO_SECS=90`、`189` 条解密请求 / `189` 条响应（状态 `{200:186, 0:3}`）、`3` 条 ClientHello 的单一台架；C2 是 `N=675` 生产主样本；基线是 `N=7` HTTP 请求 / `N=3` ClientHello 的 headful Edge 156。按 §7:163-164，三者场景与量级不同，不得跨口径相减或直接比较。
- **台架边界**：MITM ALPN 固定 h1.1（§8.6:178），只有客户端→Hub 一条腿、无 TCP/IP 层指纹、SSE 注释文本不可见；`clienthello.jsonl` 三条 `sni:null`（`N=3`）。生产 h2 链路的解密抓包、SNI、域名前置行为**不在本样本内**；生产确实协商 h2 这一事实由 h2-risk 核查给出（见下条），但本复核未独立复现，也不构成本样本证据。
- **采纳他人核查的边界**：§3.3 的 h2 双头、§3.4 的生产 h2 事实、hyper `strip_connection_headers` 机制与「条件化注入 / http1_only 不可行」，均来自 `h2-risk` 的一手核查（openssl `s_client -alpn h2`、openresty 配置 `http2 on`、hyper/h2 源码路径），**本复核未独立复现这些命令与源码阅读**。`h2-risk` 亦明确：这些是**静态与源码级推断，不是生产 h2 请求线的观测**——「`Connection` 确被剥离」「`host`+`:authority` 双头」都还没在真实生产 h2 报文里看到过，OpenResty/ngx_http_v2 对普通 `host` 头 + `:authority` 是否拒收亦未验证（§5.2 P0 开放风险）。本复核据此**撤回** §3.4 初稿「前置拒收 / 线上强指纹」的机制判断及两条处置建议，并把结论收紧为「R1 的 h1.1 头形判据不外推、②『正常』缺生产 h2 链路证据、不能宣布正常（证据覆盖缺口，而非 ② 8 项适用项全失效）」。该修正后的结论仍需以生产 h2 解密抓包独立验证（§5.2），在此之前不得当作已证实的产品行为。
- **未覆盖项**：`verdict.md` 与 `verdict.json` 的逐字一致性（仅抽查 `V2-5b` note）；`tmp/deploy-head` 是否即实际部署件；生产 carrier 配置；未跟踪文件 `web/e2e/lib/camo-export.cjs` 的导出逻辑是否影响样本完整性。
- **结论性质**：`views["②"]="正常"` 是 `verdict.json` 口径下的**判定器状态**，不是本复核的实质结论。本报告不宣布任何视角达标，不产出关闭结论（§9:189）。
- **循环建议**：进入第 2 轮，先闭环 §5.1 的 P0 项，再按 §5 顺序推进 R2/R3/R4；每批次按 §5:140 固定收尾（部署 → 同机架抓 ≥90 s → 三视角表与 before/after 同口径重算 → 打开对应断言 → 提交 → 交由独立只读 review）。
