# wsnet C1/C2 伪装加固 · 真实生产流量 TLS 劫持抓包复核（2026-11-04）

对象：`commit 97bddb1` 部署后，「本机 wsnet 客户端 → 生产 Hub」这条腿的真实流量。
方法：沿用 11/03 的 `tmp/mitm/proxy.mjs` 台架（**未重写、未改产品源码、未改生产 Hub 配置、未放宽任何断言**），做 before/after 对照。
分析脚本：`tmp/mitm/c2-analyze.py`（本次新增的只读统计器，原始数字全部从日志重算，输出存 `out-c2-20261104/analysis-stats.txt`）。

> 本报告所有结论都附了具体日志行或统计数字；凡是本台架测不到的，明确写「无法自证」，不拿主观感觉或代码注释冒充抓包证据。

---

## 0. 结论先行：中间盒看到的流量，像不像正常站点？

**分观察者给结论，不能笼统答"像"。**

| 观察者 | 11/03 基线（`out-v020`） | 本次（C1/C2 后） | 变化 |
|---|---|---|---|
| ① 被动旁路（只看 TLS 记录/ClientHello） | **不像**，≈2 s 即可定性为隧道 | **不像**，≈2 s 仍可定性为隧道 | **无变化**（C4/C3.1 未做） |
| ② 可解密中间盒（看完整 HTTP） | **立刻不像**，「具名隧道工具」 | **不再自报家门**；判定为「行为规整的自动化 API 客户端」，**仍不像真实浏览器访问** | **显著改善**，达到计划 M2 预期 |
| ③ 流级分类器（连接/尺寸/节奏） | **不像**，单特征即可命中 | **不像**，单特征仍可命中 | **无变化**（C3.2/C3.3 未做） |

一句话：**C1/C2 把「身份层」修好了，没动「时间 / 长度 / TLS 画像层」。** 一个不解密的旁路设备，用一个 60 s 滑窗加两个计数器，依然能把这条流挑成隧道；但一个解密后看 HTTP 的中间盒，已经无法用 `user-agent contains "wsnet"` 或「自定义首行头」这类一条规则命中了。这与 `docs/CAMO-HARDENING-PLAN.md` 的里程碑 M2 判定一致（"中间盒：降到可疑客户端，有 Cookie/304；被动不变"）。

- **② 为什么不是满分「像正常站点」**：头名虽已全部标准，但头**顺序**不是 Chrome（`Cookie` 抢首行 671/675、`Host` 排在末尾、`User-Agent` 排第一）、缺 `Connection`/`sec-ch-ua*`/`Accept-Encoding`；`POST /api/events` 670 条 ≈2 条/s、body 只有 10 个去重值、响应尺寸量化且逐条锁步、全程 200。这是一个"普通站点的脚本客户端"，不是一个"人在看网页的浏览器"。
- **①③ 原样保留的证据**：9/9 个不同 JA3、ClientHello 253/552 B 无 GREASE/PQ、上行记录熵 2.06 bit、活跃连接 `max_idle≈1 s` 且 329 s 内 `>2 s` 间隔为 0。

---

## 1. 抓包方法与环境（可复现）

### 链路与命令

```
wsnet 客户端(本机) --TLS--> tee :8443 --TCP--> mitm :8444 --TLS--> 真实 Hub(125.121.183.196:8443, SNI wsnet.thas.cc)
                              (wire.log 记录 TLS 记录层)   (http.log 记录解密后的完整 HTTP)
```

- 启动 mitm（后台常驻进程）：
  `OUT_DIR=out-c2-20261104 HUB_HOST=125.121.183.196 HUB_PORT=8443 HUB_SNI=wsnet.thas.cc TEE_PORT=8443 MITM_PORT=8444 node tmp/mitm/proxy.mjs`
- 启动客户端（后台常驻进程，`C:/Users/Administrator/wsnet` 下）：
  `env -u https_proxy -u HTTPS_PROXY -u http_proxy -u HTTP_PROXY -u all_proxy -u ALL_PROXY ./wsnet.exe run --config ./client.toml`
  - **清代理变量这一步是必需的**：本会话沙箱的代理是 `http://127.0.0.1:28583`（11/03 文档里写的是 `17850`，端口已轮换）。不清掉，reqwest 会读它、hosts 改动不生效，流量直奔沙箱代理。6 个变量全清。
- 临时改动（均已复原，见 §6）：hosts 追加 `127.0.0.1 wsnet.thas.cc`；`client.toml` 的 `[transport]` 段临时加 `extra_ca_files = [.../tmp/mitm/ca.pem]`。
- 会话建立确认：`status --json` → `hubs[0].state = "ready"`，日志 `hub session authenticated` → `hub session ready`。

### 版本

- 本机客户端 `C:/Users/Administrator/wsnet/wsnet.exe`：本次实测 **21,311,076 B / md5 `341716431643661A2CE64A85765726CA`**，与任务给定一致。
- 生产 Hub 新版 `/usr/local/bin/wsnet`（21,275,616 B / md5 `2f016ceb2e7ec2c250c4c4ca7bb4d9b3`）：**本次未登生产主机复核哈希**（运维入口为 `ssh -p 5822 root@1.thas.cc`，超出抓包范围），按任务给定的「已核实事实」引用。Hub 可达性由直连 `curl --resolve ... /enter → 401` 确认。

### 抓包窗口

- 主样本 `out-c2-20261104/`：**329.1 s**（`t_ms 20674..349787`）、**9 条 TLS 连接**、**675 请求 / 675 响应**。
  - 超出计划的 60–90 s：原因是抓包期间并行做了多项直连探测（§1.3）与基线重算，客户端一直常驻。**窗口更长只会让"节拍/熵/静默"类结论更保守、更有利**，不影响任何分类结论。
  - 9 条连接 = 1 条壳页(c1) + 1 条 SSE(c2) + **7 条会话载体连接(c3–c9)**；全部共享**同一个** `Authorization: Bearer` 与**同一个** `sid`（一个逻辑会话、多次载体重连）。载体重连间隔 49.6 / 50.0 / 48.3 / 48.8 / 48.7 s（c8→c9 为 15.1 s，重叠交接）。
- 补充样本 `out-c2-20261104-s2/`：为实证「Bearer 每会话变化」特意重启客户端抓的**第二个会话**（41 s、76 请求、1 个 `GET /`）。

### 直连探测（补 MITM 台架测不到的三件事）

全部用正确 `Host: wsnet.thas.cc:8443` + 正确 SNI（URL 用 `https://wsnet.thas.cc:8443/...` 配 `--resolve wsnet.thas.cc:8443:125.121.183.196`），避免命中 nginx 默认 vhost。用 `ETag` 是 64-hex 内容哈希、`server: openresty` 确认命中 Hub 而非默认站：

| 探测 | 结果 |
|---|---|
| `GET /` | 200、3909 B HTML、`etag:"89bda8ed…"`（64-hex 内容哈希）、`last-modified: Wed, 04 Nov 2026 12:16:18 GMT`（编译期）、`set-cookie: sid=…; Path=/; Max-Age=86400; SameSite=Lax` |
| `GET /` + `If-None-Match: <etag>` | **304 / body 0 B**（`If-None-Match` 命中） |
| `GET /enter` 无凭据 | 401、`WWW-Authenticate: Basic realm="wsnet"` |
| `GET /enter` + Basic | **303**、`location: /portal/#gate=59b3bb0a…` |
| `GET /portal/` 无凭据 | **404**、947 B HTML（同形 404） |
| `GET /api/stream` 复用抓包里的 Bearer/Cookie | **404 同形页**（会话绑定到原连接，重放被拒；见 §3 的 SSE 局限） |

> 单会话 MITM 样本里壳只加载一次，因此**不会**产生第二次 `GET /`，抓包内 `304` 与 `If-None-Match` 均为 0；这两项由上面的直连探针验证，报告中会分别标注证据来源，不混为一谈。

### 已知副作用（本抓包实测，非 C1/C2 回归）

经本机 SOCKS5 `127.0.0.1:11080` 制造 5 次真实用户流量（2 次页面取回、1 次 100 KiB 下载请求、1 次 8 KiB 上传、1 次小请求），**5/5 返回 502**。这与任务预告一致：其他节点（`netease-mac` 浏览器门户出口）仍是旧版客户端，破坏性协议变更后连不上 Hub，`/api/state` 节点变少。**这是「其他客户端待升级」的部署风险，不是客户端→Hub 这条腿的伪装回归**，故不参与 C1/C2 判定，但列入 §5。

---

## 2. 三个观察者视角结论

### ① 被动旁路观察者（只看 TLS 记录与 ClientHello，不解密）

**判定：不像，且与 11/03 基线完全一样，≈2 s 即可定性。**

- **ClientHello 画像（`clienthello.jsonl`，9 条）**：9/9 个**不同** `ja3_md5`，扩展顺序 9 种排列，但扩展**集合**只有 2 种、密码套件只有 1 种（`0x1302,0x1301,0x1303,0xc02c,0xc02b,0xcca9,0xc030,0xc02f,0xcca8,0x00ff`，含 SCSV `0x00ff`）。原始 `hello-c*.bin` 为 253 B（c1,c2,c5,c8）或 552 B（c3,c4,c6,c7,c9，带 `pre_shared_key`）。`supported_groups` 仅 3 个（x25519/secp256r1/secp384r1）、`supported_versions` 仅 `0304,0303`、sigalgs 9 个、**无 GREASE、无 PQ（无 0x11ec X25519MLKEM768）**。`tls.jsonl`：9 条全 `TLSv1.3 / TLS_AES_256_GCM_SHA384 / ALPN http/1.1`、无客户端证书、上游 `*.thas.cc` / Let's Encrypt / `authorized: true`。
  - 与基线 `out-v020` 的 **7/7 JA3、253/552 B、同套件表、同 3 组、无 GREASE/PQ** 逐项一致 → **C4 未做**。
  - 新增矛盾：UA 现在自称 **Chrome 156**（§3），但 ClientHello 仍是 rustls 画像、且按连接随机化扩展顺序。这是 `CAMO-HARDENING-PLAN.md §8.3` 已预告的「UA/画像一致性」过渡矛盾，**本身就是一个被动可挑出的信号**。
- **记录节奏（`wire.log`）**：C>S `application_data` 共 685 条，相邻间隔 `min 0 / max 1006 ms / median 472 ms`，**`>2000 ms` 的间隔 0 个**；329 s 的逐秒 C>S 记录数几乎恒为 2（个别 1/3/4/5），**没有任何一秒是 0**。活跃连接最长静默：c2 1006、c3 967、c4 979、c5 977、c6 979、c7 946、c8 966 ms，全部 ≈1 s。全窗口唯一的 `>2 s` 空隙是 **c9 的 20031 ms**（t=281748→301779，位于 c9 握手刚完成、与 c8 重叠交接的窗口），属载体重连/预热形态，不是"空闲会话允许长静默"。
  - 与基线 `out-v020` 的 `max_idle=1005 ms`、`>2 s 间隔 0` 一致 → **C3.1 未做**。

### ② 可解密中间盒（完整 HTTP）

**判定：不再自报家门，C1/C2 目标层达标；但仍是一个可被行为统计挑出的脚本客户端，不是真实浏览器访问。**

- 675 请求：`POST /api/events` 670、`GET /` 1、`/style.css` 1、`/app.js` 1、`/favicon.ico` 1、`GET /api/stream` 1；**675/675 全 200**。
- 身份层全部清理（详见 §3）：UA 为钉死的 Chrome 156（675/675）、0 个含 `wsnet` 的 UA/头名/请求行、`server: openresty`（675/675）、请求头名**全部**落在浏览器标准集合内。
- 凭据/证明语义正确：`Authorization: Bearer <expiry>.<sid-hex>.<tag>`（671 条）、`Cookie: sid=…; session=<不透明 base64>`（674 条）、站点 `Set-Cookie`/`ETag`/`Last-Modified`/304。
- 仍可挑出的"非浏览器"特征：
  - **头顺序**：首行头分布 `cookie 671 / user-agent 4`，`Host` 一律排在末尾（`/api/events` 顺序为 `cookie, content-type, user-agent, accept, authorization, host, content-length`）。真实 Chrome 是 `Host` 在首、`Cookie` 在尾。基线 F2 就点名的「头顺序」**C1/C2 未修**。
  - **头缺失**：全程 0 个 `Connection`、0 个 `sec-ch-ua*` 三件套、0 个 `Accept-Encoding`（`accept-encoding` 出现 0/675；C1.3 已裁撤，属设计取舍）、0 个 `sec-ch-ua`。顶层壳仅 4 个请求带 `accept-language` / `sec-fetch-*`。
  - **行为规整**：`POST /api/events` ≈2 条/s、body `content-length` 只 10 个去重值、响应体只 10 个去重值、请求-响应延迟 `median 30 ms / stdev 10.8`、每连接**最大在途请求 = 1**（m1–m9 全为 1）、全程 0 个 >5 KB 响应（最大 `body_end` = 4790 B）、0 个 304/404/5xx。

### ③ 流级分类器（连接数、上下行比、记录尺寸分布、空闲节奏）

**判定：不像，单特征即可命中，与基线一致。**

| 特征 | 本次（329 s / 9 连接） | 基线 `out-v020`（87.2 s / 7 连接） |
|---|---|---|
| 上行记录尺寸熵 | **2.06 bit**，唯一值 17，前 3 值占 **90%**（864×317、796×208、792×90） | 2.41 bit，唯一值 16，前 3 值占 80% |
| 下行记录尺寸熵 | 2.76 bit，前 3 值占 69% | 3.20 bit，前 3 值占 60% |
| 隧道连接上/下比 | c3–c9 = **2.25–2.42**（如 c3 82886/34634） | c5 2.10、c6 2.09 |
| 全段上/下比 | 1.37（up 557420 / dn 406437 B） | 0.96（up 133501 / dn 139269 B） |
| 请求体去重值 | 10（280×317、212×208、208×90…） | 9 |
| 最大响应体 | 4790 B；**>8000 B 记录 0 个** | 4790 B；>5 KB 响应 0 个 |
| 锁步 | S>C 尺寸 221×339 / 275×300 / 474×299 与上行 body 同源；延迟 median 30 ms | 203/275 交替 ≈2 条/s、延迟 median 40 ms |
| `max_idle` | 活跃连接 946–1006 ms | 1005 ms |
| 周期性新连接 | 载体约每 **48–50 s** 重连一次（c3→c8 间隔 49.6/50.0/48.3/48.8/48.7 s） | 7 连接/87 s |

→ **C3.2（尺寸码本）、C3.3（下行聚合/锁步）、F9（比例）全部原样成立**。上行熵甚至从 2.41 降到 2.06 bit（前 3 值占比从 80% 升到 90%），因为头部块更固定了；这是**未改善、甚至略差**，如实记录，不算 C1/C2 的账（属 C3.2 未做）。

---

## 3. C1/C2 逐项核对表

证据来源标注：`[M]` = MITM 抓包 `out-c2-20261104/`；`[M2]` = 补充会话 `out-c2-20261104-s2/`；`[P]` = 直连探测（§1.3）；`[B]` = 基线 `out-v020/`。

| # | 核对项 | 证据（具体数字/日志） | 判定 |
|---|---|---|---|
| 1 | **是否还有 `wsnet` 字样**（UA / 头名 / Server / 错误页 / URL） | `[M]` UA 含 wsnet **0/675**；头名含 wsnet **0**；请求/响应行 **0**；非域名头值 **0**；`server: openresty` 675/675；4xx/5xx **0**（会话腿无错误页）。域名类头值（`host/referer`）678 条含 `wsnet.thas.cc`，是**站点真实主机名**（SNI/Host 本就如此，基线亦同）。<br>`[P]` 但闸门浏览器路径仍有残留：`GET /enter` 401 的 `WWW-Authenticate: Basic realm="wsnet"`，以及 Basic→303 的 `location: /portal/#gate=59b3bb0a…` —— 见 §5。 | **会话腿达标；域名与闸门错误路径仍有残留** |
| 2 | **头名是否全部落在标准浏览器头集合内** | `[M]` 全部 14 种请求头：`user-agent, accept, host, cookie, authorization, content-type, content-length, accept-language, sec-fetch-dest/mode/site, referer, sec-fetch-user, upgrade-insecure-requests`；脚本判定「落在浏览器标准头集合之外的头名：**无**」。`[B]` 基线为 `['bindproof','x-wsnet-gate']`。`x-wsnet-gate`/`bindproof` 字面量在新抓包 `http.log` 中 `grep -c` = **0**。 | **达标** |
| 3 | **头顺序与 `sec-fetch-*` 组合是否像 Chrome** | `[M]` 壳 `GET /`（t=20703）：`dest=document` + **`mode=navigate`** + `site=none` + `sec-fetch-user:?1` + `upgrade-insecure-requests:1` + `accept-language:en-US,en;q=0.9`；子资源 `dest=style/script/image` + `no-cors` + `same-origin`。语义组合合法（`dest=document ⇒ mode=navigate`）。`[B]` 基线是 `document+no-cors+same-origin`（浏览器从不产生）。<br>**但顺序仍不像 Chrome**：首行头 `cookie` 671 次 / `user-agent` 4 次，`Host` 排末尾；缺 `Connection`/`sec-ch-ua*`/`Accept-Encoding`。 | **取值达标；顺序/头齐全度未达标（C1/C2 未覆盖）** |
| 4 | **闸门凭据：不再有恒定 64-hex、每会话变化的 Bearer** | `[M]` 名称含 `gate` 的请求头 **无**；基线部署常量 `59b3bb0af98f0ed…` 在 `http.log/wire.log/clienthello.jsonl` 中 `grep -c` = **0**。`Authorization: Bearer` 671 条、scheme 全 `Bearer`、结构全为 `<expiry>.<sid-hex>.<tag>`（如 `Bearer 1793881988.c5843d4a…98747.2f4fa67a…f67aca`）。<br>`[M]` 会话内唯一值 **1**（671/671 恒定）——这是 session 凭据的正确语义（与 session cookie 同理），`tag` 是 64-hex，但**不是**部署密钥原文。`[M2]` 第二会话 Bearer = `1793882340.055ad170…20a48c2c…`、sid = `faded50c…`，与会话 1（`1793881988`/`c5843d4a…`/`af0f79a…`）**三段全不同** → **每会话变化实证成立**。`[P]` 但浏览器 `?gate=` 路径仍把原始 `59b3bb0a…` 放在 303 fragment 里，见 §5。 | **客户端会话腿达标；浏览器闸门路径仍有常量** |
| 5 | **BindProof 只以 `Cookie: session=<不透明 base64>` 出现** | `[M]` `bindproof` 具名头 **0 条**；`k=v;k=v` 具名语法 **0**。`Cookie` 674/675（仅首个 `GET /` 无 Cookie，符合首访收 `Set-Cookie` 的顺序）；含 `sid=` **674/674**；含 `session=` **670/674**。`session=` 值 **670 个全不相同**、长度恒 **120 字符**、形如 `AVI7/N+l76Vy30cgG…`（不透明 base64，不再暴露 `sid/channel/nonce/mac` 字段名）。<br>4 条「有 Cookie 无 session」= 3 个子资源 + **首条 `POST /api/events`（t=20989，仅 `sid=`，已有 Bearer 但尚未带证明）**，即仍存在「先拿票据再带证明」的可观察阶段切换（基线 H2 同款，属正常引导，非回归）。 | **达标** |
| 6 | **站点有状态**：`Set-Cookie: sid`、Cookie 回带、`ETag`/`Last-Modified`、304、SSE 注释心跳 | `[M]` `set-cookie` 1 次：`sid=af0f79a7…; Path=/; Max-Age=86400; SameSite=Lax`；其后 674 条请求回带该 `sid`（**674/674**）。`etag` 4 个不同 64-hex 内容哈希、`last-modified` 4 次 `Wed, 04 Nov 2026 12:16:18 GMT`（编译期）。`[M]` 抓包内 304=0、If-None-Match=0（单会话只加载一次壳，没触发条件请求）——**这项由 `[P]` 补证**：`GET /` + `If-None-Match` → **304 / 0 B**。<br>`[M]` `/api/stream` → `200, content-type: text/event-stream, transfer-encoding: chunked, cache-control: no-store`，SSE 连接 c2 存活 328 s、662 条下行记录。**SSE 注释文本无法从本台架自证**：`proxy.mjs:240-247` 对 chunked/stream 体只累计 `body_bytes` 不记录文本；直连复用凭据被 404 同形页拒绝（会话绑定原连接）。只读源码确认 `crates/wsnet-hub/src/server.rs:932` 发 `: connected\n\n`、`:1001` 发抖动 `: keep-alive\n\n`（`:753` 注释说明「固定间隔是时钟、是指纹」）。 | **除 SSE 注释文本抓包不可见外，全部成立** |
| 7 | **壳语义**：`document` 配 `navigate`、只加载一次 | `[M]` `GET /` **1 次**（t=20703, m1），`mode=navigate`（见 #3）。`[B]` 基线 2 次（t=21990/m1、22227/m2，相隔 237 ms，双份壳）。`[M2]` 第二会话也是 1 次。**每会话一次，达标**。 | **达标** |
| 8 | **仍未解决 / 新暴露的泄漏点** | 见 §5 | — |

---

## 4. Before / After 对照表（格式沿用 `security-analysis.md §7`）

| 指标 | 11/03 基线 `out-v020`（0.2.0 Hub, 87.2 s / 7 连接 / 187 请求） | 11/03 中间态 `out-ua`（仅 UA 改动, 72 请求） | **本次 `out-c2-20261104`（329.1 s / 9 连接 / 675 请求）** | 判定 |
|---|---|---|---|---|
| `user-agent` | `wsnet/0.2.0` 187/187 | Chrome 156 72/72 | **Chrome/156.0.0.0 675/675，含 wsnet 0** | 修好（C1.1） |
| 头名越界（非浏览器标准） | `bindproof`, `x-wsnet-gate` | 同左 | **无** | 修好（C2.1/C2.2） |
| `x-wsnet-gate` | 179 次、单值 `59b3bb0a…`（跨抓包/重启恒定） | 仍有 | **0；改 `Authorization: Bearer`，每会话变化（会话 2 实证）** | 修好（C2.1） |
| `bindproof` | 177/187，**首行头**，`k=v;k=v;…` | 66 条首行头 | **0；进 `Cookie: session=<120 字符不透明 base64>`，670 个值全不同** | 修好（C2.2） |
| 首行头字段 | `bindproof` 177 次 | `bindproof` 66 次 | `cookie` 671 / `user-agent` 4（**仍非 `Host` 首**） | 换了个非浏览器首行，未根治 |
| `cookie` / `set-cookie` | 0 / 0 | 0 / 0 | **674 / 1，sid 全程回带** | 修好（C2.3） |
| `ETag` / `Last-Modified` | 0 / 0 | 0 / 0 | **4 / 4（内容哈希 / 编译期）** | 修好（C2.3） |
| 304 / `If-None-Match` | 0 / 0 | 0 / 0 | 抓包内 0 / 0；**直连探针 304 / 0 B** | 能力具备，单会话未触发 |
| `sec-fetch-*` 壳组合 | `document+no-cors+same-origin` ×8（错） | 同左 | **`document+navigate+none+user+uir+accept-language` ×1** | 修好（C1.2） |
| `GET /` 次数 | **2**（双份壳） | **2** | **1 / 会话** | 修好（C1.2） |
| 唯一 JA3 | 7 / 7 | 4 / 4 | **9 / 9** | **未变（C4 未做）** |
| ClientHello 尺寸/画像 | 253/552 B、无 GREASE/PQ、10 套件含 SCSV | 同左 | **253/552 B、无 GREASE/PQ、同 10 套件** | **未变** |
| 上行记录熵 | 2.41 bit，前 3 值 80% | 前 3 值 68% | **2.06 bit，前 3 值 90%** | **未变/略差（C3.2 未做）** |
| 最大静默（活跃连接） | 1005 ms | 1003 ms | **946–1006 ms** | **未变（C3.1 未做）** |
| `>2 s` 间隔 | 0（载体） | 0 | **0（活跃载体）；全窗口仅 c9 交接 1 次 20031 ms** | 未变 |
| 隧道连接上/下比 | 2.10 / 2.09 | — | **2.25–2.42** | **未变（C3.3/F9 未做）** |
| 请求体去重值 | 9 | — | **10** | 未变 |
| 状态码 | 187/187 200 | 71 全 200 | **675/675 200** | 未变（会话腿无差错） |
| 请求-响应延迟 median | 40 ms | — | 30 ms | 同量级 |
| 每连接最大在途 | 1 | — | **1（m1–m9）** | 未变（F8） |

---

## 5. 剩余风险 / 未解决与新暴露的泄漏点

### A. C3 / C4 尚未做的项（被动层与流级层「不像」的根因，全部实测仍在）

1. **TLS 指纹与 Chrome UA 不匹配（F3/C4）**：UA 自称 Chrome 156，ClientHello 却是 rustls 画像（253/552 B、10 套件含 `0x00ff`、3 组、无 GREASE/PQ、`supported_versions` 仅 2 个），且 9 连接产出 9 个 JA3。一条 `UA 说 Chrome && CH 253 B` 的规则即可命中，且是「新暴露的自相矛盾」（`§8.3` 预告的过渡矛盾，代价已接受，但必须记账）。
2. **固定 1 Hz 心跳（F1/C3.1）**：329 s 内上行 `max_idle≈1 s`、`>2 s` 间隔 0、逐秒恒 ≈2 条。旁路设备 60 s 滑窗即可定性隧道，无需解密。
3. **上行记录尺寸熵与尺寸码本（F6/C3.2）**：2.06 bit、前 3 值占 90%、请求体仅 10 个去重值、头部块恒长。加密后长度一比一泄露明文结构。
4. **上下行锁步与比例（F7/F9/C3.3）**：下行尺寸与上行 body 同源、延迟 median 30 ms、隧道连接上/下比 2.25–2.42（与「AI 中继站」应下行重相反）、全程 0 个 >5 KB 响应。
5. **周期性新连接（本次新观察到）**：载体约每 48–50 s 重连一次（c3→c8 间隔 49.6/50.0/48.3/48.8/48.7 s），且 c8/c9 有重叠交接。这是可供流级分类器利用的又一条稳定特征，基线未专门量化，如实列出。
6. **串行无并发（F8）**：m1–m9 最大在途请求全为 1。

### B. C1/C2 层内仍残留的「不像浏览器」细节

7. **头顺序**：`Cookie` 抢首行（671/675）、`Host` 排末尾、`User-Agent` 排首（壳请求）。基线 F2 点名的顺序问题 C1/C2 未修。
8. **缺头**：0 个 `Connection`、0 个 `sec-ch-ua*` 三件套、0 个 `Accept-Encoding`（C1.3 裁撤的设计取舍，但"声明 Chrome 却无 UA-CH"仍是弱信号）。
9. **阶段切换可观察**：首条 `POST /api/events`（t=20989）只有 `sid=` 与 Bearer、无 `session=` 证明，第 2 条起才补齐——"先拿票据再带证明"的两段式引导仍能被看见（属正常引导，非回归）。
10. **会话内 64-hex 常量**：`Authorization` 的 `<tag>` 是 64-hex，会话内 671/671 恒定。它**不是**部署密钥、且跨会话变化（已实证），但一个中间盒仍可用它把同一会话的 671 条请求串起来（这与任何 session cookie 同理，无法完全消除）。

### C. 域名与浏览器闸门路径上的 `wsnet` / 常量残留（直连探测新发现，明确区别于客户端会话腿）

11. **域名 `wsnet.thas.cc`**：SNI、Host、证书、URL 里天然带 "wsnet"（678 条 host/referer 头值）。这是站点真实主机名、基线即如此、需 ECH/换域名才能隐藏，**不在 C1/C2 代码范围内**，但被动旁路看得见。
12. **`/enter` 401 的 `WWW-Authenticate: Basic realm="wsnet"`**：产品名出现在 401 响应头。
13. **`/enter` + Basic → 303 的 `location: /portal/#gate=59b3bb0a…`**：正是基线那个**部署恒定 64-hex 闸门密钥原文**，出现在 303 的 URL fragment 里（fragment 不会再被浏览器发回，但 303 响应头本身是明文可见的）。该密钥**仍在生产使用**（`?gate=` 浏览器路径按 C2.1 设计保留）。
    - 说明：这三条都不是「客户端→Hub 会话腿」的回归——会话腿里 `x-wsnet-gate`/`59b3bb0a…`/`bindproof` 均为 0。它们是**面向浏览器的闸门路径**上的残余暴露，本次通过直连探测首次记录，建议后续单列（改 neutral realm、fragment 改短时票据）。

### D. 部署风险（必须单列，非伪装结论）

14. **破坏性协议变更要求双端同批次升级**。本次实测 5/5 条经 SOCKS 出口的页面取回/下载/上传请求返回 **502**，因为其他节点（含 `netease-mac` 浏览器门户出口）仍是旧版客户端、连不上新 Hub；`/api/state` 节点会变少。**待把这些节点全部升级**；在此之前"站点可用流量"会偏少，不要误判为 C1/C2 回归失败。

> **勘误（2026-11-04 22:55，主代理复核；第 14 条归因不成立，勿据此排障）**：生产 `/api/state`（Basic admin）实测 `online: []`；`netease-mac` 最后一次认证成功 **11/01 18:55**、`node-ctyun` **10/31 15:14**，11/04 全天 `Auth candidate won` 仅 `local-1` 9 次，近 24 h 无任何 gate / enroll / denied 日志——**没有任何旧客户端发起过连接**。502 的直接原因是**出口节点离线**，叠加本机 `client.toml` 把 `match = ["*"]` 全量导向 `netease-mac/service-netease-mac`；SOCKS 的 TLS 一旦被 MITM 终止便无法回落隧道（USAGE §17.3），离线于是表现为 502。「旧客户端必被拒」仍是真实风险（实测 `x-wsnet-gate` → 404、`Basic` → 303），但要在节点上线之后才会发生。第 18 条「批量请求全部 502」的原因同此更正。**三视角结论与身份层逐项数据不受影响**。处置与进展见 `docs/CAMO-REMEDIATION-PLAN.md` §3.1。

### E. 度量局限（不要把没测到的当成"通过"）

15. 本台架 `proxy.mjs` 只提供 `http/1.1`（已验证生产也只选 http/1.1，一致）；`tcp_read` 是应用层读块、非网卡报文边界，**无 TCP/IP 层指纹**（TTL/窗口/MSS/时间戳）。
16. 只有「客户端→Hub」这一条腿；浏览器门户出口那一侧不在证据内。
17. **无真实浏览器基线**：所有"浏览器会怎样"仍来自先验，缺一份 Chrome 访问同站点的对照抓包（M4 评估时补）。
18. **无大流量段**：本次批量请求全部 502，最大 `body_end` 仍只有 4790 B、0 个 >8000 B 记录，故「bulk 传输时是否用 16 KB 记录」仍无法判断（C3.3 验收需补一次 100 KiB 下载场景）。
19. **SSE 注释文本不可见**：`proxy.mjs` 不记录 chunked/stream 体文本，`: connected`/`: keep-alive` 仅有端点存活 + 源码级证据，无抓包层文本证据。
20. 生产 Hub 二进制哈希：子代理未登机复核，已由主代理于 20:46 补做——`ssh -p 5822 root@1.thas.cc` 上 `/usr/local/bin/wsnet` 与源码包内 `/root/wsnet-97bddb1/target/release/wsnet` 的 md5 均为 `2f016ceb2e7ec2c250c4c4ca7bb4d9b3`，`wsnet.service` active，`/enter` 401。

---

## 6. 现场复原确认

| 项 | 复原动作 | 校验结果 |
|---|---|---|
| hosts | 从 `tmp/mitm/hosts.c2-20261104.bak` 拷回 `C:/Windows/System32/drivers/etc/hosts` | `cmp` **逐字节一致**；`grep -c wsnet.thas.cc` = **0** |
| `client.toml` | 从 `tmp/mitm/client.toml.c2-20261104.bak` 拷回 `C:/Users/Administrator/wsnet/client.toml` | `cmp` **逐字节一致**；`grep -c extra_ca_files` = **0** |
| wsnet 进程 | 两次 `Get-Process \| Where Path -like 'C:\Users\Administrator\wsnet\wsnet.exe' \| Stop-Process -Force` | **无残留** |
| mitm 进程 | 两个后台 node 任务均 `TaskStop` | 8443/8444 **无监听** |
| 真实 Hub 可达 | 复原后 `curl -sk --noproxy '*' --resolve wsnet.thas.cc:8443:125.121.183.196 https://wsnet.thas.cc:8443/enter` | **HTTP 401**（不再被 hosts 劫持，命中真实 Hub） |

> 按分工，**直连客户端由主代理（team-lead）最后自行重启**；本次只负责确认无残留、配置复原，未主动拉起生产客户端。

---

## 7. 产物清单

- **主样本**：`tmp/mitm/out-c2-20261104/` —— `wire.log`、`tls.jsonl`、`http.log`、`clienthello.jsonl`、`hello-c1..c9.bin`、`analysis-stats.txt`（本次完整统计）。
- **补充样本**：`tmp/mitm/out-c2-20261104-s2/` —— 第二会话，用于实证 Bearer 每会话变化（41 s / 76 请求）。
- **分析器**：`tmp/mitm/c2-analyze.py`（只读、参数化目录名）；基线重算输出 `tmp/mitm/out-v020/c2-reanalysis.txt`、`tmp/mitm/out-ua/c2-reanalysis.txt`。
- **现场备份**：`tmp/mitm/hosts.c2-20261104.bak`、`tmp/mitm/client.toml.c2-20261104.bak`。
- **对照基线**（未改动原始证据）：`tmp/mitm/out-v020/`、`tmp/mitm/out-ua/`、`tmp/mitm/security-analysis.md`、`docs/CAMO-HARDENING-PLAN.md`。

---

## 8. 后续勘误（2026-11-05，真实浏览器基线）

P0-2 用真实 Chromium（Edge 156.0.4314.58）经**同一台架、同一 `c2-analyze.py`** 采集了同站点基线，证据见 `tmp/mitm/p0-2-baseline-20261105.md` 与 `tmp/mitm/out-baseline-headful-20261105/`；C2 主样本也用同一版分析器重算留档 `out-c2-20261104/analysis-stats-recheck-20261105.txt`。

**本报告 §4/§5 中「9/9 个不同 JA3 = C4 缺陷」的推论方向须更正**：真实浏览器同版本同进程 **3 条连接就是 3 个 JA3**（GREASE 值 + 扩展集合/顺序随机化），因此「JA3 唯一值收敛到 1」不是合格目标，停止 rustls 随机化会让它更不像浏览器。真正的差异是 ClientHello 画像：本报告实测 253/552 B、11 扩展、扩展集合 2 种、套件 1 种、无 GREASE/PQ；基线实测 1790–2125 B、18–19 扩展、扩展集合 3 种、套件 3 种、含 GREASE 与 `0x11ec` PQ keyshare。

受影响的是**修复计划的验收线**（`docs/CAMO-REMEDIATION-PLAN.md` §2/§4/§6 已修订）；本报告的三视角结论、身份层逐项数据、以及「① 仍不像」的判定均不变，只是把归因从「JA3 不唯一」换成「CH 画像不符」。基线同时给门 4（`max_idle` 59–60 s）、R1-a（`host` 首行 7/7）、R1-b（常见头 7/7）与 R3-b（大响应 = 连续 16401 B 满记录、1299 条 >8000 B）提供了实证锚点。
