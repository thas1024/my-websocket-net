# 调研：浏览器 Web Client（网页版客户端）

状态：调研稿（2026-10-22；实现进展增补至 2026-10-24）。本文保留当时可行性结论、关键约束、跨域方案、协议面改动评估与分期建议；§10 的历史实现/实测记录不是 2026-10-26 当前版验收。当前源码/证据边界见 [_net 核心审计](../../_net/wsnet-status-core-20261026.md) 与 [扩展审计](../../_net/wsnet-status-extension-20261026.md)；本轮未运行测试、构建、部署或浏览器。实现事实不自动兑现此文早期愿景或安全/性能结论。

---

## 1. 需求与形态界定

需求原文拆解：浏览器打开一个 web 站点 → 页面内运行 client 程序 → 连接 Hub，作为 client；此模式下 client 只承担代理职责，且只能代理浏览器支持的网络协议（HTTP/HTTPS/WS）；需要解决跨域问题。

浏览器运行时的硬边界决定了形态：

| 能力 | 浏览器 | 结论 |
| --- | --- | --- |
| 监听 TCP/SOCKS5 端口 | 不可能 | 网页 client **无法服务本机其他应用**，不能替代现有 Node 的入口角色 |
| 拨任意 TCP | 不可能 | 网页 client **不能做裸 TCP 出口**（代理任意协议） |
| WebSocket（ws/wss） | 原生支持，握手不受同源策略限制 | 唯一"任意目标"的网络原语（仍仅 WS 协议） |
| fetch/XHR | HTTP(S)，受 CORS 约束 | 跨域响应默认读不到 |
| EventSource (SSE) | 仅文本、不能带自定义头 | 不能直接用于需要 bindproof 头的 `/api/stream` |
| WebTransport | Chrome/Firefox 已支持，Safari 26.4+（caniuse，2026-10） | 可选增强，不作首选 |

由此得出两个可能的形态，**推荐形态一**：

### 形态一（推荐）：浏览器代理门户（入口）

页面即代理门户。用户在门户地址栏输入目标 URL，门户页内的 client（WASM + JS）与 Hub 建立会话，被代理内容经 **Hub 出口**（`final="server"`，或经其他节点 `via=[...]`）取回，由 **Service Worker + URL 重写**伪装成门户同源内容渲染。"只能作为代理"自然成立：网页 client 只能以代理门户形态服务；"只能代理 http/https/ws" 也自然成立：门户能取回并呈现的只有浏览器能消费的协议。

- 目标网站看到的出口 IP 是 Hub（或 via 出口节点）的 IP。
- 用户机器上零安装：打开网页即可用。
- 先例：Ultraviolet / Scramjet / GUST（Service-Worker 型 web proxy 生态）。

### 形态二（已决策采纳，扩展提权）：浏览器出口节点（Snowflake 模式）

浏览器 client 作为其他 client 的 `via` 出口。纯 Web 出口受 CORS 死结限制（详见附录 A：exit 用 `fetch` 拨 HTTPS 目标时，目标的 CORS 头决定浏览器能否读到响应）；**2026-10-22 用户已决策：允许通过浏览器扩展提权**，出口形态因此成为正式方案，实施设计见 §10。

**附录 A：出口形态的跨域分析（为什么"纯 Web 无解"以及按目标分档的可用性）**

场景：client A（原生节点）→ Hub → 浏览器 client C（`portal.example` 页面内 JS）→ `https://api.openai.com/...`。C 需要替 A 发起对 openai 的请求并**读取响应字节**交回链路。逐个浏览器原语排除：

| 原语 | 请求能否发出 | 响应能否读取 | 结论 |
| --- | --- | --- | --- |
| `fetch(url)` 默认模式 | ✅（含任意 method/自定义头，可能触发 preflight） | ❌ 目标无 CORS 头即被拦截 | 对放行 CORS 的目标可用 |
| `fetch(url, {mode:"no-cors"})` | ✅（仅简单请求） | ❌ **响应不透明**（opaque），JS 连状态码都拿不到 | 只能"发出"，不能"收回" |
| Service Worker | 同页面 fetch | ❌ SW **不豁免** CORS | 无帮助 |
| `<iframe>` / 弹窗加载目标 | ✅ | ❌ 跨源文档不可读（仅可显示） | 无帮助 |
| `WebSocket("wss://target")` | ✅ 握手不受 CORS | ✅（若目标真是 WS 服务） | 仅 WS 协议目标；无法对 HTTP 目标推原始字节 |
| WebTransport | 需目标支持 HTTP/3 | ✅ | 任意网站不满足 |
| `<img>`/`<script>`/JSONP | ✅ | ❌ 或要求目标配合 | 无帮助 |

结论：**同源策略是浏览器存在的核心保护，"浏览器页面读取任意跨域响应"在纯 Web 平台内没有合法通道**。这不是工程缺口，不能绕过，任何方案都绕不开它——区别只是把"出口"移到哪里。

因此出口形态按**目标类型分档**：

- ✅ **返回 CORS 头的 API 类目标**：现代 API 服务普遍对浏览器开放（如 OpenAI API 官方 JS SDK 支持 `dangerouslyAllowBrowser` 直连；是否放行需逐目标实测，不能笼统假设）。fetch 可读响应体（注意：可读的响应头仅限 CORS safelisted + `Access-Control-Expose-Headers` 暴露的部分）。
- ✅ **WS/WSS 目标**：握手不受 CORS，天然可代理。
- ❌ **无 CORS 头的普通网页**：不可用，且无解。

对应的工程出路（按代价排序）：

1. **限定出口目标类型（推荐，零额外组件）**：能力协商细分 `exit.api` / `exit.ws`（`client.browser` 的子能力），Hub 侧按（出口节点类型, 目标 proto）过滤 ACL；A 侧路由按目标分派——API/WS 类流量走 C 出口，网页类流量回退 Hub/其他节点出口（现有 `[[router.rules]]` 的 match 分流直接支持）。
2. **浏览器扩展提权**：持有 `<all_urls>` host permission 的扩展，其 fetch 豁免 CORS、可读任意响应。门户页与扩展经 `externally_connectable` / postMessage 通信，扩展承担出口拨号。这是**唯一**让浏览器 C 代理任意 HTTPS 目标的办法；代价是用户安装扩展（不是独立代理程序，但仍是额外组件）。
3. **退回形态一**：C 只做门户入口，出口交给 Hub/其他节点。

附带的设计注意（出口形态特有）：

- **凭证混淆**：C 的浏览器若对目标域已有 cookie，浏览器会自动附带，与 A 的凭证冲突。出口请求应使用 `Authorization` 头（A 侧配置携带）而非 cookie；必要时要求 C 使用独立浏览器 profile。
- **指纹与泄漏面**：目标看到的是 C 浏览器的 TLS/HTTP 指纹和 C 的出口 IP——"用 C 的网络上网"通常正是此意，但要意识到 no-cors 发出的请求同样会直连目标（即使响应作废，请求已泄漏到目标）。
- **Private Network Access**：Chrome 对公网页面访问内网目标的 PNA 限制会额外拦截"公网 portal → 内网目标"的出口拨号，内网出口场景需评估。

**本文余下部分只针对形态一。**

---

## 2. 载体映射：现有 wire 协议与浏览器 API 逐条对照

现有三个载体（§4.3）与浏览器能力的对照结论：**线协议不需要为浏览器改帧格式**。

| 载体 | 浏览器实现方式 | 结论 |
| --- | --- | --- |
| `GET /ws` WS 载体 | 原生 `WebSocket`，`chat` 子协议，Text 帧 = `{"t":"msg","d":"<base64>"}`；升级后 5 秒内 Auth 帧用 `ws.send(text)` 发送（§4.4 要求） | ✅ 完全兼容，首选载体 |
| `POST /m` 上行 | `fetch(url, {method:"POST", body:ArrayBuffer})`，二进制 body 原生支持；`bindproof` 自定义头 fetch 可带 | ✅ 兼容；跨域部署时触发 preflight，见 §4 |
| `GET /api/stream` SSE 下行 | ⚠️ `EventSource` **不能带自定义头**（bindproof 无法携带）→ 必须用 `fetch()` + `ReadableStream` 手工解析 SSE 文本流（`data: <base64>` + 空行，解析规则 §4.3 不变） | ✅ 可用，但不要用 EventSource |

两个附带结论：

- HTTP/2 多路复用、连接复用由浏览器自动处理，POST 并发数（每会话 ≤2 在途数据 POST）由 client 侧驱动逻辑控制，与现有 Node 相同。
- 1 Hz 责任证明与 500 ms tick：引擎的时钟全部由外部驱动喂入（见 §3），JS 侧用 `setTimeout/setInterval` 即可，不依赖浏览器新 API。

---

## 3. 密码学与引擎：WASM 路线（关键可行性）

### 3.1 算法层：WebCrypto 没有 ChaCha20-Poly1305

`SubtleCrypto` 标准算法集只有 AES-GCM/HMAC/HKDF/ECDSA 等，**不含 ChaCha20-Poly1305**——而 wsnet 信封 AEAD（§4.2）是 ChaCha20-Poly1305。两条路：

- **路线 A（推荐）：把现有 Rust 密码层编译进 WASM。** `wsnet-crypto` 零 tokio 依赖（chacha20poly1305/hkdf/sha2/hmac/subtle/zeroize/rand，全部 wasm 友好，`rand` 加 `getrandom` js feature）。JS 侧只做搬运，密码实现与桌面 client **同一份代码**，不引入第二套密码实现——这是它优于路线 B 的根本理由。
- **路线 B（不建议）：协议新增协商式 AES-256-GCM cipher suite。** 动 §4.2 加密契约、制造双算法面（WebCrypto AES-GCM 的 nonce 复用风险处理与 ChaCha20 不同）、违背"加密从简"（§5.4）。除非 WASM 性能实测不达标，否则不做。

WASM 密码性能：ChaCha20-Poly1305 在 wasm 上吞吐量级通常在数百 MB/s（SIMD 开启后更高），对代理场景的 16 KiB 分块绑绰绰有余；若成为瓶颈可用 Worker 线程 + SharedArrayBuffer 移到后台线程。

### 3.2 引擎层：wsnet-session 可编译性已核实

- 生产代码只依赖 `tokio::sync`（mpsc/watch/Notify/Semaphore/select!）与 `std::time::Instant`；**`tokio::time` 仅出现在测试**。`tokio::sync` 无 runtime 依赖，可在 wasm32-unknown-unknown 编译（feature 关到 `sync`+`macros`）。
- `wsnet-protocol`、`wsnet-transport` 纯 Rust，直接编译。
- 需要新写的部分：**JS 驱动层**（替代 tokio driver）——载体 I/O（WebSocket/fetch）、时钟 tick（JS 定时器喂 `StallCheck`/责任证明轮）、事件循环桥接（wasm-bindgen-futures）。
- 时钟语义：引擎现有时钟是"外部喂 tick"模型，JS 提供毫秒时钟即可；需注意浏览器后台标签页的**节流**（Chrome 对后台 tab 定时器最低 1 次/秒，隐藏页更差）→ 后台标签页会推迟 1 Hz 责任证明，2 秒无控制进展会误判 Degraded。**对策**：页面用 Web Locks / Wake Lock、或接受"后台标签页降级断线重连"行为并在 UI 说明；这不改协议，只是驱动策略。

### 3.3 密钥与状态

- PSK 即 node 身份。此处“默认仅内存/可选 IndexedDB”是 2026-10-22 的研究建议，不能代表现状：截至后续实现记录，门户会将成功连接配置（含 PSK）写入同源 `localStorage`，扩展也可将 `wsnet.bgCfg`（含 PSK）写入 `chrome.storage.local`。这两种持久化均须按浏览器 profile、XSS/扩展权限和共享设备风险评估。
- 认证 nonce 存储、bindproof 一次性 nonce 均在 Hub 侧，浏览器 client 无持久化义务。
- 页面刷新 = 新会话。长连接体验依赖自动重连（现有 Degraded/重认证逻辑在引擎里，重连后新 session，流不恢复——与现有"进程重启旧会话失效"语义一致，§4.2）。

---

## 4. 跨域问题：分三层，各有各的解法

### 4.1 第一层：页面 ↔ Hub 的载体跨域（容易）

- **WS**：浏览器对 WebSocket 握手**不执行 CORS**，任何页面可以连任何 `wss://`；服务器是否校验 `Origin` 由部署决定（Hub 应校验允许的前端 origin，防止他人页面盗用你的 hub 资源）。
- **fetch（POST /m、GET /api/stream）**：跨域部署时 Hub 前端（nginx）需要回 `Access-Control-Allow-Origin` 等头并正确处理 preflight（bindproof/content-type 触发）。**更简单的做法：门户与 Hub 前端同域部署**（nginx 同一 origin 下同时挂门户静态文件与 `/ws`、`/m`、`/api/stream` location）→ 载体请求全部同源，CORS 整层消失。推荐同域部署，CORS 头只作为跨域部署的可选项保留。

### 4.2 第二层：被代理内容的跨域（核心难题，有成熟解）

被代理页面（如 `https://target.com`）的内容如果原样注入门户 origin，其内部的 fetch/XHR/链接会直接指向 target.com → 跨域被浏览器拦截或**绕过隧道直连泄漏**。解法是 web-proxy 生态的标准三件套（Ultraviolet/Scramjet 已验证）：

1. **Service Worker 拦截**：门户在同源 scope 注册 SW，拦截所有子路径请求（约定路径如 `/p/<编码后的目标 URL>`），把请求内容经 wsnet 会话送到 Hub 出口，将响应**合成为同源 Response** 返回。对被代理页面而言，一切请求都是同源的，CORS 不再触发。
2. **URL 重写**：返回的 HTML/CSS/JS 内的目标 URL 全部改写为门户路径；JS 动态构造的 URL 由 SW 侧兜底解析。编码规范直接采用 Ultraviolet 的 TOMP（已在生产 web-proxy 生态验证），不自造。
3. **Cookie/Header 模拟**：在 SW 内维护一个"目标域 → Cookie"的虚拟 jar；请求头按目标域重组；剥离浏览器自动附加的门户 cookie、`Origin`/`Referer` 等。目标站点的登录态得以工作（cookie jar 存 sessionStorage/内存，随会话失效）。

如实列出此方案的固有局限（设计上不承诺）：

- 被代理页面里 **`new WebSocket("wss://target/...")` 不经过 SW**（SW 不拦截 WS 握手）→ 需要把被代理页面的 WS URL 重写到门户自己的同源 WS 桥（`wss://portal/ws-bridge`），门户 JS 把它映射进 wsnet 会话、Hub 出口对目标做 WS 终结。可做，是独立工作项。
- WebRTC、geolocation、剪贴板等浏览器 API 会暴露门户 origin 或真实网络环境，无法完全仿真。
- 需要真实 origin/证书绑定的强安全站点（银行、SSO 硬绑）在重写代理下可能不可用——这是所有 web proxy 的共同边界，不是本方案的缺陷。
- 只代理 HTTP/HTTPS/WS（需求原文的"只能代理这类协议"在技术上正是这条边界，无法突破）。

### 4.3 第三层：门户自身的隔离（安全）

被代理内容运行在门户 origin 下，意味着它和门户 UI、SW、密钥代码**同源**。恶意目标页面可以攻击门户（读 PSK、劫持会话）。对策：

- 门户 UI 与被代理内容**分离 origin**：门户 UI 在 `portal.example`，被代理内容经 SW 呈现在独立子域（如 `s1.portal.example`，每会话随机子域），二者跨源隔离；SW 只注册在内容子域，通过 postMessage 与 UI 通信。
- 严格 CSP（内容子域禁 script-src 外源）、密钥仅存在于 UI origin 的内存。
- 这一层不是可选项：不做隔离，门户等于把 PSK 交给所有被代理网站。

---

## 5. 协议面改动评估

| 项 | 改动 | 量级 |
| --- | --- | --- |
| 线协议 framing/加密 | **不改**（载体编码原样复用） | 0 |
| 能力协商 | Auth capabilities 新增 `client.browser`（可选 `no.publish`/`no.relay` 语义即"只作为代理"），Hub 侧登记；严格未知能力拒绝机制（§4.1）天然支持新增 | 小 |
| Hub bindproof | 不改——fetch 自带头；不引入 cookie 凭据（会扩大 §4.4 的信任面） | 0 |
| Hub 出口 ACL | 复用现有 `connect_address`（`final="server"` 出口）与 `relay`/`connect_node_address`（via 出口），默认拒绝不变 | 0 |
| 部署 | nginx 挂门户静态文件 + CORS 可选项；Origin 校验列表 | 小 |
| 新组件 | wasm 包（crypto/protocol/transport/session 核心）、JS 驱动（WS/fetch 载体 + 时钟）、门户前端（SW + TOMP 重写 + cookie jar + WS 桥） | **主要工作量** |

定性：**协议零破坏，全部改动在 client 侧与部署侧**。设计原则里没有阻碍此项的条款；需要新增一条开发账任务（建议 R19），并在 §6.4 能力协商与 §9.3 ACL 语义中登记 `client.browser` 的"只代理"边界（Hub 拒绝其服务发布/relay 请求，与浏览器能力一致）。

---

## 6. 风险与诚实的边界

- **PSK 在浏览器内存中**：XSS 或恶意浏览器扩展可窃取。缓解：CSP、独立 origin 隔离、默认不持久化、支持短效 token 换会话（后续项）。
- **浏览器流量指纹**：载体编码与本机 client 完全一致（好事）；但 TLS 指纹是浏览器自己的——比 rustls 更像真浏览器，反而有利；HTTP 头序由浏览器控制，`user_agent` 配置项对浏览器 client 失效（以浏览器真实头为准，需要 hub 侧接受）。
- **后台标签页节流**会推迟 1 Hz 责任证明造成误断连：驱动层对策（Wake Lock / 重连），协议不用改。
- **性能**：加密走 WASM、流量多一次 base64（SSE 载体）与 SW 合成层，吞吐预期低于本机 client；16 KiB 分块 + WASM SIMD 后可接受，量化留待实测。
- **适用范围**：只能代理浏览器可消费的协议（HTTP/HTTPS/WS）；裸 TCP（SSH/RDP/游戏）代理不到网页 client 上——那是本机 Node 的职责，两者互补而非替代。

---

## 7. 业界先例

| 先例 | 与本需求的关系 |
| --- | --- |
| Tor Snowflake | "打开网页即成为代理节点"的成熟先例（WebRTC）；证明浏览器 client 的运维形态可行 |
| Ultraviolet / Scramjet / GUST | SW + URL 重写 + cookie jar 的完整工程方案（TOMP 编码规范），§4.2 的解法直接对齐 |
| noVNC / Apache Guacamole | 纯浏览器 WS 客户端承载二进制会话的长期生产验证 |
| websockify | WS↔TCP 桥接模式，对应 §4.2 的 WS 桥工作项 |

---

## 8. 分期建议

- **P1（协议闭环）**：wasm 包（crypto/protocol/transport/session）+ JS 驱动（WS 载体优先）+ 最小门户（地址栏 → hub 出口 fetch，仅文本类内容，无 SW）。验收：浏览器会话完成 Auth→Hello→Open→Data 闭环，1 Hz 责任证明稳定运行 10 分钟。
- **P2（真正可用的代理门户）**：SW + TOMP 重写 + cookie jar + 同域部署模板 + `client.browser` 能力登记 + Hub 侧"只代理"限制生效。
- **P3（补齐与加固）**：WS 桥、via 出口选择（复用现有 ACL）、内容子域 origin 隔离、Worker 线程加密、短效 token、后台标签页节流对策。
- **P4（扩展提权出口，2026-10-22 已决策）**：见 §10.5——MV3 扩展出口拨号臂 + 三层通信桥，解除"普通网页档"不可达限制。
- **明确不做**：SOCKS 入站、服务发布、裸 TCP 出口、EventSource 直连 `/api/stream`（fetch 流代替）、cookie 携带 bindproof。

## 9. 需要拍板的决策点

1. ~~形态确认：代理门户（形态一）~~ —— **2026-10-22 已决策：形态一（代理门户）+ 形态二（浏览器出口）同时采纳，出口 CORS 死结通过浏览器扩展提权解决，实施设计见 §10。**
2. 部署：同域（推荐，CORS 整层消失）vs 跨域（需 Hub 前端 CORS + Origin 校验）。
3. PSK 交付方式：用户粘贴 / 短效 token 换取 / IndexedDB 持久化（默认关）。
4. 是否接受"被代理强 origin 站点不可用"的边界（web proxy 通病；扩展出口下缓解，见 §10.3）。
5. 开发账立项编号（建议 R19）与设计文档落点（§4.4 能力协商、§9.3 ACL、新 §6.9 浏览器载体）。
6. **（新增，来自 §10）扩展分发方式**：Chrome Web Store 上架（需要开发者账号审核，用户安装门槛最低）vs 企业/私有分发（unpacked 加载或 CRX + 更新清单，适合受控环境）。建议先 unpacked 验证，再决定上架。

---

## 10. 决策落地：扩展提权出口（形态二正式设计）

**2026-10-22 用户决策：允许通过浏览器扩展提权。** 以下把附录 A 结论（纯 Web 原语无法出口任意站点）升级为正式方案：门户页继续作为 wsnet client（形态一的全部设计原样适用），另装一个 **MV3 浏览器扩展**，扩展在 `host_permissions` 豁免下代为发起对任意目标的请求，从而绕过 CORS——这是浏览器生态里唯一能合法越过同源策略的机制，且不破坏 wsnet 的任何协议假设。

### 10.1 组件划分

| 组件 | 职责 | 与 wsnet 的关系 |
| --- | --- | --- |
| **门户页 JS**（形态一原样） | 运行 wasm client，连接 Hub，持有 PSK；路由引擎判定目标走哪条出口 | 不变 |
| **扩展 background SW**（出口拨号臂） | 接收门户转发的拨号/数据帧，用豁免 fetch / WebSocket 实际请求目标，回传结果 | 相当于一个"浏览器内 exit" |
| **扩展 content script**（桥） | 只注入门户 origin；页面 ↔ SW 的消息中继（页面无法直接连 `chrome.runtime`） | 纯转发，不碰密钥 |
| Hub | 不感知出口在页面内存还是扩展 SW；流量特征不变 | **零改动** |

出口选择规则：目标命中现有路由 `via`/`final` 语义不变；新增一条隐式规则——路由落点为本机出口且目标是 http/https/ws 时，优先交扩展臂（若扩展在场），否则退回形态一受限出口（CORS 放行目标）。扩展不在场时门户仍完整可用，只是"普通网页"档不可达。

### 10.2 通信桥设计

三层转发，全程不落盘、不引入服务端：

```
门户页 wasm client
  │  window.postMessage（结构化克隆，同源内无跨域问题）
  ▼
content script（注入所有页面，只做中继；是否可拨号由 SW 的 origin 白名单决定）
  │  chrome.runtime.connect Port（扩展内部通道）
  ▼
background SW（豁免 fetch / WebSocket 实际拨号）
```

**为什么 content script 不能只在门户 origin 注入**：门户可能出现在任意 origin 上——公网 Hub 的 `/portal/`、`wsnet portal` 的 loopback、局域网地址、开发服务器。manifest 的 `matches` 是安装时写死的静态模式，**无法枚举未来会出现的 Hub 主机名**；窄匹配的实际后果是"扩展装了，但门户永远报 no extension"（2026-10-23 真实踩到，见 §10.7）。因此信任判断从 `matches` 移到了 SW 的运行时白名单，`content.js` 退化为纯中继：它仍会在未授权站点上回应 `ARM_PROBE`（页面需要知道"装了但没授权"而不是"没装"），但一个拨号帧也转发不出去。

帧封装沿用 wsnet 会话原语，JSON 信封 + base64 载荷起步（`chrome.runtime` 对二进制的支持各浏览器不一致，实测后再决定是否换 Uint8Array 直传优化）：

| wsnet 原语 | 桥帧 op | 扩展侧动作 |
| --- | --- | --- |
| `Open(stream, {addr})` | `DIAL` | http(s) → `fetch(url, {credentials:'omit', redirect:'manual'})`；ws → `new WebSocket()` |
| `Data` | `DATA` | 请求体续传（流式 body）/ WS frame 发送 |
| `Fin` | `EOF` | 请求体结束 |
| `Reset` | `RESET` | 中止 fetch / close WebSocket |
| 响应头/状态 | `META`（首帧） | status + headers 数组（结构化克隆可直接带） |
| 响应数据 | `DATA` | `response.body` reader 逐块回传 / WS frame |
| 断流 | `RESET` | SW 被杀或 fetch 异常时全流 RESET，客户端按既有重连逻辑处理 |

**SW 生命周期**：MV3 SW 空闲 30s 被杀。wsnet 的 1 Hz 责任证明 tick 天然把 SW 保活（每次消息都重置空闲计时器）——这是协议设计与 MV3 生命周期的意外契合，无需额外 keepalive hack。极端情况下（浏览器睡眠、SW 崩溃）所有未完流收到 RESET，会话层按既有 grace/重连语义恢复。

**cookie 混淆**：扩展 fetch 一律 `credentials:'omit'`，由门户层 cookie jar（§4.2）显式注入 `Cookie` 头——扩展豁免同样允许设置该头。目标站点看到的是干净的、门户管理的 cookie，不会泄漏宿主浏览器在该站点的登录态。

### 10.3 收益与安全模型

**相对纯 Web 出口的收益**（对照附录 A 原语排除表）：

| 附录 A 结论 | 扩展出口后 |
| --- | --- |
| no-cors 响应不透明 | ✅ 豁免 fetch 返回可读 body/headers |
| SW 不豁免 CORS | ✅ background SW 在 `host_permissions` 下豁免 |
| 普通网页档 ❌ | ✅ 任意 http/https 目标可读可写（含 openai 等强 origin API 与普通网页） |
| WS 仅 WS 目标 | ✅ 不变（WS 本来就通） |
| 私网/PNA 拦截 | ✅ 扩展不受 PNA 约束（内网目标也可达，注意默认仍应由 Hub ACL 管控） |
| 协议边界 | ⚠️ 仍限 http/https/ws——扩展同样没有原始 TCP；SOCKS 式全流量出口仍需本机 Node |

**服务流协议 v2（2026-10-24）**：早期实现只会发一行 `GET <url>\n`，于是出口只对 GET 有效——
请求体、方法、自定义头全部没有通道，而且响应在门户侧被 `TextDecoder` 转成字符串再转回去，
二进制目标（图片、gzip、wasm）必然损坏。现在：

- B → A：一行 JSON 后跟恰好 `body_len` 字节
  `{"method":"POST","url":"…","headers":{…},"body_len":42}`；`{"kind":"ws","url":"wss://…"}` 表示
  双向中继。裸 `GET <url>` 仍然接受（旧门户 ↔ 新出口节点不至于当场失联）。
- A → B：`{"status":…,"headers":[…]}\n` 后跟**原始字节**（不再过 UTF-8）。
- 扩展侧：`DIAL` 带 `body_len` 时**先停住**，等 `DATA` 累计够数才发 `fetch`（`body_len: 0` 立即发）；
  `onData` 对 ws 流直接 `ws.send`，`onEof` 对 ws 流关 socket。WS 的文本帧必须按 `string` 处理——
  `binaryType='arraybuffer'` 下 text frame 仍然给 `string`，当成 ArrayBuffer 会变成零字节。
- 门户侧：arm 帧按 `stream_id` 路由（`armStreams`），否则并发的两次出口调用会互相吃到对方的帧；
  `armCall` 只是 `armStream` 的一层收集器。
- 一个真实踩到的坑：`armStream.send` 用了 `b64()`，而 `main.js` 只定义过 `unb64()`。于是带 body 的
  请求**静默挂死**（Promise executor 抛错 → 无人回复），GET 却正常。现在 `serveThroughArm` 用
  try/catch 把驱动侧异常翻成 502，不再让调用方等到超时。

**验收**：`web/e2e/test-arm-protocol.cjs`（不经过 Hub，直接对内容脚本说 arm 协议）7 项全绿——
POST 的方法/头/体原样到达、256 字节二进制逐字节一致、WS 开流并回显；`web/e2e/test-exit-service.cjs`
（真实 Hub + 两个真 wasm 客户端 + 扩展）8 项全绿——POST 过服务流、二进制 256 字节、WS 双向帧。

**安全模型要点**：

- **授权的是 origin，不是"注入"**：扩展注入所有页面，但**能不能驱动出口由用户授予**。`chrome.storage.local` 里存一份 origin 白名单；`127.0.0.1` / `localhost` / `portal.local` / `::1` 视为"本机"隐式信任（那是用户自己的机器，`wsnet portal` 因此零摩擦），其余 origin 一律先拒绝，直到用户在扩展弹窗里点一次 "Trust this site"。弹窗读的是 `chrome.tabs` 给出的真实 origin，**不是页面的自述**——网页伪造不了。
- **未授权时只泄露"装了扩展"这一个比特**：`ARM_PROBE` 会得到 `{trusted:false}`，任何 DIAL/PAIR 都被拒（`PAIR` 只被记成一条"请求授权"，弹窗里可一键批准，用户不必自己去抄 origin）。这比"静默不响应"更可诊断：门户能直接告诉用户下一步该点哪里。
- **`externally_connectable` 不开放**：网页不得直呼扩展，只有注入的 content script 能桥接。SW 侧用 `port.sender.origin` 校验，且**校验在 SW，不在页面**。
- **PSK 不进扩展**：密钥与 wsnet 会话全部留在门户页内存；扩展只见桥帧，即使扩展被审出问题也不直接扩大密钥暴露面。
- **XSS 影响面扩大（必须正视）**：原 §4.3 中"门户 origin 隔离"是建议项，引入扩展后**升级为必须**——门户 XSS 现在能驱动扩展臂向任意目标发请求（等同浏览器内任意源请求能力）。落地要求：门户 CSP `script-src 'self'`（禁 inline/eval）、扩展桥加速率与目标域审计日志、wasm client 路由层保留 Hub 侧 ACL 兜底。
- **降级路径**：扩展缺位、或当前 origin 未被授权时，门户自动退回形态一受限出口，行为差异对 Hub 不可见。
- **授权可撤销**：弹窗里 `Revoke` 之后，`chrome.storage.onChanged` 让 content script 立刻重播状态，**已打开的页面不用刷新**就退回未授权。

### 10.4 协议面影响

与 §5 结论一致，**协议零改动**。出口能力在能力协商里表达：`client.browser` 之外，若扩展在场，门户 Auth 时可附 `exit.http`（覆盖全部 http/https 目标）与 `exit.ws` 子能力——Hub 据此在做 via/出口选择时把浏览器 client 视为与普通节点同档的出口候选。此为可选优化，不做也不影响功能（路由本就在 client 侧）。

### 10.5 分期更新（并入 §8）

- **P3 增补为 P4（扩展出口）**：MV3 扩展骨架（content script + SW + Port 桥）→ base64 帧桥 + DIAL/DATA/EOF/RESET → 豁免 fetch 流式回传（http 档验收）→ WebSocket 直连（ws 档）→ origin 白名单授权（§10.7 取代原"配对码校验"）→ cookie jar 显式注入贯通。验收：client A 经 Hub 经浏览器 client 出口访问强 origin API（如 api.openai.com）全响应可读；扩展移除后门户自动降级。
- 二进制桥优化、目标域审计日志、上架分发按 §9 决策点 6 推进。

### 10.6 实现落点（2026-10-23，端到端已打通）

- `crates/wsnet-web/`：协议核心编译为 wasm32 产物成功。`ClientHandshake` + `SessionCrypto` 复用 `wsnet_crypto`/`wsnet-protocol`/`wsnet_transport` 真实 crate；`wasm-bindgen` 0.2.128 绑定导出 `BrowserClient`（hex Auth 记录进出，与 Hub 的 WS 引导直接对接）。
- **端到端验证三层全绿**：
  1. 原生单测 6/6（握手 + 双向加密封装 + 方向隔离 + WS 载体 framing）。
  2. 原生 e2e：`tests/hub_handshake.rs` 起生产级 `wsnet_hub::Hub`，经真实 `GET /ws` 引导（`chat` 子协议，`{"t":"auth","d":"<base64>"}` 文本帧 → AuthOk 记录）完成认证；错 PSK 被 Hub 拒绝。
  3. **wasm e2e**：`web/e2e/run.sh` 起**真实 Hub 进程**（`wsnetd`），Node 22 加载 wasm 产物，经真实 WebSocket 完成 Auth→AuthOk→密钥派生，输出 `E2E OK: wasm core authenticated against a real Hub`。
- `web/portal/`：门户接入真实 wasm API（pkg-web 胶水，连接即握手）；`web/extension/`：MV3 出口臂（§10.2 设计）。
- 工程关键决策：`wsnet-session` 拆出 `registry` 特性（默认开）——`bind` 依赖 SQLite/Postgres 不能编 wasm；engine/recovery-budget 不再依赖 auth-store（ReplayWindow 搬入 `wsnet-limits`）后**无条件编译**，wasm 构建拿到完整引擎。
- **代理流量全通（2026-10-23，第二增量完成）**：
  - `crates/wsnet-web/src/session.rs`：轮询式 `SessionDriver`（engine 全同步 + try_recv 双队列 + 时间注入 tick），`wasm_bindings.rs` 导出 `session_start/hello/feed/poll_outgoing/open_address/send_data/fin/tick` 全套 API（`session_feed` 返回事件 JSON，Ping 自动回 Pong）。
  - **wasm32 Instant 替身**（`wsnet-session/src/instant.rs`）：`std::time::Instant` 在 wasm32 panic，引擎统一改用目标切换别名——原生零变化，wasm32 走 `Date.now()`（js-sys）。
  - **wasm e2e 代理流**：`web/e2e/test-proxy-flow.mjs` 对真实 Hub 完成 Hello→HelloOk(Ready)→Open(127.0.0.1 echo)→OpenResult Ok→Data 54 字节→echo 原样返回→Fin 往返，输出 `E2E OK: wasm core proxied real TCP traffic through the Hub`。
  - 关键坑：出站信封必须 `as_bytes().to_vec()`（普通 control 也带 `LiabilityStagedRelease` 租约，`into_vec` 会断言拒绝）；Auth/Hello 能力串需含 `recovery.challenge`+`transport.liability`（Hub 严格 Ready 门）。
- **浏览器实测全通（2026-10-23，第三增量）**：
  - `web/portal/session-link.js`：WebSocket↔引擎泵，**门户 UI 与 e2e 共用同一文件**（Node 22 原生 WebSocket 与浏览器同形；宿主注入 wasm 模块以吸收胶水差异）——门户 JS 逻辑被 `test-proxy-flow.mjs` 逐字节验证。
  - 门户 UI 接全链路：node_id 注册校验（未注册 id 被 Hub 以 code=1000 干净关闭）、代理面板（host/port + 原始请求 → Hub 出口流 → 目标回包展示）。
  - **CSP 与 wasm**：`script-src 'self'` 会静默阻止 wasm 编译（`instantiateStreaming` 违反 CSP）；门户补最小权限 **`'wasm-unsafe-eval'`**（不放开 eval/inline）。此坑只有真实浏览器能暴露。
  - 真实 Edge 浏览器验证：Connect → `ready (proxy active)` → 经 Hub 出口隧道发送 29 字节 → echo 目标原样返回（截图 `web/portal/portal-live.png`）。
- 构建/测试精确配方（含 wasm 脚枪清单：workspace `default-features` 继承陷阱、cargo 特性并集 vs mio、双版本 getrandom、i64↔BigInt、nodejs 胶水无 init）见 `web/README.md`。
- **A 作为出口臂全链路打通（2026-10-23，第四增量，§10 架构真正落地）**：
  - 拓扑与 §10 设计一致：页面 A（node `browser-1`）勾选"作为出口"后 `Hello` 携带 `ServiceRegistration{name:"web-exit",proto:Tcp,target:<label>}`；页面 B（node `b-2`）`Open(Service{browser-1,web-exit})`；Hub 只做密封帧中继，**出口拨号发生在 A 的浏览器里**（扩展 `host_permissions` 的免 CORS `fetch`），Hub 全程看不到明文也不拨目标。
  - `crates/wsnet-web`：`session_hello_exit` / `session_open_service` / `session_accept` / `session_reject` + `SessionEvent::Open` 事件化；`web/portal/session-link.js` 增 `openService()` 与 `onInboundOpen(info)`（`accept/reject/write/fin` + `onData/onEnd`）；门户一页两角色。
  - **实测**：`web/e2e/test-exit-node.cjs` 在同一个持久化上下文里开两个不同源的页面（`127.0.0.1` 与 `localhost`，各自独立 localStorage）作两个真实 wasm 客户端，A 侧加载 MV3 扩展并配对 → B 取回 `status 200 · 245 KB · text/html · title "Google"`；12 秒空闲后两侧仍 `ready`。截图 `web/portal/exit-node-A.png` / `exit-node-B.png`。
  - 四个只有实测才暴露的坑（已记入 `web/README.md`）：
    1. **服务 `target` 仍须是合法 `host:port`**——端口 0 被 `parse_target` 拒（`publish` 返回 Err，Hub 只留一条 WARN），表现为对端 `the publishing node has no live lease on this hub`。
    2. **严格责任门由宿主驱动**——AuthOk 后必须 `liability_activate(authok_caps, [])`，否则证明接收侧永不激活，每个挑战都回 `liability_inactive`，Hub 按自己的 12 秒界关会话（`the independent liability proof scope expired`），而两侧 UI 仍显示健康。另需 `liability_tick` 推进时钟 + 对 `LiabilityPing` 调 `liability_service_attestor`，且 tick 后必须冲刷出站队列（`session_tick` 只入队不发）。
    3. **内容脚本 `document_start` 抢跑**——出口臂的 `ARM_PRESENT` 早于门户模块脚本注册监听，改为页面主动 `ARM_PROBE` 探测若干秒。
    4. **Chromium 137+ 默认禁用 `--load-extension`**——须加 `--disable-features=DisableLoadExtensionCommandLineSwitch`，否则扩展静默不加载、出口臂永远配不上。
- **Hub 即分发点（2026-10-23，第五增量：发布形态收敛为单文件）**：
  - 决策：**只有一个产物**。`bins/wsnetd` 合并进 `bins/wsnet`（`wsnet hub check|serve|node add`），Hub 把门户、wasm 核心、扩展 zip、以及**它自己的可执行文件**一起从 HTTP 发出。分发 = 拷贝一个文件。
  - `crates/wsnet-hub/build.rs` + `assets.rs`：编译期把 `web/portal/**`（html/js/css/wasm）与 `web/extension/**` 生成 `&'static [Asset]` 表，`include_bytes!` 进二进制。**资源是表不是目录**——没有文档根、没有 `..`、没有符号链接可跟，静态站那套漏洞机制直接不存在。缺 wasm 只 `cargo:warning`（没门户的 Hub 仍是 Hub），路由回 404。
  - 路由：`/portal/`（`/portal` 308 跳转，否则页面里的 `./main.js` 会按根解析）、`/portal/*`、`/download/`（下载页）、`/download/wsnet`（`current_exe()` 读一次，`Content-Disposition` 带 host triple）、`/download/extension.zip`（手写 stored ZIP + CRC32，零依赖，固定 1980 时间戳保证可复现）。
  - **零拷贝预算**：资产体是 `Bytes::from_static`，发 12 MB 下载不分配。新增 `ResponseKind::Asset` 只计并发槽位（默认 8）、不计字节——"charge the maximum the holder may own" 的答案就是"它不拥有任何字节"。
  - `server.portal`（默认 true）：开着就是分发点、也就是可识别的 wsnet Hub；`false` 回到 §6.5 纯诱饵站。资产永远编在二进制里，开关只决定暴露。
  - 门户引导改成**分层合并**而不是四选一：origin 答"Hub 在哪"（页面在 `/portal/` 下即 `location.origin`）、fragment 答"我是谁"（`#node=&key=&psk=`，`#` 后从不发给服务器，读完 `replaceState` 清掉）、`/bootstrap.json` 答两者（loopback 的 `wsnet portal`）、`localStorage` 答"上次什么能用"。
  - `wsnet portal` 也改成默认从二进制内嵌资源服务（`--dir` 仅开发用），于是连本地门户都不需要 `portal/` 目录。
  - 实测：`web/e2e/test-hub-portal.cjs`（真实 Edge + release 二进制）——所有路由、wasm MIME、穿越 404、下载字节（wasm 与仓库 `cmp` 一致、PE 头、ZIP 中央目录）、页面从自身源站连到 `ready (proxy active)` 且 12 秒空闲存活。


### 10.7 出口臂的 origin 授权（2026-10-23，第六增量：真实部署暴露的必修缺陷）

**症状**：本机 Edge 已装扩展，打开已部署的 `https://wsnet.thas.cc:8443/portal`，面板仍然写
`no extension — run a TCP exit only`。

**根因不是扩展没装，也不是 CSP**：`web/extension/manifest.json` 的
`content_scripts.matches` 只列了三个写死的 origin（`*://portal.local/*`、
`http://127.0.0.1/*`、`http://localhost/*`）。公网 Hub 的 origin 不在其中，content script
从未注入，`ARM_PROBE` 永远没人回答，门户等 5 秒后落到超时文案。

这是**结构性**错误，不是漏配一个 hostname：manifest 的 `matches` 在安装时固定，
而"门户会出现在哪个 origin"由部署者决定（公网域名、局域网 IP、任意端口、http/https）。
靠往 `matches` 里加条目永远追不上，而且每加一条都在扩大注入面。

**修法**：把信任判断从**安装期的模式匹配**移到**运行期的 origin 白名单**。

- `content_scripts.matches = ["<all_urls>"]`，`content.js` 退化为纯中继，**不持有任何能力**。
- `background.js` 持有 `chrome.storage.local['wsnet.trustedOrigins']` 白名单：
  - `127.0.0.1` / `localhost` / `portal.local` / `::1` → 隐式信任（本机，`wsnet portal` 零摩擦）；
  - 其余 origin → 默认拒绝，所有 `DIAL` 回 `UNAUTHORIZED`。
- 授权手势放在**扩展弹窗**（`popup.html`/`popup.js`）：它运行在扩展上下文里，用
  `chrome.tabs` 读真实 origin，网页伪造不了。`PAIR` 被拒时该 origin 会被记成一条
  "Requested access"，弹窗里一键批准——用户不需要自己抄 origin。
- `chrome.storage.onChanged` 让 content script 在授权/撤销后立刻重播状态，**已打开的页面不用刷新**。

**必须同时修正的两个细节**（否则测试会骗人）：

1. **不要在信任状态未知时宣告**。`content.js` 起初在 `document_start` 就先 `announce()` 一次
   （`trusted` 还是 `null`），门户据此判定"装了但未授权"并发出一条 `PAIR` 申请；而回环 origin
   的申请又被自动批准，结果是**没人点过任何按钮却显示 "paired — CORS lifted"**。现在
   `trusted === null` 时只刷新、不回答；门户每 300 ms 重探一次，等一个来回是免费的。
2. **门户要把"装了但未授权"和"没装"分开说**。前者可操作（去弹窗点 Trust），后者只能去装扩展。
   文案因此分裂成三态：`extension present` / `extension present, but this site is not trusted…` /
   `no extension — install it from /download/extension.zip…`。

**验收**：`web/e2e/test-exit-trust.cjs`（真实 Edge，用本机**局域网地址**当非回环 origin，
正好复现公网部署的形状）9 项全绿——回环隐式信任、非回环被拒且不谎称"没装"、弹窗记录申请、
授权后**不刷新**即生效、授权后配对成功、撤销后立刻退回未授权。截图
`web/portal/exit-trust.png` / `exit-trust-popup.png`。

**代价（写下来以免忘记）**：扩展现在注入所有页面，因此 `<all_urls>` 的权限提示无法避免；
安全边界从"注入面"变成"白名单 + 用户在弹窗里的一次点击"。这个交换是值得的——注入面窄换来的是
"公网 Hub 永远用不了出口臂"，那不是安全，那是不可用。

**"pair" 现在的准确含义**（免得以后自己误解）：它**不是**密钥配对、**不是**认证，也**不出网**。
它只是门户页对扩展说一句"我这一页的出口臂已经起来了"，扩展回一句"知道了"——即**本机浏览器内部的
上岗确认**，用来把门户的按钮从"未就绪"翻成可用。真正的门是上面那个 origin 授权；`PAIR` 本身不授予
任何东西（`background.js` 里 `PAIR` 分支的注释写明了这一点），所以它可以被随便发。
页面上那个 6 位 hex `pair-code` 现在只是**界面装饰**（早期设计的"人工比对配对码"在授权手势搬到弹窗后
已无校验对象）；要么把它删掉，要么哪天真的做成"扩展显示码、门户输入码"，但那是额外的人机仪式，
不增加安全性——网页能读到自己页面上的码。

**pair 必须能被看见（2026-10-24 补）**：门户的 `paired` 只活在页面内存里，扩展弹窗原先只有
"信任 / 未信任"，于是**"已授权"和"真的在用"长得一模一样**——用户装了扩展、门户也连上了，
弹窗里却找不到任何关于配对的字样。现在：

- SW 按 **Port**（等价于按 tab，而非按 origin——同源两个标签页是两个独立的臂）维护一份内存态
  `{ tabId, origin, paired, since, dials, lastTarget }`，`ARM_STATE` 供弹窗查询（popup-only）。
- 弹窗新增 **Exit arm in this tab** 卡，三态：`not connected in this tab` /
  `connected, not paired yet` / `paired — this tab may dial`，并附已代理请求数与最近目标。
  只轮询这一行——整表重建会把手底下的按钮换掉，点击会丢。
- **撤销授权同时把该 origin 的臂标回未配对**：握手还在、权限没了，弹窗不能还说 `paired`
  （否则用户会以为还能用，而每次拨号都会被 `UNAUTHORIZED` 拒）。
- 既然 `PAIR` 不授予任何东西，门户在已信任 origin 上**自动**发一次（每页一次），不再要求点按钮；
  手动配对码 UI 退化成"非信任类失败时的重试入口"。

### 10.8 后台会话：标签页只是启动器（2026-10-24，第七增量）

**需求**：关掉标签页后会话要继续跑，标签页只负责"启动 / 改配置 / 看状态 / 管理"。

**为什么是 offscreen document**：

| 宿主 | 能不能活过标签页 | 有没有 WebSocket / WebAssembly / 定时器 | 结论 |
| --- | --- | --- | --- |
| 门户页 | 否 | 有 | 现状，关页即断 |
| MV3 service worker | ~30 s 空闲被回收 | 有，但**生命周期由浏览器决定** | 靠 1 Hz 责任证明"续命"是副作用，不是设计 |
| SharedWorker / Dedicated Worker | 随持有者 | 有 | 没有独立生命周期 |
| **offscreen document**（Chrome 109+） | **是** | **有（真文档：DOM、定时器、WebSocket、wasm）** | 采用 |

**结构**：`web/extension/offscreen.js` 跑的是**和门户同一套模块**（`web/portal/{session-link,arm,bytes,exit-service}.js`，
由 `scripts/build-wasm.sh` 复制到 `web/extension/shared/`）。没有第二份实现，因此修一个 bug 两边同时修好——
这一条是这次重构（把 `main.js` 拆成 `arm.js` / `exit-service.js` / `bytes.js`）的**唯一理由**。

**控制协议**：复用出口臂那条通道，不新开一条。页面发 `{op:'CTL', req_id, payload:{op, cfg?}}`，
扩展回 `{op:'CTL_REPLY', req_id, ok, status?}`。四个动作：

- `session.start`（带 `cfg`：hubUrl / keyId / nodeId / psk / exitService）——顺带把 cfg 存进
  `chrome.storage.local['wsnet.bgCfg']`；
- `session.stop`——停会话并 `closeDocument()`；
- `session.status`——返回 `{running, state, exitState, nodeId, log}`；
- `session.autostart`——`{on}` 存 `['wsnet.bgAutoStart']`。

理由：一条通道 = 一次信任判断。`CTL` 和 `DIAL` 走同一个 Port，`isTrusted(port.sender.origin)` 一次就够。

**四个必须踩准的坑（每一个都表现为"看起来在工作，其实没有"）**：

1. **`chrome.runtime.sendMessage` 会广播给所有扩展上下文**。SW 自己的 `onMessage` 收到
   `{target:'offscreen'}` 后会走 `default` 分支回一句 `unknown-op`，而**第一个调用 `sendResponse`
   的监听者就是唯一答案**——offscreen 文档永远收不到命令，SW 拿到的是自己的"未知操作"。
   修法：SW 的监听器对 `msg.target === 'offscreen'` **直接 `return false`**（不占用响应通道）。
2. **offscreen 文档就是扩展自己**，它的 Port origin 是 `chrome-extension://<id>`，不在白名单里，
   于是**后台会话的每一次 DIAL 都会被自己的 SW 拒掉**。修法：`isTrusted` 先认
   `chrome.runtime.getURL('')` 前缀——别的扩展 id 不同，所以精确比对 origin 就够，不需要额外开关。
3. **模块语法错误 = 没有监听器 = SW 只看到 `Could not establish connection. Receiving end does not exist.`**
   这个报错对定位毫无帮助。而且 `node --check file.js` **实测抓不到**（本次真的漏过去了：`const MAX_LOG`
   被声明两次，`--check` 报 "syntax ok"，浏览器里模块直接不执行）。所以别拿 `--check` 当模块检查用。
   修法：`web/e2e/check-modules.cjs`，用 `vm.SourceTextModule` 按**模块**语义解析 `web/**/*.js`。
4. **一个节点只能有一个会话**。交接顺序必须是**先放开再启动**：先 `link.close()`（页面放弃 node），
   再 `session.start`；反过来会出现同一 `node_id` 两个会话，Hub 随机挑一个，症状是"有时能用"。
   启动失败则页面**自动重连**回来，不能把用户留在"两边都没有"的状态。

**页面侧的两件事**：

- **收养**：重开门户时先 `session.status`；若同节点正在后台跑，**本页不连**，只显示
  `in the background` 并给一个 `Take over in this tab`（先 stop 再 connect）。否则就是坑 4 的翻版。
- **状态行合成**：`exitState` 会被 `exit-service` 每次请求的活动行覆盖（`served <url> -> 200`），
  后台没有标签页可看，所以 offscreen 把它合成为 `serving "web-exit" · <最近活动>`——"我在服务什么"
  永远在，"刚发生了什么"跟着走。

**关闭浏览器 = 全灭**，这是浏览器的硬边界，所以有 opt-in 的自动重启：`chrome.runtime.onStartup`
读 `wsnet.bgCfg` + `wsnet.bgAutoStart` 重新 `start`。PSK 因此落在扩展存储里——即便与门户 `localStorage` 同属一个浏览器 profile，扩展存储的权限/攻击面并不因此等同或消失；把 PSK 长期写入两处都扩大持久化风险。"自己开机就联网"这种事
不该背着人打开，所以默认关闭，门户上是一个复选框。

**验收**：`web/e2e/test-exit-background.cjs`（真实 Edge + 真 Hub + 双节点）21 项全绿，关键几项是
**真的把门户标签页关掉**之后：POST 带体、二进制、方法名都原样到达目标（证明是 offscreen 的臂在拨号，
不是缓存）；弹窗报 `running as "browser-1"`；重开门户不产生第二个会话；`Take over in this tab` 能把
会话搬回来并且目标仍可达。截图 `web/portal/exit-background.png` / `exit-background-popup.png`。

**仍未做**（诚实的边界）：Hub 重启后扩展后台会话不会自己重新建立，需 Stop/Start；这与原生 Node 的进程内 per-Hub supervisor 不同，后者可尝试连接重试，但也不提供进程崩溃后的自动重启；
浏览器退出时没有"会话正在后台运行"的持久提示；多标签页同时打开门户时只有第一个会收养，其余靠轮询收敛。

### 10.9 顺带修掉的一个真 bug：WS 出口在握手期丢帧

第七增量的回归里，`test-exit-service.cjs` 的 WebSocket 回显偶发失败：门户显示
`WS ws://… · stream 5` 之后再没有回帧。单独跑又通过，看起来像网络抖动。

**不是抖动**。门户在 `stream.opened`（Hub 接受流）之后立刻把面板交给用户，而**目标的 WS 还在握手**；
`background.js` 的 `dialWs` 收到 `DATA` 时只判断 `readyState === OPEN`，否则**静默丢弃**。
于是"调用方开流即发帧"这个再普通不过的用法，必然丢第一帧。

修法：`dialWs` 的 stream state 带一个 `queue`，`onData` 在 `CONNECTING` 时入队，`onopen`（发完 `META`）
后按序 flush。`CONNECTING` 状态下 `ws.send()` 本来就会抛，所以队列是唯一正确做法，没有"稍后再试"的选项。

**测试上的教训更重要**：原来的 `window.__armWs` 是在收到 `META` 之后才发帧，正好绕开了这个窗口，
所以它一直是绿的。现在加了 `window.__armWsEager`——`DIAL` 之后**不等任何事件**直接发帧，
`test-arm-protocol.cjs` 断言它回显 `first-frame`。凡是"时序错开才暴露"的丢数据，
靠重跑测试治不好，只能把那个时序做成用例。

### 10.10 映射服务：把本机 HTTP/WS 发布出去（2026-11-01，第八增量）

§10.2 的出口解决的是「对端说去哪儿，本浏览器就代它去」。它有个用不上的地方：**本机自己的服务**
也得由对端报出完整 URL，而且每次请求的目标可以不同——一个想长期暴露 `127.0.0.1:8080` 的人，
只能希望调用方写对地址。这一增量补上另一半：**映射**（USAGE §18）。

**语义差别一句话**：出口的目标由调用方给，映射的目标由发布者固定；调用方发的不再是
`{"method":…,"url":…}` 那条 JSON 行，而是普通 HTTP 请求字节。

#### 为什么不在调用方侧复用 `browser_exit.rs`

第一反应是让 `crates/wsnet-node/src/browser_exit.rs` 继续解析 HTTP（它已经会），把 URL 换成
服务 target 就行。否决它的理由有三条，任一条都足够：

1. **target 必须留在发布者本地。** 注册表里的 `target` 是 Hub 侧的数据；把
   `127.0.0.1:8080` 写进去等于让 Hub 和所有被授权方知道发布者的内网布局。现有的
   `browser-map:1` 占位标签避免了这件事，而"让调用方读 target"会把它加回来。
2. **`exit` 路径不产生 service 目的地。** §17.1 的三段门是「规则的 `match` 命中 + 端口白名单 +
   首字节是 HTTP/TLS」，而调用方访问映射服务时交上来的是 `Open(Service{node,name})`。
   要让 node 把服务目的地转成出口 fetch，就得改路由与 ACL 语义，而不是加一个模块。
3. **调用方可能也是浏览器。** 把逻辑放在调用方，等于规定"只有 wsnet node 能用映射服务"。
   放在发布者侧，任何能 `Open` 的客户端都能用，而发布者本来就只能承载 HTTP/WS。

所以映射的实现完全在浏览器里：`web/portal/map-service.js`。

#### 浏览器必须自己做的事

`exit-service.js` 之所以短，是因为 `browser_exit.rs` 已经把原始 HTTP 拆成了 JSON 行。
映射没有这个上游，于是这些必须在 JS 里做：

* **请求解析**：请求行 + 头（只认 CRLF），`Content-Length` 定 body。`Transfer-Encoding: chunked`
  直接 501——一次 `fetch` 只能发一段已知长度的 body，这是 API 的性质，不是偷懒。
* **URL 拼装**：`target` 去尾斜杠 + 路径；absolute-form 的请求目标原样使用（映射不是代理，
  不该替调用方改写成别的站点）。
* **响应构造**：状态行 + 头 + body，`Connection: close` 定界，`content-length` 按实际字节重算，
  丢弃 `content-encoding`（body 已被浏览器解压）。`HEAD` 保留目标的 `content-length`，否则
  那一个头就失去意义。
* **WS 握手**：`Sec-WebSocket-Accept` 用 WebCrypto 的 SHA-1 自己算——扩展臂里那个真
  `WebSocket` 不接受自定义握手，只能由我们回 101 再搬运。
* **WS 帧编解码**：客户端帧带掩码，要解；服务端帧不带，要封。分片在重组后才交给目标
  （一次 `send` 就是一条消息，拆开会让目标看到客户端没写过的边界）。

#### 注册接口：一次发布一份目录

`session_hello_exit(name)` 只能发一个服务，而"一个出口 + 三个映射"是正常用法，所以新增
`session_hello_services(specs)`，每项 `"<kind>\t<name>"`（`kind` 是 `exit` 或 `map`）。
用 tab 分隔而不是 JSON：wasm 侧没有 `serde_json`，为两段字符串引入一个解析器不值得。
旧方法保留为它的一元特例，`probe-liability.mjs` 之类的调用方不用改。

Hub 侧没有新概念：映射服务就是一个 `proto = tcp`、`target = "browser-map:1"` 的普通服务，
ACL 仍是 `connect_service`。**不是** relay，所以既不需要 `relay_allow` 也不需要 `relay_forward`。

#### 顺带修掉的一个真 bug：`info.write` 吞掉了已接受字节数

写 `map-service` 的背压重试时发现：`session-link.js` 的入站 `info.write` 调用
`session_send_data` 后**丢弃返回值**。引擎的返回值是"已排队字节数"，短写是流控背压而不是丢失。
丢弃它意味着任何调用方都只能认为"全写进去了"——出口路径因为一次写完、从不检查而侥幸没暴露，
但它同样会在大响应上静默截断。

修法是 `return` 那个计数，并在 `map-service` 里循环重试（yield 之后流控会随下一帧回来）。
`test-map-service.mjs` 用 200 KiB 的 POST 把这条路径变成断言。

#### 边界（不打算修的）

只有 HTTP/1.1 与 WebSocket；一次连接一个请求；3xx 在 `redirect: "manual"` 下是 opaque redirect
（状态 0、无头），只能报 502 而不是透传 `Location`；WS 消息类型统一成 binary；子协议不协商。
逐条原因见 USAGE §18.4——它们是浏览器 API 的形状，不是实现缺陷。
