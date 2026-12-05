# 抓包证据说明（wsnet 客户端 → Hub，TLS 劫持）

生成时间：2026-11-03 08:15–08:18（本地）。本目录的文件是**证据**，不是结论。

## 怎么抓的

```
wsnet 客户端(本机, 0.2.0) --TLS--> tee :8443 --TCP--> mitm :8444 --TLS--> 真实 Hub
                                    (记录 TLS 记录层)      (终止 TLS, 记录明文 HTTP)
```

- 客户端配置里 `[[servers]] url = "https://wsnet.thas.cc:8443"` **未改**；临时把 `wsnet.thas.cc`
  在 hosts 里指到 `127.0.0.1`，并在 `[transport] extra_ca_files` 里加入测试 CA，使客户端愿意接受
  mitm 出示的 `wsnet.thas.cc` 证书（该证书由本地测试 CA 签发，SAN 只有这一个名字）。
- mitm 再向真实 Hub（`125.121.183.196:8443`，公网）另起一条 TLS，上游证书校验正常通过
  （`*.thas.cc`，Let's Encrypt）。
- 因此：客户端看到的名字、SNI、端口、ALPN 与生产一致；应用层认证（key_id/HMAC、BindProof）
  是端到端 HTTP 层的东西，不依赖 TLS 通道绑定，所以劫持后会话仍然成功（`state=Ready`）。
- 抓完后 hosts 与客户端配置已恢复，客户端以生产配置重新运行。

## 三个观察者视角

分析时请分别给出结论，因为三者的可见面完全不同：

1. **被动旁路观察者**（只看 TLS 记录，不解密）：能看 SNI、TLS 版本/套件、ALPN、证书、
   每条 TLS 记录的长度与方向、记录之间的时间间隔。看不到 HTTP。
2. **可解密的中间盒**（企业代理/自签根）：额外看到完整 HTTP/1.1 请求行、头、体大小、
   响应状态与头、请求节奏。
3. **流级分类器**（只看流特征）：连接数、每连接字节数、上下行比、包/记录大小分布、
   空闲期是否仍有固定节奏的写入。

## 文件

| 文件 | 内容 |
|---|---|
| `clienthello.jsonl` | 每条连接的 ClientHello 解析：SNI、ALPN、密码套件、扩展**顺序**、supported_groups、sigalgs、supported_versions、key_share、JA3 与 JA3-md5 |
| `hello-c*.bin` | ClientHello 的原始 handshake 字节（可独立复核解析） |
| `tls.jsonl` | 每条连接客户端侧与上游侧的协商结果（版本、套件、ALPN、上游证书主体/签发者、是否通过校验） |
| `wire.log` | 线上字节：`tcp_read` 是每次读到的字节数（近似 TCP 分段），`tls_record` 是解析出的 TLS 记录（type + 记录长度 + 含 5 字节头的总长），带毫秒时间戳与方向 |
| `http.log` | 解密后的 HTTP：`request`（请求行 + 全部头）、`response`（状态行 + 全部头）、`body_end`（该消息体字节数） |

`t_ms` 全部相对同一次抓包起点；`conn` 标识连接（`c*` 是 tee 侧连接号，`m*` 是 mitm 侧）。

## 抓包事实（供核对，不含判断）

- 5 条 TLS 连接，全部 TLSv1.3 / `TLS_AES_256_GCM_SHA384` / ALPN `http/1.1`，无客户端证书。
- 抓包窗口 62.1 s；上行 96,665 B、下行 103,911 B。
- HTTP 请求 135 条：`POST /api/events` 128 条，`GET /` 2 条，`GET /style.css` 2 条，
  `GET /app.js` 1 条，`GET /favicon.ico` 1 条，`GET /api/stream` 1 条（SSE）。
- 期间经 SOCKS5 代理了真实流量：两次页面取回（200）、一次 100 KiB 下载、一次 8 KiB 上传、
  一次小请求；出口是另一台机器上的浏览器门户节点。
- 客户端版本 0.2.0；默认 User-Agent 由版本号拼出。

## 覆盖故事（判断"像不像正常站点"时要对照）

- Hub 前面有一层 nginx（响应头 `server: openresty`），TLS 与 HTTP 由它转给 Hub。
- 该站点的伪装人格是 "ai-relay"：一个 AI 中继类站点，页面为 `index.html` + `style.css` + `app.js`，
  动态接口是 `POST /api/events` 与 `GET /api/stream`（SSE）。
- 客户端启动时会先"打开站点的壳"（`page_load_prefix`），再建立会话载体。

## 抓包本身的局限（不要让这些变成误判）

- mitm 只提供 `http/1.1`，所以协商结果固定为 http/1.1。**已单独验证**：直连生产 Hub 并同时提供
  `h2` 与 `http/1.1` 时，生产也只协商 `http/1.1`，所以这一层与生产一致。
- TLS 记录长度是记录载荷长度，不含 5 字节记录头；`tcp_read` 是应用层读到的块，不等于网卡上的
  报文边界（可能合并/拆分）。
- 时间戳来自用户态，含调度抖动；判断节奏时看趋势，不要对单点下结论。
- 这是"客户端→Hub"这一条腿。若流量还经过别的节点（如浏览器门户出口），那条腿不在本证据内。
