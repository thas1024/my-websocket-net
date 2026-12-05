# HTTP 载体外观：应用层包装与边界（非反识别保证）

这份文档原来的版本把重点放在"流量形状"——突发节律、记录长度分布、心跳间隔。
那个方向是**第二层**，而且是次要的。真正决定"被看见时像不像一个站点"的，是
**单个请求/响应本身长什么样**：

- 方法、路径、请求头是否成套；
- 响应体的 `Content-Type` 与**语法**是否自洽；
- 缓存语义、长度是否说得通。

原因是：能看见这些的观察者（反代的 access log、TLS 终结点的 DPI、企业出口设备）
看到的是一笔一笔完整的 HTTP 交换，而不是聚合统计。一笔交换里出现
`Content-Type: text/javascript` 但 body 是随机字节，那一笔就废了，流量形状再像也
救不回来。

> 前提说明：TLS 端到端加密时这些都不被看见。本文件针对的是 **TLS 在上游被终结**
> 的场景——反代、CDN、企业网关、以及任何能读到明文的地方。

---

> **解释边界**：本文描述应用层 HTTP profile/模板/载体包装及其已实现配置，不是浏览器仿真、反识别方案或效果证明。合成模板具有合法语法，不证明其与真实站点行为、历史流量、TLS/TCP 指纹或任何审查者的分类器相符。配置存在和测试用例存在也不等于当前版本通过新一轮运行验收。

## 1. 正常站点里，这三类请求长什么样

### 1.1 静态资源

```
GET /assets/app.4f2a91c7.js HTTP/1.1
Host: example.com
Accept: */*
Accept-Encoding: gzip, deflate, br
Referer: https://example.com/
Sec-Fetch-Dest: script
Sec-Fetch-Mode: no-cors
Sec-Fetch-Site: same-origin
If-None-Match: "9c1f2a"
```

```
HTTP/1.1 200 OK
Content-Type: text/javascript; charset=utf-8
Cache-Control: public, max-age=31536000, immutable
ETag: "9c1f2a"
Content-Length: 48213
```

body 是**能被 JS 解析器解析**的文本。

### 1.2 埋点上报

```
POST /api/collect HTTP/1.1
Content-Type: text/plain;charset=UTF-8
Content-Length: 214
```

body 是合法 JSON，字段短、名字像统计事件（`sid`、`t`、`e`、`p`）。
`sendBeacon` 默认就是 `text/plain`，所以这个组合很常见。

### 1.3 聊天长连接

```
GET /ws HTTP/1.1
Upgrade: websocket
Sec-WebSocket-Protocol: chat
```

之后是**文本帧**，内容是 JSON：`{"t":"msg","d":"…"}`。

---

## 2. wsnet 现在长什么样

### 2.1 已经做对的

| 载体 | 请求 | 响应 / 帧 |
| --- | --- | --- |
| `/api/events` | `GET` 或 `POST`，`application/json` | `{"events":[{"p":"<base64>"}],"meta":{"v":1}}` |
| `/static/app.js` | `GET`，`text/javascript; charset=utf-8` | 完整 JS 文档，载荷在 `/*!build:v1:…*/` |
| `/static/app.css` | `GET`，`text/css; charset=utf-8` | 完整 CSS（`:root` 变量 + 三条真实规则），载荷在同一形态的注释里 |
| `/static/app.html` | `GET`，`text/html; charset=utf-8` | 完整 HTML 文档（`<!doctype>`、`<head>`、`<body>`），载荷在 `<head>` 的注释里 |
| `/m` 空轮询 | `GET /m` | 二进制批 |
| `/api/stream` | `GET /api/stream`，`Accept: text/event-stream` | SSE，`data:` 里是 base64，带 `x-accel-buffering: no` |

三个模板 profile 是**只读形态**：`GET` 拿自己的资源，写全部落在 `/api/events`。
一个站点读 `/static/app.css`、往一个 API 端点写，这是常态；反过来 `POST` 一个
样式表才是没人做过的动作。`transport_policy::uplink_carrier` 定这条规则
（`html`/`js`/`css` → `json`），`transport_policy::uplink_path` 给出上行路径，
`HttpTransport` 的 `poll_url()` / `uplink_url()` 分别取两条路径，
`the_template_profiles_write_to_the_api_path_and_keep_their_own_for_reads` 与
`the_downlink_poll_reads_the_profile_path_while_every_write_lands_on_the_api_path`
钉住两侧。

这五条由 `transport.profiles` 选择（`["json"]` / `["js"]` / `["css"]` / `["html"]`），
默认值是四个 HTTP 形态 profile 的集合（`json`/`html`/`js`/`css`）；它们是协议包装选项，不代表模拟特定网站人格或浏览器。`binary` 需要显式配置。三个模板 profile 的外壳由
`wsnet-transport::profile::TemplateProfile` 生成，四条性质各有一个测试钉住：

- `every_shell_looks_like_its_declared_type`：外壳里有 doctype / CSS 规则 / JS 语句；
- `the_shell_holds_exactly_one_delimiter_pair`：外壳不含第二个注释分隔符，
  "第一个 `open` 到第一个 `close`"因此无歧义；
- `base64_cannot_terminate_its_own_comment`：base64 字母表没有 `-` 也没有 `*`，
  载荷不可能提前关闭自己的注释；
- `no_encoded_body_names_this_software`：任何编码后的 body 里都不出现 `wsnet`。

标记本身也从 `wsnet:v1:` 改成了 `build:v1:` —— 一个离线可搜索的固定字符串是
伪装体里唯一能被无密钥检验的部分，它必须像一个打包工具会写的东西。

### 2.2 还有差距的

| 载体 | 请求 | 响应 / 帧 | 差距 |
| --- | --- | --- | --- |
| `/m` 双向 | `POST /m`，body 是封好的二进制记录 | 200，二进制批 | **body 是裸二进制，没有类型可言** |

`/w` 已经不在这里了。它现在是 `GET /ws`，子协议 `chat`，帧是文本
`{"t":"msg","d":"<base64>"}`（认证帧是 `{"t":"auth",…}`）。一条 `chat` 子协议的
WebSocket 是聊天站点的标配，路径与子协议都不再点名任何东西；帧体是 base64 的 JSON
字符串，落在 WebSocket 的 UTF-8 语义之内，而不是一段类型不明的字节。

`/api/stream` 曾经也在这一节里：SSE 的形态本身就是真实站点会用的（聊天、AI 流式输出、
通知推送都这么干），所以它只差一个路径名。现在它叫 `/api/stream`，与 JSON profile 的
`/api/events` 同命名空间——一个埋点上报加一个流式订阅，是带遥测的站点的常态，
和站点自己的 `/app.js`、`/style.css` 也不撞名。剩下的差距只有 `/m` 的上行二进制——
而 `/m` 只被 `binary` profile 用到，默认配置里没有它。

### 2.3 方法

空轮询走 `GET`，有上行记录走 `POST`。这不是为了好看：一个会话如果每次轮询都开一个
`POST`、body 是"零条记录"，那是任何真实站点都不产生的模式。`PostBody` 因此分成三个
变体，只有 `Poll`（零记录、零信封）会变成 `GET`；控制记录（责任门的心跳）仍然是
真实上行，仍然走 `POST`。

方法分开了，路径也分开了：`GET` 落在会话 profile 自己的资源路径
（`/static/app.js` 等），`POST` 一律落在 `/api/events`。所以一次抓包看到的是
"读一个静态资源 + 往一个 API 端点写"，而不是"往样式表里写"。两条请求各自的
`BindProof` 覆盖自己的方法与路径，互不可重放（§4.4 的 MAC 含 method 与 path），
换路径不损失任何认证强度。证明本身是单个不透明的 `Cookie: session=<base64>` 对，
不是自定义头——字段名不上线，观察者看到的是"一个带会话 Cookie 的请求"，而不是
一份自报家门的反重放结构。

响应也各按自己的路径编码：Hub 的 `serve_downlink` 用 `carrier_for_path(请求路径)`
框响应，所以 `GET /static/app.css` 回一份 CSS 文档、`POST /api/events` 回一份 JSON
文档，客户端的解码器跟着请求路径走，而不是跟着会话 profile 走。

`Accept` 也一并声明（`GET` 与 `POST` 都发，值是该路径的 `Content-Type`）：一个
`GET /static/app.css` 却不 `Accept: text/css` 的请求，是 §3.1 第 2 条说的
"自相矛盾的头组合"。


---

## 3. 目标形态

把载体帧装进"静态资源 / API"的外壳，**外壳里的载荷才是真实数据**。

| 用途 | 方法 | 路径 | Content-Type | body 形态 | 状态 |
| --- | --- | --- | --- | --- | --- |
| 下行批量 | `GET` | `/static/app.js` | `text/javascript; charset=utf-8` | 完整 JS 文档，载荷在保留注释里（base64） | 已实现 |
| 下行批量 | `GET` | `/static/app.css` | `text/css; charset=utf-8` | 完整 CSS，同上 | 已实现 |
| 下行批量 | `GET` | `/static/app.html` | `text/html; charset=utf-8` | 完整 HTML 文档，载荷在 `<head>` 注释里 | 已实现 |
| 上行 + 下行 | `POST` | `/api/events` | `application/json` | `{"events":[{"p":"<base64>"}],"meta":{"v":1}}` | 已实现 |
| 长连接 | `GET` | `/ws` | `101` | **文本帧**，`{"t":"msg","d":"<base64>"}` | 已实现 |

### 3.1 四条硬要求

1. **body 必须是该类型下的合法文档。**
   声称 `text/javascript` 就必须能被 JS 解析器解析；声称 `application/json`
   就必须是合法 JSON。否则一个 `JSON.parse` 就把它挑出来了——这比二进制更糟，
   因为二进制至少还是"未知"，语法错误是"明确的伪装"。

2. **头要成套。**
   只把 `Content-Type` 改成 JS、却仍然发 `Accept: application/octet-stream`
   或者不带 `Referer`/`Sec-Fetch-Dest`，是自相矛盾的组合，本身就是一个特征。

3. **缓存语义要自洽。**
   `immutable` + 长 `max-age` 只在 URL 带内容哈希时成立。我们的 body 每次都变，
   所以三条路：
   - **每次换 URL**（哈希随内容变）：最真实，但要把哈希算进 URL，且缓存会被
     打散；
   - **`no-cache`**：可缓存、用前必须校验。这是**当前实现**——对一份每次都
     不同的文档，它是唯一诚实的说法，也是普通动态页面的说法；
   - **`no-store`**：`"永不缓存的 JS"` 略怪但存在（个性化 bundle），
     留给了 API 形态的载体（`/m`、`/api/events`）。

   绝不发 `immutable`：它承诺"这个 URL 的字节永不改变"，而只有内容哈希 URL
   才配得上这个承诺。一个永不变的哈希配一个每次都变的 body，缓存会按承诺行事，
   客户端就会把旧载荷当成新载荷。

4. **长度要诚实。**
   `Content-Length` 必须等于实际 body 长度；base64 膨胀约 33%，要计入预算。
   批量预算 `MAX_POST_BATCH_BYTES` 是 256 KiB，`MAX_HTTP_BODY` 是 1 MiB，
   所以膨胀后仍在体内。

### 3.2 载荷编码方案对比

| 方案 | 膨胀 | 语法合法 | 备注 |
| --- | --- | --- | --- |
| base64 字符串字面量 | +33% | 是 | **推荐** |
| 十六进制字符串 | +100% | 是 | 太贵 |
| 二进制尾随在合法前缀后 | 0% | 否 | 解析器报错，等于自曝 |
| `/*# sourceMappingURL=data:…base64,… */` | +33% | 是 | 可作备选，注释里塞 base64 很常见 |

---

## 4. 代价（必须算清）

- **带宽 +33%**，上下行都算。这是最直接的成本。
- **CPU**：base64 编解码，相对 AEAD 可忽略。
- **协议版本必须升**：body 编码变了，老客户端会按二进制解析失败。没有兼容余地，
  只能靠版本协商或强制同版本（部署侧已经要求"客户端就是 Hub 自身二进制"，所以
  这个代价比一般项目小）。
- **`/ws` 从 binary 改 text**：帧体变成 `{"t":"msg","d":"<base64>"}`，帧上限跟着从
  `MAX_POST_BATCH_BYTES`（256 KiB）换成 `max_text_frame_bytes()`
  （`MAX_CARRIER_RECORD / 3 * 4 + 64`）——base64 膨胀后仍要装得下一条完整记录。
  浏览器侧因此不需要处理"半个 UTF-8 字符"：每一帧都是一个自足的 JSON 文档，
  分片由 WebSocket 层负责，业务层看到的永远是完整帧。协议版本因此从 1 升到 2：
  envelope 没变，但 v1 peer 会把文本帧当记录，在解码器深处失败——握手期拒绝才是
  正确的说法。
- **SSE 的 `data:` 已经是文本**，改造最小——它是最先能做对的载体。

---

## 5. 第二层：流量形状

上面做完之后，才是原来那份文档讲的东西：页面加载突发、记录长度双峰、心跳抖动。
它们的价值真实存在，但排在后面：

- 一笔交换做对了，一堆交换的形状不对 → 像"一个奇怪的 API"，不像代理；
- 一笔交换就不对 → 无论形状多像，都已经暴露。

所以本文件把"突发节律""双峰 padding""页面加载前缀"降级为第二阶段。

源码提供这两项机制：记录填充现在**默认开启**且有界（`padding_max_bytes = 512`，`0` 可关闭），`page_load_prefix` 仍**默认关闭**。填充会给每条新封装的记录增加上行字节，页面加载前缀会增加四次纯开销请求。2026-11-05 的真实二进制抓包为上行的固定尺寸现象提供了实测证据（182 条 POST 仅 9 种 body 大小），但本文件中的配置或测试并未证明其能规避任何具体观察者，不应称为有效规避；这里仅说明设计目标和行为。

- **双峰 padding**：`transport.padding_shape = "web"` + `padding_max_bytes`。
- **页面加载前缀**：`transport.page_load_prefix = true`。会话建立时先取一遍站点
  外壳——`GET /`、`GET /style.css`、`GET /app.js`、`GET /favicon.ico`——然后才发
  第一笔带凭据的载体请求。四条请求不带闸门密钥、不带 `BindProof`（站点是闸门外的
  公共面），带 `Referer`、`Sec-Fetch-Dest/Mode/Site` 与各自的 `Accept`，用与全会话
  相同的 `user-agent`；整组共享 3 秒预算，失败只是放弃。它修的是这个形状：

  ```text
  没有前缀：POST /api/events   ← 会话的第一笔交换就是一次已认证写入
  有前缀：  GET /  →  GET /style.css  →  GET /app.js  →  GET /favicon.ico  →  POST /api/events
  ```

  顺序是硬要求：浏览器先取文档，解析后才取子资源；一个先于文档出现的样式表，
  正是这个前缀要避免的那种异常。

---

## 6. 落地顺序

| 顺序 | 项 | 状态 | 说明 |
| --- | --- | --- | --- |
| 1 | profile 外壳改成完整文档，标记去掉产品名 | **完成** | `wsnet:v1:` → `build:v1:`；HTML/CSS/JS 各自是完整文档 |
| 2 | profile 路径改到站点命名空间 | **完成** | `/static/app.{html,js,css}`、`/api/events` |
| 3 | 缓存语义按载体分配 | **完成** | 静态形态 `no-cache`，API 形态 `no-store`，不发 `immutable` |
| 4 | 空轮询改 `GET` | **完成** | `PostBody::Poll` 是唯一走 `GET` 的变体 |
| 5 | SSE 路径改到站点命名空间 + 保持 SSE 文本 | **完成** | `/e` → `/api/stream`；`Content-Type`、`x-accel-buffering: no`、`Cache-Control: no-store` 原样 |
| 6 | `/ws` 文本帧 + 子协议名改成通用词 | **完成** | 帧是 `{"t":"msg","d":"<base64>"}`；子协议 `chat`；`PROTOCOL_VERSION` 2 |
| 7 | 上行路径与下行路径分离 | **完成** | 模板 profile 只做下行：`GET` 读自己的资源，`POST` 固定 `/api/events`；`Accept` 与路径成套 |
| 8 | 双峰 padding（第二层） | **完成，默认 Uniform 0–512 B；web 形状可选** | `transport.padding_shape = "web"` 切换双峰形状；`padding_max_bytes = 0` 才关闭 |
| 9 | 页面加载前缀（第二层） | **完成，默认关闭** | `transport.page_load_prefix = true`：会话建立前 `GET /` → `/style.css` → `/app.js` → `/favicon.ico` |
| — | 下行 URL 带内容哈希 + `immutable` | **不做** | 见 §3.1 第 3 条：body 每次都变，永久哈希是给缓存的假承诺 |

### 6.1 线上取证（2026-10-26，`wsnet.thas.cc`）

Hub 环回口抓包（`tcpdump -i lo "tcp port 18443"`），两条载体各一份：

**浏览器（`/portal/`，WS 载体）** —— 请求路径全集：
`/portal/`、`/portal/{style.css,main.js,session-link.js,arm.js,exit-service.js,bytes.js}`、
`/portal/pkg-web/{wsnet_web.js,wsnet_web_bg.wasm}`、`/api/peers`、`/ws`。
握手 URL 带 `?gate=<闸门凭据>`（该部署开了闸门；未开闸门时不带参数，其余字节不变。R1-d 后门户呈递的是 `/enter` 铸的 HMAC 票据 `<expiry>.<sid>.<tag>`，24 小时有效、逐次进入 fresh；部署密钥本身只出现在运维侧 `curl -u` 与 `/enter` 挑战），
协议头 `Sec-WebSocket-Protocol: chat`，101 回 `sec-websocket-protocol: chat`，
`User-Agent` 是浏览器自己的。帧全是 JSON 文本帧：`{"t":"auth","d":"…"}` 一次，
之后每秒一条 `{"t":"msg","d":"…"}`（责任证明轮次）。

> 这份取证记录于 2026-10-26，当时闸门握手用的是 `/api/carrier-token` 铸的一次性令牌；
> 令牌已随本次改动移除，上面两行写的是当前实现的形状，原始抓包不再逐字对应。

**原生 node（`profiles = ["json"]`，JSON 载体）** —— 请求路径全集只有
`POST /api/events`、`/`、`/api/peers`。经该隧道取 `https://wsnet.thas.cc/` 得 200 / 3821 B，
即 Auth → Ready → Open → Data → Fin 全通。

两份抓包里 `/m`、`/e`、`/w`、`/transport/*` 作为**请求路径**的出现次数都是 0。

**浏览器不走人格模拟**：人格 profile（`json`/`html`/`js`/`css`）只作用于原生 node 的
HTTP 传输层；浏览器页在浏览器里跑，用的是 WS 单 socket + `chat` 子协议 + 文本帧，
UA 由浏览器自己给，没有任何一处由 wsnet 伪造浏览器指纹。

## 7. 诚实边界

即使全部做完：

1. **证书与 SNI 是公开的**，域名本身就在那里。
2. **语义级 DPI** 仍可能认出"这个站的 JS 不该长这样"——我们能保证的只有
   "语法合法、类型自洽、头成套"，保证不了"和这个站的历史指纹一致"。
3. **TLS 指纹**（JA3/JA4）、TCP 行为不在应用层控制范围内，v1 明确不做。
4. **反向代理**会留下 `Server: openresty` 之类，这是部署选择。

5. **人格站点的内页不存在。** 四个人格模板（`forum` / `ai-relay` / `netdisk` /
   `cdn`）各自只有一页外壳（`index.html` + `style.css` + `app.js` + `favicon.ico`
   + `robots.txt` + `sitemap.xml` + `404.html`），但导航和 `sitemap.xml` 指向的是
   `/docs`、`/models`、`/pricing`、`/status`、`/b/http`、`/thread/2107` 这类内页。
   它们一律由模板自己的 `404.html` 作答——**一个站的每个导航链接都是死链**，这本身
   就比"少几个页面"更显眼。取舍是清楚的：每个内页都要真写内容，体积和编造成本按
   人格数乘起来。要么补齐内页，要么把导航改成页内锚点（`#routing`、`#limits`），
   并把 `sitemap.xml` 收敛到真实存在的路径。**当前是未收敛状态，记账在此。**

目标不是"不可识别"，而是**把每一笔交换做到"不引起注意"**。
