# wsnet 使用指南

这份文档写给**想用 wsnet 上网、或者想把自己电脑上的服务分享给别人**的人。不需要懂 Rust，也不需要懂网络协议，照着做就能跑起来。

想了解内部原理、协议细节或开发状态，请看 [README](../README.md) 和 [设计契约](DESIGN.md)；这份文档只讲怎么用。

---

## 1. 这东西是干什么的

wsnet 是一个**代理工具**。它只有**一个程序**，用两种身份运行：

| 身份 | 跑在哪 | 干什么 |
| --- | --- | --- |
| Hub（`wsnet hub serve`） | 一台有公网地址的服务器 | 守在服务器上，等你的电脑来连 |
| Node（`wsnet run`） | 你自己的电脑 | 连上 Hub，在本地开一个代理端口给你用 |

同一个可执行文件既能当 Hub 也能当 Node——服务器上只需要放这一个文件，而且它会把这个
文件本身、浏览器客户端和浏览器扩展一起发出来（见下面「拿到程序」）。

连上之后，你的浏览器、命令行工具只要把代理指向本机的 `127.0.0.1:1080`，流量就会经过 Hub 出去。

它和普通代理的区别在于**换线路的方式**：wsnet 会同时准备几种看起来像正常网页请求的连接方式（普通 HTTPS 请求、服务器推送、WebSocket）。载体故障时，客户端可在同一个会话内尝试恢复或切换载体；这不同于客户端进程崩溃后的自动重启，也不保证每种故障都无需重连或重新认证。

还有第二个用法，很多人更需要：**把远端的一台机器上的服务，映射到自己电脑的某个端口**。比如公司电脑上跑着一个内部网站，你在家里 `curl http://127.0.0.1:18080` 就能打开它。这个叫 **Local Forward**，见[第 7 节](#7-进阶把远端服务映射到本地)。

### 它不做什么

说清楚边界，免得你白折腾：

- **不隐藏你的身份**。Hub 能看到你的流量内容（它不是端到端加密的翻墙工具）。
- **不保证一定不被识别**。它让流量长得更像普通网页访问，但没有任何工具能承诺"绝对不可识别"。
- **不代替应用校验证书**。访问 HTTPS 网站时，证书是**你的浏览器**在验，wsnet 只负责搬运字节，不会帮你跳过证书警告。
- **UDP 不保证实时**。游戏、语音、QUIC 这类对延迟敏感的流量，走可靠传输会有排队延迟。

---

## 2. 开始之前

你需要的：

1. **一台有公网 IP 的服务器**（最低配的云主机就够），装 Linux 或 Windows 都行。
2. **一台自己的电脑**，装 Windows、Linux 或 macOS。
   Windows/Linux 有历史运行记录，但本轮未复验；macOS 尚无构建或实跑验证，不应视为已验证支持平台。
3. **一个域名**（可选，但公网用强烈建议）。没有域名就只能用 IP + 自签证书，浏览器会报警告。

你**不需要**：

- 不需要改家里的路由器，也不需要开放任何入站端口（Node 是主动往外连的）。
- 不需要给服务器装数据库。单机部署用一个文件记认证记录就够了；只有多台 Hub 要共用一份记录时，才需要 SQLite 或 PostgreSQL（见[使用契约](USAGE.md) 3.3 节）。

### 拿到程序

如果你已经有一个编译好的 `wsnet`（Windows 上是 `wsnet.exe`），把它放到服务器上就行——
不需要别的文件。Hub 启动后会把**它自己这个文件**、浏览器客户端和浏览器扩展一起发出来：

```text
https://<你的服务器>/portal/           浏览器客户端（打开就能用）
https://<你的服务器>/download/         客户端文件 + 浏览器扩展下载
```

`/download/wsnet` 发的是**服务器自己那个文件**，所以 Windows 用户从 Linux 服务器下载会拿到 Linux 版。
想让别的平台也能直接下载，见 [4.5](#45-让别的平台也能从-hub-下载)。

如果要从源码编译，需要 Rust 1.88 或更新版本：

```bash
cargo build --release
# 产物在 target/release/ 下
```

---

## 3. 第一步：生成一把密钥

Hub 和 Node 之间靠一把共享密钥互相认证。**两边必须用同一把。**

在你的电脑上执行：

```bash
wsnet keygen --node client-a
```

屏幕上会打印一长串十六进制字符，像这样：

```
7f3a9c2e...（共 64 个字符）
```

这就是密钥。把它存成一个文件，比如 `client-a.key`，内容就是这串字符，不要有换行或空格。

> **重要**：这把密钥等于你家的钥匙。不要提交到 Git，不要贴在聊天工具里，不要写进日志。在 Unix 系统可用 `chmod 600` 限制权限；Windows 需按本机 ACL 单独配置，不能把 Unix 模式位当作 Windows ACL 保证。

密钥文件要在**服务器和你的电脑上各放一份**，内容完全相同。

---

## 4. 第二步：在服务器上启动 Hub

### 4.1 写配置文件

在服务器上建一个文件 `server.toml`：

```toml
[server]
hub_id = "hub-a"
listen = "127.0.0.1:8443"

# 可选：把认证记录存到磁盘，重启后旧的重放攻击窗口不会重新打开。
# 目录必须已存在且可写。Windows 上写 "C:/wsnet/auth-nonces.log"。
auth_nonce_store = "/var/lib/wsnet/auth-nonces.log"

# 允许哪些节点连进来。每个节点一行。
[[nodes]]
id = "client-a"
key_id = "a-1"
secret_file = "/etc/wsnet/client-a.key"

# 允许这个节点访问哪些目标。
# 下面这条等于"允许访问任何地址"——先跑通可以用，正式用请收窄。
[[acl]]
caller = "client-a"
action = "connect_address"
host_cidr = "0.0.0.0/0"
allow = true
```

几个要点：

- `listen` 默认只绑 `127.0.0.1`，**这是故意的**。Hub 不直接对外，外面由 nginx 或 Caddy 挡一层 TLS。
- `id` 必须和 Node 配置里的 `node_id` 一致。
- `key_id` 是给密钥起个名字，两边一致即可。
- ACL 是**默认拒绝**的：不写 `allow = true` 的规则，就什么都不让访问。
- `host_cidr = "0.0.0.0/0"` 意味着**这个节点可以访问任何 IPv4 地址**，包括你服务器的内网。跑通之后建议收窄成实际需要的范围，比如 `"10.0.0.0/8"` 或某个具体网段。要访问 IPv6 就再加一条 `host_cidr = "::/0"`。
- **ACL 按 `caller` 匹配，不会"顺带"覆盖别的节点**。给 SOCKS5 客户端开的规则，浏览器门户那个节点
  （`/portal/` 里填的 `node_id`）一条都享受不到，它得有自己的 `[[acl]]`。最典型的坑：服务器上用
  fake-ip 透明代理时 DNS 会返回 `198.18.0.0/15`，这属于保留段，只认显式 CIDR 规则——门户能连上、
  能看到 `ready`，但每次打开流都被 `egress refused a reserved address` 拒掉。补一条
  `host_cidr = "198.18.0.0/15"` 就好。

### 4.2 检查配置有没有写错

```bash
wsnet hub check --config /etc/wsnet/server.toml
```

没报错就说明语法和字段都合法。有错它会指出具体哪一行哪个字段。

### 4.3 启动

```bash
wsnet hub serve --config /etc/wsnet/server.toml
```

看到类似"listening on 127.0.0.1:8443"的日志就说明起来了。

想让它后台常驻，Linux 用 systemd，Windows 可以用 `nssm` 之类的工具把它注册成服务。

### 4.4 让外网能连上（公网部署必做）

Hub 只在本地监听，外面需要一层反向代理来做 HTTPS。用 **Caddy** 最省事，它会自动申请和续期证书：

```
a.example.com {
    reverse_proxy 127.0.0.1:8443 {
        flush_interval -1
    }
}
```

保存为 `Caddyfile`，执行 `caddy run`，把域名解析到服务器 IP 就行。

`flush_interval -1` 是让 Caddy 收到一点数据就往下转，不要攒着。服务器的推送通道靠这个才能实时工作。

用 nginx 的话，核心是这两条：

```nginx
location /m { proxy_pass http://127.0.0.1:8443; }
location /api/stream { proxy_pass http://127.0.0.1:8443; proxy_buffering off; }
location /ws { proxy_pass http://127.0.0.1:8443; proxy_http_version 1.1;
              proxy_set_header Upgrade $http_upgrade;
              proxy_set_header Connection "upgrade"; }
```

`/api/stream` 是服务器推送通道，**必须关掉缓冲**（`proxy_buffering off`），否则数据会被攒住不发。`/ws` 是 WebSocket，必须带上 Upgrade 头。

> **只想在局域网里试试？** 可以跳过这一节，把 Hub 的 `listen` 改成 `0.0.0.0:8443`，Node 的 `url` 写 `http://服务器内网IP:8443`。但这样流量是明文的，**不要用于公网**。

### 4.5 让别的平台也能从 Hub 下载

`https://a.example.com/download/wsnet` 发出去的永远是 **Hub 自己那个文件**——Linux 服务器发的是 Linux 版。要让用 Windows 的人也能直接下载，把那个构建放到服务器上，然后在配置里点名：

```toml
[[server.downloads]]
name = "wsnet-x86_64-pc-windows-gnu.exe"          # 同时是 URL 段和保存的文件名
path = "/opt/wsnet/downloads/wsnet-x86_64-pc-windows-gnu.exe"
summary = "Windows 10/11 (x86_64)"
```

它出现在 `/download/` 列表里，下载地址就是 `/download/<name>`。

几条规则：

- `name` 必须是**一个纯文件名**：不能有 `/`、`\`、`:`、`..`、空格，也不能叫 `wsnet` 或 `extension.zip`（那两个是 Hub 自己产的）。写错会在 `wsnet hub check` 时就报出来。
- 只有声明过的名字才能下载。路由是按名字生成的，不是按目录——没写进配置的文件，请求不到。
- `wsnet hub check` 会打印每个文件的大小；写成 `MISSING` 就是路径不对。
- **升级 Hub 时记得一起换这个文件**。`/download/wsnet` 不可能版本错配（它就是正在跑的那个二进制），但这里是你自己放上去的，Hub 不知道它是不是当前版本。

---

## 5. 第三步：在自己的电脑上启动 Node

### 5.1 写配置文件

建一个 `client.toml`：

```toml
[client]
node_id = "client-a"
socks_listen = "127.0.0.1:1080"

[[servers]]
hub_id = "hub-a"
url = "https://a.example.com"
key_id = "a-1"
secret_file = "C:/Users/你的用户名/wsnet/client-a.key"
priority = 1

[router]
final = "server"
```

要点：

- `node_id` 和 `key_id` 必须和 Hub 配置里的一致。
- `url` 只写协议和域名，**不要带路径**（`/m`、`/ws` 这些由程序自己拼）。
- `socks_listen` 默认 `127.0.0.1:1080`，只能本机用。要让局域网其他设备也能用，改成 `0.0.0.0:1080`，**同时必须**加 `allow_from = ["192.168.1.0/24"]` 这样的来源限制，否则等于给整个网络开了个开放代理。
- **Windows 用户注意**：TOML 里的反斜杠会被当成转义符。路径写成 `C:/Users/...`（正斜杠），或者用单引号包起来：`secret_file = 'C:\Users\...\client-a.key'`。

### 5.2 检查并启动

```bash
wsnet check --config client.toml
wsnet run --config client.toml
```

### 5.3 确认连上了

另开一个终端：

```bash
wsnet status
```

正常的话会看到类似输出：

```
daemon   : Running
node     : client-a
uptime   : 12s
hubs     :
  hub-a                Ready
counters :
  streams open      : 0
  forwards active   : 0
  services published: 0
  control requests  : 2
  bytes counters    : not wired (no carrier byte accounting in this build)
```

关键是 `hub-a` 后面写着 **Ready**。如果是 `Offline` 或 `Degraded`，说明连不上，跳到[第 9 节](#9-连不上怎么办)。

最后那行 `bytes counters : not wired` 是正常的——当前版本不统计累计流量字节，程序如实说明而不是拿 0 冒充。想看某个转发实际传了多少，用 `wsnet forward list` 里的 `flows=` 数字（连接数），或者在目标机器上统计。

### 5.4 日志在哪看

出问题时日志是最有用的东西。

**前台运行**：日志直接打在终端上，关掉窗口就没了。

**Linux 用 systemd**：写一个 `/etc/systemd/system/wsnet.service`：

```ini
[Unit]
Description=wsnet Hub
After=network.target

[Service]
ExecStart=/usr/local/bin/wsnet hub serve --config /etc/wsnet/server.toml
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

然后 `systemctl enable --now wsnet`，看日志用 `journalctl -u wsnet -f`。

**Windows**：把输出重定向到文件，例如：

```powershell
.\wsnet.exe hub serve --config server.toml *> hub.log
```

日志里几个值得注意的行：

| 日志里出现 | 意思 |
| --- | --- |
| `wsnet Hub listening; nginx is expected to terminate TLS ...` | Hub 起来了 |
| `carrier bound` | 节点成功绑定了一条线路（**默认级别看不到**，见下） |
| `discarded an envelope that did not authenticate` | 有认证失败——多半是密钥不一致 |
| `the carrier grace expired` | 线路断了 10 秒没恢复，会话已关闭 |
| `no control progress; treating the carriers as a black hole` | 连上了但对面没响应，正在尝试换线路 |

默认只打 `info` 及以上级别。想看更细的过程（包括每条线路是怎么绑定的），把环境变量 `RUST_LOG` 设成 `debug` 再启动：

```bash
# Linux / macOS
RUST_LOG=debug wsnet run --config client.toml
```

```powershell
# Windows PowerShell
$env:RUST_LOG = "debug"; .\wsnet.exe run --config client.toml
```

`debug` 模式下日志会很多，排查完记得改回去。

---

## 6. 第四步：让应用走代理

Node 起来之后，本机就有了一个标准 SOCKS5 代理，地址 `127.0.0.1:1080`。

### 命令行

```bash
curl --socks5-hostname 127.0.0.1:1080 https://example.com
```

**一定要用 `--socks5-hostname`，不要用 `--socks5`。** 区别是：前者把域名交给远端解析，后者在本地解析成 IP 再发出去。本地解析会泄露你在访问哪个网站，而且遇到 DNS 污染就直接失败了。

### 浏览器

推荐装一个代理切换插件（Chrome/Edge 用 SwitchyOmega，Firefox 用 FoxyProxy），新建一个情景模式：

- 协议：`SOCKS5`
- 地址：`127.0.0.1`
- 端口：`1080`
- **勾选"代理时使用 SOCKS5 做 DNS 查询"**（不同插件叫法略有差异，找带 DNS 的那个选项）

不要改系统全局代理，用插件按需切换更灵活。

### 其他软件

任何支持 SOCKS5 的软件都行（Telegram、Git、SSH 的 `ProxyCommand` 等），填 `127.0.0.1:1080`，协议选 SOCKS5。

---

## 7. 进阶：把远端服务映射到本地

这是 wsnet 比普通代理多出来的能力，也是很多人真正需要的那部分。

场景：公司电脑（节点 `office-pc`）上跑着一个内部管理页面 `127.0.0.1:8080`，你在家想访问它。

### 7.1 发布方：告诉 Hub 我这儿有个服务

在 `office-pc` 的 `client.toml` 里加：

```toml
[[services]]
name = "admin"
proto = "tcp"
target = "127.0.0.1:8080"
```

重启 Node。这表示"我发布一个叫 `admin` 的服务，指向本机的 8080 端口"。

注意：**发布不等于授权**。谁可以访问，还要在 Hub 的 ACL 里写。

### 7.2 Hub：授权谁能访问

在 `server.toml` 里加一条（`home-pc` 是你在家那台电脑的 `node_id`）：

```toml
[[acl]]
caller = "home-pc"
action = "connect_service"
node = "office-pc"
service = "admin"
proto = "tcp"
allow = true
```

重启 Hub。

### 7.3 访问方：在本地开一个口子

在你家的电脑上执行：

```bash
wsnet forward add \
  --name office-admin \
  --listen 127.0.0.1:18080 \
  --node office-pc \
  --service admin \
  --proto tcp \
  --hub auto
```

现在打开浏览器访问 `http://127.0.0.1:18080`，就等于访问公司那台机器的 8080 了。

整条路径是：

```
浏览器 → 127.0.0.1:18080 → 家里的 Node → Hub → 公司 Node → 127.0.0.1:8080
```

### 7.4 管理这些转发

```bash
wsnet forward list          # 看有哪些，以及当前状态
wsnet forward remove office-admin
```

状态含义（就是 `forward list` 里显示的那个词）：

| 状态 | 意思 |
| --- | --- |
| `Bound` | 本地端口开好了，但还没确认对面在不在线 |
| `Ready` | 一切正常，可以连 |
| `Degraded` | 线路出问题了，正在尝试自动恢复 |
| `Offline` | 对面的节点或服务不在线 |
| `Denied` | 权限不够，检查 Hub 的 ACL |
| `Error` | 本地配置或端口有问题 |

> **注意**：用 `wsnet forward add` 加的转发**只存在内存里，重启 Node 就没了**。想长期保留，写进 `client.toml` 的 `[[forwards]]` 段：
>
> ```toml
> [[forwards]]
> name = "office-admin"
> listen = "127.0.0.1:18080"
> proto = "tcp"
> hub = "auto"
> via = []
> destination = { type = "service", node = "office-pc", name = "admin" }
> ```

---

## 8. 用浏览器当出口（门户 + 扩展）

有些场景拿不到原始 TCP，只有浏览器：想借别人的家庭网络出口、想从内网机器发起请求、想用某个只在那台机器上登录过的站点。wsnet 的做法是**让浏览器自己成为出口节点**——请求在浏览器里用扩展发出，Hub 只中继密封帧，看不到明文也不拨号。

这条路线需要两样东西：**门户页**（Hub 自带，`<你的服务器>/portal/`）和**浏览器扩展**（Hub 也自带，`/download/extension.zip`）。两者都由 Hub 分发，不需要另外找安装包。

### 8.1 装扩展

1. 下载 `<你的服务器>/download/extension.zip`
2. 解压到一个**不要删除**的目录（浏览器每次启动都从这里读）
3. Chrome/Edge 打开 `chrome://extensions`（Edge 是 `edge://extensions`），打开"开发者模式"
4. 点"加载已解压的扩展程序"，选第 2 步的目录

扩展不上架商店是有意的：它需要 `host_permissions`，上架意味着一个长期维护的审核通道，而 Hub 分发已经足够。

### 8.2 打开门户并填写

浏览器打开 `<你的服务器>/portal/`，四个字段：

| 字段 | 填什么 |
| --- | --- |
| Hub URL | **留空**。页面在 `/portal/` 下会自动用当前源站的 `/ws` |
| key_id | 服务器上给这个节点配的 `key_id`，例如 `b-1` |
| node_id | 同一个 `[[nodes]]` 里的 `id`，例如 `browser-1` |
| PSK | 那把密钥的 hex（64 个字符） |

如果服务器是用 `wsnet hub node add` 加的节点，它最后会打印一条**带 `#node=&key=&psk=` 的门户链接**，直接打开那条链接就不用填了（`#` 后的 fragment 不随 HTTP 请求发送；页面读完会从当前地址栏移除，但这无法撤回已生成的截图、历史/同步副本等）。门户成功连接后会在同源 `localStorage` 持久记住配置（包括 PSK）；共享浏览器 profile 或同源脚本访问风险需自行考虑。

想当出口就**勾上 "act as an exit node"**，服务名保持 `web-exit`，再点 Connect。状态变成 `ready` 就说明隧道通了。

### 8.3 第一次在非本机地址上使用：授权这一个站点

扩展装好之后还要做一次授权。原因很实在：扩展能对任意目标发请求（这正是它有用的原因），所以**只有你亲口说过的站点**才能驱动它。

- 门户在 `127.0.0.1` / `localhost` / `portal.local` 上 → **自动信任**，`wsnet portal` 不需要这一步。
- 门户在公网域名或局域网地址上 → 第一次会显示：

  > extension present, but this site is not trusted — open the extension popup and click "Trust this site"

  点浏览器工具栏上的扩展图标，弹窗里会出现一条 **Requested access**，点 `Trust`；或者直接在 **This tab** 那栏点 `Trust this site`。

授权后**不用刷新**，门户会自己接上并显示 `paired — CORS lifted`。配对是自动的，不需要点任何按钮。

这时点浏览器工具栏上的扩展图标，弹窗里 **Exit arm in this tab** 一栏会写：

- `not connected in this tab` —— 这一页还没用过出口臂（门户没连上，或只是被信任但没在用）
- `connected, not paired yet` —— 臂连上了但还没完成握手
- `paired — this tab may dial` —— 这一页可以借你的浏览器发请求了，下面还会显示已经代理过几个请求、最近的目标是什么

这一栏是给你核对用的：**"已授权"和"真的在用"是两件事**，它显示的是后者。

想收回随时可以在弹窗里 `Revoke`，正在打开的门户会立刻退回未授权状态。

> 别把这一步当成可跳过的形式。授权等于"这个站点可以借我的浏览器对任意地址发请求"，而浏览器里其他站点没有这个能力。这也是为什么授权入口在扩展弹窗里、而不是页面上的一个按钮——网页伪造不了它。

### 8.4 让别的节点走这个浏览器出去

在**另一台**机器的门户（或同一个门户的另一个页面，用另一个 node_id）填好连接后，在代理面板里：

- exit node：出口那台机器上的 `node_id`，例如 `browser-1`
- service：`web-exit`
- URL：想访问的地址，例如 `https://example.com`
- method / body：GET 之外的方法会带上请求体；体里是 JSON 就自动标 `application/json`，否则 `text/plain`

点 fetch，响应会原样回到这个页面（显示状态码、**字节数**和 content-type，二进制也不会被当文本弄坏）。
Hub 侧仍然按 ACL 判断"这个出口能不能访问那个目标"，浏览器不绕过任何策略。

URL 填 `ws://` 或 `wss://` 就走 WebSocket：流会一直开着，面板下面多出"发一帧 / 关闭"两个按钮，
目标回什么就追加显示什么。注意出口的**协议上限**是 http/https/ws/wss——浏览器没有原始 TCP，
也没有 UDP，`mysql://`、`1.2.3.4:3306` 这类目标走不了（那要用原生 `wsnet run` 的 SOCKS5）。

### 8.5 关掉标签页也让会话继续跑

默认情况下，会话活在你打开的那个门户标签页里——**关掉标签页就断了**。想让浏览器长期当出口，
在门户的 **Run in the background** 面板里点 **Run in the background**：

1. 先把连接参数填好、点过 Connect（密钥、Hub 地址都在表单里）；
2. 点 **Run in the background**。会话（协议核心、到 Hub 的连接、出口服务）会搬进扩展的后台文档，
   这个标签页随即**放弃这个 node**，状态变成 `in the background`；
3. 这时可以关掉标签页。别的节点照常通过 Hub 找它，扩展弹窗里会显示
   `running as "browser-1"` 和它在服务什么；
4. 想拿回来，重新打开门户，点 **Take over in this tab**（先停后台，再在本页连上）；
   想彻底停掉，点 **Stop background session**，或者在扩展弹窗里点 **Stop**。

勾上 **restart it when the browser starts**，下次浏览器启动时会自动把会话拉起来——这样你只需要
在装好的第一天点一次。这个选项默认关闭，因为"浏览器一开就自动联网"应该由你决定。

几条要记住的边界：

- **一个 node 只能有一个会话**。所以门户在交接时会先放开自己；重开门户时如果发现同一个 node
  已经在后台跑，它**不会**再连一个，只会显示"在后台"并给你 Take over 按钮。
- **关闭浏览器 = 全灭**，这是浏览器的硬规则，没有绕过办法（自动重启就是为此存在的）。
- Hub 重启后，扩展后台文档中的会话不会自行重新建立，需 Stop 后再 Start。浏览器扩展 service worker/后台文档重启自动拉起配置是另一机制，仅在启用自启动时于浏览器启动触发。原生 Node 对每个 Hub 有进程内 supervisor，可在连接失败后尝试重新连接；这不等于 wsnet 进程崩溃/退出后的进程级自动重启。

---

## 9. 常见配置选项

大部分情况不用管，需要时查这张表。

### 换线路类型

```toml
[client]
carrier = "auto"   # 默认：普通 HTTPS 请求 + 服务器推送
# carrier = "ws"   # 全部走一条 WebSocket
# carrier = "post" # 全部走普通 HTTPS 请求
```

什么时候需要改：如果所在网络封了 `POST` 请求，改成 `ws`；如果封了 WebSocket，改成 `post`。

### 开启 UDP

默认**关闭**。DNS 查询、游戏、视频通话都走 UDP，需要的话显式打开：

```toml
[client]
udp_enabled = true
```

打开后 SOCKS5 支持 `UDP ASSOCIATE`，Local Forward 也可以写 `proto = "udp"`。

注意 UDP 走的是可靠传输通道，会有排队延迟，**不适合对实时性要求高的场景**（比如竞技游戏）。

### 允许局域网其他设备用

```toml
[client]
socks_listen = "0.0.0.0:1080"
allow_from = ["192.168.1.0/24"]
```

`allow_from` 是**必须**的，否则配置检查会拒绝。这是为了防止你不小心把代理开放给整个互联网。

### 用自签证书

```toml
[transport]
extra_ca_files = ["C:/wsnet/my-ca.pem"]
```

把你自己的 CA 证书加进信任列表。注意这是**追加**，不是替换系统信任根。

### 保持低调的额外选项

```toml
[transport]
padding_max_bytes = 256      # 给每条记录随机加点填充，默认 512（上限有界）；0 关闭
user_agent = "Mozilla/5.0 ..."  # 统一的 User-Agent，不设置则用内置的钉死 Chrome UA

[decoy]
enabled = true
allowed_origins = ["https://a.example.com"]
interval_min_secs = 2
interval_max_secs = 15
```

`[decoy]` 会让程序在空闲时访问同一个站点上的普通资源，让流量看起来不那么单调。默认关闭。

---

## 10. 连不上怎么办

按顺序排查，基本能定位。

### `wsnet status` 显示 Offline

1. **先确认 Hub 活着**。在服务器上 `curl http://127.0.0.1:8443/m`，如果连不上，说明 Hub 没起来或者崩了，看它的日志。
2. **确认域名解析对**。在你电脑上 `ping a.example.com`，看解析到的 IP 对不对。
3. **确认证书没问题**。浏览器打开 `https://a.example.com`，看有没有证书警告。wsnet **不会**帮你跳过证书错误，证书不对就一定连不上。
4. **确认密钥一致**。两边的 `secret_file` 内容必须逐字节相同。多一个换行、少一个字符都会认证失败。Hub 的日志里会有"认证失败"的记录。
5. **确认 `node_id` 和 `key_id` 对得上**。Hub 的 `[[nodes]]` 里写的 `id` 必须等于 Node 的 `node_id`。

### 显示 Degraded

线路断了一部分，正在自动恢复。通常 10 秒内会好。一直不好的话，检查反代配置——最常见的原因是 `/api/stream` 路径没关缓冲，或者 `/ws` 路径没配 WebSocket 升级头。

### 代理能用但很慢

- 检查 Hub 到目标网站的线路质量（Hub 的出口才是瓶颈）。
- 大文件下载慢是正常的，wsnet 的单条流有窗口限制。
- 如果只有 UDP 慢（游戏、视频通话），这是设计限制，见第 1 节"它不做什么"。

### 端口被占用

```
Error: address already in use
```

`1080` 或 `18080` 被别的程序占了。改 `socks_listen` 或 `--listen` 换个端口即可。

### 配置文件报错

```
Error: client.socks_listen: ...
```

错误信息会指出具体字段。`wsnet check --config 你的配置` 可以单独验证配置，不用启动。

### Windows 上路径报错

TOML 把反斜杠当转义符。要么用正斜杠 `C:/Users/...`，要么用单引号字面串 `'C:\Users\...'`。

---

## 11. 安全须知

这些不是可选的建议，是使用前提。

1. **只在你拥有或获授权使用的网络上用**。用它访问什么、绕过什么规定，责任在你。
2. **密钥当密码对待**。泄露了就等于别人可以冒充你的节点连上 Hub。怀疑泄露就重新 `keygen`，两边同时换掉。
3. **不要关 TLS 校验**。wsnet 没有提供关闭证书校验的开关，这是有意的。如果你在别处看到"加个参数就能跳过证书验证"的说法，那不是这个工具。
4. **默认只监听本机**。`127.0.0.1` 是有意的安全默认值。改成 `0.0.0.0` 之前，想清楚谁能访问。
5. **ACL 默认拒绝**。Hub 上不显式 `allow` 的访问一律拒绝，服务发布也不会自动授权别人访问。
6. **别把 Hub 直接暴露成明文 HTTP**。公网一定要套 TLS，否则密钥和流量都是明文过网。

---

## 12. 名词对照

文档里出现的词，用大白话解释一遍：

| 词 | 意思 |
| --- | --- |
| **Hub** | 服务器上那个程序（`wsnet hub serve`），负责中转 |
| **Node** | 你电脑上那个程序（`wsnet`），负责连接 Hub 并提供本地代理 |
| **载体 / carrier** | 连接用的"外壳"。可能是普通 HTTPS 请求、服务器推送，或者 WebSocket |
| **SOCKS5** | 一种通用的代理协议，大部分软件都支持 |
| **Local Forward** | 把远端服务映射到本地端口的功能 |
| **ACL** | 访问控制列表，决定谁能访问什么 |
| **PSK / 密钥** | Hub 和 Node 共用的那把钥匙 |
| **grace** | 线路断开后的宽限期，默认 10 秒，期间可以自动恢复 |
| **Ready / Degraded / Offline** | 连接状态：正常 / 降级恢复中 / 断开 |

---

## 13. 想了解更多

- [使用契约](USAGE.md)：完整的配置字段、ACL 规则、多 Hub、UDP 细节
- [设计文档](DESIGN.md)：协议、生命周期、安全模型
- [项目说明](../README.md)：构建方式、当前开发状态、已知限制
- [开发清单](DEVELOPMENT-PLAN.md)：各项功能的验收记录

---

## 附：多 Hub（可选）

如果你有不止一台服务器，可以让 Node 同时连多个 Hub，一个挂了自动换另一个：

```toml
[[servers]]
hub_id = "hub-a"
url = "https://a.example.com"
key_id = "a-1"
secret_file = "client-a-hub-a.key"
priority = 1

[[servers]]
hub_id = "hub-b"
url = "https://b.example.com"
key_id = "a-2"
secret_file = "client-a-hub-b.key"
priority = 2
```

`priority` 小的优先用。

要注意的是：**切换 Hub 只影响新连接**。已经在传输的下载、已经建立的 TCP 连接不会迁移过去，会直接断开。这是设计上的取舍——跨服务器迁移一个活跃的 TCP 连接在技术上做不到无感。

两台 Hub 上都要配置好同一个节点、同样的 ACL，否则换过去会连不上或者被拒绝。
