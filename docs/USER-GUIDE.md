# wsnet 使用指南

本指南适用于 **[wsnet v0.3.0 正式版](RELEASE.md#下载与校验)**。按你的情况选择入口。

- 自建 Hub 并接入第一台电脑，从[准备工作](#2-开始之前)开始，按第 3 至 6 节完成手动配置和收发检查。
- 管理员已提供 Hub 地址和注册用的闸门密钥，按[自助注册](RELEASE.md#24-闸门与自助注册)生成客户端配置，无需自己生成节点密钥。
- 已有可用的连接，参见[本地端口映射](#7-进阶把远端服务映射到本地)或[安装标准扩展](#81-装扩展)。
- 从 v0.1.0 或 v0.2.0 升级，先阅读[停机升级和回滚](RELEASE.md#71-升级和回滚)。

---

## 1. 工作方式

同一个 `wsnet` 程序可以用两种身份运行。

| 角色 | 命令 | 用途 |
| --- | --- | --- |
| Hub | `wsnet hub serve` | 在服务器上验证节点身份、检查权限并转发连接 |
| Node | `wsnet run` | 主动连接 Hub，并向本机应用提供代理或本地端口转发 |

本指南使用 SOCKS5 代理。连接成功后，把应用的代理地址设为 `127.0.0.1:1080`，即可通过 Hub 访问获准的目标。若只需访问另一台电脑上的某个服务，可改用[本地端口映射](#7-进阶把远端服务映射到本地)。

### 使用边界

- Hub 作为直接出口时能看到目标和明文应用数据。通过 SOCKS5 访问 HTTPS 时，证书由本地应用校验。只连接可信的 Hub。
- 网络中断后，客户端可以尝试恢复会话。Hub 重启后，应用需要重新建立连接。UDP 也会受到排队延迟影响。
- 真实网络中的抗审查效果尚未验证。

---

## 2. 开始之前

在服务器和客户端分别准备对应平台的程序。公网部署需要客户端可访问的 Hub 地址及受信任、与地址匹配的 TLS 证书。下面使用 Linux 服务器和域名 `a.example.com` 举例，操作时换成自己的域名和路径。Node 主动连接 Hub，无需在客户端开放公网端口。

### 拿到程序

1. [下载并校验](RELEASE.md#下载与校验)两端的发布包。解压后检查 `wsnet --version` 输出 `wsnet 0.3.0`。以下假设程序在 `PATH` 中。若在程序所在目录运行，Linux 和 macOS 使用 `./wsnet`，Windows PowerShell 使用 `.\wsnet.exe`。
2. 为 Hub 准备配置目录 `/etc/wsnet/` 和状态目录 `/var/lib/wsnet/`。运行账户需要能读取配置和节点密钥，并能写入状态目录。不要将密钥放入公开下载目录。
3. 如果从现有 Hub 的 `/download/wsnet` 取得程序，先确认平台匹配。该地址提供 Hub 自身的可执行文件。跨平台下载请使用正式发布包或管理员[单独配置的文件](#45-让别的平台也能从-hub-下载)。

启用门户后，可在 `https://a.example.com/portal/` 使用浏览器客户端，或在 `https://a.example.com/download/` 下载扩展。源码构建另见[本地构建](RELEASE.md#4-本地构建)。

---

## 3. 第一步：生成一把密钥

Hub 和 Node 通过同一把节点密钥认证。每个节点单独生成一把。以下命令用于 Linux 或 macOS，在私有目录执行一次。若文件已存在，先确认用途，避免覆盖已有密钥。

```sh
(umask 077 && set -C && wsnet keygen --node client-a > client-a.key)
```

在 Windows 上运行 `wsnet keygen --node client-a`，将标准输出的 64 个十六进制字符保存为纯文本文件 `client-a.key`，用文件 ACL 限制读取权限。

通过受保护的渠道把同一份密钥放到服务器的 `/etc/wsnet/client-a.key` 和客户端的私有目录。请勿在另一端再次生成密钥，也不要把密钥粘贴到聊天、日志或 Git 仓库中。

---

## 4. 第二步：在服务器上启动 Hub

### 4.1 写配置文件

在服务器上创建 `/etc/wsnet/server.toml`。下面的例子只允许 `client-a` 通过 Hub 访问公网 TCP 443 端口，供[第 6 节](#命令行)的 HTTPS 请求使用。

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

[[acl]]
caller = "client-a"
action = "connect_address"
proto = "tcp"
ports = [443]
allow = true
```

- Hub 监听本机 `127.0.0.1:8443`。公网访问通过[反向代理](#44-让外网能连上公网部署必做)接入。
- `id` 和 `key_id` 分别与客户端的 `node_id` 和 `key_id` 对应。
- ACL 按调用节点 `caller` 匹配，没有匹配的允许规则就拒绝。其他节点需要各自的授权。内网、回环等特殊地址须显式授权对应的 `host_cidr`，请仅授权确有需要的范围。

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

若使用 nginx，下方只展示原生客户端的三条载体路径。门户、下载与注册还需要转发各自的路径。请同时核对 [TLS 和超时设置](USAGE.md#31-hub)。

```nginx
location /m { proxy_pass http://127.0.0.1:8443; }
location /api/stream { proxy_pass http://127.0.0.1:8443; proxy_buffering off; }
location /ws { proxy_pass http://127.0.0.1:8443; proxy_http_version 1.1;
              proxy_set_header Upgrade $http_upgrade;
              proxy_set_header Connection "upgrade"; }
```

`/api/stream` 是服务器推送通道，**必须关掉缓冲**（`proxy_buffering off`），否则数据会被攒住不发。`/ws` 是 WebSocket，必须带上 Upgrade 头。

> 只在同一台机器上试用时，可保持 Hub 监听 `127.0.0.1:8443`，将客户端 `url` 设为 `http://127.0.0.1:8443`。不要把这一明文地址用于公网部署。

### 4.5 让别的平台也能从 Hub 下载

`https://a.example.com/download/wsnet` 发出去的永远是 **Hub 自己那个文件**——Linux 服务器发的是 Linux 版。要让用 Windows 的人也能直接下载，把校验过的 Windows 压缩包放到服务器上，再在配置中声明：

```toml
[[server.downloads]]
name = "wsnet-0.3.0-x86_64-pc-windows-msvc.zip"          # 同时是 URL 段和保存的文件名
path = "/opt/wsnet/downloads/wsnet-0.3.0-x86_64-pc-windows-msvc.zip"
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

在客户端创建 `client.toml`。将 `secret_file` 换成第 3 节的密钥绝对路径。Linux 和 macOS 可使用类似 `/home/alice/wsnet/client-a.key` 的路径。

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
- `socks_listen` 保持 `127.0.0.1:1080`，仅供本机应用使用。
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

确认 `hub-a` 处于 **Ready**，然后[发起一次 HTTPS 请求](#命令行)。如果显示 `Offline` 或 `Degraded`，请看[第 10 节](#10-连不上怎么办)。

`bytes counters : not wired` 表示当前版本没有提供累计字节计数。`wsnet forward list` 中的 `flows=` 统计连接数。要核对实际字节数，请在应用或目标端测量。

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

```sh
curl --noproxy "" --socks5-hostname 127.0.0.1:1080 --fail --show-error https://example.com/
```

Windows PowerShell 请使用 `curl.exe`。`--noproxy ""` 避免已有的代理例外让请求绕过 SOCKS5，`--socks5-hostname` 让出口解析域名。应收到目标页面且命令成功退出。如果 `Ready` 后请求仍失败，请检查 Hub 的出口网络、目标端口与该节点的 ACL。

### 浏览器

在浏览器的代理设置或可信的代理管理扩展中填写以下参数。

- 协议：`SOCKS5`
- 地址：`127.0.0.1`
- 端口：`1080`
- **勾选"代理时使用 SOCKS5 做 DNS 查询"**（不同插件叫法略有差异，找带 DNS 的那个选项）

本例仅允许访问公网 TCP 443 端口。请先用 HTTPS 页面验证。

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

浏览器出口通过扩展代其他已授权节点发起 HTTP 或 WebSocket 请求。请只在可信设备上运行，核对允许使用出口的节点和服务。仅使用第 6 节的原生 SOCKS5 代理时，无需安装扩展。

### 8.1 装扩展

1. 从自己的 Hub 下载 `https://a.example.com/download/extension.zip`，确认标准扩展版本为 `0.3.2`。请替换示例域名，使用旧扩展时重新安装新版。
2. 解压到一个**不要删除**的目录（浏览器每次启动都从这里读）
3. Chrome/Edge 打开 `chrome://extensions`（Edge 是 `edge://extensions`），打开"开发者模式"
4. 点"加载已解压的扩展程序"，选第 2 步的目录

### 8.2 打开门户并填写

打开 `https://a.example.com/portal/`。启用闸门的部署还需按管理员指引提供闸门密钥。

| 字段 | 填什么 |
| --- | --- |
| Hub 地址 | 使用门户根据当前来源填入的地址，或填写 `wss://a.example.com/ws` |
| key_id | 服务器上给这个节点配的 `key_id`，例如 `b-1` |
| node_id | 同一个 `[[nodes]]` 里的 `id`，例如 `browser-1` |
| PSK | 那把密钥的 hex（64 个字符） |

如果服务器是用 `wsnet hub node add` 添加的节点，该命令会打印含节点 ID 和密钥的门户链接模板。请替换为实际 Hub 地址。页面读取后会移除地址栏中的密钥参数，但浏览器历史、截图或同步记录仍可能保留副本。连接成功后，门户会在同源 `localStorage` 保存包括 PSK 在内的配置。请使用可信的浏览器配置文件，切勿公开链接。

在服务列表中启用一个类型为「出口」的服务，例如 `web-exit`。如果没有这一行，点击「+ 出口」添加。点击「连接」，在「本浏览器发布的服务」确认服务名。

### 8.3 授权门户站点

1. 在门户标签页打开扩展弹窗，核对来源。确认是自己的门户后点击「信任本站点」。`127.0.0.1`、`localhost`、`::1` 和 `portal.local` 默认受信任。
2. 若弹窗显示「已连接，尚未配对」，请等到显示「已配对——本标签页可以发起请求」再使用。仅授予站点信任并不能证明请求已成功。
3. 不再允许远端站点使用出口时，在扩展弹窗点击「撤销」。站点授权允许它借用该浏览器发起请求，请勿授权不熟悉的站点。

### 8.4 让别的节点走这个浏览器出去

使用另一个已获授权的节点连接 Hub，在「通过出口节点访问目标」中填写出口节点 ID（例如 `browser-1`）、服务名（例如 `web-exit`）、目标 URL、方法和可选的请求体，点击「通过出口请求」。

- 对 `https://` 或 `http://` 地址，检查返回的状态码和内容。
- 对 `wss://` 或 `ws://` 地址，连接建立后可以发送消息或关闭连接。浏览器出口不提供原始 TCP 或 UDP。

### 8.5 关掉标签页也让会话继续跑

默认会话随门户标签页关闭而结束。如需在关闭标签页后继续提供服务，请在已连接的门户点击「在后台运行」，确认扩展弹窗显示正在运行的节点 ID 后再关闭标签页。

- 重新打开门户，点击「在本标签页接管」可以接回会话。要结束后台运行，点击「停止后台会话」。
- 如需浏览器重新启动时自动恢复，请勾选「浏览器启动时自动恢复」。请仅在可信设备上保存凭据。
- 后台文档存活时，遇到可重试的连接故障会退避重连。若提示自动重连已停止，先检查 Hub 地址、凭据和服务状态。Hub 重启后，原有业务连接需要重新建立。

---

## 9. 常见配置选项

大部分情况不用管，需要时查这张表。

### 换线路类型

```toml
[client]
carrier = "auto"   # 默认：普通 HTTPS 请求 + 服务器推送
# carrier = "ws"   # 全部走一条 WebSocket
# carrier = "post" # 显式选择 POST 上行与 SSE 下行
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

### SOCKS5 监听地址

使用 `wsnet run` 时请保留 `socks_listen = "127.0.0.1:1080"`。非回环监听同时要求来源名单和 SOCKS5 用户名密码，v0.3.0 的 CLI 未提供后者的配置入口。仅添加 `allow_from` 仍会导致启动失败。其他设备可各自运行客户端并使用独立节点密钥。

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
4. **确认密钥一致**。两端 `secret_file` 应指向同一把节点密钥。部署启用闸门时还要检查闸门凭据，缺失或不匹配可能收到 404。
5. **确认 `node_id` 和 `key_id` 对得上**。Hub 的 `[[nodes]]` 里写的 `id` 必须等于 Node 的 `node_id`。

### 显示 Degraded

部分连接出现异常。若持续未恢复，请检查反向代理配置，例如 `/api/stream` 路径没关缓冲，或者 `/ws` 路径没配 WebSocket 升级头。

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
6. **公网部署请使用 TLS**。让 Hub 监听本机回环地址，在反向代理上终止 TLS，按[TLS 要求](USAGE.md#31-hub)配置并核验。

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

Node 可以连接多个 Hub。故障时可为新连接选择其他可用 Hub，已有连接不会迁移。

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
