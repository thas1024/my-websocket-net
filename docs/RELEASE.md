# wsnet 发布与部署

**[v0.3.0 正式版](https://github.com/thas1024/my-websocket-net/releases/tag/v0.3.0) 已发布，可用于首次部署。** 首次安装请按下方步骤选包，再按[使用指南](USER-GUIDE.md#2-开始之前)配置 Hub 和客户端。已有 v0.1.0 或 v0.2.0 用户请先阅读[停机升级和回滚](#71-升级和回滚)。

## 下载与校验

按每台机器的操作系统和处理器分别下载。Intel 和 AMD 的 64 位机器选 x64，Apple 芯片选 ARM64。

| 系统与格式 | x64 | ARM64 |
| --- | --- | --- |
| Linux GNU（.tar.gz） | [x86_64](https://github.com/thas1024/my-websocket-net/releases/download/v0.3.0/wsnet-0.3.0-x86_64-unknown-linux-gnu.tar.gz) | [aarch64](https://github.com/thas1024/my-websocket-net/releases/download/v0.3.0/wsnet-0.3.0-aarch64-unknown-linux-gnu.tar.gz) |
| Windows MSVC（.zip） | [x86_64](https://github.com/thas1024/my-websocket-net/releases/download/v0.3.0/wsnet-0.3.0-x86_64-pc-windows-msvc.zip) | [aarch64](https://github.com/thas1024/my-websocket-net/releases/download/v0.3.0/wsnet-0.3.0-aarch64-pc-windows-msvc.zip) |
| macOS（.tar.gz） | [x86_64](https://github.com/thas1024/my-websocket-net/releases/download/v0.3.0/wsnet-0.3.0-x86_64-apple-darwin.tar.gz) | [aarch64](https://github.com/thas1024/my-websocket-net/releases/download/v0.3.0/wsnet-0.3.0-aarch64-apple-darwin.tar.gz) |

1. 下载所选压缩包和 [SHA256SUMS](https://github.com/thas1024/my-websocket-net/releases/download/v0.3.0/SHA256SUMS)。在下载目录中计算**压缩包**的 SHA-256，对照清单中同名文件的一行。若摘要不同，请停止安装并重新下载。
2. 解压后进入同名目录。Linux 或 macOS 执行 `./wsnet --version`，Windows PowerShell 执行 `.\wsnet.exe --version`。两端都应显示 `wsnet 0.3.0`。
3. 将程序放入 `PATH` 中的目录，或在后续命令中使用实际路径。每台机器只需一个可执行文件，配置、密钥和持久状态请单独保存。标准扩展 `0.3.2` 从已启用门户的 Hub 的 `/download/extension.zip` [安装](USER-GUIDE.md#81-装扩展)。发布附件 `extension-disguise.zip` 是单独的扩展变体。

以下命令分别以 Linux x64、Apple 芯片和 Windows x64 为例。选择其他架构时请替换文件名。

```sh
# Linux
sha256sum wsnet-0.3.0-x86_64-unknown-linux-gnu.tar.gz
# macOS
shasum -a 256 wsnet-0.3.0-aarch64-apple-darwin.tar.gz
```

```powershell
Get-FileHash -Algorithm SHA256 .\wsnet-0.3.0-x86_64-pc-windows-msvc.zip
```

## 验证范围

[主分支 CI](https://github.com/thas1024/my-websocket-net/actions/runs/52059151469) 与[发布工作流](https://github.com/thas1024/my-websocket-net/actions/runs/52059177803) 均对应提交 `ec7ee2f`。发布后从 GitHub 下载了全部 10 个附件，逐一核对摘要。六个原生包的归档内容、程序架构和内嵌 WASM 均与本次构建记录一致。

| 平台 | 运行验证 |
| --- | --- |
| Linux x64 | CI 端到端测试、内嵌资源与 Chromium 扩展测试。另用 GitHub 下载的正式包在本机验证首次安装、注册审批、传输、重启及撤销 |
| Windows x64 | CI 端到端测试、内嵌资源与下载校验 |
| macOS ARM64 | CI 启动程序并检查内嵌资源与下载 |
| Linux ARM64、Windows ARM64、macOS x64 | 已交叉编译并通过静态打包检查，未在目标机器运行 |

本次交付范围为首次部署。真实网络中的抗审查效果仍未验证。详细证据与范围见[交付记录](DEVELOPMENT-PLAN.md#当前决定)。

### 发布前核对内嵌资源

[普通 CI](../.github/workflows/ci.yml) 的 WASM 作业先移走仓库已有的生成物，再从源码重建，并单独传递浏览器核心的 SHA-256。Linux x86_64、Windows x86_64、macOS arm64 三个宿主编译作业各自启动本机程序，核对回环下载的程序、门户文件与标准扩展 ZIP。ZIP 必须符合预期文件清单，逐项通过 CRC 和内容比对。仅在比较 Windows 检出的门户源码与 Linux 生成的共享 JS 副本时统一换行符，下载物始终按原字节检查。

本地复现见[浏览器测试说明](../web/README.md#local-checks-from-the-repository-root)。复验时保留生成端摘要，不从下载结果反推期望值。各批次实际结论见[开发账 §0](DEVELOPMENT-PLAN.md)。

普通 CI 与标签发布共用[绑定生成](../.github/workflows/browser-bindings.yml)和[六目标打包检查](../.github/workflows/native-packages.yml)。每份压缩包包含带版本和平台目录的程序。[打包工具](../web/e2e/check_package.py)校验目标格式及架构、同一 WASM 的实际字节、归档目录及解包后程序摘要。Linux arm64、Windows arm64 和 macOS x64 为交叉编译，只做静态检查。Linux x64 还在临时 Chromium 中加载本次 Hub 下载并核验过的标准扩展，检验来源拒绝、授权、撤销以及回环 HTTP 和 WebSocket。此处不涉及生产部署。

普通 CI 不上传原生程序、不触发发布。标签或手工发布仍需单独授权。手工输入标签短名。发布前核对远端轻量或带注释标签最终指向的提交，拒绝异版和查询异常。仅手工触发允许使用新标签，目标固定为本次构建提交。上传时每份原生归档附上构建端生成的 SHA-256。收集时复核绑定包、核心摘要和六份原生归档的原始摘要，并再次检查归档成员、执行权限、架构和内嵌核心。全部成功后才生成 SHA256SUMS。摘要与归档一起传输，可检出损坏，不能替代独立签名。实际验收以同一提交的日志为准。R08 原调试模式与新增 release 模式的三次取样分别记录，均保留 100 ms 最大值判据。

普通 CI 还会传递整个 `wasm-bindings.tar.gz` 的 SHA-256。编译、单元测试和端到端作业解压前分别[检查归档](../web/e2e/check_bindings.py)，要求三个绑定目录各有四个生成文件，另有六个共享 JS 文件。缺件、重名、额外文件、空文件、链接或摘要不符都会阻止解压，避免检出目录里的旧副本掩盖缺件。此处的 18 个 CI 文件与 Hub 下载的 16 个标准扩展 ZIP 文件分开核验。

---

## 1. 两种角色，一个二进制

```bash
wsnet run   --config client.toml     # 客户端：SOCKS5 进，wsnet 出
wsnet hub serve --config server.toml # Hub：认证、租约、中继、HTTP/WS/SSE
```

两者是同一个文件。`wsnet hub serve` 在 `/download/wsnet` 提供启动时读取的**当前 Hub 可执行文件镜像**（`std::env::current_exe()`）。这让该路由提供的文件与运行中的 Hub 来自同一可执行文件，但不保证 `server.downloads` 中的外置平台文件、门户缓存或所有组件同步更新；升级后需按部署流程重启 Hub 并核对实际下载物。

| 使用方式 | 所需组件 |
| --- | --- |
| 本机 SOCKS5 | `wsnet`、客户端配置及节点密钥。开启部署闸门时还需闸门密钥 |
| 浏览器作为出口 | Hub 门户、节点凭据与标准 MV3 扩展。首次使用远端门户时，核对站点地址后在扩展弹窗点击「信任本站点」 |

详见[扩展安装与授权](USER-GUIDE.md#81-装扩展)。

---

## 2. 接入 Hub

### 2.1 Hub 侧：`wsnet hub node add`

```bash
wsnet hub node add --config /etc/wsnet/server.toml \
                   --id laptop-1 --allow-connect-address --write
```

已注册的节点再次添加会返回错误，原配置和密钥保持不变。首次添加时执行以下操作。

- 生成节点密钥文件，默认使用 `<node>.key`。节点名为 `gate`、`admin` 或 `client-admin` 时使用 `<node>.psk`，忽略大小写。新密钥在 Unix 上创建时权限为 `0600`，Windows 上继承目录 ACL。
- 添加前按 Hub 启动规则读取所有静态节点的密钥。发现缺失或格式错误时停止，请先修复原配置。仅沿用未分配的 64 位十六进制节点密钥。即使显式指定了 `--secret-file`，也拒绝复用已配置的管理密钥、闸门密钥（含覆盖配置）或其他静态节点的密钥。
- 打印 `[[nodes]]` / `[[acl]]` 片段
- `--write` 追加到配置后**立刻重新加载校验**，不通过就回滚
- 打印对端可用的两种接入方式：`wsnet init` 命令，以及**一条门户链接**

`--allow-connect-address` 允许该节点连接公网地址。仅需访问特定端口时，可省略该参数并按[入门示例](USER-GUIDE.md#41-写配置文件)手动配置 ACL。命令输出包含节点密钥，请在私有终端操作，避免保存或转发完整输出。

将生成的节点密钥通过受保护的渠道交给客户端。静态配置变更后需安排 Hub 重启，现有连接会中断。

### 2.2 节点侧：`wsnet init`

```bash
wsnet init --hub https://a.example.com --node laptop-1 --key-id laptop-1 \
           --secret ./laptop-1.key --out ./wsnet-client
```

- 公网请使用 `https://`。`wsnet init` 会把 `wss://host:port/ws` 转成 `https://host:port`，把 `ws://host:port` 转成明文 `http://host:port`。
- `init` 与 `enroll` 的 `--hub-id` 默认为 `hub-a`。Hub 配置了其他 `hub_id` 时，请显式指定同一个值。
- 先用 `ClientConfig::from_toml` 校验，再写入密钥和配置。校验失败时即使传了 `--force` 也不会改写密钥。输出目录中的密钥与待写入的值不同时，默认拒绝覆盖。仅在明确需要替换时使用 `--force`。
- 密钥三种来源：`--secret <文件>`（沿用 Hub 给的）、`--psk-hex <hex>`、都不给则本地生成

### 2.3 浏览器侧

使用 Hub 分发的门户登录。以下是含密钥的链接格式，请通过受保护的渠道传递，避免将完整链接写入日志。作为浏览器出口时还需[安装并授权扩展](USER-GUIDE.md#81-装扩展)。

```text
https://<hub>/portal/#node=laptop-1&key=laptop-1&psk=<64 hex>
```

- **门户由 Hub 提供**：`/portal/`、`/portal/main.js`、`/portal/pkg-web/*.wasm` 全部内嵌在
  `wsnet` 里，`application/wasm` 正确，路径穿越在结构上不可能（资源是一张编译期生成的
  静态表，不是文件系统根目录）
- **Hub URL 从来源推导**：页面发现自己在 `/portal/` 下，就知道 Hub 是 `location.origin`，
  自动填 `wss://<同源>/ws`。链接里不需要 `hub` 参数——Hub 本来也不知道自己的公网 URL
- **密钥走 fragment**：`#` 之后的部分浏览器**从不发给服务器**，也不进 Referer；页面读完
  立即从当前地址栏移除，避免后续复制地址栏继续携带；这不能撤回已截取的截图、已记录的历史/同步记录或其他先前副本
- **零输入连接**：有 `psk` 就自动连，`localStorage` 会持久保存连接配置（包括 PSK；同源作用域），
  下次打开尝试复用；其可读性/持久性由浏览器 profile 和同源脚本安全边界决定，不是仅内存密钥。没 `psk` 就只预填表单，等粘贴

`wsnet portal`（本地静态服务 + `/bootstrap.json`）仍然保留：它是**开发/离线**路径，
一个 loopback-only 的 bootstrap 文件让页面打开即连，不需要 fragment。

---

### 2.4 闸门与自助注册

管理员已开通注册并安全交付 `gate.key` 时，可在客户端执行以下命令。等待批准期间保持客户端运行。

```sh
wsnet enroll --hub https://a.example.com --gate "@gate.key" --out ./wsnet-client --wait 300
```

1. 默认复用输出目录中的 `identity.txt`。首次申请时尝试从硬件标识派生节点 ID，无法读取时生成新 ID。也可用 `--node` 指定 ID。
2. 管理员核对申请并批准。客户端领取一次性交付的节点密钥，写入受限文件并生成 `client.toml`。在 Windows 上请限制输出目录的 ACL。
3. 执行 `wsnet check --config ./wsnet-client/client.toml`，成功后执行 `wsnet run --config ./wsnet-client/client.toml`。确认[连接和实际收发](USER-GUIDE.md#53-确认连上了)。

撤销会阻止后续认证。已经认证的会话仍可继续传输，需立即断开时应另行终止现有会话。

以下为管理员在 `server.toml` 中启用闸门、持久化注册状态和本机管理端的示例。闸门、管理端和节点须使用各自独立的密钥。

```toml
[server.gate]
key_file = "/etc/wsnet/gate.key"

[server.enroll]
enabled = true
state_file = "/var/lib/wsnet/enroll.json"

[server.admin]
listen = "127.0.0.1:18444"           # 独立端口、独立密钥；对外就配 allow_from
key_file = "/etc/wsnet/admin.key"
allow_from = []                      # listen 不是 loopback 时必填，运行期强制
```

启用闸门后，客户端须提供闸门密钥才能访问受保护的路径。缺失或错误的凭据会在会话认证前得到 404 响应。节点仍需用自己的 PSK 完成认证。默认 `protect_portal = true`，门户和下载也受保护。

手动接入时可给 `wsnet init` 添加 `--gate "@gate.key"`。程序将闸门密钥写到输出目录中的 `gate.key`，并在客户端配置中引用 `gate_file`。

---

## 3. Hub 即分发点：路由与边界

`server.portal = true`（默认）时，Hub 多出这几条路由：

| 路径 | 内容 | `Content-Type` | 缓存 |
|---|---|---|---|
| `/portal/` | 门户首页 | `text/html; charset=utf-8` | `no-cache` |
| `/portal/main.js` 等 | 驱动 / 样式 / wasm 胶水 | `text/javascript` / `text/css` | `no-cache` |
| `/portal/pkg-web/wsnet_web_bg.wasm` | wasm 协议核心 | **`application/wasm`** | `no-cache` |
| `/download/` | 下载页 | `text/html` | — |
| `/download/wsnet` | **Hub 自己的可执行文件** | `application/octet-stream` | `no-store` |
| `/download/extension.zip` | 浏览器扩展（stored ZIP） | `application/zip` | `no-store` |
| `/download/<name>` | 其它平台的构建，由 `server.downloads` 逐个声明 | `application/octet-stream` | `no-store` |

四个刻意的设计决定：

- **`no-cache` 而不是 `max-age`**：门户的 wasm 核心必须和发它的 Hub 同版本，缓存下来的
  上一版会讲上一版协议。升级后浏览器自动重新拉。
- **`application/wasm` 是功能性的**：任何别的类型都会让
  `WebAssembly.instantiateStreaming` 拒绝编译，报错还完全不指向服务器。
- **下载是 `no-store`**：下载是一次性的，重新下载必须拿到当前这版。
- **响应体是 `Bytes::from_static`**：资产已在二进制只读段中，并以静态 Bytes 响应；这描述资产持有/响应构造方式，不足以证明端到端网络栈零拷贝。资产预算只管并发槽位（默认 8），不管字节——"charge the maximum the holder may own"在此只描述该响应实现的持有语义。

`/download/<name>` 是唯一一个**不是** `from_static` 的下载：其它平台的构建在磁盘上，
用 `ReaderStream` 边读边发，一个 17 MB 的下载在进程里只占一个 chunk。它同样只计槽位不
计字节——理由没变，只是"它拥有多少"从"零"变成了"一个 64 KiB 的读缓冲"。

### 3.0 发布其它平台的构建

`/download/wsnet` 提供与运行中 Hub 相同平台的程序。需要分发其他平台的包时，先核对[发布附件](#下载与校验)，再配置 [其他平台下载项](USER-GUIDE.md#45-让别的平台也能从-hub-下载)。Hub 只为声明的文件名创建下载路由。升级时请同步更新外置文件并复核下载内容。

### 3.1 关掉它：`server.portal = false`

```toml
[server]
hub_id = "hub-a"
portal = false          # 回到 DESIGN §6.5 的纯诱饵站
```

这两件事是真的互斥的：一个发 wsnet 客户端的 Hub，**按定义**就是一个可识别的 wsnet Hub；
一个不发客户端的 Hub 当不了分发点。选择权在运维，不在构建——资产永远编在二进制里，
开关只决定暴露不暴露。

---

## 4. 本地构建

[本地脚本](../scripts/release.sh)构建当前主机平台。请先准备[原生构建环境](../README.md#从源码构建)、Rust 的 `wasm32-unknown-unknown` 目标和与 [Cargo.lock](../Cargo.lock) 中 `wasm-bindgen` 版本一致的 `wasm-bindgen-cli`。脚本默认离线，首次需要下载依赖时设置 `WSNET_OFFLINE=0`。

```bash
bash scripts/release.sh             # release
bash scripts/release.sh --debug     # 快，未优化，布局相同
```

脚本按以下顺序构建主程序。

1. `bash scripts/build-wasm.sh` —— 编 wasm32 + 跑两次 `wasm-bindgen`
   （`pkg-web` 给浏览器，`pkg` 给 e2e）。**必须在前**：`crates/wsnet-hub/build.rs`
   要把 `web/portal/**` 编进去，核心缺失时它只发一条 `cargo:warning`（一个没有门户的
   Hub 仍然是个 Hub），产物就会悄悄少一个页面。
2. `cargo build --profile release -p wsnet` —— 唯一的二进制。

`build.rs` 会内嵌四个目录：`web/portal/**`（浏览器客户端）、`web/extension/**`（扩展 zip）、
`web/admin/**`（管理页）、`web/site/<name>/**`（站点人格，见 DESIGN §6.5）。四个都是「改完必须重编」——
它们是编进二进制的，不是运行时读盘的。新增一个站点人格 = 在 `web/site/` 下新建一个目录，**并**把名字加进
`wsnet_config::SITE_TEMPLATES`；只做前者，模板存在但没人能选，`crates/wsnet-hub` 的测试会直接失败。

本机构建产出 `release/wsnet-<版本>-<目标平台>`，Windows 程序带 `.exe` 后缀。有 Node.js 时脚本还会调用扩展变体构建工具。GitHub 的[发布工作流](../.github/workflows/release.yml)会为六个目标分别打包并生成校验清单。

---

## 5. 历史实测记录（2026-10-23；非当前复验）

Hub 自托管门户的端到端验证（`web/e2e/test-hub-portal.cjs`，真实 Edge + 真实 Hub 进程）：

```text
ok   /portal/ is served — status 200
ok   /portal redirects to /portal/ — 308 → /portal/
ok   the wasm core is served — status 200
ok   the wasm core is typed application/wasm
ok   the core is a wasm module
ok   traversal /portal/../etc/passwd is refused — status 404
ok   the client download is served — status 200
ok   the client download is a real binary — 345866418 bytes
ok   the client download carries a filename — attachment; filename="wsnet-x86_64-pc-windows-gnu.exe"
ok   the client download is an executable image
ok   the extension archive is served — status 200
ok   the archive is a ZIP / contains manifest.json, background.js, content.js
state      : ready (proxy active)
hub field  : ws://127.0.0.1:18701/ws (derived from the page origin)
ok   the fragment is cleared after use — http://127.0.0.1:18701/portal/
ok   the session is still ready after 12 s idle — ready (proxy active)
E2E OK: the Hub served the portal, the wasm core, the client and the extension;
        the page connected from its own origin
```

（原始测试输出中的 `345866418` 字节对应 **debug** 二进制，与本节标题不符；记录另称 release 为 `17,544,283` 字节 ≈ 17 MB，即 `release/wsnet-0.1.0-x86_64-pc-windows-gnu.exe`。保留两项历史数值，不将 debug 文件大小冒称 release 产物。）

下载物本身也验过字节：`curl /portal/pkg-web/wsnet_web_bg.wasm` 与仓库里的文件
`cmp` 一致；`extension.zip` 用 Python `zipfile.testzip()` 通过、三个文件 CRC 正确。

### 5.1 三个被校验步骤抓出来的 bug

- `wsnet hub node add --write` 是"追加 → 重新加载 → 失败即回滚"。开发时它真的触发过一次
  回滚（追加的路径没转义），配置文件被原样还原。
- `wsnet init` 是**先校验再落盘**。`canonicalize()` 在 Windows 返回 `\\?\C:\…` 逐字路径，
  TOML 没有对应转义——这个错误在写文件之前就报了出来，没有留下半配置目录。
- 门户从 Hub 加载时，fragment 只带 `node/key/psk` 不带 `hub`，最初的四选一引导链
  （`applyBootstrap() || servedBootstrap() || remembered()`）直接返回了一个 `hubUrl` 为空
  的对象，页面永远停在 `idle`。现在改成**分层合并**：来源各答各的问题（origin 答"Hub 在哪"、
  fragment 答"我是谁"、bootstrap 答两者、localStorage 答"上次什么能用"），后者覆盖前者，
  每个来源只贡献自己真正有的字段。

### 5.2 已部署的 Hub（`wsnet.thas.cc:8443`）

单文件模型上线后的第一次真实升级：远程 Hub 从旧的 `wsnetd serve` 换成了
`wsnet hub serve`，二进制 `/usr/local/bin/wsnet`（Linux x86_64；2026-10-24 后台会话版为
`17,627,392` 字节），systemd 单元 `wsnet.service`，仍只监听 `127.0.0.1:18443`，
openresty 在前面终止 TLS（`location ^~ /` 全量转发，所以 `/portal/`、`/download/`
不需要额外配置）。

构建方式：**wasm 产物在本地构建后随源码同步过去**（wasm32 与宿主平台无关），远程只跑
`cargo build --release -p wsnet`——远程没有 wasm32 target，也不需要装。
注意同步**必须包含 `web/extension/pkg/` 与 `web/extension/shared/`**：前者是扩展 zip 里的
wasm 核心，后者是后台会话跑的同一套模块，两者都由 `scripts/build-wasm.sh` 生成，
远程生成不了。

```text
portal/      200    /portal 308 → /portal/
wasm         application/wasm, 599003 bytes
traversal    404
download/    200
wsnet dl     200, 17461424 bytes, 7f454c46 (ELF), 与 /usr/local/bin/wsnet 逐字节相同
ext.zip      9678 bytes, 3 个条目, DOS 日期 1980-01-01（可复现）
经 TLS        /portal/ 200 text/html · wasm application/wasm · /download/wsnet 17461424
真实浏览器    state: ready (proxy active), carrier wss://wsnet.thas.cc:8443/ws
              （截图 web/portal/portal-remote.png）
```

出口链路用新增的 `web/e2e/test-hub-exit-http.mjs` 验证（远程 Hub + 公网目标）：

```text
[e2e] stream 1 opened to example.com:80
[e2e] 881 bytes back, status line: HTTP/1.1 200 OK
E2E OK: wss://wsnet.thas.cc:8443/ws exited a real HTTP request to example.com:80
```

**升级时暴露的一个配置缺口**：这台主机的 DNS 是 fake-ip 透明代理，`example.com` 解析成
`198.18.130.139`（RFC2544 段）。`198.18.0.0/15` 的显式 ACL 规则原来只给了 `local-1`，
没给 `browser-1`——门户能认证、`HelloOk` 也能过，但**每次 `open` 都被
`egress refused a reserved address` 拒掉**。补上 `browser-1` 的同一条规则后恢复正常。
教训：**ACL 要按"谁能拨号"配，不是按"谁是主力客户端"配**；换节点形态（SOCKS5 → 浏览器）
时，原来只给旧节点开的那条 CIDR 规则不会自动跟过去。

**一个不是 wsnet 的问题**：客户端在读到响应之前先 `Fin`（HTTP/1.0 的半关闭用法）时，
远程这条链路拿不到响应。排查结论是中间设备——在 Hub 主机上用**原生 Python socket**
做同样的 `send` + `shutdown(SHUT_WR)`，对同一个目标同样是 0 字节；而本地 Hub + 一个
"看到 EOF 才应答"的目标，26 字节原样回来（`HALF-CLOSE OK`）。所以 wsnet 的半关闭是对的，
是那台主机的透明代理不容忍半关闭。浏览器不会这么用，门户不受影响。
`test-hub-exit-http.mjs` 默认不 `Fin`（靠 `Connection: close` 让目标自己挂断），
需要复现时加 `HALF_CLOSE=1`。

### 5.3 本轮重新部署（2026-10-24，闸门/注册/管理页）

同一台 `192.168.100.71`，`server.toml` **一字未改**（闸门与注册都是可选段，缺席即关闭），
只换二进制：

```text
/usr/local/bin/wsnet            18,594,624 B   （旧件留在 wsnet.bak-20261024-112016）
/download/wsnet                 18,594,624 B   （公网取回 md5 与本地 release 一致）
/download/wsnet-x86_64-pc-windows-gnu.exe  18,663,442 B  md5 27bc2507…
/portal/                        200, 5,498 B
/download/extension.zip         200, 699,422 B
```

回归（全部经公网 TLS）：

```text
test-hub-handshake.mjs    AuthOk verified, 方向隔离成立            → E2E OK
test-hub-exit-http.mjs    example.com:80 → HTTP/1.1 200 OK, 881 B  → E2E OK
```

**踩到一个坑，值得写下来**：`test-hub-exit-http.mjs` 的 `NODE_ID` 默认值是 `browser-1`
（那是 `[[nodes]]` 里的节点 id），而 `KEY_ID` 是 `b-1`。把 `NODE_ID` 也设成 `b-1` 时，
Hub 会在 Auth 处拒绝并以"站点失败外观"的 `1000` 关闭连接，客户端只看到
`hub closed before Ready (code=1000 reason="")`——看起来像服务端崩了，实际是**节点 id 写错**。
这个测试不需要设 `NODE_ID`，默认值就是对的。

---

## 6. 后续改进建议

以下内容包括尚未实现的设想。当前可用的接入方式见[接入 Hub](#2-接入-hub)。

### P1 — 配对链接，替掉"抄密钥"

现在密钥仍要人工搬运（`--secret`、`--psk-hex`，或门户链接里的 `psk=`）。真正的简化是
**一次性配对链接**：

```text
wsnet hub node add --id laptop-1 --pair-link   # wsnet://pair?hub=…&node=…&token=…
wsnet pair wsnet://pair?…                      # 换回 PSK，写配置
```

需要的协议改动：

- Hub 增加一次性 token（短时效、单次消费、绑定 `node_id`），存内存 + 现有 nonce store
- `GET /pair/<token>` 返回一次性凭据（可复用现有 AEAD 封装）
- 客户端消费它，写 `client.toml`；链接用后即废

风险点：token 端点会成为新的攻击面，必须限速 + 单次消费 + 短 TTL，且不返回长期密钥。

### P2 — 扩展的两个小摩擦

- **Chrome 137+ 忽略了 `--load-extension`**：自动化测试要加
  `--disable-features=DisableLoadExtensionCommandLineSwitch`，真人安装不受影响。
- 自签 `.crx` + 企业策略可以省掉"开发者模式"这一步，只对内网部署有意义。
- **首次授权仍是手动一步**：公网 Hub 上要点一次 「信任本站点」。可以做成"门户链接里带
  一次性授权码，扩展自动接受"，但那等于把授权手势交回给网页——与 §10.7 的取舍相反，
  要做也得先想清楚怎么证明"这个 origin 确实是用户刚才打开的 Hub"。当前状态是可接受的：
  一次点击，且可见、可撤销。

### P3 — 运维面

- Hub 配置热重载（例如 `wsnet hub reload`）仍是运维增强候选；目前 Hub 重启会中断该 Hub 的会话。
- 原生 Node 在进程仍运行时，对可重试的 Hub session 故障由 per-Hub supervisor 自动尝试重建：退避为 1–30 秒指数区间并加至多四分之一 jitter；Handshake、Secret、UnknownHub、UnsafeSocksListen 等终止类错误不重试。此路径只重建 Hub session，不迁移既有流，也不跨 Hub 补做结果未知的 Open。它不负责重启已崩溃或退出的 `wsnet` 进程，后者仍需外部进程管理器/操作者重启；扩展 offscreen 会话在进程仍存活且错误可重试时会退避重连。原有业务流不会迁移。
- `wsnet status` 默认输出可读文本。自动化可使用 [`wsnet status --json`](USAGE.md#21-机器可读状态)，不可用的计数不应当作零。

---

## 7. 版本与兼容

- `--version` 来自 workspace 版本，`scripts/release.sh` 用它命名产物。以数字或 `v` 后接数字开头的发布标签须与构建提交的 workspace 版本完全一致，可带前缀 `v`。手工触发的 `v-dev-…` 开发标签仍可用。发布工作流将两份项目许可文本随包分发，并将它们纳入 `SHA256SUMS`。
- **协议能力在运行时协商**。切换前先确认客户端版本和程序摘要。同为 `0.2.0` 的程序也可能来自不同提交。
  新 Hub 在登记节点和发布服务前检查 Auth 与 Hello 两份能力列表。任一份缺少
  `recovery.challenge` 或 `transport.liability` 都会拒绝会话。更早的客户端还可能在认证时就被拒绝。
- wasm 与门户输入应从匹配版本生成：`pkg-web` 是 `wasm-bindgen` 产物，胶水和 `.wasm` 不同版本
  会在实例化时失败。`scripts/build-wasm.sh` 一次产出两者，不要手工替换其中一个。
- 门户、WASM 与共享模块等内嵌资产只绑定**本次构建实际输入**；内嵌本身不能证明生成物相对当前源码新鲜，旧生成物仍可能被编译进去。Hub `/download/wsnet` 返回运行中的 Hub `current_exe` 镜像，但这不证明该已部署二进制或其资产是最新版本。
- 缓存资产、外置 `server.downloads`、手工安装的扩展及已部署旧二进制都可能各自落后或版本分叉。发布和升级时须核对实际资产的新鲜度与版本身份，不能仅凭“内嵌”或单一 Hub 版本号推断门户/WASM/共享模块/扩展一致。
- 门户读取 content script 报告的 `version` 只表示扩展自报版本/能力，不自动证明资产新鲜或当前端到端兼容：`0.3.0` 起才有后台会话（`CTL` + offscreen），更老的扩展会看到"this extension cannot host a background session — reinstall it from /download/extension.zip"，而不是一个转不动的按钮。**后台会话要求用户重装一次扩展。**

### 7.1 升级和回滚

**本次首次部署无需执行下方迁移流程。** 如有旧测试实例，可先停用。Hub 和客户端使用同一版本。以下说明只适用于需要从旧版迁移的已有部署。放行状态见[当前决定](DEVELOPMENT-PLAN.md#当前决定)。

先清点 Hub 和所有客户端的实际程序摘要、版本、部署闸门开关及扩展版本。确认原服务可回退后再安排维护窗口。应用需准备重建已断开的 TCP 连接。

1. 保留原程序、配置和受限访问的持久状态一致性备份。在隔离副本上验证恢复，确认所有路径及数据库连接都指向副本。日志或 SQLite 需连同配套的 `.state` 保存。PostgreSQL 部署需保留权威库及各机的 `auth_nonce_witness`。另核对 `server.enroll.state_file` 中的审批、撤销和 ACL。若仅在内存中保管，应在停机前解决状态丢失风险。
2. 同时核对 TOML 与两端的 [overlay](USAGE.md#344-配置管理overlay-与-bootstrap)。回退到 `v0.1.0` 时，旧程序不加载这些覆盖文件，须确保旧配置保留最新的访问限制。无法确认时保持停机。
3. 在隔离副本或旧 Hub 停止后用目标程序执行 `hub check` 和客户端 `check`。Hub 检查会打开真实存储，可能与在线进程争锁。还要核对外置下载文件及摘要，启动后实际验证认证和收发。

**正式 [v0.1.0](https://github.com/thas1024/my-websocket-net/releases/tag/v0.1.0)（`ba09f73`）和 [v0.2.0](https://github.com/thas1024/my-websocket-net/releases/tag/v0.2.0)（`d3c49b9`）均须停机迁移。** 对这两个版本，无论是否启用部署闸门，都要先停客户端。这两个旧版与 v0.3.0的会话绑定格式不同。启用 `[server.gate]` 时，原生客户端的闸门凭据格式也有变化。保留原有访问控制，不能通过关闭闸门完成升级。

| 客户端 | 切换顺序 | 回滚检查 |
| --- | --- | --- |
| 已验证兼容的版本 | 可保持客户端进程运行，先替换 Hub。等原连接结束，确认客户端重新进入 Ready，再建新连接校验收发 | 恢复原 Hub 程序，核对摘要、客户端重新就绪和新连接收发 |
| 正式 `v0.1.0`、`v0.2.0` 或旧快照 `1ebf2c7` | **先停止旧客户端并确认原连接关闭**，再更换 Hub，随后更换客户端。两端匹配后再恢复业务 | 停止新客户端，恢复原 Hub 与匹配的旧客户端，再核验收发 |
| 未确认的版本 | 先在隔离环境验证实际版本组合，不能仅凭版本号推断可以在线切换 | 保留初始组合，切换异常时停止继续升级 |

先切换一组已验证的节点。对照切换前基线，核对 `wsnet status --json` 的会话状态、认证错误、重连次数、资源占用和新连接实际收发。缺失的观测值应记为未知。若节点未恢复就绪、出现持续拒绝、数据异常或资源未回收，停止扩容，按上表回退并复验。日志不记录密钥、票据或完整请求 URL。

回滚程序时保留最新的认证、防重放和撤销状态。不要用旧快照覆盖正在使用的状态库，也不要删除记录以恢复连接。如果旧程序无法安全读取当前状态，保持停机并在隔离副本验证恢复方案。

2026-12-19 在 Linux x64 本机用两个正式发布包和 `b325536` 的本地发行构建演练。未启用闸门时，两版保持运行的旧客户端在旧流关闭后都未能在 90 秒内恢复就绪。分别用有、无闸门的配置成对升级并回滚，四组均通过。每组在初始、升级、回滚三个阶段各新建一条连接，逐字节核对 65,536 字节的发送、接收和回显。

另一次演练使用 `3e2bbdc` 的发行构建。`baa230c` 和 `f9e318a` 两种开发快照的客户端都在原进程中完成升级和回滚。该结论仅适用于当时的组合。

开发快照 `1ebf2c7` 早于正式 `v0.1.0`。该快照的旧客户端保持运行时，新 Hub 拒绝其重连，旧客户端的原连接在 75 秒观察期内仍未关闭。此时需停止旧客户端，确认原连接释放后再换用匹配的客户端。停机迁移、受控恢复与双端回滚均已在本机验证。在线切换失败仍保留。演练范围和发布限制见[开发账 §0](DEVELOPMENT-PLAN.md)。

---

## 8. 历史发布验收记录（2026-10-23 至 2026-10-24；非本次复验）

下列勾选和缺项均为 2026 年 10 月当时的记录。10 月 26 日只读审计没有重新执行这些步骤，原审计文件 `../../_net/wsnet-status-core-20261026.md` 和 `../../_net/wsnet-status-extension-20261026.md` 未随当前检出提供。v0.3.0 的结果见[验证范围](#验证范围)。

- [x] `bash scripts/release.sh` 成功，`release/` 里只有一个文件
- [x] `web/e2e/test-hub-portal.cjs` 全绿（Hub 自托管门户 + 真实浏览器 + 12 s 空闲存活）
- [x] `/download/wsnet` 与 `/portal/pkg-web/wsnet_web_bg.wasm` 字节与仓库一致
- [x] `extension.zip` 通过 `zipfile.testzip()`，五个文件 CRC 正确（含授权弹窗 `popup.html`/`popup.js`）
- [x] 出口臂 origin 授权 + 状态可见：`web/e2e/test-exit-trust.cjs` 12 项全绿（回环免点击自动配对 /
      非回环被拒 / 弹窗记录申请 / 授权不刷新即生效 / 自动配对成功 / **弹窗同报 paired** /
      撤销立刻生效 / **撤销后弹窗退回未配对**）
- [x] 出口臂能带什么：`web/e2e/test-arm-protocol.cjs` 8 项全绿（POST 的方法/头/体、256 字节二进制
      逐字节一致、WS 开流并回显、**开流前发出的第一帧被排队而不是丢弃**）
- [x] 服务流协议：`web/e2e/test-exit-service.cjs` 8 项全绿（真 Hub + 两个真 wasm 客户端：
      POST 过服务流、二进制 256 字节、WS 双向帧）
- [x] 后台会话：`web/e2e/test-exit-background.cjs` 21 项全绿（交接后**真的关掉门户标签页**，
      POST 带体仍 200 且逐字节一致 / 弹窗报 `running as "browser-1"` / 重开门户不产生第二个会话 /
      autostart 偏好跨刷新保留 / `Take over in this tab` 搬回且目标仍可达）
- [x] 前端模块语义检查：`node --experimental-vm-modules web/e2e/check-modules.cjs` 14 个文件全过
      （`node --check` 会漏掉模块里的重复 `const`，本次实际踩到）
- [x] `/portal/../etc/passwd` 之类返回 404（资产是静态表，穿越不可表达）
- [x] `server.portal = false` 时 `/portal/` 回到 404
- [x] `wsnet hub node add` 重复执行两次：第二次报"已注册"，不轮换密钥
- [x] `wsnet hub check` 通过（追加配置后）
- [x] 出口路径：`web/e2e/test-exit-node.cjs` 全绿
- [x] 本地 e2e：`bash web/e2e/run.sh` 两段全绿
- [x] Linux x86_64 产物：远程 Hub 现在跑的就是它（2026-10-24 版 `17,627,392` 字节，
      `/download/wsnet` 与安装件 md5 一致 `5811cde4…`，systemd `wsnet.service`）
- [x] 远程分发的扩展 zip 含后台会话全套：`offscreen.html` / `offscreen.js` / `arm-bridge.js` /
      `pkg/*` / `shared/{session-link,arm,bytes,exit-service}.js`（14 个文件，`unzip` 实测）
- [x] 远程回归：`test-hub-handshake.mjs`（wasm 认证 + 方向隔离）、`test-hub-exit-http.mjs`
      （经远端出口取 `example.com`，`HTTP/1.1 200 OK` 881 字节）全绿
- [x] Hub 先行升级：远程 Hub 从 `wsnetd serve` 换成 `wsnet hub serve`，同一份 `server.toml`、
      同一套协议，切换后 `wsnet status` / 门户 / 下载全部正常
- [x] 远程出口：`test-hub-exit-http.mjs` 对公网目标 `HTTP/1.1 200 OK`（881 字节）
- [x] 远程门户：真实 Edge 打开 `https://wsnet.thas.cc:8443/portal/#…` 到达 `ready (proxy active)`
- [x] 其它平台的构建可从 `/download/<name>` 下载：Windows 版 17,639,616 B，经公网 TLS 取回的
      sha256 与本地构建逐字节一致；未配置的名字 404；`/download/wsnet` 仍是 Hub 自己的镜像

闸门 / 注册 / 管理页（本轮）：

- [x] 闸门 404 逐字节一致：无密钥、错密钥、不存在路径三者 body md5 相同
      （`6459585fbdbc20ccdb7a9241d395bb59`），状态码同为 404
- [x] `/enter` 无凭据 401（带 `WWW-Authenticate: Basic realm="wsnet"`），带凭据 303 +
      `HttpOnly` cookie，该 cookie 可访问 `/portal/`、`/portal/main.js`、`/download/wsnet`
- [x] 管理端口：无凭据 401、带管理员密钥 200；闸门密钥打管理端口仍 401；管理员密钥打客户端端口 404
- [x] 完整注册：`wsnet enroll --gate @gate.txt --wait 90` → 管理页 `/api/state` 出现待审请求 →
      `/api/approve` → 客户端取到 PSK 并写出 `identity.txt`（`source=hardware`）、`<node>.key`、
      `client.toml`（含 `gate_file`）
- [x] **批准即时生效**：不重启 Hub，`wsnet run` 直接 `hub session authenticated` → `hub session ready`
- [x] **撤销即时生效**：`/api/revoke` 后重启客户端，下一次 `Auth` 被拒（404，与未知路径同形）
- [x] `/api/state` 不含任何 PSK（节点表与待领取副本都不含）
- [x] `cargo test -p wsnet-hub --test enroll` 4 项全绿（完整对话 / 重试不灌队列 / 撤销清历史 /
      管理端口不是闸门）
- [x] `cargo test -p wsnet-hub --test gate` 5 项全绿
- [x] Hub 单测 152 项全绿（含"批准与撤销都是即时的""配置节点不被注册表顶替""管理页规则进活表"）

**2026 年 10 月当时未覆盖的项目**

- [ ] macOS 构建产物（脚本平台无关，但只在 Windows 与 Linux 上跑过）
- [ ] 扩展在 Chrome 上再装一次（`test-exit-node.cjs` 与 `test-exit-trust.cjs` 用的都是 Edge；
      `chrome.tabs.lastAccessed` 这个字段 Chrome 121+ 才有，弹窗的"这个标签页"回退逻辑
      在更老的 Chrome 上会退化，需要实测确认只是退化、不是报错）
- [ ] **升级时有在线客户端**的演练：本次换 Hub 时没有客户端在线，所以"旧客户端停在
      `Ready` 之前而不是半通"这条只验证了协议层（能力协商），没验证真实进程

## 9. 伪装版扩展（disguised variant）

对外分发时，扩展的**名称、描述和界面文案本身就是暴露点**（"wsnet 出口扩展臂"直接说明了它是什么）。
`scripts/extension-variant.mjs` 从同一份源码生成第二个构建，每次发布随 `release.sh` 一起产出：

```
release/extension-disguise.zip      # 伪装版（单独分发，见下方"怎么发布"）
```

生成命令（`release.sh` 已自动调用，也可单独跑）：

```bash
node scripts/extension-variant.mjs --variant disguise --zip release/extension-disguise.zip
```

它做五件事：

1. **manifest 身份中性化**：`name`/`description`/`action.default_title` 换成中性品牌，`short_name` 删除；
2. **界面文案中性化**：`出口臂`→`连接`、`门户`→`站点`、`免跨域`→`跨站点` 等（词表在配置里）；
3. **文件改名**：`arm-bridge.js`→`bridge.js`、`shared/exit-service.js`→`shared/service.js`、
   `pkg/wsnet_web.js`→`pkg/engine.js`、`wsnet_web_bg.wasm`→`engine.wasm`，并修补所有引用；
4. **压缩与改名**：terser 压缩 + 标识符混淆（注释全部丢弃——本仓库的注释是最大的泄漏面）；
5. **字符串加密**：AST 引导，把字符串字面量换成运行时解码（对象键、指令、import 说明符保持字面量）。

品牌词表在 `scripts/extension-variants.json`，改名字/描述只改那一个文件。

**怎么发布**：伪装版**不编进 Hub 二进制**。`[[server.downloads]]` 就是为"同一个部署还要额外发出的文件"准备的，它指向主机上的一个路径，每次请求时从磁盘读（`download_published`），所以**换文件即生效，不必重编二进制**；只有新增/删除条目才要重启。

脚本跑完会直接打印可以粘贴的片段，例如：

```toml
[[server.downloads]]
name = "tab-helper.zip"
path = "/opt/wsnet/downloads/tab-helper.zip"
summary = "浏览器扩展（解压后以开发者模式加载）"
```

三步：把 zip 传到 `path` 指向的位置 → 把片段加进 `server.toml` → `systemctl restart wsnet`（`hub check` 会把它列在 `download :` 行里）。之后 `/download/` 列表末尾就会出现它。

为什么选配置而不是内嵌：内嵌的包永远与 Hub 同版本，但每换一次扩展都要重编、且每个部署都被动多带约 650 KB；配置的包由运维显式决定发不发、发哪个，代价是它可能与 Hub 内嵌的原版扩展版本不一致——而伪装版本来就是独立发布件，这个代价是零。

**验证方式**（伪装版必须和原版跑同一套门）：

```bash
EXT_DIR=build/extension-disguise node web/e2e/test-arm-protocol.cjs
EXT_DIR=build/extension-disguise node web/e2e/test-exit-trust.cjs
EXT_DIR=build/extension-disguise node web/e2e/test-bfcache-port.cjs
EXT_DIR=build/extension-disguise node web/e2e/test-bg-hub-restart.cjs   # offscreen + wasm + 后台会话
```

**已知残余（做不到干净的部分，如实列出）**：

- `wsnet-exit-arm`：`window.postMessage` 令牌是与门户页共享的**线上常量**，改了就无法与标准 Hub 的门户配对；
- wasm 二进制内部的 crate 名/panic 文案（需要以中性 crate 名重编 wasm 才能去掉，属后续工作）；
- `pkg/engine.js` 里 `./wsnet_web_bg.js` 这个**模块名必须与 wasm 导入段逐字一致**，不能改名（改了就 `Import #0 ... is not an object or function`）；
- 版本号取自同一份 [manifest](../web/extension/manifest.json)，与标准扩展一致。
