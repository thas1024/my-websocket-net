# wsnet 各端用法与 Local Forward 设计契约

> 状态：本文是**接口契约**。`wsnet`/`wsnetd` 二进制、配置 schema、控制面与 Local Forward 均已实现并有测试；实现进度与已知缺口见 [README](../README.md)。
>
> 本文写于仓库还只有文档时，因此个别条目描述的是目标行为；凡是与 README 冲突的地方，以 README 列出的"已知缺口"为准。

## 1. 各端职责

| 端 | 用法 |
| --- | --- |
| nginx / Web 站点 | 公网监听 443、终结标准 TLS；精确转发 wsnet 载体路径，其他路径提供正常站点 |
| Hub（规划二进制 `wsnetd`） | 认证节点、维护 lease/服务目录/ACL、编排流与中转，可作为直接出口 |
| 节点（规划二进制 `wsnet`） | 主动连接一个或多个 Hub，提供本地 SOCKS5、发布服务、接受授权出口/中转请求 |
| 本地应用 | 通过 SOCKS5 访问普通地址；通过 Local Forward 访问“节点 + 服务名” |
| 本地管理 CLI | 仅经本机 IPC 控制运行中的 `wsnet`，查看服务并增删临时 forward，不开放公网管理 API |

## 2. 计划 CLI

```text
wsnetd check --config /etc/wsnet/server.toml
wsnetd serve --config /etc/wsnet/server.toml

wsnet check --config ~/.config/wsnet/client.toml
wsnet run --config ~/.config/wsnet/client.toml
wsnet status
wsnet services list [--hub HUB] [--node NODE]
wsnet forward add ...
wsnet forward list
wsnet forward remove NAME
wsnet keygen --node NODE
```

`wsnet status/services/forward` 通过 Unix domain socket（Windows 为 named pipe）访问同一用户的本地守护进程。IPC 文件权限默认仅当前 OS 用户可读写；不得把该控制接口绑定公网 TCP。

动态 `forward add` 默认只存内存，进程重启即消失；持久 forward 写进配置文件 `[[forwards]]`，CLI 不自动改写主配置。

## 3. Hub 与节点启动

### 3.1 Hub

```bash
wsnetd check --config /etc/wsnet/server.toml
wsnetd serve --config /etc/wsnet/server.toml
```

Hub 后端只监听 loopback / Unix socket，由 nginx 对外暴露标准 HTTPS、SSE、WebSocket。节点凭据和 ACL 必须显式配置，默认不允许任意节点互为中转。

### 3.2 节点

```bash
wsnet check --config ~/.config/wsnet/client.toml
wsnet run --config ~/.config/wsnet/client.toml
```

节点主动连接 Hub；NAT 后节点无需开放公网端口。普通应用把代理设置为本地 SOCKS5：

```bash
curl --socks5-hostname 127.0.0.1:1080 https://example.com
```

使用 `socks5-hostname` 让域名由最终出口解析；应用已自行解析为 IP 时，wsnet 无法恢复原域名。

### 3.3 认证 nonce 的持久登记

`server.auth_nonce_store` 指向一个文件时，Hub 在**回答认证之前**把 nonce 追加写入该文件并 `fsync`；
不配置时只在内存里登记，进程重启后旧 `Auth` 的重放窗口会重新打开（单进程部署可接受，见 DESIGN §5.1）。

```toml
[server]
auth_nonce_store = "/var/lib/wsnet/auth-nonces.log"
```

运维要点：

- 父目录必须已存在且对运行用户可写；启动时无法创建/写入该文件会让 Hub **启动失败**，而不是静默退回内存模式。
- 每次成功认证 = 一次 `fsync`，并串行在 Hub 的 nonce 锁之后。认证速率高的部署应把该文件放在本地盘（不要放网络文件系统）。
- 文件是带 CRC32 的追加日志，会定期原子重写（临时文件 + rename）以清掉过期记录；重写只保留仍在有效期内的记录。
- **旁边还有一个状态文件 `<store>.state`，请不要只备份或只恢复日志**。它记录两件日志本身无法表达的事：
  该存储**曾经被使用过**（于是"日志不见了"是丢失而不是首次运行），以及**当前是否处于 `2W + 10s` 的隔离期**。
  隔离状态必须与日志一起持久化：日志的修复是持久的，而只存在内存里的隔离期会在**下一次重启**时消失——
  那一刻读到的是一份修好的日志，看起来一切正常，于是旧的 `Auth` 又能在窗口内重放。状态文件与日志互为前提。
- 隔离期从*记录下来的起点*计时，重启不会把结束时间往后推；墙钟回拨到起点之前时无法证明隔离期已过，认证保持关闭，需要先修时钟。
- 文件损坏（头部不对、CRC 不匹配）时 Hub **不退出**：把损坏文件改名为 `*.corrupt.<时间戳>` 留证，启用新的空日志，
  并按 §5.1 停止新认证至少 `2W + 10s`，之后自动恢复——此时所有旧时间戳都已出窗，重放不可能成立。
- 崩溃可能留下半行记录：半行未被确认过，加载时直接截断丢弃，有效前缀全部保留。
- **删掉整个存储目录仍然等于放弃抗重放**：日志与状态文件同时缺失时与"首次运行"无法区分——证据已经随之消失。
  只删掉日志（保留状态文件）现在会被识别为存储丢失并进入隔离期。请在 `W` 窗口内不要删除或回滚这些文件；
  确需重建时先停 Hub 至少 `2W + 10s`，并轮换受影响 `key_id` 的 PSK。
- 一个存储文件同时只能被一个进程打开：第二个 Hub 打开同一个 `<store>` 会启动失败并报出持有者的 pid。
  这只保护**同一个路径**，不构成"同一 `hub_id` 只能有一个实例"的保证。

#### 3.3.1 多实例共享登记：`server.auth_nonce_db`

上一条的"只保护同一个路径"是有意的边界。要让**多个 Hub 实例**共用一份抗重放权威（同一个 `hub_id` 的两个副本、
或滚动重启期间新旧进程并存），用 `server.auth_nonce_db` 指向一个 SQLite 数据库：

```toml
[server]
auth_nonce_db = "/var/lib/wsnet/auth-nonces.db"
```

与 `auth_nonce_store` 的区别是**唯一性的单位**：日志按路径加锁，同一个文件只能有一个进程；数据库的唯一性是
nonce 键本身 `(hub_id, key_id, node_id, nonce)`，在同一个事务里既做窗口/时钟/容量检查也做插入，所以
"检查并登记"是跨进程的原子步骤。

运维要点：

- **两个键不能同时配置**：配置校验直接拒绝，因为那会留下两份权威而没有规则决定谁说了算。
- 每个实例都必须指向**同一个文件**。指向不同的文件等于各自为政，正是这个后端要解决的问题。
- 提交是 `synchronous = FULL`：一次成功认证 = 一次落盘提交，和日志模式一样在**回答认证之前**完成。
- 任何读写错误都是**拒绝认证**，没有内存回退：拿不到共享权威的实例必须拒绝，而不是按本地视图接受。
- 数据库无法通过完整性检查（`PRAGMA quick_check`）时**启动失败**，不会被当成空库重建——重建等于丢掉挡住重放的记录。
- **只适用于同一台主机**：锁是文件系统的，放在 NFS 等网络文件系统上不在这个后端能承诺的范围内。
  跨主机请用下一节的 PostgreSQL 权威端。
- 记录按墙钟保留到 `ts + W + 1`，与内存/日志实现同一规则；跨重启的保留期不依赖任何进程的单调时钟。
- 集成测试 `crates/wsnet-auth-store/tests/shared_processes.rs` 用**独立子进程**验证：两个进程争同一个 nonce
  只有一个成功、另一个拿到 duplicate；一个进程被 `kill -9` 之后登记仍在；无法读取的"数据库"是错误而不是空库。

**这份测试证明了什么、没证明什么**（写在这里而不是留给读者推断）：它证明的是**跨进程可见性**与拒绝的种类
（另一个进程拿到的是 `Duplicate`，不是某个含蓄的存储错误）。它**没有**制造两个事务真正重叠的时序：把
`BEGIN IMMEDIATE` 换成 `BEGIN DEFERRED` 后这两条测试**照样通过**，因为两个子进程的临界区都在微秒级、
而进程调度抖动在毫秒级。`IMMEDIATE` 的选型依据是构造上的（先取写锁再检查），主键是第二道防线，不是靠这两条测试证明的。

#### 3.3.2 跨主机共享登记：`server.auth_nonce_dsn`

上一节的边界是"文件系统锁"，所以它只覆盖同一台主机。要让**两台机器**上的 Hub 实例共用一份权威，
用 `server.auth_nonce_dsn` 指向一个 PostgreSQL 连接串：

```toml
[server]
auth_nonce_dsn = "postgresql://wsnet:密码@db.internal:5432/wsnet_nonce"
```

唯一性单位、事务边界与规则都和 `auth_nonce_db` 相同（nonce 键的主键 + 同一个事务里做窗口/时钟/容量检查与插入，
`Ok` 只在 `COMMIT` 之后返回），区别只是权威端通过网络访问，实例之间不再需要看见同一个文件。

运维要点：

- **三个权威键互斥**：`auth_nonce_store`、`auth_nonce_db`、`auth_nonce_dsn` 同时只能设一个，
  校验会拒绝并列出你实际设置了哪些。两份权威没有规则决定谁说了算。
- **提交结果未知就是拒绝**：连接在 `COMMIT` 途中断掉时 Hub 拒绝这次认证。这不是保守，而是唯一诚实的答案——
  当成成功等于回答了一次"可能登记了也可能没有"的认证，当成没登记等于允许同一个 `Auth` 重放。代价是客户端重试一次，§5.2 的查询流程能处理。
- **连接是明文（`NoTls`）**：连接到**非回环**主机时 Hub 会在启动日志里 `warn!` 一次。口令与 nonce 都会明文过网，
  需要保密就自己在 PostgreSQL 前面终止 TLS，或把权威端放在受信网络里。口令不会出现在任何错误信息里
  （端点先经 `redact_dsn` 处理，有单测钉住）。
- 启动时连不上、鉴权失败、schema 创建失败都是**启动失败**，不是退化成内存模式。
- 服务器端的 `statement_timeout` / `lock_timeout` 被设为 5 秒、连接超时 5 秒：权威端死掉时必须**快速拒绝**，
  而不是让 Hub 的准入路径挂在那里看起来还活着。
- 容量上限（`global_max` / `auth_nonce_max_per_node`）是在 `state` 那一行的写锁下统计的，
  **满载拒绝而不是逐出**：逐出一条仍在有效期内的记录等于忘记一次重放。
- **仍未做**：主从故障切换、同步复制配置，以及"已确认登记不丢"的运维承诺。单主失联时 Hub 会 fail closed（拒绝认证），
  不会退到本地视图。
- 门控验收：`crates/wsnet-auth-store/tests/networked_processes.rs` 与 `crates/wsnet-hub/tests/hub.rs` 里的
  `two_hubs_on_a_networked_authority_accept_the_same_auth_only_once` 需要一台服务器。设 `WSNET_TEST_PG_DSN`
  才会跑；设 `WSNET_REQUIRE_PG=1` 时缺少 DSN 会**失败**而不是跳过，脚本 `/root/remote_pg_test.sh` 就是这么调的。

## 4. 为什么反向服务不用自定义 SOCKS5 字段

标准 SOCKS5 CONNECT 只能表达“目标地址 + 端口”，不能原生表达“`client-a` 节点发布的 `web` 服务”。向 SOCKS5 请求增加私有字段会破坏浏览器、curl 等现有客户端兼容性。

因此 v1 明确分工：

- **SOCKS5**：普通域名/IP 代理和 UDP ASSOCIATE；
- **Local Forward**：节点身份 + 命名服务或显式授权的节点地址；
- **虚拟域名**：可选便利层，默认关闭，不作为正式入口。

二者最终都转换成相同的内部 `Open` 目标选择器。

## 5. Local Forward

### 5.1 推荐：命名服务

服务发布方 `client-a`：

```toml
[[services]]
name = "web"
proto = "tcp"
target = "127.0.0.1:8080"
```

访问方创建本地 forward：

```bash
wsnet forward add \
  --name a-web \
  --listen 127.0.0.1:18080 \
  --node client-a \
  --service web \
  --proto tcp \
  --hub auto
```

使用：

```bash
curl http://127.0.0.1:18080
```

路径：

```text
应用 → 127.0.0.1:18080 → 本地 wsnet → Hub → client-a → 127.0.0.1:8080
```

配置等价形式：

```toml
[[forwards]]
name = "a-web"
listen = "127.0.0.1:18080"
proto = "tcp"
hub = "auto"
via = []
destination = { type = "service", node = "client-a", name = "web" }
```

`listen = "127.0.0.1:0"` 表示由操作系统分配端口，CLI 输出实际地址。Local Forward 默认只允许 loopback；非 loopback 必须显式开启并配置来源 CIDR allowlist。

### 5.2 显式远端端口

满足“反向访问另一客户端端口”的最低层能力，但默认关闭：

```bash
wsnet forward add \
  --name a-ssh \
  --listen 127.0.0.1:10022 \
  --node client-a \
  --target 127.0.0.1:22 \
  --proto tcp
```

等价目标：

```toml
destination = { type = "node_address", node = "client-a", host = "127.0.0.1", port = 22 }
```

必须有专门的 `connect_node_address` ACL。命名服务优先，因为发布方固定目标，调用方不能任意探测节点内网。

### 5.3 多跳

`via` 仅表示中间节点；命名服务的发布节点是最终端：

```toml
[[forwards]]
name = "a-web-via-b-c"
listen = "127.0.0.1:18081"
proto = "tcp"
hub = "hub-a"
via = ["client-b", "client-c"]
destination = { type = "service", node = "client-a", name = "web" }
```

路径：

```text
调用节点 → Hub → client-b → Hub → client-c → Hub → client-a/web
```

每条边与最终服务访问都必须单独授权；重复节点、自环及超过最大跳数的链直接拒绝。

## 6. 服务选择器与内部协议

`Open` 的 destination 是严格 union，恰好出现一种：

```text
ServiceTarget {
  node_id,
  service_name,
  optional_service_revision
}

NodeAddressTarget {
  node_id,
  host,
  port
}

AddressTarget {
  host,
  port
}
```

- `ServiceTarget`：Local Forward 首选；Hub 解析当前 lease，最终节点按自身服务表再次解析，不接受调用方覆盖本机地址。
- `NodeAddressTarget`：显式访问节点可见地址，默认拒绝，需专门 ACL。
- `AddressTarget`：普通 SOCKS/Hub 出口地址；`via[]` 决定最终拨号节点。
- 指定 service 与 raw target 并存、目标 node 不一致、旧 service revision、未知 service 均拒绝。

服务目录返回 `hub_id、node_id、service_name、proto、revision、状态`，并且只展示当前调用方有权发现的服务。

## 7. Forward 生命周期

本地 listener 与远端状态分离：

| 状态 | 含义 |
| --- | --- |
| `BOUND` | 本地 TCP/UDP socket 已绑定，不代表远端在线 |
| `READY` | 选定 Hub 上发布节点 Ready、服务存在且 ACL 允许 |
| `DEGRADED` | Hub/载体异常，仍可能在同 Hub grace 内恢复 |
| `OFFLINE` | 发布节点或服务不在线；新连接快速失败 |
| `DENIED` | ACL 拒绝；不会自动 direct 绕过 |
| `ERROR` | 本地绑定或配置错误 |

TCP listener 每次 `accept` 创建独立 `Open(request_id, stream_id, destination, via)`：

1. 本地 socket 建立后先暂停读取或仅在小预算内缓存；
2. 等待受保护的 `OpenResult` 和 `Ready`；
3. 成功后开始双向转发；
4. 失败则关闭该本地 socket，并在本地状态/日志提供原因；通用 TCP forward 不伪造 HTTP 响应；
5. 服务重新注册后仅恢复**新连接**，不复活旧 TCP socket。

服务 lease 绑定发布节点的 Hub session。相同服务名重新注册到不同 target 后，新连接使用新 revision；已有连接保持原 socket 或按断线规则失败。

## 8. 多 Hub 行为

`hub = "auto"` 只在满足以下条件的 Hub 中选择：

- 调用节点已经 Ready；
- 服务发布节点也在该 Hub Ready；
- service lease 存在且 ACL 允许；
- Hub 健康检查通过。

主 Hub 失败时：

- Local Forward 的本地 listener 可保持绑定；
- 存量 TCP/UDP association 明确失败，不跨 Hub 迁移；
- 新连接可在备用 Hub 重新建立；
- 发布方没有注册到备用 Hub 时返回 `OFFLINE`，不得自动改为 direct。

## 9. UDP Local Forward

> **UDP forward 既可以指向地址，也可以指向命名服务。** 指向命名服务时，数据报**不携带地址**：远端目标是
> 发布节点的本地配置，§7.6 有意不把它放进目录，所以调用方写下的任何 `host:port` 都是对一台它看不见的
> 机器的断言。§7.4 的 route-bound 形态承载这个"没有地址"，由这条 route 的 `Open` 目标在出口处决定，
> 出口按自己的配置解析。
>
> 这个形态是需要协商的能力（`datagram.route`）。Hub 在**两端都协商过**时才规划这条 route，否则明确
> 拒绝（`OpenResult{Denied}`，说明里带 "route-bound"）；出口回包时镜像请求的形态，所以调用方不会因此
> 得知发布方的本地地址。
>
> 历史：在 route-bound 形态存在之前，指向命名服务的 UDP forward 会在**绑定之前**被拒绝（配置报
> `UdpServiceUnsupported`、CLI 直接提示、控制面返回 `BadRequest`），因为当时唯一可能的结果是"listener
> 绑定成功、每个数据报被丢弃"。现在这三道拒绝都已移除，改为真正实现。

指向固定远端 UDP 地址：

```bash
wsnet forward add \
  --name a-dns \
  --listen 127.0.0.1:15353 \
  --target 10.0.0.53:53 \
  --proto udp
```

等价的配置形式：

```toml
[[forwards]]
name = "a-dns"
listen = "127.0.0.1:15353"
proto = "udp"
hub = "auto"
destination = { type = "address", host = "10.0.0.53", port = 53 }
```

Local UDP Forward 与 SOCKS5 UDP ASSOCIATE 不同：前者目标固定；后者每个 SOCKS UDP 数据报可携带不同目标。

每个本地来源 tuple 建立有界 association，复用设计文档 §7.4 的来源校验、TTL、队列、datagram_id、多目标隔离和 HOL 风险规则。Local UDP Forward 不保证游戏、语音或 QUIC 实时性。

超过 payload 上限的数据报**整个丢弃并计数**（`oversized_dropped`），不会被截断成一个看起来合法的短数据报：接收缓冲比上限多一个字节，就是为了让"太大"可检测。控制连接关闭会立即取消该 association 的每条 route，包括正在解析名字或写 socket 的那些。

## 10. 可选虚拟域名

默认关闭，可配置：

```toml
[socks_service_namespace]
enabled = false
suffix = "wsnet.invalid"
```

格式：

```text
svc.<node>.<service>.wsnet.invalid
```

只有 SOCKS5 请求以 `ATYP=DOMAIN` 发送该名字时才解释为 `ServiceTarget`；客户端不得把它交给本地 DNS。示例必须使用 remote-DNS 模式：

```bash
curl --socks5-hostname 127.0.0.1:1080 http://svc.client-a.web.wsnet.invalid
```

限制：

- node/service 只能使用规范化 ASCII slug；禁止路径、端口或任意地址编码；
- 只映射命名服务，不映射 raw node address；
- HTTPS 服务常出现 SNI/证书名不匹配，因此 TLS 服务优先使用 Local Forward 配合应用自身的目标主机名能力；
- 该命名空间只是便利层，不影响 ACL，也不能成为服务发现泄露渠道。

## 11. ACL

至少区分以下权限：

```toml
[[acl]]
caller = "client-b"
action = "connect_service"
node = "client-a"
service = "web"
proto = "tcp"
allow = true

[[acl]]
caller = "client-b"
action = "connect_node_address"
node = "client-a"
host_cidr = "127.0.0.1/32"
ports = [22]
proto = "tcp"
allow = true
```

多跳还需每条 relay edge 的独立 permit。Hub 先检查，最终发布/出口节点再次检查本地服务和目标；服务目录只返回调用方被允许发现的项。

## 12. 待实现验收

- CLI 与静态配置产生相同 `Open` 目标选择器。
- `listen=:0` 返回可连接的实际端口；重复 name/listen 原子拒绝。
- 服务 offline/重注册/换 revision 时，只影响符合生命周期约定的新连接。
- raw node address 默认拒绝，仅显式 ACL 生效。
- 虚拟域名只接受 SOCKS ATYP=DOMAIN；本地 DNS 路径不能误匹配。
- UDP forward 来源隔离、TTL、队列和 association 清理符合 §7.4。
- 多 Hub 仅恢复新连接，不迁移存量 socket。
- 非 loopback listener 无来源 allowlist 时拒绝启动。
