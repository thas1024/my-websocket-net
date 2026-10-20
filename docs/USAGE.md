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

`wsnet status` 报告 `streams open`／`forwards active`／`services published`／`control requests` 四个真实计数。控制面 wire 上另有 `bytes_sent`／`bytes_received`，但当前实现没有载体字节计数生产者（daemon 用默认值填这两个字段），`status` 会明确打印 `bytes counters not wired`，而不是用默认 0 冒充流量；本波 traffic 证据是 `forward list` 的 `flows=N`（连接前后回落）与真实 TCP/UDP 目标侧观测到的收/发字节，本文不承诺累计字节统计（真载体物理计量另归后续 scope）。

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

转发的 HTTPS 是 opaque TCP：远端证书只由**本地应用自己的** TLS verifier 观察，wsnet 不代替应用校验证书，也不提供 `--insecure`、关闭校验或全局信任等开关；`[socks_service_namespace]` 的虚拟域名不会出现在真实证书 SAN 中，因此该路径下通常出现 hostname 不匹配（见 §10）。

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
- 恢复见证保存在数据库旁的独立 `.state` 文件中。SQLite 的数据库与见证都应放在持久目录；丢失或重建数据库而保留见证会触发 `2W + 10s` 的认证隔离，且跨重启持续生效。
- **只适用于同一台主机**：所有同一 `hub_id` 的本机实例必须指向同一个数据库文件。不要把 SQLite 数据库放在 NFS 等网络文件系统上；跨主机请用下一节的 PostgreSQL 权威端。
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
# 每台 Hub 主机各自设置为本机持久目录中的路径；必须跨 Hub/机器重启保留。
auth_nonce_witness = "/var/lib/wsnet/auth-nonce-witness.state"
```

唯一性单位、事务边界与规则都和 `auth_nonce_db` 相同（nonce 键的主键 + 同一个事务里做窗口/时钟/容量检查与插入，
`Ok` 只在 `COMMIT` 之后返回），区别只是权威端通过网络访问，实例之间不再需要看见同一个文件。单主机部署优先选更轻的 SQLite；只有同一 `hub_id` 的 Hub 分布在多个主机时才需要 PostgreSQL 或其他共享权威。

运维要点：

- **三个权威键互斥**：`auth_nonce_store`、`auth_nonce_db`、`auth_nonce_dsn` 同时只能设一个，
  校验会拒绝并列出你实际设置了哪些。`auth_nonce_witness` 不是第四种权威，而是 PostgreSQL 每台 Hub 主机的本地恢复见证配置；该路径在该主机上的 Hub 进程间共享，但不同主机必须各自有独立、持久的本地见证文件。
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

### 4.1 SOCKS5 UDP ASSOCIATE 的 association 粒度与可选 `BND.ADDR`

UDP ASSOCIATE 的 **association 属于创建它的 SOCKS5 TCP 控制连接**（DESIGN.md §7.4）：控制连接关闭/认证退出即注销 UDP
映射、停止接收并回收目标 socket。一个 association 内的多个目标各有一条 route（`Proto::Udp` 流），出站 `Open` 归属
同一条 association。

**Hub 归属是 association 级的、且在首次 `Open` 尝试之前固定**：第一个合法数据报触发一次真实的 §5.5 选择，此后该
association 的每个既有或新增目标都用同一个 Hub，主 Hub 不可用时该 scope 受控失败/清理，不会在同一个 association
内改投备用 Hub，也不跨 Hub 重做未确认的 `Open`。没有任何合法数据报的 scope 尚未选择 Hub。备用 Hub 只承接**新的**
association（SOCKS5 与 Local Forward 两条路径一致）。

`BND.ADDR`/`BND.PORT`（RFC 1928 应答里的绑定地址）**默认**是 TCP `accept` 到的本机地址加上实际绑定的 UDP 端口，
客户端不需要把 `0.0.0.0`/`::` 解释成可达目标。多网卡或 NAT 部署下，可达地址可能两者都不是，此时可显式配置：

```toml
[client]
socks_udp_advertise = "203.0.113.7:0"
```

- 只替换**地址**部分；`BND.PORT` 始终是实际绑定的 UDP 端口，字段里的端口不生效（写 `0` 即可）。
- 地址族必须与监听地址一致（IPv4 监听配 IPv6 地址、反之亦然），否则**加载即失败**并报
  `client.socks_udp_advertise`；无法解析的值同理，不会被静默忽略。
- 未配置时行为与之前完全一致：不引入任何新的默认值或推断。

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
- HTTPS 服务常出现 SNI/证书名不匹配，因此 TLS 服务优先使用 Local Forward 配合应用自身的目标主机名能力；wsnet 从不绕过 TLS 校验，虚拟域名也不会被加入信任或 hostname 匹配（`svc.<node>.<service>.<suffix>` 只是 SOCKS remote-DNS 的便利映射，不是 DNS 记录、不是证书名）；
- 该命名空间只是便利层，不影响 ACL，也不能成为服务发现泄露渠道。

## 11. R06 载体恢复与关闭边界

Peer 只有在 Ready 前完成 `recovery.challenge` 与 `transport.liability` 双能力协商才可进入 Ready；旧 peer 缺任一能力即拒绝，不降级成无证明的恢复。恢复证明使用受保护的 Ping/Pong：完整 PAGE+COMMIT 才能确认责任快照，UNAVAILABLE 明确表示当前不能提供完整证明；完整空快照表示已证明当前无责任，二者不可互换。协议字段/身份必须严格匹配，普通 legacy 空 Ping/Pong 只是保活，不构成证明。

正常 TCP 关闭需区分接收和消费：对端已收到 (`received`) 不等于本地应用/下一 relay leg 已消费 (`consumed`)。Fin 仅关闭一个方向；另一方向继续承担传输责任，直到其 Fin/终止按协议完成。责任经可靠接管和实际处理后，仍须由对端 seen/cut 的真实完整证明确认，方可退休；半关闭、取消、缺席、载体 ACK 或空闲都不是成功确认。没有额外的 30 秒、40 秒或 app-idle 总期限；证明 2 秒到期及原 10 秒恢复窗、首次债务 10 秒窗口按设计独立运作。

容量是分层上限而非统一“消息数”：普通 transport 14、快照实例 2、两者合计 16；控制队列 64 KiB、单记录 metadata 4 KiB、责任 ID 表 256。PAGE/COMMIT/UNAVAILABLE 共用快照额度。Open 操作的身份与原子幂等边界独立于责任 ID；池容量拒绝不能靠清未完成责任、扩大限制或重认证回避。上述文档描述契约，不表示本机真实 Hub/Node、socket 压力或 R06 关闭验收已通过。

## 12. ACL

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

## 13. 待实现验收

- CLI 与静态配置产生相同 `Open` 目标选择器。
- `listen=:0` 返回可连接的实际端口；重复 name/listen 原子拒绝。
- 服务 offline/重注册/换 revision 时，只影响符合生命周期约定的新连接。
- raw node address 默认拒绝，仅显式 ACL 生效。
- 虚拟域名只接受 SOCKS ATYP=DOMAIN；本地 DNS 路径不能误匹配。
- UDP forward 来源隔离、TTL、队列和 association 清理符合 §7.4。
- 多 Hub 仅恢复新连接，不迁移存量 socket。
- 非 loopback listener 无来源 allowlist 时拒绝启动。

## 14. R14 隔离 nginx 原生门复现

R14 native gate 是显式 opt-in 的 Linux 远端门，不属于普通 `cargo test` 默认集合。它只在任务批准的隔离机 `root@192.168.100.71:22`、路径 `/root/wsnet-r14-isolated-20261015` 和回环端口 `18480`（明文 H1/WS）、`18443`（TLS/H1/H2）、`18481`（真实 Hub）执行；禁止对系统 nginx、全局配置、其他服务或旧 `/root/wsnet` 路径操作。远端所有命令须严格校验 SSH host key，进程/临时文件/Cargo 目录限定在该 root。不得关 TLS 验证、修改 trust store、hosts 或 DNS。

从项目根目录依序运行：

```powershell
pwsh -NoProfile -File tools/r14/pack.ps1
ssh.exe -p 22 -o BatchMode=yes -o StrictHostKeyChecking=yes root@192.168.100.71 "cd /root/wsnet-r14-isolated-20261015/source && bash tools/r14/deploy.sh"
ssh.exe -p 22 -o BatchMode=yes -o StrictHostKeyChecking=yes root@192.168.100.71 "bash /root/wsnet-r14-isolated-20261015/source/tools/r14/run-self.sh"
```

`pack.ps1` 按当前 dirty 文件生成带 SHA-256 清单的最小 Cargo 源包并严格 SCP 到已 marker 认领且空的隔离 `source/`；包排除 `.git`、`target`、`.dsh`、缓存、运行配置及凭据。远端确认清单源文件字节一致后，deploy 仅以已验签解包的 nginx 1.30.6 二进制、私有 prefix/config/PID/log/cert 与专用 `-p/-c/-e` 参数启动回环服务，并记录配置与证书散列。私有自签 `localhost` CA 文件只作为该测试客户端显式信任的 root，hostname 与链校验仍开启。run-self 隔离 HOME/Cargo/TEMP/target、离线且 `-j1` 顺序执行 wsnet-node all-target check、all-target Clippy 和显式 ignored 的 required-env 真实 nginx→Hub→TCP target SELF；每条原生命令保留唯一 raw、自然退出码及 receipt。当前 focused SELF 是最小认证 POST 垂直链，不覆盖此 R14 的完整 H1 reuse/H2 多 sid 交错/SSE flush/WS/profile/path-negative/CA 负控契约，因此其绿不能代表 R14 全部出口或正式 PASS。若当前测试需要证书/CA，必须由本隔离 prefix 生成并只信任精确 CA；不会关闭 TLS 验证。

run-self 在 Cargo 结束后自动调用 cleanup。若需独立人工清理，同样使用严格 SSH：

```powershell
ssh.exe -p 22 -o BatchMode=yes -o StrictHostKeyChecking=yes root@192.168.100.71 "bash /root/wsnet-r14-isolated-20261015/source/tools/r14/cleanup.sh"
```

cleanup 只对 marker 匹配、可证实属于该 prefix 的 nginx master 发 graceful `quit`，有界等待并核验 PID 与三个授权端口均归零；若归属不明或残留则失败停止，不扩大清理范围。收集源码/前端包/配置/证书指纹、`nginx -V`/`nginx -t`、ALPN、原生命令退出码、完整汇总及自然退出/端口回收证据后，按独立验收流程交接；coder 自检不是正式 PASS。

## 15. R15 传输配置键与测量边界

### 14.1 `[transport]` 新增键

| 键 | 类型 | 默认 | 语义与边界 |
| --- | --- | --- | --- |
| `extra_ca_files` | 字符串数组（≤8） | `[]` | 每个元素是一个 PEM 文件绝对路径（≤4096 字节），**追加**到两载体共同的编译期公共信任根之上，绝不是替换。HTTP 侧是 `reqwest` 的 `rustls-tls-webpki-roots` 编译根集；WSS 侧由 `crates/wsnet-node/src/tls.rs` 以同一个 `webpki-roots` 快照（`=1.0.9`，`Cargo.lock` 中已存在的版本）为底，再逐条 `add` 配置的额外 CA（`Connector::Rustls`）。因此 `extra_ca_files = []` 与非空两种情况，`carrier = "post"` 与 `carrier = "ws"` 看到的锚集合完全一致；不再读取任何平台 bundle（`/etc/ssl/...`），也没有「读不到 bundle 就降级/仅告警」的分支。配置的 CA 文件读不到、不是 PEM、或解码不出证书，都是**构造期配置错误**（节点启动失败），绝不静默丢弃该锚。hostname、有效期与链校验始终开启，全 API 无「关闭校验」入口。 |
| `user_agent` | 字符串（≤128 字节，可打印 ASCII，无控制字符/前后空白） | 未设置 | 唯一稳定的应用标识；未设置时取本构建自身的 `wsnet/<version>`。它**不是**每请求轮换的浏览器头，也不由对端提供。所有载体（POST/profile/SSE/WS 握手与升级探测）发送同一个值。 |
| `padding_max_bytes` | 整数 0..=1024 | `0` | 默认关闭的填充上界。`0` 表示不产生填充；非 0 时每条**新封装**的明文记录在 `0..=min(上界, 记录明文余量)` 内独立取值（离散、上限有界），复用既有线协议的 `padding_len` 字段，不改封包格式、不改 nonce。填充与后台请求共用同一个额外预算，预算不足时填充为 0 并照常发送业务，不影响 credit、FIFO 或产品 TTL 期限。 |
| `profiles` | 字符串数组 | `[]` | 既有的 profile 列表，R15 起真正被消费：节点按 Hub 端点做一次确定性选择（单元素列表直接取该元素），该选择在会话生命周期内固定，并同时决定请求路径与 body 编码，两者不会逐请求漂移。路径取 DESIGN §6.4 与 Hub `ProfilePaths::default()` 的规范值（`binary`=`/m`、`json`=`/transport/api`、`html`=`/transport/page`、`js`=`/transport/script`、`css`=`/transport/style`）。 |

这些键都经既有 CLI 配置装配路径（`ClientConfig` → `Node::build`）生效，未新增 CLI flag，也不存在「只有测试 API 能构造、产品路径不消费」的键。

`carrier = "ws"` 且 `[transport] data_fallback = true` 时，降级回退的 POST 载体由**同一份**配置装配（同样的 `extra_ca_files`、`profiles`、`user_agent`），不再构造一个丢弃这些键的默认工厂；因此私有 CA 部署在 WSS 上认证成功后，回退的 POST 载体同样信任该 CA。`carrier = "post"`/`"auto"` 时回退集为空（POST 对本身没有可区分的回退族）。

### 14.2 `[decoy]` 后台请求

`[decoy]` 沿用既有字段（`enabled` 默认 `false`、`interval_min_secs`/`interval_max_secs` 落在 2–15 秒、`max_bytes_per_sec`、`allowed_origins`）。R15 的实际边界：

- 只在 `enabled = true` 且 `allowed_origins` 非空时运行；目标是同站/显式允许的 origin，只发 GET/HEAD 类资源读取，不发送认证请求，不占用 requestId credit。
- 每会话在飞至多 1 个，读满独立预算即停；预算不足则本轮跳过，业务不受影响。
- 跟随重定向被禁用；不执行同站资源里的任何脚本，不读取无界 body，按**实际读取字节**扣费。
- 会话进入终态（`Closed`/`Offline`）即退出，`Degraded` 或未 `Ready` 时暂停；持有的是 Hub 会话的 `Weak` 引用，不会用 `Arc` 环把 Hub/Node 钉住不放。

### 14.3 测量语义边界（不得越界声明）

R15 的 SELF 与正式采样只声明以下语义，任何报告都不得扩大。Task37 只读裁决 N1–N3 的方法澄清已并入本节；澄清只限定读法，不新增测量、不改任何 raw 值：

- `offered_bytes` 是本进程交给 forward 的**业务应用字节**；`returned_bytes` 是本进程从 forward 读回的字节；`actual_target_bytes` 是**目标自己的回执**（echo 服务端计数它真正写回的字节，样本记录其差值），不是 offered 也不是排队量。
- `pad_plaintext_bytes` 是本会话 seal 路径给**明文记录**增加的量。它**不是** TLS 物理线字节：填充只有经载体密文才成为物理字节，本实现不插桩 TLS record 层或 nginx 字节计数器，因此 JSONL 中 `tls_wire_bytes` 恒为 `null` 并附 `tls_wire_bytes_reason` 明文说明，绝不用常量冒充观测。
- `bg_bytes_read` 是后台生产者 chunk 循环实际读取的 **HTTP 负载**字节，同样不是 TLS 物理字节；`bg_budget_rejections`/`pad_budget_rejections` 是真实预算拒绝计数。
- `first_byte_ms` 是 forward 写入到首个返回字节之间的本进程单调时钟墙钟，另记 UTC 窗口与 `mono_ms`；`first_byte_ms_p50`/`p95` 与 `throughput_target_bytes_per_sec` 只是分布记录。
- `tls_protocol`/`tls_cipher`/`http_version`/`profile_path`/`uatag` 取自前端自己的 access log（该 cell 自己的请求行）；其中 `http_version=HTTP/2.0` 是前端对该次真实响应的独立记录，不是探针字段。服务端 `$ssl_curves` 是 offered 列表，不得当 selected KX；TLS1.3 密码套件名也不单独证明 PFS。
- `tls_negotiated_kx`/`alpn` 取自用同一生产信任配置（`crates/wsnet-node/src/tls.rs`，固定只 offer `http/1.1`）驱动的 rustls **单行探针**握手（本机回环前端，不是公网；也不是每 cell 的 TLS 聚合）：它记录的是 **WSS 上下文**那份生产 config 的握手元数据，**不是**同一条记录里 POST 载体那条连接的直接 ALPN/KX 观测。POST 侧 `alpn=h2` 只能由前端 `http_version=HTTP/2.0` 作协议推断，本轮没有对 POST 连接的 ALPN 直接插桩。各 carrier 事实按来源分层阅读：不得读作互相矛盾，也不得据此声称「WSS 上下文协商 = POST 协商」。原始 raw/JSONL 值一字不改；业务量的真值以 `actual_target_bytes`（echo 服务端自计数差值）为准。
- JSONL 的 `upstream_body_bytes` 实际取 access log 的 `$body_bytes_sent`（前端统计的响应体字节），且只取该 path **最后一条**匹配行：既不是后端 upstream 累计字节，也不是 cell 聚合，不得据此推导业务量；原始值原样保留、不重写。同理上面那组 access-log 派生字段也是「最后一条匹配行」回读，不是 cell 聚合；本轮各 cell 同值故具代表性，未来若同一 path 混入不同版本/UA，cell 记录不自动构成聚合。
- 公共正例（`public_*_context_tls_only_handshake`）的 3/4 号 receipt 入口分别调用 `wsnet_node::client_config(Vec::new())` 与 `WsTransportFactory::new().client_config()`，二者解析为**同一份** `tls::client_config(vec![])`（编译期默认锚集合，ALPN 仅 h1）。因此 4/4 证明的是**默认编译锚集合**能对真实公共链完成 full-chain + hostname + 有效期验证，**不是** `reqwest`/HTTPS 客户端自身完成公网拨号；HTTPS 与 WSS 的锚集合等价由 `Cargo.lock`/feature 静态身份加「额外 CA 的实际私链闭合」门成立，不由该公网正例单独证明。
- 1/2 号旧 `openssl s_client`（系统信任库）只是诊断：不默认正例、不追认，不得用于补记或替代产品正例；原位与 SHA 未动。公网预算 **4/4 已用尽（remaining 0）**：不加第 5 次、不换 host/代理、不自动重试、不重置 receipt。
- 公共正例与采样只覆盖 C2S 方向的**明文记录填充**与 **HTTP 资源 body** 计量（`tls_wire_bytes` 恒 `null` + 原因）；不覆盖 S2C 方向，也不含「更快/相似/不可识别/抗封锁」等任何阈值或效果声明。
- 采样只统计**真实原生生产者**流量；`sample 0` 如实报告，不预设效应、不伪造效果。
- 不引入浏览器相似度、不可区分性、抗封锁或性能通过阈值；数据吞吐/延迟/资源多计数来源须各自说明，常量形状不当作真实计数器。

### 14.4 R15 隔离前端门复现

R15 native gate 与 R14 同构但完全隔离：批准的隔离机 `root@192.168.100.71:22`、新 root `/root/wsnet-r15-isolated-20261016`（0700 owner marker）、**仅三个回环端口** `18490`（明文 H1/WS）、`18453`（TLS H1.1/H2）、`18491`（真实 Hub）。三种证书场景（有效 / hostname 不匹配 / 已过期）在**同一个 `18453` TLS listener** 上按顺序切换证书完成：`tools/r15/start-front.sh cert <valid|wrong-name|expired>` 会先 graceful quit 本 prefix 自己的 master 并等待其退出，再把 `certs/active/` 指向对应叶证书、重渲染配置、重启，并用自带 `openssl s_client` 回读确认实际服务的叶指纹后才返回成功；不新开端口、不碰系统服务、不读既有业务配置。**不读取/复制 R14 的私钥、nonce、业务配置或旧源码包**；只读复用 R14 已验证的官方 nginx 1.30.6 二进制（SHA-256 `00e4114d5c7109e02eded67f90afd5b1d294ea584c9b65cb9e2644ce65f4394a`，每次启动前重新校验）。新 CA、`CA:FALSE` 叶证书与测试私钥全部只在该 root 下生成。

> 历史偏差：早期 Task35 版本曾在 `18451`/`18452` 上额外开两个 TLS listener 做负控。该偏差未获批准、不予追认，授权端口集合始终只有上述三个。

从项目根目录执行：

```powershell
pwsh -NoProfile -File target/r15-sync/pack.ps1 -Stamp 20261016T2310Z
ssh.exe -o BatchMode=yes -o StrictHostKeyChecking=yes root@192.168.100.71 "bash /root/wsnet-r15-isolated-20261016/tools/r15/unpack.sh && bash /root/wsnet-r15-isolated-20261016/tools/r15/run-self.sh"
```

`tools/r15/run-self.sh` 只跑 coder 自己的 SELF：changed-crate all-target lint（config+session+node）、**实际执行**的新 padding/extraBudget/config 单测、真前端功能门、以及 **4 cell × 1 × 15 秒 = 60 秒** 接线采样，全程 native ≤30 分钟（不含编译）。正式矩阵是 **4 cell × 3 repeat × 60 秒 = 720 秒（12 分钟）**，由 `tools/r15/run-formal.sh` 交给**不同的正式测试者**执行；coder 不跑正式 12 分钟。

公网默认根正例的**唯一**产品入口是 `crates/wsnet-node/tests/r15_front.rs` 中两个 env-required、`#[ignore]` 的显式门：

```text
cargo test -p wsnet-node --test r15_front -- --ignored public_https_context_tls_only_handshake
cargo test -p wsnet-node --test r15_front -- --ignored public_wss_context_tls_only_handshake
```

它们分别从 `wsnet_node::client_config` 与 `WsTransportFactory::client_config`（即产品两载体真正使用/构造的同一信任配置）建立 TLS-only 连接：只做 DNS/TCP/TLS，随后断开，不发送 HTTP 请求、WS 帧、认证、业务或背景负载；不重试、不换域名、不走代理。全轮**最多 4 次**尝试（失败同样计 1），早先两次 `openssl s_client`（系统信任库，**不是**产品配置）已消耗预算且不可重置或删除，剩余 2 次（HTTPS context / WSS context 各一次）保留给正式测试者。每次尝试在握手**之前**先写持久 receipt；receipt 数达到 4 即拒绝，`R15_PUBLIC_TLS_RECEIPTS` 指向的目录不得清空来「重置」。

`tools/r15/public-probe.sh` 现在只是**诊断用**的系统根探测（`openssl s_client`），不代表产品信任路径，也不得用于消耗剩余 2 次。产品侧握手事实（SAN/链/协议版本/密码套件/**实际协商 KX 组**/ALPN）只由上面的 in-tree 门记录，不拿独立 `openssl` 产物冒充 Node 配置。

R15 门全部是 `#[ignore]` 的显式门，读取 runner 提供的必需环境变量；变量缺失即失败，不会静默跳过为通过。前端用自签 CA 时只作为该测试客户端显式信任的 root，hostname/链/有效期/PFS 校验全部保持开启。

### 14.5 R16 协议/载体 parser 持续 fuzz 的复现与边界

R16 用**可复现 seed 的变异 harness 真实调用生产 parser**（T20）：不是 coverage-guided，不是 sanitizer/ASAN，不是 libFuzzer，项目里也没有任何仪器化覆盖率；零新依赖，RNG 与 SHA-256 都在 harness 文件内。

| 组 | 生产入口 | 载体/协议面 |
| --- | --- | --- |
| G1 | `wsnet_protocol::Record::decode_prefix` / `Record::decode`、`Canonical::from_bytes_bounded` | record framing、canonical metadata |
| G2 | `wsnet_transport::post::decode` | `envelope_len:u32be + envelope` 列表、64 记录 / 256 KiB 双上限 |
| G3 | `wsnet_transport::sse::SseDecoder::{feed,finish}` | SSE 行/事件流式解析后再 base64；任意网络分块 |
| G4 | `wsnet_transport::ws::decode_ref`、`profile::json::decode`、`TemplateProfile::decode` | WS 单消息一信封边界、JSON/HTML/CSS/JS profile |
| G5 | 绑定的 `POST /m` → `Hub::feed_records` → engine feed（`open` → `Record::decode`）→ `on_open` → `authorize_open` → 真实 loopback dial | 已认证纵向：真实认证 + 合法 BindProof → 生产 parser → 真实 consumer |

复现入口（从项目根目录；`--offline`，先 dot-source `..\_net\env.ps1`，并把 `TEMP`/`TMP` 指到 `target\rust-tmp`）：

```powershell
pwsh -File tools\r16\run.ps1 -Mode smoke -Label r16-smoke-1      # coder 接线自检：5 组各 30 秒，只证接线/观测面
pwsh -File tools\r16\run.ps1 -Mode formal -Label r16-formal-1    # 正式：5 组 × 20 分钟 = 100 分钟，单轮连续
$env:R16_REPRO='G1:4242:178'                                     # 单例逐 byte 复现 (group:seed:caseIndex)
cargo test --offline -p wsnet-hub --test r16_vertical -- --nocapture r16_g5_diagnose_damaged_bindproof_does_not_end_the_session
```

口径与边界（不得改写）：

- **`test result` 与退出码**：`0` = 自然跑完无红；`101` = harness 找到 red 或 panic（自然失败）；`86` = per-case 看门狗判定某例 hang（已先落 preimage）；被 runner 按工作集上限/墙钟上限杀掉记 `terminated`，**既不算自然失败也不算通过**。
- **峰值**：Windows `PeakWorkingSet64` 每 500 ms 采样取组内 max，同时记录采样次数与观察 PID。这是进程 working set 峰值，**不是** Linux kernel RSS，**不是** per-case 内存，**不是** bounded memory 证明；未测的组不填数字。
- **分层**：`post::decode` 等纯解码层对非法/不完整输入返回 `Err` 且零副作用即合规，**不**要求消费合法前缀；profile/base64 坏是整体前置拒；SSE 的网络 chunk 不是 record 边界（事件终止才 base64 解码）；WS fragmentation 由库重组，不把 TCP read 当消息边界。
- **MAC 前被拒不计深层覆盖**：G5 把「真实 session key 重封后改明文」（到达 semantic parser）与「直接改 envelope / 坏 BindProof」（MAC 前层）分开统计，负例不出现 dial，也不计入到达 parser 的 opens。
- **G5 不使用假证据**：只观测测试自己持有的 loopback target 的 accept 计数与生产 `Hub::auth_open_counts()`；不假 mock 计数器、不绕验证、不改 registry、不注入 callback/ticket。
- **失败样本**：先存原始 input byte（`.raw`）+ `.hex` + `.json`（SHA256、seed、caseIndex、入口、参数、期望谓词、层、观测），再在 ≤60 秒内 minimize 与复放，minimize 写独立 `-minimized` stem；unique 红样本不覆盖、不删除。
- **不是**覆盖率证据：max_input 是喂入上界，不是有界内存证明；`target/r16-core-*` 之外不产生仪器化覆盖率数据。
