# wsnet 各端用法与 Local Forward 设计契约

> 状态：本文记录当前操作接口与行为边界。当前源码使用单一 `wsnet` 二进制，`wsnet hub ...` 启动 Hub、`wsnet run` 启动客户端；不再以规划中的独立 `wsnetd` 为当前 CLI。源码存在或开发账曾关闭不等于当前工作树已重新验收。具体当前范围与验收证据见 [开发清单](DEVELOPMENT-PLAN.md)，开发入口见 [AGENTS](../AGENTS.md)。
>
> 旧版 `wsnetd check/serve` 和本文早期的“计划 CLI”是历史设计，不可照抄；部署迁移为同一 `wsnet` 可执行文件，通过 `wsnet hub check/serve` 操作 Hub。

## 1. 各端职责

| 端 | 用法 |
| --- | --- |
| nginx / Web 站点 | 公网监听 443、终结标准 TLS；精确转发 wsnet 载体路径，其他路径提供正常站点 |
| Hub（`wsnet hub`） | 认证节点、维护 lease/服务目录/ACL、编排流与中转，可作为直接出口 |
| 节点（`wsnet run`） | 主动连接一个或多个 Hub，提供本地 SOCKS5、发布服务、接受授权出口/中转请求 |
| 本地应用 | 通过 SOCKS5 访问普通地址；通过 Local Forward 访问“节点 + 服务名” |
| 本地管理 CLI | 仅经本机 IPC 控制运行中的 `wsnet`，查看服务并增删临时 forward，不开放公网管理 API |

## 2. 当前 CLI 与迁移

```text
wsnet hub check --config /etc/wsnet/server.toml
wsnet hub serve --config /etc/wsnet/server.toml

wsnet check --config ~/.config/wsnet/client.toml
wsnet run --config ~/.config/wsnet/client.toml
wsnet status [--endpoint ENDPOINT]
wsnet status --json [--endpoint ENDPOINT]
wsnet services list [--hub HUB] [--node NODE]
wsnet forward add ...
wsnet forward list
wsnet forward remove NAME
wsnet keygen --node NODE
```

`wsnet` 是一个二进制的两个运行角色：`wsnet hub ...` 进入 Hub 子命令，`wsnet run` 运行 Node 客户端。早期文档里的独立 `wsnetd` 与“计划 CLI”仅为历史草案；将旧 `wsnetd check/serve` 操作迁移为 `wsnet hub check/serve`，并使用当前同一个 `wsnet` 可执行文件。旧 `wsnetd` 文件名不是当前源码承诺的兼容入口。

`wsnet status/services/forward` 通过 Unix domain socket（Windows 为 named pipe）访问同一用户的本地控制服务。IPC 文件权限/绑定范围依操作系统与配置实现，不在此推断跨平台 ACL 等价；不得把该控制接口绑定公网 TCP。

动态 `forward add` 默认只存内存，进程重启即消失；持久 forward 写进配置文件 `[[forwards]]`，CLI 不自动改写主配置。

`wsnet status` 报告 `streams open`／`forwards active`／`services published`／`control requests` 四个真实计数。控制面 wire 上另有 `bytes_sent`／`bytes_received`，但当前实现没有载体字节计数生产者（daemon 用默认值填这两个字段），`status` 会明确打印 `bytes counters not wired`，而不是用默认 0 冒充流量；本波 traffic 证据是 `forward list` 的 `flows=N`（连接前后回落）与真实 TCP/UDP 目标侧观测到的收/发字节，本文不承诺累计字节统计（真载体物理计量另归后续 scope）。

### 2.1 机器可读状态

`wsnet status --json` 使用与文本模式相同的本机 IPC 与 `--endpoint` 选择规则；不连远程管理 API，不读取客户端配置或密钥。成功时 stdout 只有一行完整 JSON（加换行），诊断写 stderr；连接失败、非法 endpoint、daemon 拒绝或不匹配的回复均沿用非零退出码，stdout 为空，不输出伪造的成功对象。省略 `--json` 保持原人读文本。

```json
{"schema":"wsnet.status/v1","endpoint":"wsnet-example","daemon":"running","node_id":"client-a","uptime_secs":12,"hubs":[{"hub_id":"hub-a","state":"ready"}],"counters":{"streams_open":0,"forwards_active":0,"services_published":0,"control_requests":3,"bytes_sent":null,"bytes_received":null},"unavailable":["counters.bytes_sent","counters.bytes_received"],"unavailable_reason":"no carrier byte accounting producer in this build"}
```

- `schema` 固定为 `wsnet.status/v1`；同版本可增加字段，消费者不应依赖字段顺序。
- `endpoint` 为实际使用的本机控制端点（Windows 是去除 `\\.\pipe\` 前缀的 pipe 名，Unix 是 socket 路径），不是 Hub URL。
- `daemon`：`starting`、`running`、`stopping`。`hubs` 保留控制回复顺序；`state` 为 `offline`、`authenticating`、`binding`、`hello_pending`、`ready`、`degraded`、`closed`，无 Hub 时为空数组。
- `uptime_secs` 与四个已接线计数是非负整数；真实零仍为 `0`。字节计数在本构建中**始终为 `null`**并列入 `unavailable`，是否可用不根据数值为零或非零猜测。它们不是流量为零的证据；未来接线须显式更新能力与对应测试。
- JSON 保留完整的 u64 十进制数；JavaScript 等以双精度解析数字的消费者应注意超过 2^53 的精度边界，必要时使用支持大整数的解析器。
- 输出不含 PSK、载体闸门令牌、密钥路径或客户端配置；节点和 Hub 身份与 endpoint 是本机状态的公开部分。

## 3. Hub 与节点启动

### 3.1 Hub

**TLS 安全边界**。按[开发账中的裁决 B](DEVELOPMENT-PLAN.md)，当前原生客户端允许 TLS 1.2 静态 RSA 密钥交换。若服务端选择该方式，日后泄露证书私钥可能使已录制的外层会话被解密。需要前向保密时，应在 TLS 终止端禁用静态 RSA 密钥交换，使用 TLS 1.3 或采用 ECDHE 的 TLS 1.2，并核对实际协商结果。使用 RSA 证书签名的 ECDHE 与静态 RSA 密钥交换有区别。不得关闭证书链、有效期或主机名验证。

```bash
wsnet hub check --config /etc/wsnet/server.toml
wsnet hub serve --config /etc/wsnet/server.toml
```

Hub 后端只监听 loopback / Unix socket，由 nginx 对外暴露标准 HTTPS、SSE、WebSocket。节点凭据和 ACL 必须显式配置，默认不允许任意节点互为中转。

载体所在的反向代理 `location` 应显式设置 `proxy_read_timeout`，覆盖预期的自然 Idle 时段。本项目当前认证会话寿命为 900 秒，部署可使用 `proxy_read_timeout 960s;`，让认证寿命和协议期限负责关闭会话。过短的前端读取空闲超时会先行切断没有心跳流量的 WebSocket/SSE。这个设置不改变 proof 的 2 秒 due、12 秒 expiry 或 10 秒恢复期限；不要通过增加固定心跳来维持 Idle。变更后先执行前端配置语法检查，再平滑重载，并验证生产自然 Idle 至少 120 秒。

SSE 的 `/api/stream` 还应核对代理的非缓存读取缓冲区。关闭响应缓存时，NGINX 仍用 `proxy_buffer_size` 限制每次从上游读取的量；4 KiB 的缓冲区可能把大业务事件切成持续的小 TLS 记录。生产验证中，保持即时转发并将该路径设为以下配置后，完整业务窗口通过，下行重新出现约 16 KiB 的 TLS 记录：

```nginx
# 放在保留原 proxy_pass、认证转发头和超时设置的 /api/stream location 内。
proxy_buffering off;
proxy_buffer_size 16k;
proxy_buffers 8 16k;
proxy_busy_buffers_size 32k;
```

这不是等待缓冲区填满再发，也不增加协议填充或改变恢复预算；非缓存 SSE 的单个读取缓冲区会从约 4 KiB 增加到 16 KiB。配置语义见 [NGINX proxy_buffering 文档](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_buffering)。修改后必须通过语法检查，并核对实际流量、字节完整性和控制进展，不仅检查 TLS 记录尺寸。

部署有 WAF/CC 时，还要核对载体 POST 的请求频率。小块高频写入即使带宽很低，也可能超过同 URI 的速率限制。2026-11-11 的生产验证中，站点规则为同 URI 100 次/10 秒、来源封禁 600 秒；命中后前端返回 444，并在 H2 上表现为流重置。应先按时间关联前端访问日志与 WAF 拦截记录，再判断是否为载体故障。持续封禁超过协议期限时，旧业务流会终止，自动重认证不能迁移原 TCP 流或安全重放结果未知的应用请求。不要为取得测试通过关闭全局防护、放宽协议期限；应另测符合部署频率策略的负载，分别记录容量保护、策略拒绝和真正的恢复失败。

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

### 3.4 部署闸门、自助注册与管理页

三样东西，一套流程。**闸门密钥**让扫描器无法把部署和普通站点区分开；**自助注册**让客户端自己申请节点 ID 与 PSK，
不必由运维手工生成再想办法传过去；**管理页**在独立端口上批准、撤销与维护 ACL。

Hub 侧配置（`server.toml`）：

```toml
[server.gate]
key_file = "/etc/wsnet/gate.key"   # 或者 key = "…"；至少 16 个字符

[server.enroll]
enabled = true
state_file = "/var/lib/wsnet/enroll.json"

[server.admin]
listen = "127.0.0.1:18444"         # 想对外就配 allow_from
key_file = "/etc/wsnet/admin.key"
allow_from = []                    # listen 不是 loopback 时必填，例如 ["192.168.100.0/24"]
```

客户端侧对应的管理页（`client.toml`），结构与 `[server.admin]` 同构——独立端口、独立凭据：

```toml
[client_admin]
listen = "127.0.0.1:18445"
key_file = "/etc/wsnet/client-admin.key"   # 或者 key = "…"
allow_from = []                            # 同样是"写了就穷尽适用"
cookie_ttl_secs = 3600
```

`is_enabled()` 要求 `listen` 与密钥两者齐备：只写 `listen` 不会开端口，只写密钥不会开端口。不配置这一段，
客户端就不提供管理页——不是"有页面但拒绝"，而是根本没有那个监听器。页面本体与 Hub 管理页是同一份资源
（`wsnet_hub::assets::find_admin`），所以两边的界面永远一致。

`[server.admin] allow_from` 是**真的在检查**的，不只是 schema 校验：监听器带连接来源信息，
来自列表外地址的请求在凭据校验之前就被 `403` 拒掉（不是 `401`——否则操作员会看到一个永远不接受
正确密码的凭据框）。列表为空时不做来源过滤，此时绑定地址就是全部边界；写了列表就穷尽适用，
连 `127.0.0.1` 也要点名才放行。这是唯一做来源过滤的监听器：客户端端口在反向代理后面，
所有对端都表现为 `127.0.0.1`，在那里检查来源没有意义。

`wsnet hub check --config …` 会把三段逐条报告出来（`gate` / `enrollment` / `management`），配置写错在这里就会失败，
而不是等到第一个客户端连不上。

#### 3.4.1 闸门：没带密钥就是 404

配了 `[server.gate]` 之后，没带闸门密钥的请求——`/ws`、`/m`、`/api/stream`、`/portal/`、`/download/`、`/api/*`、任何未知路径——都得到
与"路径不存在"**逐字节相同**的 404。这不是状态码层面的伪装：body、`Content-Length`、`Content-Type` 全部一致。

**唯一的例外是站点本身**（`GET`/`HEAD` 打在站点真有的路径上）：`/`、`/style.css`、`/robots.txt` 这些不带密钥也回
`200`。理由很直接——一个自称是网站、却连 `GET /` 都用同一张 404 打发的部署，没有对来访者说过任何可验证的话。
所以闸门保护的是**除站点以外的一切**：载体、门户、下载、节点名单、管理 API。陌生人找到端口，看到的是一个网站。
写入不算：`POST /` 不带密钥仍然是 404，站点是给人看的东西，不是给人写的东西。

客户端携带方式，按场景选一个：

| 场景 | 头部 |
| --- | --- |
| 原生客户端（`wsnet run` / `wsnet enroll`） | `Authorization: Bearer <派生令牌>`——客户端从 `[[servers]] gate` 或 `gate_file` 的密钥**自动铸造**，密钥本身从不上头 |
| curl / 脚本 | `-u ":$(cat gate.key)"`（Basic，密码字段放密钥） |
| 浏览器 | `Authorization: Basic`，值是 `/enter` 发的**票据**（见下）；在输入框里直接粘贴部署密钥同样可用 |
| 浏览器 WebSocket（门户） | `?gate=<票据或密钥>` 放在升级 URL 上，见下 |

**没有 cookie。** 门户需要的凭据由 `/enter` 交给页面，页面自己保存、自己出示。R1-d 起 `/enter`
交出的不再是部署密钥本身，而是一张**票据**：HMAC 派生值 `<expiry>.<sid>.<tag>`，sid 每次进入都是
新的、24 小时后过期——部署密钥是一条永久关联标签，任何拿到过重定向 URL 的东西（浏览器历史、截图、
复制的链接）都能把它收集走，且永不改变。

1. 打开 `https://<hub>/enter`，浏览器弹出凭据框——**用户名或密码任一**填闸门密钥即可；
2. 校验通过后 Hub 返回 303，`Location` 是 `/portal/#gate=<票据>`。票据放在 **fragment** 里，因为 fragment
   永不被浏览器发往服务器；换成 `?gate=` 就会明文落进 nginx 的 `$request` 日志；
3. 页面读到之后立刻 `replaceState` 把地址栏里的 fragment 擦掉，把票据存进 `localStorage`（和它一直存着的
   节点 PSK 同一处），此后每个 `fetch` 都带 `Authorization: Basic <票据>`；
4. 需要开 `WebSocket` 时，页面把**同一份凭据**拼进升级 URL（`?gate=<票据>`，下一节），因为浏览器**任何上下文都不能**给握手设头。

票据**不是一次性的**：24 小时内它是一个可重放的常量值，换来的是不再是部署恒定密钥、且有了过期上界。
票据过期后连接会被同形 404 拒绝，门户会在列表/入网面板提示并给出「重新进入 /enter」的链接——重新走一遍
第 1 步即可，浏览器通常还记着凭据框的答案，这一次是无感的。

不想走 `/enter` 也可以：直接把密钥粘进门户的 **gate key** 输入框，它同样会被记住。轮换闸门密钥后，
两边都要重新给一次。

`/enter` 是整个部署里**唯一**会回 `401` 的路径。想彻底不要这个入口，设 `enter = false`——那时浏览器只能靠
`Authorization: Basic` 访问 HTTP 部分，WebSocket 走不通，门户在闸门开启时无法使用。

##### 浏览器怎么在握手上带密钥 `?gate=`

浏览器**任何上下文**都不能给 `WebSocket` 握手设头：页面不行，扩展的 offscreen 文档也不行。而后者还是
`chrome-extension://…`，跟 Hub 不同源，连 cookie 这条路都没有（何况闸门已经不发 cookie 了）。

做法就是普通 HTTP 的走法换个位置：**把同一份闸门凭据放进升级 URL 的 query**。

```text
wss://your-hub.example/ws?gate=<票据或部署密钥>
```

它只被 `/ws` 接受，认两样东西：`/enter` 发的**票据**（门户的正常路径，24 小时有效），或部署密钥本身
（`curl`/运维侧的呈递）。原生客户端的 `Bearer` 令牌有独立 domain，不能当票据用，反之亦然。其他路径
仍然只认请求头：在 `/portal/` 上收下 URL 里的凭据等于把握手凭据提拔成站点凭据，所以不这么做。

```toml
[server.gate]
key_file = "/etc/wsnet/gate.key"
```

**代价（请务必知悉）**：openresty/nginx 默认 `log_format` 会记录 `$request`，含 query string，所以密钥会
**明文进入访问日志**。缓解办法三选一，都是部署侧的事：

- 访问日志格式去掉 query（`$uri` 代替 `$request`）；
- 页面只从 `/enter` 的 fragment 取票据（R1-d 后这是门户的默认形态，日志里落的是有时效的票据而非部署密钥）；
- 原生客户端走 `Authorization: Bearer`（每会话从密钥派生的令牌，带时效），它根本不用 URL。

早先的版本铸 60 秒单次令牌（`POST /api/carrier-token` + `Sec-WebSocket-Protocol`）来避免上面这条，
但它让每次重连都要重新铸，而**后台会话根本铸不了**——Hub 重启就变成永久中断。那个开关
（`carrier_token_ttl_secs`）已随之移除：配置里若还留着它，`wsnet hub check` 会直接报错，而不是静默忽略。
#### 3.4.2 站点人格：这个部署对外长什么样

没带密钥的请求看到的是**站点**，不是错误页。`server.decoy_site` 选这套外观：

```toml
[server]
decoy_site = "forum"     # builtin | forum | ai-relay | netdisk | cdn
```

| 名字 | 看起来像 | 首页/资源 |
| --- | --- | --- |
| `builtin`（默认） | 一页最小站点 | 一个 h1、一份 404、透明 favicon |
| `forum` | 讨论板 | `/`、`/thread/<id>`、`/style.css`、`/app.js`、`/favicon.ico` |
| `ai-relay` | 推理网关的文档首页 | `/`、`/docs`、`/models`、`/status` |
| `netdisk` | 网盘文件浏览器 | `/`、`/b/<dir>`、`/app.js` |
| `cdn` | CDN 落地页 + POP 状态表 | `/`、`/network`、`/pricing` |

模板编在二进制里（`web/site/<name>/` 由 `build.rs` 内嵌），所以换人格不用另发文件，Hub 旁边也不需要文档根。
每个模板自带 `404.html`、`robots.txt`、`sitemap.xml`、`favicon.ico`——未知路径拿到的是**这个站点的** 404，
不是内置页。

```console
$ wsnet hub check --config /etc/wsnet/server.toml | grep site
  site          : forum (6 static files)
```

`hub check` 会把名字和静态文件数一起报出来：「我设了人格」和「人格真的有文件」是两件事，只有后者意味着
部署不再像默认页。写了一个本二进制没有的名字，`check` 和启动都会拒绝并列出可选名字——**不会**回落到
`builtin`。

自定义站点也可以：`Site::from_dir` 吃一个目录，规则与内嵌模板完全一致（`index.html` 必须有，其余按扩展名
定 `Content-Type`，`.`/`..` 路径一律拒绝）。

三点值得知道：

- **这个端点本身也在闸门内**，所以"持有令牌"蕴含"已持有闸门凭据"。它不是第二扇门。
- **令牌不用 query 参数，是刻意的**：nginx 默认的 `log_format main` 记录 `$request`，含 query string，
  放 URL 里会明文落进访问日志。改日志格式之前，任何想走 URL 的令牌都是在往磁盘上写凭据。
- **它只被 `/ws` 接受，且只对真正的 upgrade 请求有效**。在 `/portal/` 上收下它，等于把一个 60 秒的握手凭证
  提拔成站点凭证。

代价是一个必须写下来的限制：**"restart it when the browser starts" 在开了闸门的 Hub 上不可能工作。**
自动重启重放的是一份存下来的*身份*，而配套的那把令牌只有持有密钥的页面才铸得出来——重启后恰好没有这个页面。
门户会如实说明，不假装它能用。不开闸门的部署没有这个问题，也没有令牌这回事（端点是 404，扩展直接无令牌连接）。

> **以上三段是历史说明，描述的是已被移除的方案，不是当前行为。** 现在浏览器把**同一把部署闸门密钥**放进
> WebSocket 升级 URL（`?gate=`，见 §3.4.1），不再铸令牌、不再有过期时间，因此"开了闸门就无法自动重启"这条限制
> 也随之消失：扩展把密钥和 PSK 一起记住，重连时照原样出示。代价改成了"URL 里的密钥会进默认访问日志"，缓解办法
> 见 §3.4.1。

##### 可选的节点列表 `GET /api/peers`

门户有一个 "Who is online" 区块，每 5 秒问一次 Hub 当前持有哪些租约。它需要 Hub 端显式打开：

```toml
[server.gate]
key_file = "/etc/wsnet/gate.key"
expose_peers = true          # 默认 false
```

**默认关闭，而且理由就在闸门本身**：闸门密钥是这个部署里每个客户端都持有的，一份未按 ACL 过滤的在线节点名单放在受闸门保护的端口上，
等于让任何客户端都能枚举其他所有客户端。开了就是接受这个取舍——运维要看"出口节点在不在线"时它很有用，尤其是排查
`Open(Service)` 被拒：名单里没有对方节点，问题就不在 ACL。

名单读自 registry 而不是会话表，因为"在线"的定义是**租约在**（`Ready` 注册、撤销时消失）：一个已注册但没发布任何服务的节点也在名单里，
一个还在握手的会话不在。未开启时门户会显示 `this Hub does not publish a node list`，那是 404，不是错误。

#### 3.4.2 自助注册：`wsnet enroll`

客户端机器上一条命令：

```bash
wsnet enroll --hub https://hub.example.com:8443 \
             --gate @/path/to/gate.key \
             --out ~/.config/wsnet \
             --note "ops laptop" \
             --wait 300
```

它做四件事：

1. 从硬件派生节点 ID（Windows `MachineGuid`、Linux `/etc/machine-id`、macOS `IOPlatformUUID`），
   首次生成后写进 `identity.txt`，并记下来源（`hardware` / `persisted` / `generated`）；
2. 带着闸门密钥 `POST /enroll`，排队等运维批准；
3. 批准后**只取一次** PSK，写进 `<node>.key`。节点名为 `gate`、`admin` 或 `client-admin` 时使用 `<node>.psk`，忽略大小写。Unix 上新文件权限为 `0600`。
4. 用 `wsnet init` 的同一套写入器生成 `client.toml`，其中 `secret_file` 与 `gate_file` 都指向文件而不是内联密钥，
   所以配置本身可以安全复制。

`--wait 0` 只提交不等待。保存命令打印的请求 ID，批准后用下面的命令领取。把 `REQUEST_ID` 换成实际值，在密码提示处输入闸门密钥。响应含一次性 PSK，请勿写入共享日志。

```bash
curl -u wsnet https://hub.example.com:8443/enroll/REQUEST_ID
```

默认情况下，已有客户端配置、同名节点密钥或不同的闸门密钥会阻止提交。建议选择空目录。仅在确认要替换原文件时使用 `--force`。如果审批期间出现节点文件冲突，命令会尝试把已批准的密钥另存到 `<node>.approved-<进程号>.psk`，报告路径并退出。请妥善保管该文件。

- 404 有**三种**可能：Hub 地址不对、闸门密钥不对、注册没开。设计上它们不可区分，所以命令会把三种都说出来。
- PSK 只交付一次。第二次轮询得到 `expired`——Hub 保留的是节点表里的副本，不是"待领取"的那份。
- 同一节点重复提交不会灌满队列：还在待审时会拿回原来那个 `request_id`。
- `identity.txt` 里的 ID 就是运维在管理页看到的名字，客户端不能自选（`--node` 只在测试/迁移时用）。

##### 在门户里直接注册

没有命令行的那台机器（机房、网吧、手机）用门户的 **Join this Hub** 区块：填 node id（或点 `Generate one`）、写一句备注给运维，
按 `Ask to join`，页面开始轮询，运维在管理页批准后密钥自动填进上面的连接表单，按 Connect 就行。

两点和命令行的差别要知道：

- **node id 是随机的，不是硬件派生的**。浏览器拿不到 `MachineGuid` 这类标识，所以门户只能生成一个随机名字。
  这台机器以后要还用同一个身份，就把生成的名字记下来——否则下次是新节点，得重新批。
- **页面不会替你按 Connect**。PSK 只交付一次，自动连接意味着一把没人看着到来的密钥自己进了会话；
  填好表单、明确告诉你是你自己按的，这个取舍更诚实。

轮询上限 5 分钟；超时了就再按一次 `Ask to join`（同一节点会拿回原来的 `request_id`，不会重复排队）。

#### 3.4.3 管理页

浏览器打开 `[server.admin] listen` 的地址，用管理员密钥登录（Basic，任意一半字段）。页面做四件事：

- **待审请求**：显示节点 ID、平台、备注与提交时间，可以批准或拒绝；
- **已批准节点**：显示节点 ID 与 key id，可以撤销；
- **在线节点与服务**：实时目录，列出当前连着这个 Hub 的节点和它们发布的服务（名字、协议、修订）。
  节点在线但没发布服务也会占一行，因为"在线但没东西"和"不在线"是两种状态，页面上不该看起来一样。
  这份列表**不受** `server.gate.expose_peers` 控制：那个开关是给客户端端口的（闸门密钥人人有），
  而管理端口只有运维能进，正是这份名单该给的人；
- **访问控制**：在 `server.toml` 的 `[[acl]]` 之上追加/删除规则，提交前就在页面里校验 CIDR。
  表单按动作类型只显示该动作读取的字段——`connect_service` 要节点 + 服务名，`connect_node_address`
  要节点 + 网段，`connect_address` 只要网段，`relay` 什么都不用填。这不是简化界面：一条规则对它写下的
  **每个**字段都要求匹配，多带一个无关字段会让它永远匹配不上，所以提交时也只发送该动作相关的字段。
  节点 ID 和服务名都可以从上面那张目录表里直接选（输入框带候选），也可以手填离线节点。

语义边界，值得先知道：

- **批准与撤销都是即时的**，不需要重启 Hub。批准后该节点下一次 `Auth` 就能通过；撤销后下一次 `Auth` 就失败。
- **已建立的会话不会被追溯拆除**：它持有自己的会话密钥。撤销的生效点是下一次 `Auth`。
- **新增的 ACL 规则对下一次 `Open` 生效**，已经在跑的连接保持它开始时那份策略。
- **页面永远看不到 PSK**。`/api/state` 返回的节点表里没有这个字段——它是这张表里唯一绝不能离开 Hub 的东西。
- 管理端口对所有路径回 `401`（不是 404）：浏览器只为 401 弹凭据框。这与客户端端口的 404 伪装是两套语义，
  因为它们防的不是同一种人。
- 管理端口的 cookie 用独立 MAC domain，与客户端闸门密钥不通用，所以一个不能当另一个用；闸门密钥也**不能**管理任何东西。

#### 3.4.4 配置管理：overlay 与 bootstrap

管理页的第五件事是改配置。它**不写 TOML**，而是写一个同目录的 JSON 覆盖文件：

| 角色 | bootstrap（只读） | overlay（页面写） |
| --- | --- | --- |
| Hub | `server.toml` | `server.overlay.json` |
| 客户端 | `client.toml` | `client.overlay.json` |

运行时生效的配置 = bootstrap 逐字段合并 overlay。分开写不是为了好看，是三条具体的理由：TOML 里有注释和
字段顺序，任何"读进来再写回去"的实现都会把它们抹掉；运维可能同时在编辑那份 TOML，两份写者共用一个文件
就会互相覆盖；而 overlay 文件可以整体替换，TOML 不能。所以页面只碰自己那份文件，TOML 一个字节都不动。

页面把每个字段标成三种之一：

- **`TOML 固定`**：只能改 TOML。`hub_id`、`listen`、`auth_nonce_*`、`admin.listen`、`admin.key`（Hub 侧）与
  `node_id`、`client_admin.*`（客户端侧）都在这一类——它们是启动时的身份和监听边界，运行期改它们只会让
  进程和页面各说一套；
- **`TOML`**：当前值来自 TOML，但可以用输入框覆盖；
- **`overlay`**：已被覆盖，旁边有「还原」删除该项。

可覆盖的字段就是 `HubOverlay` / `ClientOverlay` 的字段集，两边不同：Hub 覆盖 `relay_allow`、`decoy_site`、
`portal`、`flow_window_bytes`、`session_window_bytes`、`gate.*`、`enroll.*`、`admin.allow_from`、
`admin.cookie_ttl_secs`、`downloads`；客户端覆盖 `socks_listen`、`allow_from`、`udp_*`、`carrier`、
`servers`、`services`、`forwards`、`acl`、`router`、`http_inbound.*`、`browser_exit.*`、`transport.*`、`decoy`。
**Hub 的 ACL 不在 overlay 里**：它走上面那张 ACL 表单，即时生效，不需要重启。

几条必须知道的行为：

- **保存后要重启才生效。** 页面写的是文件，不是运行中的 Hub。写成功时页面会说"重启守护进程后生效"，
  这句话是真的：`relay`、闸门、注册表、管理凭据都在构造时冻结，热替换它们等于在运行中换掉正在服务的东西。
- **保存前会校验。** API 把 overlay 应用到 bootstrap 的副本上跑一遍 `validate()`，失败就 `400` 并且**不落盘**。
  例如在没有 `[server.gate]` 的情况下打开 `enroll.enabled` 会被拒——注册需要闸门密钥作为"被告知过这个 Hub"
  的证明。
- **未知字段是错误，不是注释。** 两个 overlay 结构都开了 `deny_unknown_fields`。一份来自旧页面的、
  带着本版本没有的键的文档会被拒绝，而不是被 serde 静默丢掉——否则操作员看到"已保存"，实际什么都没改。
- **`wsnet check` 报的是合并后的配置。** 客户端与 Hub 都会加载 overlay 并在输出里标明
  `overlay : <路径> (applied on top of the TOML above)`，所以"校验通过"与"守护进程实际会跑的"是同一份文档。
- **客户端管理页在节点起不来时仍然服务。** 页面存在的意义就是修配置，而最需要修的那种故障——Hub 地址错了、
  密钥对不上——恰好会让节点启动失败。所以管理监听器在 `node.start()` 之前绑定；节点启动失败时进程留在
  "只服务管理页"的状态并在日志里说明，而不是带着页面一起退出。没配 `[client_admin]` 时仍是原来的快速失败。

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

## 13. 验收映射（历史关闭不等于当前复验）

以下是契约到实现/证据入口的导航，**不是待实现清单，也不是本轮验收通过声明**。开发账曾将 R01–R13 标记关闭；该历史决定/记录不证明当前工作树重新通过同一门。本轮（2026-10-26）仅作只读源码与文档核查，未执行测试、构建或 live 门。逐项当前状态、关闭证据与剩余验证只以[开发清单](DEVELOPMENT-PLAN.md)为准。

| 契约/场景 | 实现或测试入口 | 证据边界 |
| --- | --- | --- |
| CLI 与静态配置的 Open 目标选择 | `bins/wsnet/src/main.rs`、`crates/wsnet-node/tests/` | 源码/测试存在不代表当前运行通过 |
| `listen=:0`、重复 name/listen | `crates/wsnet-node/` 与相关集成测试 | 核对开发账的具体门及源码身份 |
| 服务 offline/重注册/revision 生命周期 | `crates/wsnet-registry/`、Node 集成测试 | 不由设计描述推断验收 |
| raw node address ACL 与虚拟域名 ATYP | `crates/wsnet-hub/`、`crates/wsnet-socks/` | 需区分实现、测试定义、实际执行 |
| UDP 来源隔离、TTL、队列与清理 | `crates/wsnet-node/tests/`、`crates/wsnet-hub/tests/` | 审计输入仅索引，未完整追踪/执行 |
| 多 Hub 恢复与存量连接边界 | `crates/wsnet-node/src/node.rs`、`tests/multi_hub_forward.rs` | Node 进程级重启另需 supervisor/operator；不等同于进程自动重启 |
| 非 loopback listener 的 allowlist 约束 | `crates/wsnet-hub/` 与 admin/gate 集成测试 | 当前复验状态见开发账 |

“测试文件存在”只证明用例定义存在；“开发账历史关闭”只描述其记录时点。两者均不得在没有对应当前版本、命令、原生退出码和身份依据时改写成当前全绿。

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

### 15.1 `[transport]` 新增键

| 键 | 类型 | 默认 | 语义与边界 |
| --- | --- | --- | --- |
| `extra_ca_files` | 字符串数组（≤8） | `[]` | 每个元素是 PEM 文件绝对路径（≤4096 字节），追加到两载体共同的编译期公共根。当前 HTTP/WSS 均由 wreq/BoringSSL 使用明确锁定的 `webpki-root-certs = 1.0.11` 完整 DER 集合，再添加全部配置 CA；恢复换池保留该集合。不读取系统 bundle、不回退默认信任。文件不可读、没有 PEM 证书或任一证书无效均为启动错误。链、hostname 和有效期校验保持开启。 |
| `user_agent` | 字符串（≤128 字节，可打印 ASCII，无控制字符/前后空白） | 钉死的 Chrome 桌面 UA（见下） | 唯一稳定的标识值；未设置时取编译进二进制的钉死 Chrome 串（`Mozilla/5.0 … Chrome/156.0.0.0 Safari/537.36`，手工随 Chrome 大版本更新，**绝不**由本项目版本号派生）。它**不是**每请求轮换的浏览器头，也不由对端提供：整个进程、所有载体（POST/profile/SSE/WS 握手与升级探测）发送同一个值。钉默认值的原因：产品名 UA 会在明文可见的 HTTP 头里直接点名本工具（2026-11-03 劫持抓包中 187/187 条请求都带 `wsnet/<version>`）。 |
| `padding_max_bytes` | 整数 0..=16384 | `512` | 默认开启、上限有界的填充上界（默认 `512`）。`0` 表示不产生填充（关闭）；非 0 时每条**新封装**的明文记录按 `padding_shape` 取样，样本不超过 `min(上界, 记录明文余量)`（离散、上限有界），复用既有线协议的 `padding_len` 字段，不改封包格式、不改 nonce。填充与后台请求共用同一个额外预算，预算不足时填充为 0 并照常发送业务，不影响 credit、FIFO 或产品 TTL 期限。默认值 512 B 低于历史的 1 KiB 兼容线，不改变线协议兼容性；上界从 1 KiB 放宽到 16 KiB 是**线协议兼容性变更**：老客户端会拒绝超限记录，所以两端必须同版本。 |
| `padding_shape` | `"uniform"` / `"web"` / `"grouped"` | `"uniform"` | `uniform` 在 `0..=padding_max_bytes` 内均匀取值。`web` 以约 1400 B 和 16 KiB 为目标，中间区间或预算无法达到目标时不填充。发布后新增的 `grouped` 需编入 [length-privacy](LENGTH-PRIVACY.md)，让同组记录共享输出长度范围，上限为 8–1024 B。三种形状均可用 0 关闭。Hub 下行由 `[server.length_privacy]` 另行启用。 |
| `profiles` | 字符串数组 | `["json", "html", "js", "css"]` | 既有的 profile 列表，R15 起真正被消费：**默认即四个人格 profile**（不写这个键也一样生效），想要裸 POST 载体才显式写 `["binary"]`。节点按 Hub 端点做一次确定性选择（单元素列表直接取该元素），该选择在会话生命周期内固定，并同时决定请求路径与 body 编码，两者不会逐请求漂移。路径取 DESIGN §6.4 与 Hub `ProfilePaths::default()` 的规范值（`binary`=`/m`、`json`=`/api/events`、`html`=`/static/app.html`、`js`=`/static/app.js`、`css`=`/static/app.css`）。 |
| `page_load_prefix` | 布尔 | `false` | 会话建立时先按浏览器的样子把站点外壳取一遍：`GET /` → `GET /style.css` → `GET /app.js` → `GET /favicon.ico`，然后才发第一笔带凭据的载体请求。四条请求都**不带**闸门密钥与 `BindProof`（站点本来就是闸门外的公共面），带 `Referer`、`Sec-Fetch-Dest/Mode/Site` 与 `Accept`，用与全会话相同的 `user-agent`；整组共享 3 秒预算，超时或失败都只是放弃，不影响会话。同一 transport 实例只发一次（`Auth` 重试不会重取页面）。模板缺某个文件时那条回 `404`——浏览器在坏链站点上看到的也是 404。默认关闭：它只在 TLS 被上游终结的地方有价值，且是四次纯开销请求。 |

这些键都经既有 CLI 配置装配路径（`ClientConfig` → `Node::build`）生效，未新增 CLI flag，也不存在「只有测试 API 能构造、产品路径不消费」的键。

`carrier = "ws"` 且 `[transport] data_fallback = true` 时，降级回退的 POST 载体由**同一份**配置装配（同样的 `extra_ca_files`、`profiles`、`user_agent`），不再构造一个丢弃这些键的默认工厂；因此私有 CA 部署在 WSS 上认证成功后，回退的 POST 载体同样信任该 CA。`carrier = "post"`/`"auto"` 时回退集为空（POST 对本身没有可区分的回退族）。

原生 HTTP 载体的 Auth、health、POST、下行轮询和 SSE 请求使用同源脚本 Fetch 上下文，与外壳导航区分：`Sec-Fetch-Dest` 为空、mode 为 `cors`、site 为 `same-origin`，不携带导航的 user/upgrade 提示。Fetch Metadata 仅发送到 HTTPS 或 HTTP loopback/localhost；POST 发送 `Origin`，GET 不发送。`Referer` 限于源站根路径，URL 用户名、口令、业务路径、query 和 fragment 不进入该头。语言与外壳一致；未启用相应解压能力时仍不声明 Accept-Encoding。这些头部不改变绑定证明、签名后的请求体、恢复预算或协议期限，也不代表 TLS/H2 画像已经匹配浏览器。

### 15.2 `[decoy]` 后台请求

`[decoy]` 沿用既有字段（`enabled` 默认 `false`、`interval_min_secs`/`interval_max_secs` 落在 2–15 秒、`max_bytes_per_sec`、`allowed_origins`）。R15 的实际边界：

- 只在 `enabled = true` 且 `allowed_origins` 非空时运行；目标是同站/显式允许的 origin，只发 GET/HEAD 类资源读取，不发送认证请求，不占用 requestId credit。
- 每会话在飞至多 1 个，读满独立预算即停；预算不足则本轮跳过，业务不受影响。
- 跟随重定向被禁用；不执行同站资源里的任何脚本，不读取无界 body，按**实际读取字节**扣费。
- 会话进入终态（`Closed`/`Offline`）即退出，`Degraded` 或未 `Ready` 时暂停；持有的是 Hub 会话的 `Weak` 引用，不会用 `Arc` 环把 Hub/Node 钉住不放。

### 15.3 测量语义边界（不得越界声明）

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

**2026-11-12 wreq 接入边界**：以上 R15 的 rustls TLS-only 收据仅证明原冻结身份。保留的 `client_config` API 目前是兼容诊断，不能证明新 wreq 生产载体的公共信任或 TLS 指纹；新结果须从真实 HTTP/WSS 工厂、TLS/Upgrade/认证/业务链路取得。接入使用固定 wreq0.15.3 和自主配置，无 wreq-util；禁用 redirect 和 HTTP2 自动重试，不改变载体期限与计费。具体完成状态看开发账。

### 15.4 R15 隔离前端门复现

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

### 15.5 R16 协议/载体 parser 持续 fuzz 的复现与边界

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

## 16. 可选 HTTP/HTTPS 入口代理（D 批次）

`[http_inbound]` 让客户端多开一类**透明**入口：监听标准 80/443（或任意端口），从进来的请求里读出目标域名并按 `[router]` 的同一条规则链代理——SOCKS5 用什么路由，这里就用什么路由。**默认关闭**：不写这个段，或不给任何 `listen`，就不会绑定任何端口。

```toml
[http_inbound]
listen = "0.0.0.0:80"          # 明文 HTTP 入口（省略 = 不开）
listen_tls = "0.0.0.0:443"     # TLS(MITM) 入口（省略 = 不开）
allow_from = []                # 非 loopback 监听必须显式写（同 §12）
ca_cert = "http-inbound-ca.pem"     # 首启自动生成
ca_key  = "http-inbound-ca-key.pem" # 首启自动生成
dns_servers = ["223.5.5.5", "119.29.29.29"]  # 直连回退专用，支持 ip:port
# upstream_extra_ca_files = [] # 上游 TLS 额外信任的根（默认只用公共根）
http_upstream_port = 80        # 明文入口的上游端口
https_upstream_port = 443      # TLS 入口的上游端口
```

### 16.1 行为与边界

- **明文入口**：解析请求行 + `Host` 头（HTTP/1.0 无 `Host` 直接 400；absolute-form 与 `CONNECT host:port` 也认）。拿到目标后按 `[router]` 决策：规则命中走 Hub/via，`final = direct` 走本地直连。字节原样 splice，不重写任何头（WebSocket 升级、流式响应照常）。
- **TLS 入口（MITM）**：按 SNI 用本地 CA **现场签发**叶子证书并终止 TLS，之后的明文请求走与明文入口相同的路径。**上行协议保真**：进来的 HTTPS 出去仍是对目标 443 的 TLS（代理作为 TLS 客户端，带 SNI、验证证书），不会降级为明文 80。无 SNI 的握手直接拒绝；客户端必须信任 `ca_cert` 才能无告警使用。
- **每连接一个目标**：目标由该连接的第一个请求决定，后续 keep-alive 请求若换 Host 仍走原目标（透明入口的固有限制）。
- **第一版只做 HTTP/1.1**：入口 ALPN 只提供 `http/1.1`，不支持 HTTP/2/QUIC。

### 16.2 防回环（结构性规则，不可配置关闭）

1. **直连回退不读 hosts 文件**：域名一律用 `dns_servers` 做纯 DNS 查询（UDP，超长回退 TCP），绝不经过系统解析器。请求端 hosts 写了 `github.com <代理地址>` 不会把代理变成自己的目标。
2. **自环拒绝**：直连目标若命中本代理自己的监听地址（含通配绑定同端口），直接 502，宁可拒绝也不成环。
3. 经 Hub 代理的流量由远端解析域名，不受本机 hosts 影响。

### 16.3 证书的签发、信任与分发

- 首次启动自动生成 CA：`ca_key` 是权威（PKCS#8 PEM），`ca_cert` 是它的自签渲染，每次启动按固定参数重建并在字节不一致时刷新——信任锚的效力来自公钥，客户端装过哪一版都继续有效。删掉 `ca_key` 等于换 CA，所有客户端要重新信任。
- **本机安装**：`wsnet install-ca <ca_cert 路径>`，Windows 写入**当前用户**信任库（`certutil -user -addstore Root`，免管理员），并打印卸载命令。
- **局域网其他机器**：直接分发 `ca_cert` 文件，按各平台方式导入信任库。
- `ca_key` 与 PSK 同级敏感，注意文件权限与备份。

## 17. 可选浏览器出口（E 批次，F 批次并入路由）

「浏览器出口」是一类特殊的出口：出口端不是一台能开 socket 的机器，而是一个**浏览器标签页**（门户里发布的服务），它只能用 `fetch` 发请求、用 `WebSocket` 保持连接。所以它**只能承载 HTTP 与 WS，不能承载任意 TCP/UDP**——这是它全部限制的来源，也是它存在的理由。

**用不用、用哪个出口，由 `[[router.rules]]` 决定**（F 批次把 E 批次的独立 `match` 并了进来）：规则多写一个 `exit = "<node>/<service>"`，就表示「这条规则命中的目的地，如果字节确实是 HTTP/WS，就交给这个出口」；不是 HTTP/WS 的流量照走这条规则的普通路由。因此**多个出口就是多条规则**，优先级只有一套——`match` 首个命中，胜者同时决定普通路由和出口，没有第二份模式表需要同步。`[browser_exit]` 段退化为全局参数（可选）：

```toml
[router]
final = "server"

[[router.rules]]
match = ["domain:*.google.com", "domain:*.youtube.com"]
exit = "netease-mac/service-netease-mac"   # 这些域名的 HTTP/WS 走 Mac 门户

[[router.rules]]
match = ["*"]
exit = "office-pc/service-office-exit"     # 其余 HTTP/WS 走另一台；非 HTTP 照常走 Hub

[browser_exit]                     # 可选：所有出口共用的限制
http_ports = [80, 443, 8080, 8443] # 只有这些端口才可能是 HTTP(S)/WS
max_body_bytes = 8388608           # 请求体上限，超过直接 413
ws = true                          # 是否承载 WebSocket 升级
```

`exit` 必须是 `节点/服务名`，两半都要是合法 slug；写错在加载时报错。没有任何规则带 `exit` 时，`[browser_exit]` 段是死配置，什么也不做。

### 17.1 三段门：谁被接管，谁不被接管

一个流要被浏览器出口接管，必须同时满足三条，缺一条就**回落该规则自己的普通路由**（字节完全一致，不重写、不缓存）：

1. **规则的 `match` 命中**：与普通路由同一套判定。两个入口交上来的目标永远是「主机 + 端口」，所以能命中的模式是 `*`、`domain:`、`domain:*.`、`cidr:`；`node:` 与 `service:node/name` 匹配的是「目的地种类」，出口路径不会产生这种目的地，写在带 `exit` 的规则里等于不接管。
2. **端口在 `http_ports` 里**：`match = ["*"]` 也不会去接管 5432 上的数据库连接——只有可能是 HTTP(S) 的端口才是候选。
3. **字节确实是 HTTP 或 TLS**：SOCKS 入口窥探首字节（`0x16` = TLS ClientHello，其余按 HTTP 请求行解析），`http_inbound` 入口直接用已读到的请求头。不像 HTTP 的字节原样交回普通路由。

### 17.2 各入口的行为

- **SOCKS5**：CONNECT 后先窥探。TLS（443/8443 常见）用本地 CA **MITM 终止**，取出明文请求；明文直接解析请求行。命中则按出口协议取回结果，未命中则把已读字节原样喂给普通路由（对应用完全透明）。
- **`[http_inbound]` 明文入口**：沿用已解析的请求头，命中即接管；`CONNECT` 先回 `200 Connection established`，再在隧道内按上面同样的方式窥探（隧道内不是 TLS 就自己回落，不会把客户端晾在那里）。
- **`[http_inbound]` TLS(MITM) 入口**：TLS 已由入口终止，命中后按 `https://` 出口。
- **WS**：客户端握手由本机回应 `101`，帧被终结成字节流；出口侧每个回来的 chunk 作为一条 **binary** 帧发回客户端。
- **`via` 对两条腿都生效**：带 `exit` 的规则如果写了 `via`，非 HTTP 流量沿这条链走，出口那条腿（去够出口节点的服务）也沿这条链走。`via` 里不许出现出口服务的发布节点（§7.6，加载即拒绝）。

### 17.3 已知取舍（浏览器出口的固有限制，不是 bug）

| 项目 | 行为 | 原因 |
|---|---|---|
| 连接复用 | **一次连接一个请求**，响应以 `Connection: close` 关闭定界 | 出口协议是一次 `fetch` 一次应答，没有流水线语义 |
| 响应长度 | 丢弃 `content-encoding` 与 `content-length`，body 读到 EOF | 浏览器 `fetch` 已经解压，原头描述的是不存在的字节 |
| 请求体 | 必须有 `Content-Length`；`Transfer-Encoding: chunked` **回落隧道** | 一个 `fetch` 只能发一段已知长度的 body |
| 请求头 | 不下发 `Host`/`Content-Length`/`Accept-Encoding` 与全部逐跳头 | 这些由浏览器自己决定；`Accept-Encoding` 若不是浏览器自己的，回来的 body 就不是它解出来的 |
| 重定向 | **不跟随**：出口臂用 `redirect: "manual"`，浏览器给回的是 *opaque redirect*（状态 0、无头、无 body），本机无从重建，一律按 **502** 报告 | 要跟随重定向需要出口臂改成 `follow`，属出口侧策略 |
| HTTP 版本 | 对目标可能是 h2/h3，但回到客户端的一律是 HTTP/1.1 语义 | 出口给的是 fetch 的结果 |
| WS 消息边界 | **不保留**：客户端多帧会被拼成字节流，`text` 帧到达对端时是 `binary` | 出口侧按「一次写入 = 一条消息」转发，没有帧类型信息 |
| 100-continue / trailer | 不支持 | 同上 |
| 并发 | 受出口标签页本身限制（一个标签页一条 `fetch` 队列） | 出口是浏览器，不是服务器 |
| 已 MITM 的流 | SOCKS 443 与 `CONNECT` 隧道内的 TLS 一旦终止就**无法再回落隧道**：无法接管时直接回 **502**，而不是静默断开 | TLS 已在本机终结，原始字节已经不存在 |
| 环回目标 | 回落走 Hub 隧道时，目标若是环回/私网地址会被 §9.3 出口守卫拒绝，除非 ACL 用 `host_cidr` 显式写下该网段 | 出口守卫的环回防护优先于一切路由 |

### 17.4 CA 与信任

MITM 需要的信任锚**与 `[http_inbound]` 共用**（`ca_cert`/`ca_key`，默认 `http-inbound-ca.pem`）：一个节点只有一个 CA，客户端只需信任一次。加载条件是「`[http_inbound] listen_tls` 打开 **或** 任一规则带 `exit`」，因此只配置浏览器出口（不配 `listen_tls`）也会生成/读取该 CA，文件落在 `[http_inbound] ca_cert`/`ca_key` 指向的位置。证书安装与分发见 §16.3。

没有可用的信任锚时（例如两段都没给 CA 路径且生成失败），SOCKS 443 与 `CONNECT` 隧道内的 TLS **不会被静默丢弃**：它们按 §17.1 第 3 条回落到普通路由。

### 17.5 ACL 与可见性

浏览器出口服务是一个**普通服务**，所以放通方式和访问别人的服务完全一样：

```toml
[[acl]]
caller = "local-1"
action = "connect_service"
node = "netease-mac"
service = "service-netease-mac"
allow = true
```

不需要 `relay_allow`，也不需要出口节点的 `relay_forward`——这条路径不开中继，只是「打开一个服务」。反过来说，**出口节点上的浏览器必须把服务发布出来并保持标签页在线**；标签页关了，`Open` 会失败，客户端看到的是 502，Hub 侧仍按 §9.1 只回 `refused (denied)` 级别的笼统原因。

## 18. 浏览器映射服务（把本机 HTTP/WS 暴露出去）

§17 的出口是「对端说去哪儿，本浏览器就代它去」；映射是「发布者固定目标，对端只发普通请求」。
两者跑在同一个浏览器会话、同一个扩展臂上，一次连接可以同时发布多个，互不影响。

### 18.1 发布

门户「连接 Hub」面板里的**发布的服务**表格就是全部配置：每行一个服务，勾选即发布。

| 列 | 含义 |
|---|---|
| 名称 | Hub 上的服务名，必须是 slug（字母或数字开头，只含字母、数字、`.` `_` `-`，≤64 字符） |
| 类型 | `出口`（§17）或 `映射` |
| 目标 | 仅映射：本机服务的完整 URL，如 `http://127.0.0.1:8080`；路径会拼在它后面 |

同一个会话里发布的所有服务在一次 `Hello` 里注册（`session_hello_services`）。Hub 侧看到的
`target` 是占位标签（`browser-map:1`），**本机目标不会出现在 Hub 的注册表或服务目录里**——
浏览器本来也拨不了它，注册表没有理由知道你的本机地址。

引导链接可以带整份目录，`svc` 可重复，旧的单值 `exit` 仍然有效：

```text
https://hub.example/portal/#node=browser-1&key=b-1&psk=<hex>&svc=exit:web-exit&svc=map:local-web:http://127.0.0.1:8080
```

`svc` 的第二段是名称，第三段起是目标（URL 里的冒号因此不会被当成分隔符）。

### 18.2 调用方怎么用

映射服务就是一个普通服务：转发、SOCKS 虚拟域名、HTTP 入口都能用，调用方不需要知道对面是浏览器。

```toml
[[forwards]]
listen = "127.0.0.1:9000"
destination = { type = "service", node = "browser-map", name = "local-web" }
```

```bash
curl http://127.0.0.1:9000/api/status
```

ACL 与 §17.5 完全一致（`connect_service`），不需要 `relay_allow`，也不需要 `relay_forward`：

```toml
[[acl]]
caller = "caller-1"
action = "connect_service"
node = "browser-map"
service = "local-web"
allow = true
```

浏览器标签页（或后台会话）关掉，`Open` 失败，调用方看到 502——和出口服务同一个生命周期。

### 18.2.1 后台运行

「在后台运行」把**整份目录**交给扩展（§17.6），不是只交一个出口：门户关掉之后，映射服务继续
由扩展的 offscreen 文档承载，`fetch` 与 `WebSocket` 都从 MV3 worker 发出。后台状态行会写清
每个条目的类型（`serving local-web（映射）、dead-web（映射）`），停止会话后对端的下一次
`Open` 直接被 Hub 拒掉。

这一条有独立的 e2e：`web/e2e/test-map-background.mjs` 用真实 Edge + 真实扩展，标签页关掉
之后仍能 GET/POST、收 256 字节二进制、透传目标 404、升级 WS 并回显——也就是本文 §18.3
那些"浏览器自己做的事"全部发生在 offscreen 文档里。

### 18.3 浏览器侧做什么

调用方发来的是**原始 HTTP 字节**，不是 §17 那条 JSON 行，所以这一层由浏览器自己终结：

1. 读请求行与头（只认 `CRLF`，头总长上限 32 KiB），按 `Content-Length` 收完请求体（上限 8 MiB）。
2. 拼 `目标 + 路径`（目标是 `http://127.0.0.1:8080/app` 就得到 `…/app/<路径>`），经扩展臂做免跨域 `fetch`。
3. 把结果还原成完整的 HTTP/1.1 响应：`Connection: close`、重算 `content-length`、丢弃
   `content-encoding`（body 已被浏览器解压）。`HEAD` 保留目标自己的 `content-length`。

`Upgrade: websocket` 则走另一条路：浏览器自己算 `Sec-WebSocket-Accept` 并回 `101`，然后把
客户端帧解开、把目标的消息封成帧——扩展里那个真正的 `WebSocket` 只负责搬运。

### 18.4 已知取舍（映射的固有限制，不是 bug）

| 项目 | 行为 | 原因 |
|---|---|---|
| 协议 | **只有 HTTP/1.1 与 WebSocket**，没有 TCP/UDP | 浏览器没有原始套接字；映射不是隧道 |
| 连接复用 | 一次连接一个请求，响应以 `Connection: close` 关闭定界 | 与 §17.3 同一条 `fetch` 语义 |
| 请求体 | 必须有 `Content-Length`；`Transfer-Encoding: chunked` 直接 **501** | 一个 `fetch` 只能发一段已知长度的 body |
| 请求体上限 | 8 MiB，超出 **413**；头超 32 KiB 回 **431** | 浏览器侧要缓冲整个请求才能发一次 `fetch` |
| 重定向 | **不跟随、也不透传**：`fetch` 的 `redirect: "manual"` 给回 opaque redirect（状态 0、无头），一律按 **502** 报告 | 浏览器不把 3xx 的 `Location` 交给页面，本机无从重建 |
| 请求头 | `host`、`content-length`、`accept-encoding` 与全部逐跳头不下发；`cookie` 等浏览器禁止脚本设置的头同样不生效 | 这些由浏览器自己决定，硬塞只会被忽略 |
| 响应头 | 丢弃 `content-encoding`/`content-length`/逐跳头，按实际字节重算 | 与 §17.3 相同 |
| WS 消息类型 | 不保留：客户端 `text` 帧到目标、目标 `text` 帧回客户端，一律是 **binary** | 扩展的 `WebSocket` 只有「一条消息」，没有帧类型 |
| WS 子协议 | 不协商（101 不带 `Sec-WebSocket-Protocol`） | 扩展臂建连时不带子协议；要求子协议的目标会拒绝握手 |
| WS 分片 | 客户端分片帧在这里重组后整条发给目标 | 一次 `send` 就是一条消息，不能把一条消息拆成多条 |
| 目标可达性 | 目标在扩展的 `host_permissions`（`<all_urls>`）内即可；环回地址不需要额外放通 | 与出口同一条臂 |
| 臂 | 必须有已配对的扩展臂；没有臂时回 **502** 并说明原因 | 页面自己 `fetch` 受跨域限制 |

### 18.5 出口与映射的区别

| | 出口（§17） | 映射（本节） |
|---|---|---|
| 谁决定目标 | 调用方（请求里的 URL） | 发布者（表格里的目标） |
| 调用方发什么 | `{"method":…,"url":…}` JSON 行 | 普通 HTTP 请求字节 |
| 谁能当调用方 | 浏览器客户端（`openService`）或经浏览器出口的节点 | 任意节点：转发、SOCKS、HTTP 入口都行 |
| Hub 侧 | 普通服务 + `connect_service` | 同左 |
| 承载协议 | HTTP/WS | HTTP/WS |
