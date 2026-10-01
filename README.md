# wsnet

**实现中：协议、加密、载体（POST+SSE、WebSocket、TLS 外层）、SOCKS5、Local Forward、Hub 出站数据面、反向访问、多跳 chain 均已落地并有测试。** Rust 轻量代理，参考 [Xray-core](https://github.com/XTLS/Xray-core) 的职责分层，不声明线协议兼容或已验证抗封锁效果。

## 当前实现状态

| crate | 对应设计 | 状态 |
| --- | --- | --- |
| `wsnet-limits` | §4.1 §5 §7.5 §9.2 各项预算 | 完成；预算之间的关键关系为编译期断言，破坏即构建失败；`tests/budgets.rs` 逐项把预算压到边界 |
| `wsnet-protocol` | §4.1 canonical metadata、record framing | 完成；metadata 编解码自实现，拒绝重复键/浮点/超 i64 整数，先限长再分配 |
| `wsnet-crypto` | §4.2 §5.1 HKDF 方向密钥、nonce、AEAD 信封、HMAC | 完成；`PacketNo` 不透明，无法复用 nonce，且禁止回绕 |
| `wsnet-auth-store` | §4.2 传输 replay 窗口、§5.1 nonce 登记 | 完成；单进程持久登记已接（`server.auth_nonce_store`），多实例共享存储未接 |
| `wsnet-operation` | §5.2 至多一次业务幂等表 | 完成 |
| `wsnet-stream` | §7.3 有界重排、§7.5 字节 credit | 完成；§7.3 的乱序 128 KiB / 128 块 / offset 前视三个预算全部强制 |
| `wsnet-transport` | §4.3 载体编码、§6.4 站点形态 | 完成（编解码层，无 I/O） |
| `wsnet-routing` | §7.1 §7.6 §9.3 destination union、路由、ACL | 完成 |
| `wsnet-registry` | §5.5 §7.6 §8 node lease 与服务目录 | 完成 |
| `wsnet-site` | §6.5 §9.1 正常站点与分阶段失败外观 | 完成 |
| `wsnet-config` | §10 TOML schema 与校验 | 完成 |
| `wsnet-session` | §4–§7 session 引擎：握手、sealing、replay、流多路复用、credit | 完成；载体无关，可在进程内两端对测；`QueryResult` 可发送（`send_query_result`） |
| `wsnet-socks` | §7.4 §7.6 SOCKS5 TCP CONNECT 与 UDP ASSOCIATE 服务端 | 完成：TCP CONNECT、UDP ASSOCIATE 的 association 生命周期、来源校验、TTL 与队列预算、RFC 1928 的分片/端口规则 |
| `wsnet-forward` | §7.6 Local Forward TCP/UDP 与生命周期 | 完成 |
| `wsnet-control` | USAGE §1–§2 本地管理 IPC | 完成 |
| `wsnet-node` | §5.3 §5.5 §6 节点客户端：SOCKS5（TCP + UDP ASSOCIATE）、Local Forward、多 Hub 转移、多跳中间节点 | 完成：POST+SSE 与 WebSocket 载体、断线重连退避、`via` 链中转、UDP association 到隧道 route 的映射；§9.3 的 `[router]` 已生效（TCP 含 `direct` 本地拨号，UDP 的 `direct` 未实现） |
| `wsnet-hub` | §4.3 §4.4 §5 §8 §9 §11 Hub 服务端 | 完成：认证、BindProof、lease、ACL、载体端点、TCP/UDP 出口数据面、反向访问、§8 `PeerList`、多跳 chain；§5.2 的**服务端幂等**已落地（每会话操作表，重试不再二次拨号） |
| `wsnetd` / `wsnet` 二进制 | USAGE §2 | 完成：`wsnetd check/serve` 与 `wsnet check/run/status/services/forward/keygen` |

### 已知缺口（明确列出，避免把设计当成已实现）

- **UDP 已打通**：SOCKS5 UDP ASSOCIATE 现在真正把数据报送进隧道。一条 association 绑定创建它的 TCP 控制连接；每个目标一条 **route**（一条 `Proto::Udp` 流），route 到期按 idle 回收，目标数上限 64；队列预算 32 条 / 256 KiB，超额丢最旧一条；`FRAG != 0`、来源不符、来源端口漂移、超长载荷都由 `wsnet-socks` 在交给 handler 之前丢弃并计数；出口只把关联目标的响应转回，并携带**实际响应来源地址**，本地据此重建 SOCKS5 UDP 头。`udp_enabled = false`（默认）时仍以 RFC 的 `CommandNotSupported` 拒绝，而不是先答成功。
  - 契约上补齐了一处：§4.1 的 `Datagram` metadata 增加 `stream_id`——该数据报所属的 route。没有它两端都无法判断一条数据报属于哪条 route，因为 §7.4 允许一个 association 有多个目标，`association_id` 只是本地把回复送回正确 association 的标签。
  - 顺带修掉一个协议缺陷：`Request::read` 原先对所有命令都拒绝端口 0，而 RFC 1928 明确要求客户端在还不知道自己将从哪个端口发送时，UDP ASSOCIATE 请求里必须填"全零地址与端口"。现在只有 UDP ASSOCIATE 接受端口 0（该请求的目标本来就是提示性的，真正的目标来自每条数据报的头），CONNECT/BIND 仍然拒绝。
- **认证 nonce 的持久登记已接（§5.1），但只在单进程内成立**：`server.auth_nonce_store` 现在真的被使用。配置了它，Hub 在回答认证**之前**把 nonce 追加写入该文件并 `fsync`；重启先加载未过期记录，因此重启前被接受过的 `Auth` 仍然是重放（`crates/wsnet-hub/tests/hub.rs` 的两条测试分别断言"重启后重放被拒、未注册的新 nonce 仍可认证"和"日志损坏时不退出、拒认证但继续服务站点")。未配置时仍是内存登记，Hub 重启后 nonce 集合从零开始——这是 DESIGN §5.1 允许的单进程形态，不是遗漏。
  - 落地形态是**带 CRC32 的追加日志**而不是 SQLite：§5.1 把 SQLite/WAL 列为可选，要求是"本地事务型持久登记 + 重启加载 + 存储丢失/损坏时 fail closed + 过期清理"，追加日志 + `fsync` + 周期原子重写满足全部四条，且不给纯 Rust 构建引入 C 依赖。代价写在 `docs/USAGE.md` §3.3：每次认证一次 `fsync` 且串行，路径应在本地盘。
  - 仍然是缺口的部分：**多 Hub 共享同一份登记**（§5.1 提到的多实例边界）没有实现；日志文件被删除与"首次运行"无法区分，只能在运维上约束（§3.3 已写明）。
- **§5.2 的业务幂等现在两端都有仲裁，但客户端一侧还没有"超时后查询"的状态机**：节点本来就有操作表（`wsnet-node`），Hub 侧此前只按收到的 `Open` 直接拨号，于是一个"答案在载体上丢了、节点换个 stream id 重发同一个 `request_id`"的重试会让**目标被连两次**——对交互式服务就是用户要一条、实际开了两条。现在 Hub 的每个会话带一张 `OperationTable`：同一 `request_id` + 同一内容的重试不会触发第二次拨号，已结算的操作按 §5.2 从表里回答（成功的重试返回 `conflict`，绝不把一条流交给两个调用方）；同一 `request_id` **换了内容**返回 `conflict`；`QueryResult` 也从表里回答，且只在流仍然存活时才重放成功——查询用的是客户端自己那个 stream id，所以重放 `Ok`+`Ready` 是诚实的恢复路径。
  - 三条回归在 `crates/wsnet-hub/src/dataplane.rs`：重试只让目标看到**一次**连接、换内容的重试既冲突又**不拨号**、`QueryResult` 从表里回答且未知操作**不予回答**（不编造状态）。
  - 仍未做的部分：节点在 `Open` 超时后**不会**真的发 `QueryResult`。发送能力已经补进 `wsnet-session`（`send_query_result`），但 SOCKS5 路径上"超时 → 查询 → 等有效结果 → 才回 success"的客户端状态机还没接，所以 §5.2 的恢复流程目前只由 Hub 侧测试覆盖。操作表按会话隔离（§5.2 的 `request_id` 本来就是同一 Hub 同一 epoch 内的标识），不做跨会话/跨进程共享。
  - 顺带修掉测试夹具的一个失真：`crates/wsnet-hub/tests/hub.rs` 的 `open` 辅助函数对每次 `Open` 都用同一个 `request_id`（这正是真实客户端**不会**做的事），因此在新仲裁下多条测试会正确地被判成冲突。现在夹具每次分配新的 `request_id`/`stream_id`，与真实节点一致（节点的 `open` 本来就每次取新的随机 id）。
- **§9.3 的 `[router]` 现在真的被节点执行了（TCP），UDP 只有一半**：此前 `ClientConfig.router` 会被解析校验，但 `wsnet-node` 里没有任何代码引用它——配了 `final = "direct"` 的流量照样走隧道，配了 `via` 的域名也不会走那条链，即配置**只是文档**。现在 `SocksBridge` 与 `UdpAssociation` 都带一张编译好的 `RouterTable`：`SocksBridge::connect` 按 `decide()` 的结果选择 `via` 链，或在 `FinalRoute::Direct` 时**由节点自己拨号**（新 `dial_direct`，域名由本机解析——这正是 direct 的含义，也是它必须是逐目标显式规则而不是失败回退的原因）；被 ACL 拒绝的请求仍然拒绝，绝不因为"路由说不通"就退回 direct（§9.3 明确禁止）。`RouterTable::decide` 同时被修正：**匹配到的规则一律以 Hub 为出口**，`final` 只对"未匹配"生效（§9.3 原文"未匹配用 final"），否则 `final = "direct"` 会让 `[[router.rules]]` 完全失效。
  - 回归在 `crates/wsnet-node/src/socks.rs`：`final = "direct"` 的配置在**完全没有 Hub** 的情况下也能完成一次本地回显往返（opener 是一个必然失败的桩，跑到它就是走了隧道）；匹配到规则时 `direct` 为假、`via` 就是规则里的链；未匹配时回退到 `final`。`crates/wsnet-routing/src/router.rs` 另有一条测试钉住"匹配规则优先于 direct 的 final"。
  - **UDP 的 `direct` 没有实现**：路由选出的 `via` 会照常传给 UDP route，但一个被判为 `direct` 的 UDP 目标会被**拒绝并记 `warn` 日志**（数据报丢弃），而不是悄悄走隧道——静默走隧道正是 `final = "direct"` 唯一要排除的结果。要真正支持它需要一条本地 UDP 直连 route，属于未完成项。
- **UDP Local Forward 现在能起来了（本轮修掉的最后一个功能性缺口）**：此前 `ForwardManager::new` 没有接 `with_udp_opener`，工作区里也没有任何 `UdpForwardOpener` 实现，于是 `[[forwards]]` 里任何 `proto = "udp"` 都会在 `add` 时返回 `ForwardError::UdpOpenerMissing`，**节点启动失败**——而 README 与 `wsnet-forward` 的测试都说这条路径是支持的。现在 `ForwardUdpOpener` 把本地 listener 的固定目标映射成一条 `Proto::Udp` route：listener 的载荷作为 `Datagram` 送进隧道，目标的应答回灌给 listener；`association_id` 是常量（一条 forward 只有一个固定目标，Hub 也只认第一个 association），TTL 用 `DATAGRAM_DEFAULT_TTL_MS`，目标地址取自 `destination.host_port()`。`ForwardManager::add` 现在真的会成功，由 `crates/wsnet-node/src/forward.rs` 的测试断言（含 listener 端口已绑定）。
  - 两点如实说明：**目标必须是地址**（`host_port()` 可解析），服务名目标会返回明确的 `RemoteOpen` 错误而不是猜地址；`pump_forward_route` 回灌 listener 用的是 `try_send`，队列满就丢并记日志——阻塞等待会让这条 route 停止读取**所有**来源的应答。
- ~~**`ForwardBridge` 的 hub 覆盖问题现在被拒绝而不是静默取错**~~（**P09 第一轮已真正修好**：opener 的接口改为接收整条 `ForwardSpec`，pin 按 forward 名而不是 destination 记，于是"同一目标、不同 Hub 的两条 forward"从"被拒绝"变成"各自生效"；`AmbiguousHub` 变体已删除，见 `two_forwards_on_one_destination_each_use_their_own_hub`）。原文如下：**`ForwardBridge` 的 hub 覆盖问题现在被拒绝而不是静默取错**：opener 的接口只拿到 destination、拿不到 forward，所以"两条 `[[forwards]]` 指向同一目标但 `hub` 不同"无法同时成立。此前是**最后一条静默覆盖前一条**（一条 forward 的流量会走到它没选的 Hub 上）；现在 `with_hub` 会返回 `ForwardError::AmbiguousHub`，节点启动时直接报错并指出是哪两条。同一 `hub` 重复出现不算冲突（保留第一条的名字）。真正的修法是让 opener 拿到 forward 身份（`ForwardOpener::open` 需要带上 `ForwardSpec` 或 forward 名），本轮没做，因为那是跨 crate 的接口改动。
- **还剩一处"配置被接受、运行时却没生效"**（属于 §7.6/§10 的接线，不是协议缺失）：
  - **控制面还剩两处固定值**：`wsnet status` 的 `streams_open` 恒为 0（`bins/wsnet` 里硬编码），动态 `forward add/remove` 一律返回 `Unavailable` 并在消息里说明"改配置后重启"（后者是有意的暂不支持，但 CLI 仍接受这些参数）。**`services list --hub/--node` 的过滤已经生效**：CLI 接受参数却把完整目录原样返回，现在按 `ServiceDescriptor` 的 `hub`/`node` 精确过滤（两个都给就是交集，给一个不存在的 hub 得到空列表而不是全量），并由 `bins/wsnet` 里的 `the_services_list_filter_is_applied` 覆盖——注意它是**自由 `#[test] fn` 而不是 `mod tests`**：clippy 的 `items_after_test_module` 不允许测试模块之后还有条目，而这里的相邻代码无法都挪到文件末尾。
  - `streams_open` 这一处已核查过范围：`wsnet-node` 里**不存在**任何存活流计数（`stream_count` / `live_streams` / `active_streams` 一个都没有），所以它不是"把已有数字接上去"而没接线，而是**计数本身不存在**。要让这个数字为真，必须在流打开/关闭路径上加计数，并保证 Reset、Fin、对端消失、载体断开等**每一条退出路径都减**——漏一条就会报出一个比 0 更糟的错数。这属于第 4 阶段的工作量，不是一行改动。
- **外层 TLS 已用等价实现验证，未用 nginx 实机验证**：本环境没有 nginx，`crates/wsnet-node/tests/tls_front.rs` 用同一个 TLS 库起一个字节级终止代理（不解析 HTTP，因此对 Hub 完全透明），断言整条载体在 TLS 后可用，并断言**默认信任库下同一个部署必须失败**——后者保证证书校验真的在跑，而不是被静默放过。运营商自建 CA 通过 `HttpTransportFactory::with_root_certificate` 接入。`wss://` 的自定义根尚未接线（WebSocket 载体只走公开根）。
- **WebSocket 载体的健康检查是"载体级"的**：§5.5 要的是一次认证往返。节点的探测顺序是先用 `BindProof` 做一次真实 upgrade（Hub 校验 MAC、nonce、会话存在），只有在它失败时才退回在现役 socket 上做控制帧往返。Hub 侧只有"认证出该会话的那个 socket"结束时才释放租约，所以探测可以来去而不打断会话——这一点由 `tests/ws_carrier.rs` 断言。
- `services list` 报告的是**Hub 按调用方 ACL 过滤后**广播的 `PeerList`，加上本节点自己发布、而 Hub 尚未回显的条目（后者按 Hub 是否已发过快照标 `Ready`/`Offline`）。节点不会伪造它看不到的远端目录。
- UDP 在可靠 TLS 载体上仍会受 TCP 队头阻塞影响，实时性不保证（§7.4 的既有结论，不是缺陷）。

### 实测记录

`cargo test --workspace` 为 **810 passed / 0 failed**（P08 第三轮负例落地后；按提交号对应的 Linux 记录见下），`cargo clippy --workspace --all-targets -- -D warnings` 干净。

**二进制产物**（P12 的一部分，两端都是 `cargo build --release --bin wsnet --bin wsnetd`，产物在各自的 `target/release/`，不随仓库提交）：

| 平台 | 工具链 | `wsnet` | `wsnetd` | 冒烟 |
| --- | --- | --- | --- | --- |
| Windows | `x86_64-pc-windows-gnu` | `wsnet.exe` 9,922,903 B | `wsnetd.exe` 5,865,109 B | `--help` 退出码 0，用法正常打印 |
| Linux | `x86_64-unknown-linux-gnu`（rustc 1.98.1） | `wsnet` 10,053,104 B | `wsnetd` 5,942,312 B | `--help` 正常打印 |

两端都是在提交 `f724609` 上构建的；Linux 侧在那台 2 核 4 GB 的容器上以 `CARGO_BUILD_JOBS=1` 分离运行（`cargo exit=0`，6m51s，构建前后内存见 `/root/release-run.log`）。**这算"两端都构建出可运行的二进制"，不等于 P12 完成**：P12 还要求 T01–T25 矩阵闭环与交付清单，而矩阵远未闭环（见上方 §12 现状表与"交接说明"）。

**端到端验收**（均真实进程内跑真 Hub + 真节点，无桩）：

- `crates/wsnet-node/tests/end_to_end.rs`：SOCKS5 客户端的字节经 node → Hub → 目标 socket 回显，同一会话上连续三次请求都成功。
- `crates/wsnet-node/tests/reverse_access.rs`：调用方经 `[[forwards]]` 到达发布方本机服务；发布方 `allow_node_address` 是第二道闸（Hub 放行也不够）。
- `crates/wsnet-node/tests/multihop.rs`：`via=[A]` 把出口移到 A；`via=[A,B]` 走 client→H→A→H→B→target 的星型回转链；两条负例分别钉住"出口节点自身白名单"和"中间节点的本地同意"（`relay_forward` 默认关闭）。
- `crates/wsnet-node/tests/ws_carrier.rs`：强制使用 WebSocket 工厂，断言字节回显、健康检查不打断会话、第二条连接仍然可用。
- `crates/wsnet-node/tests/tls_front.rs`：TLS 终止代理前后各一条（可用 / 不可信必须被拒）。
- `crates/wsnet-node/tests/udp_associate.rs`：SOCKS5 UDP 客户端的数据报经 node → 隧道 route → Hub UDP 出口 → 真实 UDP socket 回显，答案回来时带真实来源地址；`udp_enabled = false` 时同一条请求必须得到 RFC 的 `CommandNotSupported`。
- `crates/wsnet-node/tests/peer_directory.rs`：Hub 的 `PeerList` 在注册后立即到达调用方；无规则的节点看到的是**已知但为空**的目录，而不是泄漏；发布方退租后服务消失且版本号单调递增。
- `crates/wsnet-node/tests/supervisor.rs`：Hub 被杀后监督任务按 §5.5 的三次失败判定并重连；多 Hub 下新连接转移到第二个 Hub（用"第一个 Hub 必然拒绝、第二个必然成功"来证明选中的是哪个）。
- `crates/wsnet-limits/tests/budgets.rs`：把 replay 窗口、nonce 容量、重排字节/块/前视、credit、载体与 metadata 尺寸逐项压到恰好命中与超出一字节。

控制面同样实测通过：`wsnetd serve` + `wsnet run`，日志显示 `Auth`/`AuthOk` 握手、方向密钥派生、`Binding → HelloPending → Ready`，`wsnet status` 显示 `hub-a Ready`。

**用 release 二进制做的实机验证**（harness 现在收在仓库的 `tools/` 下，另外工作区根目录 `_net/` 还留有一份早期副本；它们起真 `wsnetd`/`wsnet` 进程，然后从普通客户端驱动真实协议）：

- `tools/live_udp.ps1`（`_net/live_udp.ps1`）：SOCKS5 UDP ASSOCIATE（RFC 要求的全零地址/端口）→ 隧道 → Hub UDP 出口 → 真实回显 socket，应答带真实来源地址。结果 `LIVE UDP RESULT: PASS`。
- `tools/live_ws.ps1`（`_net/live_ws.ps1`）：把节点配成 `carrier = "ws"` + `url = "http://…"`（**明文 `ws://`，路径上没有任何 TLS**），再跑两条真实流量——SOCKS5 CONNECT 的 TCP 回显，以及 SOCKS5 UDP ASSOCIATE 的数据报回显——并断言节点只绑定了 `ws` 一个载体：`carrier bindings seen: ws=1 post=0 sse=0`。这条断言就是"确实走了 `GET /w`、没有悄悄退回 POST+SSE"的证据。结果 `LIVE WS RESULT: PASS`（连跑两轮）。
  - 这同时说明：明文 `ws://` 不需要任何证书配置即可部署（TLS 由外层 nginx/等价终止），而 `wss://` 目前只信任公开根。
- `tools/live_forward.ps1`：同样是明文 `ws` 载体，但打的是 T21 的动态 forward 路径——配置里的 `[[forwards]]` 先证明基线可用，再用**发布出去的 CLI 二进制**在节点运行中 `forward add` 一个监听端口，让那个新监听口把字节经隧道送到 loopback 回显目标，然后 `forward list` 看到它（`Ready`）、`forward remove` 让它停止服务，并钉住两条负例：重名被拒（`Conflict`）、配置里的 forward 不能在运行期删掉。八项检查全过，`LIVE FORWARD RESULT: PASS`。

**Linux 实机回归**（root@192.168.100.71：Ubuntu 22.04.5 / x86_64 / 2 核 4 GB，Proxmox 容器；`rustc 1.98.1`；源码用 `git archive` 按提交号送过去，非本地工作树拷贝。最近一次是 `7eaec11`，即 P08 第二轮的 Hub 级端到端）；要点是这条流水线里每次提交都在两端跑同一套测试：

- `cargo test --workspace --no-fail-fast` → **810 passed / 0 failed**（`b6bde70`，`cargo exit: 0`，无失败 target）。与 Windows 的 810 **数目相同但构成不同**，两个已知差异方向相反：`crates/wsnet-auth-store/tests/shared_processes.rs` 里 `#[cfg(unix)]` 的 `kill -9` 用例需要 `kill` 命令，Windows 上不编译；而 4 条 PostgreSQL 门控用例在 Windows 上会打印 SKIPPED 却仍计入 `passed`。后者正是门控的代价，也是 Linux 这轮必须带 `WSNET_REQUIRE_PG=1` 实跑的原因——否则那 4 条会在两边都不干活却都算通过。这台机器上的记录点：`1560e2b` = 624、`ea5daa5` = 646、`aaf2317` = 649、`1619a34` = 651、`0009e66` = 652、`417d579` = 666、`36f1631` = 672、`228903a` = 673、`9c08414` = 698、`439b11f` = 701、`de4894e` = 719、`1887489` = 726、`1bf75c0` = 727、`a4f172a` = 728、`953ea0d` = 730、`e7eb7a3` = 732、`eca6204` = 733、`c44c878` = 735、`da219c1` = 736、`2564b4d` = 737、`cff95f4` = 738、`ffea2fb` = 739、`bc080dc` = 740、`f724609` = 740、`67411c7` = 741、`508885c` = 742、`331fddf` = 752、`7eaec11` = 754、`6ff48b5` = 755、`a14bdcf` = 757、`7f8b1f5` = 758、`f22d905` = 761、`0a4ebad` = 762、`57ae396` = 766、`2e63cc3` = 767、`bd09e7e` = 768、`ff162dc` = 772、`258e089` = 778、`712435b` = 786、`73e8e5e` = 792、`b46d7b6` = 801、`8b5ab24` = 805、`1d0f647` = 809、`b6bde70` = 810，四十四个点都没有失败。
- `cargo clippy --workspace --all-targets -- -D warnings` → 干净（1m17s）。
- `cargo build --release`（工作区自带的 `lto = "thin"`、`codegen-units = 1`）→ 成功。最近一次是在 `8d2f0c7` 上重建：`wsnet` 9,769,096 B、`wsnetd` 5,821,624 B（此前 `aaf2317` 上是 9,705,072 / 5,821,616 B）。
- 用 release 二进制跑明文 `ws` 回归 → PASS：SOCKS5 CONNECT 与 SOCKS5 UDP ASSOCIATE 都经 `ws://…/w` 往返，且 `carrier bindings seen: ws=1 post=0 sse=0`（这条断言是"确实走了 `GET /w`、没有悄悄退回 POST+SSE"的证据）。
- 该机器上的 harness 在 `_net/remote_*.sh`、`_net/remote_live_ws.py`（工作区根目录，不在仓库内）。两处环境问题值得记下来：该机 `/root/.gitconfig` 里写着一个**没有监听的** SOCKS5 代理（`socks5://192.168.100.71:7890`），cargo 会继承 git 的代理设置，因此所有 registry 请求都失败——用把 `HOME` 指向空目录的方式绕过，没有改动对方的 git 配置；另外该容器可用内存只有约 1.2 GB 且 swap 被其他租户占用，release 构建必须 `nohup`/`setsid` 后台跑，否则会打断交互式 SSH 会话。

### §12 验收清单（T01–T25）现状

DESIGN.md §12 的原文是"**均待实现后运行**……下列是计划，不是测试通过声明"。下表是本仓库**当前**的对照结果，判据是"仓库里存在且在本轮跑过的测试"，不是形式签字。三档含义：**覆盖**＝有直接断言该场景的测试；**部分**＝主路径有测试、列出的子项没有；**未验证**＝没有测试或有明确未实现的部分。

| ID | 现状 | 依据 / 缺什么 |
| --- | --- | --- |
| T01 | **覆盖（固定握手向量 + 两条独立路径 + 换 epoch 的改标签断言）** | `wsnet-crypto` 方向密钥/AAD 单测 + `wsnet-hub` 断言派生的会话密钥能开 AuthOk 之后的记录；**新增固定向量** `crates/wsnet-session/tests/handshake_vector.rs`：所有输入写死（PSK 全 `6b`、`hub-a`/`k1`/`node-a`、`attempt_id=0x11*16`、`ts=1700000000`、`nonce=0x22*32`、capabilities `["flow.credit"]`、`authok` 的 `server_nonce=0x33*32` 等），并且**两条不同性质的路径**必须给出同一结果：一条是 crate 自己的 `auth_mac`/`session_keys`，另一条是本文件里按 §4.2/§5.1 散文**重新抄写**的实现（canonical JSON 用字面量打出来、HMAC 输入按 `u32be(len)‖bytes` 逐字段拼、HKDF 直接调 `hkdf`/`sha2`）。因此 canonical 编码、长度前缀规则、HKDF 标签、transcript 任何一处改动都必须同时改两处才能过；最后一层是**冻结的十六进制常量**（transcript `2eafb355…`、`K_c2s 3ad8a91b…`、`K_s2c ae24097d…`、`K_bind 33b733b5…`、Auth MAC `39eba054…`、AuthOk MAC `a5c0e318…`），它负责抓住"共享依赖变了导致两条路径一起变"这种情况。判定性：把 `K_bind` 的 HKDF 标签改成 `wsnet/v1/bind2` → 冻结向量与独立推导两条同时失败（`K_bind changed`）；把 `Auth.ts` 从十进制字符串改成 JSON 数字 → 编码、transcript、冻结向量三条同时失败。都已实测还原。**这条向量的边界**：它只证明"这次构建对这份输入算出这些字节"，不证明设计本身无懈可击；**换 epoch 的失败断言已补**（P10 第一轮）：把另一 epoch 封出的记录的头改成本会话 epoch 再用本会话 key 去 `open`，必须仍 `AuthFailed`（epoch 同时进 AAD 与密钥调度）；并断言那条记录在它自己的上下文里有效，所以拒绝来自改标签而不是坏的 seal。判定性：从 AAD 里去掉 `session_epoch` → 失败于 `unwrap_err() on an Ok value` |
| T02 | 覆盖 | `PacketNo` 不可复用且禁止回绕、旧 epoch 会话失效都有单测；stream_id 分配改 CAS 后不会再回绕复用（新增边界回归） |
| T03 | 覆盖 | `nonce.rs`：并发仅一次登记、满载不驱逐有效记录、窗口内重放始终被拒、未来 timestamp 覆盖整个可接受区间 |
| T04 | **部分（同主机与跨主机的共享登记都已实现并实跑；故障切换与复制承诺仍缺）** | 重启拒重放已覆盖（持久日志 + Hub 测试）。`wsnet-auth-store` 的 `lock` 模块在打开持久 nonce 日志前对 `<log>.lock` 取得排他系统锁（Unix `libc::flock`；Windows 以 `share_mode(0)` 打开，**不是** `LockFileEx`），第二个持有者在 `Hub::new` 就拿到 `AuthStoreError::StoreLocked{path, holder}`。锁由内核在进程退出时释放，不留需手工清理的哨兵文件；持有者把 `pid` 写进独立文件 `<log>.holder`。**这条锁只保证"同一个日志路径不被两个进程打开"**，它既不限制不同路径或内存模式的同 `hub_id` 实例，也没有让多副本正确协作。**§5.1 的共享登记现在有了同主机的实现**：`server.auth_nonce_db` 指向一个 SQLite 库（`wsnet-auth-store/src/shared.rs`），唯一性是 nonce 键 `(hub_id,key_id,node_id,nonce)`，窗口/时钟/容量检查与插入在同一个 `BEGIN IMMEDIATE` 事务里完成，`synchronous = FULL` 保证 `Ok` 只在提交之后、任何错误都拒绝（无内存回退），完整性检查失败则**启动失败**而不是当空库重建。跨进程验证在 `crates/wsnet-auth-store/tests/shared_processes.rs`：两个**独立子进程**争同一个 nonce 只有一个成功（另一个拿到 `Duplicate`）、`kill -9` 之后登记仍在、不可读的"数据库"是错误。~~隔离期只存在内存~~——**P01 已修**（见下方缺陷表）。**跨主机的权威端已实现**（P08 第四轮）：`server.auth_nonce_dsn` 指向一个 PostgreSQL 连接串（`wsnet-auth-store/src/networked.rs`），与 SQLite 那一个的唯一区别是传输——实例之间不再需要看见同一个文件；唯一性单位、事务边界、窗口/时钟/容量规则都相同，`Ok` 仍在 `commit` 之后返回。**两个明确决定**：提交结果未知一律**拒绝**（当成成功等于回答了一次"可能登记也可能没有"的认证，当成没登记等于允许重放）；写锁取在 `state` 那一行（`SELECT … FOR UPDATE`）而不是"先查后插"，主键是第二道防线。三个权威键（`auth_nonce_store`/`auth_nonce_db`/`auth_nonce_dsn`）是**互斥**的，校验写成"至多一个"并列出运维实际设了的键。**这台 Linux 机器上实跑通过**：PostgreSQL 14（集群 5433），`WSNET_REQUIRE_PG=1` 下四条子进程用例（两个真进程争同一 nonce、登记跨进程存活、两个连接共享一个登记、不可达权威端是错误）加 Hub 级双实例用例全部通过——这四条**门控**在 `WSNET_TEST_PG_DSN` 上，没有 DSN 时会打印 SKIPPED 而不是静默通过。**诚实边界**：这条 DSN 走 `NoTls`，跨不可信网络时凭据与 nonce 是明文，所以 Hub 启动时对远程 DSN 打 `warn!`（回环与 Unix socket 不打），口令在进入任何错误信息前由 `redact_dsn` 抹掉（有单测钉住）。**T04 仍是部分**：主从故障切换、复制配置与"已确认登记不丢"的运维承诺没有做。**测试覆盖的边界**：上面那两条跨进程测试证明的是跨进程可见性与拒绝种类，**没有**制造事务真正重叠的时序——把 `BEGIN IMMEDIATE` 换成 `DEFERRED` 后它们照样通过（已实测），因此 `IMMEDIATE` 是构造上的选择而非测试证明的性质。跨 Hub 不共享 `hub_id` 的行为仍没有测试。这是本仓库唯一一处自有 `unsafe`（`libc::flock`，仅 Unix），为此本 crate 用 `deny(unsafe_code)` 而非 `forbid` |
| T05 | **覆盖（七个子项都有直接断言；容量与窗口两条是 `wsnet-operation` 单元级，跨载体与跨 Hub 是集测级）** | 同 `request_id` 同内容只拨号一次、异内容 `conflict`、`QueryResult` 从表里回答已有测试；**节点侧"超时→查询→按有效结果决定"已实现并测试**（丢失 `OpenResult` 后查询一次、不重复拨号、拿不到答案时报告 `OpenUnknown`／"结果未知"）；**跨载体重试现在有端到端测试**：`a_retried_open_on_a_second_carrier_is_answered_from_the_session_table`（`wsnet-hub/tests/hub.rs`）让第一次 `Open` 走 **WS 载体**、重试走 **POST 载体**——同一个 session，两个载体——断言目标**只被拨号一次**（目标自己数 accept，且等 300 ms 让第二次拨号有机会发生），并且重试拿到的是**表里的缓存结局**而不是新的成功：§5.2 的冲突 `"this operation already completed; a retry must not re-execute it"`（这是设计选择而非缺陷：§7.1 一条流只给一条 leg，把缓存的成功重放到重试的新 stream id 上会让两个调用方共用一条 socket），同 id 异内容则拿到另一种冲突 `"the request_id is not available for this operation"`。判定性：把 `entry.begin_open` 的判据强行改成 `Admit::Execute`（即每次 Open 都当新操作）后，重试真的再拨了一次（`left: 2, right: 1`），实测后还原。**跨 Hub"结果未知不自动补做"已补**（P10 第一轮）：`crates/wsnet-node/tests/node.rs` 的 `an_unknown_open_outcome_is_not_retried_on_another_hub`——stub 新增 `answer_queries = false`（`hold_open` 只模拟"记录丢了、可恢复"，这个开关模拟"对端没了、必须失败"），节点走完 §5.2 的期限+查询+宽限后报 `NodeError::OpenUnknown`；第二个 Hub 健康且会立刻回 Ok，所以"重试"这个错误实现是有吸引力的（会返回流）。三条断言：hub-a 恰好一次 Open、恰好一次 QueryResult、hub-b 收到零次 Open。判定性：在 `NodeRuntime::flow_opener` 里对 `OpenUnknown` 换 Hub 重开 → 失败于 `an unanswered open was reported as a carried flow (stream_id 1)`。**"容量满拒新"与"窗口后不重执行"**在 `wsnet-operation/src/lib.rs` 有 `a_full_table_refuses_new_operations`（满表返回 `CapacityExceeded`、且**已有记录一条不少**，避免"拒新的同时把老的也丢了"也通过）与 `an_expired_id_is_retired_and_never_re_executed`（`tick` 之后 `begin` 得到 `Retired` 而不是新的 `Execute`）。**边界（如实标注）**：这两条是纯单元级，没有一条端到端用例把"表满"推到 Hub/节点边界上；集测覆盖的是跨载体与跨 Hub 那两条 |
| T06 | 部分 | 候选 `attempt_id`/`CancelCandidate` 与预算常量已实现；候选竞争与落选释放有单测，端到端未专门测 |
| T07 | **未验证** | 三种 profile 模板可逆、业务 `no-store`、WS 载体的字节往返有测试；**WS 黑洞时关闭背景请求 + 退回 POST+SSE 真实字节往返**没有测试，且载体是启动时二选一 |
| T08 | **部分** | 错序/重复/越界块、字节流逐字节一致、半关闭不提前 Fin、补洞块不被误拒都已覆盖；**Hub/Node 对冲突重叠或超限仍只记日志、不显式 Reset** |
| T09 | **部分，双向恢复已通；其余返修项仍在** | 接收侧：缺口超过 10 秒由驱动发 `Reset` 并告知本地读者；下行 `broadcast` 溢出不再静默跳过。发送侧：`StreamEntry::retransmit` 保留 ≤256 KiB 未确认块**明文**，`retransmit_from` 用新 packet_no、原 stream/offset/payload 重发。**双向恢复（P05 第 1 项）已落地**：此前只有"Hub 回答节点下行请求"这一条方向接通——`wsnet-node/src/hub.rs` 的 `on_event` 把 `SessionEvent::Resume` 落进 `_ => {}`，于是**上行**丢掉的记录无人补发，流一直挂到 §7.3 的缺口期限被杀；Hub 侧也从不在自己接收端有缺口时主动请求（它没有常驻循环）。现在节点有 `Driver::on_resume`（镜像 Hub 的 `on_resume`：未知流忽略、否则 `retransmit_from` + 由常驻循环自然带出），Hub 有 `SessionEntry::resume_stalled_streams`（250 ms 节流）。回归 `crates/wsnet-node/tests/recovery.rs`：真 Hub 前放一个"吞掉第一个数据 POST 并回 200"的代理，写三块 16 KiB，断言全部按序回到客户端——**两半都实测可判定**（去掉节点的应答或去掉 Hub 的请求，测试都在 21.5 s 超时失败；恢复后 1.5 s 通过）。**一个被实测纠正的设计假设**：Hub 侧的检查原本挂在引擎事件上（"后到的记录会揭示缺口"），但接收侧对乱序记录是**静默缓冲、不产生事件**的——丢掉流首 16 KiB 后 Hub 收了四条乱序记录、事件数为 0，所以事件驱动永远不会在需要时触发；现在挂在载体请求路径（`feed_records`）上。**仍未修的返修项**：~~恢复次数是每流终身累计~~（P05 第二轮已修：额度改成**每块 3 次**加**每个恢复区间 10 秒**，`progress` 释放了任何块就关闭当前区间，于是长流早期丢一块、后期再丢一块时第二次仍有额度；回归 `progress_opens_a_fresh_recovery_interval_for_a_later_loss` 在还原成每流终身计数后失败）；~~尾块全丢无人处理~~（P05 第三轮已修：`Fin` 指明的最终偏移收不到时也算缺口，两个驱动据此请求恢复或执行失败期限；Hub 侧另加了 250 ms 的常驻监督任务）；~~`2×平滑RTT` 无 RTT 估计器~~（P05 第四轮已修：用协议里已有的 `Ping`/`Pong` 做测量，`retransmit_timeout()` = `max(500ms, 2×srtt)` 且上限 2 秒，作为退避的种子；顺带把从未被生产代码调用的 `KEEPALIVE_INTERVAL_SECS` 接进节点驱动，否则估计器永远拿不到样本；回归在去掉 `Pong` 采样后失败）；~~`send_progress_now` 除测试外无调用方，§7.5 的 32 KiB/50 ms 合并与 500 ms 刷新未接线~~（P05 第五轮已修：`consume` 按 32 KiB / 50 ms 合并，新增 `flush_progress()` 由两个驱动的 tick 调用——这也正是"恢复期 500 ms 累计刷新"；三条依赖"每次读都发记录"的既有测试随之改写成"计数器已更新 + tick 后记录才出"）；~~Fin 先到与 Progress 丢失两个情形仍未做~~（P05 第三/六轮已覆盖：`Fin` 指明收不到的偏移就是尾块情形；`Progress` 是累计值，丢一条由下一条覆盖，新增回归断言一条记录释放它之前的所有块）。**同会话换载体已实现**（P06 第二轮：`CarrierSource` 让载体设施活过单个载体，`CarrierHealth` 按**代**记账，`Driver::spawn_rebind` 在同一 session/epoch 上用 transport 再 `bind` 一次；`resume_grace_secs` 与 `data_fallback` 不再是死配置）。**WS 黑洞已判降级并换载体**（P06 第三轮）；**仍未做**：黑洞期间显式停掉 WS 侧无必要背景探测。~~另有一条**失效测试**~~：`progress_releases_the_retained_blocks` 已改成**直接读保留缓冲区**（块数与本数都为 0），不再依赖"再发一次请求看返回值"——那个写法会被退避短路，即使不释放也返回 0，实测确认过它是无效断言。P02 已修掉原审查里的前两项（短发送丢字节、保留区逐出未确认块） |
| T10 | **部分实现，待返修（不得记为"覆盖"）** | 已实现：`SessionHandle::send` 按信封大小从 `Semaphore` 扣字节预算，满了返回 `SessionError::QueueFull{lane}`；存在数据/控制两条预算；`[transport] session_window_bytes` / `control_reserve_bytes` 经 `NodeOptions::session_budgets` 成为活配置；`wsnet-stream` 的 credit、`consumed<=received<=sent_end` 与窗口上限校验有单测。**P04 已闭合的原审查项**：(1) 额度现在在**节点侧**真的贯穿到载体——`Outbound` 不再是"交出 `Vec<u8>` 就归还 permit"的壳，它把 `OwnedSemaphorePermit` 与信封放在一起移动，节点载体（`wsnet-node/src/carrier.rs` 的 `CarrierIo.outbound`）、HTTP POST 组批与**重试期间**的保留（`http.rs` 的 `fill_post_batch`/`retained_post_batch`）、WS 写循环（`ws.rs` 的 `pump_socket`）拿到的都是这个值，写出去或决定丢弃时才 drop，因此队列驻留字节与 permit 同寿命；**Hub 侧仍是例外**——`SessionEntry::flush_locked` 用 `into_vec()` 在 `broadcast` 下行扇出处归还额度（扇出给每个订阅者一份克隆，permit 无法共享），改由 Hub 自己的有界账簿接管：`retain_post` 的 `post_pending_bytes` 超限会显式判失败整条会话，而不是静默丢记录；这条路径与引擎 8 MiB 账本尚未合并；(3) `is_bulk` 现在把 `Datagram` 一并算作业务数据，UDP 突发不能再借控制预留（回归 `a_datagram_burst_cannot_spend_control_reserve`）；(4) §7.5 的"会话总未消费业务字节不超过 8 MiB、不足时缩小新流初始 credit 或拒绝建立"**已实现**：`SessionConfig::flow_ledger_bytes()`（= `session_window_bytes` − 控制预留）是一个会话级账本，`open` 按 `flow_window` 扣账，扣不满就缩小，缩到低于 `MIN_FLOW_WINDOW_BYTES` 或账本已空则返回 `SessionError::SessionWindowExhausted`；接收侧收到 `Open` 只缩小、不拒绝（它必须把流装好让所有者去回 `OpenResult`）；额度挂在 `StreamEntry` 上，`close_stream` 或条目 drop 即归还。**仍待返修**：(2) 控制队列与优先级调度**已实现**：`wsnet-session` 把出站拆成两条真正的通道（`OutboundQueue` / `OutboundSender` / `outbound_lanes()`），`Outbound::is_bulk()` 标明车道，`recv`/`try_recv` 一律**控制优先**（`biased` 的 `select!`），节点驱动、HTTP/WS 载体、Hub 下行扇出拿到的都是这个队列。回归 `control_is_served_ahead_of_queued_bulk_data` 先排两条业务数据再排一条 keepalive，断言第一个取到的仍是控制帧；把 `try_recv` 换回数据优先即失败（已实测）。**这条修复差点造成数据截断**：第一版把 `Fin` 留在控制车道，于是同一个流的 `Fin` 会**越过**它自己的 `Data`，接收侧按 §7.2 丢弃 `Fin` 之后的数据 —— 六个端到端测试（`multihop` ×2、`reverse_access` ×3、relay 的 half-close）当场失败。现在 `OpenResult`/`Ready` 也一并归业务车道（响应方在首块 `Data` 之前入队它们，加速就会让数据越过"创建这条流的回答"），判据写在 `is_bulk` 的文档注释里：业务车道装"流内有序"的东西，控制车道装"越早越好"的东西；(3) **HTTP 独立控制请求路径已实现**：`spawn_post_carrier` 现在按车道起**两条循环**（`run_post_lane`），请求-响应过程抽成 `post_batch`，控制那条同时负责 SSE 不可用时的有界空轮询；Hub 的 `post_carrier` 不为整条请求持有会话级锁，所以同一会话两条并发 POST 是安全的。回归 `a_stalled_data_post_does_not_block_a_new_stream`（`crates/wsnet-node/tests/post_lanes.rs`）在 Hub 前面放一个"挂起大请求"的代理：先写 16 KiB 让数据 POST 卡住（并**断言代理真的挂到了**，否则测试自己就没有意义），再断言第二条连接的 `Open`/`OpenResult` 照常完成；把两道并成一道即失败（实测 15.1 s 超时 vs 1.11 s 通过）；(5) 逐流有界性**已有断言**、公平调度**仍未开始**：`one_slow_stream_cannot_starve_the_others` 证明一条拿不到 `Progress` 的慢流最多只能填满自己那 256 KiB 窗口（第 17 个 16 KiB 块被 `CreditExceeded` 拒绝），随后的第二条流仍然能被接纳，且会话账本只被两条窗口占用。这条断言**只认 credit 那一种拒绝**——默认配置下保留区也是 256 KiB，接受任意拒绝会让缺掉窗口上限的实现照样"看起来有界"；把 `send_limit` 改成 `u64::MAX` 后它实测失败（报出 `retransmit queue` 的拒绝）。**没有**做到的是公平*调度*：业务车道仍是一条 FIFO，第二条流的记录仍排在第一条流的整个窗口后面；这段 head-of-line 阻塞被会话窗口封顶而不是无界，所以它是本阶段剩下的最后一项，另外"≤100 ms 时限断言"也未开始；(6) `SessionEvent` 通道仍无界。**(6) 的另一半已修**：`QueueFull` 原先在 `wsnet-node/src/stream.rs` 里被 `Err(error) => broken_pipe(...)` 吞成**永久故障**——载体一慢，本地连接就被当成断链杀掉；现在它与 `CreditExceeded` 一样是"稍后再来"（字节进 `write_buf`，`poll_write` 返回已接受），而且真的会**被唤醒**：`wsnet-session` 的 `QueueCapacity` 记着被拒发送者的 waker，信封的 permit 被 drop（即那些字节离开队列）时唤醒它们，`register → 重读预算` 的顺序保证不丢唤醒。回归 `a_full_carrier_lane_is_backpressure_rather_than_a_broken_pipe` 用手工 `Waker` 轮询，把"被唤醒"和"任务恰好又被轮询了一次"分开断言；去掉注册或改回 broken-pipe 都实测失败。另有一处已文档化的取舍：`[transport]` 的字节预算现在分两个旋钮——`session_window_bytes` 定账本（会话级、8 MiB 语义），可选 `queue_window_bytes` 单独收窄载体队列；把两者合成一个数会让"把某跳队列调小"等于"这个会话开不出任何流" |
| T11 | 部分 | FRAG/来源/端口漂移/超长丢弃、**声明的来源端口现在被强制**、`udp_associate` 端到端含真实来源地址；**多 association/多目标交错**没有端到端覆盖 |
| T12 | **未验证** | 没有故障注入（HOL/排队/迟到/丢包统计），按 §12 的措辞这一条本来就只能"记录结果" |
| T13 | 部分（"目标 banner 不早于 Ready"已补；逆序释放与其余子项已有） | `multihop.rs` 覆盖单跳/两跳/两条负例；自环/重复/超 4 跳/目标在链中由 `validate_chain` 单测覆盖；中间跳失败逆序释放已有端到端用例。**"目标 banner 不早于 Ready"已补**（P10 第三轮）：`a_target_banner_does_not_arrive_before_the_open_result` 让目标一 accept 就写 banner，按到达顺序读原始事件，断言带这个 stream 的第一条记录是 `OpenResult::Ok`（任何 `Data` 在前都是失败），再断言 banner 在之后完整到达一次——没有后半段，"把 banner 丢掉"也能通过。判定性：把 `answer_ok()` 挪到 `pump` 之后 → 失败于 `the target's banner arrived before the open result`。边界：只删 `flush_outbound()`（顺序不变）照样通过，这条性质来自排序而非 flush |
| T14 | 部分 | `supervisor.rs` 覆盖三次失败判定与"新连接转到备用 Hub"；**被取代的会话现在无法再注册**（§5.5 单一 lease，新增回归），但"旧 lease 回调不删新注册"仍只有实现、没有专门测试 |
| T15 | 覆盖 | `bind_proofs_cannot_be_replayed_expired_or_moved_between_paths` + 会话隔离测试 |
| T16 | **覆盖（四个子项都有直接测试；UDP 上的"已检查即已连接"是结构性保证，见本条末尾）** | 默认拒绝、出口二次检查、非 loopback 共享监听拒绝都有测试；**DNS 重绑定/特殊地址现在有端到端对照**：`a_name_resolving_into_special_space_needs_the_range_written_down`（`wsnet-hub/tests/hub.rs`）用同一个名字 `localhost` 跑两遍——第一遍只有一条"写了 host、没写 CIDR"的规则，`Open` 在**解析出的候选地址**上被第二道门拒绝（detail 里点名 `loopback`），第二遍加上 `127.0.0.1/32` 就放行并且**真的往返了字节**。两半缺一不可：只有前半的话，一个"根本拨不出去"的 Hub 也能让它通过。判定性：把第二道门从 `explicit`（只认写了 CIDR 的规则）换成 `all`（回到第一道门）后，前半立刻失败在 `status: Ok`（实测后还原）。**UDP 侧的两条已补**（P10 第一轮）：`a_udp_route_connects_to_the_address_it_checked`（多候选名字 + 只写 `127.0.0.1/32`，数据报真的往返到那个地址）、`a_udp_route_whose_only_candidates_are_refused_is_refused`（第一道门放行名字、无 CIDR 规则 → 每个候选都被第二道门拒，拒绝信息点名 `loopback`）、以及 `a_udp_route_uses_the_checked_candidate_not_a_fresh_lookup`（只写 `::1/128`）。判定性：候选循环改成只看第一个 → 第一条失败于 `the permitted candidate must be used: egress refused a loopback address`（`left: Denied, right: Ok`）。**如实标注**：把"连接已检查的候选"换成"连接时重新解析名字"→ 测试**照样通过**（这台机器的 `getaddrinfo` 对 UDP 先给 `127.0.0.1`，正好是被允许的候选，重解析落到同一地址纯属巧合；改测只允许 `::1/128` 也一样通过）。没有解析器答案顺序的控制权，这个变异不可判定，所以这条性质在这里是**结构性**保证——连接点作用域内没有名字，只有刚被策略批准的 `SocketAddr` |
| T17 | 部分 | 连接/body/nonce/失败外观预算有测试；伪造来源头绕过限速、站点响应不无限保持没有专门测试 |
| T18 | **未验证** | 本环境没有 nginx，只有字节级 TLS 终止代理的等价验证（`tls_front.rs`）。H1/H2 复用不混 sid 未测 |
| T19 | **部分** | 证书错误必须失败、默认信任库下部署必须失败：已测；**profile/UA/ALPN 统计分布与性能只记录结果**这部分没有做 |
| T20 | **未验证** | 没有 fuzzing。parser 的限长/重复键/非法 base64/未知版本由单测覆盖，但不是 fuzz |
| T21 | **部分** | 已实现：`wsnet-forward` 生命周期覆盖重复 name/listen 原子拒绝、`:0` 返回实际端口，以及运行中 add 的条目真的被服务（`a_forward_added_while_running_is_served`）；`wsnet` 有 `forward add/remove/list`；IPC 的 `ForwardAdd`/`ForwardRemove` 落到运行中的 `ForwardManager`（重名/重端口 `Conflict`、配置项拒绝运行期删除 `Unavailable`）；`bins/wsnet/tests/forward_cli.rs` 断言三种目标写法与 `[[forwards]]` 经 `spec_of` 得到同一个 `ForwardSpec`；`tools/live_forward.ps1` 在明文 `ws` 上跑通 8/8。**独立审查确认的缺口**：(1) 无 `[[forwards]]` 时 `start_forwards` 直接返回，`runtime.forwards` 保持 `None`，于是"从空配置启动再 `forward add`"只会得到 `Unavailable`——动态能力的入口条件没有被测试覆盖（`node.rs:901-904`）；(2) 动态新增走 `manager.add`，不经过静态路径的 `ForwardBridge::with_hub` pin，因此"两条 forward 指向同一目标但 hub 不同"的等价性只有构造层断言，没有真实行为断言；(3) `bins/wsnet/tests/forward_cli.rs` 比较的是 spec 相等，不是真实 CLI 行为等价。缺 UDP 动态项（见 T25）与远端目录枚举的剩余部分 |
| T22 | **部分** | 目录驱动的状态恢复已实现并测试（服务重新广播后 forward 从 `OFFLINE` 回到 `BOUND`，撤销则回到 `OFFLINE`）；**"旧连接不复活"与"新连接按新 revision 的 target"没有专门断言** |
| T23 | 覆盖 | `a_node_address_target_needs_its_own_rule`（无规则拒绝 + 专属规则放行） |
| T24 | **部分** | `[socks_service_namespace]` 现在真的生效：`svc.<node>.<service>.<suffix>` 映射为 `ServiceTarget`，形状非法或 slug 非法一律拒绝（不是退回地址），后缀必须有标签边界，关闭时完全不解释；**UDP 数据报的目标名仍是普通域名**，且"HTTPS 证书限制的明确诊断"没有做 |
| T25 | **部分（UDP `direct` 主路径已有，生命周期与预算待返修）** | 已实现：非 loopback UDP forward 的来源白名单在收包前生效；`serve_direct_route` 在本机解析目标名、按地址族 bind 并 `connect` 后直接收发；那次拒绝不再被错记成 `UdpTargetLimitDropped`（新增 `udp_direct_failed` / `udp_direct_send_failed`）。**独立审查确认的缺口**：(1) `UdpForwardListener::ingest` 把首包入队并 spawn 任务，却**从不 notify**，而 `run_association` 先 `select!` 等远端回复/`notify_one` 才进入发送循环（`wsnet-forward/src/udp.rs:512-523`、`:608-638`）——因此一个刚打开的普通地址 UDP forward 连**第一个**数据报都发不出去，要等第二个包；现有测试只断言 opener 被调用，覆盖不到；(2) 读取缓冲为 60 KiB 且从不比较长度（`:459-485`），合法的更大数据报会被静默截断后当作有效短包转发；(3) direct route 用无界队列与脱管 `spawn`（`wsnet-node/src/udp.rs`），没有任务句柄/取消令牌，关闭 association 只 drop sender，DNS 解析、send、reply 的 `await` 都不与关闭竞争；(4) ~~**UDP 命名服务仍是"绑定成功然后黑洞"**~~——**已实现**（P07 第五块：§7.4 的 route-bound 元数据 + 协商能力 `datagram.route`，Hub 在两端都协商过时才规划；端到端回归见 `reverse_access.rs` 的 UDP 命名服务用例），三道绑定前拒绝已移除；(5) ~~无逐跳 TTL 扣减、默认 TTL 与文档不一致、无 `datagram_id` 业务去重~~——**前两条已处置、第三条已实现**（见下方"三条事实"）；(6) **节点侧 UDP 出口已实现**（P07 第三块：`plan_inbound` 对 UDP 走与 TCP 同一套判断、`serve_inbound_udp` 绑定并连接目标后双向搬运数据报，回归含一条真实 UDP echo 的端到端用例）；~~**节点侧的逐跳 UDP 中继仍拒绝**~~——**已实现**（P07 第六块：`plan_inbound` 不再读 `proto`，带 via 或目标属他人的 UDP 腿与 TCP 一样交回 Hub；新增 `relay_datagram_leg` 在 `recv_datagram`/`send_datagram` 层桥接两条腿，重写 `stream_id`、保留 association/datagram 标识与地址，排队耗时由接收队列既有的 TTL 扣减负责；端到端回归 `a_two_hop_chain_relays_a_datagram_leg_through_the_first_hop`：`hop1` **完全没有** `allow_node_address`，所以到达的 datagram 只可能是被中继的）。~~`datagram_id` 在 Hub 侧仍无抑制~~——**已实现**（P07 续六：§7.4 的有界抑制抽成 `wsnet_session::DatagramWindow` 一处实现，Hub 出口与 relay bridge 两个方向都接上；Hub 出口的回归 `a_hub_exit_delivers_a_repeated_datagram_id_once` 用"同 id 两次 + 另一个 id 一次，目标只应看到两条"判定，避免"什么都没送达"也通过）。阈值/预算：(2)(3) 仍是返修项。**已实现**：Hub relay bridge 的 `Datagram` 转发（两个方向；重写 `stream_id`，保留 association/datagram 标识与地址，`remaining_ttl_ms == 0` 的丢弃而不迟到转发），以及逐跳 TTL 的真实扣减（扣在 `SessionStream` 唯一真正排队的队列上，时间戳在驱动收到记录时打上）。下表另记具体缺陷 |

**结论（不给"验收通过"的结论）**：§15.6 把 T01–T05/T16 定为进入发布评审的前置条件。经过 P10 前两轮的补测，**T01、T05、T16 三者的原文子项现在都有直接断言**（T01 的换 epoch 失败断言、T05 的跨 Hub"结果未知不补做"、T16 的 UDP 侧二次检查都是这一轮补的；T05 的容量与窗口两条是 `wsnet-operation` 单元级，其余是集测级）。剩下唯一的发布门阻塞是 **T04 仍是部分**：同路径互斥不等于同 `hub_id` 单副本，跨主机共享登记与"掉线后拒绝一次再恢复"都已实现并实测，但**主从故障切换、复制配置与"已确认登记不丢"的运维承诺仍未做**——而 T04 的原文要求的是"存储丢失/不可用禁止新认证"之后的可用性承诺。此外 **T09 的双向恢复已完成、T10 的会话窗口与背压主干已完成，但两者都还有未做项**（T09：会话恢复总窗口的其余情形已覆盖，同会话换载体已在 P06 第二/三轮补上；T10：逐流公平调度已补（P04 第六轮），剩 ≤100 ms 时限断言），**T21/T25 存在已实现部分的返修项**（见各行），T07/T18/T20 未验证。当前**不具备**声明"§12 验收通过"的条件，也不具备把 T09/T10 记为"覆盖"的条件。

**本轮之后仍缺的工作包**（按 [docs/DEVELOPMENT-PLAN.md](docs/DEVELOPMENT-PLAN.md) 的顺序）：~~**P08** 同主机共享登记~~（P08 第四轮已补上跨主机 PostgreSQL 权威端、三条判定性负例与门控的子进程验收）；~~**P04** 逐流公平调度~~（P04 第六轮已补：业务车道改成按流轮转，`the_payload_lane_gives_each_stream_a_turn`；**只剩** ≤100 ms 时限断言；顺带被实测纠正的一处是同一流的 `Fin` 曾越过自己的 `Data`，见 `a_fin_cannot_overtake_its_own_streams_data`）；~~**P06** 只做了"载体死亡可观测"~~——**已补**（P06 第二轮：`CarrierSource` 让载体设施活过单个载体、`CarrierHealth` 用**代（generation）**记账、`resume_grace_secs` 与 `data_fallback` 从死配置变成活配置；判据见下）；**P06 第三轮已补**：WS 黑洞（有载体、无控制进度）也判降级并按同一条 grace 换到 POST+SSE（`BLACK_HOLE_AFTER = NO_CONTROL_PROGRESS_DEGRADED_MS`，任何认证记录都算进度）——**仍未做**：黑洞期间显式停掉 WS 侧无必要背景探测（supervisor 的健康探针照旧）；**P07** ~~（UDP 命名服务与节点侧 UDP 出口、Hub relay 的 `Datagram` 转发）~~ **已补完**；**P08** ~~（强一致共享 nonce 登记）~~ **同主机与跨主机两种权威都已完成并实测**（T04 仍记为部分，因为故障切换/复制/持久性承诺未做）；**P09** ~~（forward 与控制面收尾）~~ **第一、二轮已补**（opener 拿到整条 forward、空配置也能运行中新增、活跃流计数、remove 释放 socket 与现存流不受扰动、服务广播按协议比对；剩动态项重启消失/`:0` 端到端与 lease/ACL 状态迁移）；**P10** **第一、二轮进行中**（T01/T05/T16 三者的缺口已补，其余子项见计划）；**P11**（nginx/TLS/fuzz/HOL 等外部条件）**未动**；**P12** 只完成了"两端 release 二进制可构建且可运行"，矩阵闭环与交付清单未完成。

**下一步执行计划见 [docs/DEVELOPMENT-PLAN.md](docs/DEVELOPMENT-PLAN.md)**（P00–P12；先返修上表缺陷，再补功能，最后做发布验收）。

### 交接说明（本轮结束时的准确状态）

这一节是给"下一个接手的人"的：它只说当前是什么，以及怎么重新验一遍。

**代码与验证**

- 最后提交：`f724609`（本节的提交号以 `git log -1` 为准）。
- 两端跑同一套测试，命令与结果：
  - Windows：`cargo test --workspace --no-fail-fast` → 740 passed / 0 failed；`cargo clippy --workspace --all-targets -- -D warnings` → 干净。
  - Linux（`root@192.168.100.71`，Ubuntu 22.04.5 / x86_64 / 2 核 4 GB，rustc 1.98.1）：同一命令 → 740 passed / 0 failed，`cargo exit: 0`，与 Windows 的逐条数字一致。投送方式见下方"Linux 实机回归"。
- 二进制：`cargo build --release --bin wsnet --bin wsnetd` 在两端都成功，四个产物都以 `--help` 冒烟（退出码 0）。产物在各自的 `target/release/`，**不随仓库提交**。

**已完成的工作包**：P00（状态校正与测试基础）、P01（nonce 故障隔离跨重启）、P02（TCP 发送/保留事务化）、P03（现有 UDP 路径止血）、P05（双向恢复、恢复额度与区间、RTT 估计器、Progress 合并、迟到的 Resume）、P07（UDP 命名服务、节点侧 UDP 出口、Hub relay 的 `Datagram` 转发）、P08（同主机 SQLite 与跨主机 PostgreSQL 两种共享权威）。P04 做了第 1、2、3、4、5、6 项，**只剩 ≤100 ms 时限断言**。P06 三轮已补，只剩"黑洞期间停掉 WS 背景探测"。P09 第一、二轮已补，剩动态项重启消失/`:0` 端到端与 lease/ACL 状态迁移。

**未完成的工作包**：~~P06~~（三轮已补，只剩"黑洞期间停掉 WS 背景探测"）、~~P07~~（已补完）、~~P08~~（两种共享权威都已补；**T04 仍记为部分**，因为故障切换/复制/持久性承诺未做）、~~P09~~（第一、二轮已补：opener 拿到整条 forward、空配置也能运行中新增、活跃流计数、remove 释放 socket 与现存流不受扰动、服务广播按协议比对；剩动态项重启消失/`:0` 端到端与 lease/ACL 状态迁移）、**P10**（基础功能与安全门、验收矩阵；第一、二轮已补 T01/T05/T16 三者的缺口与 T04 的掉线恢复，其余子项见计划）、P11（nginx/TLS/fuzz/HOL）、P12（矩阵闭环与交付清单；只有二进制那一半完成）。

**发布门**：§15.6 的 T01–T05/T16 **仍未满足**，因为 **T04 仍未做成"已确认登记不丢"的运维承诺**（主从故障切换与复制配置未做）；T01/T05/T16 的原文子项都已覆盖。因此**不能**声明"§12 验收通过"。

**怎么接着做**：每个工作包在 [docs/DEVELOPMENT-PLAN.md](docs/DEVELOPMENT-PLAN.md) 里都有范围、依赖、验收与"进度"小节；每个进度小节都写明了**判定性验证怎么做**（哪一处改动会让哪条测试失败）以及**踩过的坑**。约定是：先写会失败的断言，再写修复，再把修复删掉确认断言真的会失败；两端都跑全量回归与 clippy；把没做完的部分写回文档而不是留在口头。


### 已知缺陷（"报着成功、实际没做对"）

审查发现的行为与"功能未实现"不同：这几条会**返回成功或静默丢弃**，因此单列出来。已修的保留在此以记录它曾经的样子与现在的回归测试。

| 缺陷 | 触发条件 | 实际发生什么 | 关键位置 |
| --- | --- | --- | --- |
| **nonce 隔离期跨重启丢失**（已修） | 持久日志损坏/截尾/被替换 → 隔离期内再次重启 | 日志修整（`truncate_to` / `abandon_damaged_log`）是**持久**的，而暂停只写在内存 `paused_until_ms`；`open` 重新读到干净前缀或新日志时隔离状态已丢失，于是隔离期内可重新登记原 `Auth`。日志文件**缺失**时 `durable.rs:397` 直接跳过并当首次运行创建新日志，同样没有 fail closed | `crates/wsnet-auth-store/src/durable.rs:397-438`；`nonce.rs:417-419` |
| **UDP Local Forward 首包发不出去**（已修） | 打开一条普通地址的 UDP forward，只发一个数据报 | `ingest` 入队后 spawn 关联任务却从不 `notify_one`；`run_association` 的 `select!` 先等 `from_remote` 或 `notify`，之后才进入发送循环，所以首包要等第二个数据报（或 TTL 过期）才被发出。现有测试只断言 opener 被调用。**现在**关联任务先排空队列再等待 | `crates/wsnet-forward/src/udp.rs`；回归：`a_single_datagram_is_forwarded_without_a_second_one`（去掉先排空即失败） |
| **UDP forward 接收不判截断**（已修） | 目标回一个大于读取缓冲的合法数据报（Unix 上可达约 62 KiB） | 60 KiB 缓冲 + `recv_from` 不比较长度，超出部分被丢弃后当作有效短包交给本地读取方。**现在**读取缓冲是上限+1 字节，超过上限的数据报整个丢弃并计入 `oversized_dropped`（§7.4 要求丢弃而不是切分） | `crates/wsnet-forward/src/udp.rs`；回归：`an_oversized_datagram_is_dropped_rather_than_truncated`、`a_datagram_at_the_bound_is_still_forwarded` |
| **UDP 路由的出口是节点时用 TCP 去拨**（已修） | **已发布的配置就能构造**：`[[router.rules]] via = ["A"]` | 原行为：`plan_inbound` / `resolve_inbound` / `on_inbound_open` 完全不看 `Open.fields.proto`，节点 A 执行 `TcpStream::connect` 去拨那个 UDP 端口，调用方数据报被静默丢弃。现在 `plan_inbound` 在任何分支之前就拒绝 `Proto::Udp`，`serve_inbound` 再加一道同义守卫，调用方拿到显式 `OpenResult{Denied}` | `crates/wsnet-node/src/inbound.rs`；回归：`a_datagram_leg_is_refused_in_every_shape`（去掉守卫即失败）与 `tests/multihop.rs::a_udp_route_cannot_exit_at_a_node` |
| **UDP forward 指向命名服务时"绑定成功"然后黑洞**（已修复） | `USAGE.md` 的示例：`wsnet forward add --node client-a --service dns --proto udp` | 原行为：`ForwardUdpOpener` 拒绝一切 `host_port() == None` 的目标（即一切 ServiceTarget），于是每个数据报只留一条 `warn!` 后被丢掉。**修法不是再加一道拒绝，而是让这个形态存在**：§7.4 的 route-bound 元数据让数据报**不携带地址**（`host`/`port` 两个字段都缺席，而不是空值——半个地址会被拒绝，因为缺了端口的地址正是那种会被"填上一个看起来合理的值"的东西），route 的 `Open` 目标在出口处决定，出口按自己的配置解析（§7.6 不让调用方看到发布方的本地地址）。这个形态是需要协商的能力：`SUPPORTED_CAPABILITIES` 新增 `datagram.route`，Hub 在**两端都协商过**时才规划这条 route，否则 `OpenResult{Denied}` 并说明 "route-bound"；出口回包镜像请求形态，因此调用方也不会因此学到发布方的地址。三道绑定前拒绝（`ConfigError::UdpServiceUnsupported`、CLI `spec_from_cli` 的 bail、控制面 `add_forward` 的 `BadRequest`）与那个错误变体本身都已删除 | `wsnet-session`（`DatagramFields::route_bound`/`is_route_bound`、`CAPABILITY_DATAGRAM_ROUTE`）、`wsnet-config`、`bins/wsnet/src/{lib,main}.rs`、`wsnet-node/src/forward.rs`、`wsnet-node/src/inbound.rs`、`wsnet-hub/src/{hub,session}.rs`；回归：`a_route_bound_datagram_omits_its_address_and_never_half_of_it`、`a_udp_service_route_is_refused_to_an_end_without_the_route_bound_shape`、端到端 `a_caller_reaches_a_publishers_udp_service_through_local_forward`、`udp_bounds_and_opt_in_are_enforced` |

同一轮审查还记下三条"文档承诺了、代码没做"的事实。本轮处理了两条，第三条做了澄清：

- ~~**没有任何地方按跳扣减 TTL**~~——**部分属实，已澄清并补上能补的部分**。真正会*排队*的那一跳是节点侧 SOCKS UDP 的 association 队列，它在发送时已经用 `remaining_ttl(now)` 扣掉自己等待的时间；UDP Local Forward 的 listener 则在 `pop_ready` 里把自己队列中超时的数据报**丢弃并计数**，所以它不会迟到转发。仍然做不到精确传递的是：forward 的 listener 与 pump 之间传的是裸 `Vec<u8>`（没有入队时刻），因此 pump 只能授予一个新的完整预算；Hub 中继那一跳的数据报只在一次同步事件分发内存在，没有可扣的等待。
- ~~**`DATAGRAM_DEFAULT_TTL_MS = 30_000` 与文档不一致**~~——**已修**：`DATAGRAM_DEFAULT_TTL_MS` 直接删掉，UDP Local Forward 授予的初始 `remaining_ttl_ms` 改成文档里的发送队列 TTL（`UDP_QUEUE_TTL_DEFAULT_MS = 1000`，可配 100–5000）。原来的 30 秒是文档默认值的 30 倍，"过期"在实践中不可达，这个字段也就不携带任何信息。
- ~~**`datagram_id` 业务去重没有实现**~~——**已实现**：接收侧在 `SessionStream::queue_datagram` 里按 §7.4 做**有界**重复抑制（`DATAGRAM_DEDUP_WINDOW = 32×4` 的 FIFO 窗口，超出窗口的旧 id 会被重新接纳——设计明确只要"有界"抑制），并分别计数重复与过期两种丢弃；`remaining_ttl_ms == 0` 的数据报同样在入队前丢弃，而不是迟到交付。回归 `a_duplicate_or_expired_datagram_is_not_delivered_twice`（去掉两条规则即失败）。

### 独立审查发现的处置

一轮独立的只读审查（三个 subagent）对 `ed9d311` 提出的问题，已修复的与其回归测试：

| 问题 | 处置 |
| --- | --- |
| UDP Local Forward 不执行 `allow_from`（非 loopback 等于开放中继） | 收包前校验来源，回归：白名单外不触达 opener、白名单内触达 |
| 半关闭跳过已写入但仍在缓冲的字节（`final_offset` 少算） | `poll_shutdown` 先排空缓冲，回归：写满 4 KiB 窗口再写 4 字节，Fin 必须覆盖 4100 |
| 健康检查 POST 丢弃响应体（Hub 已把下行从队列取走） | `health` 返回随应答到达的记录并交给 driver，回归：带记录/空应答两条 |
| 已 `fsync` 的 nonce 只丢一个换行就被当"未确认半行"丢弃 | 校验通过的尾记录保留并补回换行；无法证明的尾部按损坏处理（`2W+margin` fail closed，保留已验证前缀） |
| POST `pending` 记录被卡住或被新记录插队 | 下一批从保留记录开始且不等待新上行，回归：顺序与不阻塞 |
| `stream_id` 分配回绕后复用旧 id | 改 CAS 循环，耗尽后保持拒绝，回归：`u64::MAX` 边界连续两次拒绝 |
| `Progress` 不校验就抬高发送窗口 | 校验 `consumed<=received<=sent_end` 与窗口上限，越界即 `Reset`，回归两条 |
| 未收到 `Fin` 的断流被报成正常 EOF | 只有覆盖已交付字节的 `Fin` 才算 EOF，否则 `ConnectionReset`，回归两条 |
| 乱序缓冲满时拒绝"补洞"块 | 乱序预算只作用于真正驻留的块，回归：填满字节预算后补洞应全部交付 |
| SOCKS5 UDP 忽略请求声明的来源端口 | 声明端口固定，回归：冒充端口被拒且不锁端点、声明端口可用 |
| 接收缺口没有任何期限（记录丢了就永久挂起） | §7.3 的 10 秒期限：驱动定时检查并 `Reset`，同时告知本地读者；回归用真实丢包构造缺口 |
| 慢消费者下行 `broadcast` 溢出被静默跳过 | 载体落后即结束该载体并记录丢失条数，不再假装送达 |
| 服务重新注册后 forward 永远 `OFFLINE` | 目录变化即重算状态（`PeerList` 唤醒，不再等 20 秒 tick）；回归：先无服务再发布，forward 必须回到 `BOUND` |
| 被取代的会话可重发 `Hello` 抢回 lease | 每个节点记录最新认证会话，其他会话的 `Hello` 一律 `Bye`；回归：旧会话被关闭、新会话保持 `Ready` |
| `[socks_service_namespace]` 被解析但从不读取 | 现在真的映射 `svc.<node>.<service>.<suffix>`；形状/ slug 非法一律拒绝，后缀必须有标签边界，关闭时不解释；回归四条 |
| 丢失的 `OpenResult` 让客户端直接放弃 | §5.2 的两段式：期限到就 `QueryResult`，答案仍走同一个 slot；再拿不到才报 `OpenUnknown`；回归用"故意不答"的 stub Hub |

**仍未修复**（每一项都是独立闭环，范围与判据见 [docs/DEVELOPMENT-PLAN.md](docs/DEVELOPMENT-PLAN.md)）：~~nonce 隔离期跨重启丢失~~（P01 已修）、~~TCP 发送副作用与未确认块逐出~~（P02 已修）、**UDP 路由任务的取消信号与 `direct` route 的取消路径仍需补测**（P03 已修首包/截断/不支持组合，取消已实现但只有实现没有专属回归）、**端到端字节预算与 8 MiB 会话窗口**（P04 **进行中**：额度贯穿载体与 8 MiB 会话账本已落地并有判定性回归；独立优先控制队列、HTTP 独立控制请求路径、可等待容量通知**仍未开始**；逐流公平调度已在 P04 第六轮补上）、**双向 Resume 与恢复期限/Progress 存活性**（P05）、~~**同会话换载体**~~（P06 第二、三轮已补：载体设施活过单个载体、代记账、`resume_grace_secs` 与 `data_fallback` 变活配置、WS 黑洞判降级并换到 POST+SSE；仍剩"黑洞期间显式停掉 WS 背景探测"）、~~**UDP 命名服务与节点侧 UDP 出口及 relay `Datagram` 转发**~~（P07 已补完）、~~**多实例强一致共享 nonce 登记**~~（P08 第二至四轮已补：同主机 SQLite 与跨主机 PostgreSQL 都有实现、跨进程实测与门控的门拒式验收；仍缺故障切换与复制承诺，故 T04 记为部分）。已完成但不等于整项通过：动态 forward 的运行中 add/remove（T21 主路径）、UDP `direct` 主路径（T25 地址/域名）、§7.3 的重传骨架（T09 下行方向）。

### 本轮修掉的真实缺陷（都由新增测试暴露）


1. **本地关闭 Hub 会话时从不发 `Bye`**：驱动收到 `Command::Close` 直接跳出循环，于是 Hub 一直保留该节点的 lease 与服务注册，直到会话 TTL 到期——期间它还会把调用方的 `Open` 桥到一条没人读的会话上。现在关闭是"宣告式"的：先发 `Bye` 并把记录刷进上行载体，再退出。
2. **§7.3 的三个重排预算只有声明没有实现**：`REORDER_MAX_BLOCKS`（128 块）与 `REORDER_MAX_OUT_OF_ORDER_BYTES`（128 KiB）在整个工作区没有任何代码引用，`ReorderBuffer` 只按总字节（256 KiB）设限，且对 offset 前视**完全没有**约束——对端可以在 offset 2^40 放一个 4 字节块，或塞进 129 个带洞的小块。现在三个预算都强制，并且 `with_limit` 被夹在 §7.3 的每方向总量之下。
3. **同一会话上第二个 `/w` 结束会杀掉会话**：会话表原先只支持单个 SSE owner，WebSocket 侧没有任何 owner 概念，于是任何一次带合法 `BindProof` 的 upgrade 结束时都会 `close_session`。这与 §6.2 "同一会话可有多个载体"的模型矛盾，也让"认证式健康探测"变成自杀操作。现在只有认证出该会话的那个 socket 结束时才释放租约。

此外，测试之间的隔离问题也被修掉，它们此前是"偶发失败"的来源：

- `end_to_end.rs` 与 `reverse_access.rs` 的多条测试共用同一个 `{进程 id}` 临时目录和同一个密钥文件名，而这些测试在同一个进程的并行线程里跑：一条测试收尾时 `remove_file`，另一条正要读同一个文件，于是偶发 `BadSecret`。现在路径里带上测试名。
- `wsnet-forward/tests/lifecycle.rs` 原先用 2 秒 connect 上限 + 30 毫秒固定 sleep，在机器负载高时会假失败。这些断言关心的是字节与拨号次数，不是延迟，因此改为具名常量（15 秒 / 200 毫秒）并在注释里说明它们是"卡死检测"而不是性能断言。

> Windows 提示：配置里的路径若含反斜杠需写成 `C:/...` 或 TOML 字面串 `'C:\...'`，否则会被当作转义序列（`invalid unicode 8-digit hex code`）。

构建与测试（Rust 1.75+；本仓库在 `x86_64-pc-windows-gnu` 上验证通过）：

```bash
cargo test --workspace                      # 全部单元与集成测试
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release
```

## 计划能力

- 标准 TLS/nginx + HTTPS POST、SSE（仅下行）、WebSocket 混合载体；业务数据可用 POST+SSE/POST响应作为真实备用通道，而非仅发送背景网页。
- SOCKS5 TCP CONNECT 与 UDP ASSOCIATE；Local Forward 访问命名反向服务/显式授权端口；受控同 Hub 多跳 chain。
- 单层消息保护、方向隔离 HKDF key、有效 nonce 不提前驱逐；传输 replay、业务 request_id 幂等和候选 attempt_id 分离。
- 字节 credit 背压与有界 offset 重排/恢复；TCP 不静默丢字节。
- 多 Hub 注册与**新连接**故障转移，不承诺存量 TCP/UDP association 跨 Hub 无缝迁移。
- 可配置 HTML/JS/CSS/动态API形态、正常站点与有界背景请求；混淆收益需测量，不保证不可识别。

## 使用边界（未来实现必须遵守）

- UDP 在可靠 TLS 载体上传输会受 TCP 队头阻塞影响，实时性不保证；association 与 SOCKS5 TCP 控制连接同生共死。
- 入口默认 loopback，非 loopback 必须认证与来源白名单；不要将 SOCKS5 直接暴露公网。
- 中继 ACL 默认拒绝，Hub 和出口双重校验；多跳时**每条 relay edge 各有 permit**，中间节点的 `relay_forward` 是它自己的同意，不能由 Hub 代替。发布本机服务不等于授予所有节点访问权。
- 外层 TLS 保留证书验证与前向保密。内部从简是复杂度/性能取舍，不是因为再次加密必然增加可观察密文熵。
- 密钥放权限受控文件、不进仓库或日志；疑似泄露时撤销 key_id、终止相关会话、经受信运维渠道分发替代密钥并重新认证。轮换不能补救已经泄露的历史内容。

## 文档

- [各端用法与 Local Forward 契约](docs/USAGE.md)：Hub/节点/SOCKS5、反向服务 CLI、配置、ACL、多 Hub 与 TCP/UDP 生命周期。
- [设计契约、验收设计测试清单与修复映射](docs/DESIGN.md)：§4–§11 正文契约，§12 待运行验收，§15 保留问题意图，附录 B review 修复映射。
- [剩余工作与交接](docs/NEXT-STEPS.md)：repair plan 未完成部分的范围、验收判据、复现验证命令，以及这套流程里踩过的坑。
- [GFW 历史资料与证据边界](docs/GFW-RESEARCH.md)：区分研究观察、二手说法和项目假设；本轮未做新联网调研。
