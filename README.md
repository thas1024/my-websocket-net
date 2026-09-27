# wsnet

**实现中：协议、加密、载体（POST+SSE、WebSocket、TLS 外层）、SOCKS5、Local Forward、Hub 出站数据面、反向访问、多�?chain 均已落地并有测试�?* Rust 轻量代理，参�?[Xray-core](https://github.com/XTLS/Xray-core) 的职责分层，不声明线协议兼容或已验证抗封锁效果�?
## 当前实现状�?
| crate | 对应设计 | 状�?|
| --- | --- | --- |
| `wsnet-limits` | §4.1 §5 §7.5 §9.2 各项预算 | 完成；预算之间的关键关系为编译期断言，破坏即构建失败；`tests/budgets.rs` 逐项把预算压到边�?|
| `wsnet-protocol` | §4.1 canonical metadata、record framing | 完成；metadata 编解码自实现，拒绝重复键/浮点/�?i64 整数，先限长再分�?|
| `wsnet-crypto` | §4.2 §5.1 HKDF 方向密钥、nonce、AEAD 信封、HMAC | 完成；`PacketNo` 不透明，无法复�?nonce，且禁止回绕 |
| `wsnet-auth-store` | §4.2 传输 replay 窗口、�?.1 nonce 登记 | 完成；单进程持久登记已接（`server.auth_nonce_store`），多实例共享存储未�?|
| `wsnet-operation` | §5.2 至多一次业务幂等表 | 完成 |
| `wsnet-stream` | §7.3 有界重排、�?.5 字节 credit | 完成；�?.3 的乱�?128 KiB / 128 �?/ offset 前视三个预算全部强制 |
| `wsnet-transport` | §4.3 载体编码、�?.4 站点形�?| 完成（编解码层，�?I/O�?|
| `wsnet-routing` | §7.1 §7.6 §9.3 destination union、路由、ACL | 完成 |
| `wsnet-registry` | §5.5 §7.6 §8 node lease 与服务目�?| 完成 |
| `wsnet-site` | §6.5 §9.1 正常站点与分阶段失败外观 | 完成 |
| `wsnet-config` | §10 TOML schema 与校�?| 完成 |
| `wsnet-session` | §4–�? session 引擎：握手、sealing、replay、流多路复用、credit | 完成；载体无关，可在进程内两端对测；`QueryResult` 可发送（`send_query_result`�?|
| `wsnet-socks` | §7.4 §7.6 SOCKS5 TCP CONNECT �?UDP ASSOCIATE 服务�?| 完成：TCP CONNECT、UDP ASSOCIATE �?association 生命周期、来源校验、TTL 与队列预算、RFC 1928 的分�?端口规则 |
| `wsnet-forward` | §7.6 Local Forward TCP/UDP 与生命周�?| 完成 |
| `wsnet-control` | USAGE §1–�? 本地管理 IPC | 完成 |
| `wsnet-node` | §5.3 §5.5 §6 节点客户端：SOCKS5（TCP + UDP ASSOCIATE）、Local Forward、多 Hub 转移、多跳中间节�?| 完成：POST+SSE �?WebSocket 载体、断线重连退避、`via` 链中转、UDP association 到隧�?route 的映射；§9.3 �?`[router]` 已生效（TCP �?`direct` 本地拨号，UDP �?`direct` 未实现） |
| `wsnet-hub` | §4.3 §4.4 §5 §8 §9 §11 Hub 服务�?| 完成：认证、BindProof、lease、ACL、载体端点、TCP/UDP 出口数据面、反向访问、�? `PeerList`、多�?chain；�?.2 �?*服务端幂�?*已落地（每会话操作表，重试不再二次拨号） |
| `wsnetd` / `wsnet` 二进�?| USAGE §2 | 完成：`wsnetd check/serve` �?`wsnet check/run/status/services/forward/keygen` |

### 已知缺口（明确列出，避免把设计当成已实现�?
- **UDP 已打�?*：SOCKS5 UDP ASSOCIATE 现在真正把数据报送进隧道。一�?association 绑定创建它的 TCP 控制连接；每个目标一�?**route**（一�?`Proto::Udp` 流），route 到期�?idle 回收，目标数上限 64；队列预�?32 �?/ 256 KiB，超额丢最旧一条；`FRAG != 0`、来源不符、来源端口漂移、超长载荷都�?`wsnet-socks` 在交�?handler 之前丢弃并计数；出口只把关联目标的响应转回，并携�?*实际响应来源地址**，本地据此重�?SOCKS5 UDP 头。`udp_enabled = false`（默认）时仍�?RFC �?`CommandNotSupported` 拒绝，而不是先答成功�?  - 契约上补齐了一处：§4.1 �?`Datagram` metadata 增加 `stream_id`——该数据报所属的 route。没有它两端都无法判断一条数据报属于哪条 route，因�?§7.4 允许一�?association 有多个目标，`association_id` 只是本地把回复送回正确 association 的标签�?  - 顺带修掉一个协议缺陷：`Request::read` 原先对所有命令都拒绝端口 0，�?RFC 1928 明确要求客户端在还不知道自己将从哪个端口发送时，UDP ASSOCIATE 请求里必须填"全零地址与端�?。现在只�?UDP ASSOCIATE 接受端口 0（该请求的目标本来就是提示性的，真正的目标来自每条数据报的头），CONNECT/BIND 仍然拒绝�?- **认证 nonce 的持久登记已接（§5.1），但只在单进程内成�?*：`server.auth_nonce_store` 现在真的被使用。配置了它，Hub 在回答认�?*之前**�?nonce 追加写入该文件并 `fsync`；重启先加载未过期记录，因此重启前被接受过的 `Auth` 仍然是重放（`crates/wsnet-hub/tests/hub.rs` 的两条测试分别断言"重启后重放被拒、未注册的新 nonce 仍可认证"�?日志损坏时不退出、拒认证但继续服务站�?)。未配置时仍是内存登记，Hub 重启�?nonce 集合从零开始——这�?DESIGN §5.1 允许的单进程形态，不是遗漏�?  - 落地形态是**�?CRC32 的追加日�?*而不�?SQLite：�?.1 �?SQLite/WAL 列为可选，要求�?本地事务型持久登�?+ 重启加载 + 存储丢失/损坏�?fail closed + 过期清理"，追加日�?+ `fsync` + 周期原子重写满足全部四条，且不给�?Rust 构建引入 C 依赖。代价写�?`docs/USAGE.md` §3.3：每次认证一�?`fsync` 且串行，路径应在本地盘�?  - 仍然是缺口的部分�?*�?Hub 共享同一份登�?*（�?.1 提到的多实例边界）没有实现；日志文件被删除与"首次运行"无法区分，只能在运维上约束（§3.3 已写明）�?- **§5.2 的业务幂等现在两端都有仲裁，但客户端一侧还没有"超时后查�?的状态机**：节点本来就有操作表（`wsnet-node`），Hub 侧此前只按收到的 `Open` 直接拨号，于是一�?答案在载体上丢了、节点换�?stream id 重发同一�?`request_id`"的重试会�?*目标被连两次**——对交互式服务就是用户要一条、实际开了两条。现�?Hub 的每个会话带一�?`OperationTable`：同一 `request_id` + 同一内容的重试不会触发第二次拨号，已结算的操作按 §5.2 从表里回答（成功的重试返�?`conflict`，绝不把一条流交给两个调用方）；同一 `request_id` **换了内容**返回 `conflict`；`QueryResult` 也从表里回答，且只在流仍然存活时才重放成功——查询用的是客户端自己那�?stream id，所以重�?`Ok`+`Ready` 是诚实的恢复路径�?  - 三条回归�?`crates/wsnet-hub/src/dataplane.rs`：重试只让目标看�?*一�?*连接、换内容的重试既冲突�?*不拨�?*、`QueryResult` 从表里回答且未知操作**不予回答**（不编造状态）�?  - 仍未做的部分：节点在 `Open` 超时�?*不会**真的�?`QueryResult`。发送能力已经补�?`wsnet-session`（`send_query_result`），�?SOCKS5 路径�?超时 �?查询 �?等有效结�?�?才回 success"的客户端状态机还没接，所�?§5.2 的恢复流程目前只�?Hub 侧测试覆盖。操作表按会话隔离（§5.2 �?`request_id` 本来就是同一 Hub 同一 epoch 内的标识），不做跨会�?跨进程共享�?  - 顺带修掉测试夹具的一个失真：`crates/wsnet-hub/tests/hub.rs` �?`open` 辅助函数对每�?`Open` 都用同一�?`request_id`（这正是真实客户�?*不会**做的事），因此在新仲裁下多条测试会正确地被判成冲突。现在夹具每次分配新�?`request_id`/`stream_id`，与真实节点一致（节点�?`open` 本来就每次取新的随机 id）�?- **§9.3 �?`[router]` 现在真的被节点执行了（TCP），UDP 只有一�?*：此�?`ClientConfig.router` 会被解析校验，但 `wsnet-node` 里没有任何代码引用它——配�?`final = "direct"` 的流量照样走隧道，配�?`via` 的域名也不会走那条链，即配置**只是文档**。现�?`SocksBridge` �?`UdpAssociation` 都带一张编译好�?`RouterTable`：`SocksBridge::connect` �?`decide()` 的结果选择 `via` 链，或在 `FinalRoute::Direct` �?*由节点自己拨�?*（新 `dial_direct`，域名由本机解析——这正是 direct 的含义，也是它必须是逐目标显式规则而不是失败回退的原因）；被 ACL 拒绝的请求仍然拒绝，绝不因为"路由说不�?就退�?direct（�?.3 明确禁止）。`RouterTable::decide` 同时被修正：**匹配到的规则一律以 Hub 为出�?*，`final` 只对"未匹�?生效（�?.3 原文"未匹配用 final"），否则 `final = "direct"` 会让 `[[router.rules]]` 完全失效�?  - 回归�?`crates/wsnet-node/src/socks.rs`：`final = "direct"` 的配置在**完全没有 Hub** 的情况下也能完成一次本地回显往返（opener 是一个必然失败的桩，跑到它就是走了隧道）；匹配到规则�?`direct` 为假、`via` 就是规则里的链；未匹配时回退�?`final`。`crates/wsnet-routing/src/router.rs` 另有一条测试钉�?匹配规则优先�?direct �?final"�?  - **UDP �?`direct` 没有实现**：路由选出�?`via` 会照常传�?UDP route，但一个被判为 `direct` �?UDP 目标会被**拒绝并记 `warn` 日志**（数据报丢弃），而不是悄悄走隧道——静默走隧道正是 `final = "direct"` 唯一要排除的结果。要真正支持它需要一条本�?UDP 直连 route，属于未完成项�?- **UDP Local Forward 现在能起来了（本轮修掉的最后一个功能性缺口）**：此�?`ForwardManager::new` 没有�?`with_udp_opener`，工作区里也没有任何 `UdpForwardOpener` 实现，于�?`[[forwards]]` 里任�?`proto = "udp"` 都会�?`add` 时返�?`ForwardError::UdpOpenerMissing`�?*节点启动失败**——�?README �?`wsnet-forward` 的测试都说这条路径是支持的。现�?`ForwardUdpOpener` 把本�?listener 的固定目标映射成一�?`Proto::Udp` route：listener 的载荷作�?`Datagram` 送进隧道，目标的应答回灌�?listener；`association_id` 是常量（一�?forward 只有一个固定目标，Hub 也只认第一�?association），TTL �?`DATAGRAM_DEFAULT_TTL_MS`，目标地址取自 `destination.host_port()`。`ForwardManager::add` 现在真的会成功，�?`crates/wsnet-node/src/forward.rs` 的测试断言（含 listener 端口已绑定）�?  - 两点如实说明�?*目标必须是地址**（`host_port()` 可解析），服务名目标会返回明确的 `RemoteOpen` 错误而不是猜地址；`pump_forward_route` 回灌 listener 用的�?`try_send`，队列满就丢并记日志——阻塞等待会让这�?route 停止读取**所�?*来源的应答�?- **`ForwardBridge` �?hub 覆盖问题现在被拒绝而不是静默取�?*：opener 的接口只拿到 destination、拿不到 forward，所�?两条 `[[forwards]]` 指向同一目标�?`hub` 不同"无法同时成立。此前是**最后一条静默覆盖前一�?*（一�?forward 的流量会走到它没选的 Hub 上）；现�?`with_hub` 会返�?`ForwardError::AmbiguousHub`，节点启动时直接报错并指出是哪两条。同一 `hub` 重复出现不算冲突（保留第一条的名字）。真正的修法是让 opener 拿到 forward 身份（`ForwardOpener::open` 需要带�?`ForwardSpec` �?forward 名），本轮没做，因为那是�?crate 的接口改动�?- **还剩一�?配置被接受、运行时却没生效"**（属�?§7.6/§10 的接线，不是协议缺失）：
  - **控制面还剩两处固定�?*：`wsnet status` �?`streams_open` 恒为 0（`bins/wsnet` 里硬编码），动�?`forward add/remove` 一律返�?`Unavailable` 并在消息里说�?改配置后重启"（后者是有意的暂不支持，�?CLI 仍接受这些参数）�?*`services list --hub/--node` 的过滤已经生�?*：CLI 接受参数却把完整目录原样返回，现在按 `ServiceDescriptor` �?`hub`/`node` 精确过滤（两个都给就是交集，给一个不存在�?hub 得到空列表而不是全量），并�?`bins/wsnet` 里的 `the_services_list_filter_is_applied` 覆盖——注意它�?*自由 `#[test] fn` 而不�?`mod tests`**：clippy �?`items_after_test_module` 不允许测试模块之后还有条目，而这里的相邻代码无法都挪到文件末尾�?- **外层 TLS 已用等价实现验证，未�?nginx 实机验证**：本环境没有 nginx，`crates/wsnet-node/tests/tls_front.rs` 用同一�?TLS 库起一个字节级终止代理（不解析 HTTP，因此对 Hub 完全透明），断言整条载体�?TLS 后可用，并断言**默认信任库下同一个部署必须失�?*——后者保证证书校验真的在跑，而不是被静默放过。运营商自建 CA 通过 `HttpTransportFactory::with_root_certificate` 接入。`wss://` 的自定义根尚未接线（WebSocket 载体只走公开根）�?- **WebSocket 载体的健康检查是"载体�?�?*：�?.5 要的是一次认证往返。节点的探测顺序是先�?`BindProof` 做一次真�?upgrade（Hub 校验 MAC、nonce、会话存在），只有在它失败时才退回在现役 socket 上做控制帧往返。Hub 侧只�?认证出该会话的那�?socket"结束时才释放租约，所以探测可以来去而不打断会话——这一点由 `tests/ws_carrier.rs` 断言�?- `services list` 报告的是**Hub 按调用方 ACL 过滤�?*广播�?`PeerList`，加上本节点自己发布、�?Hub 尚未回显的条目（后者按 Hub 是否已发过快照标 `Ready`/`Offline`）。节点不会伪造它看不到的远端目录�?- UDP 在可�?TLS 载体上仍会受 TCP 队头阻塞影响，实时性不保证（�?.4 的既有结论，不是缺陷）�?
### 实测记录

`cargo test --workspace` �?**651 passed / 0 failed**，`cargo clippy --workspace --all-targets -- -D warnings` 干净�?
**端到端验�?*（均真实进程内跑�?Hub + 真节点，无桩）：

- `crates/wsnet-node/tests/end_to_end.rs`：SOCKS5 客户端的字节�?node �?Hub �?目标 socket 回显，同一会话上连续三次请求都成功�?- `crates/wsnet-node/tests/reverse_access.rs`：调用方�?`[[forwards]]` 到达发布方本机服务；发布�?`allow_node_address` 是第二道闸（Hub 放行也不够）�?- `crates/wsnet-node/tests/multihop.rs`：`via=[A]` 把出口移�?A；`via=[A,B]` �?client→H→A→H→B→target 的星型回转链；两条负例分别钉�?出口节点自身白名�?�?中间节点的本地同�?（`relay_forward` 默认关闭）�?- `crates/wsnet-node/tests/ws_carrier.rs`：强制使�?WebSocket 工厂，断言字节回显、健康检查不打断会话、第二条连接仍然可用�?- `crates/wsnet-node/tests/tls_front.rs`：TLS 终止代理前后各一条（可用 / 不可信必须被拒）�?- `crates/wsnet-node/tests/udp_associate.rs`：SOCKS5 UDP 客户端的数据报经 node �?隧道 route �?Hub UDP 出口 �?真实 UDP socket 回显，答案回来时带真实来源地址；`udp_enabled = false` 时同一条请求必须得�?RFC �?`CommandNotSupported`�?- `crates/wsnet-node/tests/peer_directory.rs`：Hub �?`PeerList` 在注册后立即到达调用方；无规则的节点看到的是**已知但为�?*的目录，而不是泄漏；发布方退租后服务消失且版本号单调递增�?- `crates/wsnet-node/tests/supervisor.rs`：Hub 被杀后监督任务按 §5.5 的三次失败判定并重连；多 Hub 下新连接转移到第二个 Hub（用"第一�?Hub 必然拒绝、第二个必然成功"来证明选中的是哪个）�?- `crates/wsnet-limits/tests/budgets.rs`：把 replay 窗口、nonce 容量、重排字�?�?前视、credit、载体与 metadata 尺寸逐项压到恰好命中与超出一字节�?
控制面同样实测通过：`wsnetd serve` + `wsnet run`，日志显�?`Auth`/`AuthOk` 握手、方向密钥派生、`Binding �?HelloPending �?Ready`，`wsnet status` 显示 `hub-a Ready`�?
**�?release 二进制做的实机验�?*（harness 在工作区根目�?`_net/` 下，不在仓库内；它们起真 `wsnetd`/`wsnet` 进程，然后从普通客户端驱动真实协议）：

- `_net/live_udp.ps1`：SOCKS5 UDP ASSOCIATE（RFC 要求的全零地址/端口）→ 隧道 �?Hub UDP 出口 �?真实回显 socket，应答带真实来源地址。结�?`LIVE UDP RESULT: PASS`�?- `_net/live_ws.ps1`：把节点配成 `carrier = "ws"` + `url = "http://�?`�?*明文 `ws://`，路径上没有任何 TLS**），再跑两条真实流量——SOCKS5 CONNECT �?TCP 回显，以�?SOCKS5 UDP ASSOCIATE 的数据报回显——并断言节点只绑定了 `ws` 一个载体：`carrier bindings seen: ws=1 post=0 sse=0`。这条断言就是"确实走了 `GET /w`、没有悄悄退�?POST+SSE"的证据。结�?`LIVE WS RESULT: PASS`（连跑两轮）�?  - 这同时说明：明文 `ws://` 不需要任何证书配置即可部署（TLS 由外�?nginx/等价终止），�?`wss://` 目前只信任公开根�?
**Linux 实机回归**（root@192.168.100.71：Ubuntu 22.04.5 / x86_64 / 2 �?4 GB，Proxmox 容器；`rustc 1.98.1`；源码用 `git archive` 按提交号送过去，非本地工作树拷贝。最近一次是 `1619a34`，即包含 §5.1 持久 nonce 日志、�?.2 服务端幂等、�?.3 `[router]` 接线、�?.6 UDP local forward opener �?forward hub 冲突拒绝的那一版）�?
- `cargo test --workspace --no-fail-fast` �?**651 passed / 0 failed**，与 Windows 逐条一致（`passed=651 failed=0`，无失败 target）。上一条记录（`1560e2b`）为 624；期间这台机器还跑过 `ea5daa5`�?46/0）与 `aaf2317`�?49/0）。新增测试（nonce 日志 13 条、Hub 认证跨重�?2 条、�?.2 仲裁 4 条、�?.3 路由 3 条、UDP forward opener 1 条、hub 冲突 1 条、其�?3 条）在这台机器上全部通过�?- `cargo clippy --workspace --all-targets -- -D warnings` �?干净�?m17s）�?- `cargo build --release`（工作区自带�?`lto = "thin"`、`codegen-units = 1`）→ 成功，`wsnet` 9,705,072 B、`wsnetd` 5,821,616 B�?- �?release 二进制跑明文 `ws` 回归 �?PASS：SOCKS5 CONNECT �?SOCKS5 UDP ASSOCIATE 都经 `ws://�?w` 往返，�?`carrier bindings seen: ws=1 post=0 sse=0`（这条断言�?确实走了 `GET /w`、没有悄悄退�?POST+SSE"的证据）�?- 该机器上�?harness �?`_net/remote_*.sh`、`_net/remote_live_ws.py`（工作区根目录，不在仓库内）。两处环境问题值得记下来：该机 `/root/.gitconfig` 里写着一�?*没有监听�?* SOCKS5 代理（`socks5://192.168.100.71:7890`），cargo 会继�?git 的代理设置，因此所�?registry 请求都失败——用�?`HOME` 指向空目录的方式绕过，没有改动对方的 git 配置；另外该容器可用内存只有�?1.2 GB �?swap 被其他租户占用，release 构建必须 `nohup`/`setsid` 后台跑，否则会打断交互式 SSH 会话�?
### §12 验收清单（T01–T25）现�?
DESIGN.md §12 的原文是"**均待实现后运�?*……下列是计划，不是测试通过声明"。下表是本仓�?*当前**的对照结果，判据�?仓库里存在且在本轮跑过的测试"，不是形式签字。三档含义：**覆盖**＝有直接断言该场景的测试�?*部分**＝主路径有测试、列出的子项没有�?*未验�?*＝没有测试或有明确未实现的部分�?
| ID | 现状 | 依据 / 缺什�?|
| --- | --- | --- |
| T01 | 覆盖 | `wsnet-crypto` 方向密钥/AAD 单测 + `wsnet-hub` 断言派生的会话密钥能开 AuthOk 之后的记�?|
| T02 | 覆盖 | `PacketNo` 不可复用且禁止回绕、旧 epoch 会话失效都有单测 |
| T03 | 覆盖 | `nonce.rs`：并发仅一次登记、满载不驱逐有效记录、窗口内重放始终被拒、未�?timestamp 覆盖整个可接受区�?|
| T04 | **部分** | 重启拒重放已覆盖（本轮新增持久日�?+ 两条 Hub 测试）；**多实例共享同一登记未实�?*，跨 Hub 不共�?`hub_id` 的行为也没有测试 |
| T05 | **部分** | �?`request_id` 同内容只拨号一次、异内容 `conflict`、`QueryResult` 从表里回答已有测试（本轮）；**跨载体重试、跨 Hub 结果未知不自动补�?*没有测试；节点侧"超时→查�?状态机未实�?|
| T06 | 部分 | 候�?`attempt_id`/`CancelCandidate` 与预算常量已实现；候选竞争与落选释放有单测，端到端未专门测 |
| T07 | **部分** | 三种 profile 模板可逆、业�?`no-store`、WS 载体的字节往返有测试�?*WS 黑洞时关闭背景请�?+ 退�?POST+SSE 真实字节往�?*没有测试（本轮的实机 `ws` 回归只证�?只用 ws 时可�?�?|
| T08 | 覆盖 | `wsnet-stream` 的错�?重复/越界�?+ `end_to_end` �?TCP 字节流逐字节一�?|
| T09 | **未验�?* | "同会话换载体不增加目�?socket"没有测试�?*恢复�?10 �?3 次重传必须断流未实现**（`send_resume` 无测试、无回退）——第 3 阶段的工�?|
| T10 | 覆盖 | `wsnet-stream` �?credit/`consumed_offset`、重复与迟到 `Progress`、控制队列预�?|
| T11 | 覆盖 | `wsnet-socks` �?FRAG/来源/端口漂移/超长丢弃 + `udp_associate` 端到端（含真实来源地址�?|
| T12 | **未验�?* | 没有故障注入（HOL/排队/迟到/丢包统计），�?§12 的措辞这一条本来就只能"记录结果" |
| T13 | 部分 | `multihop.rs` 覆盖单跳/两跳/两条负例；自�?重复/�?4 �?目标在链中由 `validate_chain` 单测覆盖�?*"目标 banner 不早�?Ready"没有专门断言** |
| T14 | 部分 | `supervisor.rs` 覆盖三次失败判定�?新连接转到备�?Hub"�?*�?lease 回调不删新注�?*没有测试 |
| T15 | 覆盖 | `bind_proofs_cannot_be_replayed_expired_or_moved_between_paths` + 会话隔离测试 |
| T16 | 部分 | 默认拒绝、出口二次检查、非 loopback 共享监听拒绝都有测试�?*DNS 重绑�?特殊地址**只在出口地址分类里有单测，没有端到端对照 |
| T17 | 部分 | 连接/body/nonce/失败外观预算有测试（�?`oversized_bodies_and_failures_stay_inside_their_limits`）；伪造来源头绕过限速、站点响应不无限保持没有专门测试 |
| T18 | **未验�?* | 本环境没�?nginx，只有字节级 TLS 终止代理的等价验证（`tls_front.rs`）。H1/H2 复用不混 sid 未测 |
| T19 | **部分** | 证书错误必须失败、默认信任库下部署必须失败：已测（`tls_front.rs`）；**profile/UA/ALPN 统计分布与性能只记录结�?*这部分没有做 |
| T20 | **未验�?* | 没有 fuzzing。parser 的限�?重复�?非法 base64/未知版本由单测覆盖，但不�?fuzz |
| T21 | 部分 | `wsnet-forward` 生命周期测试覆盖重复 name/listen 原子拒绝、`:0` 返回实际端口、动态项只存内存�?*CLI 与静态配置生成相�?ServiceTarget 的对照没有测�?* |
| T22 | 覆盖 | `peer_directory.rs`：注册后目录立即到达、退租后服务消失�?revision 单调递增 |
| T23 | 覆盖 | `a_node_address_target_needs_its_own_rule`（无规则拒绝 + 专属规则放行�?|
| T24 | **未验�?* | 虚拟域名（USAGE §10）在 SOCKS 层按 `ATYP=DOMAIN` 透传�?*非法 slug/本地 DNS/raw address 编码拒绝�?HTTPS 证书诊断没有测试** |
| T25 | 部分 | UDP forward �?listener 侧队�?TTL/来源隔离�?`wsnet-forward` 测试覆盖，节点侧 opener 本轮才接上（只有"能启动并接�?tunnel"的断言）；�?Hub 仅新连接切换�?`supervisor.rs` 覆盖；非 loopback �?allowlist 拒绝启动已测 |

**结论（不�?验收通过"的结论）**：�?5.6 �?T01–T05/T16 定为进入发布评审的前置条件，其中 **T04（多实例共享登记）与 T05（跨载体重试、节点侧查询状态机）仍是部�?*，T07/T09（载体退化与恢复）未验证，T18/T19/T20 缺少环境或工作量。因此当�?*不具�?*声明"§12 验收通过"的条件；上表就是我能给出的最接近签字的陈述�?
### 本轮修掉的真实缺陷（都由新增测试暴露�?

1. **本地关闭 Hub 会话时从不发 `Bye`**：驱动收�?`Command::Close` 直接跳出循环，于�?Hub 一直保留该节点�?lease 与服务注册，直到会话 TTL 到期——期间它还会把调用方�?`Open` 桥到一条没人读的会话上。现在关闭是"宣告�?的：先发 `Bye` 并把记录刷进上行载体，再退出�?2. **§7.3 的三个重排预算只有声明没有实�?*：`REORDER_MAX_BLOCKS`�?28 块）�?`REORDER_MAX_OUT_OF_ORDER_BYTES`�?28 KiB）在整个工作区没有任何代码引用，`ReorderBuffer` 只按总字节（256 KiB）设限，且对 offset 前视**完全没有**约束——对端可以在 offset 2^40 放一�?4 字节块，或塞�?129 个带洞的小块。现在三个预算都强制，并�?`with_limit` 被夹�?§7.3 的每方向总量之下�?3. **同一会话上第二个 `/w` 结束会杀掉会�?*：会话表原先只支持单�?SSE owner，WebSocket 侧没有任�?owner 概念，于是任何一次带合法 `BindProof` �?upgrade 结束时都�?`close_session`。这�?§6.2 "同一会话可有多个载体"的模型矛盾，也让"认证式健康探�?变成自杀操作。现在只有认证出该会话的那个 socket 结束时才释放租约�?
此外，测试之间的隔离问题也被修掉，它们此前是"偶发失败"的来源：

- `end_to_end.rs` �?`reverse_access.rs` 的多条测试共用同一�?`{进程 id}` 临时目录和同一个密钥文件名，而这些测试在同一个进程的并行线程里跑：一条测试收尾时 `remove_file`，另一条正要读同一个文件，于是偶发 `BadSecret`。现在路径里带上测试名�?- `wsnet-forward/tests/lifecycle.rs` 原先�?2 �?connect 上限 + 30 毫秒固定 sleep，在机器负载高时会假失败。这些断言关心的是字节与拨号次数，不是延迟，因此改为具名常量（15 �?/ 200 毫秒）并在注释里说明它们�?卡死检�?而不是性能断言�?
> Windows 提示：配置里的路径若含反斜杠需写成 `C:/...` �?TOML 字面�?`'C:\...'`，否则会被当作转义序列（`invalid unicode 8-digit hex code`）�?
构建与测试（Rust 1.75+；本仓库�?`x86_64-pc-windows-gnu` 上验证通过）：

```bash
cargo test --workspace                      # 全部单元与集成测�?cargo clippy --workspace --all-targets -- -D warnings
cargo build --release
```

## 计划能力

- 标准 TLS/nginx + HTTPS POST、SSE（仅下行）、WebSocket 混合载体；业务数据可�?POST+SSE/POST响应作为真实备用通道，而非仅发送背景网页�?- SOCKS5 TCP CONNECT �?UDP ASSOCIATE；Local Forward 访问命名反向服务/显式授权端口；受控同 Hub 多跳 chain�?- 单层消息保护、方向隔�?HKDF key、有�?nonce 不提前驱逐；传输 replay、业�?request_id 幂等和候�?attempt_id 分离�?- 字节 credit 背压与有�?offset 重排/恢复；TCP 不静默丢字节�?- �?Hub 注册�?*新连�?*故障转移，不承诺存量 TCP/UDP association �?Hub 无缝迁移�?- 可配�?HTML/JS/CSS/动态API形态、正常站点与有界背景请求；混淆收益需测量，不保证不可识别�?
## 使用边界（未来实现必须遵守）

- UDP 在可�?TLS 载体上传输会�?TCP 队头阻塞影响，实时性不保证；association �?SOCKS5 TCP 控制连接同生共死�?- 入口默认 loopback，非 loopback 必须认证与来源白名单；不要将 SOCKS5 直接暴露公网�?- 中继 ACL 默认拒绝，Hub 和出口双重校验；多跳�?*每条 relay edge 各有 permit**，中间节点的 `relay_forward` 是它自己的同意，不能�?Hub 代替。发布本机服务不等于授予所有节点访问权�?- 外层 TLS 保留证书验证与前向保密。内部从简是复杂度/性能取舍，不是因为再次加密必然增加可观察密文熵�?- 密钥放权限受控文件、不进仓库或日志；疑似泄露时撤销 key_id、终止相关会话、经受信运维渠道分发替代密钥并重新认证。轮换不能补救已经泄露的历史内容�?
## 文档

- [各端用法�?Local Forward 契约](docs/USAGE.md)：Hub/节点/SOCKS5、反向服�?CLI、配置、ACL、多 Hub �?TCP/UDP 生命周期�?- [设计契约、验收设计测试清单与修复映射](docs/DESIGN.md)：�?–�?1 正文契约，�?2 待运行验收，§15 保留问题意图，附�?B review 修复映射�?- [GFW 历史资料与证据边界](docs/GFW-RESEARCH.md)：区分研究观察、二手说法和项目假设；本轮未做新联网调研�?
