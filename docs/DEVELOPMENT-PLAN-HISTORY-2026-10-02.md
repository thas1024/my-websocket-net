# wsnet 剩余开发与发布验收计划

> 状态：**待实施的开发计划，不是完成报告。** 本轮只生成文档，不修改业务代码、不部署、不重新运行测试。
>
> 计划基线：`416e66dd66bb97f9baf5a12bca5457344afa224c`（`416e66d`）。生成计划前核对：工作树干净。
>
> 需求依据：[DESIGN.md](DESIGN.md) §4–§11、§12 T01–T25、§15.6；使用约定：[USAGE.md](USAGE.md)。本计划包含对基线代码的两份独立只读审查结果，不能直接沿用 README 中“覆盖/已完成”的判断。

## 1. 目标与完成边界

最终目标：完成 v1 约定范围内剩余实现及返修，生成 Windows/Linux 的 `wsnet`、`wsnetd` release 二进制，并以功能、故障注入、安全边界和真实进程测试完成验收。

- §15.6 的发布评审前置条件仍是 **T01–T05 / T16 全部通过**；这是最低门槛，不代表其他 v1 条目可以跳过。
- 功能型条目要有明确的通过证据；T12、T19 中性能/统计类部分按原文记录测量结果，不推导“实时、零丢包、不可识别”。
- 允许分阶段交付，但任何阶段通过都不自动把整个 T09、T10、T25 或 T04 标为完成。
- 不通过缩减需求、把拒绝当成功、增加测试计数，或改写验收措辞来关闭缺口。
- 不实现跨 Hub 的现存 socket 迁移、跨 Hub chain、原生 QUIC/UDP 隧道；这些仍属于 DESIGN §13 非目标。
- 共享 nonce 存储只解决认证原子登记；**不自动提供**共享会话、共享 operation table 或无粘性的 Hub 集群数据面。

## 2. 基线与必须纠正的完成判断

仓库既有记录：实现提交 `439b11f` 在 Windows/Linux 各有 **701 passed / 0 failed**；README 记录 clippy 干净。此处引用历史记录，本轮未重跑。最新 release 产物与这些提交是否对应，需要在最终阶段重新构建核实，不能沿用旧二进制。

| 项目 | 本计划采用的真实状态 | 必须先解决的证据 |
| --- | --- | --- |
| T10 背压 | 部分实现，需要返修 | `Outbound::into_vec` 释放 permit 后进入载体无界队列；仍是单 FIFO；Datagram 可消耗控制预留；8 MiB 业务窗口与逐流预留未闭环 |
| T09 恢复 | 下行部分接线，需要返修后补全 | `send_data` 先推进 offset 再执行可能失败的 send；保留区满会逐出未确认块；次数按整条流累计；节点不处理 Resume；缺周期 Progress 和尾块丢失检测 |
| T04 nonce | 同路径互斥已有，但不等于共享登记 | `<log>.lock` 不限制不同路径/内存模式的同 hub_id 实例；损坏隔离只存在内存，连续重启可能绕过；Windows 实为 `share_mode(0)`，不是 LockFileEx |
| UDP direct | 地址/域名主路径已有 | route 队列无界、任务取消与 TCP 控制连接关闭未闭环，不能再写“未实现”，也不能写“已完整验收” |
| UDP Local Forward | 地址主路径也需返修 | 首包入队后未通知，任务却先等通知；60 KiB 缓冲不判截断；ServiceTarget 绑定后逐包失败 |
| 动态 forward | 部分主路径已验证 | 空 `[[forwards]]` 配置不会初始化 manager；动态项 Hub 选择未走静态 pin 路径；需要真实 CLI 行为等价而非只比较 spec |
| 管理面 | 不应照旧交接文档重做 | 当前 `services()` 已读取目录 `advertisements()`；远端枚举并非完全缺失。`streams_open` 仍固定 0，动态项未计入 active 数字 |

关键证据锚点（均相对基线，实施后行号会改变）：

- `crates/wsnet-auth-store/src/durable.rs:397–438`、`nonce.rs:417–419`：损坏后修整日志，隔离状态未持久化。
- `crates/wsnet-session/src/engine.rs:355–357, 511–516, 862–869, 915–933`：预算释放、未确认淘汰、发送副作用和恢复计次。
- `crates/wsnet-node/src/hub.rs:700–703`、`carrier.rs:55`、`http.rs:253,418`：permit 在进入下游无界载体队列前释放。
- `crates/wsnet-forward/src/udp.rs:459–485,512–523,608–638`：截断未检测与首包唤醒缺失。
- `crates/wsnet-node/src/node.rs:901–929`、`forward.rs:72–109`、`bins/wsnet/src/main.rs:467–480`：空配置 manager 与动态 Hub 选择。

## 3. 开发顺序、依赖与提交粒度

每个编号是一组可独立验收的工作，不要求堆成一个大提交；接口迁移可以分多个提交，但阶段末必须闭环。建议复杂度是相对值，不是交付日期承诺。

| 编号 | 优先级 / 规模 | 工作包 | 前置依赖 |
| --- | --- | --- | --- |
| P00 | P0 / 小 | 校正状态与统一故障测试基础 | 无 |
| P01 | P0 / 中 | nonce 故障隔离持久化与日志锁生命周期 | P00 |
| P02 | P0 / 中 | TCP 发送原子性、未确认块保留与失败语义 | P00 |
| P03 | P0 / 中 | 现有 UDP 首包、截断、取消及短期 fail closed | P00 |
| P04 | P1 / 大 | 端到端字节预算、逐流预留、独立控制调度 | P02、P03 |
| P05 | P1 / 大 | 双向 Resume、逐块限次、期限与 Progress 存活性 | P02、P04 |
| P06 | P1 / 大 | 同会话载体重绑、WS 降级与 POST 响应兜底 | P05 |
| P07 | P1 / 大 | UDP 节点出口、relay、命名服务及 TTL/去重 | P03、P04 |
| P08 | P0 / 大 | T04 强一致共享 nonce 事务存储 | P01；后端部署模式需确认 |
| P09 | P1 / 中 | forward/CLI 实际等价、目录状态与计数收尾 | P04、P07；TCP 子项可提前 |
| P10 | P0 / 中 | 基础功能与安全门、建立最终验收矩阵 | P01、P02、P06、P07、P08、P09 |
| P11 | P1/P2 / 中 | nginx、TLS、fuzz、HOL 与统计实测 | P10 基础门；可提前准备隔离测试环境 |
| P12 | 发布 / 中 | 最终矩阵闭环、双平台二进制、实机回归与交付 | P10、P11 |

推荐串行主线：**P00 → P01 → P02 → P03 → P04 → P05 → P06 → P07 → P08 → P09 → P10 → P11 → P12**。

可并行的工作仅限独立测试设计、后端方案验证和只读审查。session/node/Hub 的共享接口迁移由一个实现负责人统筹；不要让多名实现者同时修改同一段流状态机。每个阶段由未实现该阶段的审查者复核。

## 4. 各工作包实施与验收

### P00：校正状态与测试基础

**范围**：`README.md`、`docs/NEXT-STEPS.md`、测试支持目录。

1. 把 T10 从“覆盖”改为“部分实现/待返修”；T09 区分“下行 Resume 接线”和“完整恢复”；T04 改为“同路径互斥”，不得称同 hub_id 全局单副本。
2. 清除过时交接判断：direct 主路径已有、`services list` 已枚举目录、只有 Unix 一处自有 unsafe flock 调用。
3. 提供可注入单调时钟、丢包/阻塞/载体关闭故障包装器、目标 accept 计数、预算快照与任务存活观测。
4. 先写会暴露缺陷的回归测试；不接受恒真断言、依赖固定 sleep 的“已恢复”、或只数 opener 调用的 UDP 测试。

**验收**：每个 P0 缺陷有可复现的失败断言；所有测试夹具具有独立目录、nonce/request_id 和确定的任务清理；状态表与代码证据一致。

### P01：认证存储故障隔离跨重启保持

**范围**：`crates/wsnet-auth-store/`、`crates/wsnet-hub/` 的认证与集成测试。

1. 建立持久状态：初始化记录、损坏/丢失隔离状态、恢复条件。隔离标记必须先达到持久性，再截尾、替换或修整日志。
2. 区分“显式首次初始化”和“已投入使用的存储突然缺失”；状态无法判定时拒绝认证，不能自动当空集合启动。日志和标记都丢失时也不得默认为首次初始化。
3. 跨重启保留隔离判定；单调时钟重置不能缩短等待。存储故障后至少 `2W + 裕量` 且确认时钟稳定，或经明确运维操作轮换受影响 key_id 后恢复。
4. 写入、sync、compaction、标记写失败/未知结果统一 fail closed；只有登记持久提交后才答 AuthOk。
5. 保留损坏证据；关日志后再释放路径锁，避免 lock 早于 log 被 drop。精简并校正锁实现说明。

**验收**：登记成功 → 损坏/截尾/丢文件 → 启动拒绝 → 立即再次重启仍拒绝；写失败与损坏标记失败均不得产生成功认证。真实子进程杀死/重启后锁可重新取得，原有效 nonce 不能复活。

### P02：TCP 发送与保留状态事务化

**范围**：`crates/wsnet-session/src/engine.rs`、`crates/wsnet-node/src/stream.rs`、Hub 数据面/relay 及 node inbound 的发送调用。

1. 在改变 `send_offset`、retention、Fin 状态前取得所需队列和保留区预算；按流串行提交，避免并发发送取得同一 offset。
2. 明确 `send_data` 契约：优先整批原子接受/拒绝；若接口返回部分成功，必须给出准确 accepted 字节数并让所有调用方消费同一契约，禁止“前缀已送但只返回 Err”。
3. 保留区满不能淘汰未确认块。正常满缓冲返回可等待状态并暂停上游读取；不可恢复或协议错误才 Reset，并向应用报错。
4. Fin/Reset 与发送排队按同一串行化规则协作；发送失败不留下已发送标志或不存在的 final_offset。
5. 认证 Progress 才能释放已确认副本；保持原分块边界。清理 stream 时归还全部资源。

**验收**：故意 QueueFull 时 offset/保留块/Fin 状态不变；多块中途失败没有隐式 partial send；并发 write/Fin 不重叠、不丢尾；ACK 前最老未确认块仍在，恢复后的字节序列严格一致。

### P03：现有 UDP 路径先止血

**范围**：`crates/wsnet-forward/src/udp.rs`、`crates/wsnet-node/src/udp.rs,forward.rs`、config/CLI 入口与对应测试。

1. 修首包：关联 open 成功后先 drain，或保存初始通知，使仅发送一个数据报也会出队。
2. 按有效 payload 上限加一字节读取/检测截断；兼顾 Windows 的消息过长错误。超过上限直接丢弃并计数，不能截成有效短包转发。
3. 关联关闭采用显式取消信号与任务所有权；DNS、remote open、send、reply 等待都监听关闭/截止。TCP control 关闭、forward remove、idle 回收立即清队列并回收 socket，不继续排空旧包。
4. direct route 和 tunnel route 都设置条数/字节/TTL 边界，失败不会留下长期黑洞映射；避免手动错误地双计数。
5. P07 完成前，在配置/`forward add` 阶段明确拒绝未支持的 UDP ServiceTarget 等组合，不绑定后才逐包失败；保留当前 node inbound 的 UDP 拒绝守卫。

**验收**：真 UDP socket 单包回显；60 KiB、上限+1、约62 KiB 数据报对照；DNS/发送/回复等待期间关闭 TCP control，任务与 socket 释放、旧包不再到达目标；洪泛时条数/字节预算不增长。IPv4/IPv6 都覆盖。

**实施进度**：首包、截断检测+计数、不支持组合的绑定前拒绝（配置 / CLI / 控制面三层）、`direct` route 与 tunnel route 的取消信号、route 队列有界化都已实现，回归见 `crates/wsnet-forward/src/udp.rs` 的三个新测试与 `wsnet-config` 的 `udp_bounds_and_opt_in_are_enforced`。
**尚缺专属回归**：取消路径目前只有实现没有测试（"DNS 挂起时关闭 TCP control，任务必须退出"、"慢发送洪泛下 route 队列不增长"、"IPv6 target"）。这些需要真实 socket 与一个可控的慢目标，留给本阶段补齐；在补上之前不要把这部分记为已验证。

### P04：真正的 T10 端到端背压

**范围**：session engine、node carrier/http/ws/hub/stream、Hub session/dataplane/relay、limits/config。

1. 预算凭证随记录贯穿 engine 队列、载体队列、正在发送的请求、重试、Hub fan-out/POST 保留；不得通过 `into_vec()` 或 clone 绕过计账。区分 socket 写完成后的传输预算与收到 Progress 后的保留副本预算。
2. 独立控制队列默认 64 KiB；数据和 UDP Datagram **不得借用控制预留**。调度优先 Progress/Resume/Reset/保活，UDP 使用自己的有界业务队列。
3. HTTP 设置独立控制请求路径，不等待正在阻塞/重试的数据 POST；控制饱和有合并/拒绝/失败策略，不无限扩容。
4. 8 MiB 是业务未消费/保留的会话级约束，不只是某一跳信封队列大小。Open 时预留逐流资源，容量不足缩小窗口或拒绝；内存、重排、重传、映射另受明确的进程上限。制定单一预算账本，避免未计账或重复归还。
5. 逐流队列有界且公平调度。普通 TCP 满缓冲是背压，不静默丢字节，不无差别杀正常慢流。
6. 保持同步 admission API 时引入可等待容量通知，让 AsyncWrite/驱动正确注册 waker；不得仅把 QueueFull 当永久失败。

**验收**：阻塞真实载体且继续 drain engine，全部层的驻留字节仍在限额；按256 KiB满窗时第33条流不能突破8 MiB总额；TCP+UDP饱和仍能发控制，受控可用载体上的发送目标≤100ms；慢流不饿死其他流；Close/Reset/drop/fan-out取消都归还预算。

**P02 已改、但本阶段必须补上回归的部分**：`wsnet-hub` 的 `HubExit::deliver` 与 `relay::Bridge::push` 原先写 `Ok(_) => pending.clear()`，把 `send_data` 的返回当成"全部发完"，因此一次短发送会**丢弃剩余字节**。P02 已把它们改成按返回的字节数 `drain`，并把 `QueueFull` 当作背压而不是失败；但**这两个调用点本身还没有专属的 Hub 级测试**（P02 的测试在引擎侧证明 `send_data` 确实会短返回）。本阶段需要构造一次真实的短发送（填满保留区或队列预算）并断言 `pending` 剩余字节分毫不差、既不掉字节也不重发。

**P04 进度（第一轮，已提交部分）**：

- 第 1 项**完成一半：节点侧完成，Hub 侧按另一本账簿计**。`Outbound` 携带 `OwnedSemaphorePermit`，节点侧贯穿载体队列（`carrier.rs`）、HTTP POST 组批与**重试期间**的保留（`http.rs`）、WS 写循环（`ws.rs`），写出去或决定丢弃时才归还。**`Outbound::into_vec()` 并没有被删除**——Hub 侧的 `SessionEntry::flush_locked`（`wsnet-hub/src/session.rs:342-359`）仍用它把信封交给 `broadcast` 下行扇出：`broadcast` 会给每个订阅者一份克隆，permit 无法在 N 份克隆之间共享，所以那条路径是"扇出即归还额度，改由 Hub 自己的账簿接管"。Hub 的接管不是无界的：`retain_post` 有独立的 `post_pending_bytes` 上限，超限会被记成显式溢出并让下一个载体请求失败整条会话，而不是静默丢记录。**代价是这条路径尚未与引擎的 8 MiB 账本合并**，属于本阶段剩余项。
- 第 2 项**部分完成**：`is_bulk` 把 `Datagram` 纳入业务数据，UDP 突发不能再吃控制预留；数据/控制两条预算与 64 KiB 预留已存在。**仍缺**真正的独立优先控制队列与优先级调度。
- 第 4 项**完成**（就"缩小窗口或拒绝"这一半而言）：会话级 flow-window 账本见 `SessionConfig::flow_ledger_bytes()` / `SessionHandle::grant_flow_window`。默认配置下 8 MiB 账本给出 31 个整窗加 1 个 196608 字节的缩窗，第 33 条流被 `SessionWindowExhausted` 拒绝；接收侧只缩小不拒绝；额度随 `StreamEntry` 生命周期归还。四条回归（`the_session_window_bounds_the_sum_of_flow_windows`、`closing_a_stream_returns_its_window_to_the_session`、`an_inbound_open_is_clamped_to_what_the_ledger_has_left`、`a_session_smaller_than_one_flow_window_still_opens_one_stream`）都在把账本换成无界信号量后**失败**，已实测。
- 一个实现过程中被迫做出的设计决定：**字节预算拆成两个旋钮**。`session_window_bytes` 定会话账本（§7.5 的 8 MiB 语义），新增可选 `queue_window_bytes` 单独收窄载体队列。合成一个数的后果是"把某一跳的队列调小"会变成"这个会话开不出任何流"——`wsnet-node` 的 `shrink_window` 测试与 `the_data_lane_refuses_at_its_budget` 都撞到了这一点。`MIN_FLOW_WINDOW_BYTES` 既是"缩小到此为止"的下限，也被会话自身账本封顶，且**只判决被账本缩小过的窗口**：一个故意配小 `flow_window` 的部署（或按 KiB 填窗的测试）拿到的是它要的窗口，不是拒绝。
- 第 5、6 项与第 3 项（HTTP 独立控制请求路径、逐流公平调度、可等待容量通知/waker）**未开始**。

**P04 进度（第二轮，未提交时的工作内容）**：

- 第 6 项**完成**（就"不得仅把 `QueueFull` 当永久失败"这一半而言）：`wsnet-node/src/stream.rs` 的 `poll_write` 与 `flush_writes` 原先把 `QueueFull` 送进 `Err(error) => broken_pipe(...)`——载体一慢，本地连接就被当成断链杀掉。现在它与 `CreditExceeded` 同属"稍后再来"：字节进 `write_buf`、`poll_write` 返回已接受；随后真的会被唤醒。唤醒机制在 `wsnet-session` 的 `QueueCapacity`：它保存被拒发送者的 waker，信封的 `BudgetPermit` 被 drop（即那些字节离开队列）时唤醒全部并清空列表。
  - **一个实现陷阱值得记下来**：最初用 `tokio::sync::Notify` 实现，`poll_ready` 每次 `Box::pin(notify.notified())` 轮询一次就丢弃——而 `Notified` 的等待者是在 drop 时注销的，于是"注册"和"注销"发生在同一次调用里，唤醒永远到不了。改成显式的 waker 列表（`will_wake` 去重、release 时 `mem::take` 后在锁外唤醒）才对。
  - 顺序契约：release 不被记忆，所以**先注册再重读预算**（`flush_writes` 里用 `registered` 标志让连续两次拒绝退化为等待而不是自旋）。
  - 回归 `a_full_carrier_lane_is_backpressure_rather_than_a_broken_pipe`：两条流、一个只能装下一条记录的载体队列，第二条流必然撞 `QueueFull`；测试用**手工 `Waker`+`Context` 轮询**而不是 `timeout(flush())`，因为后者的任务会被无关原因重新轮询，从而让"缺少 waker"变得不可见。两半都实测过：改回 `broken_pipe` 时 `write_all` 报断链；去掉注册时"必须被队列释放唤醒"的断言失败（第一版 `timeout` 写法在去掉注册后**照样通过**，这也是把它换掉的原因）。
- 第 3 项、第 5 项、独立优先控制队列仍然**未开始**。

**P04 进度（第三轮，未提交时的工作内容）**：

- 第 2 项的**优先级调度完成**，第 3 项仍未开始。出站不再是一条 FIFO：`wsnet-session` 现在有两条真实通道，由 `outbound_lanes()` 一起给出，`OutboundSender::send` 按 `Outbound::is_bulk()` 自动分道（生产者无法把业务数据塞进控制队列），`OutboundQueue` 是消费者唯一的视图，`recv`/`try_recv` 一律控制优先（`async recv` 用 `biased` 的 `select!`）。节点驱动、HTTP/WS 载体、Hub 的 `SessionEntry::flush_locked` 都改用它。
- 回归 `control_is_served_ahead_of_queued_bulk_data`：先排两条 `Data`，再排一条 `Ping`，断言消费者取到的第一条仍是控制帧，且两条数据一条不少。把 `try_recv` 改成数据优先即失败（已实测）。
- **一条差点造成数据截断的教训**：第一版把 `Fin` 留在控制车道，于是同一个流的 `Fin` 会越过它自己的 `Data`，接收侧按 §7.2 丢弃 `Fin` 之后的数据，六个端到端测试（`multihop` ×2、`reverse_access` ×3、relay 的 half-close）出现截断。修正后的判据不是"重不重要"而是两句话：**业务车道装"流内有序"的消息（`Data`/`Fin`/`Datagram`），控制车道装"越早越好"的消息（`Progress`/`Reset`/`Resume`/保活/握手）**。`is_bulk` 的文档注释里写着这条理由，以及当初失败的那六个测试名。
- 第 3 项（HTTP 独立控制请求路径）**仍然是缺口**：POST 载体还是一条循环，重试中的数据请求会挡住控制请求；第 5 项（逐流公平调度）与 ≤100 ms 时限断言也未开始。
  - 动手前先查过可行性，结论是"可以做"，留给下一轮：Hub 的 `post_carrier`（`crates/wsnet-hub/src/server.rs:77`）**不为整条请求持有任何会话级锁**——它验一次 bind proof（一次性 nonce 登记，自带锁）、订阅下行、喂记录、取走保留批次与下行批次就返回；`take_retained_post` 在会话的 pump 互斥量后面，一次只会交给一个调用者。所以同一会话两条并发 POST 是安全的，控制请求可以走一条独立循环。需要的改动是把 `OutboundQueue` 拆成可按道取用的两半（目前只有 `recv`/`try_recv` 的统一视图），再给 POST 载体加第二条循环。

**P04 进度（第四轮，未提交时的工作内容）**：

- 第 3 项**完成**。`OutboundQueue::split()` 给出两条 `OutboundLane`；`spawn_post_carrier` 按车道起两条循环（`run_post_lane`），请求-响应过程抽成 `post_batch`（body 借用在整次调用期间，重试也仍然占着 7.5 的额度），控制那条同时负责 SSE 不可用时的有界空轮询——因为它是唯一不会被数据挡住的那条。
- 同轮还收紧了一处车道归属：`OpenResult`/`Ready` 也归业务车道。理由是响应方在首块 `Data` 之前入队它们，一旦被加速，数据就会越过"创建这条流的回答"——和上一轮 `Fin` 的错是同一类。
- 回归 `a_stalled_data_post_does_not_block_a_new_stream`（`crates/wsnet-node/tests/post_lanes.rs`）：在真 Hub 前面放一个自己写的 HTTP 代理，**逐请求成帧**（回 `Connection: close`，逼客户端每条请求新开连接，否则 keep-alive 会让后续请求绕过只检查首个请求的代理），把 body ≥ 4 KiB 的请求**挂住不答**。测试先写 16 KiB 让数据 POST 卡住，并且**先断言代理真的挂到了**——不然测试自己就没有意义；然后断言第二条 SOCKS 连接的 `Open`/`OpenResult` 照常完成（节点只有在 Hub 接受这条流之后才回 SOCKS 成功，所以连接成功本身就是断言）。最后反向断言那一小段载荷**仍然过不去**：业务车道本来就还在卡着，这正是分道的目的而不是缺陷。
- 判定性：把 `is_bulk` 改成恒为真（两道并一道）后该测试失败（15.1 s 超时），恢复后 1.11 s 通过。这一轮也是先踩了坑才写对的——第一版测试用的是"首个请求之后原样双向拷贝"的代理，keep-alive 让后续请求根本不经过检查，于是**两种实现都能通过**；第二版加了 `Connection: close` 注入，注入代码又把 head 拼成了 `\r\rconnection: close\r\n\n\r`，节点直接起不来。
- 第 5 项（逐流有界与公平调度）与验收里的"≤100 ms 时限断言"**仍未开始**。

**P04 进度（第六轮）：第 5 项的公平调度那一半——业务车道改成按流轮转**

- **为什么一条 FIFO 不算公平**：它是按**信封**公平，而不是按**流**。一条交上来 200 KiB 突发的流会被连续服务两百次，另一条只排了一条小记录的流要等它全部服务完才轮到一次；于是繁忙会话上每个短传输都排在"当时恰好很大的那个传输"后面。这属于第 5 项"不无差别杀正常慢流"的反面：没有杀，但也没让短流活。现在业务车道把每条流放进自己的 FIFO，轮转着每条出一个。
- **三个细节才是规则本身**，不是实现噪声：
  - **每次取都先把通道排空**（`refill`）。还在 `mpsc` 里的记录对轮转是**不可见**的，于是"信封还没被吸收"的那条流要等现有轮转清空——正是轮转要防的饥饿。所以这不是优化而是规则的一部分。
  - **还有货的流把位置放到**后面，而不是被移出轮转。取出一个就移出，等于让大传输丢掉剩下的轮次。
  - **没有流号的业务记录是一个自己的轮转项，不是优先级更高的旁路**。`Fin`/`OpenResult`/`Ready` 是业务车道的记录（§7.5 把它们放这里是因为它们**与流的字节流有序**），但它们的入口没有流号可传。曾经把这一类做成"先服务、按到达序"，结果正是**同一流的 `Fin` 越过它自己的 `Data`**：`[146, 90, 147]`——第二条 `Data`（147）被 `Fin`（90）插到后面，接收侧按 §7.2 会丢弃 `Fin` 之后的数据，**尾巴静默丢失而流被报告为干净结束**。修法是给这一类记录一个属于它自己的轮转项（保持内部到达序、每次一轮），并让引擎在能拿到流号的入口上**把流号打上去**（`send_tagged_control`/`send_tagged_data`，用于 `Fin`、`OpenResult`、`Ready` 和重传）。
- **判定性（三条，都实测并还原）**：
  1. 把"还有货就放回队尾"改成 `push_front` → `the_payload_lane_gives_each_stream_a_turn` 失败并打印 `left: [97, 97, 97, 97, 97, 98]`，即**恰好退化成 FIFO**（期望 `[97, 98, 97, 97, 97, 97]`）。这一条同时证明"轮转"不是形状钉：断言看到的顺序正是两种实现的差别。
  2. 把 `Fin` 的流号抹掉（引擎把这类记录放进无流号队列）→ `a_fin_cannot_overtake_its_own_streams_data` 失败并打印 `[146, 90, 147]`，即上面那个静默丢尾的机制。
  3. `recv` 的边界：轮转把记录缓存在通道之外，于是"通道关闭"不再等于"没东西可读"。`recv_drains_the_rotation_before_reporting_the_end` 钉住丢弃生产者之后仍要把已接受的记录交付完（否则丢的正是某条流的最后几块）。
- **仍未做到**：本项验收里的 **≤100 ms 时限断言**。公平是顺序性质，延迟上限是时间性质，需要一条在数据车道饱和时断言控制记录在 100 ms 内出队的测试；这属于第 3 项（HTTP 独立控制请求路径）与之共享的判据。

**P04 进度（第五轮，未提交时的工作内容）**：

- 第 5 项的**有界性那一半完成**，公平*调度*那一半仍未开始。新增回归 `one_slow_stream_cannot_starve_the_others`：一条拿不到 `Progress` 的慢流最多填满自己那 256 KiB 窗口（第 17 个 16 KiB 块被 `CreditExceeded` 拒绝），随后的第二条流仍然被接纳，会话账本只被两条窗口占用。
  - **这条断言第一版是假的**：它把 `CreditExceeded` 与 `QueueFull` 都当作"到界"来接受，而默认配置下保留区同样是 256 KiB，于是把 `send_limit` 改成 `u64::MAX`（等于删掉窗口上限）之后它**照样通过**——真正挡住的是保留区。改成只认 credit 那一种拒绝后才具备判定性（实测失败并报出 `retransmit queue` 的拒绝）。这也说明"两种界都取最小值"的代码里，只接受任意一种拒绝的测试很容易变成形状钉。
- **仍未做到**：公平调度。业务车道是一条 FIFO，第二条流的记录仍排在第一条流的整个窗口后面；这段 head-of-line 阻塞被会话窗口（8 MiB）封顶而不是无界。要真正"公平调度"需要逐流轮转出队，属于本阶段最后一项；验收里的"≤100 ms 时限断言"也仍未开始。
- **诚实性说明**：`wsnet-hub` 里新增的 `a_short_send_keeps_exactly_the_unqueued_bytes` **不能**证明短发送修复。默认 `flow_window == RETRANSMIT_BUFFER_BYTES == 256 KiB` 时，peer 的 credit 必然先于本端保留区触底，因此它走的是 `CreditExceeded` 分支，在带缺陷的 `Ok(_) => pending.clear()` 版本上**照样通过**（已实测）。它现在只作为"两个 Hub 调用点仍走 `push_pending`"的形状钉，判定性回归在 `wsnet-session` 的 `a_short_send_keeps_exactly_the_unqueued_bytes`（`wide_window_pair`，更宽的 flow window）。

### P05：补全双向 Resume 与 Progress

**范围**：session engine、node/Hub 驱动与计时任务、stream、故障注入测试。

**P05 进度（第一轮，未提交时的工作内容）**：

- 第 1 项**完成**（双向 Resume）。缺口是两半：节点收到 `SessionEvent::Resume` 时落进 `on_event` 的 `_ => {}`，于是**上行**丢掉的记录永远没人补发；Hub 侧也从不在自己接收端出现缺口时主动请求（它没有常驻循环，只有被载体请求驱动）。现在：
  - `Driver::on_resume`（`wsnet-node/src/hub.rs`）镜像 Hub 的同名函数：未知流忽略而不是回 `Reset`，否则 `retransmit_from` 重发；节点不需要像 Hub 那样显式 flush，它的常驻 select 循环会自然把信封带走。
  - `SessionEntry::resume_stalled_streams`（`wsnet-hub/src/session.rs`）：250 ms 节流，遍历 `stalled_streams(500 ms)`，用 `progress_fields` 的 `received_offset` 发 `Resume`，随后 `flush_outbound`。
- **一个被实测纠正的设计假设**：Hub 侧的检查最初挂在 `on_session_event` 的数据事件上，理由是"后到的记录会揭示缺口"。实测不成立——接收侧对乱序记录是**静默缓冲、不产生事件**的：丢掉流首 16 KiB 后，Hub 的引擎收下四条乱序记录并且 `events=0`，事件驱动永远不会在需要时触发。现在挂在载体请求路径上（`Hub::feed_records` 末尾），POST 与 WS 两条载体都经过它。
- 回归 `crates/wsnet-node/tests/recovery.rs`：真 Hub 前放一个"吞掉第一个数据 POST 并回 200"的代理（`tests/support/proxy.rs` 的 `scripted_proxy`，按 `Content-Length` 决策），写三块 16 KiB，断言全部按序回到客户端。**判定性**：去掉节点的应答（`SessionEvent::Resume(_) => {}`）或去掉 Hub 的请求（注释掉 `entry.resume_stalled_streams()`），测试都在 21.5 s 超时失败；恢复后 1.5 s 通过。
- 第 2–7 项**部分完成**（见下一轮记录）：第 2 项（每块 3 次 + 每区间 10 秒的恢复额度）与第 7 项（那条被退避短路的失效测试）已做；第 3 项（`max(500ms, 2×平滑RTT)` 与 RTT 估计器）、第 4 项（尾块全丢/Fin 先到/Progress 丢失）、第 5 项（32 KiB/50 ms 合并与 500 ms 刷新）与第 6 项（迟到请求不复活状态）未开始。

**P05 进度（第三轮，未提交时的工作内容）**：

- 第 4 项的**尾块全丢那一半完成**（其余情形未开始）。缺口是这样的：接收侧只在**有记录落在洞后面**时才知道有洞；如果丢的是流的**最后一块**，后面什么都不会来——重排缓冲区看不出任何异常，`gap_since` 永远是 None，于是 §7.3 的恢复既不请求、也不超时、也不失败，读者就卡在 `delivered >= fin_at` 上**永远等下去**。
  - 修法是让**对端的 `Fin` 成为那个揭示者**：`StreamEntry::missing_bytes()` = 有重排缺口 **或** `Fin` 指明的最终偏移还没收到；`Fin` 分派与数据分派都按它维护 `gap_since`。两个驱动早就在用 `stalled_streams`，所以这一改就让恢复请求与失败期限都覆盖到尾块。
- **Hub 侧补上了常驻监督任务**（`Hub::supervise_recovery`，`serve` 里启动）：Hub 的会话只被载体请求驱动，所以"对端不再发东西"时既不会请求恢复、也不会执行 §7.3 的失败期限（节点侧有自己的计时器，Hub 没有）。现在每 250 ms 扫一遍会话，既发 `Resume` 也执行 `fail_unrecoverable_streams`（10 秒缺口 → `Reset(Timeout)`，本地读者拿到明确失败）。
  - **一个被测试当场抓住的错误**：监督任务最初持有 `Arc<Hub>`，于是 Hub 永远不会被 drop——连带 durable nonce store 的文件锁也不会释放，`a_durable_nonce_store_rejects_an_auth_replayed_across_a_restart` 与 `a_second_hub_cannot_share_a_nonce_log` 立刻失败。改成 `Weak<Hub>` 后正常。
- 回归：
  - 引擎级 `a_lost_tail_block_is_reported_for_recovery_rather_than_waited_on`：连续前缀 + 一个指明更远偏移的 `Fin` → 缺口窗口前不报、窗口后必须报。去掉 `Fin` 那一段标记即失败（`left: []`），已实测。
  - 端到端 `a_lost_tail_block_is_recovered_after_the_fin_names_it`（`crates/wsnet-node/tests/recovery.rs`）：丢掉**尾块**那个 POST、让 `Fin` 单独到达，写满 48 KiB 后半关闭客户端，断言全部按序回到客户端。同一个 `scenario` 助手也跑中段丢包那条，两条都过；去掉引擎里 `Fin` 的标记后端到端那条实测失败。
  - **一个差点让测试变得不公平的细节**：如果不让载体先稳定下来再半关闭，`Fin` 会和尾块**挤进同一个 POST**，于是一次丢包同时丢掉两者——两端都不知道少了东西，这是**不可检测**的丢失，和 §7.3 要处理的场景不是一回事。测试里加了 300 ms 沉降并写明理由。

**P05 进度（第四轮，未提交时的工作内容）**：

- 第 3 项**完成**（`max(500ms, 2×平滑RTT)` 与 RTT 估计器）。
  - 测量来源不是新增的流量，而是协议里已有的 `Ping`/`Pong`：它本来就是控制消息（§7.5 保证饱和的业务车道挡不住它），两端本来就应答，往返时间正是公式要的量。`SessionHandle::send_ping` 在**发送前**记录时刻（这样排队延迟也算进这次会话的真实往返），`Pong` 分派时取走并折进 1/8 增益的 EWMA；**未经请求的 `Pong` 不采样**，否则会被当成一次 0 RTT。
  - `SessionHandle::retransmit_timeout()` = `max(500ms, 2×srtt)`，上限 2 秒；没有样本时就是 500 ms 的下限（诚实的缺省，而不是猜一个）。它现在是退避的**种子**：`Retransmit.backoff` 变成 `Option`，`None` 表示"这个区间还没重发过"，首次重发等 `seed`，之后翻倍；`progress` 释放块时把区间与种子一起清掉，于是新一次丢失从新的测量开始。
  - **顺带补上一个死配置**：`KEEPALIVE_INTERVAL_SECS` 此前没有任何生产调用方（只有测试调用 `send_ping`），所以估计器永远拿不到样本。现在节点驱动的 select 里多了一路保活定时器（首 tick 立即触发，已跳过），既做 §7.5 的保活，也做 RTT 探针；Hub 侧本来就用 `send_pong` 应答。
  - 回归 `the_recovery_timeout_follows_the_measured_round_trip`：没样本 → 500 ms；未经请求的 `Pong` 不改变它；延迟 300 ms 的一次真实往返把它抬到下限之上；再断言估计在两次样本之间稳定。**判定性**：去掉 `Pong` 分派里的采样后失败（`got 500ms`），已实测。
- 第 4 项的其余情形（Fin 先到、Progress 丢失）与第 5、6 项仍未开始。

**P05 进度（第五轮，未提交时的工作内容）**：

- 第 5 项的**合并那一半完成**。此前 `consume()` 每读一次就发一个 `Progress`：本地读者每读一次 socket 就写一条记录，而它携带的 credit 是**累计值**，所以合并不丢任何信息。现在 `consume` 只在两种条件下发：累计未发 credit ≥ `PROGRESS_COALESCE_BYTES`（32 KiB），或自第一笔未发授权起 ≥ `PROGRESS_COALESCE_MS`（50 ms）。
- 另一半是**周期性冲刷** `SessionHandle::flush_progress()`：读者读一点点就停下（流被卡住时正是这个状态——它在等而不是在读），合并中的 credit 就没人发。两个驱动现在都在自己的 tick 上调用它（节点 500 ms 的 stall check、Hub 250 ms 的监督），这也正好是 §7.5 说的"恢复期 500 ms 累计刷新"。
- **合并带来的行为变化必须记下来**：三条既有测试立刻失败，因为它们都假设"小额度 `consume` 立刻产生记录"。它们测的意图（credit 由 consumed 而非 received 授予）没变，变的是记录什么时候发出去；三条都改成断言**计数器已更新 + tick 后记录才出**。其中 `shutdown_waits_for_bytes_buffered_by_a_full_window` 尤其说明问题：它没有驱动在跑，所以 credit 永远发不出去、半关闭一直等到超时——这不是缺陷，而是"合并必须有 tick 配套"的实证。
- 回归 `progress_is_coalesced_and_the_tick_flushes_it`：4 KiB 的一次读不发记录；50 ms 后 tick 发出**一条**控制车道的记录，携带的是 consumed 偏移；第二次 tick 无事可做；一次性 32 KiB 的授权立刻发出。**判定性**：把 `send_now` 改成恒真（即"每次读都发"）后失败，已实测。

**P05 进度（第六轮，未提交时的工作内容）**：

- 第 6 项**完成**（新 packet_no + 原 stream/offset/payload 早已实现；本轮补上后两条的断言）。回归 `a_resume_for_an_ended_stream_neither_revives_it_nor_leaks_its_window`：
  - 迟到的 `Resume` **不能复活**已经结束的流：`retransmit_from` 对未知流返回 `UnknownStream`，而且这个拒绝不会顺手装上任何东西（`stream_count()` 仍为 0、队列里没有记录）。两个驱动的 `on_resume` 正是靠这条守卫，Hub 侧已有端到端测试（`a_resume_for_an_unknown_stream_is_ignored_rather_than_reset`），节点侧此前只有约定、没有断言。
  - 结束一条流要**真的释放**：`Reset` 之后 `offsets()` 为 None、`stream_count()` 为 0，且整个 flow window 回到会话账本（`flow_window_available()` 回到 `flow_ledger_bytes()`）。
  - 这两条是**形状钉而不是缺陷回归**：行为本来就是这样，本轮加的是"原来只有约定"的地方的断言。判定性验证用了一个精确的假修复——删掉条目但 `mem::forget` 掉它的 permit——窗口那条断言立刻失败（`8060928 != 8323072`），已实测。

**P05 收尾（第六轮续）**：

- 第 4 项的最后一个情形"**Progress 丢失**"分析清楚了，**它不是缺口**：`received_offset`/`consumed_offset` 是**累计值**，丢掉的记录会被下一条覆盖，发送侧的保留副本只是晚一个往返释放、不是永远不放。新增回归 `a_skipped_progress_still_releases_everything_it_covered`（三块 12 KiB，只喂一条 `received_offset=12288` 的记录，断言三块全部释放）。
  - **这条测试的第一版说明是错的，值得记下来**：我把它写成"证明 `max` 的单调性"，然后按惯例做判定性验证——把 `entry.peer_received = max(...)` 改成直接赋值——测试**照样通过**：只有一条记录时 `max` 与赋值结果相同。真正需要 `max` 的是"过期记录晚于新记录到达"，而控制车道是 FIFO，今天不会发生。所以文档改成只声明它确实验证的东西（累计覆盖会释放被跳过的偏移），并写明"这条不测 `max`、也没有东西可测"。
- 至此 **P05 的 1、2、3、5、6 项与第 4 项的两个情形（尾块全丢/无后续数据、Progress 丢失）都已完成**；第 4 项里"Fin 先到"与本轮修的尾块情形是同一件事（`Fin` 指明收不到的偏移），故一并覆盖。

**P05 进度（第二轮，未提交时的工作内容）**：

- 第 2 项**完成**。`Retransmit` 的 `rounds`（每流终身累计）换成了 `window_started`（一次恢复区间），额度改为**每块 `attempts < RETRANSMIT_MAX_ATTEMPTS`**（不再只自增不判定）加**每个区间 `RECOVERY_WINDOW_SECS = 10`**；`release_acknowledged` 现在返回"是否真的释放了块"，并在释放时关闭区间、复位退避与 `next_at`，这就是"正常进展后新块不继承耗尽额度"。
  - 回归 `progress_opens_a_fresh_recovery_interval_for_a_later_loss`：第一个区间把一块的 3 次额度用完（期间把首次重发喂给对端，让它真的持有那些字节），对端 `Progress` 释放后断言保留缓冲区为空，再发一块并在新区间里成功重发。**判定性**：临时加回一个每流终身计数器后该测试失败（`left: 0, right: 1`），已实测。
- 第 7 项**完成**。`progress_releases_the_retained_blocks` 原先的断言是"再发一次 `retransmit_from` 看是否返回 0"，而那次调用会被上一步刚建立的退避短路——即使什么都没释放也返回 0，属于无效断言。现在直接读引擎的保留缓冲区（`entry.retransmit.blocks.len()` 与 `.bytes`），断言 `(0, 0)`，与退避无关。

1. Hub 和 Node 都处理 Resume；两端驱动都能发起恢复，而不是仅 Hub 回答 node 下行请求。
2. 恢复次数按 **同一块成功重发次数** 限3次，不是整条流终身只能恢复3次。独立恢复区间有单调起点和10秒总窗口，正常进展后新块不继承耗尽额度。
3. timeout 从 `max(500ms, 2×smoothed_RTT)` 开始，指数退避上限2秒；加入 RTT 观测或在实现前明确其可验证的测量来源。
4. 不只检测“后块到了造成的 gap”：处理尾块全丢、无后续数据、Fin先到和 Progress丢失；不能永远等待。
5. 实施32 KiB/50ms合并 Progress，以及恢复期500ms累计刷新；received仅释放发送副本，consumed才允许补消费credit。
6. 重发新 packet_no、原 stream/offset/payload。未知已结束流的迟到请求不复活状态；无法恢复显式失败并释放。
7. 改掉“立即重传返回0即证明释放”的测试：直接检查收到Progress后的retained块/bytes，排除backoff干扰。

**验收**：双向分别及同时丢包都恢复；单块3次边界、10秒边界、长流多次独立恢复、尾丢、丢Progress均有确定断言；整个过程中目标 accept 计数不增加，最终字节只交付一次。

### P06：同会话换载体与降级

**进度（三轮合计，见文末"P06 进度"三块；第 1、2、4 项的运行时部分已完成，第 3 项只做了检测与恢复）**：**载体的死亡与"有载体但没进度"现在都可观测，且会话能在同一 session/epoch 上换载体恢复**。此前 `merge_carriers` 把每个载体的入站合并成一条通道，于是"某个载体死了"与"对端没话说"在节点侧完全同形：上行载体丢掉之后，节点还会往一个没人读的 sender 里重试，既不换状态也不留日志。
- 每个载体的转发任务在入站结束后向一条独立的存活通道发 `CarrierGone { kind, generation }`；驱动的 `select!` 有一路 `Wake::CarrierGone`，收到就按**代**更新 `CarrierHealth`，无上行时置 `Degraded` 并 `warn!`。
- 回归 `a_carrier_ending_is_reported_without_ending_the_session`（`wsnet-node/src/hub.rs` 的测试模块）：两条载体，丢掉 SSE 那条 → 必须收到 `CarrierGone{Sse}`；此时 POST 那条仍能投递记录（会话没结束）；丢掉 POST → 收到第二条通知且 `carrier_gone` 是"新闻"。**判定性**：去掉代判断后该测试失败在 `"a death reported twice is only news once"`，已实测。
- **仍未做（第 3 项的后半）**：WS 黑洞**检测**与**换到 POST+SSE** 已落地（第三轮），但"黑洞期间显式停掉 WS 侧无必要背景探测"没有做——节点的健康探针循环仍按自己的间隔对新 WS 发起升级探测。这属于把黑洞状态回传给 supervisor 的连接，不是本轮改动的范围，如实记在这里。


**范围**：node hub/endpoint/carrier/http/ws/node supervisor、Hub server/session 所有者生命周期。

1. 引入载体存活通知、代际与重绑状态机：`Ready → Degraded → 恢复成功/Closed`。单个载体死亡要可观测，旧代关闭回调不能杀新代。
2. session/epoch/keys/packet_no/stream/operation table 不变，使用新的 BindProof 重绑；禁止为了恢复再次 Auth、Open 或拨目标 socket。
3. WS黑洞自动停止无必要背景请求，真实业务经POST+SSE继续；SSE也不可用时POST响应仍传下行，不是只发空探测。
4. 恢复期最多两个载体重叠，处理uplink重选、正在发送的记录、Progress刷新与10秒期限。把 `data_fallback`、`resume_grace_secs` 真正接入运行时。
5. 区分载体故障与进程/Hub状态丢失；后者终止旧流，多Hub只接受新连接，不自动补做结果未知操作。

**验收**：WS断开/黑洞 → POST+SSE → 禁SSE → POST响应，均有真实字节流；session_id/epoch不变，目标accept=1；旧carrier回调不影响新carrier；进程重启/Hub丢失/恢复超窗时旧流明确失败。T05跨载体重试只拨一次，跨Hub unknown不重执行。

### P07：UDP完整服务链路

**进度（先处理了审查记下的三条"文档承诺了、代码没做"的事实，不构成 P07 完成）**：

- **`datagram_id` 有界重复抑制**：接收侧在 `SessionStream::queue_datagram` 里实现（`DATAGRAM_DEDUP_WINDOW = MAX_QUEUED_DATAGRAMS_PER_ASSOCIATION × 4` 的 FIFO 窗口；超出窗口的旧 id 重新接纳，因为 §7.4 要的是"有界"抑制而不是永久记忆）。同时 `remaining_ttl_ms == 0` 的数据报在入队前丢弃，不再迟到交付。两种丢弃分别计数（`duplicate_datagrams_dropped` / `expired_datagrams_dropped`）。回归 `a_duplicate_or_expired_datagram_is_not_delivered_twice`：同一 id 三次只交付一次、不同 id 照常、过期的那条不排队、窗口滑出后旧 id 重新被接纳。**判定性**：去掉两条规则后失败（`left: 7, right: 8`），已实测。
- **默认 TTL 对齐文档**：删掉 `DATAGRAM_DEFAULT_TTL_MS = 30_000`，UDP Local Forward 授予的初始 `remaining_ttl_ms` 改为 `UDP_QUEUE_TTL_DEFAULT_MS = 1000`（§7.4 的发送队列 TTL，可配 100–5000）。
- **按跳扣减 TTL 的澄清**：会排队的那一跳（节点侧 SOCKS UDP 的 association 队列）本来就在发送时用 `remaining_ttl(now)` 扣掉自己的等待；UDP Local Forward 的 listener 在 `pop_ready` 里丢弃并计数自己队列中超时的数据报，所以不会迟到转发。**仍做不到精确传递**：forward 的 listener→pump 之间传的是裸 `Vec<u8>`（没有入队时刻），pump 只能授予一个新预算；Hub 中继那一跳只在一次同步事件分发内存在。要真正端到端递减，需要把入队时刻随载荷一起传下去。
- **P07 的其余部分仍未做**：UDP 命名服务的真正实现（现在是在绑定前拒绝）、**节点侧**的逐跳 UDP 中继（Hub bridge 的那一段本轮已实现）、`datagram_id` 在 Hub 侧的同样抑制。

**P06 进度（第三轮）：WS 黑洞——"有载体、没进度"也要算降级**

- **§5.3 的第二种故障形状是"不是死掉，而是不说话"**：被中间盒挡住的 socket 会**保持打开**且永不回应。它比断线更糟，因为**没有任何东西可观察**——`CarrierGone` 不会触发，会话一直 `Ready`，每个操作各自花掉自己的期限才发现。所以规则必须挂在**进度**上，而不是挂在通道关闭上。
- **怎么定义"没进度"**：`Ping` 发出去时记下时刻（`ping_since`），**任何**通过认证的记录回来就清掉它。后者是刻意的：只在 `Pong` 上清会把一条正在搬运业务流的会话判死。第一个 `Ping` 之后**不再重置**时钟——重置正是让黑洞永久隐藏的做法。
- **判据用的是设计常量**：`BLACK_HOLE_AFTER = NO_CONTROL_PROGRESS_DEGRADED_MS`（2 秒），而不是 keepalive 间隔（20 秒）。两者回答不同的问题：多久探一次，与多久算没响应。因此嗅探延迟上界是**一个 keepalive 间隔**（最多 20 秒），这一点写进注释而不是藏起来——把时钟改短等于让保活流量与"运维希望多快发现"成正比。
- **降级走同一条路**：`CarrierHealth::black_hole()` 只把 uplink 置空并开始 grace，载体**仍然挂着**（它们也许正是能用的那批），然后走与载体死亡完全相同的恢复路径（fallback 优先、按间隔重试）。一次黑洞只报一次，否则 500 ms 的 tick 会每拍启动一次恢复。
- **判定性（两条，都实测并还原）**：
  1. 循环里的 `self.health.black_hole()` 短路成恒假 → `a_black_holed_carrier_set_is_declared_degraded` 失败在 `"the black hole was never noticed; fallback calls 0, primary calls 0"`。这一条同时也是"测试必须观察**恢复**而不是状态位"的证据：第一版断言 `handle.state() == Ready`，在同样的短路下**依然通过**（因为会话本来就已 `Ready`），换成观察 fallback 调用次数后才失败。
  2. 状态机侧 `a_black_hole_degrades_the_session_once` 钉两件循环测试分不开的事实：走的是同一条 grace（不是另一条），以及同一黑洞只算一次消息。
- **P06 至此没有余项**。三轮合计：载体存活可观测（第一轮）、同会话重绑/代记账/grace/`data_fallback`（第二轮）、黑洞判定（第三轮）。

**P06 进度（第二轮）：同会话换载体——`resume_grace_secs` 与 `data_fallback` 从死配置变成活配置**

- **两块死配置，两个都补了**。`[transport] resume_grace_secs` 被解析、被校验（`1..=CARRIER_GRACE_SECS`），然后**没有任何调用方**；`data_fallback` 同理。于是 §5.3 的"grace 到期则停止接收该会话新流、所有 pending 明确失败"在代码里**一个字都没有**，而 §6.3 的"WS 故障可同会话恢复"也只是一句话：节点丢掉上行后仍然名义上 `Ready`，每个操作各自等到自己的期限才失败。
- **载体设施必须活过载体**。原来的 `merge_carriers` 把 fan-in 的 sender 放在函数里，随第一个载体一起生、一起灭：**任何**载体一死，合并通道就关闭，`Wake::Inbound(None)` 直接把会话结束掉。现在 sender 由 `CarrierSource` 持有（挂在 `Driver` 上），所以"载体全没了"不再等于"通道关了"，而只能由 `CarrierGone` 逐条报告——这正是 grace 能被尊重的前提。**这个改动本身要诚实标注**：`Wake::Inbound(None)` 与 `Wake::CarrierGone(None)` 现在**不可达**（注释写明了原因，保留是因为删掉后一旦有人再把 sender 移走就会变成自旋）。
- **按"代"记账，而不是按计数**。`CarrierHealth` 里是 `BTreeMap<代, 是否能上行>` 而不是 `usize live`：§5.3 的恢复是**替换**一个载体，死掉那个的任务会在替换装好之后才结束，于是同一代会被报告第二次——计数会因此减两次，会话看起来又少了它其实还握着的载体。旧代的死亡既不能清掉新上行，也不能重启 grace。
- **§5.3 三条规则都落地了**：
  - **无上行不收新流**：`begin_open_or_refuse` 立刻回 `CarrierClosed`，而不是排队等 Open 期限 + Query + Query grace 才说同一句话；同时不注册流、不往会话放 `Open` 记录。
  - **grace 到期**：`StallCheck` 里检查（**必须**是定时器——没有载体的会话收不到任何东西，没有事件能唤醒循环）。到期时逐流 `Reset{Timeout}`、未答的 `Open` 回 `OpenUnknown`，并且把 `Outcome::Failed("result unknown")` **写进 operation table**。最后一条是要害：§5.2 允许调用方在幂等窗口内重试，如果表里没记录，重试会被当成"从没执行过"再跑一遍——而它可能已经在远端执行了。
  - **恢复**：`spawn_rebind` 用 `Command::Rebound` 把结果回送给驱动，而不是在循环里 `await`——绑定是网络 IO，在循环里等会把幸存载体还在送的东西一起停住。同一次降级期间按 `REBIND_RETRY_INTERVAL`（1 秒）间隔重试，因为 grace 存在的意义就是允许不止一次尝试。
- **`data_fallback` 现在决定用哪套载体恢复**：`spawn_rebind` 在 fallback 与 primary 之间**交替**（第 0、2、4 次用 fallback，第 1、3 次用 primary），恢复成功后计数归零。只试一次 fallback 是不够的，只试 primary 则等于去问刚刚失败的那套载体。
- **fallback 规则抽成一个函数**（`node.rs::fallback_factory`），因为里面有一条容易写反的规则：fallback 是**与 primary 不同**的载体族，所以它只在 primary 是 WebSocket 时存在；`data_fallback = true` 但 primary 已经是 POST 对的部署**没有**另一个族可退——凭空造一个（比如退到 WebSocket）会把部署搬到它配置没选的载体族上。
- **判定性（四条，都实测并还原）**：
  1. `CarrierHealth::carrier_gone` 去掉"这不在此代中"的判断 → `a_carrier_ending_is_reported_without_ending_the_session` 失败在 `"a death reported twice is only news once"`。
  2. `begin_open_or_refuse` 的降级判断短路成恒假 → `a_degraded_session_takes_no_new_stream` 失败在 `"a degraded session must answer at once instead of queueing the Open: Elapsed(())"`。
  3. `give_up_degraded` 里不写 verdict → 两条测试失败，其中 `the_grace_expiry_declares_pending_operations_unknown` 给出 `"the retry must be answered from the cache, got AlreadyPending"`——**这正是"重试被当成从没执行过"那个失败模式的直接证据**。
  4. 循环里的 `grace_expired` 短路成恒假 → `the_driver_ends_the_session_when_the_grace_expires` 失败在 `"the grace must expire without anything else happening: Elapsed(())"`；`spawn_rebind` 里 `use_fallback` 恒假 → `a_degraded_session_recovers_on_the_fallback_carrier_set` 失败并打印 `state is Degraded, fallback calls 0, primary calls 8`（也顺带证明了重试确实是按间隔而不是自旋）；`fallback_factory` 忽略 `data_fallback` → `the_fallback_carrier_set_follows_section_6_3` 失败在 `"data_fallback = false must remove the fallback carrier set"`。
- **仍未做**：WS 黑洞时停止背景请求。

**P07 进度（续六）：Hub 侧的 `datagram_id` 抑制——把 §7.4 的窗口收成一处**

- **这一条在 README 里挂了好几轮**，而它值得做的理由不是"对称"：节点出口一直在做有界抑制，Hub 出口没做。这个不对称看起来很自然（"调用方总是会去重"），但问一句*在哪里去*就站不住了——会话层丢的是**重放的 envelope**（§4.2，按 `packet_no`），而一个 `datagram_id` 已被用过的数据报**根本不是重放的 envelope**：它是一条全新的、合法的记录，id 是它唯一在说"这条你看过了"的地方。§7.4 把这个含义放在 id 上，所以检查必须放在**数据报变成副作用**的每一处，Hub 出口正是这样一处。
- **顺手把它从三份实现收成一份**：`wsnet_session::DatagramWindow`（新模块 `crates/wsnet-session/src/datagram.rs`）。理由写在模块头里——这条规则要在**每一个数据报到达的地方**成立（节点出口、Hub 出口、relay bridge 的两个方向），三份"一个 set 加一个队列淘汰最旧"就是三次写错或写漂的机会。类型本身与传输无关，并且**按 route 而不是按 session** 开窗：§7.4 把 id 限定在一条 association 内，两条路由是两个独立的 id 空间，共用一个窗口会让 A 路由上的数据报抑制掉 B 路由上无关的一条。
- **接上的两处**：
  - **Hub 出口**（`crates/wsnet-hub/src/dataplane.rs` 的 `UdpExit::pump`），检查放在 **TTL 检查之后**，这个顺序是刻意的：一个过期数据报被丢弃时**不消耗它的 id**，所以同一条记录带着新的预算再来一次仍然会被当成重复。反过来写会让"花掉的 TTL"把重复洗回目标。
  - **relay bridge 的两个方向**（`crates/wsnet-hub/src/relay.rs`），**两个窗口**而不是一个——理由见上（两条腿是两个独立 id 空间）。在 bridge 上也去重的意义在于：一条重复记录在 Hub 出口会被抓，但如果它要走两跳，不去重就会花掉两跳的排队预算并且**到达目标两次**。
- **判定性（三条在这里落地，都实测并还原）**：
  1. Hub 出口的 `window.admit(...)` 短路成恒真 → `a_hub_exit_delivers_a_repeated_datagram_id_once` 失败在 `left: 3, right: 2`。
  2. bridge 的 caller 方向窗口短路成恒真 → `a_two_hop_chain_relays_a_datagram_leg_through_the_first_hop` 失败（25 s 期限，收不到回包）。
  3. 上一块的节点侧判定（放回旧拒绝 / 去掉泵）已经在续五记过。
- **测试为什么这么写**：Hub 出口那条用**三个数据报**，同 id 两次加另一个 id 一次。只发两次同 id 的话，"目标看到一次"也可能是被一个**什么都不送达**的路由满足的——那种实现同样会通过，所以另一个 id 是必要的对照，而计数必须在第三个之后取。窗口自身另有三条单测（同 id 拒、落地窗外重新放行、默认窗口就是设计常量），其中"落地窗外重新放行"是在钉**设计的选择**而不是实现细节：记住每个 id 一辈子是一份协议本身不承诺交付的无限内存。
- **P07 至此没有余项**：UDP 命名服务（续四）、节点侧出口（第三块）、逐跳中继（续五）、Hub 侧 id 抑制（本块）、逐跳 TTL 扣减与默认 TTL 对齐（第一、二块）都已落地并有判定性回归。

**P07 进度（续五）：逐跳 UDP 中继——`plan_inbound` 不再读协议**

- **`plan_inbound` 里曾经有两代针对数据报的拒绝**，这个测试现在把两代都记下来。第一代是"只要是数据报腿就拒"，因为 `serve_inbound` 不管拿到什么都 `TcpStream::connect`：一条 UDP 路由的出口是某个节点时，它连的是**TCP** socket，调用方的数据报无声消失。第二代缩小到"只拒**中继**"，理由是"一跳搬的是两条 `SessionStream` 之间的字节，而数据报腿没有字节流可搬"。
- **第二代拒绝的理由是关于被试过的那个泵，不是关于这条腿**。§7.4 的数据报本来就是**在两棵 `SessionStream` 之间流动**的——`recv_datagram`/`send_datagram` 存在的意义正是让一条路由不必经过字节层就能被搬运。所以这个判断现在和 TCP 完全一样，由下面的规则决定：本节点出口，或者交回 Hub。**`proto` 在这里一次都不读**，这正是"错协议拨号"不可能发生的方式：它不是一条可能被忘记的检查，而是结构上没有这个分支。
- **换协议要改的是泵，而泵在泵所在的地方选**：新增 `relay_datagram_leg`（`wsnet-node/src/inbound.rs`），在 `recv_datagram`/`send_datagram` 层面桥接两条腿；选择发生在 `Node::relay_chain_leg`（`wsnet-node/src/hub.rs`）——**唯一一处**，所以一条 UDP 腿不可能被交到字节泵手上（`copy_bidirectional` 在数据报路由上会一个字节都不搬然后挂住，那是两头都最差的失败方式）。
- **三条 §7.4 规则被带过跳**：
  - **重写 `stream_id`**，因为两条腿各自分配 id，两侧寻址的是不同的流；其余元数据（`association_id`、`datagram_id`、地址字段、payload）一律保留——association 是调用方对自己那条 socket 的标签，datagram_id 是重复抑制的单位，改任何一个都会破坏跳不拥有的端到端语义。
  - **跳自身的排队耗时被扣减**，而且这在这里是免费的：`recv_datagram` 本来就是这条节点上数据报**唯一真正等待**的地方，而它已经按实测等待时间扣减 `remaining_ttl_ms`。所以一跳不可能把已经花掉的 deadline 交给下一跳。
  - **TTL 用尽不需要特殊处理**：`remaining_ttl_ms == 0` 由**接收队列**丢弃，那正是 §7.4 的规则（"过期丢弃，不迟到送达"）。
- **端到端回归** `a_two_hop_chain_relays_a_datagram_leg_through_the_first_hop`（`crates/wsnet-node/tests/multihop.rs`）：`via = ["hop1","hop2"]` 的 UDP 链，走真实 Hub + 三个真实节点 + 真实 UDP echo，并且**`hop1` 完全没有 `allow_node_address`**——所以如果 `hop1` 把这条腿当成自己的出口，它会拒掉目标；一个数据报能回来，就只可能是被**中继**回来的。另外同一端口号上还挂着一个 TCP listener 数连接数：数据报腿被用 TCP 拨号是这条测试唯一不能误判成超时的失败。
- **判定性（两条，都实测并还原）**：
  1. 把第二代拒绝（`proto == Udp && !via.is_empty()` → `"this node cannot relay a datagram leg"`）放回去 → 端到端用例失败在 `"the datagram never came back through hop1: a hop must relay a datagram leg"`（25 s 期限）。
  2. 在 `relay_datagram_leg` 里把两台腿之间的泵去掉（`return;`）→ 同一条断言以同样方式失败。所以"能过"既不是判定带来的、也不是泵恰好由别处代劳的。
- **仍未做**：`datagram_id` 在 Hub 侧的同样抑制（节点侧在 P07 第一块已实现）。

**P10 进度（续三）：T05 的跨载体重试**

- **§5.2 的 at-most-once 单位是"一个 Hub + 一个 epoch 内的 `(request_id, content)`"**，也就是一个 **session**，而不是一个载体。§6.2 允许同一个 session 挂在多个载体上，所以"答案丢了、重试换了一个载体到达"是这条契约要覆盖的正常情形，而它此前没有端到端测试。
- 新增 `a_retried_open_on_a_second_carrier_is_answered_from_the_session_table`（`crates/wsnet-hub/tests/hub.rs`）：第一次 `Open` 走 **WS 载体**（`GET /w` + `BindProof`，即绑定式升级，不拥有 session），重试走 **POST 载体**，两者同一个 session。目标自己数 `accept`，所以"有没有再拨一次"是可证的而不是推断的。
- **重试拿到的不是原来的成功，这一点是设计而非缺陷**：§7.1 一条流只给一条 leg，把缓存的 `Ok` 重放到重试的新 stream id 上会让两个调用方共用一条 socket。所以 Hub 回的是缓存结局的冲突 `"this operation already completed; a retry must not re-execute it"`，而"同 id 异内容"回的是另一种冲突（`"the request_id is not available for this operation"`）。测试把两者分开断言，因为把两种拒绝混为一谈正是这类测试最容易变成形状钉的地方。
- **一个真实的坑（写进注释）**：第一版把重试用**原来的** stream id 发出去，于是"表有没有被查"根本不可观测——`begin_open` 之后 Hub 发现该 stream 已经存在就直接返回了，跟缓存结局无关。改成**新的** stream id 之后，`Admit::Execute` 才会真的去拨号，判定性才成立。
- **判定性（实测并还原）**：把 `entry.begin_open(...)` 的判据强行改成 `verdict.map(|_| Admit::Execute)`（每次 `Open` 都当新操作），重试真的又拨了一次，测试失败在 `left: 2, right: 1`（"the retry dialled the target a second time"）。
- **一条测试顺序上的教训**：拨号计数要在**解析答案之前**断言，中间留 300 ms 让第二次拨号有机会发生。反过来写（先解析答案再查计数）会让回归的 Hub 失败在"答案不对"，而不是失败在"多拨了一次"——同一个 bug 的错误诊断。
- 顺手清掉了两个一度写过、最终没用上的测试辅助函数（`poll` / `await_open_result`）：`clippy -D warnings` 把它们报成 dead code，这正确，删掉后改用 `open_result_in`（允许"这批复里没有 `OpenResult`"，因为规划的 bridge 从下行链路答复）。
- **仍未做**：跨 Hub "结果未知不自动补做" 的端到端测试。

**P10 进度（续二）：T01 的固定握手向量**

- **T01 缺的是"独立固定的期望向量"**，而它与"两端互相一致"是两回事：后者由既有的 Hub 测试覆盖，而两个**互相匹配的 bug** 也能做到互相一致。新增 `crates/wsnet-session/tests/handshake_vector.rs`。
- **输入全部写死**：PSK 全 `6b`、`hub-a`/`k1`/`node-a`、`attempt_id = 0x11*16`、`ts = 1_700_000_000`、`nonce = 0x22*32`、capabilities `["flow.credit"]`、AuthOk 的 `server_nonce = 0x33*32`、`expires_at = 1_700_003_600`、`session_epoch = 0x44*16`、`session_id = 0x55*16`。写死的意义是"可复现"，不是"更真实"。
- **两条不同性质的路径必须给出同一结果**：
  - crate 自己的 `auth_mac` / `authok_mac` / `session_keys`；
  - 本文件里按 §4.2/§5.1 的散文**重新抄写**的实现——canonical JSON 用字面量打出来、HMAC 输入按 `u32be(len)‖bytes` 逐字段拼（含 capabilities 的 `u32` 计数与逐项长度前缀）、HKDF 直接调 `hkdf`/`sha2`。
  所以 canonical 编码、长度前缀规则、HKDF 标签、transcript 任何一处改动，都要在两处同时改才能通过。三处刻意用同一个 `sha2`/`hkdf` 版本，因为这里要检查的是**两份转写**而不是两套密码学库。
- **最后一层是冻结的十六进制常量**：transcript `2eafb355…`、`K_c2s 3ad8a91b…`、`K_s2c ae24097d…`、`K_bind 33b733b5…`、Auth MAC `39eba054…`、AuthOk MAC `a5c0e318…`。这一层存在的理由只有一个：共享依赖换了实现（例如 `sha2`/`hkdf` 升版改了某个编码细节）时，两条路径会**一起**变，前面几层全都会通过。一份能无声漂移的线协议不是协议。
- **判定性（两条，都实测并还原）**：
  1. 把 `K_bind` 的 HKDF 标签改成 `wsnet/v1/bind2` → `the_frozen_vector_matches`（`K_bind changed`）与 `the_session_keys_are_the_hkdf_of_the_transcript_the_design_specifies` 同时失败。
  2. 把 `Auth.ts` 从十进制字符串改成 JSON 数字（`Canonical::int`）→ 编码对照、transcript、冻结向量三条同时失败。
- **边界如实写进文件头**：这组向量只证明"这次构建对这份输入算出这些字节"，**不证明设计本身无懈可击**；§4.2 的换 epoch 失败断言仍然没有。
- 记录 Linux：`0a4ebad`（上一个提交）= 762 passed / 0 failed。

**P10 进度（续一）：T16 的 DNS 重绑定/特殊地址端到端对照**

- **T16 原来只有地址分类的单测**（`wsnet-hub/src/egress.rs` 里 `classify` 的单元测试），没有"名字解析进特殊地址空间会怎样"的端到端对照。现在有了：`a_name_resolving_into_special_space_needs_the_range_written_down`（`crates/wsnet-hub/tests/hub.rs`）。
- **它跑的是同一个名字两遍**，两遍之间只差一件事——操作员有没有把地址段写下来。名字是 `localhost`，它在这台机器上解析出 `::1` 和 `127.0.0.1`（实测），所以第一道门（看名字，`AclQuery::ip == None`，无法检查）通过，第二道门（看每个已解析候选，分类）必须挡住。
  - 第一遍：`ConnectAddress` 规则写了 host 与 port，**没写 `host_cidr`** → `OpenResult{Denied}`，detail 里点名 `loopback`。这正是"一个没写地址段的 allowlist 条目不得够到 loopback 空间"。
  - 第二遍：同一个名字，再加一条写死 `127.0.0.1/32` 的规则 → `OpenResult{Ok}`，并且**真的发了一个 `Data` 并收到目标回显**，所以 `Ok` 不只是回答的形状。
  - 两半缺一不可：只有前半的话，一个"根本拨不出去"的 Hub 也能让断言通过。
- **判定性（实测后还原）**：把第二道门从 `explicit`（只认写了 CIDR 的规则）换成 `all`（等于不再有第二道门），前半立刻失败在 `status: Ok`——也就是名字解析进 loopback 空间被真的拨了出去。恢复后通过。
- **仍未做**：UDP 出口侧没有同类对照（Hub 的 UDP exit 走 `check`，但只有共享代码，没有端到端用例）；§9.3 "检查的地址与连接的地址必须是同一个"在 UDP 上没有对照。
- **测试本身踩到并记下的一个坑**（写在注释里，因为它会伪装成"Hub 没回答案"）：SSE body 的第一项是 `: connected` 注释，所以 `wait_for(b"\n\n")` **在订阅建立的那一刻就已经满足**——它立刻返回、drain 什么也没看到、循环空转，而答案其实一直躺在 socket 上没被读。正确写法是每轮 `timeout(200ms, conn.fill())`，即真的读一次 socket。

**P07 进度（续四）：UDP 命名服务真正实现——§7.4 的 route-bound 元数据**（第五块）

- **"指向命名服务的 UDP forward"不再是拒绝，而是一个形态**。原状：`ForwardUdpOpener` 拒绝一切 `host_port() == None` 的目标（即一切 `ServiceTarget`），且配置/CLI/控制面三道都在**绑定之前**拒绝这种组合，因为当时唯一可能的结果是"listener 报 `BOUND`、每个数据报被丢弃"。现在数据报**可以不携带地址**：§7.4 的 route-bound 形态把 `host`/`port` 两个字段**都省略**（不是空值），由这条 route 的 `Open` 目标在出口处决定，出口按自己的配置解析。§7.6 有意不把发布方的本地目标放进目录，所以调用方本来就没有地址可写——写一个出来就是对一台它看不见的机器的断言。
- **半个地址被拒绝，而不是被补全**：`from_canonical` 只接受两种形态——`host`+`port` 都有（逐数据报地址，语义与之前完全一致），或两者都缺席（route-bound）。只有一个存在时报 `Nested{field:"host"}`，理由写进注释：缺了端口的地址正是那种会被"填上一个看起来合理的值"的东西，而那个值会走到 socket。
- **这是一个需要协商的能力**：`SUPPORTED_CAPABILITIES` 新增 `datagram.route`（导出为 `CAPABILITY_DATAGRAM_ROUTE`）。Hub 在 `Hello` 时把协商结果记在 session 上（`SessionEntry::set_capabilities`/`has_capability`），规划 route 时**两端都要有**——这是唯一能同时看到 route 两端的地方。缺任何一端就 `OpenResult{Denied}` 并说明 "route-bound"，而不是把一条对端读不懂的记录发出去。
- **出口回包镜像请求的形态**：route-bound 进、route-bound 出。否则调用方会从回包里学到发布方的本地地址，而那正是 §7.6 要藏的东西。
- **判定性（两条，都实测）**：(1) 端到端用例——让 `to_canonical` **总是**发出地址（即取消 route-bound 的省略），用例在 20 秒期限上失败（`Elapsed(())`）；(2) Hub 级拒绝用例——把 `has_capability` 换成 `true`（即不查能力），用例失败在 `"a refused Open is answered in this very reply, but the reply carried []"`。两条都已还原。
- **写了但改掉的一段（记下来，因为它几乎变成假通过）**：第一版 Hub 级用例把服务注册在**同一个节点**上，于是 route 的两端是同一个 session，"调用方没协商"和"出口没协商"无法区分——把能力检查整段禁用它也**不失败**。改成第二个身份（`NODE_B`）之后才暴露出真正的问题：那一版仍然测的是调用方那一端。最终这一条只覆盖**调用方**端，出口端在 `reverse_access.rs` 的两个真节点里覆盖——**这个缺口写在测试注释里，而不是让读者以为两端都测了**。
- 端到端回归 `a_caller_reaches_a_publishers_udp_service_through_local_forward`（`crates/wsnet-node/tests/reverse_access.rs`）：一个真 Hub + 两个真节点 + 一个真 UDP echo，调用方通过 `[[forwards]] destination = { type = "service", node = "publisher", name = "dns" }` 写一个数据报，断言它经 Hub、发布节点、发布方本地目标回到调用方，且同一条 forward 上第二个数据报也能通。单元级 `a_route_bound_datagram_omits_its_address_and_never_half_of_it` 钉住线格式。
- **删掉的东西**（不是"留着但不用"）：`ConfigError::UdpServiceUnsupported` 变体本身、`spec_from_cli` 的 bail、控制面 `add_forward` 的 `BadRequest`、`ForwardUdpOpener` 里那句"需要地址"的拒绝。配置回归里那条"服务目标被拒"的断言改成断言**接受**，并额外钉住"UDP 关闭时的 `UdpDisabled` 拒绝仍然生效"——否则删掉旧拒绝会让协议开关悄悄失效。

**P07 进度（续三）：Hub bridge 的 `Datagram` 转发，以及逐跳 TTL 的真实扣减**（第四块）

- **Hub 的 relay bridge 现在搬运数据报**。bridge 此前只认 `Data`/`Fin`/`Reset`/`Progress`：`Datagram` 事件落进 `other => trace!` 那一支，**调用方的数据报到达 Hub 就停了**，两端都没有任何错误。现在两个方向各接一支：调用方 → 发布节点、发布节点 → 调用方。
- 改写规则（`relay_datagram`，逐条写进文档注释）：**`stream_id` 必须重写**（每条 leg 自己分配 id，原样转发会指向对端不存在的流）；**`association_id`、`datagram_id`、地址与载荷原样保留**（§7.4 里 association 是调用方给自己 socket 的标签、datagram id 是重复抑制的单位，改写任何一个都会破坏端到端的含义）；**`remaining_ttl_ms == 0` 的不转发**（§7.4：预算已用尽的数据报丢弃，绝不允许迟到送达）。Hub 自己不扣减等待时间，这一点是**关于这段代码的陈述而非遗漏**：转发就发生在收到事件的那次派发里，没有队列可记账——真正排队的是节点的出口队列。
- **逐跳 TTL 现在真的扣减了**，扣在唯一会真正排队的地方（`SessionStream` 的数据报队列）。队列元素从 `(fields, payload)` 变成 `(fields, payload, Instant)`，时间戳在**驱动收到记录的那一刻**打上（`StreamMsg::Datagram` 因此带第三个字段），出队时 `remaining_ttl_ms -= 实际等待毫秒`（`saturating_sub`，`as_millis` 截断——对截止时间而言这是保守方向）。时间戳放在枚举里而不是在 `queue_datagram` 里取 `Instant::now()`，是因为一个来不及清空 channel 的流会**少报自己的排队时间**，把已经过期的截止时间交给下一跳。
- 回归两条新增：`a_queued_datagram_leaves_with_less_budget_than_it_arrived_with`（等 120 ms 后出队，断言预算确实变小、且只少了真实等待，同时 `association_id`/`datagram_id`/`port` 原样保留）；`crates/wsnet-node/tests/multihop.rs` 的 `a_udp_route_exits_at_a_node_over_udp_and_never_over_tcp` **从"断言拒绝"改写成"断言送达"**（见下）。
- **判定性（两条，都实测）**：(1) 把 `relay_datagram` 直接 `return None` → 多跳那条在 5 秒后失败（`no datagram came back through the chain`）；(2) 去掉 `saturating_sub(waited)` → 新 TTL 用例失败（`arrived with 5000, left with 5000`）。两条都已还原。
- **一条测试从"钉住缺陷"变成"钉住修复"**：`a_udp_route_cannot_exit_at_a_node` 原本断言"什么都不能回来、且 TCP 计数必须为 0"——它钉住的正是"节点把 UDP 端口用 TCP 连过去"那个缺陷。出口存在之后这条断言必然失败（全量回归里正好一条失败，就是它）。改写成 `a_udp_route_exits_at_a_node_over_udp_and_never_over_tcp`：同一条链路上**真的**往返三次，而 TCP 计数**在往返成功的同时**必须保持 0——反断言原样保留，因为它是唯一能抓住"退回错误传输方式"的那一条。这轮改动同时让这条测试覆盖了 Hub bridge 与节点出口两段（数据报去程经 bridge、回程也经 bridge）。

**P07 进度（续二）：节点侧 UDP 出口**（第三块，更早一轮）

- **节点现在能作为 UDP 路的出口**。此前 `plan_inbound` 对 `Proto::Udp` 一律拒绝，理由是 `serve_inbound` 会对交给它的任何东西调 `TcpStream::connect`——一条以节点为出口的 UDP 路会把 **TCP** socket 连到那个 UDP 端口，调用方的数据报无声消失。现在这个理由被"出口本身"取代：`plan_inbound` 对 UDP 走和 TCP 同一套判断（本节点是出口就 `Dial`，目标来自本地配置或本节点白名单），而 `serve_inbound` 按协议选泵，错误的传输方式在结构上不可能再发生。
- **仍不能中继**：一跳是把字节从一条 `SessionStream` 搬到另一条，而数据报路没有字节流可搬。带 `via` 的 UDP 腿、以及目标属于别的节点的 UDP 腿，现在用**另一条**拒绝消息（`"this node cannot relay a datagram leg (...)"`）——和"这里没有 UDP 出口"区分开，便于日志与测试判断。Hub relay 的 `Datagram` 转发仍未实现。
- 出口本身（`serve_inbound_udp`）：绑定并 `connect` 目标 socket（连接态，所以只有目标能回包，出口不会被当成反射器）；把 `StreamMsg::Datagram` 写到目标；把目标回的包封成 `Datagram` 回传，带上调用方的 `association_id`（从第一条数据报记住）与真实来源地址；`remaining_ttl_ms` 用运维配置的 `[client] udp_queue_ttl_ms`（经 `SessionParams.udp_queue_ttl` → 驱动 → 出口，避免又一次"配了不用"）。**发送/接收失败是丢这一条并计数，不是拆掉整条路**——连接态 UDP socket 上一个 ICMP port-unreachable 就会让某次 send 失败，为它结束整条路会连带毁掉之后所有数据报。
- 回归三条：`a_datagram_leg_is_served_when_this_node_is_the_exit`（发布服务 → Dial；白名单外地址 → Denied；白名单内 → Dial）、`a_datagram_leg_cannot_be_relayed_by_a_hop`（带 via / 目标属他人 → 拒绝且消息里含 "relay"）、以及端到端 `a_datagram_route_carries_a_payload_to_its_target_and_back`——真实 UDP echo 目标 + 两端真实会话引擎 + 一个把引擎事件转成 `StreamMsg`、把出口出站封包搬回调用方的"迷你驱动"，断言负载到达目标且回包按同一 route、同一 `association_id`、真实来源地址回到调用方。**判定性**：把出口里 `socket.send(&payload)` 去掉后，端到端那条在 5 秒期限上失败（`Elapsed(())`），已实测。
- **实现过程中被测试逼出来的三处自身错误**（都写进测试注释）：`SessionParams` 缺字段导致测试编译失败（口径变化要同步夹具）；第一版端到端测试**只搬了一半**——把出口的事件搬进泵，却没把出口的出站封包搬回调用方，于是回包永远停在 `exit.outbound` 里（生产里这是载体的活）；以及 `#[test]` 与旧文档注释残留导致的重复属性，被 clippy `-D warnings` 拦下。

**P07 进度（续一）：`[client] udp_queue_ttl_ms` 现在真的生效于 UDP Local Forward**

- 发现的不一致：同一个 §7.4 设置，SOCKS5 UDP association 会用（`socks.udp_queue_ttl`），UDP Local Forward 却不用——`ForwardManager::add` 一律用 `UdpLimits::default()` 绑定 listener，`ForwardUdpOpener` 的授予值也是常量。也就是说**运维把 TTL 配成非默认值时，两条 UDP 路径的行为不一致，而且没有任何提示**。
- 现在：`ForwardManager` 持有 `udp_limits`（新增 `with_udp_limits`/`set_udp_limits`/`udp_limits()`），`ForwardUdpOpener` 持有 `queue_ttl`（新增 `with_queue_ttl`），节点侧从 `config.client.udp_queue_ttl_ms` 取一次、同时交给两者。§7.4 的 100–5000 范围本来就由配置校验强制。
- 回归 `the_configured_udp_queue_ttl_reaches_both_halves_of_the_udp_path`。**它覆盖的是映射与两个 setter，不是调用点**——更完整的版本（`Node::build` 起一个真节点再读回 manager）需要 Hub 条目与密钥文件，属于集成测试的地盘；这一点写在测试的文档注释里，而不是让读者以为它覆盖了全部。



**范围**：node inbound/forward/udp/stream/select、Hub relay/dataplane/registry、forward/config及协议元数据。

1. 发布节点新增UDP socket出口；严格按本机服务配置解析目标，不能信任调用方覆盖目标，保留proto/revision/ACL与Ready屏障。
2. relay双向转发Datagram，重写每leg的stream_id，保持association/datagram标识与来源隔离；逐跳扣除真实排队耗时，拥塞丢弃并计数而不是阻塞整个session。
3. 先跑通UDP Address/NodeAddress的via路径，再接UDP Local Forward命名服务，最后接可选SOCKS服务命名空间。完整路径有测试后才移除P03的拒绝。
4. Open.destination继续决定授权路由。ServiceTarget无host/port的问题必须形成协议决策：不得伪造端口或相信caller给的local target；如需可选route-bound Datagram元数据，显式协商能力并拒绝不兼容端，不能静默改变v1解析。
5. TTL统一默认1000ms、配置100–5000ms；从最早排队时间起记录，经过转发不得重置为30秒。说明进TCP内核后的时间无法精确撤回。
6. 按epoch/route/association实现有界datagram_id重复抑制；新packet_no重封同一datagram_id仍只转发一次，不把AEAD防重放当UDP业务去重。
7. 完成多来源/多目标/IPv6、remove、lease/revision变更、节点退出、来源白名单与仅新association换Hub。

**验收**：真实Hub+caller+publisher+UDP目标单包/多包回显；双来源不串包；错误proto/revision/ACL拒绝；每跳TTL只减少，过期与重复不触达目标；UDP饱和不占控制预留；任务和资源在退出后回零。

### P08：强一致共享nonce登记，而不是路径锁

**范围**：auth-store后端接口、config、Hub认证admission、真实多进程测试与运维文档。

**方案建议（需在实现前确认部署范围）：**

- 同机多进程：SQLite/WAL + 唯一键事务，使用兼容目标工具链的安全Rust封装。共享同一台主机的本地DB，不把SQLite放NFS当跨机服务。
- 跨主机多实例：PostgreSQL单写入权威端，按所需持久性提交；如承诺主从故障切换不丢已确认登记，需对应同步复制配置与故障验收。单主失联直接fail closed。
- 普通Redis `SET NX PX` 加异步复制不能单凭原子写宣称跨故障切换强一致，本计划不采用它作为默认抗重放后端。

**实施**：

1. 统一 `check_and_register(hub_id,key_id,node_id,nonce,ts)` 事务接口；唯一键、容量检查、有效期检查和插入共同原子提交，AuthOk严格在commit之后。
2. 存储错误、超时、提交结果未知一律拒绝/结果不确定，不回退进程LRU、不盲重试后发成功；有效记录满载不逐出。
3. 保留覆盖未来ts完整可接受区间，至少至`ts+W+1`之后；清理不能早于这个边界。保留P01的损坏/丢失与时钟稳定规则。
4. 数据迁移、key轮换与管理员恢复操作不自动执行；路径锁只作为旧本地日志的保护，不冒充同hub_id全局守卫。
5. 保持自有Rust代码的安全边界；优先使用safe依赖封装，不为新后端扩散unsafe。任何旧锁改动需单独审查和跨平台测试。

**验收**：独立子进程、多实例同Auth竞争仅一个成功；kill -9/异常退出前后仍拒重放；DB不可用/commit未知不得AuthOk；未来ts/容量/跨Hub HMAC负例。跨机模式只有完成相应测试才可关闭其声明范围，SQLite通过不能替代跨机通过。

**P08 进度（第一轮：同主机多实例的共享登记已实现并跨进程验证）**：

- 实现了 §5.1 的共享权威：`server.auth_nonce_db` 指向一个 SQLite 库（`crates/wsnet-auth-store/src/shared.rs`，`rusqlite 0.32` + `bundled`，无需系统库）。唯一性是 **nonce 键本身** `(hub_id,key_id,node_id,nonce)` 的主键，窗口检查、时钟检查、容量检查与插入都在同一个 `BEGIN IMMEDIATE` 事务里，`synchronous = FULL` 保证 `Ok` 只在提交之后返回。这正是路径锁做不到的那一半：锁的单位是路径，而两个实例可以各有各的路径。
- 与日志一样 fail closed：任何读写错误都拒绝认证、**没有内存回退**、`PRAGMA quick_check` 失败时**启动失败**而不是当空库重建。保留期按墙钟到 `ts + W + 1`，跨重启不依赖任何进程的单调时钟。`NonceAuthority` 枚举把两种后端放在同一个 `register` 入口后面，Hub 的准入路径不可能误用较弱的那一个。两个键同时配置由 `ConfigError::ConflictingFields` 拒绝。
- **跨进程验收**（`crates/wsnet-auth-store/tests/shared_processes.rs`，真正起子进程）：两个进程争同一个 nonce → 只有一个成功、另一个拿到 `Duplicate`；一个进程被 `kill -9` 之后先前登记仍是 duplicate（`#[cfg(unix)]`，Windows 不编译，所以两端的用例数差一条）；不可读的"数据库"是错误而不是空库。
- **测试抓出来的三个真问题**（都不是实现写完后才发现的）：(1) `busy_timeout` 原来设在 `journal_mode` pragma 之后，两个实例同时打开时第二个直接失败；(2) 调到最前仍然失败——`journal_mode=WAL` 的转换需要短暂排他锁而 SQLite 对这种转换不调用 busy handler，改成显式重试后才收敛；(3) 子进程用错测试名时 libtest 跑 **0** 个测试并**退出 0**，看起来就像"登记成功"——第一次跑出 `[0,0]`，现在测试名是常量并写明理由。另外加了启动屏障，否则两个子进程是先后执行、根本不算竞争。
- **诚实边界**（已写进 `docs/USAGE.md` §3.3.1 与 README 的 T04 行）：那两条测试证明的是**跨进程可见性**与拒绝的种类；把 `BEGIN IMMEDIATE` 换成 `BEGIN DEFERRED` 后它们**照样通过**（已实测），因为临界区在微秒级、进程调度抖动在毫秒级。`IMMEDIATE` 是构造上的选择（先取写锁再检查），主键是第二道防线，不是这两条测试证明的性质。
- **仍未做**：跨主机的权威端（PostgreSQL 或其等价物）——所以"同一 `hub_id` 跨主机只能有一个副本"仍不成立，T04 仍是**部分**；未来 ts/容量/跨 Hub HMAC 的负例；Hub 级别的端到端（用 `auth_nonce_db` 起两个真 Hub 并争同一个 Auth）。

**P08 进度（第二轮：Hub 级端到端，以及一条差点变成假通过的测试）**：

- 新增 Hub 级验收 `two_hubs_sharing_one_registry_accept_the_same_auth_only_once`：用 `auth_nonce_db` 指向同一个库起**两个真 Hub**（两个监听端口、各自 serve），同一个 `Auth` 字节先给 A 再给 B——A 返回 200、B 返回 404（旧日志模式下 B 根本起不来），反向再验一次，排除"启动顺序造成的假象"。另有 `a_hub_refuses_to_start_when_its_shared_registry_is_unusable`：库路径不可用时**启动失败**而不是静默退回内存。测试夹具新增 `NoncePlacement`（Memory / Log / SharedDb），`start_hub` 保持原签名。
- **一条差点变成假通过的测试，值得单独记**：两条新测试第一次跑"通过"了，但**测试体从未执行**——这个文件里的 `within(async { ... })` 是普通 async 函数，必须 `}).await;` 结尾，而我写成了 `});`。编译器其实报了 `unused implementer of Future: futures do nothing unless you .await or poll them`，而我按习惯只看了 `^error|^warning` 的前几行、没读到它；`cargo clippy --all-targets -- -D warnings` 会直接把它变成错误，这也是为什么"clippy 干净"是这套流程里不能省的一步。发现方式是给测试加 `eprintln!` 诊断后**完全没有输出**，于是回头看日志才看到那条 warning。
- **判定性验证**：把 Hub 的 `(None, Some(path))` 分支改回 `DurableNonceStore::in_memory`（即"忽略共享库"）后，测试在 `assert!(db.exists())` 上失败（库根本没被创建）——已实测，随后已还原。

**P08 进度（第四轮：跨主机的权威端——PostgreSQL，以及一个被排除掉的假失败）**：

- **第三种权威，也是最后一个**：`server.auth_nonce_dsn` 指向一个 PostgreSQL 连接串（`crates/wsnet-auth-store/src/networked.rs`，`postgres 0.19`，`default-features = false`）。它与 SQLite 那一个的**唯一**区别是传输：实例之间不再需要看见同一个文件。唯一性单位不变（`(hub_id,key_id,node_id,nonce)` 主键），窗口/时钟/容量/清理/插入仍在同一个事务里，`Ok` 仍在 `commit` **之后**返回。
- **两个容易写错的地方，各写成一个明确决定**：
  - **提交结果未知 = 拒绝**。连接在 `COMMIT` 途中断掉时返回错误，Hub 因此拒绝这次认证。当成成功就等于回答了一次"nonce 可能登记了也可能没有"的认证；当成"没登记"又等于允许同一个 `Auth` 重放。代价是诚实客户端多一次重试，而 §5.2 的查询流程本来就能处理。
  - **写锁取在 `store_state` 那一行上（`SELECT … FOR UPDATE`）**，不是"先查后插"：容量计数、重复检查和插入因此不能交错；主键是第二道防线而不是唯一防线。数据库默认的 `READ COMMITTED` 会在等待后重读这一行，锁才有意义。
- **`-D warnings` 之外还要机器真的在**：那四条 `crates/wsnet-auth-store/tests/networked_processes.rs` 用例与 Hub 级的那一条都需要一台服务器，所以它们**门控**在 `WSNET_TEST_PG_DSN` 上，而 `WSNET_REQUIRE_PG=1` 会把"没有 DSN"变成**失败**而不是跳过。这个区分是刻意的：本项目已经被"报告通过但什么都没跑"咬过两次（错误测试名、漏写 `.await`），静默跳过是同一个失败的体面版本。
- **被排除掉的一个假失败，值得单独记**：`a_replay_an_unknown_node_and_a_bad_mac_are_byte_identical`（既有测试）在加进新用例后失败了一次，两条响应只差 `date` 头的四个数字（`16:33:32` vs `16:33:33`）——**这是这个测试自身的缺陷**（它把挂钟当成了认证失败外观的一部分），不是服务端回归。修法是比较时排除 `date`，同时**再加两条**断言把这个豁免钉住：两条响应的总长度必须相等（所以差异只可能是一个等长的头），以及 `the_date_exemption_hides_nothing_but_the_date` 单测——只差 `date` 时相等，差一个字节的正文、差一个头、差状态行时**必须不相等**（把豁免改成恒假后该单测失败，已实测）。
- **判定性（三条，都实测并还原）**：
  1. `server.validate` 的"至多一个权威"判断短路成恒假 → `the_three_nonce_authorities_are_alternatives` 失败在 `"expected a conflict for auth_nonce_store + auth_nonce_db, got Ok(…)"`。该规则写成"集合里至多一个"而不是三条成对判断：三个键的成对写法是三条检查，第四个键会静默逃过，而错误信息现在只列运维实际设了的那些键。
  2. `the_date_exemption_hides_nothing_but_the_date` 的豁免改成恒假（`if false && line…`）→ 该单测失败并打印出只差 `date` 的两条响应。
  3. 跨进程/跨连接的四条用例：两个进程争同一 nonce（同一起跑屏障）、登记跨进程存活、两个**连接**共享一个登记（这正是"两个 Hub 实例"的形状）、不可达权威端是 `Storage` 错误而不是一个能用的 store；另有一条断言 DSN 里的口令**不会**出现在错误信息里（`redact_dsn` 的返回值由 `a_dsn_loses_its_password_before_it_is_reported` 单独钉住）。
- **诚实边界**：这一条 DSN 走 `NoTls`。跨不可信网络时凭据与 nonce 是明文，所以 Hub 在启动时对**远程** DSN 打一条 `warn!`（本机回环 / Unix socket 不打），并在配置与 USAGE 里写明。把远程 DSN 直接拒掉会让这个后端失去存在意义，所以警告是诚实的那一半而不是全部。
- **验收结果**：这台 Linux 机器上装了 PostgreSQL 14（集群在 5433），`WSNET_REQUIRE_PG=1 WSNET_TEST_PG_DSN=…` 下四条子进程用例 + Hub 级双实例用例全部实跑通过（数字见 README）。
- **仍未做**：T04 依然是**部分**——现在"同一 `hub_id` 跨主机只有一个副本"有了实现与实测，但主从故障切换 / 复制配置 / 提交持久性承诺这些运维面没有做，所以发布门里的 T04 不能记为通过。

**P08 进度（第三轮：Hub 级的三个负例，以及又一例"通过了但没测到"）**：

- 新增 `a_shared_registry_refuses_a_future_stamp_a_full_node_and_another_hub`：同一个 Hub（`auth_nonce_db` + `auth_window_secs=60` + `auth_nonce_max_per_node=2`）上验三件事——超出窗口的未来 `ts` 被拒（记录本身格式正确、MAC 正确）；把预算用满后第三个不同 nonce 被拒，且**满载不驱逐**（先前那条仍是 replay）；用同一个 PSK 为**另一个 `hub_id`** 封的 `Auth` 被拒。
- **又一例"通过了但没测到"（与上一轮的 `.await` 是同一类问题的另一种形态）**：这三个负例第一次写完就通过了，但把 Hub 里 `fields.hub_id != self.hub_id` 这条检查改成 `if false` 之后**测试照样通过**——因为"另一个 hub"那条排在容量用例**之后**，此时该节点的预算（2）已经用满，它被容量规则拒了，返回的是同一个 404。**一个负例排在耗资源的用例之后，会因为另一个原因通过。** 修法是把"另一个 hub"移到容量用例之前，并把理由写在测试里；此时再把那条检查改成 `if false`，测试立刻失败（`left: 200, right: 404`），已实测。
- 这个坑与项目早先记录的"两个独立上限取最小值时，只断言'被拒绝了'的测试会退化成形状钉"是同一条教训的第三次出现：**负例要放在能让它只被目标规则拒绝的位置**。




### P09：forward与控制面收尾

**范围**：node forward/node/select、forward manager、`bins/wsnet`、control wire与集成测试。

1. 无静态forwards也初始化可用manager，真实CLI可在运行中新增第一条forward。
2. opener携带forward身份或完整spec，不再只按destination缓存Hub；动态和静态都正确使用hub/via/allow_from/proto。
3. 同destination两条forward各自pin不同Hub的测试，证明行为等价而不仅是构造出的spec相同。
4. remove明确socket与现存flow/association生命周期；`:0`返回真实地址、动态项重启消失、重复name/listen原子拒绝。
5. 状态按proto/revision/lease/ACL准确变化；新连接跟新revision，旧连接不复活。
6. 活跃流计数覆盖Open/Fin/Reset/失败/drop所有退出路径；active forward读取live manager。沿用现有ACL过滤的services枚举，仅修残留注释/遗漏测试，不重新实现一份目录。

**验收**：从空配置启动真二进制；add/list/traffic/remove/restart闭环；不同Hub选择可观测；状态撤销/恢复与计数归零；不可见服务不出现在列表。

**P09 进度（第一轮：opener 拿到整条 forward；空配置下也能运行中新增第一条；活跃流计数）**：

- **接口改动**：`ForwardOpener::open` / `UdpForwardOpener::open_udp` 从 `(destination, proto, via)` 改成 `(&ForwardSpec)`，即"整条 forward"。理由是第 2 项：`hub` 与 `via` 属于 **forward**，不属于 destination。旧签名下"两条 listener 指向同一服务、各自 pin 不同 Hub"无法表达——opener 拿不到 forward 身份，只能按 destination 记 pin，第二条会静默用第一条的 Hub。上一轮的修法是**拒绝**（`ForwardError::AmbiguousHub`）；拒绝是诚实的，但仍然是拒绝了一个运维可以正当想要的配置。现在按 forward 名记 pin，两条都能生效，`AmbiguousHub` 随之删除。
- **第 1 项**：`start_forwards` 不再因 `[[forwards]]` 为空而提前返回。旧行为让 USAGE §5 的第一条命令不可用：从 §5.1 的空配置启动的节点，`wsnet forward add` 得到"the node has not started its forwards yet"，且没有任何办法让它启动。空表 + 一个 run 循环没有成本，manager 总是建。
- **第 6 项的一半（活跃流计数）**：`ForwardEntry::begin_flow()` 返回 drop guard，计数在 guard drop 时归还——用 guard 而不是各退出路径手写 `fetch_sub`，因为流的结束可能是正常关闭、重置、或任务被 drop，手写的计数器会在被忘记的那条路径上泄漏，而"计数归零"正是 §12 要看的东西。计数**在 open 成功之后**才开始：USAGE §7 step 1 规定 open 确认前不转发任何东西，那种连接是"待定尝试"而不是流量。UDP 侧读 listener 的关联数（一个关联就是一条流）。wire 上新增 `ForwardInfo.active_flows`（`#[serde(default)]`），CLI `forward list` 打印 `flows=N`。
- **判定性（三条，都实测并还原）**：(1) `active_flows()` 改读只增不减的 `open_attempts` → `the_live_flow_count_returns_to_zero_when_a_connection_ends` 报 "the count never returned to zero: Some(2)"；(2) 增量从"open 之后"移到"accept 时" → `a_pending_open_is_not_counted_as_a_flow` 报 `left: Some(1), right: Some(0)`——**这一条是第一版漏掉的**：只写"结束后归零"的测试在 accept 计数下照样通过（guard 在离开时也会归还），必须有一条"open 还没解析时不计"的断言才能钉住位置；(3) `a_refused_connection_never_enters_the_flow_count` 钉住 open 失败不计入。
- **仍未做**：第 4 项（remove 明确 socket 与现存 flow/association 的生命周期、动态项重启消失的端到端）；第 5 项（状态随 proto/revision/lease/ACL 准确变化，新连接跟新 revision、旧连接不复活）；第 1 项的真二进制闭环（单测覆盖 manager 的存在性，端到端留给 P12 的 `ws://` 实机验收）。

**P09 进度（第二轮：remove 的 socket/流生命周期、服务广播的协议比对）**：

- **第 4 项（remove 生命周期）**：此前只有"remove 之后新连接不再 dial"这一条断言，它无法区分"listener 已经关掉"和"listener 还在绑定、只是把一切都拒掉"——后者对运维关心的每一个端口冲突问题都是错的答案。新增 `removing_a_forward_releases_its_socket`：用 UDP forward（UDP 没有 `TIME_WAIT`，刚关闭的地址可立刻重绑；TCP 端口在有近期连接时会合法保留一段时间），断言 remove 之后**同一地址能被重新 bind**。判定性：去掉 `run_udp_listener` 里的 remove 通知分支 → 测试报 "the socket 127.0.0.1:62133 was never released after removal: (os error 10048)"。
- **第 4 项另一半（现存流不被生命周期扰动）**：`a_live_flow_survives_a_removal_and_a_state_cycle` 让一条已建立的流穿过 OFFLINE→READY→remove 全过程继续传字节，活跃流计数不降。**判定过程本身暴露了一个测试缺陷**：第一版把状态翻成 OFFLINE 后立刻用这条流，在"状态变化就拆掉现存流"的假修复下**照样通过**（`FALSIFY=0`）——状态只在极短一瞬可观测为 OFFLINE，流在检查跑到之前就用完了。改成先 sleep 250 ms 再断言（并顺手断言此刻状态确实是 OFFLINE，证明窗口真的开着），同一假修复立刻失败（`ConnectionAborted`，os error 10053）。这是"通过了但没测到"的第四种形态：**时序断言也要放在能观测到目标行为的位置**。
- **第 5 项的一半（新连接跟新 revision，旧连接不复活）**：新增 `usable_advertisement` 与 `Directory::advertisement`。此前 `reconcile_forwards` 用 `directory.contains(node, name)`，即"名字在快照里就算可用"。但 Hub 按 `(node, name)` 给服务做键、协议是条目里的字段：以 UDP 注册的 `publisher/web` 会被 TCP forward 读成"存在"，于是 listener 报 READY、接受连接、然后在出口端每条都失败（发布者拒绝为 UDP 服务开 TCP `Open`）。这是最坏的一种错：listener 看起来健康，拒绝发生在远端且逐条发生，调用侧看不到原因。三个分支都断言：条目不存在 → 不可用；协议不同 → 不可用；**Hub 没带协议字段 → 可用**（老 Hub 只是没发这个字段，把"没有证据"读成"不匹配"会让每条 forward 在正确广播的 Hub 上全部下线）。revision 刻意**不**参与判定：`OpenFields` 不带 revision，新连接本来就解析到发布者当前发布的版本，钉住本节点读到的快照 revision 反而会让飞行中的快照把 forward 冻在一个已被替换的版本上。
- **判定性（三条，都实测并还原）**：(1) `usable_advertisement` 的协议比对改成恒 `Some` → 单测 `an_advertisement_is_usable_only_under_the_forward_s_protocol` 的协议不匹配分支失败；(2) 同上假修复 → 集测 `a_service_advertised_under_another_protocol_leaves_the_forward_offline` 失败于 `left: Some("BOUND"), right: Some("OFFLINE")`，该测试跑真 Hub + 两个真节点，先让发布者以 UDP 注册、断言 TCP forward 停在 OFFLINE 且本地连接被直接关闭（不 dial），再让发布者以 TCP 重新注册、断言 forward 恢复 BOUND——它钉的是"按协议比对"，不是"永远 OFFLINE 的闩锁"；(3) 另有一条断言目录**确实**学到了这个服务名，否则测试会因为"什么都没到"而通过。
- **仍未做**：第 4 项的"动态项重启消失"端到端与 `:0` 真实地址的端到端闭环；第 5 项的 lease/ACL 驱动的状态迁移（协议这一半已做）；第 6 项的 services 枚举残留注释。第 1 项的真二进制闭环留给 P12。

### P10：基础功能与安全门、建立最终验收矩阵

完成实现后逐项检查已有测试是否真正覆盖需求；不单凭旧README“覆盖”标签免测。

本阶段先关闭 T01–T05 / T16 发布评审前置条件，以及已具备环境的功能型条目。下表同时列出最终矩阵，但 T12、T18–T20 中依赖外部实测的部分留给 P11，不能要求它们在 P10 通过才准许开始 P11。P11 证据齐备后，P12 再进行 T01–T25 最终矩阵闭环。

| 验收项 | 需要新增/补强的关键证据 | 主依赖 |
| --- | --- | --- |
| T01–T03 | ~~独立固定握手向量、AAD换Hub/epoch拒绝~~（P10 第一轮已补换 epoch 的改标签断言）、计数/offset边界、并发与满载nonce | P01、P02、P08 |
| T04 | 持久故障隔离、真实多进程共享原子登记、跨Hub Auth拒绝 | P01、P08 |
| T05–T06 | ~~跨载体Open/QueryResult只拨一次~~（P06 已补），~~跨Hub unknown不补做~~（P10 第一轮已补）；候选唯一赢家和落选资源释放仍未端到端 | P06 |
| T07–T10 | 真数据fallback、随机framing/Fin先到；冲突/越界显式Reset；双向恢复、共享预算和控制优先 | P02、P04–P06 |
| T11–T12 | association关闭、来源/端口/FRAG/超长/截断/TTL/IPv6/多目标隔离；HOL数据记录 | P03、P07、P11 |
| T13–T14 | banner不早于Ready，中间hop失败逆序回收；旧lease回调不能删新注册 | P06、P07、P09 |
| T15–T17 | 错sid/BindProof隔离；~~DNS重绑定、混合解析地址和特殊地址~~（P10 第一轮补了 UDP 侧；"连接已检查地址"在 UDP 上是结构性保证，见下）；伪造来源头不绕限流、失败外观预算 | P01、P08及出口/HTTP安全测试 |
| T18–T20 | nginx H1/H2跨sid不混流、SSE flush/WS upgrade；TLS拒错误证书、PFS配置；parser fuzz和内存约束 | P11 |
| T21–T25 | 真实CLI配置等价、重启/目录/revision；NodeAddress专属权限；虚拟域名/TLS诊断；UDP完整生命周期 | P03、P07、P09 |

T16重点：可控DNS在查询之间切换为loopback/link-local等地址、同一答案含允许/拒绝地址；出口只连接已经检查的具体IP，不二次解析。测试使用受控本地目标，不做未经授权外部扫描。

**P10 进度（第一轮：T01 换 epoch 失败断言、T05 跨 Hub 结果未知不补做、T16 UDP 侧二次检查）**：

- **T01**：此前 `EpochMismatch` 是**解密前**在明文头上判的，所以它什么也没说明"头对上之后会怎样"。而明文头是路径上任何人都能改的：攻击者可以把另一 epoch 下产生的记录**改标签**成本会话的 epoch 再重放。新增断言：把另一 epoch 封出的记录的头改成当前 epoch，再用**同一把 key、同一上下文**去 `open`，必须仍然 `AuthFailed`（epoch 同时进 AAD 与密钥调度）；并断言那条记录在它自己的上下文里**有效**，所以上面的拒绝来自改标签而不是坏的 seal。判定性：从 AAD 里去掉 `session_epoch` → 失败于 `called Result::unwrap_err() on an Ok value: OpenedEnvelope { … }`。
- **T05**：跨 Hub"结果未知不自动补做"是 T05 措辞里最后一条没有测试的。stub Hub 新增 `answer_queries: false`——`hold_open` 只模拟"记录丢了"（可恢复），这个开关模拟"对端没了"（必须失败），两者是不同故障所以是两个开关。新增 `an_unknown_open_outcome_is_not_retried_on_another_hub`：节点走完 §5.2 的期限+查询+宽限后必须报 `NodeError::OpenUnknown`，而第二个 Hub **健康且会立刻回 Ok**，所以"重试"这个错误实现是有吸引力的（会返回流）。判定性：在 `NodeRuntime::flow_opener` 里对 `OpenUnknown` 换 Hub 重开 → 失败于 `an unanswered open was reported as a carried flow (stream_id 1)`。**写这条测试时踩到两个坑**：(a) 第二个 stub 必须**以 hub-b 身份**握手，否则会话永远不是 Ready，"不该重试"就退化成"没有可重试的 Hub"，测试会因为错误的原因通过；(b) 就绪要**轮询等待**，不能在 `start()` 后立刻断言。
- **T16**：UDP 侧的两个缺口都补了对照：`a_udp_route_connects_to_the_address_it_checked`（多候选名字 + 只写 `127.0.0.1/32`，数据报真的往返到那个地址）、`a_udp_route_whose_only_candidates_are_refused_is_refused`（第一道门放行名字、无 CIDR 规则 → 每个候选都被第二道门拒，拒绝信息点名 `loopback`）、`a_udp_route_uses_the_checked_candidate_not_a_fresh_lookup`（只写 `::1/128`）。判定性：候选循环改成只看第一个 → 第一条失败于 `the permitted candidate must be used: egress refused a loopback address`（`left: Denied, right: Ok`）。
- **如实标注的边界**：把"连接已检查的候选"换成"连接时重新解析名字"→ 这些测试**照样通过**（这台机器的 `getaddrinfo` 对 UDP 先给 `127.0.0.1`，正好是被允许的候选；改测只允许 `::1/128` 也一样通过，因为重解析仍会拿到 `::1`）。没有解析器答案顺序的控制权，这个变异不可判定，所以这条性质在这里是**结构性**保证——连接点作用域内没有名字，只有刚被策略批准的 `SocketAddr`——而不是测试证明的性质。这一条写进了测试的文档注释与 README 行，避免下一轮把它当成已证性质。
- **P10 追加（T04 的"权威端掉线后恢复"）**：网络权威此前把 `postgres::Client` 当作**永久前置条件**——连接一断（注册表重启、网络抖动、空闲超时被服务端回收），Hub 就终生拒绝对每一次认证，而数据库其实早就好好的。设计要的是**失败即拒绝**（fail-closed），不是**失败即永久停止**。改为按需重连：失败的语句丢掉连接，下一条命令尝试新建，新建也失败就照旧拒绝。**刻意不做的事**：不重试失败的那条命令本身——连接在事务中途断掉的登记结果未知，重跑可能把一条已提交记录变成 `Ok`，这与事务内部同一条规则。新增 `a_dropped_connection_refuses_and_is_then_re_established` 三步走：(1) 用 `pg_terminate_backend(pg_backend_pid())` 只杀掉**这一条**连接的后端进程，并**等到服务端确实没有这个 pid** 才继续（否则下一步是竞态）；(2) 此时登记必须**被拒**；(3) 下一条命令在**新连接**上成功，且一个**新连接的** store 能看到它——所以恢复是权威端的，不是本地缓存。判定性：把 `connected()` 换成永不重连的桩 → 第 3 步失败于 `the store never re-established its connection to the authority`（在 Linux + PostgreSQL 上实测）。新增 `backend_pid()` 只作诊断用（让运维能精确终止自己那条连接，而不是按名字猜）。
- **仍未做（P10 其余）**：T03 的并发/满载 nonce 补充、T06 候选竞争端到端、T07 的 WS 黑洞背景请求关闭、T08 的冲突重叠/超限显式 Reset、T11 多 association 交错、T13 的逆序释放已覆盖（banner 已补，见下）、T14 旧 lease 回调、T15 的伪造来源头、T17/T19/T21/T22 的剩余子项、以及 T18/T20（外部条件，P11）。
- **T13 的一个子项（"目标 banner 不早于 Ready"）**：新增 `a_target_banner_does_not_arrive_before_the_open_result`（`wsnet-hub/src/dataplane.rs`）：目标一 accept 就写 banner（SMTP/SSH/POP3 的普通情况），按到达顺序读原始事件，断言带这个 stream 的第一条记录是 `OpenResult::Ok`、任何 `Data` 在前都是失败；再断言 banner 在之后完整到达一次（否则"把 banner 丢掉"也能通过）。判定性：把 `answer_ok()` 挪到 `pump` 之后 → 失败于 `the target's banner arrived before the open result: Some("220 wsnet-echo ready\r\n")`。**边界（实测，写进测试注释）**：只删 `flush_outbound()`（顺序不变）照样通过——这条性质来自排序而不是这次 flush，flush 是延迟上的选择。
- **一处环境噪声的记录（不是代码缺陷）**：本轮一次全量回归里，`wsnet-auth-store` 的 27 条 scratch 目录用例 + 另外几条一起报 `create_dir_all` → `Os { code: 5, kind: PermissionDenied }`，同一命令立刻重跑即 808/0。已实测：在本工作区建目录、删文件、递归删目录都正常（探针通过），`icacls` 上也没有会阻塞本会话的拒绝项，所以这是一次临时抖动而不是权限被永久改坏。处置是**让失败信息更有用**而不是掩盖它：17 处 `expect("scratch directory")` 全部改成打印失败的具体路径（`cannot create the scratch directory <path>: <error>`）。这条与项目里"通过了但没测到"是同一族教训的另一面——**失败信息必须能区分真故障与环境抖动**，否则下次没人知道该重跑还是该查。

### P11：外部条件与故障实测

1. 在隔离的Linux测试环境使用真实nginx验证H1/H2、多session复用、业务no-store、SSE flush、标准WS upgrade与精确profile路径。
2. 默认信任库与测试CA正反例；`wss`/`https`信任配置一致、错误证书失败。标准TLS/PFS不能为了通过测试关闭。
3. Linux fuzz工具链覆盖长度/整数溢出、重复JSON key、base64、碎片、超长、未知版本；记录运行时间、输入规模、内存峰值及保存最小失败样本。parser拒绝不能有部分业务副作用。
4. UDP HOL、迟到/丢弃、TCP公平性及padding/背景流量做开关对照；记录结果，不宣称规避检测或零丢包。
5. 第三方供应商/浏览器指纹相关PoC需要明确环境和授权，缺条件标未验证，不代替标准安全机制。

**验收**：T18/T20有真实环境记录；T12/T19统计部分按原需求提供可复现结果。不能把“HTTP模拟TLS代理可用”当成“nginx实机已验收”。

### P12：最终矩阵闭环、二进制与交付

**进度（P12 的一部分，不构成 P12 完成）**：两端都已产出可运行的 release 二进制。Windows（`x86_64-pc-windows-gnu`）`wsnet.exe` 9.5 MB、`wsnetd.exe` 5.6 MB；Linux（`x86_64-unknown-linux-gnu`，rustc 1.98.1，`CARGO_BUILD_JOBS=1` 分离运行，6m46s）`wsnet` 10,038,504 B、`wsnetd` 5,942,312 B。四个二进制都以 `--help` 冒烟（退出码 0、用法正常打印）。**P12 仍未完成**：它要求 T01–T25 矩阵闭环与交付清单，而矩阵远未闭环——P06–P11 基本未做（见 README 的 §12 现状表与各工作包的进度记录）。

先合并 P10 的基础功能证据与 P11 的外部实测证据，逐项关闭最终 T01–T25 矩阵；外部条件缺失的条目仍标未验证，不能进入“完整验收通过”的交付结论。

1. Windows/Linux从同一个实现提交构建release；确认并实测Rust最低版本声明，或经明确批准调整MSRV，不拿当前stable构建代替最低版本验证。
2. 重新跑纯非TLS `ws://` 的真进程TCP、UDP、命名服务、多hop、动态forward与故障恢复测试；这满足用户的WS测试要求，**不代表生产推荐明文传输**。
3. 另外完成TLS/nginx部署形态验收。回归可以在已授权的`root@192.168.100.71`环境运行，但新增服务、数据库、nginx配置和正式部署先取得确认，不覆盖既有业务配置。
4. 隔离目录部署源码/产物，避免`rm -rf`现有运行目录；低内存主机构建限制并行度并用受管理的后台任务记录结果。
5. 产物包括二进制、配置示例、版本/commit/target/rustc、SHA-256清单、测试报告、需求覆盖矩阵与未关闭项。
6. release二进制必须实际参与验收；旧产物、debug测试通过或文档提交不能替代新产物验证。

**验收**：所有发布条件满足，未关闭项与最终范围无矛盾；两平台产物可启动并跑真实业务；文件已注册交付后才报告“产物已准备”，不能只给构建路径。

## 5. 每阶段质量门与证据格式

默认工作闭环：**需求确认 → 缺陷失败用例 → 实现 → 定向验证 → 全量回归 → 独立审查 → Linux对照 → 提交/推送**。独立审查未过，修复后再审，不由实现者自己签“通过”。

基础命令（在仓库根执行，最终根据目标工具链确认可用）：

```text
cargo fmt --all -- --check
cargo test --workspace --no-fail-fast
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --bin wsnet --bin wsnetd
```

- Windows每次shell先加载工作区`_net/env.ps1`；不设置`sandbox_permissions`。
- 读取文本用文件工具，修改用`edit`/`write`，不通过PowerShell管道重写源文件；生成后严格UTF-8解码检查。
- 记录native工具真实退出码，不用PowerShell的stderr包装或管道尾部exit代替cargo/git结果。
- 全量通过不关闭无对应断言的需求；平台特有用例的数量可以不同，比较覆盖和结果，不把“计数完全相同”作为唯一条件。
- 新增测试必须能区分正确实现与错误实现。去掉被测逻辑仍然通过的测试不作为结项证据。
- 工作包通过后再独立提交，提交号进入验收矩阵。变更确认前不替换生产部署。

每个报告至少包含：`工作包ID、实现提交、平台/工具链、命令及exit code、关键断言、资源/目标连接观测、审查结论、遗留项`。测试计数只作为附加信息。

## 6. 实现前需要确认的选项

1. **共享nonce存储范围**：仅同机多进程，还是跨主机多实例？建议接口同时支持，先完成SQLite同机验证，再接PostgreSQL跨机；跨机缺外部环境时不得报告全T04通过。
2. **UDP服务元数据兼容性**：优先保持route由Open授权；如现有Datagram字段无法无歧义表达，能力协商后扩展，不伪造端口或隐式破坏旧端。
3. **外部验收环境**：是否允许在隔离环境准备PostgreSQL/nginx/fuzz依赖；正式配置变更另行确认。

这些选项不会阻塞P00–P03的安全与正确性返修。建议下一实施批次首先完成 **P00 + P01**，随后 **P02 + P03**；基础闭环后再进入P04的大接口重构。

## 7. 结项定义

只有在以下条件同时成立时才报告“剩余开发完成并验收通过”：

- 基线审查指出的发送/预算/nonce/UDP缺陷均有对应回归证据；
- 同会话双向恢复和实际载体fallback完整，不重新拨目标；
- UDP地址、节点与命名服务路径及生命周期完整；
- T04按明确部署范围实现真正事务登记，范围外明确拒绝；
- T01–T25逐项形成通过或原文要求的测量报告，没有把未实现写成已通过；
- 最终Windows/Linux release产物按同一实现版本验收、校验并交付。

**当前仅计划生成完成，以上工作尚未开始。**
