# 剩余工作与交接

## 当前执行入口（2026-12-16 更新）

唯一开发/关闭账为[开发清单 §0 当前工作树状态](<DEVELOPMENT-PLAN.md#0-当前工作树状态校验2026-10-26>)。最新同版资源自检与上批 Linux 独立核验分别见 2026-12-16 两条记录，历史归档见 2026-12-05 条目。原冻结编号 `F20261002.1`、基线 `1ebf2c7` 与 R00–R18 关闭记录均保留供追溯。原范围已按历史账关闭，不再把下文的旧缺口重新排为未实现。

截至 2026-12-05，`main` HEAD 为 `acace52`，源码、文档与筛选后的证据已全部提交并推送，工作区干净；此前「`25ace18` 加未提交工作树」仅为历史时点表述。不能继承 `af0354f` 发布身份下的全绿结论。能力接线、现存失败日志、证据缺失和后续验收门均只在唯一账维护。**NO-GO 未解除**：R11 为 ①正常 / ②正常 / ③未闭环，唯一 DEFERRED=V3-1（用户裁定维持、不放宽阈值），尚未部署到生产。归档范围与未入库项见 [ARCHIVE-NOTES.md](<../ARCHIVE-NOTES.md>)。本文件不是自动恢复开发、部署或发布。

查操作方法请读[用户指南](<USER-GUIDE.md>)、[用法契约](<USAGE.md>)及[发布说明](<RELEASE.md>)；其中历史验收清单不代表当前代码本轮已重新通过。完整依赖、范围与证据规则仍在开发清单，不另开第二份状态账。

**下文全部是历史交接，不是当前任务或完成声明。**
其中旧测试数、未实现判断和返修建议仅供追溯；已修 nonce 隔离、发送事务化、UDP 首包/截断等不重新排队实现。
较新进度原文另见[计划历史快照](<DEVELOPMENT-PLAN-HISTORY-2026-10-02.md>)及[旧 README 快照](<README-HISTORY-2026-10-02.md>)。

## 历史交接记录

写于 `1350ddb`。当时的基线：Windows 与 Linux 均 **652 passed / 0 failed**，
`cargo clippy --workspace --all-targets -- -D warnings` 干净。

此后计划里的几项已陆续完成，本文件随之更新（当时的记录见[旧 README 快照](<README-HISTORY-2026-10-02.md>)）：

- 修复计划的十二项独立审查发现（第二轮）已全部落地并有回归测试。
- **动态 `forward add/remove` 已实现**（原第 2 节第 2 条）：`ForwardManager::run`
  现在通过 starter 通道接收运行期新增的条目并真的起 listener，`wsnet` 的
  `forward add/remove/list` 落到它上面，`bins/wsnet/tests/forward_cli.rs` 钉住
  CLI 与 `[[forwards]]` 的等价性，`tools/live_forward.ps1` 用 release 二进制在
  明文 `ws` 载体上端到端跑通 8/8。
- 节点侧"`Open` 超时 → `QueryResult` → 有效结果才回 SOCKS5 success"的状态机已实现并测试
  （原第 3 节里 T05 的后半条）。

**当前基线**：Windows **682 passed / 0 failed**，clippy `-D warnings` 干净；
Linux 的最后一个记录点是 673（见 README，本轮提交后需重跑）。

---

## 1. 优先级最高：载体降级与恢复（DESIGN §6.3、§7.3；验收 T07 / T09）

这是整个计划里唯一剩下的**协议行为**工作，也是 T07/T09 被判"部分/未验证"的原因。

### 1.1 队列有界化

- **现状**：会话引擎的事件/出站通道与节点的载体合并队列没有按 §7.5 的预算设界，
  慢消费者下的行为没有断言。具体位置（写这一节时逐个查过）：

  | 位置 | 通道 |
  | --- | --- |
  | `crates/wsnet-session/src/engine.rs:303-304` | 引擎内部的 `outbound`（封好的信封）与 `events`（`SessionEvent`），经 `:249` / `:251` 暴露给驱动方；持有者是 `crates/wsnet-hub/src/session.rs` 的 `Pump` |
  | `crates/wsnet-node/src/http.rs:253-257` | 节点的载体合并队列：`uplink` / `post` / `sse` 三条，`:276` 还给 SSE 造了一个只留 sender 的通道 |
  | `crates/wsnet-node/src/http.rs:575`、`:604` | 载体侧的一次性请求/事件队列 |
  | `crates/wsnet-node/src/hub.rs:198`、`:427`、`:569`、`:630` | 命令队列、stream slot、单次 `Open` 的应答、入站流 |
  | `crates/wsnet-hub/src/dataplane.rs:115`、`:533`、`crates/wsnet-hub/src/relay.rs:185`、`:319` | 每条出口/中继流的 `SessionEvent` 汇聚通道 |

- **一个必须先知道的约束**：`SessionHandle` 的发送侧 API 是**同步**的
  （`fn send_data(&self, ...) -> Result<usize, SessionError>` 等，不返回 `Future`），
  所以不能简单把 `mpsc::unbounded_channel` 换成 `mpsc::channel` 再 `await`——
  那样会波及每一个调用方（Hub 的 HTTP handler、数据面与中继任务里都有同步发送）。
  可行方向只有两个：**(a)** 保留无界通道，但在**生产者侧**按字节/条数预算检查并拒绝
  （与 §7.5 已有的 credit 记账配合），或 **(b)** 把引擎的发送 API 改成 async，
  接受跨 crate 的接口改动。先决定走哪条路，再动手。
- **要做**：给每条通道定界（`wsnet-limits` 里已有 `CONTROL_QUEUE_BYTES`、
  `MAX_IN_FLIGHT_RECORDS`、`SESSION_WINDOW_BYTES` 等预算），并决定并记录**满了怎么办**
  （丢弃并计数、还是切断）；控制帧必须始终有出路（§7.3 要求控制队列在数据拥塞时仍可发 Reset/Resume）。
- **验收**：一个"消费者故意不读"的测试，断言数据被按预算丢弃/限速、控制帧仍能通过、
  内存不随时长增长。

### 1.2 同会话载体恢复

- **现状**：`wsnet_session::SessionHandle::send_resume` **没有任何调用方、没有任何测试**。
  WS 与 POST/SSE 之间切换时，"流从哪个 offset 继续、超过多久必须放弃"没有实现。
- **要做**：载体失效后在同一会话上重建载体，用 `Resume{stream_id, received_offset}`
  续传；恢复超过 `RECONNECT_BACKOFF_MAX_SECS`／重传超过 `RETRANSMIT_MAX_ATTEMPTS`
  必须断流而不是无限等待（T09 的原话："恢复超 10 秒/3 次重传/进程重启必须断流"）。
- **验收**：一个"载体中途断开、另一条载体接管、字节流仍然逐字节一致"的测试；
  一个"恢复超时必须 Reset 并释放"的负例；以及 T07 的"WS 黑洞时关闭背景请求、
  真实字节仍经 POST+SSE 往返"。

---

## 2. 配置/数据面收尾（DESIGN §7.6、§10）

按规模从小到大：

1. **`streams_open` 恒为 0**（`bins/wsnet` 的 `status_report`）。
   已核实的范围：`wsnet-node` 里**不存在**任何存活流计数
   （`stream_count` / `live_streams` / `active_streams` 一个都没有），
   所以这不是"接上已有数字"，而是要在流 open/close 全路径**新增计数**，
   并保证 Reset、Fin、对端消失、载体断开等**每条退出路径都减**——漏一条就会报出
   一个比 0 更糟的错数。
2. **UDP 的动态 forward 与节点侧 UDP 出口**（T25 的另一半，见第 3 节）。
3. **UDP 的 `direct`**：路由把某个 UDP 目标判为 `direct` 时，当前是
   **拒绝并记 `warn`、丢弃数据报**（`crates/wsnet-node/src/udp.rs` 的 `open_route`）。
   静默走隧道是唯一要排除的结果，所以这个拒绝是对的，但功能没实现。
   要做需要一条本地 UDP 直连 route（沿用 `serve_route` 的形状即可）。
4. **`ForwardOpener` 带上 forward 身份**：`ForwardOpener::open` 只拿到 destination，
   拿不到"这是哪条 forward"，所以"两条 `[[forwards]]` 指向同一目标但 `hub` 不同"
   无法表达，现在由 `ForwardError::AmbiguousHub` 在启动时**拒绝**。
   真正的修法是给 `open` 传 `ForwardSpec`（或至少 forward 名），
   涉及 `wsnet-forward` 与 `wsnet-node` 两侧接口。
5. **`services list` 的远端枚举**：`ServiceDirectory` 只有 `contains`、没有枚举，
   所以 CLI 现在只报本节点发布的服务，不伪造看不见的远端目录。要报全就得给
   目录加枚举（并想清楚按调用方 ACL 过滤后"应该"看见什么）。

---

## 3. 验收清单里"部分/未验证"的条目

不要重新抄一遍——看 README 的 §12 表。两条与发布门槛直接相关：

- **T04 部分**：多实例共享同一份 nonce 登记未实现（单进程持久日志已实现并测试）。
- **T05 部分**：跨载体重试、跨 Hub"结果未知不自动补做"没有测试。
  节点侧"`Open` 超时 → `QueryResult` → 等有效结果才回 SOCKS5 success"的状态机已实现并测试。

**T18 / T19 / T20 需要外部条件**，在拿到之前只能如实标注为未验证：
nginx 实机（H1/H2 复用、SSE flush、WS 升级）、TLS/UA/ALPN 组合的统计采集、
真 fuzz 工具链（现在只有 parser 单测）。

§15.6 规定的发布前置条件是 **T01–T05 / T16 全部通过**；按 §12 表，**当前不满足**。

---

## 4. 复现验证的命令

本地（Windows，工作区根 `.tools` 提供工具链，先 `. _net/env.ps1`）：

```bash
cargo test --workspace --no-fail-fast
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p wsnet
```

真进程的实机验收脚本（release 二进制、明文 `ws` 载体）现在收在 `tools/` 下：
`tools/live_ws.ps1`（SOCKS5 CONNECT + UDP 经 `ws://`）、
`tools/live_forward.ps1`（配置里的 forward + 运行期 `forward add/remove`，8 项检查）、
`tools/live_udp.ps1`（UDP ASSOCIATE 的 Hub 出口）。

Linux 实机（`root@192.168.100.71`，harness 在 `_net/remote_*.sh`，不进仓库）：

```bash
# 打包必须按提交号，不要拷工作树
git archive --format=tar.gz -o _net/wsnet_src.tar.gz <commit>
scp _net/wsnet_src.tar.gz root@192.168.100.71:/root/
ssh root@192.168.100.71 'rm -rf /root/wsnet && mkdir -p /root/wsnet && \
  tar xzf /root/wsnet_src.tar.gz -C /root/wsnet && cd /root && \
  setsid nohup bash /root/remote_test.sh > /root/test-run.log 2>&1 < /dev/null &'
```

两个已知环境坑（`_net/remote_*.sh` 里已处理）：该机 `/root/.gitconfig` 里的 SOCKS5 代理
指向一个**没有监听**的端口，cargo 会继承它，必须 `HOME=/root/nohome`；
容器内存约 1.2 GB 且 swap 被邻居占用，release 构建必须 `nohup`/`setsid` 后台跑。

---

## 5. 这套流程里踩过、值得保留的规则

- **绝不用 PowerShell 管道改写文件**（`Get-Content | Set-Content`）。它会按系统 ANSI
  代码页重新编码，把中文文档写成无效 UTF-8；症状是 diff 里 68 行同时增删。
  改文件用行级替换工具，改完用**严格** UTF-8 解码器复查
  （`new UTF8Encoding($false, $true)`）——宽容解码（`ReadAllText`）**检测不到**这个问题。
- 每个阶段都要 `cargo test --workspace --no-fail-fast` 与 clippy `-D warnings` 全绿再提交。
- 测试夹具不得复用同一个 `request_id` 表示不同操作（真实客户端不会这么做），
  也不能共用同一份临时目录/密钥文件名（并发测试会互相踩）。
- 新增 `#[cfg(test)] mod` 只能放在文件**最后**：clippy 的 `items_after_test_module`
  会拒绝其后还有条目。放不下时用自由 `#[test] fn`。
