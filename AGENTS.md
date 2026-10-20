# wsnet 项目索引与工作约定

本文件是导航，不是第二份进度表。路径相对于项目根目录；先按索引读入口，再在相关模块内定向搜索，不反复扫描整个工作区或 `target`。

## 1. 权威文档：先读什么

| 目的 | 入口 | 使用边界 |
| --- | --- | --- |
| 当前任务、依赖、剩余验收、关闭证据 | [DEVELOPMENT-PLAN](<docs/DEVELOPMENT-PLAN.md>) | **唯一范围与关闭账：F20261002.1**；读当前状态表和对应 Rxx 小节 |
| 线协议、行为与 T01–T25 | [DESIGN](<docs/DESIGN.md>) | 需求契约；已有代码/历史测试不等于完成验收 |
| 配置、ACL、部署、CLI、Forward | [USAGE](<docs/USAGE.md>) | 操作契约 |
| 项目概要与构建入口 | [README](<README.md>) | 冻结时的下一任务描述可能陈旧；当前状态以唯一账为准 |
| 交接指针 | [NEXT-STEPS](<docs/NEXT-STEPS.md>) | 不另开独立开发清单 |
| 研究与证据边界 | [GFW-RESEARCH](<docs/GFW-RESEARCH.md>) | 不把资料观察当项目验收 |
| 历史证据 | [计划历史](<docs/DEVELOPMENT-PLAN-HISTORY-2026-10-02.md>)、[README 历史](<docs/README-HISTORY-2026-10-02.md>) | 保留追溯；不是当前完成状态 |

原冻结执行顺序：R02 → R07 → R06 → R08 → R13；随后 R09–R12、R14–R17，最后 R18。2026-10-08 用户明确允许保持 R06 开放、先推进 R08 等后续项：该执行依赖例外以开发账 §2 最新授权为准，当前推进 R08；不关闭或豁免 R06 风险，不放行正式交付，不授权线协议改动。已关闭项不重做；当前唯一下一项从开发账读取。一次只推进一个实现任务；新增发现先归原 Rxx。**2026-10-16 用户最新模型修订：后续新委派子 Agent 使用 `provider=deepseek-official`、`model=deepseek-flash`（显式指定）；覆盖 2026-10-15 的 gpt-6-luna 约定。正在运行的子 Agent 不打断、不重启换模，允许按原模型完成。编码、自检、正式测试、代码 review 仍交子 Agent 分角色执行；Lead 只管理目标、任务、范围账和验收决策，不亲自编码/运行 Cargo 或测试/做源码 review。已完成证据按源码身份和行为依赖复用，不因换模型重做；模型不可用不静默换路由。**编码→测试→独立只读 review 串行交接；同时只有一个写入者或一个 Cargo 执行者，Cargo 运行中不改源/锁/账。模型不可用不静默替换。诊断到足以选择实现方案就停止；同源同断言不重复大套件/同类日志/已收敛设计审查。第一期允许少量非严重 bug 记录影响/绕过/后续归属后延期；安全、数据完整性、核心 fallback、持续资源泄漏等严重故障不能放行。范围和关闭决策仍只在开发账维护。

## 1.1 Team 协作修订（2026-10-04；覆盖旧轮次的机械首红/禁止编码自检约定）

不改变用户当前指定子 Agent 模型、Lead 管理职责、独立验证与审查、安全底线或唯一关闭账；模型以 §1 的最新用户规则为准（当前新委派为 `deepseek-official/deepseek-flash`，在运行者不打断）。改变的是交付批次与交接方式：

1. **先定义可关闭的出口，再委派。** Lead 在开发账固定“必要契约→具体用例/观测→已有有效证据→剩余工作→归属”的映射与写域。一个批次交付完整纵向链路，不按一行 lint、两行 fixture 或报告编号拆任务；已确认的接口问题、编译/lint 清理、缺失测试一起纳入同一写域。review 新发现应先映射现有契约，只有实际新风险才补判别，不在轮尾泛化新增出口。
2. **编码责任人负责交接前自检。** 当前指定模型的编码 Agent 可以且应当运行必要的编译、changed-crate all-target lint、受影响 focused/live 用例，修完范围内问题再交接；这不替代测试 Agent 的独立验收。自检期间也必须一位写入者/一位 Cargo 执行者，Cargo 未结束不得改源/锁/账。明确的类型、import、等价 lint 和 fixture 观测时点问题允许在该批次内修复后重跑受影响命令，不为每个问题启动完整三角色新轮。
3. **按阶段保留责任人和上下文。** 编码完成并交付源码身份后交给不同的当前指定模型正式测试 Agent；冻结测试源码；最后交给新的不同的当前指定模型独立只读 reviewer。不要每发现一个小问题就重建整个团队/重写全部设计报告。工具无法持久复用同一 Agent 时，复用同一任务、短交接与证据索引，不把角色重建变成新实现任务。新委派必须显式使用 §1 当前路由；正在运行的旧模型成员不为换模而中断。没有该精确路由的 team 工具不得替代该路由。
4. **测试者不编码；红点先分类，再决定停在哪。** 崩溃/wedge、认证/nonce/replay/预算、数据损坏/丢失/重复、核心 fallback、无法退出/持续泄漏等严重红点立刻停止相关下游门，不重跑未变源码。等价 lint、明确局部编译错误、fixture 基线/观测修正则返回编码责任人；其修复后测试者续接失败及受影响门，已通过且身份有效的门不全部重置。测试者不能自行改单行源码、放松断言/超时或改产品契约。范围内小修不另开全套 review；超出写域、涉及不变量/API/依赖/MSRV 的改变必须先由 Lead 更新授权。
5. **真实纵向链路优先，回归在合适的出口执行一次。** 最早可运行时就验证实际 producer→原生载体→对端字节/顺序→任务退出；单测及静态 review 不能替代此链路。已知红的必要功能不跑全套回归；相关关键门绿后执行一次出口/组末回归。功能严重红仍停止；无关风格警告不自动取消可独立、安全执行的功能诊断，但未满足的严格质量门不能报绿或关组。非严重项仅在账明确影响/绕过/owner/后续门后处置，不靠 blanket allow。
6. **证据按行为依赖复用，严禁绿门污染。** 不重复未变源码/同断言的大套件、已成立且仍相关的负控或已接受设计审查。小修后只重跑失败/受影响门；依赖改变才失效相关证据。用源码哈希、命令、原生退出码、完整汇总和必要原始日志交接；还原变异必须确认确实重编译，旧 mtime 导致的 stale artifact 结果作废。终止进程不算自然 Cargo 失败，未执行不算通过。
7. **review 按出口一次收敛；报告以阻塞为中心。** reviewer 审变更、不变量与证据映射，不重复整包历史审计；结论拆分严重阻塞、必需证据缺口、可延期建议。普通交接尽量一页：完成/剩余、写域/身份、实际门结果、阻塞及归属、证据链接；长日志另存，复杂安全证明可补附件。Lead 报告关闭出口与交付差距，不以轮数/报告数/测试总数冒充进度。相同类别返工第二次出现即调整批次/自检，不再机械追加第三个微轮。

这些是后续执行规则，不是恢复开发的指令。用户要求先复盘/改流程时，只改管理文档与任务说明；未得到继续开发请求，不新启源码批次或恢复已暂停目标。

## 2. R06 优先阅读路线

1. [Session 导出](<crates/wsnet-session/src/lib.rs>) → [会话引擎](<crates/wsnet-session/src/engine.rs>) → [共享预算](<crates/wsnet-session/src/recovery_budget.rs>) → [发送核心](<crates/wsnet-session/src/recovery_budget/submission.rs>)（实现边界及验收仍从开发账读取）。
2. Hub 接线：[session](<crates/wsnet-hub/src/session.rs>) → [server](<crates/wsnet-hub/src/server.rs>) → [hub](<crates/wsnet-hub/src/hub.rs>)。
3. Node 接线：[endpoint](<crates/wsnet-node/src/endpoint.rs>) → [carrier](<crates/wsnet-node/src/carrier.rs>) → [hub 驱动](<crates/wsnet-node/src/hub.rs>) → [HTTP](<crates/wsnet-node/src/http.rs>)／[WS](<crates/wsnet-node/src/ws.rs>)。
4. 对照下节真实载体测试与开发账 R06 的正常、故障、变异、还原记录。

顺序是提交核心/事务预算/typed provenance → Hub 单路由及物理提交 → Node body/WS/retry → 真实跨载体门。设计通过或预算单测通过不能替代载体接入。现有 Hub broadcast/原始 POST 保留不是目标提交设计。

关键不变量：
- 同认证会话/方向共用 10 秒窗口、20% 常规额度及一次性 64 KiB；重绑定、重试不重置，已提交/不确定提交不退款。
- BusinessRecord（完整原始业务身份）、EnvelopeInstance（缓存密文实例）、PhysicalAttempt（物理提交）不同；复制不得泛化重封包，合法 Data recovery 保持原始身份。
- 实际提交与关闭共用 sender gate；stage/start/commit 不公开任意回调或可逃逸 ticket；通知在解锁后。WS 在 split 前包装，HTTP 签名后 body 字节不可变。
- 保持业务 FIFO；Data/Datagram/Fin/OpenResult/Ready 不得借控制车道越过前序业务。真正控制有独立预留。
- 不扩大 Hub 256 KiB flow/retention，不把本地 flush/HTTP200/Pong 当成通用认证收讫证明。不要丢弃已有 engine 修改。

## 3. 实现地图

| 职责 | 入口 |
| --- | --- |
| workspace、版本/MSRV/依赖 | [Cargo.toml](<Cargo.toml>)、[Cargo.lock](<Cargo.lock>) |
| 守护进程／管理 CLI | [wsnetd](<bins/wsnetd/src/main.rs>)、[wsnet](<bins/wsnet/src/main.rs>) |
| 常量、上限 | [wsnet-limits](<crates/wsnet-limits/src/lib.rs>) |
| 线协议、封装 | [wsnet-protocol](<crates/wsnet-protocol/src/lib.rs>) |
| AEAD、replay、nonce | [wsnet-crypto](<crates/wsnet-crypto/src/lib.rs>) |
| nonce 持久/SQLite/PG 权威 | [wsnet-auth-store](<crates/wsnet-auth-store/src/lib.rs>) |
| 操作幂等 | [wsnet-operation](<crates/wsnet-operation/src/lib.rs>) |
| 流、credit、重排 | [wsnet-stream](<crates/wsnet-stream/src/lib.rs>) |
| 会话及 typed message | [wsnet-session](<crates/wsnet-session/src/lib.rs>)、[message](<crates/wsnet-session/src/message.rs>) |
| Auth/HKDF、绑定、Datagram 去重 | [handshake](<crates/wsnet-session/src/handshake.rs>)、[bind](<crates/wsnet-session/src/bind.rs>)、[datagram](<crates/wsnet-session/src/datagram.rs>) |
| 通用载体 | [wsnet-transport](<crates/wsnet-transport/src/lib.rs>) |
| 配置解析 | [wsnet-config](<crates/wsnet-config/src/lib.rs>) |
| 路由、目录、站点 | [wsnet-routing](<crates/wsnet-routing/src/lib.rs>)、[wsnet-registry](<crates/wsnet-registry/src/lib.rs>)、[wsnet-site](<crates/wsnet-site/src/lib.rs>) |
| SOCKS5、Local Forward | [wsnet-socks](<crates/wsnet-socks/src/lib.rs>)、[wsnet-forward](<crates/wsnet-forward/src/lib.rs>) |
| Hub Auth/租约/关闭 | [hub](<crates/wsnet-hub/src/hub.rs>)、[导出](<crates/wsnet-hub/src/lib.rs>) |
| Hub TCP/UDP 出口与 relay | [dataplane](<crates/wsnet-hub/src/dataplane.rs>)、[relay](<crates/wsnet-hub/src/relay.rs>)、[egress](<crates/wsnet-hub/src/egress.rs>) |
| Hub pre-auth 来源限额／Bind | [guard](<crates/wsnet-hub/src/guard.rs>)、[bind](<crates/wsnet-hub/src/bind.rs>)（独立实现，非 Session re-export） |
| Node 运行期、选择、监听、关闭 | [node](<crates/wsnet-node/src/node.rs>)、[导出](<crates/wsnet-node/src/lib.rs>) |
| 控制服务 | [wsnet-control](<crates/wsnet-control/src/lib.rs>) |

## 4. 回归与真实故障入口（不是临时垃圾）

| 需要验证 | 源码入口 |
| --- | --- |
| Session 生命周期、保留/恢复、credit | [engine 内联单测](<crates/wsnet-session/src/engine.rs>) |
| 共享预算、别名、到期、并发、watch | [recovery_budget 内联单测](<crates/wsnet-session/src/recovery_budget.rs>) |
| 独立握手派生向量 | [handshake_vector](<crates/wsnet-session/tests/handshake_vector.rs>) |
| Hub Auth/bind/carrier/ACL/恢复/清理 | [hub 集成套件](<crates/wsnet-hub/tests/hub.rs>) |
| 真实 WS → SSE → POST-response 连续性 | [ws_carrier](<crates/wsnet-node/tests/ws_carrier.rs>) |
| 全载体故障、自动期限、两端 EOF/清理 | [carrier_grace](<crates/wsnet-node/tests/carrier_grace.rs>) |
| 丢失 uplink/tail Data/Fin 与 Resume | [recovery](<crates/wsnet-node/tests/recovery.rs>) |
| bulk 阻塞时控制独立 | [post_lanes](<crates/wsnet-node/tests/post_lanes.rs>) |
| Hub 重启、新流故障转移 | [supervisor](<crates/wsnet-node/tests/supervisor.rs>)、[multi_hub_forward](<crates/wsnet-node/tests/multi_hub_forward.rs>) |
| 真实 TLS front | [tls_front](<crates/wsnet-node/tests/tls_front.rs>) |
| 共享线级故障注入 | [support/proxy](<crates/wsnet-node/tests/support/proxy.rs>) |
| 协议 stub transport（不是全部真实 Hub 验收） | [support/mod](<crates/wsnet-node/tests/support/mod.rs>) |
| live 检查脚本 | [live_ws](<tools/live_ws.ps1>)、[live_forward](<tools/live_forward.ps1>)、[live_udp](<tools/live_udp.ps1>) |

## 5. 证据与清理边界

- 保留源码回归、关键文档、历史快照、冻结账引用的源码/日志/SHA；`git untracked` 不表示可删除。
- 预算反例 [witness](<target/r06-dual-carrier-budget-witness.rs>) 是已存档诊断，不是活动 Cargo 测试；仍需保留及相关自然失败/负控/还原日志。
- R06 快速证据入口：[release 保留修复](<target/r06-oldest-prefix-release-fixed.utf8.log>)、[release grace 还原](<target/r06-node-grace-restored-release.utf8.log>)、[双载体反例](<target/r06-dual-carrier-budget-ceiling-repeat.utf8.log>)、[预算正例](<target/r06-shared-budget-final-positive.utf8.log>)、[四包还原回归](<target/r06-shared-budget-restored-packages.utf8.log>)。判定与适用范围仍从开发账读取。
- 仅清理确认无活动所有者、路径已核验的历史 scratch fixture、空编译器残留等；不批量删除 `target`、nonce 生产数据或全部日志。依赖生成的 Rust 文件不算手写临时测试。
- 本次清理路径/字节/哈希见 [清理计划](<target/r06-maintenance-cleanup-plan.json>) 和执行后 [清理回执](<target/r06-maintenance-cleanup-receipt.json>)。

## 6. 本机验证约定

Rust 2021；MSRV **1.88**（2026-10-20 R18 裁定：由冻结 `Cargo.lock` 依赖图真实下界决定——`icu_*` 2.3.x 与 `time` 0.3.55 声明 1.88 且为 edition2024，原声明 1.75 与之冲突、`cargo +1.75` 原生失败；已用 `cargo +1.88.0 check --workspace --all-targets` exit 0 实测）。便携工具位于工作区 `.tools`（项目根目录上一级），可参考已有环境脚本 `../_net/env.ps1`；不要假设系统 PATH 已有 git/cargo。设置项目 `target/rust-tmp` 为 TEMP/TMP，避免测试 scratch 再落到项目根目录。保留 Cargo 缓存以免无谓全量重编译。

```powershell
# 从项目根目录执行；先设置便携工具环境和 TEMP/TMP。
cargo test --offline -p wsnet-session recovery_budget -- --nocapture
cargo test --offline -p wsnet-auth-store -p wsnet-session -p wsnet-hub -p wsnet-node
cargo clippy --offline -p wsnet-session --all-targets -- -D warnings
& '..\.tools\git\cmd\git.exe' diff --check
```

PowerShell 使用真实 `$LASTEXITCODE` 记录 Cargo/Git 退出码；不要把过滤输出管道的状态当测试结果。改动前读文件，修改后校验 diff；正常/故障断言、判定性变异及还原、资源与身份/退出码齐备才关闭父项。较新 stable 或历史双平台通过不能代替 R18 同实现版本、MSRV、Windows/Linux release 实际 plain-WS 与约定 TLS/nginx 门。
