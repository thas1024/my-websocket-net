# wsnet 项目索引与工作约定

本文件是导航和稳定工作约定，不另记任务进度或批次关闭结论。路径相对于项目根目录；先按索引读入口，再在相关模块内定向搜索，不反复扫描整个工作区或 `target`。导航校订日期：2026-11-08（Asia/Shanghai）。

## 1. 权威文档：先读什么

| 目的 | 入口 | 使用边界 |
| --- | --- | --- |
| 任务范围、批次授权、关闭决定 | [DEVELOPMENT-PLAN](<docs/DEVELOPMENT-PLAN.md>) | **唯一范围与关闭账**；§0 内含多个日期的记录，先核相关批次的后续修订；F20261002.1 的 Rxx 仅按对应身份复用 |
| 伪装专项验收契约 | [CAMO-REMEDIATION-PLAN](<docs/CAMO-REMEDIATION-PLAN.md>)、[加固设计](<docs/CAMO-HARDENING-PLAN.md>) | 专项判据、取证与收尾要求；旧设计须连同后续基线勘误阅读，不把计划当完成记录 |
| 伪装专项交接与证据定位 | [证据总索引](<tmp/mitm/INDEX-20261108.md>) | 本地导航快照；沿索引读循环账、原始判定、独立复核及收据，不以索引代替裁定 |
| 最近验证性部署的身份与边界 | [f9e318a 收据](<_net/wsnet-release-f9e318a.md>) | 对应那次导出树、产物与取证；不代表当前线上实况，也不撤销 NO-GO |
| 线协议、行为与 T01–T25 | [DESIGN](<docs/DESIGN.md>) | 需求契约；已有代码/历史测试不等于完成验收 |
| 配置、ACL、部署、CLI、Forward | [USAGE](<docs/USAGE.md>) | 操作契约 |
| 项目概要与构建入口 | [README](<README.md>) | 冻结时的下一任务描述可能陈旧；当前状态以唯一账为准 |
| 交接指针 | [NEXT-STEPS](<docs/NEXT-STEPS.md>) | 不另开独立开发清单 |
| 研究与证据边界 | [GFW-RESEARCH](<docs/GFW-RESEARCH.md>) | 不把资料观察当项目验收 |
| 历史证据 | [计划历史](<docs/DEVELOPMENT-PLAN-HISTORY-2026-10-02.md>)、[README 历史](<docs/README-HISTORY-2026-10-02.md>) | 保留追溯；不是当前完成状态 |

阅读与冲突处理：

- 先核用户本轮目标和适用于该批次的较新人类授权，再查范围账与专项契约。后续修订只覆盖其明确的批次和条款，不能因日期较新就覆盖无关契约。
- 状态按“相关批次最新有效裁定 → 对应原始证据与身份 → 索引/摘要”核对。源码实现、自检、独立测试、只读审查和正式发布分别陈述；发现账与证据不一致时明确缺口，不自行宣布关闭。
- README、NEXT-STEPS、memory 和旧报告是定位线索。不得从旧快照推断当前 HEAD、dirty 状态、线上进程或模型可用性；涉及这些事实时实查。证据缺失不撤销历史决定，但不能声称已复核原件。
- R00–R18 及“三项失败→浏览器后台重连→CLI JSON”的历史关闭记录见开发账；不据旧执行顺序重开已关闭任务。伪装专项接续先读上述证据索引 §5–§7，再回到原始文件确认；已有暂停、待独立裁定或 NO-GO 的限制不得由整理文档自动解除。

## 1.1 授权与执行者

- **本次执行例外（2026-11-08，用户明确指示“本次不使用独立执行者”）**：本次剩余任务由主 Agent 串行完成复核、编码和验证，不再以独立执行者/指定子 Agent 路由作为启动门。结果须明确为同一执行者自检，不冒称独立 TEST/fresh REVIEW；契约、阈值、源码身份、证据保全和严重故障底线不变。本例外不自动约束未来批次的人员安排。
- 2026-10-26 19:19 的授权允许主 Agent 接管当时目标的编码与自检，覆盖此前 Lead-only 限制；后续批次按开发账明确沿用的授权执行。正式独立 TEST 和 fresh 只读 REVIEW 仍需不同执行者，不能由编码者的自检替代。
- 历史指定路由为显式 `provider=codex-oneapi`、`model=gpt-6-luna`。开发账 §0.6 的 D 批次记录 2026-10-31 平台拒绝该模型后，用户授权改用默认执行者；E/F 的记录明确沿用。此例外不自动外推到未授权批次。
- 委派前核对该批次授权与工具实际路由能力；工具不支持精确路由时不得用近似名称冒充，也不得静默换模。缺少适用替代授权时，说明受影响阶段并提出一次明确的执行者问题；可继续不依赖该执行者、已获授权的只读定位与交接整理，不启动依赖它的关闭或发布。
- 路由切换不取消角色独立性；运行者不因换模要求重启。此文件不要求为只读状态核对或导航文档修正启动三角色团队，也不因该类修正授权恢复产品开发。

## 1.2 稳定协作规则

1. **先定义可关闭的出口，再委派。** Lead 在开发账固定“必要契约→具体用例/观测→已有有效证据→剩余工作→归属”的映射与写域。一个批次交付完整纵向链路，不按一行 lint、两行 fixture 或报告编号拆任务；已确认的接口问题、编译/lint 清理、缺失测试一起纳入同一写域。review 新发现应先映射现有契约，只有实际新风险才补判别，不在轮尾泛化新增出口。
2. **编码责任人负责交接前自检。** 当前指定模型的编码 Agent 可以且应当运行必要的编译、changed-crate all-target lint、受影响 focused/live 用例，修完范围内问题再交接；这不替代测试 Agent 的独立验收。自检期间也必须一位写入者/一位 Cargo 执行者，Cargo 未结束不得改源/锁/账。明确的类型、import、等价 lint 和 fixture 观测时点问题允许在该批次内修复后重跑受影响命令，不为每个问题启动完整三角色新轮。
3. **按阶段保留责任人和上下文。** 编码完成并交付源码身份后交给不同执行者正式测试；冻结测试源码；最后交给新的不同执行者独立只读 review。执行者与路由按 §1.1 核定。不要每发现一个小问题就重建整个团队/重写全部设计报告。工具无法持久复用同一 Agent 时，复用同一任务、短交接与证据索引，不把角色重建变成新实现任务。
4. **测试者不编码；红点先分类，再决定停在哪。** 崩溃/wedge、认证/nonce/replay/预算、数据损坏/丢失/重复、核心 fallback、无法退出/持续泄漏等严重红点立刻停止相关下游门，不重跑未变源码。等价 lint、明确局部编译错误、fixture 基线/观测修正则返回编码责任人；其修复后测试者续接失败及受影响门，已通过且身份有效的门不全部重置。测试者不能自行改单行源码、放松断言/超时或改产品契约。范围内小修不另开全套 review；超出写域、涉及不变量/API/依赖/MSRV 的改变必须先由 Lead 更新授权。
5. **真实纵向链路优先，回归在合适的出口执行一次。** 最早可运行时就验证实际 producer→原生载体→对端字节/顺序→任务退出；单测及静态 review 不能替代此链路。已知红的必要功能不跑全套回归；相关关键门绿后执行一次出口/组末回归。功能严重红仍停止；无关风格警告不自动取消可独立、安全执行的功能诊断，但未满足的严格质量门不能报绿或关组。非严重项仅在账明确影响/绕过/owner/后续门后处置，不靠 blanket allow。
6. **证据按行为依赖复用，严禁绿门污染。** 不重复未变源码/同断言的大套件、已成立且仍相关的负控或已接受设计审查。小修后只重跑失败/受影响门；依赖改变才失效相关证据。用源码哈希、命令、原生退出码、完整汇总和必要原始日志交接；还原变异必须确认确实重编译，旧 mtime 导致的 stale artifact 结果作废。终止进程不算自然 Cargo 失败，未执行不算通过。
7. **review 按出口一次收敛；报告以阻塞为中心。** reviewer 审变更、不变量与证据映射，不重复整包历史审计；结论拆分严重阻塞、必需证据缺口、可延期建议。普通交接尽量一页：完成/剩余、写域/身份、实际门结果、阻塞及归属、证据链接；长日志另存，复杂安全证明可补附件。Lead 报告关闭出口与交付差距，不以轮数/报告数/测试总数冒充进度。相同类别返工第二次出现即调整批次/自检，不再机械追加第三个微轮。

这些是后续执行规则，不是恢复开发的指令。用户要求先复盘/改流程时，只改管理文档与任务说明；未得到继续开发请求，不新启源码批次或恢复已暂停目标。

## 2. 按变更主题阅读

### 2.1 伪装、Idle 与浏览器管理面

1. 专项契约 → 证据索引 → 相关循环账/独立复核/判定原件 → 部署收据；先区分 idle、active、reconnect 剖面，不拼接不同剖面的通过项。
2. 相位与证明：[DESIGN](<docs/DESIGN.md>) §5.3（证明/Idle）、§6.8（padding/调度）→ [Session 引擎](<crates/wsnet-session/src/engine.rs>)、[liability](<crates/wsnet-session/src/liability.rs>) → Node/Hub 各自的 `hub.rs` → [浏览器会话](<crates/wsnet-web/src/session.rs>)、[WASM 绑定](<crates/wsnet-web/src/wasm_bindings.rs>)。
3. 门户轮询与后台：[门户](<web/portal/main.js>) → [扩展 offscreen](<web/extension/offscreen.js>)；头形/闸门按 Node `http.rs`、`ws.rs` 与 Hub `gate.rs`、`server.rs` 定向查找。
4. [真实二进制伪装门](<web/e2e/test-camo-regression.cjs>)及[导出助手](<web/e2e/lib/camo-export.cjs>)；完整专项判定器和复核证据沿索引定位。本地 h1.1 通过不外推生产 h2；门 exit 0 不等于全部延期项已关闭。

### 2.2 R06 专题（仅恢复、预算、载体相关变更时使用）

1. [Session 导出](<crates/wsnet-session/src/lib.rs>) → [会话引擎](<crates/wsnet-session/src/engine.rs>) → [共享预算](<crates/wsnet-session/src/recovery_budget.rs>) → [发送核心](<crates/wsnet-session/src/recovery_budget/submission.rs>)（实现边界及验收仍从开发账读取）。
2. Hub 接线：[session](<crates/wsnet-hub/src/session.rs>) → [server](<crates/wsnet-hub/src/server.rs>) → [hub](<crates/wsnet-hub/src/hub.rs>)。
3. Node 接线：[endpoint](<crates/wsnet-node/src/endpoint.rs>) → [carrier](<crates/wsnet-node/src/carrier.rs>) → [hub 驱动](<crates/wsnet-node/src/hub.rs>) → [HTTP](<crates/wsnet-node/src/http.rs>)／[WS](<crates/wsnet-node/src/ws.rs>)。
4. 对照下节真实载体测试与开发账 R06 的正常、故障、变异、还原记录。

追踪顺序是提交核心/事务预算/typed provenance → Hub 单路由及物理提交 → Node body/WS/retry → 真实跨载体门。该路线不表示 R06 尚未完成或要求重做实现；设计通过或预算单测通过不能替代载体接入证据。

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
| 守护进程／客户端／管理 CLI | [wsnet](<bins/wsnet/src/main.rs>)（一个二进制两个角色：`wsnet hub …` 是 Hub，`wsnet run` 是客户端） |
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
- 历史 R06 引用位于 `target/`，不保证本机原件仍在。2026-11-08 已核 `target/r06-dual-carrier-budget-witness.rs`、`target/r06-oldest-prefix-release-fixed.utf8.log`、`target/r06-maintenance-cleanup-plan.json` 缺失；保留历史路径供追溯，不作为当前可用证据入口，不虚构恢复内容。
- 其他旧日志（grace 还原、双载体反例、预算正例、四包回归）及清理回执由开发账定位，使用前逐项核存在性与身份；本次未全量复核历史引用。仅在新任务确需该证据时恢复归档或取得受影响门的新证据，不因缺件重做全部历史任务。
- 仅清理确认无活动所有者、路径已核验的历史 scratch fixture、空编译器残留等；不批量删除 `target`、nonce 生产数据或全部日志。依赖生成的 Rust 文件不算手写临时测试。
- `tmp/mitm/` 的判定器、循环账、独立复核与抓包多为本地 ignored 文件，不随 `git archive` 交付。交接必须说明所需证据的位置与可用性；不得以已提交源码冒充已归档证据，也不自动把抓包或敏感信息加入版本库。

## 6. 本机验证约定

workspace 声明 Rust 2021、MSRV **1.88**，以当前 `Cargo.toml`/`Cargo.lock` 为准。2026-10-20 的 MSRV 通过记录只证明当时冻结身份，不能自动覆盖当前依赖与源码。

便携工具目录为 **`../.tools/`**，环境脚本为 `../_net/env.ps1`；二者在项目根目录的上一级，不假设系统 PATH 已有 git/cargo。本机统一把 `TEMP`/`TMP`/`TMPDIR` 指到项目内 **`tmp/`**；旧 `target/rust-tmp` 留作历史路径，不移动或删除已有证据。先建目录再设变量，保留 Cargo 缓存，默认离线执行；所需工具或依赖缺失须如实报告，联网/安装按实际授权处理。

验证分层：

- **文档导航修正**：检查 UTF-8、相对路径、历史/当前边界和限定文件 diff；不跑 Cargo、抓包或产品验收。
- **编码自检**：编译、受影响用例、changed-crate all-target 严格 lint 与改动范围格式检查。正常/故障、字节/顺序、资源退出及判别性负控按本批契约选择，不机械给每次小修追加完整矩阵。
- **批次独立验收**：按冻结的出口与源码身份交给不同 TEST/fresh REVIEW；小修仅重跑失败和行为受影响门。未满足的严格质量门如实记缺口，CI advisory 不自动等于本批通过。
- **发布验收**：按已授权平台和部署形态绑定导出树、资产、产物、原生退出码与真实链路；历史双平台或新 stable 通过不能替代当前 MSRV/平台门。产品批次关闭与正式发布分别记录，不为普通文档修改启动发布矩阵。

改动 `wsnet-{web,session,crypto,transport,limits}` 的 WASM 输入后，发布浏览器资产前须重建并核对 `scripts/build-wasm.sh` 的共享副本与 WASM；发布使用 `scripts/release.sh`，核对导出树内工具依赖、minifier 日志和产物身份。线格式、头形、时序、长度相关改动须按专项契约运行真实二进制伪装门（窗口至少 90 s，明确剖面），不得将 skip/DEFERRED 当 PASS。

```powershell
# 从项目根目录执行；下列是按需选用的命令，不是每轮必跑清单。
. ../_net/env.ps1
$taskScratch = Join-Path (Get-Location).Path 'tmp'
New-Item -ItemType Directory -Force -Path $taskScratch | Out-Null
$env:TEMP = $taskScratch
$env:TMP = $taskScratch
$env:TMPDIR = $taskScratch
cargo test --offline -p wsnet-session recovery_budget -- --nocapture
cargo test --offline -p wsnet-auth-store -p wsnet-session -p wsnet-hub -p wsnet-node
cargo clippy --offline -p wsnet-session --all-targets -- -D warnings
& '..\.tools\git\cmd\git.exe' diff --check -- AGENTS.md
```

PowerShell 在每个 Cargo/Git 命令结束后立即记录真实 `$LASTEXITCODE`，不要只记录整个命令串最后一条或过滤管道的状态。示例的 diff 路径用于本文修正，产品批次换成其实际改动路径。改动前读文件，修改后核对 diff；命令被终止、超时或未执行均按真实结果记录，不算通过。
