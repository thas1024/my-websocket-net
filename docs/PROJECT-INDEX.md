# wsnet 项目索引

按问题查阅相关章节。日常协作见 [AGENTS.md](../AGENTS.md)。命令和代码中的路径以仓库根目录为基准，链接相对本文件。

## 1. 文档

| 目的 | 入口 | 使用边界 |
| --- | --- | --- |
| 正式版下载与升级 | [发布说明](RELEASE.md#下载与校验) · [变更记录](../CHANGELOG.md) | 六个平台的压缩包、校验方法、验证范围及[停机升级](RELEASE.md#71-升级和回滚) |
| 首次使用 | [使用指南](USER-GUIDE.md#2-开始之前) · [自助注册](RELEASE.md#24-闸门与自助注册) | 配置 Hub 与客户端、验证收发、安装标准扩展和排查故障 |
| 交付结论和范围 | [当前决定](DEVELOPMENT-PLAN.md#当前决定) · [v0.3.0 交付核验](DEVELOPMENT-PLAN.md#2026-12-27-v030-交付核验) | 按提交、实际产物和平台区分验收结果 |
| 本地工程验收 | [ACCEPTANCE](ACCEPTANCE.md) | 六项检查、用例和测量范围、报告判读与发布边界 |
| 伪装专项验收契约 | [CAMO-REMEDIATION-PLAN](<CAMO-REMEDIATION-PLAN.md>)、[加固设计](<CAMO-HARDENING-PLAN.md>) | 专项判据、取证与收尾要求；旧设计须连同后续基线勘误阅读，不把计划当完成记录 |
| 伪装专项交接与证据定位 | [证据总索引](<../tmp/mitm/INDEX-20261108.md>) | 本地导航快照；沿索引读循环账、原始判定、独立复核及收据，不以索引代替裁定 |
| 历史验证性部署的身份与边界 | [f9e318a 收据](<../_net/wsnet-release-f9e318a.md>) | 仅对应那次导出树、产物与取证。放行条件见[当前决定](DEVELOPMENT-PLAN.md#当前决定) |
| 线协议、行为与 T01–T25 | [DESIGN](<DESIGN.md>) | 需求契约；已有代码/历史测试不等于完成验收 |
| 配置、ACL、部署、CLI、Forward | [USAGE](<USAGE.md>) | 操作契约 |
| 项目概要与构建入口 | [README](<../README.md>) | 项目介绍、快速使用与开发环境 |
| 交接指针 | [NEXT-STEPS](<NEXT-STEPS.md>) | 不另开独立开发清单 |
| 研究与证据边界 | [GFW-RESEARCH](<GFW-RESEARCH.md>) | 不把资料观察当项目验收 |
| 历史证据 | [计划历史](<DEVELOPMENT-PLAN-HISTORY-2026-10-02.md>)、[README 历史](<README-HISTORY-2026-10-02.md>) | 保留追溯；不是当前完成状态 |

## 2. 专题索引

### 2.1 伪装、Idle 与浏览器管理面

1. 专项契约 → 证据索引 → 相关循环账/独立复核/判定原件 → 部署收据；先区分 idle、active、reconnect 剖面，不拼接不同剖面的通过项。
2. 相位与证明：[DESIGN](<DESIGN.md>) §5.3（证明/Idle）、§6.8（padding/调度）→ [Session 引擎](<../crates/wsnet-session/src/engine.rs>)、[liability](<../crates/wsnet-session/src/liability.rs>) → Node/Hub 各自的 `hub.rs` → [浏览器会话](<../crates/wsnet-web/src/session.rs>)、[WASM 绑定](<../crates/wsnet-web/src/wasm_bindings.rs>)。
3. 门户轮询与后台：[门户](<../web/portal/main.js>) → [扩展 offscreen](<../web/extension/offscreen.js>)；头形/闸门按 Node `http.rs`、`ws.rs` 与 Hub `gate.rs`、`server.rs` 定向查找。
4. [真实二进制伪装门](<../web/e2e/test-camo-regression.cjs>)及[导出助手](<../web/e2e/lib/camo-export.cjs>)；完整专项判定器和复核证据沿索引定位。本地 h1.1 通过不外推生产 h2；门 exit 0 不等于全部延期项已关闭。

### 2.2 R06 专题（仅恢复、预算、载体相关变更时使用）

1. [Session 导出](<../crates/wsnet-session/src/lib.rs>) → [会话引擎](<../crates/wsnet-session/src/engine.rs>) → [共享预算](<../crates/wsnet-session/src/recovery_budget.rs>) → [发送核心](<../crates/wsnet-session/src/recovery_budget/submission.rs>)（实现边界及验收仍从开发账读取）。
2. Hub 接线：[session](<../crates/wsnet-hub/src/session.rs>) → [server](<../crates/wsnet-hub/src/server.rs>) → [hub](<../crates/wsnet-hub/src/hub.rs>)。
3. Node 接线：[endpoint](<../crates/wsnet-node/src/endpoint.rs>) → [carrier](<../crates/wsnet-node/src/carrier.rs>) → [hub 驱动](<../crates/wsnet-node/src/hub.rs>) → [HTTP](<../crates/wsnet-node/src/http.rs>)／[WS](<../crates/wsnet-node/src/ws.rs>)。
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
| workspace、版本/MSRV/依赖 | [Cargo.toml](<../Cargo.toml>)、[Cargo.lock](<../Cargo.lock>) |
| 守护进程／客户端／管理 CLI | [wsnet](<../bins/wsnet/src/main.rs>)（一个二进制两个角色：`wsnet hub …` 是 Hub，`wsnet run` 是客户端） |
| 常量、上限 | [wsnet-limits](<../crates/wsnet-limits/src/lib.rs>) |
| 线协议、封装 | [wsnet-protocol](<../crates/wsnet-protocol/src/lib.rs>) |
| AEAD、replay、nonce | [wsnet-crypto](<../crates/wsnet-crypto/src/lib.rs>) |
| nonce 持久/SQLite/PG 权威 | [wsnet-auth-store](<../crates/wsnet-auth-store/src/lib.rs>) |
| 操作幂等 | [wsnet-operation](<../crates/wsnet-operation/src/lib.rs>) |
| 流、credit、重排 | [wsnet-stream](<../crates/wsnet-stream/src/lib.rs>) |
| 会话及 typed message | [wsnet-session](<../crates/wsnet-session/src/lib.rs>)、[message](<../crates/wsnet-session/src/message.rs>) |
| Auth/HKDF、绑定、Datagram 去重 | [handshake](<../crates/wsnet-session/src/handshake.rs>)、[bind](<../crates/wsnet-session/src/bind.rs>)、[datagram](<../crates/wsnet-session/src/datagram.rs>) |
| 通用载体 | [wsnet-transport](<../crates/wsnet-transport/src/lib.rs>) |
| 配置解析 | [wsnet-config](<../crates/wsnet-config/src/lib.rs>) |
| 路由、目录、站点 | [wsnet-routing](<../crates/wsnet-routing/src/lib.rs>)、[wsnet-registry](<../crates/wsnet-registry/src/lib.rs>)、[wsnet-site](<../crates/wsnet-site/src/lib.rs>) |
| SOCKS5、Local Forward | [wsnet-socks](<../crates/wsnet-socks/src/lib.rs>)、[wsnet-forward](<../crates/wsnet-forward/src/lib.rs>) |
| Hub Auth/租约/关闭 | [hub](<../crates/wsnet-hub/src/hub.rs>)、[导出](<../crates/wsnet-hub/src/lib.rs>) |
| Hub TCP/UDP 出口与 relay | [dataplane](<../crates/wsnet-hub/src/dataplane.rs>)、[relay](<../crates/wsnet-hub/src/relay.rs>)、[egress](<../crates/wsnet-hub/src/egress.rs>) |
| Hub pre-auth 来源限额／Bind | [guard](<../crates/wsnet-hub/src/guard.rs>)、[bind](<../crates/wsnet-hub/src/bind.rs>)（独立实现，非 Session re-export） |
| Node 运行期、选择、监听、关闭 | [node](<../crates/wsnet-node/src/node.rs>)、[导出](<../crates/wsnet-node/src/lib.rs>) |
| 控制服务 | [wsnet-control](<../crates/wsnet-control/src/lib.rs>) |

## 4. 回归与故障测试入口

| 需要验证 | 源码入口 |
| --- | --- |
| Session 生命周期、保留/恢复、credit | [engine 内联单测](<../crates/wsnet-session/src/engine.rs>) |
| 共享预算、别名、到期、并发、watch | [recovery_budget 内联单测](<../crates/wsnet-session/src/recovery_budget.rs>) |
| 独立握手派生向量 | [handshake_vector](<../crates/wsnet-session/tests/handshake_vector.rs>) |
| Hub Auth/bind/carrier/ACL/恢复/清理 | [hub 集成套件](<../crates/wsnet-hub/tests/hub.rs>) |
| 真实 WS → SSE → POST-response 连续性 | [ws_carrier](<../crates/wsnet-node/tests/ws_carrier.rs>) |
| 全载体故障、自动期限、两端 EOF/清理 | [carrier_grace](<../crates/wsnet-node/tests/carrier_grace.rs>) |
| 丢失 uplink/tail Data/Fin 与 Resume | [recovery](<../crates/wsnet-node/tests/recovery.rs>) |
| bulk 阻塞时控制独立 | [post_lanes](<../crates/wsnet-node/tests/post_lanes.rs>) |
| Hub 重启、新流故障转移 | [supervisor](<../crates/wsnet-node/tests/supervisor.rs>)、[multi_hub_forward](<../crates/wsnet-node/tests/multi_hub_forward.rs>) |
| 真实 TLS front | [tls_front](<../crates/wsnet-node/tests/tls_front.rs>) |
| 共享线级故障注入 | [support/proxy](<../crates/wsnet-node/tests/support/proxy.rs>) |
| 协议 stub transport（不是全部真实 Hub 验收） | [support/mod](<../crates/wsnet-node/tests/support/mod.rs>) |
| live 检查脚本 | [live_ws](<../tools/live_ws.ps1>)、[live_forward](<../tools/live_forward.ps1>)、[live_udp](<../tools/live_udp.ps1>) |

## 5. 证据与清理边界

历史范围 `F20261002.1` 的 R00–R18 关闭决定保存在[开发账](DEVELOPMENT-PLAN.md)中。归档范围见[归档说明](../ARCHIVE-NOTES.md)。在仓库根目录运行 `python3 scripts/check-r11-archive.py` 可复算[历史 R11 汇总](../scripts/check-r11-archive.py)，其中 V3-1 仍为 `DEFERRED`。当前交付依据见[当前决定](DEVELOPMENT-PLAN.md#当前决定)。

- 保留源码回归、关键文档、历史快照、冻结账引用的源码/日志/SHA；`git untracked` 不表示可删除。
- 历史 R06 引用位于 `target/`，不保证本机原件仍在。2026-11-08 已核 `target/r06-dual-carrier-budget-witness.rs`、`target/r06-oldest-prefix-release-fixed.utf8.log`、`target/r06-maintenance-cleanup-plan.json` 缺失；保留历史路径供追溯，不作为当前可用证据入口，不虚构恢复内容。
- 其他旧日志（grace 还原、双载体反例、预算正例、四包回归）及清理回执由开发账定位，使用前逐项核存在性与身份；本次未全量复核历史引用。仅在新任务确需该证据时恢复归档或取得受影响门的新证据，不因缺件重做全部历史任务。
- 仅清理确认无活动所有者、路径已核验的历史 scratch fixture、空编译器残留等；不批量删除 `target`、nonce 生产数据或全部日志。依赖生成的 Rust 文件不算手写临时测试。
- `tmp/mitm/` 的判定器、循环账、独立复核与抓包多为本地 ignored 文件，不随 `git archive` 交付。交接必须说明所需证据的位置与可用性；不得以已提交源码冒充已归档证据，也不自动把抓包或敏感信息加入版本库。

## 6. 本机验证约定

workspace 声明 Rust 2021、MSRV **1.88**，以当前 `Cargo.toml`/`Cargo.lock` 为准。2026-10-20 的 MSRV 通过记录只证明当时冻结身份，不能自动覆盖当前依赖与源码。

便携工具目录为 **`../.tools/`**，环境脚本为 `../_net/env.ps1`；二者在项目根目录的上一级，不假设系统 PATH 已有 git/cargo。本机统一把 `TEMP`/`TMP`/`TMPDIR` 指到项目内 **`tmp/`**；旧 `target/rust-tmp` 留作历史路径，不移动或删除已有证据。先建目录再设变量，保留 Cargo 缓存，默认离线执行；所需工具或依赖缺失须如实报告，联网/安装按实际授权处理。

改动 `wsnet-{web,session,crypto,transport,limits}` 的 WASM 输入后，发布浏览器资产前须重建并核对 `scripts/build-wasm.sh` 的共享副本与 WASM；发布使用 `scripts/release.sh`，核对导出树内工具依赖、minifier 日志和产物身份。线格式、头形、时序、长度相关改动须按专项契约运行真实二进制伪装门（窗口至少 90 s，明确剖面），不得将 skip/DEFERRED 当 PASS。

```powershell
# 在项目根目录按需执行。
. ../_net/env.ps1
$taskScratch = Join-Path (Get-Location).Path 'tmp'
New-Item -ItemType Directory -Force -Path $taskScratch | Out-Null
$env:TEMP = $taskScratch
$env:TMP = $taskScratch
$env:TMPDIR = $taskScratch
cargo test --offline -p wsnet-session recovery_budget -- --nocapture
cargo test --offline -p wsnet-auth-store -p wsnet-session -p wsnet-hub -p wsnet-node
cargo clippy --offline -p wsnet-session --all-targets -- -D warnings
& '..\.tools\git\cmd\git.exe' diff --check -- docs/PROJECT-INDEX.md
```

PowerShell 在每个 Cargo/Git 命令结束后立即记录真实 `$LASTEXITCODE`，不要只记录整个命令串最后一条或过滤管道的状态。按实际改动选择 diff 路径。改动前读文件，修改后核对 diff；命令被终止、超时或未执行均按真实结果记录，不算通过。
