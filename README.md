# wsnet

Rust 轻量代理，采用职责分层的 workspace：消息保护、认证/replay、会话、载体、路由、SOCKS5、Local Forward、Hub/节点及管理 CLI。参考 [Xray-core](https://github.com/XTLS/Xray-core) 的分层思路，不声明线协议兼容、已验证抗封锁或完整发布验收通过。

## 当前状态与唯一开发入口

**2026-10-02 已冻结剩余账，开发状态统一以[冻结开发清单](<docs/DEVELOPMENT-PLAN.md>)为准。**

- 基线：`main` / `1ebf2c7fb6b2d1edcd487dd607c7d3149eb39e68`。
- 固定父任务 R00–R18：冻结基线及当前已关闭/待执行项统一查看清单当前状态表，不能用历史测试总数结项。
- 分组：G0 冻结 → G1 实现与安全补缺 → G2 成套功能验收 → G3 外部专项与测量 → G4 同版本双平台发布。
- 当前任务及执行顺序从清单当前状态表读取。完整依赖、子项和关闭证据见清单，不另维护第二套状态表；源码与测试按[项目索引](<AGENTS.md>)定位。
- 核心功能已有大量实现、单元与集成测试。历史 Windows/Linux 810/0、release 构建与 plain-WS 往返不等于当前最终版本 T01–T25 全验收。
- [会话引擎](<crates/wsnet-session/src/engine.rs>)的既有 T08 修改归入 R05，保留现有实现；验证与关闭状态按清单 R05 记录判断，不沿用冻结时的未验证描述。

当前确需收尾的内容包括：nonce 权威丢失/重建安全、DNS 重绑定判定性验证、动态 Hub pin/reconcile、全局 live 计数、Reset 清理、连续真实 TCP fallback、候选仲裁、全层驻留/控制时限，以及生命周期与专项验收。**P04/P06/P09 不能记为完整关闭。**

原文范围不缩成仅 plain-WS；复制 PostgreSQL HA、CDN/浏览器指纹额外 PoC 不自动升级为新必做开发。存储丢失恢复/fail-closed、标准 TLS 和原文专项验收仍保留。

## 能力与使用边界

以下是已有实现及目标能力概览，不是逐项完成声明：

- HTTPS POST、SSE 下行、WebSocket；同会话数据 fallback/Resume。
- SOCKS5 TCP CONNECT 与 UDP ASSOCIATE、TCP/UDP Local Forward、命名反向服务、受控同 Hub chain。
- 方向隔离的消息保护、认证 nonce 持久/共享登记、传输 replay 与业务幂等。
- 字节 credit、有界重排/恢复、控制预留和逐流调度；完整预算验收归 R08。
- 多 Hub 仅新连接转移，不承诺存量 socket/association 跨 Hub 迁移。
- 可配置站点/profile/背景流量；统计收益只按测量报告，不承诺不可识别。

入口默认 loopback；非 loopback 必须认证和来源 allowlist。ACL 默认拒绝、Hub/出口二次检查，每条 relay edge 都需授权。UDP 在可靠 TLS/TCP 载体中会受 HOL 影响，不能保证实时或零丢包。标准 TLS 证书校验与 PFS 不得为了通过测试关闭；密钥不得进入仓库或日志。

## 构建与验证

[工作区清单](<Cargo.toml>)声明 MSRV **1.88**。这是**由依赖图决定的**下界，不是人为提高：冻结的 `Cargo.lock` 中
`icu_collections`/`icu_normalizer_data`/`icu_properties`/`icu_properties_data` 2.3.0、`icu_provider` 2.3.1、
`icu_normalizer` 2.3.0 及 `time` 0.3.55／`time-core` 0.1.9 声明 `rust-version = "1.88"`，且依赖图内的
`edition2024` manifest（如 `block-buffer` 0.12.1、`clap` 4.6.7）在 1.75 的工具链下连解析都不成立。
最低工具链验证在 R18 执行，不能用较新 stable 构建代替。

```text
cargo fmt --all -- --check
cargo test --workspace --no-fail-fast
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --bin wsnet --bin wsnetd
```

以上是复现命令，不是本次新执行的通过结果。平台、后端门控、命令退出码及产物 SHA 应进入关闭记录。

Windows TOML 路径可用 `C:/...` 或字面串 `'C:\...'`，避免反斜杠被解释为转义。具体配置、CLI 和部署方法见[使用契约](<docs/USAGE.md>)。

## 文档与历史

- [冻结开发清单与唯一关闭账](<docs/DEVELOPMENT-PLAN.md>)：R00–R18、分组/依赖、验收映射和证据规则。
- [交接入口](<docs/NEXT-STEPS.md>)：链接到当前清单；旧交接只供追溯。
- [设计与 T01–T25 契约](<docs/DESIGN.md>)：需求来源，不代替当前完成状态。
- [用法与 Local Forward 契约](<docs/USAGE.md>)：配置、ACL、命名服务、多 Hub、TCP/UDP 生命周期。
- [GFW 资料与证据边界](<docs/GFW-RESEARCH.md>)：研究观察与项目假设分开。
- [计划历史快照](<docs/DEVELOPMENT-PLAN-HISTORY-2026-10-02.md>)及[旧 README 快照](<docs/README-HISTORY-2026-10-02.md>)：原样保存旧进度、变异验证和交接证据，旧完成判断不再作为当前账目。
