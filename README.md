# wsnet

Rust 分层代理，包含消息保护、认证/replay、会话与载体、路由、SOCKS5、Local Forward、Hub/节点及管理 CLI。参考 [Xray-core](https://github.com/XTLS/Xray-core) 的分层思路，不声明线协议兼容或已经验证抗封锁。

## 当前状态（2026-12-19 更新）

**原冻结计划已关闭，当前扩展版本尚未获准发布。** 本次按首次部署验收，旧测试实例可停用，无需兼容旧版。见[当前决定](docs/DEVELOPMENT-PLAN.md#当前决定)。各项结果仅适用于记录中的版本。

- 原冻结范围 `F20261002.1` 的 R00–R18 均有历史关闭决定；R18 最终关闭于 2026-10-22，发布源码身份 `af0354f`。历史结果不回溯撤销，也不自动覆盖后续扩展。
- 截至 2026-12-05，`main` HEAD 为 `acace52`，全部源码、文档、收据与筛选后的证据均已提交并推送到 `origin/main`，工作区干净。此前「`25ace18` 加未提交工作树」的描述仅为 2026-10-26 时点的历史表述，不再适用。当前扩展工作树包含单程序合并、浏览器/WASM/门户/扩展、注册/闸门/管理页及载体、配置变化。
- 运行 `python3 tools/acceptance.py` 做[本地工程验收](docs/ACCEPTANCE.md)，分别检查协议、安全、隐私、恢复、性能与数据完整性。V3-1 仅作观察。抗审查效果尚未验证，发布仍为 **NO-GO**。
- 历史 R11 汇总保留原结论（21 PASS / 3 N/A / 1 DEFERRED，延期项为 V3-1）。归档范围、未入库项与凭据离线保管位置见 [ARCHIVE-NOTES.md](<ARCHIVE-NOTES.md>)。
- 当前源码使用**一个 `wsnet` 程序、两种角色**：`wsnet run` 启动节点，`wsnet hub serve` 启动 Hub；旧 `wsnetd` 命令不再是当前工作区的构建入口。
- 长传输字节一致性、故障注入、控制延迟的早期失败已有 A1–A3 关闭记录。后续 Linux 自检与历史验收分开记录，见[开发账 §0](docs/DEVELOPMENT-PLAN.md)。运行 `python3 scripts/check-r11-archive.py` 可在临时目录复算历史 R11 汇总，不能证明当前程序已通过专项验收。
- 当前原生客户端支持 TLS 1.2 静态 RSA 密钥交换，协商到该方式时缺少前向保密。部署要求见[用法 §3.1](docs/USAGE.md#31-hub)。
- 原交付清单和部分收据的本地原件已缺失；源码已接线、测试定义存在、历史文档记录、当前实际通过必须分层阅读。详见[唯一状态账](<docs/DEVELOPMENT-PLAN.md>)。

## 已有实现与使用边界

以下列举当前源码中的能力，不是本轮运行通过声明：

- WebSocket、HTTP POST、SSE；同会话载体 fallback/Resume 和有界恢复。载体恢复、运行中节点的 Hub 重建、进程重启及浏览器后台重连是不同层级，不能混同为“任何故障都无缝恢复”。
- SOCKS5 TCP CONNECT / UDP ASSOCIATE、TCP/UDP Local Forward、命名服务、受控同 Hub chain；多 Hub 仅新连接转移，不迁移存量 socket/association。
- 方向隔离的消息保护、认证 nonce 持久/共享登记、传输 replay、业务幂等、字节 credit 和恢复预算。
- Hub 内嵌门户、WASM 和扩展。MV3 扩展支持受信任站点授权和 offscreen 后台会话。已验平台、浏览器和版本组合见[开发账 §0](docs/DEVELOPMENT-PLAN.md)。已有旧版的使用者请参考[迁移说明](docs/RELEASE.md#71-升级和回滚)。
- 可选部署闸门、自助注册、独立管理端审批/撤销；限定 HTTP 失败响应等价不是“不可识别”保证。
- 应用层 JSON/HTML/JS/CSS profile 与可选 padding；`transport.padding_max_bytes` 默认 **512 B**（`0` 关闭），包装形态不等于真实浏览器行为或抗识别证明。

入口默认 loopback；非 loopback 的认证和来源规则按具体入口配置，详见[用法契约](<docs/USAGE.md>)。ACL 默认拒绝、Hub/出口二次检查，每条 relay edge 都需授权。UDP 在可靠 TLS/TCP 载体中受 HOL 影响，不保证实时或零丢包。门户及扩展可持久化连接凭据，应仅在可信设备使用；fragment 清理不等于凭据不落盘。不得为通过测试关闭证书校验，不得把密钥提交到仓库或日志。

## 构建与使用

Node 外层载体使用固定 wreq 0.15.3（不依赖 wreq-util）。构建额外需要可用的 C/C++ 编译器、CMake 和 libclang；bindgen 必须能找到目标平台的完整头文件。Windows GNU 还会编译 [winpthreads 读锁兼容修正](crates/wsnet-node/native/winpthreads/README.md)，其他平台不链接该文件。接入验收状态见开发账。

[工作区清单](<Cargo.toml>)声明 MSRV **1.88**；旧 R18 有最低工具链记录，但当前依赖/源码变化后仍需同版本复验，较新 stable 构建不能替代 MSRV 门。

```text
cargo fmt --all -- --check
cargo test --workspace --no-fail-fast
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p wsnet

wsnet hub check --config server.toml
wsnet hub serve --config server.toml
wsnet check --config client.toml
wsnet run --config client.toml
```

以上是复现命令，**不是本轮新执行的通过结果**。门户/扩展发布还需先生成 WASM 及共享资产；直接 Cargo 构建不等于这些生成物已更新。完整单文件发布流程和平台边界见[发布说明](<docs/RELEASE.md>)，首次配置见[用户指南](<docs/USER-GUIDE.md>)。Windows TOML 路径可用 `C:/...` 或字面串 `'C:\...'`，避免反斜杠被解释为转义。

## 文档入口

- [开发清单与唯一关闭账](<docs/DEVELOPMENT-PLAN.md>)：§0 当前代码校验、证据缺口及后续门；其后保留 R00–R18 历史关闭账。
- [交接入口](<docs/NEXT-STEPS.md>)：当前入口与历史交接边界，不维护第二套状态表。
- [用户指南](<docs/USER-GUIDE.md>)：启动、配置、门户/扩展和常见问题。
- [用法契约](<docs/USAGE.md>)：CLI、配置、ACL、命名服务、多 Hub、TCP/UDP 生命周期。
- [发布说明](<docs/RELEASE.md>)：单程序、资产生成/分发、历史验收记录与尚未覆盖项。
- [变更记录](CHANGELOG.md)列出候选版本、升级限制和待验事项。
- [设计与 T01–T25](<docs/DESIGN.md>)：需求契约，不代替当前完成状态。
- [流量包装与测量边界](<docs/TRAFFIC.md>)、[浏览器客户端研究](<docs/RESEARCH-BROWSER-CLIENT.md>)、[GFW 资料](<docs/GFW-RESEARCH.md>)：实现/研究/测量证据各有边界，不构成不可识别承诺。
- [工作约定](AGENTS.md)与[模块和测试索引](docs/PROJECT-INDEX.md)。
- [计划历史快照](<docs/DEVELOPMENT-PLAN-HISTORY-2026-10-02.md>)、[旧 README 快照](<docs/README-HISTORY-2026-10-02.md>)：仅供追溯，不作为当前未实现清单。

## 开源许可证

wsnet 的原创代码和文档采用双许可证（`MIT OR Apache-2.0`）。你可以选择遵循 [MIT 许可证](LICENSE-MIT) 或 [Apache 许可证 2.0](LICENSE-APACHE) 中的任意一种。

第三方代码和材料保留各自的版权声明及许可条款。例如，[winpthreads 兼容代码](crates/wsnet-node/native/winpthreads/README.md) 沿用上游的 MIT 许可证。
