# wsnet

wsnet 用一个 Rust 程序提供两种角色。服务器运行 Hub，负责节点认证、访问控制和转发。客户端运行 Node，向本机应用提供 SOCKS5 代理，也可以把获授权的远端服务映射到本地端口。

**[v0.3.0 正式版](https://github.com/thas1024/my-websocket-net/releases/tag/v0.3.0) 已发布，可用于首次部署。** Hub 和原生客户端均使用 `0.3.0`，Hub 内置的标准浏览器扩展为 `0.3.2`。从 v0.1.0 或 v0.2.0 升级须先安排停机，按[升级和回滚](docs/RELEASE.md#71-升级和回滚)成对更换两端。

## 下载与首次使用

1. 在[下载与校验](docs/RELEASE.md#下载与校验)中为服务器和客户端分别选择 Linux、Windows 或 macOS 的 x64 或 ARM64 包。对照 [SHA256SUMS](https://github.com/thas1024/my-websocket-net/releases/download/v0.3.0/SHA256SUMS) 校验压缩包，解压后运行 `wsnet --version`，应显示 `wsnet 0.3.0`。
2. 按[使用指南](docs/USER-GUIDE.md#2-开始之前)生成节点密钥并配置两端。公网部署请先核对 [TLS 要求](docs/USAGE.md#31-hub)。已有 Hub 且管理员开放了注册时，可使用[自助注册](docs/RELEASE.md#24-闸门与自助注册)。
3. 在两端分别检查配置并启动程序。以下假设 `wsnet` 已在 `PATH` 中，配置文件位于各自的当前目录。

| 位置 | 检查配置 | 启动 |
| --- | --- | --- |
| 服务器 | `wsnet hub check --config server.toml` | `wsnet hub serve --config server.toml` |
| 客户端 | `wsnet check --config client.toml` | `wsnet run --config client.toml` |

在客户端另开终端，执行 `wsnet status`。确认对应 Hub 显示 `Ready`，再按[收发检查](docs/USER-GUIDE.md#命令行)通过本机代理访问允许的目标。遇到问题请看[故障排查](docs/USER-GUIDE.md#10-连不上怎么办)。

## 验证范围

发布提交 [`ec7ee2f`](https://github.com/thas1024/my-websocket-net/commit/ec7ee2fbcf4c17405632810370d434df6abd1883) 的 [主分支 CI](https://github.com/thas1024/my-websocket-net/actions/runs/52059151469) 13 项和[发布工作流](https://github.com/thas1024/my-websocket-net/actions/runs/52059177803) 9 项全部通过。六个原生包均已核对架构、摘要和内嵌浏览器核心。Linux x64 和 Windows x64 通过端到端测试，另用下载的 Linux x64 正式包验证了首次安装、注册、收发、重启和撤销。详见[分平台验证范围](docs/RELEASE.md#验证范围)及[交付记录](docs/DEVELOPMENT-PLAN.md#当前决定)。

## 功能与使用边界

- 支持 WebSocket、HTTP POST 和 SSE。发生可恢复的载体故障时，节点可尝试恢复会话。Hub 重启会中断已有 TCP 连接，应用需要重连。多 Hub 切换只影响新连接。
- 支持 SOCKS5 TCP CONNECT、UDP ASSOCIATE、TCP/UDP 本地转发和命名服务。访问控制默认拒绝，需为调用节点明确授权。UDP 经可靠载体传输，可能产生排队延迟。
- Hub 内嵌门户、WASM 和[浏览器扩展](docs/USER-GUIDE.md#81-装扩展)。门户和扩展可在本机保存连接凭据，仅在可信设备使用。请妥善保管密钥，勿提交到仓库或写入日志。
- 原生客户端允许 TLS 1.2 静态 RSA 密钥交换，协商到该方式时缺少前向保密。请按[TLS 配置说明](docs/USAGE.md#31-hub)配置终止端，保持证书校验开启。
- 真实网络中的抗审查效果尚未验证。参见[流量包装与测量边界](docs/TRAFFIC.md)。

## 从源码构建

[工作区](Cargo.toml)声明最低 Rust 版本为 **1.88**。本次 CI 的 stable 工具链结果不能证明最低版本兼容。原生客户端使用 wreq 0.15.3。原生构建需要 C/C++ 编译器、CMake、libclang 和目标平台头文件。Windows GNU 构建还使用 [winpthreads 兼容修正](crates/wsnet-node/native/winpthreads/README.md)。

要生成包含最新门户与标准扩展的程序，请按[本地构建说明](docs/RELEASE.md#4-本地构建)先重建 WASM 和共享文件。直接运行 Cargo 会使用工作树中的现有资产。以下命令用于源码检查。

```sh
cargo fmt --all -- --check
cargo test --workspace --no-fail-fast
cargo clippy --workspace --all-targets -- -D warnings
```

## 文档入口

| 需求 | 文档 |
| --- | --- |
| 安装、配置与排障 | [使用指南](docs/USER-GUIDE.md) · [CLI 与配置参考](docs/USAGE.md) |
| 下载、升级与版本变化 | [发布说明](docs/RELEASE.md) · [变更记录](CHANGELOG.md) |
| 复现工程检查 | [本地工程验收](docs/ACCEPTANCE.md) · [设计与验收契约](docs/DESIGN.md) |
| 开发与交接 | [工作约定](AGENTS.md) · [项目索引](docs/PROJECT-INDEX.md) · [当前决定](docs/DEVELOPMENT-PLAN.md#当前决定) |
| 追溯历史 | [交接记录](docs/NEXT-STEPS.md) · [归档范围及缺失原件](ARCHIVE-NOTES.md) · [旧版 README](docs/README-HISTORY-2026-10-02.md) |

分层设计参考了 [Xray-core](https://github.com/XTLS/Xray-core)，wsnet 使用自己的线协议。

## 开源许可证

wsnet 的原创代码和文档采用双许可证（`MIT OR Apache-2.0`）。你可以选择遵循 [MIT 许可证](LICENSE-MIT) 或 [Apache 许可证 2.0](LICENSE-APACHE) 中的任意一种。

第三方代码和材料保留各自的版权声明及许可条款。例如，[winpthreads 兼容代码](crates/wsnet-node/native/winpthreads/README.md) 沿用上游的 MIT 许可证。
