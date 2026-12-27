# 原生客户端按 Hub 限定 TLS 信任

这是 v0.3.0 发布后的可选功能。已发布的 v0.3.0 不识别新字段。使用本分支的默认构建时，只有明确列出的 Hub 才会改变验证策略。Hub 服务端、会话协议、路由和转发规则均无需改动。

## 什么时候启用

如果你能通过独立可信的渠道取得 Hub 前置 TLS 服务使用的专属 CA 证书，可以将该 Hub 的信任范围限制在这些根上。这样即使另一个签发者已列入普通信任库，客户端仍会拒绝它为同一域名签发的替换证书。

| Hub 配置 | 连接时使用的信任根 |
| --- | --- |
| 未列出 | 原有的内置公共根及 `transport.extra_ca_files` |
| 列在 `transport.hub_ca_files` 中 | 仅该 Hub 列出的证书，验证失败不会再试普通信任库 |

证书链验证和服务域名匹配分别见 [RFC 5280 §6.1.1](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1.1) 和 [RFC 9525 §6](https://www.rfc-editor.org/rfc/rfc9525.html#section-6)。若同一受信 CA 仍能签发该域名的有效证书，这项设置不能区分两者。它也无法防止网络阻断、流量识别或获授权的 TLS 终止端读取外层请求。真实网络抗审查效果仍未验证。

## 配置和检查

在已有的客户端 TOML 末尾添加以下表。将 `hub-a` 替换成已有的 `[[servers]]` 中的 `hub_id`。该条目的 URL 必须使用 `https://`。

```toml
[transport.hub_ca_files]
hub-a = ["/etc/wsnet/trust/hub-a-root.pem"]
```

- 表内可列 1 至 8 个 Hub，每个 Hub 可列 1 至 8 个不同路径。建议使用绝对路径。每个文件只放一张 PEM 证书，最大 64 KiB。不要放入私钥或系统证书合集。
- 用可信渠道核对根证书并限制本机写权限。客户端启动时一次性加载全部配置。文件缺失、解析失败、重复路径、空表或目标 Hub 不符合要求都会令本次启动失败。管理页覆盖文件也不能把受保护的 Hub 改为明文 HTTP。
- 先检查，再启动。检查只核对配置和本地文件。实际证书链、主机名和有效期在握手时验证。连接后用现有转发做一次收发核对。

```sh
wsnet check --config ~/.config/wsnet/client.toml
wsnet run --config ~/.config/wsnet/client.toml
```

**轮换 CA** 时，先把旧根和新根作为两个文件同时列出，检查配置并重启客户端。切换前置证书并验证收发后，移除旧根，再检查、重启。需要恢复普通策略时，删去对应 Hub 的配置。如果它是最后一项，同时删去表头。恢复普通策略会扩大该 Hub 的信任范围。

在本机双根测试中，两张不同密钥的自签名证书使用相同主体名时，第二张未被普通信任库接受。轮换前务必实测新旧两条链。下方回退测试使用不同的根主体名，服务域名保持一致。

## 作用范围

- 原生 `wsnet run` 的 WSS 和 HTTPS POST/SSE 使用相同的信任选择。预访问、自动回退和连接池重建沿用启动时的策略。即使多个 Hub 共用 URL，每个受保护的 Hub 也有独立的 HTTP Cookie 存储。
- 某个 Hub 在握手时被拒绝，其他可用 Hub 仍可按已有路由转发。仅有的上游被拒绝时，需要恢复有效证书才能连接。
- 这项配置不改变 `wsnet enroll`、浏览器和扩展自身的信任库、背景请求、HTTP 入站或代理内应用的 TLS。若 `wsnet portal --config` 将要预填的首个 Hub 启用了该策略，命令会在读取节点密钥和打开页面之前退出。单独运行的浏览器不会继承原生策略。
- 库调用者不能将专属信任与外部注入的主传输或回退传输混用。

## 独立构建与验证

[独立模块](../crates/wsnet-hub-trust/src/lib.rs)负责加载和选择证书库，不依赖代理、会话或线协议。默认构建包含 `hub-trust` 功能，运行时按配置启用。按[构建说明](../README.md)准备环境后，可单独测试模块，也可构建完全不含该模块的主程序。

```sh
cargo test --locked -p wsnet-hub-trust
cargo test --locked -p wsnet-node --test tls_front
cargo test --locked -p wsnet-node --lib hub_trust
cargo build --locked -p wsnet --no-default-features
cargo test --locked -p wsnet-node --no-default-features --test tls_front --test multi_hub_forward --test ws_carrier
```

不含模块的程序仍接受普通配置。遇到 `hub_ca_files` 时，`check` 和 `run` 都会明确报错。恢复默认构建可运行 `cargo build --locked -p wsnet`。两种构建的默认输出路径相同。

[本机回环测试](../crates/wsnet-node/tests/tls_front/hub_trust.rs)使用临时签发者与同域名替换证书，另测域名错误和过期证书。拒绝用例要求观察到 TCP 连接、未完成 TLS 握手、未收到应用字节、没有残留会话并可重新绑定端口。正向用例核对两种载体的真实回显和多 Hub 隔离。[回退测试](../crates/wsnet-node/src/hub_trust_tests.rs)单独核对相同地址下的信任选择。
