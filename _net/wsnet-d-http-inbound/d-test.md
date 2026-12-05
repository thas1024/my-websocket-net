# D 批次验证报告 — HTTP/HTTPS 入口代理（d-tester）

日期：2026-10-31　平台：Windows Server 2022 / bash (Git Bash)
项目根：C:\Users\Administrator\Desktop\workspace\my-websocket-net
角色：独立 TEST 执行者，未修改任何源码/配置/账本。

## 结论：**整体 PASS**（7/7 门通过，全部原生退出码 0，无 flaky，未重跑）

## 门 1 — 源身份：PASS（exit 0）

`git status --porcelain`（raw/01）：7 个目标文件均在改动列表：
- `?? crates/wsnet-node/src/http_inbound.rs`（新增）
- `?? crates/wsnet-node/tests/http_inbound.rs`（新增）
- `M crates/wsnet-node/src/node.rs`、`M crates/wsnet-node/src/lib.rs`、`M crates/wsnet-node/Cargo.toml`、`M crates/wsnet-config/src/lib.rs`、`M bins/wsnet/src/main.rs`

`md5sum Cargo.lock` = `27f1a808fbc0d2c57b34b30a7d0d0be1` —— 与预期**完全一致**（raw/02）。

源文件字节数与 SHA-256（raw/02）：

| 文件 | 字节 | SHA-256 |
|---|---|---|
| crates/wsnet-node/src/http_inbound.rs | 53190 | d638c7238b4549164a1b8e69e73cbb096318b5b83dca0132ae4fa15837ec1d22 |
| crates/wsnet-node/src/node.rs | 90233 | 1c77f14fea3174ea472e999fee6e959526863cf2b1683443d156e5af70eb0b4b |
| crates/wsnet-node/src/lib.rs | 4740 | 2559006578672b0c0b65019fa56b2e3f7c3a8db8052707946670124834059950 |
| crates/wsnet-node/tests/http_inbound.rs | 22453 | 094cc6968196a427358a8555156fdd880084de8aa524f32b7f1e79010edb41de |
| crates/wsnet-config/src/lib.rs | 176408 | 76bfc0e5a9c7c9933ece2644f7249221a13c9e161d6a99c0ad4db9ce4005b0b3 |
| bins/wsnet/src/main.rs | 53810 | 1af69e1cab6a1d2a676b2c62fc94a845e8d3179a7260eafcbc1e37c97ea8e165 |
| crates/wsnet-node/Cargo.toml | 2872 | 21b0130ceed5d00532ebb57563bb6d5b2948c80f040e28c5eec53a238888c8e1 |

## 门 2 — 集成测试 http_inbound：PASS（exit 0）

命令：`cargo test --offline -p wsnet-node --test http_inbound`（raw/03）
`test result: ok. 7 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.15s`
7 个用例全绿：plain-hub / direct-ip / direct-dns / self-loop 502 / no-host 400 / TLS MITM / no-SNI 拒绝。

## 门 3 — wsnet-node lib：PASS（exit 0）

命令：`cargo test --offline -p wsnet-node --lib`（raw/04）
`test result: ok. 211 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.54s`

## 门 4 — wsnet-config：PASS（exit 0）

命令：`cargo test --offline -p wsnet-config`（raw/05）
`test result: ok. 44 passed; 0 failed; ...`（lib target；doc-tests 0/0 亦通过）

## 门 5 — clippy：PASS（exit 0）

命令：`cargo clippy --offline -p wsnet-config -p wsnet-node -p wsnet --all-targets -- -D warnings`（raw/06）
0 警告，Finished dev profile in 40.72s。

## 门 6 — rustfmt --check：PASS（exit 0 ×6）

rustfmt 路径：.tools/rustup/toolchains/stable-x86_64-pc-windows-gnu/bin/，--edition 2021（raw/07）
六个文件逐一检查全部 exit=0：http_inbound.rs、node.rs、lib.rs（node）、tests/http_inbound.rs、wsnet-config/src/lib.rs、bins/wsnet/src/main.rs。

## 门 7 — 判别性抽查：PASS（3/3）

1. **plain 走真实 Hub：PASS。** `a_plain_request_is_proxied_through_the_hub_by_its_host` 使用 `spawn_rig`，其 rig 内是真实 `Hub::new(...).serve(hub_listener)`（tests/http_inbound.rs:248-285），server TOML 含三条 `[[acl]]`（connect_address，:262-277），client TOML 含 `[[servers]]`（:319-324），并在 start 后 `wait_until_ready(&node, "hub-http")`（:352）。规则 `match=["domain:localhost"], via=[]` 命中后路由语义为 `exit: FinalRoute::Server`（wsnet-routing/src/router.rs:217-224 "规则首匹配必出 Hub"），http_inbound.rs:996-999 走 `opener.open_flow(..., HubChoice::Auto)` —— 请求确实经真实 Hub 往返，断言 payload 回达（:405-410）。
2. **DNS 不读 hosts：PASS。** `the_direct_fallback_resolves_through_the_configured_dns_servers` 的解析来源是测试自建 UDP 服务器 `spawn_dns_stub`（tokio `UdpSocket::bind("127.0.0.1:0")`，手写 DNS 报文回答 A 记录，tests/http_inbound.rs:159-189），配置 `dns_servers=[stub]`、Host 为系统不可能解析的 `bypass.test`（:450-464）——回达即证明查询打到了该 stub 而非系统解析器，为「不读 hosts」契约的判别证据。
3. **自环守卫 502：PASS。** `a_direct_dial_back_to_the_proxy_itself_is_refused` 将监听端口同时设为上游端口，断言响应包含 `b"502"`（tests/http_inbound.rs:498-503；服务端 502 路径 http_inbound.rs:966-974）。

## 证据文件

- raw/01_git_status.log、raw/02_identity.log、raw/03_test_http_inbound.log、raw/04_test_lib.log、raw/05_test_config.log、raw/06_clippy.log、raw/07_rustfmt.log

## 发现的问题

无。所有门一次通过，未触发重跑；未观察到 flaky 迹象。
