# TLS / HTTP2 隔离选型实验

2026-11-09，同一执行者自检。此目录是独立 Cargo workspace，供选型和复现；产品不依赖它。它不关闭伪装专项，不证明既有 proof/black-hole 或 Ready/目录失配已修复。

## 当前决定

**wreq 0.15.3 可继续作为 Rust 传输候选，暂不接入产品。**

- Windows GNU、Linux x86_64 均在 Rust **1.88.0** 下完成 locked/offline build 与 all-target 严格 Clippy，原生退出码均 0。两端 Rust 源码、manifest、锁文件哈希一致。
- 实际原始 ClientHello、ALPN、HTTP2 SETTINGS、连接窗口与 HEADERS/HPACK 已采集；不是 nginx 翻译后的上游请求头。
- wreq 的已测 TLS 结构和部分 h2 参数接近本机 Edge 157，但普通请求头、UA 和 HPACK 仍有差别；不能称为 Edge 157 完整画像一致。
- 实验使用的 **wreq-util 0.1.0 标注 GPL-3.0**，wreq 0.15.3 标注 Apache-2.0。包内自有代码的许可声明不改变依赖许可；该组合只在隔离台架内验证，不据此决定产品许可或分发。接入前须解决此依赖边界。
- 固定版本的预设为 Chrome 137，默认请求身份实测为 Mac/Chrome 137。本机参照是 Windows 上真实 headless Edge **157.0.4341.42**，没有覆盖 UA。curl_cffi 0.17.0 使用 Chrome 152 预设作为实验对照。
- 下载的 crates.io 元数据中，wreq 0.16.3 声明 Rust 1.98；没有用升级产品 MSRV 的方式绕过版本限制。

## 已测结果

Windows 最终窗口为 `tmp/tls-lab-20261109/capture-3/`。站点内容由同一真实 Hub 公共页面转发到 loopback TLS 台架，各探针另直接访问真实 Hub 的有效证书 HTTPS 地址。临时 CA 只传给台架客户端，不修改系统信任库。

| 维度 | 真实 Edge 157 | wreq 0.15.3 / Chrome 137 | curl_cffi 0.17.0 / Chrome 152 |
|---|---|---|---|
| ClientHello 长度，Windows 最终窗口 | 1794–1826 B | 成功握手 1754–1818 B | 成功握手 1918–1982 B |
| TLS 扩展数 / GREASE / PQ 0x11ec | 18 / 有 / 有 | 18 / 有 / 有 | 19 / 有 / 有 |
| 去 GREASE 后密码套件顺序 / group 顺序 | 参照 | 相同 | 相同 |
| 去 GREASE 后扩展集合 | 参照 | 相同 | 多出扩展 51764 |
| h2 初始 SETTINGS 顺序和值 | 参照 | 相同 | 相同 |
| h2 初始连接 WINDOW_UPDATE | 15663105 | 相同 | 相同 |
| h2 伪头顺序 | `:method,:authority,:scheme,:path` | 相同 | 相同 |
| 首个导航 HEADERS 的 HPACK 块 | 499 B | 402 B | 465 B |
| 普通头序 / 值 / UA | 参照 | 不同 | 不同 |

长度范围仅对这个独立窗口；GREASE/ECH 随机量、SNI、票据等影响长度，不能用相近长度替代完整匹配。SETTINGS 为 `[(1,65536),(2,0),(4,6291456),(6,262144)]`。所有已完成候选台架握手协商为 TLS 1.3 / h2。HPACK 由独立 Python hpack decoder 按连接状态解码；已保存原始块及解码后的有序头列表，未证明压缩策略、动态表策略或完整 HTTP2 行为等价。

| wreq 行为门 | Windows GNU / Rust 1.88 | Linux / Rust 1.88 |
|---|---|---|
| 不受信 CA / 受信 CA 但错误 hostname | 均拒绝；台架记录 TLS unknown-ca / bad-certificate alert | 均拒绝 |
| 3 个 fresh client GET | HTTP2 200 / 内容哈希相同 | HTTP2 200 / 内容哈希相同 |
| 64 KiB 分段上传和完整回显 | 16×4096 B，服务端首末到达跨度 786 ms，字节相同 | 跨度 766 ms，字节相同 |
| SSE 第一段 / 完整结束 | 3 / 1508 ms，字节和顺序相同 | 1 / 1503 ms，字节和顺序相同 |
| 丢弃下行流后继续请求 | 服务端取消计数 1→2，后续请求成功 | 0→1，后续请求成功 |
| 直接访问真实 Hub | 3 次 HTTP2 200、有效证书验证 | 3 次 HTTP2 200、有效证书验证 |

curl 的证书负控、GET、64 KiB **缓冲式** POST 回显、SSE 和取消后复用也通过；不把其 POST 测试当成流式上传证明。curl 返回的 `http_version=3` 是该 API 的 HTTP2 枚举值，不是 HTTP3。

Linux 另外保存了原始 TLS/h2 数据。`cross-platform-comparison/` 组合 Windows Edge 基线与 Linux wreq 原始记录，使用不同连接前缀；已测六个结构维度也相同。此组合仅比较实现结构，不冒称 Linux 本机浏览器或同网络的完整对照。

## 源码身份和证据

- 两端 `src/main.rs` SHA256：`6e5d35411ca6144cd50ef83bb86bf54b69251e46c351de66db51be2fd17f01ea`。
- 实验 Cargo.lock：`d0f181411c5efc0ea44036d94d221d3c6ef7e9bd27579f4ad9fd326223a16ca1`。
- Windows 探针 EXE：`871c0ce4dea1e06294e1fab95b3447399d1f3b2bc3287f5db0f682d73c8d60d2`。
- Linux 探针：`2692650112e14e7bac6cd6d45a0a087f6f66870ee508af8acad8290339b5ea00`。
- Linux 输入包：`4aad5efa0ee8689d5c2e7f56cee712a682d4ea77fb6719c10354e3a1a0bfad05`。
- 已回收 Linux 证据包：`a7b58a5b562cc0a2568906f0267e0b27431007216c5209a05266c091c7323ce8`。
- 产品根 Cargo.lock 保持 `15fe832776c68d8ee50938b646a1b9cb7cc1bf93445ab99b42f2de55222d0338`。

完整证据位于本机 ignored `tmp/tls-lab-20261109/`，未随 Git 归档：

- `windows-final-{build,clippy}.{log,exit}`，Rust 1.88 编译和严格 lint。
- `capture-3/{run-result.json,wreq-local.log,wreq-real-hub.log,curl-results.json,comparison.json,h2-headers-decoded.json}` 与原始 jsonl。
- `linux-evidence/{result.json,build-msrv-2.log,lint-msrv-2.log,capture-linux/}`。
- `cross-platform-comparison/` 的组合原始记录和解码结果。
- `*-metadata.txt`、`upstream/` 的下载包、许可与校验资料。

失败原件保留：Windows build 1–3 的 CMake/标准头缺失，build 4 的 libclang target/header 不匹配均为原生 101，build 5 及最终构建为 0；Linux 首次 build 101 是 wheel 的 `.data/platlib` 路径未映射，修正环境后 build/lint 为 0。首次 vendor 离线失败及补齐缓存后的成功日志保留。两次 SSH 长命令的远端命令已结束而本地连接未退出，核实无远端 Cargo/台架进程后仅终止对应本地 SSH；transport 的 -1 不当成 Cargo 退出码。以上平台结论来自回收的原生 `.exit` 和完整日志。

`capture-1` 没有 Rust 二进制，只有浏览器/curl，是部分观测；后续 runner 已将缺少 Rust 二进制或非零退出列为失败。`capture-2` 已有 Rust 但上传源不延迟；分段上传结论以 `capture-3` 为准。

## 复现入口与接入边界

Windows 工具链环境与实验依赖已准备时：

```powershell
./tools/tls-lab/windows-check.ps1 -Label another-check
# 使用已安装 cryptography 的 Python；curl_cffi 等仅从实验 tmp 目录加载。
python tools/tls-lab/run.py tmp/tls-lab-20261109/new-window
python tools/tls-lab/analyze.py tmp/tls-lab-20261109/new-window
```

`windows-check.ps1` 绑定本次便携 MinGW、完整 CMake 与 libclang 临时路径；不能脱离依赖准备直接当通用安装器。Linux 的 `linux-check.py` 绑定本次输入包 SHA、隔离目录和已 vendor 的依赖；`--resume` 保留失败日志并修正环境后续跑。`linux-probe.py` 使用本次临时证书和 loopback 采集器。默认不覆盖已有窗口或初始化目录。

产品映射尚未实施：`crates/wsnet-node/src/http.rs` 中 Client/证书、有限响应读取、SSE 和 owner-backed POST Body 是候选适配点；必须继续保留认证绑定、签名后字节不变、物理提交 owner/预算、取消和载体降级。`ws.rs` 使用独立的 tokio-tungstenite TLS 连接，替换 HTTP 客户端不会自动改变 WS 指纹；本实验未验证 WS、真实业务 nonce/proof、长时间背压/资源退出或完整伪装矩阵。

产品接入前要先确定可分发依赖边界和一致的画像身份，完成上述两条 TLS 路径的接口映射与受影响真实载体回归。既有 64.530 s 业务失败、Hub 900 s 会话到期候选路径及 Ready/目录失配另行定因，本实验 HTTP200 不代替其修复和验收。历史 NO-GO 保留。
