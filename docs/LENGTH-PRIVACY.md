# 可选的双向记录长度保护

原生客户端和 Hub 可以分别启用 `length-privacy`，减少相近消息因长度不同而泄露的信息。它只改变现有记录中允许的填充量。不会延迟发包、生成额外请求或改变应用字节、路由、证书校验和线协议。**v0.3.0 正式包不含此功能。**

## 启用和回退

按[构建说明](../README.md)准备环境，从仓库根目录构建。运行默认构建或只需要主代理时，可以不编入[独立模块](../crates/wsnet-length-privacy/src/lib.rs)。`hub-trust` 和 `length-privacy` 两个构建开关相互独立。

```sh
cargo build --locked -p wsnet --features length-privacy
```

客户端在已有的 `[transport]` 表中设置上行策略。若已有表头，不要重复添加。

```toml
[transport]
padding_shape = "grouped"
padding_max_bytes = 512
```

Hub 在 `server.toml` 增加下行设置。它对该 Hub 的所有会话生效，包括连接到它的浏览器。浏览器和扩展自身发出的上行记录不会继承原生客户端配置。

```toml
[server.length_privacy]
max_padding_bytes = 512
max_bytes_per_sec = 4096
```

先运行 `target/debug/wsnet check --config client.toml` 和 `target/debug/wsnet hub check --config server.toml`，通过后重启修改过的两端。不要在已运行的生产实例旁同时打开同一份独占状态文件。只启用一端时，另一端保留原策略。未编入模块的程序会拒绝显式要求该功能的配置。

回退时恢复原有客户端 `padding_shape` 和 `padding_max_bytes`，删除整个 `[server.length_privacy]` 表，再检查并重启。默认客户端为 `uniform`、上限 512 B，默认 Hub 下行不填充。切换二进制前先移除不再支持的配置。

## 能保护什么

- 分组依据为编码后的记录长度，包含元数据。上限 512 B 时，分组宽度为 128 B。比如原长 160 B 和 224 B 的记录都落在 128–255 B 组内。预算充足时，两者都在 255–640 B 中均匀选择最终长度。不同组之间的长度差异仍可能可见。
- 每条新记录的填充上限取 8–1024 B。原生客户端可以用 0 禁用。上行沿用客户端的 `decoy.max_bytes_per_sec` 共享预算。下行用单个 Hub 实例共享的 1–4096 B/s 预算，按固定的一秒窗口计费。新建连接或替换会话不会重置该预算。
- 预算不足时原样发出业务记录，长度保护随之减弱。带业务身份的 TCP 数据重传最多沿用原始填充量，并另扣本次填充预算。预算不足时省去填充，恢复额度仍按原始记录长度保守计费。所有构建都包含这项重传修复。
- 该策略不隐藏消息数量、方向、连接、目标地址或时序。分组边界、负载、合并写入、TLS 分段与预算耗尽都会影响观察结果。相邻组即便原长只差一个字节也可能使用不同区间。实际网络的抗识别和抗封锁效果仍为 `UNVERIFIED`。

## Linux 本机对照

2026-12-27，使用[回环测量脚本](../tools/measure_length_privacy.py)启动本地 Hub、原生客户端、TLS 前端和回显服务。每种设置发送 16 对 2,048 B 和 2,112 B 的消息，交替发送顺序，按字节校验回显。每对间隔 1.1 秒，测试低流量场景。96 次回显均一致。

表中次数表示在同一对里，较短的应用消息对应的 TLS 记录也较短。脚本只计每次写入到回显期间、每个方向唯一一条载荷至少 2,048 B 的 TLS 应用数据记录。缺失或多条均终止本次测量。没有并列样本。

| 设置 | 上行次数 | 下行次数 | 双向所选 TLS 记录载荷之和 |
| --- | ---: | ---: | ---: |
| 两端关闭填充 | 16/16 | 15/16 | 187,822 B |
| 默认配置 | 8/16 | 16/16 | 198,992 B |
| 双向分组 | 7/16 | 9/16 | 208,176 B |

在本次样本里，下行长度与消息大小的对应关系减弱。上行默认已使用随机填充，差一对不足以判断改善。双向分组比默认配置多 9,184 B，约 4.62%。这里的字节只覆盖表中选取的记录，不包含其他记录、握手和网络头部。次数不能换算成实际识别率。关闭填充的下行也有一次顺序反转，可见应用消息与 TLS 记录并非固定映射。

测量使用的 Linux 调试二进制 SHA-256 为 `bbe868d86f010cf18ae512de3ef067d1a43e407eef35497727da21d456bc6199`。另在相同程序上运行 90 秒空闲专项，19 项通过、0 项失败。长度熵与 ClientHello 两项跳过，自然重连间隔缺样本，均未记为通过。

## 代理功能回归

发布模式的 [R08 压力测试](../crates/wsnet-node/tests/r08_residency_fairness.rs)对两种配置共用同一套负载与断言。默认配置的两路写入合计 49,783,808 B，双向启用时为 48,743,424 B。两组各自的目标实收、回显与写入逐路一致。双向启用时的三次控制延迟为 0.576358、0.395270、0.404729 ms，全部在 100 ms 内。两组退出时剩余流和密文字节均为 0。单次结果不代表稳定吞吐量。

[恢复测试](../crates/wsnet-node/tests/recovery.rs)覆盖了首块丢失和半关闭前末块丢失。[TLS 测试](../crates/wsnet-node/tests/tls_front/length_privacy.rs)分别验证 WSS、HTTPS POST/SSE 在 4,096 B/s 和 1 B/s 下的回显。

## 复现

在 Linux 使用 Python 3.11+ 和 Node.js，以上面的构建为准。只使用仓库的本地测试证书和临时生成的节点密钥。每次运行都有随机波动。

```sh
python3 -B tools/measure_length_privacy.py target/debug/wsnet
node web/e2e/test-camo-regression.cjs --length-privacy
cargo test --locked -p wsnet-length-privacy
cargo test --locked -p wsnet-session --features length-privacy --lib typed_recovery
cargo test --locked -p wsnet-node --features length-privacy --test tls_front --test recovery --test ws_carrier -- --test-threads=1
cargo test --locked --release -p wsnet-node --features length-privacy --test r08_residency_fairness -- grouped_tcp_saturation_keeps_control_under_100ms_and_releases_to_baseline --exact --nocapture
```
