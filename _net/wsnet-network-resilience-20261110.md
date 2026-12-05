# 网络限制场景增强收据

日期：2026-11-10，Asia/Shanghai。主Agent单执行者编码与自检；无独立TEST/fresh REVIEW、提交、生产部署或NO-GO解除。wreq-util继续暂停。范围授权与关闭状态见 `docs/DEVELOPMENT-PLAN.md`，处理决定见 `docs/DISCONNECTION-RECOVERY-PLAN.md`。

## 实现

- Node `HubTransport::rebind` 默认委托bind，既有恢复驱动改为调用rebind。
- HTTP恢复构建独立reqwest连接池，保留TLS根和gate；profile、UA/cookie、session/epoch、原会计/取消权威继续沿用。后续health取当前池。
- 旧载体任务保留自己的旧client，按既有驱动生命周期回收。没有新增故障检测、proof-only due轮换或应用请求重放；proof 2s/12s、grace/债务10s及共享预算不变。

当前driver只有发生既有恢复触发时才调用换池。如果POST持续重试而下行继续收到数据，仍可能先达到proof期限再关闭、重新认证；不能宣称所有单向停顿都会由换池救回。

## 身份和门

工作树基于 `f9e318aac3a4a238ad2cb5d14f60199e97df9252`，包含此前未提交工作。相对v2冻结清单，产品输入仅Node endpoint/http/hub三个文件变化；文档另计。`tmp/network-resilience-20261110/source-manifest.json`逐项保存380项SHA，不能据此称工作树clean。

- 新实际CLI为debug构建，SHA256 `dad57cf5ae4ca94c0511b9343fcdb2dbc82ddf9a860ad3dde7e5e09d142ae267`。
- 根锁SHA256 `15fe832776c68d8ee50938b646a1b9cb7cc1bf93445ab99b42f2de55222d0338`，未改依赖/MSRV。WASM输入未变，无需重建浏览器资产。
- keepalive旧池持续503/新TCP可用的负控运行期101；修后HTTP及私有TLS回归通过，观察新TCP身份、真实gate校验、UA/cookie、acceptance记录与后续health。
- focused恢复4/0；Node库239/0；真实carrier_grace、post_lanes、recovery、supervisor、tls_front、ws_carrier合计18/0。
- Node all-target Clippy `-D warnings`、Rust1.88 all-target check、实际二进制build、三文件rustfmt check均原生0。locked/offline、单Cargo执行者，完整命令/时间/退出码在 `gates.json`。

失败证据保留：`restricted-pool-before.*`为有效负控；`fixture-conversion-compile.*`为UTF-8编辑工具失败导致构造未转换的编译101；`gate-fixture-before-correction.*`为台架误比较原始key和Bearer的断言101。均未通过放松产品门取得绿。

真实二进制idle90s伪装门原生0、19请求/maxgap74.91s；item13 DEFER，item5/6 skip。仅在执行shell临时改变USERNAME环境变量以隔离默认IPC名，未改OS用户/DACL或产品node_id；原值finally恢复。此窗不能认证恢复连接间隔、上行尺寸熵或浏览器TLS画像。

## 正式CLI本机TLS/h2

Hub/Client都使用上述实际wsnet.exe，Node标准TLS/h2前端只转loopback HTTP1至Hub；目标也在本机。使用当前正式配置 `[transport] extra_ca_files` 校验私有CA及localhost。未修改系统信任。旧报告“CLI不支持私有CA”的说明已更正，旧helper结果保留其原身份。

端口：Hub28453、TLS28454、管理28456、SOCKS21081；独立nonce库和IPC。复用任务专用测试密钥/证书，未复制生产凭据。下列窗口保留262144B下载、65536B上传回显、20轮/6s调度、18s curl超时和最后plain HTTP断言。

| 场景 | 原始结果 |
| --- | --- |
| 健康业务 | 120.034s/41请求，原生0，全部字节一致；226状态/目录样本坏样本0 |
| 已有SOCKS流后截留所有POST交付15s | 12.228s收到EOF，两端proof期限关闭；约15.545s采到新认证后的Ready |
| 恢复后完整业务 | 120.037s/41请求，原生0，全部字节一致；226状态/目录样本坏样本0 |
| 已有SOCKS流后POST延迟5.25s | 约5.440s交付262144B/字节一致，期间Degraded，随后Ready；未观察新认证 |
| 已有SOCKS流后POST延迟8s | 约8.173s交付262144B/字节一致，期间Degraded，随后Ready；未观察新认证 |

总体采样458 Ready/19 Degraded/6 Offline，故障状态完整保留。前端实际响应均HTTP2.0，892×200、11×404；404位于注入及迟到请求阶段，不能汇报全200或仅凭状态码推断具体拒绝原因。原始前端session-error ECONNRESET也保留。最终Client Ready/streams0。

这些短断测试沿用已有恢复机制，不能据此声称本次换池被触发或是短断通过的原因；换池因果来自专门旧红→新绿回归。POST台架延迟应用交付，本地TCP仍可ACK，没有复现远端ACK丢失/RTO，不能证明远端网络问题解决。永久不可达、故障中目标释放精确时点和新Open拒绝、生产h2连接限制及完整恢复流量画像仍待验证。本次无新Linux平台门。

## 收尾及证据

核对进程路径/命令后仅停止本任务Client9492、Hub14540、前端14736。原本机Hub15204/Client8484/目标15760及已安装Client10520保留，远端Hub未操作。停止台架进程是清理，不算自然退出测试。

原件均在本机ignored `tmp/network-resilience-20261110/`，不随Git归档；本收据 `_net/` 也ignored。交付需保留这些本地证据，不自动提交抓包/密钥。

- `acceptance-summary.json`：源/产物身份、门、完整业务汇总和限制。
- `gates.json`、`*.log/*.exit`：原生质量门及失败原件。
- `camo-idle/`、`camo-invocation.json`：90s idle导出与执行环境说明。
- `live/verification.json`、`short-verification.json`、`samples.json`：长/短限制结果与两端状态。
- `live/healthy/`、`after-restriction/`：每请求字节SHA、原生退出码及完整原业务驱动。
- `live/*stderr.log`、`front.stdout.log`、`identities.json`、`process-identities.json`、`cleanup.json`：运行日志与清理身份。
