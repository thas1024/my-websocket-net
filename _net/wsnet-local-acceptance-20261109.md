# 2026-11-09 本机 Hub / Client 隔离验收

本次用户要求将 Hub 和 Client 都部署本机，先避开远端传输路径。限定本机验收通过，未复现此前远端多秒停顿；这不证明全部应用缺陷已排除，也不关闭远端失败或伪装专项 NO-GO。wreq-util 继续暂缓。

## 部署

本机目录 `tmp/local-loopback-20261109-2055/` 为独立部署和 ignored 证据区。Hub/Client 都使用该目录的 `wsnet.exe`，SHA-256 `e788676b6843316f8b135dae235648b78d6951fe98a905ec60e3372598a1b9d2`，与前次 v2 部署完全相同。未改产品源码、根锁、系统证书信任、hosts、全局路由或远端部署。

| 项目 | 本机地址 / 身份 |
| --- | --- |
| Hub 载体 | `http://127.0.0.1:28443` |
| Client SOCKS5 | `127.0.0.1:21080` |
| Hub 管理 | `http://127.0.0.1:28446`，独立随机凭据在 `admin.key` |
| 本机业务目标 | `http://127.0.0.1:28081` |
| Hub / Node | `loopback-hub` / `loopback-client` |
| Client IPC | `wsnet-loopback-20261109` |
| 配置 / 状态 | `hub.toml` / `client.toml` / 独立 `auth-nonces.sqlite` |

原本机远端 Client 保持原身份和端口。验收后本次 Hub/Client 已重启为 info 日志，21:28:51 快照 Hub PID15204、Client PID8484，目标 PID15760；最新进程和日志位于 `runtime/`。PID 仅为记录时点身份。

查询本机隔离 Client：

```powershell
& 'C:\Users\Administrator\Desktop\workspace\my-websocket-net\tmp\local-loopback-20261109-2055\wsnet.exe' status --json --endpoint wsnet-loopback-20261109
```

经本机 Client→Hub 请求本机目标：

```powershell
curl.exe --noproxy "wsnet-no-bypass.invalid" --socks5-hostname 127.0.0.1:21080 --max-time 18 http://127.0.0.1:28081/
```

## 实际二进制 HTTP/1.1 验证

两个角色及业务目标均走127.0.0.1。`verify.py` 从原业务脚本定向修改目标地址、SOCKS端口及说明文字；原262144B下载、65536B上传回显、20轮/120s调度、最终普通HTTP、18s超时及逐字节断言保持。适配映射逐窗口保存，未冒称外站原驱动完全不变。

| 门 | 结果 |
| --- | --- |
| 自然 Idle 120s 后恢复 | 通过 |
| 连续三个业务窗口 | 每个41请求全HTTP200/字节相等；120.022/120.026/120.022s；各原生0 |
| 原900s自然认证寿命 | 20:59:57.227851认证，21:14:57.233419到期，21:14:59.252657重认证；认证到重认证902.024806s |
| 重认证后业务 | 41请求全HTTP200/字节相等，120.024s，原生0 |
| 状态 / 目录 / 退出 | 1739个采样；普通Idle和业务阶段无非Ready/目录不一致；最终streams_open=0 |
| 两端诊断日志 | WARN=0、Degraded状态日志=0；自然认证边界单独记录 |

总计164次业务请求成功，验证器原生0。原始结果 `verification.json`、`verify.log`、`verify.exit`、`status-samples.jsonl`；每个业务目录有独立原生退出码、事件和回显文件。自然认证边界允许正常撤出/重新绑定，未把该边界当成业务绿样本。

## TLS/h2 定向对照

当时采用 ignored 独立helper，直接链接当前产品 `wsnet-node` / `wsnet-config`，通过已有 `HttpTransportFactory::with_root_certificate` 仅给本进程添加测试CA。没有关闭证书校验或修改系统信任；此helper不是正式CLI发布件。

**2026-11-10勘误：** 原文将采用helper归因于正式CLI只能使用编译内置公共根，该判断错误。正式CLI已有 `[transport] extra_ca_files` 配置入口，Node构建时会把额外根同时接到HTTP/WS工厂。历史helper结果仍只证明其实际执行的链路，不能据此声称CLI不支持私有CA；2026-11-10增强批次补正式二进制对照。未将这次勘误冒称历史已执行CLI/h2。

形态为产品Node库→localhost TLS/HTTP2 Node.js前端→loopback真实Hub二进制→同一本机目标。独立Hub、nonce、SOCKS21081，不影响上面的认证轮换。helper单独manifest/锁，离线构建0；重跑为locked/offline0，未升级产品依赖。

最终对照 `h2-verification.json`：Idle120.089s通过；业务120.041s、41请求全部成功/字节相等、原生0；476个helper观测全Ready，采样bad=0。严格按窗口时间筛选的前端433响应全HTTP2.0/200，见 `acceptance-summary.json`。此证据不等于生产openresty完整配置验收，也不覆盖h2的900s自然轮换。

第一次helper预设300秒寿命，延迟开始后不足以稳妥覆盖完整Idle120s+业务120s；操作停止验证器/helper，随后业务连接失败curl7，已有34成功请求。`h2-attempt1/` 保留中断原件和 `classification.json`，不当产品失败或通过。唯一改动为helper观察循环600→2400次，延长台架寿命；产品时限、阈值、字节及原业务断言未变，然后完整重跑上述窗口。

验收后h2 helper/前端/临时Hub已停止；结束进程是台架清理，不声称它们自然退出0。测试验证器的原生0单独保存。

## 边界与证据

### 22:10 接续：并发与 h2 自然认证轮换

本轮复用相同EXE和已构建的h2 helper（SHA `cdde40d01e1fae45c1ebc1effad0d30b0c308ec3f00fc0a7fdf26b0abf716304`），没有改产品、依赖、根锁或资产，也没有重新跑未变源码Cargo。新证据独立保存在 `long-run/`，不覆盖前批。

| 接续门 | 实际结果 |
| --- | --- |
| 实际CLI两个并发业务窗口 | 各41请求全HTTP200/字节一致；120.024/120.026s；各原生0，共82请求 |
| TLS/h2自然Idle | 120.625s，无业务期非Ready/目录不一致 |
| 同一h2会话连续5窗口 | 5×120s，共205请求全字节通过，各原生0 |
| h2原900s寿命 | 21:52:28.086876认证，22:07:28.107639到期，22:07:30.456685重认证；到期后2.349046s、认证到重认证902.369809s |
| 重认证后h2业务 | 120.032s，41请求全HTTP200/字节一致，原生0 |
| 状态/实际协议 | 1969个h2采样；到期等待段以外1627个全Ready，窗口2545个前端响应全HTTP2.0/200 |
| 自然退出/清理 | 包装验证器自然0；现存CLI最终Ready/streams_open=0；目标Established连接0 |

本轮共328个请求通过。正常到期等待段记录为338个Ready和4个session空值；没有把正常撤出藏成全时Ready，也未要求旧会话在认证过期后继续服务。业务/普通Idle bad=0，两端WARN及Degraded日志0。TLS/h2仍为同源产品库helper和Node.js前端，不冒称正式CLI私有CA能力或生产openresty一致。

前置检查曾因启动helper后准备验证脚本用时超过160秒余量，未开始业务即原生1；证据在 `long-run/preflight-late-start/`。改为准备完所有脚本后，在同一指令里启动实例并立即验证，同一helper/断言完整执行上述门。该前置失败保留，不归因于产品。与上一轮同类台架问题一起促成启动编排修正，没有再放宽阈值或延长helper。

临时h2 Hub/helper/前端已在验收后停止；本机原验证部署Hub15204、Client8484及目标15760继续运行（PID仅属记录时点）。`long-run/cleanup.json` 单独记操作停止，不将helper的清理终止冒称自然0。当前实际部署与配置未替换，仍使用原SOCKS21080和独立IPC。

本机HTTP1和h2窗口均未复现此前远端断流，为继续定位传输路径提供对照；有限窗口不证明所有产品缺陷不存在。远端上行丢点、生产前端差异、TLS浏览器画像、完整伪装专项及正式独立验收仍未关闭。未提交或正式发布。

所有原件位于本机 ignored `tmp/local-loopback-20261109-2055/`，管理收据也在 ignored `_net/`；没有自动随Git归档。`runtime/` 是继续运行的部署日志，其余冻结日志的SHA清单另存；密钥和nonce仅在本机任务目录保留，不自动加入版本库。
