# 本机 Client / 192.168.100.71 Hub 验收部署收据

日期：2026-11-08，Asia/Shanghai。用户明确授权部署两端并检验流量外观；沿用本次不使用独立执行者的要求。所有结果均为主 Agent 同一执行者自检。

**裁定：部署及资产身份核对成功，持续业务验收失败；流量尚不能判为正常浏览器流量，整体 NO-GO 保留。** 不能以认证 Ready、短业务字节正确或恢复 Ready 替代持续业务通过。未新增产品源码修复、未提交、未启动新的独立测试/审查。

## 1. 发布身份与实际命令

基础 HEAD：`f9e318aac3a4a238ad2cb5d14f60199e97df9252` 加工作树修复，不能用 HEAD 单独重建本次产物。冻结清单为本地 ignored `tmp/deploy-20261108/source-manifest.json`，380 文件；逐字节包为 `source.tar.gz`，SHA-256：

`ae5053995b1d3410013bc3273601dba451b97d3c6c3622fc59c648517824e429`

Windows 在当前工作树执行 `scripts/release.sh`，随后逐字节冻结；与前一自检清单的差异仅开发账及重建的三份 WASM。构建后、取证结束时清单漂移均为 0；本收据和收据入账是冻结后的管理文档，不是构建输入。

本机便携 Git 的 `usr/bin/sh.exe` 实际为 GNU Bash 5.3.15。通过导出的 `bash() { sh.exe "$@"; }` 函数运行发布脚本及其嵌套 Bash 调用；没有修改项目脚本或安装新工具。环境使用项目 `tmp/`、离线、`CARGO_BUILD_JOBS=2`、`CARGO_INCREMENTAL=0`。

- Windows 发布脚本原生退出码 **0**；WASM release 2m06s，原生 release 8m07s；`terser: yes`，398 literal(s) encrypted。日志开头的版本探针因未引用带括号的版本字符串出现语法错误；该探针不是构建步骤，后续两个脚本实际完整执行并自然退出 0，原日志保留。
- Linux：同一归档传入 `/root/wsnet-acceptance-20261108/`，归档 SHA 相等。共享旧 release 缓存；`cargo build --locked --offline --release -j 2 -p wsnet`，原生 **0**，2m45s，前后 380 文件哈希均相等。Linux 未执行完整发布脚本：使用 Windows 发布脚本生成并冻结的同源 WASM，原生部分单独 Cargo release 构建。
- Windows、Linux Cargo 串行执行；Cargo.lock SHA `15fe832776c68d8ee50938b646a1b9cb7cc1bf93445ab99b42f2de55222d0338` 未变。此前源码自检不冒称本次生产链路通过；本批因实际严重红点停止下游放行。

| 产物 | SHA-256 |
|---|---|
| Windows EXE | `a7e067b37d175ad66bbb8376bc06651571d3e4b45731ef3082ed89954d1ada4c` |
| Linux Hub | `e2d3255ce4f932e334184ef9f7f64a8291b8d15b30ed7e5ea1fbe14ef52b187d` |
| disguise ZIP | `062fc441b0cfe36d2aa8b3f1894a2c6d52e50b459cad92411e21de370752d579` |
| 三处共享 WASM | `3c161baec721d40f0973f4f63ce1049a815f05487c7ac8396b608d80edd6d4dc` |
| portal/main.js | `84184b9486b069ee0584200ec2802c9e242391564f42edb19e924d81c35bd3b4` |

## 2. 两端部署与回滚件

Hub 的 `eth0` 地址已实查为 **192.168.100.71/24**；经既有 SSH 路由连接同一主机 `pve-ubuntu`。Client 沿原配置通过真实 `https://wsnet.thas.cc:8443` TLS 前端访问它，保留证书验证，没有改 hosts 或使用本地 MITM。Hub 后端为 `127.0.0.1:18443`。

Hub 于 **21:26:05** 替换并启动，服务 `wsnet`，新 PID **418530**。停止期间旧/新 `hub check` 各 **0**，服务启动与 `/proc/<pid>/exe` 哈希终检 **0**。配置 `/etc/wsnet/server.toml` 未改，SHA `dc3e40bc4c5af924b83763978a23e970cee5e41d11fd19d2569f123f143558b3`。

以下原件均保留 `.bak-20261108-212605`：

- `/usr/local/bin/wsnet`
- `/opt/wsnet/downloads/wsnet-x86_64-pc-windows-gnu.exe`
- `/opt/wsnet/downloads/tab-helper.zip`
- `/etc/wsnet/server.toml`

具体部署脚本 `/root/wsnet-acceptance-20261108/deploy-hub.sh` 含失败 trap：停止新服务，恢复三件原产物，重启服务。本次部署阶段没有触发回滚。手动回滚须先停服务，再从上述同 stamp 备份恢复三件产物并启动；配置实际未变，不需改动 nonce 数据。

Client 安装于 `C:\Users\Administrator\wsnet\wsnet.exe`；原 EXE 和 `client.toml` 各保留 `.bak-20261108-212541`。原 all-match Mac browser-exit 规则被移除，本次使用既有 `[router] final = "server"` 走 Hub TCP 出口；原凭据、Hub 地址与监听保持。无配置 overlay；新配置 `check` **0**，新配置 SHA：

`87111e206ba4b2fdf85101ec20090d3ba02bca5dba3ca7c82a05800b1c77cf0e`

Client 在隐藏窗口运行。第一进程 PID 5820 完成 idle 后，为第二段完整 TLS 抓包受控重启一次；现进程 PID 见本地 ignored `client-v2.pid`。这次重启不计入自然重连门。恢复旧本机部署时，先停止已核实路径的此 Client 进程，再恢复同 stamp 的 EXE/config；旧配置会恢复依赖 Mac 的路由。

实际 TLS 端点返回的门户 main.js、glue、WASM、Windows 下载件和 ZIP 共 **5/5 HTTP200 且 SHA 与磁盘相同**，见 `served-assets.json`，验证命令原生 **0**。

## 3. 功能验收：持续 active 严重红点

- Client 首次认证后 Ready，**120.052 秒 idle** 前后流数 0，保持 Ready。
- 第一次 Python 自定义应用请求返回外站 HTTP402，验收 **1**；随后 Hub curl 及经 Client 的 curl 均可取同目标 HTTP200，不能据此确定 402 根因，也不将原失败覆盖。
- curl 下载 262,144 字节，SHA `d7c39e8f316f737690407835c3fb457b11cea1f47a5cee278adfefbec5e4e683`，完全符合预期。
- 初次 curl 上传回显已返回，但台架用标准 Base64 解码外站 URL-safe Base64 而失败，原生 **1**；原脚本、响应和失败结果保留。只修台架解码，再次使用同一字节/HTTP断言。
- 修正后的持续业务窗口计划 120 秒、20 轮下载/上传；实际在 **64.530 秒失败，原生 1**。已完成 **6×262,144B 下载 + 6×65,536B 上传回显**，12 次均 HTTP200、逐字节和 SHA 相等。第 7 轮应用请求 curl **56**：`schannel: server closed abruptly (missing close_notify)`。未执行余下轮次及末尾明文 HTTP 门，不能报绿。
- Client **21:42:00.030**：`no control progress; treating the carriers as a black hole`；**21:42:05.061–.065**：独立 proof scope / carrier grace 到期，session closed、pending operations unknown。
- Hub **21:42:05.460**：同一时段 `independent liability proof scope expired`。**21:42:25.274**：新认证成功。末次核对 Client Ready、streams_open=0；Hub 管理 HTTP200，online 含 `local-1`，service active。恢复 Ready 不是持续业务通过或无数据丢失证明。

上述恢复快照为 **21:47**。**22:00:02 与 22:00:33 最终复查**：Hub 服务仍 active/PID418530/运行 EXE SHA 不变，管理 HTTP200 但 `online=[]`；本机 PID9220 仍运行、status 原生0并报告 hub Ready/streams_open0。Client另在 **21:57:36** 记录 SSE carrier ended（generation2），称会话继续使用其他载体；同段 Hub journal 无新增条目。两端目录/Ready 的最终观测未对齐，尚须核对空闲租约与状态语义，不能称为两端持续稳定在线；未再次重启来覆盖该现象。

阻塞归属：真实生产 TLS/h2 载体上的控制/独立证明进展及会话生命周期。当前证据确认两端期限届满及应用连接中断，**尚未确定是何处丢失/延迟了证明**；没有把它归咎外站、nginx 缓冲、机器性能或既有 A-1 的唯一因果。下一源码修复须先固定该真实链路的必要 proof/控制进展观测和成功 active 出口；本批不更改协议、预算、阈值或 provider。

## 4. 流量外观：真实前端被动抓包 + 同站 Edge

无 MITM、无证书绕过；服务端 `eth0` 抓实际 8443 TLS，`lo` 同时抓 nginx→Hub 明文上游。两段分别留原件，不跨中间间断拼接“持续窗口”；四份 tcpdump 汇总均 kernel dropped=0。TCP 去重/序号缺口检查后才做 TLS 记录分帧，仅统计捕获到目标 SNI ClientHello 的连接；无对应 ClientHello 的连接排除，第二段一个序号缺口方向另记 excluded。独立采集超时均已结束。

| 观察 | 正常 Edge 157.0.4341.42 | 本次 Client | 结论 |
|---|---|---|---|
| ClientHello 握手消息长度 | 1,726 B | 完整 253 B；恢复 552 B | 明显不相似；此数不含 TLS record header |
| 扩展、GREASE、PQ | 18 扩展，GREASE suite/extension、`0x11ec` key share 均有 | 11 扩展，上述均无 | 被动观察者仍可区分 |
| ALPN 与实际协议 | 广告 h2/http1.1；36 个浏览器响应 0 失败、CDP 实际 h2 | 广告 h2/http1.1；真实前端日志载体 POST 为 HTTP/2.0 | 证实使用 h2，不证明浏览器指纹相同 |
| UA | 实际 headless Edge/157，原样记录 | Chrome/156 壳 | TLS 画像仍不是其宣称的浏览器画像 |
| 空闲 | 普通重载基线 47.360s | idle 120.052s、已确认连接最大观测 gap 34.998s、10 个 POST | 空闲节奏改善；不外推所有剖面 |
| 成功 active | 本次基线只普通页面重载，无合适 POST 上传基线 | 实际 active 64.530s 后严重失败 | 不能关闭 active、R3 或整体伪装 |

当前纯被动 TLS 外层 type23（包含 TLS1.3 加密握手）探索性统计：

- Edge 基线上行 19 records，长度熵 2.793bit、前3占 63.2%。这是小站普通重载的小样本，不用于调低旧阈值。
- Client idle 上行 20 records，熵 3.646bit、前3占 40.0%。
- 失败的 active 窗口上行 684 records，熵 6.030bit、前3占 35.2%；下行 1705 records，熵 4.986bit。不能把混合工作负载的 TLS 外层长度熵直接代替原 POST body 熵判据，也不能借失败短窗口关闭 R3。
- 同 active 窗口，loopback 可见 **316 个 POST /api/events**；整体上游捕获 479 请求。此观察显示载体请求形态，未把台架生成的业务量当正常浏览器基线。

三视角裁定：①被动 TLS 浏览器画像**不满足**；②已确认真实 h2及 Chrome UA，但 **h2 原始 HEADERS/HPACK/头序缺证**，不能从 nginx 翻译后的 HTTP1.1 上游头宣布通过；③idle 记录可用，成功 active/完整长度及并发门**未满足**。没有运行原 verdict.py 并捏造本批 25 项结果；旧全表 NO-GO 保留，本批只给已实际测得的结论。

## 5. 证据位置与交接

本地完整目录：`tmp/deploy-20261108/`（ignored，未随 Git 提交/归档）。原始 loopback pcap 可能含门票/认证头，仅在该本地证据目录及远端 scratch 保留，不自动加入版本库。

关键入口：

- `source-manifest.json`、`source.tar.gz`、`windows-release.log/.exit`、`remote/build.log`
- `client-install.json`、`hub-deploy.log`、`served-assets.json`
- `acceptance.json` / `acceptance.exit`：第一轮失败原结果；不是最终通过
- `business.json`、`business-curl-first.json`、`business-curl-v2.json`：三次失败各自原记录
- `client-v2.stderr.log`、`remote/capture/hub-journal.log`：两端 proof/grace 红点
- `browser-baseline.json`、`phases-final.json`、`capture-first/passive-analysis.json`、`capture-active/passive-analysis.json`
- `remote/capture/` 四份原始 pcap、各自 tcpdump 汇总、`pcap-sha256.txt`、前端日志、sanitized 上游请求索引

远端保留 `/root/wsnet-acceptance-20261108/` 及上述生产备份。当前为验收部署版本，Client/Hub 进程仍运行，在线状态差异见 §3，**不作正式发布或专项放行**。下一优先级是修复真实 active 证明/控制超时、核对最终空闲租约/状态差异，并在未改尺子的成功窗口复验；Mac 浏览器出口、≥250s/≥5次自然重连及 R4-p/provider/PQ 仍分别未关闭。

本收据位于现有 ignored `_net/`，与 `tmp/` 原始证据一样不自动进入 Git；开发账为受版本管理的状态入口。最终 `git diff --check` 原生0（LF/CRLF提示是warning），未发现残留 Cargo/tcpdump 执行者。
