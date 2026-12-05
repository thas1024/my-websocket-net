# 2026-11-11 Fetch 上下文与 R3 接续收据

本批 HTTP 上下文修复及本机验证性部署出口 **PASS**；完整伪装 **NO-GO**。全部为同一执行者自检，无独立TEST/fresh REVIEW、提交或正式发布。用户明确继续暂缓候选传输库接入；wreq/wreq-util 均未进入产品。

## 产品改动

Node HTTP 的 Auth、health、POST、下行 poll 和 SSE 现在采用同源脚本 Fetch 语义，与外壳导航区分。POST 有 Origin；GET 没有。Referer 只含源站根路径，不含用户名、口令、业务路径、query 或 fragment。语言与外壳一致；HTTPS/loopback 才发送 Fetch Metadata；不假声明压缩能力。

产品实现只改 `crates/wsnet-node/src/http.rs`；另有实际二进制门第16项及工具/文档。R08 两条、R14 一条旧测试诊断字符串等价内联，最后仅整理这两个测试文件的排版；断言、预算、重试、期限、取样点和测试逻辑未变。根锁仍 `15fe832776c68d8ee50938b646a1b9cb7cc1bf93445ab99b42f2de55222d0338`；Node manifest、WSS/TLS实现、Session、协议和WASM未改。

## 行为与质量

| 出口 | 结果 |
| --- | --- |
| 真实 socket 负控 | 原 Auth 缺 Fetch 上下文，原生101；修后 HTTP36/0 |
| Windows | Node库240/0，六组真实载体18/0，严格all-target Clippy、Rust1.88 all-target check、debug/release构建均0 |
| Linux Rust1.88 | 同源库240/0、六组真实载体18/0；严格all-target Clippy最终0，源码校验无漂移 |
| 原饱和控制门 | 两平台各1个用例/3样本，Windows最慢enqueue→peer15.8179ms、Linux60.990401ms，原100ms不变 |
| 实际debug Idle90s | 18请求，14 API上下文合规，maxgap72.94s，原生0 |
| 实际release Idle90s | 19请求，15 API上下文合规，maxgap53.62s，原生0；13DEFER及5/6skip保留 |
| H2观察窗口 | 120s/41请求逐字节一致；原始H2 API436头块（435POST/1GET）上下文全合规；同连接头在途峰值2 |
| 无任务观察代理窗口 | 原生Client→现有生产TLS/H2前端→Hub同机目标，120s/41请求逐字节一致；抓包两端0/kernel drop0 |
| 安装后的release | 120s/41请求逐字节一致、全Ready，最终streams0；目标端独立41次请求 |

三个成功受控窗口共123次请求。目标使用Hub已分配global IPv6，路由断言local/dev lo，仅接受Hub自身源地址，无ACL/路由改动；HTTP目标是任务fixture，不能冒称外部HTTPS站点验收。无任务观察代理不等于物理LAN直连：现有Clash/TUN路径未改变。

## R3 独立窗口结果

无任务观察代理的原生窗口：TLS上行前三长度占比 **0.322987**（原阈值≤0.60），POST完整体 **428条/252种长度**（原阈值≥20种），下行 **587条>5120B、合计9325452B、峰值16401B**（原三重阈值均满足）。TLS记录长度口径为密文payload长度，不含5字节记录头。

TLS上行熵观测6.06387bit、POST体熵7.65787bit，二者不混用；P0′可比浏览器校准未关闭，V3-1仍DEFERRED，完整R3为NOT_CLOSED。H2并发来自另一个明确标注的Active观察窗口，不能拼成一个未声明的单窗“全正常”。未制造自然重连样本；不复现的历史故障继续观察。原形式判定器与历史裁定未重写。

## 部署身份与限制

本机安装release SHA `c8fa055c2a6a140a752686cbf818477691320d2b979b85d449b3877cbf60acb5`，PID20804，原配置/info日志，最终Ready/streams0。

旧安装版备份：`C:/Users/Administrator/wsnet/wsnet.exe.bak-fetch-context-20261111-205209`，SHA `57f0c2460bc673509c3e6a2e49dc93bc89a93555187a45235bd22322bed38a5b`。配置SHA前后相同。Hub仍为已部署 `a95d0ce5…ce80647`，在线local-1；未重启Hub、未修改前端/公共下载/浏览器资产。公共下载仍属于上一部署身份，不能把本机验证性替换称为统一发布。

TLS ClientHello及H2伪头序/同值Host并列差异仍存在，按用户决定暂缓候选接入，不能宣称完整浏览器画像或完整伪装通过。隔离的无wreq-util候选实验及双平台结果仅保留供将来复用，不转成产品PASS。

## 失败保全与复用

- 新debug首个外部httpbingo窗口：前10请求字节一致，第6轮新Open返回SOCKS5 code5，原生1，58状态全Ready。原因未确认；未覆盖失败或反复追跑外站。受控目标结果不证明该外站问题已修复。
- Linux1.88初次严格lint的R08格式101、修后暴露R14格式101、keep-going收集记录均保留；仅等价诊断格式修正后最终0。末次rustfmt只折叠一条panic和一条use，格式前源存`pre-final-format/`，产品二进制与行为不受影响；有效行为门按依赖复用，未重跑未变整包。
- 独立候选实验的旧文本标签、fresh/resumed上下文混用、离线依赖与vendor配置失败、校验器fixture错误原件均保留，见实验README。最终没有产品依赖变更。

## 证据

主目录为本机ignored `tmp/camo-completion-20261111/`：`fetch-gates.json`、`fetch-control-{windows,linux}.*`、`camo-fetch*/`、`h2-fetch-local/`、`direct-fetch-local/`、`release-installed/`、`acceptance-final.json`及`identities-final.json`。Linux原件在`linux-fetch-evidence.tar.gz`，外站失败在`h2-fetch/`；源码、原生退出码与所有失败保留。

R3工具具有0样本、截断、重复完成、窗口和单位分离守卫；H2工具禁止把不同连接的串行请求相加冒充复用并发。HTTP1解析器9/0、H2在途工具5/0、R3守卫3/0。原始pcap/认证头/keylog及本收据不随git archive交付，不自动加入版本库。
