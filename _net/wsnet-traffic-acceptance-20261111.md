# 2026-11-11 业务恢复与流量证据收据

本轮限定业务/受控恢复出口 **PASS**；完整伪装 **NO-GO**。同一执行者编码自检与取证，不是独立TEST/fresh REVIEW。不提交、不恢复wreq-util，不以观察项阻塞已可独立验收的功能。

## 已验证

| 出口 | 实际证据 |
| --- | --- |
| 抓包器判别修正 | 旧tap两响应只见一头，负控原生1；新9/0，含真实单TCP串行30次keepalive/30完整体、peak1 |
| 300s浏览器HTTP1基线 | 51请求/51响应/51完整体、解析错误0；POST0，不可校准POST熵阈值 |
| 生产Active原业务 | 改前120.324s/41请求，改后120.256s/41请求，全部字节一致；改后Degraded0 |
| 下行TLS形态 | 直接Edge生产H2基线1400条>5KB；原Active0条；仅SSE location非缓存16k读取后813条、最大16401B |
| 原生H2 | 1525块HEADERS独立HPACK解码、763请求头；745 Active POST/348长度/7.902bit；头在途峰值4；禁止逐跳头0、Host/authority冲突0 |
| 受控恢复 | 原认证、同一目标TCP，一次主动载体切断；2MiB下行/512KiB上行逐字节一致、半关闭；最终Ready/streams0；原生0 |
| 生产资产 | 门户JS、WASM胶水、WASM、Windows下载、扩展包5/5 HTTP200且SHA匹配；Linux直接下载SHA也匹配 |

恢复成功剖面下行16KiB/500ms、上行16KiB/500ms，收到256KiB后切断，约64.65s结束。目标端connections1/upload_equal=true；客户端仅首次认证，无切断后重认证。POST最大滚动10s为64，低于现有CC的100/10s。观察代理双端ALPN h2、出站真实Hub证书校验有效；本机任务CA仅临时Client副本，原配置SHA不变。它是明文字节直通观察代理，不能代表直连ClientHello或被动生产TLS分段。

## 保留的失败与边界

- 快负载触发ReorderOverflow（139264>131072）而Reset，符合既有容量保护；原无条件保流FAIL保留，没有扩大128KiB/256KiB或恢复预算。
- 第二剖面触发生产CC封禁600s，WAF证据显示发生在切断前0.608s；后续444/RST_STREAM1不可归因于H2头错误或恢复代码。等待自动解封，未白名单/关闭防护。不得外推Nov10旧偶发也是同一原因。
- 同路径真实Edge157 H2参考：24请求头，20个无认证fetch POST按预期404；原生伪头顺序method/scheme/authority/path，浏览器method/authority/scheme/path；原生并列同值host，浏览器无host。该对照不是Google Chrome分布验收、也不是浏览器认证业务通过；差异仍存在。
- 生产100ms控制延迟未单独测；未复现的自然载体故障不追跑，不将keepalive_requests100引发的GOAWAY0/新TCP虚报为自然会话故障样本。
- TLS浏览器指纹及wreq-util接入继续暂停，完整专项不放行。原形式判定器和历史FAIL未重写。
- 台架失败原件保留：错误分析目录导致0样本、端口复用误分组、浏览器首次APIRequestContext拒绝任务证书。后者改用真实页面fetch，不改系统信任或全局忽略证书。

## 部署与身份

Windows正式Client SHA `57f0c2460bc673509c3e6a2e49dc93bc89a93555187a45235bd22322bed38a5b`；Hub SHA `a95d0ce5b9f3de0c44da429c71d755a2da8695072ffde34f4e9ee8007ce80647`。本轮没有Rust/WASM源码或依赖改动，不重复已有效的双平台Cargo门。

仅wsnet站点精确`/api/stream`增加非缓存16k读取及合法配套buffer参数，已有960s超时保持；语法检查/平滑重载均0。备份后缀`.bak-stream-20261111-074942`；配置SHA `ceacf0aaa2553c5df5ea76c367960d8b4c714580d2edbe410a10330e86bdcd78`。未改全局keepalive_requests100、CC、防护、ACL、协议期限或恢复限额。

最终普通Client PID14104，原EXE/config、info日志，状态Ready/streams0。任务观察代理/临时Client退出，目标自然结束。默认IPC状态查询在此前启动失败后曾pipe busy，重建本任务Client后正常；不把单次台架状态问题当已定位产品故障。

## 原始证据

- `tmp/traffic-evidence-20261111/acceptance-summary.json`：总收据；`identities-final.json`：产品输入/脚本/工具身份；`final-status.*`：最终原生CLI。
- `active/`、`active-buffer/`、`direct-browser/`：原业务、原始pcap、被动TLS记录、完整TCP重组审计。
- `h2-forward/`、`browser-h2/`、`h2-side-by-side.json`：原始H2帧/HPACK与脱敏并排结果；`h2-recovery-policy/`：成功恢复双端结果；`h2-recovery*/`其他目录保留失败。
- `waf-own-ip.log`、`waf-after-policy.log`：只读WAF因果及无新增封禁证据；`assets.json`：真实生产资产SHA。
- `tmp/mitm/p0prime-20261111/`：新300s基线；`tmp/traffic-evidence-20261111/tests*`：9项解析器测试。

原始抓包、keylog、压缩认证头及本收据位于ignored本地目录，git archive不包含；不得自动加入版本库。交接需另行安全归档，并保留失败原件。
