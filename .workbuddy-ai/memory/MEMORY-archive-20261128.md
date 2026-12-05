# wsnet 长期记忆（2026-11-27 第十次精简：R8 + V3-6 真 FAIL）
> 历史全文归档 `.workbuddy-ai/memory/MEMORY-archive-20261127.md`（更早 `MEMORY-archive-20261106.md`）；逐日 `YYYY-MM-DD.md`（append-only）；循环账 `tmp/mitm/loop-roundN.md`；文档/证据总索引 `tmp/mitm/INDEX-20261108.md`。此处只留跨会话规则/陷阱/当前状态，细节回归档与索引。

## 铁律
- 验收依据 `docs/CAMO-REMEDIATION-PLAN.md`；设计 `CAMO-HARDENING-PLAN.md`；关闭账 `docs/DEVELOPMENT-PLAN.md`。
- **循环协议**：修复→真实二进制≥90s 抓包→`tmp/mitm/verdict.py` 同口径重判→独立复核→缺陷清单→再修复。**先修尺子再修流量；阈值只随基线收紧，绝不放宽断言/超时/删测试换绿**。三视角全 PASS 且 DEFERRED 清零才判正常；不拼接不同剖面 PASS；原始证据不可覆盖。
- 尺子 `r3-calibrated-20261107-rev2`（25 项；PASS/FAIL/UNDETERMINED/N/A/DEFERRED/PROFILE_N/A；`--capture-profile idle|active|reconnect` 必记、N 硬门槛、② 正常硬绑 V2-9 PASS）。profile-bound 项在不匹配剖面既不 PASS 也不 FAIL（原 FAIL→PROFILE_N/A、原 PASS→DEFERRED），双重硬守卫禁止据此判正常。camo 门已同步加 `--capture-profile`（默认 idle 不变）。版本化尺子 `verdict-r4/r5/r6/r7/r8.py` 均保留，原 `verdict.py` 未动（SHA `d2a9ac5b…`）。
- **只有真实二进制 e2e 门抓到过真 bug**（gate_bearer 缺 `Bearer `→同形 404 单测全绿；V3-6 稳定重连周期）。门 `web/e2e/test-camo-regression.cjs`（挂 `web/e2e/run.sh:35`，`CAMO_DUMP=1`，`CAMO_SECS≥90`）；线格式改动必配此门。`CAMO_EXPORT_DIR` 导出 wire/http/clienthello（TLS server 前纯 TCP tee）。测 `/ws` 的 `?gate=` 必须真实 WS upgrade 探针（只 101 能证明放行）。

## 已完成基线（勿重开）
- C1/C2：UA 钉 Chrome156（`[transport] user_agent` 可配）；壳单次加载；gate=`Authorization: Bearer <HMAC 派生令牌>`（`wsnet-crypto::gate_token` 唯一出处）；BindProof=`Cookie: session=<base64(89B)>`（hub/session 两份 bind.rs 逐字节相同）；ETag/304 + `Set-Cookie: sid=` + cookie 罐。**Hub 与客户端无兼容、必须同批升级**。
- R1-d：`/enter` 303 fragment 改 HMAC 票据 `enter_ticket`（TTL 24h、非一次性=adjudicated risk）；门户零结构改动只换值；过期同形 404 不可自动检测，只提示+重入链接，**勿改自动跳转**。
- R3-a：`padding_max_bytes` 默认 512（`0` 关），生产点 `engine.rs::encode_record()`，受 `ExtraBudget` 4096 B/s 门控；`WebRecords` 在 512 上限恒返 0、默认 `Uniform`。别切 `padding_shape=web`（=关填充）。padding 在 AEAD 密文内（`Record::encode()`→`submission.rs:1491`→`envelope.rs:117-143` ChaCha20Poly1305），①②③ 只见随机化长度，无人能剥离。R3-c「改 record 格式」已被复核 §7 撤销。
- R2：attestor 收 `LiabilityPing` **无条件**应答（Node `hub.rs:2805`/Hub `2934`/wasm `322`）→只拉长 issuance 不会断连。三个 challenger（Node/Hub supervisor/浏览器 `wsnet-web/session.rs::tick`）须同批加相位门；Idle 保活用 legacy `Ping`（空 metadata）。相位判据 `SessionEvent::is_business_activity()` 排除 control（Ping/Pong/Progress/liability/StateChanged/Dropped/PeerList/Bye）；解耦靠加相位条件不改数值（20 s keepalive 仅 Active、黑洞判定 `!idle`、500 ms stall tick 复用 45–75 s 抖动）；**两个 250 ms 驱动周期绝对不动**（505 ms 容差）。

## 关键陷阱
- 手拼 HTTP 别 `.trim_end()` helper 的 `\r\n`（吃头终止空行→hyper 静默挂起）；三段探针+`escape_ascii()` dump。`BadField.expected` 是 `&'static str`；base64 需 `use base64::Engine as _;`。
- `browser_lead()` 必须是**首个** `.headers()`（注入 UA-CH；显式 Host 仅 IP/localhost/`*.localhost`，生产 DNS 不走）；**不发 accept-encoding**（reqwest 无解压 feature）、**不发 Connection**（h2 禁，RFC 9113 §8.2.2）。`GATE_REALM="restricted"`。
- **h2 双头（11-21 已修产品）**：生产前置 OpenResty `http2 on`，Hub 自身只 loopback h1.1；本地 MITM 无 ALPN→只 h1.1，**头形结论绝不外推 h2/HPACK**。修前 18 帧 host+:authority 18/18（R5 FAIL）；用户「授权」后 `http.rs::needs_explicit_h1_host()` 只对 IP/localhost 注入 Host、DNS 由 h2 生成 :authority→V2-9 PASS。残留：真实域名 h1.1 回退 host 首行 0/20（待裁决立项），别改回 h1.1 反代。
- **CH 画像**：Edge156 同进程 3 连接=3 JA3→**撤销「JA3 收敛到 1」**；尺寸 **1718–2125 B**（36 样本）/18–19 扩展/GREASE/0x11ec PQ；host 首行 7/7、max_idle 59–60 s、大响应 16401 B。R6 出现 1710 B FAIL 未下调阈值；补采 54 条 Edge158 仍 min 1718→**1718 是 15 套件 cipher 表结构下沿**，补样路径走不通。用户裁 **B**：`browser_tls.rs::cipher_list` 补回 4 静态 RSA（0x009c/9d/002f/35），**牺牲 TLS1.2 PFS、推翻 T19**，CH 回落 `[1782,1782,2085]` 转 PASS；下限 1718 勿动、收据 `_net/wsnet-decision-b-r7-20261124.md`。`test-native-tls-policy.cjs` 的 static-rsa 断言是 T19 编码、未改、不在门链，今后 FAIL 属预期。
- R4 事实纠错：rustls 0.23.45 官方**有** PQ 与 `order_seed` 扩展随机化，是项目 `default-features=false+ring` 关掉的；卡点无 custom-extension API。R4-p 切 provider 需联网+cmake，**待用户裁决**勿擅自触发。P0-1：5/5 SOCKS 502 真因是出口节点离线，非旧客户端。
- **ACL 多余字段=死规则**（`AclTable::matches` 对非 None 字段 AND）。放通公网用不带 host_cidr 的 allow；fake-ip 需显式 CIDR。`carrier_fault` 全量并行 `a_bodyless_http_200…` 是**负载敏感 flake**，单跑 14 s 过，按 §8.4 不许放宽超时。
- **导出树 minifier 静默降级**：`scripts/extension-variant.mjs` 的 `loadModule()` 回退写死 `ROOT/../.tools/node-tools/node_modules`，git archive 展开到 `tmp/export-*` 解析不到→terser/acorn 缺失但不报错、产出未压缩 zip（764325 vs 680990 B），release.sh 无 fail-fast。发布前必查 `terser: yes` 且 `strings: N literal(s) encrypted` 的 N>0、核 zip md5。补相对位置依赖即可修，**别改源码身份**。
- **exe 字节差≠源码差**：`crates/wsnet-hub/build.rs:63-67` 注入 `WSNET_BUILD_HTTP_DATE`（`server.rs:1810` BUILD_LAST_MODIFIED），两次构建必不同。判同源看 wasm md5/web 资产/zip md5；发布以 `git archive HEAD` 导出树为唯一依据。
- **中文 MD 一律用独立脚本文件生成、不用 shell 内联 heredoc**：反引号/命令替换把中文当重定向目标，仓库根静默建 0 字节文件（已归档 `tmp/mitm/root-shell-quoting-debris-20261107/`）。`git status` 冒奇怪中文名先查 0 字节+mtime。**平台 429 会掐断 teammate**（round6-reviewer 23m46s 后 429）：框架失败通知≠完成，须查目标文件是否真落盘；后台任务通知也不是用户确认；按真实退出码判定，wrapper exit 0 不算数。

## 裁定链 / 当前状态（NO-GO 不变）
- 生产是验证性部署：`git archive f9e318a` 导出树（三件见 `_net/wsnet-release-f9e318a.md`），HEAD=f9e318a。**裁决 B+R7/R8 改动仍在工作区未提交**。expert-review-round3/4/5 连续 NO-GO；round6 复核因 429 失败零产物，不得代写/推定。R4/R5/R6 已被 R7 取代不重开。
- **R7（11-24 裁 B）**：17P/0F/3NA/4D/1U，①正常/②正常/③证据不足/overall 证据不足；尺子 `verdict-r7.py`（`7454a17d…c06ed`）；最终 exe `d82433f2…cb98c51e`；Windows 门 9/9 原生 0（关系统代理后）；收据 `_net/wsnet-decision-b-r7-20261124.md`。
- **R8（11-27 裁定：V3-1 维持 DEFERRED 不放宽 + 按指标合并汇总）**：P0′ 两份 300 s 真浏览器活跃基线 C>S 熵仅 1.484/1.465 bit（43/56 同一 949B GET）→证伪「≥4 bit 有基线支撑」。尺子 `verdict-r8.py`（`d57c29f6…14a014`，diff R7 仅 docstring+ruler 标签）；汇总器 `tmp/r8-work/aggregate-r8.py`：每指标只取匹配剖面 subject 证据、baseline 只作证、同指标不拼接。**勿再动 V3-1 阈值**。
- **V3-6 长窗口取证（11-27，真实 FAIL）**：用户裁定跑 75+ 分钟超长窗口纯等自然 TTL 到期。4700 s 窗口（`tmp/r8-work/reconnect-4700/`，最终二进制、无制造断连）采到 5 次会话级重连，间隔 `[901005,902021,901020,902015,902009]` ms（恒定 901~902 s，抖动<0.2%）。根因：`DEFAULT_SESSION_TTL_SECS=900`（`hub.rs:167` 无配置入口）固定绝对期限无大幅抖动，backoff+jitter 只作用于失败重试。R8 尺子判据逐字未改：tight=1.0≥0.60→FAIL（shown=0<0.40）。汇总接入后 **③未达标、overall 未达标、20P/3NA/1D/1FAIL**——R7/R8 以来首个真实 FAIL。报告 `tmp/r8-work/v3-6-reconnect-finding.md`。修复（TTL 到期注入 ±20%~30% 抖动）属**产品变更需用户授权**；不得改两个 250 ms 周期/20 s keepalive 相位门/V3-6 判据；修复后须同源重建→重跑 4700 s→R9 重判→独立复核。
- **未闭环/未达标**：V3-1（裁定 DEFERRED）；**V3-6（真实 FAIL，待授权修复）**；V3-2/3/4 最终二进制身份缺口（现为 11-11 旧二进制外部负载，流级与 cipher 无关但需重抓；方案 `tmp/r8-work/v3-234-regrab-plan.md`、判据 `v3-camo-metrics.py` 已 dry-run）；真实域名 h1.1 回退 host 首行 0/20（待裁决立项）；全批次独立复核缺失（本轮主 Agent 自检、round7 仅 D 方法论裁定）；未提交/部署/放行。三端 Idle 零上行反例测试全缺（`now_ms()` 墙钟不可注入）。**不宣布任何视角正常，NO-GO 不放行**。生产服务活的：`wsnet.thas.cc` CNAME→1.thas.cc，8443 首页 decoy 人格 "Relay"（/enter 303、/portal/ 200、/api/peers 200、/download/wsnet 200），非被替换。

## 环境
- 构建：toolchain `C:\Users\Administrator\Desktop\workspace\.tools`；`CARGO_HOME=.tools/cargo`；PATH 前插 `.tools/{mingw64/bin,cargo/bin}`；`TMP/TEMP/TMPDIR`→工作区 tmp；`CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc`；一律 `--offline`、`CARGO_INCREMENTAL=0`。wasm 须 `export RUSTUP_HOME=/c/.../.tools/rustup`；动过 `wsnet-{web,session,crypto,transport,limits}` 先 `scripts/build-wasm.sh` 再 `scripts/release.sh`。
- `cargo clean` 清理；跨盘搬 `robocopy /E /MOV /MT:32`；Git Bash 无 pkill/pgrep，停进程用 PowerShell `Stop-Process` 按出件名；起后台 Hub 必须 `run_in_background:true`；**写盘限制只取决于 exe 所在目录**，区外 `os error 5`；现配 `C:/Users/Administrator/wsnet/wsnet.exe`+`start-client.bat`（注释 ASCII、CRLF）。
- **代理双重坑**：沙箱 `http_proxy/https_proxy` 轮换端口让 reqwest 绕过 hosts→验生产连通性 `env -u http_proxy -u HTTP_PROXY -u https_proxy -u HTTPS_PROXY -u all_proxy -u ALL_PROXY ./wsnet.exe …`。**Windows 系统代理**（ProxyEnable=1/ProxyServer=127.0.0.1:7897 Clash Verge）让 native 门 Auth bootstrap/WS handshake 超时；临时置 0、**跑完恢复 1**。`env -i` 须带 `USERNAME=Administrator` 与 node 目录进 PATH（否则 exit127）。
- 远程生产：本机内网不通 192.168.100.71，实际 `ssh -p 5822 root@1.thas.cc`；ssh 执行需 `export PATH=/root/.cargo/bin:$PATH`；传文件用 ssh 管道（scp 断），md5 对齐再 mv；在线 `hub check` 必失败→stop→check→start。**admin API 用 Basic**（`curl -u ":$KEY"`）；`allow_from=192.168.100.0/24` 连 127.0.0.1 也拒；`/download/` 在闸门保护路径内。`tab-helper.zip` 升级只换 `pkg/engine.wasm`（复用 ZipInfo、核 import/export 表）。
- 抓包台架 `tmp/mitm/proxy.mjs`+`c2-analyze.py`+`baseline-capture.cjs`（playwright-core 在 `tmp/e2e-deps/node_modules`，Edge 要 `HEADFUL=1`）；`/download/wsnet` 21 MB 天然大响应。hosts 临时指向+清六个 `*_proxy`+收尾逐字节复原。

## 门户 / 约定
- 公网入口只 `/enter`（401+Basic→303→`/portal/#gate=`）；**fragment 一次性副本**（applyBootstrap 读完 replaceState 清掉），从 fragment 学到的必须当场落盘；`rememberConfig()` 是合并语义别改回覆盖。回归 `web/e2e/test-gate-key-persist.cjs`。
- CSP 需 `'wasm-unsafe-eval'`；wasm32 的 Instant panic；HTML 重复 id 静默故障；出口需 MV3 扩展 worker+popup「Trust this site」；`armCall` 无超时；bfcache 强拆 Port 见 `5b596ad`。
- 站点人格 `decoy_site`（模板+`SITE_TEMPLATES` 两处）；默认四人格 json/html/js/css；`POST /m` 密集=SSE 没起来；**405 是泄漏**（路由一律 `any()`）；cache-control 永不 `immutable`；载体路径同步五处。浏览器出口 `exit="<node>/<service>"` 首命中决定；伪装扩展走配置发布不编进二进制。`save_to_path` 原子写（scratch→rename），写失败 `ConfigError::IoWrite`、读失败 `Io`，overlay 损坏隔离后继续启动。
- 用户约定：**中文回复**；金融红涨绿跌、¥ 默认；`.workbuddy-ai` 勿删；**禁止重启/重试后台客户端任务 SgyyPT**；Linux 侧真实失败见 `linux-test-findings.md`（CI 只跑 windows-2022，别放宽断言）；已注册专家团 `traffic-verdict`。
