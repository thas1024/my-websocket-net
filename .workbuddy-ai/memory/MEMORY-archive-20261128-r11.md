# wsnet 长期记忆（2026-11-28：V3-6+V3-2/3/4 闭环、R11 全 final exe 直接证据、独立复核）
> 全文归档 `MEMORY-archive-20261128.md`（更早 `…-20261127/20261106.md`）；逐日 `YYYY-MM-DD.md`（append-only）；循环账 `tmp/mitm/loop-roundN.md`；证据总索引 `tmp/mitm/INDEX-20261108.md`。细节回归档，此处只留规则/陷阱/状态。

## 铁律
- 验收依据 `docs/CAMO-REMEDIATION-PLAN.md`；设计 `CAMO-HARDENING-PLAN.md`；关闭账 `docs/DEVELOPMENT-PLAN.md`。
- **循环协议**：修复→真实二进制≥90s 抓包→`tmp/mitm/verdict.py` 同口径重判→独立复核→缺陷清单→再修复。**先修尺子再修流量；阈值只随基线收紧，绝不放宽断言/超时/删测试换绿**。三视角全 PASS 且 DEFERRED 清零才判正常；不拼接不同剖面 PASS；原始证据不可覆盖。
- 尺子 `r3-calibrated-20261107-rev2`（25 项；PASS/FAIL/UNDETERMINED/N/A/DEFERRED/PROFILE_N/A；`--capture-profile idle|active|reconnect` 必记、N 硬门槛、② 正常硬绑 V2-9 PASS）。profile-bound 项不匹配剖面既不 PASS 也不 FAIL（FAIL→PROFILE_N/A、PASS→DEFERRED），双重硬守卫禁据此判正常。版本尺子 `verdict-r4/r5/r6/r7/r8.py` 全留，原 `verdict.py` 未动。
- **只有真实二进制 e2e 门抓到过真 bug**（gate_bearer 缺 `Bearer`→同形 404 单测全绿；V3-6 稳定重连周期）。门 `web/e2e/test-camo-regression.cjs`（挂 `web/e2e/run.sh:35`，`CAMO_DUMP=1`、`CAMO_SECS≥90`）；线格式改动必配此门。`CAMO_EXPORT_DIR` 导出 wire/http/clienthello（TLS server 前纯 TCP tee）。测 `/ws` 的 `?gate=` 必须真实 WS upgrade 探针（只 101 证明放行）。

## 已完成基线（勿重开）
- C1/C2：UA 钉 Chrome156（`[transport] user_agent` 可配）；gate=`Authorization: Bearer <HMAC>`（`wsnet-crypto::gate_token` 唯一出处）；BindProof=`Cookie: session=<base64(89B)>`（hub/session bind.rs 逐字节同）；ETag/304+`Set-Cookie: sid=`+cookie 罐。**Hub 与客户端无兼容、须同批升级**。
- R1-d：`/enter` 303 fragment=HMAC 票据 `enter_ticket`（TTL 24h）；过期同形 404 不可自动检测，只提示+重入链接，**勿改自动跳转**。
- R3-a：`padding_max_bytes` 默认 512（`0` 关），生产点 `engine.rs::encode_record()`，受 `ExtraBudget` 4096 B/s 门控；`WebRecords` 512 上限恒返 0、默认 `Uniform`，**别切 `padding_shape=web`**（=关填充）。padding 在 AEAD 密文内，①②③ 只见随机化长度、不可剥离；R3-c 已撤销。
- R2：attestor 收 `LiabilityPing` **无条件**应答→不断连。三 challenger（Node/Hub supervisor/浏览器 `wsnet-web/session.rs::tick`）须同批加相位门；Idle 保活用 legacy Ping。判据 `SessionEvent::is_business_activity()` 排除 control；靠加相位条件不改数值（20s keepalive 仅 Active、黑洞判定 `!idle`、500ms stall tick 复用 45–75s 抖动）；**两个 250ms 驱动周期绝对不动**（505ms 容差）。

## 关键陷阱
- 手拼 HTTP 别 `.trim_end()` helper 的 `\r\n`（吃头终止空行→hyper 挂起）；三段探针+`escape_ascii()` dump。`BadField.expected` 是 `&'static str`；base64 需 `use base64::Engine as _;`。
- `browser_lead()` 必须**首个** `.headers()`；显式 Host 仅 IP/localhost/`*.localhost`（生产 DNS 不走）；**不发 accept-encoding**（reqwest 无解压 feature）、**不发 Connection**（h2 禁，RFC 9113 §8.2.2）。`GATE_REALM="restricted"`。
- **h2 双头（已修）**：生产前置 OpenResty `http2 on`、Hub 只 loopback h1.1；本地 MITM 只 h1.1，**头形结论绝不外推 h2/HPACK**。`http.rs::needs_explicit_h1_host()` 只对 IP/localhost 注入 Host、DNS 由 h2 生成 :authority→V2-9 PASS。残留：真实域名 h1.1 回退 host 首行 0/20（待裁决），别改回 h1.1 反代。
- **CH 画像**：Edge156 同进程 3 连接=3 JA3→撤销「JA3 收敛到 1」；1718–2125 B/18–19 扩展/GREASE/0x11ec PQ。补采 54 条 min 仍 1718→**1718 是 15 套 cipher 结构下沿**。裁 **B**：`browser_tls.rs::cipher_list` 补回 4 静态 RSA（0x009c/9d/002f/35），**牺牲 TLS1.2 PFS、推翻 T19**，CH 回落 `[1782,1782,2085]` PASS；下限 1718 勿动（收据 `_net/wsnet-decision-b-r7-20261124.md`）。`test-native-tls-policy.cjs` static-rsa 断言是 T19 编码、未改、不在门链，今后 FAIL 属预期。
- R4 纠错：rustls 0.23.45 官方有 PQ+`order_seed` 随机化，项目 `default-features=false+ring` 关掉；卡点无 custom-extension API。R4-p 切 provider 待裁决勿触发。P0-1：SOCKS 502 真因是出口节点离线。
- **ACL 多余字段=死规则**（非 None 字段 AND）；放通公网用无 host_cidr 的 allow，loopback 需显式 CIDR（127.0.0.0/8）；§9.3 egress guard 拒 reserved/private/loopback（除非显式 CIDR allow）。`carrier_fault` 全量并行是负载敏感 flake，按 §8.4 不放宽超时。
- **导出树 minifier 静默降级**：`scripts/extension-variant.mjs` 回退写死 `ROOT/../.tools/node-tools/node_modules`，git archive 展开后解析不到→未压缩 zip（764325 vs 680990 B）无报错。发布前必查 `terser: yes` 且 `strings: N literal(s) encrypted` N>0、核 zip md5。
- **exe 字节差≠源码差**：`build.rs:63-67` 注入 `WSNET_BUILD_HTTP_DATE`，两次构建必不同；同源看 wasm md5/web 资产/zip md5。
- **中文 MD 用独立脚本、不用 shell heredoc**（反引号把中文当重定向目标→仓库根建 0 字节文件）。`git status` 冒奇怪中文名先查 0 字节+mtime。**平台 429 掐断 teammate**：框架失败通知≠完成，须查文件落盘；后台任务通知不是用户确认；按真实退出码判定。
- 构建坑：`cargo build --debug` 非法；boring-sys2 `os error 5` 补 PATH（`tmp/tls-lab-20261109/build-deps/cmake/data/bin`、`.tools/git/cmd`）；bindgen 补 `BINDGEN_EXTRA_CLANG_ARGS`+`LIBCLANG_PATH`。Windows Python `write_text` 把 LF 转 CRLF→整脚本 diff，用 `write_bytes`。curl `--noproxy '*'` 禁用 SOCKS，须清 proxy env + `--socks5-hostname`（域名）/`--socks5`（IP）。

## 裁定链 / 当前状态（NO-GO 未解除）
- 生产验证性部署 `git archive f9e318a`，HEAD=f9e318a。**裁决 B/R7/R8/V3-6 改动仍在工作区未提交**。round3/4/5 连续 NO-GO；round6 复核 429 零产物不得代写；round7 仅 D 方法论裁定。R4/R5/R6 已被 R7 取代。
- **R7（11-24 裁 B）**：17P/0F/3NA/4D/1U；`verdict-r7.py`（`7454a17d…c06ed`）；exe `d82433f2…cb98c51e`；收据 `_net/wsnet-decision-b-r7-20261124.md`。
- **R8（11-27）**：裁 V3-1 维持 DEFERRED + 按指标合并汇总。P0′ 两份 300s 真浏览器活跃基线 C>S 熵 1.484/1.465 bit→证伪 ≥4 bit，**勿动 V3-1 阈值**。`verdict-r8.py` SHA `d57c29f6…a014` 全程未动；`aggregate-r8.py` 每指标只取匹配剖面 subject 证据、baseline 只作证、同指标不拼接。
- **V3-6 闭环（11-28）**：4700s 旧 exe 5 次重连恒 901~902s→真 FAIL。裁 **±50%+N≥12**：`crates/wsnet-hub/src/hub.rs:2442` AuthOk TTL 改 `gen_range(nominal/2..=nominal*3/2)`，**只改 TTL、不动 250ms 周期/20s keepalive 相位门/V3-6 判据**。新 exe `405a61145200b098bad859d9abb08d2ac35bc1682c40d0bfe9b75a7237a58092`。10800s 纯自然窗口 `tmp/r8-work/reconnect-10800-jitter/`（gate exit 0、无制造断连）→V3-6 **PASS**：N=12、shown=0.583≥0.40、tight=0.417<0.60、全 gaps 494035~1224147ms（note 只显 gaps[:8]）。产物 `reconnect-10800-jitter-r8.{json,md}`。
- **V3-2/3/4 重抓（11-28）**：temp gate `tmp/r8-work/camo-active-gate.cjs`（仅 4 处工装补丁：暴露 socks/hub 端口+gate key、加 loopback/public ACL；正式门未改），公网出口因沙箱 DNS=198.18.0.116（Reserved）被 §9.3 拒，改走 SOCKS→hub loopback `/download/wsnet`。`tmp/r8-work/active-final/` 120s 单窗口 final exe→`v3-camo-metrics.py` V3-2=0.304/V3-3=282/V3-4=5144条81.5MB峰值16401 全 PASS，阈值未改。
- **R9/R10（11-28）**：`aggregate-r9.py`（接 V3-6 PASS）、`aggregate-r10.py`（V3-2/3/4 换 final exe 单窗口、`source_binary_gaps=[]`）。R10=①正常/②正常/③未闭环，21P/3NA/1D，唯一 D=V3-1。round10 复核 `expert-review-round10-r10.md` 唯一实质存疑：①②/V3-5 仍基于旧 exe 等价性论证。
- **R11（11-28，用户裁「接受 V3-1 DEFERRED + 重抓消除存疑」）**：①/②/V3-5 全用 final exe `405a6114` 重抓到新目录 `tmp/r11-work/`（原始证据不覆盖）。
  - 尺子 `verdict-r9.py`（SHA `ad8e3277…f2`，从 r8 `d57c29f6…a014` 派生，r8 未动）：仅 H2_EXE_SHA256 d82433f2→405a6114 + ruler 标签 + R9 注释；阈值/断言/剖面门/1718/V3-6 逐字不变（R7 先例）。
  - ① `realdomain-final/export` CH `[1814,1718,2085]` r9 判 V1-1..4/6 全 PASS（1718 恰下界未放宽）、V1-5/5b 取 `sni-main/export`（32008ms）；realdomain 门断言 11 host-first 0/19 FAIL 与旧批逐字一致=长期待裁决非回归。
  - ② `h2-front/h2-headers.json` exe=405a6114、18 HEADERS → V2-9 PASS。③ V3-5 观测门副本 `test-camo-h2-inflight.cjs`（仅加时间戳/吞错/独立 JSON，exit 判据未改）→ `h2-inflight.json` exe=405a6114 peak=2≥2 PASS。
  - 汇总 `aggregate-r11.py`：**R11=①正常/②正常/③未闭环，overall 未闭环，21P/3NA/1D，0F/0U，唯一 D=V3-1，`source_binary_gaps=[]`，25 项全部 final exe 直接证据**。产物 `r11-aggregate.{json,md}`。复核 `expert-review-round11-r11.md`：round10 存疑实质闭合、NO-GO 有效，形式性存疑三项不改结论。收据 `_net/wsnet-r11-finalexe-recapture-20261128.md`。
- **踩坑**：native 门（realdomain/h2-front）偶发 Auth bootstrap 超时→重试即成功（非回归）；观测门 stdout 重定向到文件致输出丢失误判失败→改 stdout 继承；V3-5 UNDETERMINED 因缺 `per_connection_peak` dict（尺子读该键）；ECONNRESET 致 node 崩→加 stream error handler。
- **未闭环**：V3-1（裁定 DEFERRED，无法不放宽闭环）；真实域名 h1.1 回退 host 首行 0/20（待裁决）；三端 Idle 零上行反例测试全缺（`now_ms()` 不可注入）；未提交/部署/放行。**不宣布任何视角正常，NO-GO 不放行**。生产活的：`wsnet.thas.cc` CNAME→1.thas.cc，8443 首页 decoy 人格 "Relay"（/enter 303、/portal/ 200、/api/peers 200、/download/wsnet 200），非被替换。

## 环境
- 构建：toolchain `C:\Users\Administrator\Desktop\workspace\.tools`；`CARGO_HOME=.tools/cargo`；PATH 前插 `.tools/{mingw64/bin,cargo/bin}`；`TMP/TEMP/TMPDIR`→工作区 tmp；linker=`x86_64-w64-mingw32-gcc`；`--offline`、`CARGO_INCREMENTAL=0`。wasm 须 `export RUSTUP_HOME=/c/.../.tools/rustup`；动过 `wsnet-{web,session,crypto,transport,limits}` 先 `scripts/build-wasm.sh` 再 `scripts/release.sh`。
- `cargo clean`；跨盘 `robocopy /E /MOV /MT:32`；停进程用 PowerShell `Stop-Process`；起后台 Hub 必须 `run_in_background:true`；**写盘限制只取决于 exe 所在目录**（区外 `os error 5`）；现配 `C:/Users/Administrator/wsnet/wsnet.exe`+`start-client.bat`（ASCII 注释、CRLF）。
- **代理双坑**：沙箱 `http_proxy/https_proxy` 轮换端口让 reqwest 绕过 hosts→验连通性 `env -u http_proxy -u HTTP_PROXY -u https_proxy -u HTTPS_PROXY -u all_proxy -u ALL_PROXY`。**Windows 系统代理**（ProxyEnable=1/127.0.0.1:7897 Clash）让 native 门超时；临时置 0、**跑完务必恢复 1**。`env -i` 须带 `USERNAME=Administrator`+node 目录进 PATH。
- 远程生产：`ssh -p 5822 root@1.thas.cc`（须 `export PATH=/root/.cargo/bin:$PATH`）；传文件用 ssh 管道（scp 断）、md5 对齐再 mv；`hub check` 必失败→stop→check→start；admin API 用 Basic（`curl -u ":$KEY"`）；`allow_from=192.168.100.0/24` 拒 127.0.0.1；`/download/` 在闸门保护路径内；`tab-helper.zip` 只换 `pkg/engine.wasm`。
- 抓包台架 `tmp/mitm/proxy.mjs`+`c2-analyze.py`+`baseline-capture.cjs`（playwright-core 在 `tmp/e2e-deps/node_modules`，Edge 要 `HEADFUL=1`）；`/download/wsnet` 21MB 天然大响应；hosts 临时指向+清六个 `*_proxy`+收尾逐字节复原。

## 门户 / 约定
- 公网入口只 `/enter`（401+Basic→303→`/portal/#gate=`）；**fragment 一次性副本**（applyBootstrap 读完 replaceState 清掉），从 fragment 学到的当场落盘；`rememberConfig()` 合并语义别改回覆盖；回归 `web/e2e/test-gate-key-persist.cjs`。
- CSP 需 `'wasm-unsafe-eval'`；wasm32 Instant panic；HTML 重复 id 静默故障；出口需 MV3 扩展 worker+popup「Trust this site」；`armCall` 无超时；bfcache 强拆 Port 见 `5b596ad`。
- 站点人格 `decoy_site`（模板+`SITE_TEMPLATES` 两处）；默认四人格；`POST /m` 密集=SSE 没起来；**405 是泄漏**（路由一律 `any()`）；cache-control 永不 `immutable`；载体路径同步五处；出口 `exit="<node>/<service>"` 首命中决定；伪装扩展走配置发布不编进二进制；`save_to_path` 原子写（scratch→rename），失败 `ConfigError::IoWrite`/`Io`、overlay 损坏隔离后继续启动。
- 用户约定：**中文回复**；金融红涨绿跌、¥ 默认；`.workbuddy-ai` 勿删；**禁止重启/重试后台客户端任务 SgyyPT**；Linux 失败见 `linux-test-findings.md`（CI 只跑 windows-2022，别放宽断言）；已注册专家团 `traffic-verdict`。
