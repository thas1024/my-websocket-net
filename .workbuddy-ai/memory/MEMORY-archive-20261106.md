# wsnet 长期记忆（2026-11-06 六次精简）
> 细节在 `.workbuddy-ai/memory/YYYY-MM-DD.md`；循环取证在 `tmp/mitm/loop-roundN.md` + `expert-review-roundN.md`。此处只留跨会话仍要用的规则与陷阱。

## 账与计划
- 验收唯一依据 `docs/CAMO-REMEDIATION-PLAN.md`；关闭账 `docs/DEVELOPMENT-PLAN.md`；C1/C2 设计 `docs/CAMO-HARDENING-PLAN.md`。
- C1/C2 已完成：UA 钉 Chrome 156（`[transport] user_agent` 可配）；壳单次加载 + `document⇒navigate`；gate=`Authorization: Bearer <HMAC 派生令牌>`（`wsnet-crypto::gate_token` 唯一出处，测试须真实时钟 mint）；BindProof=`Cookie: session=<base64(89B)>`（`proof_from_cookie` 返完整配对，hub/session 两份 bind.rs 逐字节相同）；ETag/Last-Modified/304 + `Set-Cookie: sid=` + cookie 罐 + SSE 注释心跳。
- **只有真实二进制 e2e 门抓到过真 bug**：`gate_bearer` 曾缺 `Bearer ` → 同形 404，单测全绿。门 `web/e2e/test-camo-regression.cjs`（挂 `run.sh`，`CAMO_DUMP=1`，默认 90 s；启用 1/2/3/7/8/9/10/11/12/12b/12c/14，4/5/6/15 skip）。线格式改动必配此门。
- 手拼 HTTP 别 `.trim_end()` helper 的 `\r\n`（吃掉头终止空行 → hyper 静默挂起）；三段探针 + `escape_ascii()` dump。`BadField.expected` 是 `&'static str`；base64 需 `use base64::Engine as _;`。
- P0-1 勘误：5/5 SOCKS 502 真因出口节点离线（`/api/state` `online: []`），不是旧客户端；扩展 wasm 已热替换，Mac 重载待人工。
- P0-2 基线：Edge 156 同进程 3 连接 = 3/3 个 JA3 → 撤销「JA3 收敛到 1」；R4 应对齐 CH 画像 1790–2125 B / 18–19 扩展 / GREASE / `0x11ec` PQ（C2 是 253/552 B、11 扩展）。`host` 首行 7/7、常见头 7/7、`max_idle` 59–60 s、大响应连续 16401 B 满记录。门 5 熵阈值待 P0′ 重定，不放宽。
- 抓包台架：`tmp/mitm/proxy.mjs` + `c2-analyze.py` + `baseline-capture.cjs`（playwright-core 在 `tmp/e2e-deps/node_modules`，Edge 要 `HEADFUL=1`）；`/download/wsnet` 21 MB 天然大响应。hosts 临时指向 + 清六个 `*_proxy` + 收尾逐字节复原（`tmp/mitm/*.bak`）；临时注释 `client.toml` 全量 `exit` 须 `wsnet check` 并复原。

## 循环验收（主线）
- 协议：修复 → 真实二进制抓包 → `verdict.py` 同口径重判 → 独立专家复核 → 缺陷清单 → 再修复。每轮 `tmp/mitm/out-loop-rN/` + `loop-roundN.md` + `expert-review-roundN.md`。**先修尺子、再修流量**；阈值只随基线收紧，不许放宽断言换绿。
- `tmp/mitm/verdict.py` `r2-calibrated-20261106`：25 项 / 三视角 / PASS·FAIL·UNDETERMINED·N/A·DEFERRED；`N=0`→UNDETERMINED；含 DEFERRED 的视角判「未闭环」；「正常」= 三视角全 PASS 且 DEFERRED 清零。`--role baseline` 协议特有项 N/A；`--peer`+`--peer-note` 验 Bearer 跨会话；产物带脚本 sha256。
- 第 0/1 轮复核：初版判定器不可作验收锤；第 1 轮自动「② 正常」被独立复核否决。第 2 轮 `out-loop-r2`：10 PASS / 7 FAIL / 5 DEFERRED / 3 N/A，①③ 未达标、② 未闭环，循环继续。R3-a 使 POST 去重尺寸 9→110、上行 top3 占比 0.85→0.077、熵 2.161→6.7；删 `Connection` 使 connection 头 189→0。
- `web/e2e/lib/camo-export.cjs` + `CAMO_EXPORT_DIR=<dir>`：导出与 proxy.mjs 同格式的 `wire.log`/`http.log`/`clienthello.jsonl`；**必须在 TLS server 前加纯 TCP tee**（Node TLS server 接管底层 socket data）。`CAMO_SECS ≥ 90` 才作正式判定。
- R1 落地：`browser_lead()` 在五种请求形态**首个** `.headers()` 注入显式 `Host` + UA-CH 三头（`default_headers` 追加末尾）；UA-CH major 取实际 UA，非 Chromium 不发 hints；**不发 `accept-encoding`**（reqwest 无解压 feature，假声明破坏 carrier decode）；**不发 `Connection`**（生产 h2 禁）。`GATE_REALM="restricted"`。
- R3-a 落地：`padding_max_bytes` 默认 512（`0` 关闭），唯一生产点 `wsnet-session/src/engine.rs::encode_record()`，受 `ExtraBudget` 4096 B/s 门控；`WebRecords` 在 512 上限下恒返 0，默认 `Uniform`。**padding 在 AEAD 密文内**：`Record::encode()` 的整段 plaintext（含 `payload_len`/`padding_len`/填充字节）经 `engine.rs:4002 → recovery_budget/submission.rs:1491 → crypto/envelope.rs:117-143` 的 ChaCha20Poly1305 加密；POST body 只是 already-sealed envelope（`http.rs:1637-1638`），cleartext header 仅有 `version|epoch|packet_no`。故 ①②③ 观察者**同时**只见到被随机化的长度，无人能剥离 padding；R3-a 对三视角均有效且不可逆转。曾误立的「R3-c 把 padding 移入 envelope / 改 record 格式」已由第 2 轮独立复核撤销（复核 §7）。真实残留仅「padding 只模糊长度、不模糊时序」，属威胁模型边界澄清，非协议缺陷。
- 剩余硬骨头：R4 需自维护 rustls fork / 换 TLS 栈（GREASE 入五处且进 transcript hash，`ring` 无 `0x11ec`；Cargo.lock 官方 rustls 0.23.45 无 patch/vendor）；R2 是设计级改动（1 Hz 上行 = `liability.rs:71 PROMPT_MIN_MS=1000`，直接拉长触发 `PROOF_EXPIRY_MS=12000` 关会话，须先改 DESIGN §5.3）；R1-d 短时票据未做（fragment 一次性副本，改须同步门户落盘 + `test-gate-key-persist.cjs`）；V3-5 单连接 max in-flight=1 是 h1.1 锁步必然 + h2-only 拓扑限制（待独立复核裁决）。

## TLS / h2 生产
- 前置 OpenResty `http2 on` + ALPN h2，回源 `proxy_http_version 1.1`；**Hub 自身不终止 TLS、不跑 h2**（`hub.rs:1844/1936-1939`，hyper 只开 http1）。
- 本地 e2e MITM 未设 ALPN → 只跑 h1.1；`clienthello.jsonl` 可验客户端广告 `["h2","http/1.1"]`。**h1.1 头形判据一律不外推到 h2/HPACK**。别把回归门重写成 h2 反代（≈300 行且 Node h2 ≠ ngx_http_v2）；正解是生产 h2 解密抓包。
- 生产探针 `tmp/mitm/h2-double-host-probe.cjs`：OpenResty 对 `:authority`+同值 `host` → 200、异值 → 400 → R1-a 不会打断生产。**但 hyper/h2 源码证实显式 Host 在 h2 上与 `:authority` 并列编码，真 Chrome h2 只发 `:authority`** → `V2-9` DEFERRED。`browser_lead()` 在 ALPN 协商前构造 RequestBuilder，无法条件化；`http1_only()` 会改 ALPN 偏离指纹。
- WS carrier 是 latent 缺口：`ws.rs::add_common_headers()` 无 `browser_lead()`，仅 `[client] carrier="ws"` 可达，`decoy_site="ai-relay"` + 默认四 profile 走不到。**别照抄 `browser_lead()`**；若覆盖只补 `Origin` + 置顶 `Host`。

## 构建（沙箱）
- toolchain 在工作区外层 `C:\Users\Administrator\Desktop\workspace\.tools`；`CARGO_HOME=.tools/cargo`。GNU 链接：PATH 前插 `.tools/mingw64/bin` **和 `.tools/cargo/bin`**（Git Bash 下盘符冒号会拆 PATH，一律 `/c/` 形式）；`TMP/TEMP/TMPDIR` 覆盖到工作区 `tmp/`；`CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc`（别用 RUSTFLAGS）。一律 `--offline`、`CARGO_INCREMENTAL=0`。
- wasm 构建须 `export RUSTUP_HOME=/c/Users/Administrator/Desktop/workspace/.tools/rustup`；动过 `crates/wsnet-{web,session,crypto,transport,limits}/src/**` 必须先 `scripts/build-wasm.sh` 再 `scripts/release.sh`，漏跑症状是浏览器卡「正在认证…」。
- `cargo clean` 清理；跨盘搬 `robocopy /E /MOV /MT:32`；删 junction 用 .NET `Directory.Delete($p,$false)`。Git Bash 无 pkill/pgrep，停客户端用 PowerShell `Stop-Process` 按**出件名**；本地后台起 Hub 必须 `run_in_background: true`。`r12_release_cli` 有防陈旧守卫；`carrier_fault` 是已知负载敏感 flake。
- 发布件必须 `git archive HEAD` 导出源码后构建（工作区常有并行会话未提交改动）；主机 `cargo build --release -p wsnet -j 2 --offline`（约 5 分钟）；本机 `release.sh` 若设 `CARGO_TARGET_DIR` 会找不到相对 `target/`，先 cp 产物。

## 本机环境
- **写盘限制只取决于可执行文件所在目录**（11-01 定论）：exe 在工作区内只能写工作区，写区外 `os error 5`；同一文件复制到区外即成功。已排除火绒/ACL/令牌/宿主/签名。排查通则：先做「同二进制换目录」对照实验。
- 现配 `C:/Users/Administrator/wsnet/wsnet.exe` + `start-client.bat`（bat 注释 ASCII、CRLF）；`client.toml`（node local-1 → hub-a `https://wsnet.thas.cc:8443`，`final=server`，全量 `exit=netease-mac/...`）；CA 在 `runtime-ca/`。
- 沙箱设 `http_proxy/https_proxy=127.0.0.1:<轮换端口>`，reqwest 会读它并绕过 hosts。验生产连通性一律 `env -u http_proxy -u HTTP_PROXY -u https_proxy -u HTTPS_PROXY -u all_proxy -u ALL_PROXY ./wsnet.exe …`。
- rcgen 0.13 Windows `pem()` 是 CRLF 且 ECDSA 签名每次不同 → http_inbound 每次启动重写 cert。火绒存在但非成因，不能程序化停止。SOCKS：环回被 §9.3 出口守卫拒；门户标签页离线时公网 502；`dial_direct` 只在 router fallback=`direct` 可达。

## 门户 / 载体
- CSP 需 `'wasm-unsafe-eval'`；wasm32 的 `Instant` panic（用 `wsnet_session::instant`）。HTML 重复 id 是静默故障（`portal_assets.rs`）。出口需 MV3 扩展 worker + popup「Trust this site」；`armCall` 无超时。
- bfcache 强拆 Port（`5b596ad`）：content.js `pagehide` 主动 disconnect + `ARM_DISCONNECTED`，`pageshow(persisted)` 重探；background 统一 `post()`；portal 复位 `armAutoPair`。
- 公网入口只有 `/enter`（401+Basic→303→`/portal/#gate=`）；Playwright 用 `httpCredentials`；加载 MV3 需 `--disable-features=DisableLoadExtensionCommandLineSwitch`。`/api/peers` 404 是设计行为；e2e 资产断言白名单 `/api/peers`、`/favicon.ico`、`/bootstrap.json`。
- 站点人格 `decoy_site`：模板 `web/site/<name>/` + `SITE_TEMPLATES` 两处都要；默认四人格 json/html/js/css（`/api/events`、`/static/app.*`），SSE 下行 `/api/stream`；`POST /m` 密集 = SSE 没起来。**405 是泄漏**（路由一律 `any()`）；cache-control 永不 `immutable`；载体路径同步五处。
- 浏览器出口（F 批次）：`[[router.rules]]` 的 `exit="<node>/<service>"` 首命中同时决定普通路由与出口；`[browser_exit]` 只剩 `http_ports`/`max_body_bytes`/`ws`。**伪装版扩展走配置发布，不编进二进制**；`/download/` 的「打开浏览器客户端」指 `/enter`。

## 远程生产
- 本机内网不通 192.168.100.71，实际 `ssh -p 5822 root@1.thas.cc`（hostname `pve-ubuntu`）。ssh 执行需 `export PATH=/root/.cargo/bin:$PATH`；传文件用 ssh 管道（scp 会断），md5 对齐再 mv；在线 `hub check` 必失败（nonce 锁）→ stop→check→start。
- **admin API 用 Basic**（`curl -u ":$KEY"`）；`allow_from=192.168.100.0/24` 连 127.0.0.1 也拒，主机上要 `curl --interface 192.168.100.71 ...`；`/download/` 在闸门保护路径内；生产验收用 `curl --resolve wsnet.thas.cc:8443:127.0.0.1`。gate/enroll/admin 全开，凭据三层，客户端须配 `gate_file`；`decoy_site="ai-relay"`、`relay_allow=["netease-mac"]`。
- 下载件换 `/opt/wsnet/downloads/*` 即生效；`tab-helper.zip` 升级**只需换 `pkg/engine.wasm`**（复用原 ZipInfo、核对 import/export 表），整包重打会带上不同 terser 混淆。
- **ACL 多余字段 = 死规则**：`AclTable::matches` 对每个非 None 字段 AND，查询只带该 action 有的字段。可写：`connect_service`=node/service/proto、`connect_address`=host_cidr/ports/proto、`connect_node_address`=node/host_cidr/ports/proto、`relay`=node/proto。放通公网用不带 `host_cidr` 的 allow；fake-ip 198.18.0.0/15 要显式 CIDR。增删即时生效。

## overlay / 约定
- `save_to_path` 原子写（同目录 scratch → rename）；写失败 `ConfigError::IoWrite`，读失败 `Io`。overlay 损坏时**隔离后继续启动**（改名 `.broken-<unix>` 打 ERROR）；`check` 仍严格。同一用户只能跑一个守护进程。
- Linux 侧两个真实失败见 `.workbuddy-ai/memory/linux-test-findings.md`：`r06_snapshot_carrier`、`r08_residency_fairness`。CI 只跑 windows-2022，别放宽断言换绿。
- 已注册专家团 `traffic-verdict`。中文回复；金融红涨绿跌、¥ 默认；`.workbuddy-ai` 勿删。用户明确禁止重启后台客户端任务 `SgyyPT`。
