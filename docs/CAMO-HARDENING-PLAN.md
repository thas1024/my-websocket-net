# 伪装加固修复计划

依据：`tmp/mitm/security-analysis.md`（2026-11-03 两次 TLS 劫持抓包的判定报告，F1–F10 + §7 复核）。
本文只做计划，不改代码；每条都给出落点文件、验收线、风险与回归方式。

---

## 0. 威胁模型与度量方法

三个观察者，三个不同的胜利条件：

| 观察者 | 手段 | 现状 | 目标 |
|---|---|---|---|
| (a) 被动旁路 | 只看 TLS：ClientHello、记录尺寸/节奏 | 60 s 可定性为隧道 | 60 s 滑窗内挑不出来 |
| (b) 可解密中间盒 | 解密后看 HTTP | 第一条请求即具名 | 与普通 XHR 客户端不可区分 |
| (c) 流级分类器 | 尺寸/方向/锁步统计 | 单特征即可命中 | 特征落到正常站点分布内 |

度量工具固定为 `tmp/mitm/proxy.mjs` + `analyze*.py` 这套劫持台架（hosts 重定向 + 测试 CA 终止 TLS + 上游真连 Hub），任何改动用它抓 90 s 出 before/after 对照表，格式沿用 `security-analysis.md` §7。

## 1. 总验收线（全部达标才算"像"）

1. **中间盒层**：`user-agent` 不含 "wsnet"；无自定义首行头；认证语义在 `Cookie`/`Authorization`；出现 `Set-Cookie` 与 `304`。
2. **被动层**：同一客户端的 JA3 唯一值 = 1（扩展顺序不再按连接随机）；ClientHello ≥ 500 B（含 GREASE/PQ 画像）。
3. **流级层**：空闲会话 `max_idle ≥ 10 s`；上行记录尺寸熵 ≥ 4 bit；上下行不再逐条锁步。
4. **回归**：以上 1–3 由一个常驻回归测试守护（见 §6），任何碰时间/长度/头形状的改动必须过它。

## 2. 批次 C1：配置与小改（当天可上线，不动协议）

### C1.1 摘掉 UA 里的产品名（F2 的前半）
- **现状**：`crates/wsnet-node/src/transport_policy.rs:52` `DEFAULT_USER_AGENT = concat!("wsnet/", env!("CARGO_PKG_VERSION"))`，135/135、187/187 条请求都是 `wsnet/0.2.0`。配置项 `[transport] user_agent` **已存在**（`crates/wsnet-config/src/lib.rs:2570`），只是没人配。
- **改动**：
  1. 部署侧：`client.toml` 加 `user_agent`，钉一份完整 Chrome UA 串（版本写死，**不随 wsnet 版本走**——UA 版本变化本身是个信号）。
  2. 产品侧：默认值改为同一份钉死的浏览器串，或默认读配置。
- **风险**：`r12_release_cli` 与若干 e2e 断言钉了 `wsnet/<ver>`，要同步改断言而不是放宽；UA 说 Chrome 而 ClientHello 不是 Chrome（C4 之前）有轻微自相矛盾，但 UA 修正的收益远大于该矛盾——浏览器 UA 下的非浏览器 TLS 栈在现实里大量存在（Electron、爬虫库）。
- **实施状态（2026-11-04）**：已完成——默认 UA 钉死一份 Chrome 156 串（`transport_policy.rs`，不随 wsnet 版本走），配置项 `[transport] user_agent` 仍可覆盖。

### C1.2 壳的语义修正 + 去掉双份壳（F4）
- **现状**：`crates/wsnet-node/src/http.rs:559-567`，`GET /` 用 `dest=document + mode=no-cors + site=same-origin`（浏览器从不产生）；且抓包里壳被**完整加载了两遍**（t=21990/m1、t=22227/m2，相差 237 ms）——来自 Auth 对冲候选（`candidate_count=2`）各跑了一遍 `page_load_prefix`（`http.rs:596` 附近，per-transport 的 `page_load_done` 守卫挡不住两个候选实例）。
- **改动**：
  1. 顶层导航改成浏览器真实组合：`mode=navigate`、`site=none`、`sec-fetch-user: ?1`、`upgrade-insecure-requests: 1`，补 `accept-language`；子资源（style/script/image）保持 `no-cors + same-origin`（这部分本来对）。
  2. 壳加载从"每候选一次"改为"每会话一次"：对冲的两个候选共享同一次 prefix（或只有赢家跑）。
  3. `accept-encoding` 只有在确认前置 nginx 真会 gzip 时才加（见 C1.3），否则"声明了却收不到压缩"又是新破绽。
- **回归**：`portal_assets.rs`、`http.rs` 内 4503-4505 的头断言扩展成完整组合断言。
- **实施状态（2026-11-04）**：已完成——顶层导航 `mode=navigate`/`site=none`/`sec-fetch-user: ?1`/`upgrade-insecure-requests: 1`/`accept-language`，子资源保持 `no-cors`；壳改为每会话一次（`prime_session`，对冲候选不再各加载一遍）。

### C1.3 端口与压缩（已裁撤）
- 用户裁定：本部署**只走 8443，不做 443**，跳转/入口由部署者自行处理。h2/gzip 相关的弱信号叠加不再作为本项目工作项；若日后 nginx 侧开了 gzip，再回头评估是否给壳补 `accept-encoding`。

**C1 完成后的中间盒判定**：从"具名工具"降级为"可疑的脚本客户端"。被动层不变。

## 3. 批次 C2：协议头与站点状态（双端，约 1 周）

### C2.1 `x-wsnet-gate` 改名（F2）
- **现状**：`crates/wsnet-hub/src/gate.rs:83` 常量头名；值是**跨抓包、跨 Hub 重启恒定的同一个 64 hex**（`59b3bb0a…`），可长期关联整个部署的所有用户。
- **改动**：头名进配置（默认中性名）；值从"部署恒定 key 的原文"改为"每会话派生"（HKDF(gate_key, sid, epoch)），中间盒看到的是每次会话都不同的普通值。
- **兼容**：项目未正式发布，**不做双读过渡**——Hub 与客户端同批次升级、旧头直接移除。
- **实施状态（2026-11-04）**：已完成——自定义头名整个移除，呈递改为 `Authorization: Bearer <expiry>.<sid-hex>.<tag>`（`wsnet_crypto::gate_token`，HMAC 域 `wsnet-gate-v1`，TTL 86 400 s）；浏览器路径走既有 `Basic`/`?gate=`。回归门首跑抓到客户端呈递漏拼 `Bearer` scheme 的 bug，已修并加单测。

### C2.2 `bindproof` 不再做首行头（F2）
- **现状**：`crates/wsnet-hub/src/bind.rs` + `http.rs` 组装，177/177 条 POST 的**第一行头**，语法 `k=v;k=v;…` 像 Cookie，字段名直接暴露协议结构（sid/channel/nonce/mac）。
- **改动**：挪到 `Host` 之后、字段压成一个不透明的 base64 值；或干脆进 `Cookie`（见 C2.3，反正要建 cookie 罐）。防重放语义不变，只改载体。
- **兼容**：同 C2.1，Hub 过渡期双读。
- **实施状态（2026-11-04）**：已完成——选了进 `Cookie` 的形态：`Cookie: session=<base64(v1‖sid‖channel‖nonce‖expires‖mac)>`（单值 120 字符），`Cookie` 头里的完整配对即证明（`proof_from_cookie`）；旧 `k=v;k=v` 首行头、`BIND_PROOF_HEADER`/`BIND_PROOF_VERSION` 全部移除，调用面（server.rs 4 处、node http/ws、集成测试）零残留。

### C2.3 站点有状态（F5）
- **现状**：0 个 `cookie`/`set-cookie`；静态资源 `max-age=3600` 却无 `ETag`/`Last-Modified`；135/187 全 200，零 304/404。
- **改动**：
  1. Hub 侧（`crates/wsnet-hub/src/server.rs` 静态资源路径）：按内容哈希发 `ETag`、`Last-Modified`，支持 `If-None-Match` → 304；`/favicon.ico` 允许 404 形态。
  2. 客户端侧：一个会话 cookie 罐（壳首访收 `Set-Cookie`、后续回带），绑定走 cookie。
  3. SSE 流里混入真实格式的注释心跳行（`: ping`）——这同时是 C3.1 空闲形态的一部分。
- **回归**：`r14_front.rs`、`r16_vertical.rs`、载体相关测试要跟着头语义走。
- **实施状态（2026-11-04）**：①② 已落地——Hub 静态资源/壳页发内容哈希 `ETag` + 编译期 `Last-Modified`（`WSNET_BUILD_HTTP_DATE`）+ `If-None-Match`→304（仅 200 响应，拒绝外观不动），客户端 `CookieJar` 首值粘滞、壳/载体全程回带 `sid`；③ **无需新代码**——SSE 已有 `: connected` 首注释 + 25–36 s 墙钟抖动的 `: keep-alive`（F1 批次成果），即本条所指的真实格式注释心跳。回归门 §6 已建成（`web/e2e/test-camo-regression.cjs`），首跑即抓到客户端 gate 呈递缺 `Bearer` scheme 的接线 bug（已修，附单测）。断言 1/2/3/7/8/9/10 启用（8 验 cookie 罐回带、9 验 `Set-Cookie`/`ETag`/`Last-Modified`、10 验 304），4/5/6 随 C3/C4 打开。

## 4. 批次 C3：时间与长度维度（F1/F6/F7/F9，约 2 周，需要设计修订）

> **执行依据指针（2026-11-04）**：11/04 生产流量复核后，C3/C4 与 C1/C2 层内残留的实施顺序、逐项验收线、回归门打开条件已细化到 `docs/CAMO-REMEDIATION-PLAN.md`。本节与 §5/§7 保留为设计脉络与历史依据，实际批次以新计划为准。

这是"不解密也能定性"的那一层，**优先级最高、代价也最高**。

### C3.1 心跳去节拍化（F1，若只做一件就是它）
- **现状**：`crates/wsnet-session/src/liability.rs:71` `PROMPT_MIN_MS = 1_000` + `crates/wsnet-node/src/hub.rs:99` `LIABILITY_TICK_INTERVAL = 250 ms` 驱动，`engine.rs:5412` 每秒发一轮证明 → 隧道连接 61 s 内每秒都有上行写入、`max_idle = 1005 ms`、>2 s 间隔 0 个。**好消息**：壳连接（c1）有 60002 ms 静默，说明"永不休眠"只在隧道连接上，壳不用动。
- **改动方向**：
  1. 保活从"定时证明"改为**事件驱动**：有真实流量时不补发；空闲时 15–45 s 随机间隔（±30% 抖动）。
  2. NAT/中间设备保活交给 TCP keepalive（`SO_KEEPALIVE`，60 s 级）+ SSE `: ping`（C2.3）兜底，不再用应用层 1 Hz 心跳扛 NAT。
  3. 断线检测从"轮次计数"改为"最后认证字节时间 + keepalive 探测"。
- **必须先解决的设计冲突**（这是本批次的真正难点）：DESIGN §5.3 的 liability 2 s/12 s 判定点、`BLACK_HOLE_AFTER`、`carrier_fault.rs:50` 起的测试全部假定 1 s 轮次。需要一次设计修订（liability 时钟的输入从"轮次"改成"字节/事件"），并把 `r06`/`r08` 等时间敏感测试的语义迁移而不是放宽超时。
- **产品可感知代价**：断线发现从 ~2 s 变成 keepalive 级（几十秒）。

### C3.2 尺寸码本打散（F6）
- **现状**：POST body 只有 9 个去重值（280×78、208×69…），上行 TLS 记录前 3 值占 80%、熵 2.41 bit；头部块恒定 478 B；`280→28`、`208→280` 近乎确定配对。
- **改动**：上行统一信封（如 1.5–2 KB 内均匀随机填充）或按长尾分布填充；认证字段定长 hex 换变长编码，打破头部块恒长；下行不要与上行 body 尺寸同源。
- **代价**：带宽 +30–80%（与信封大小成正比），与 C3.1 一起设计。

### C3.3 下行聚合与锁步（F7/F9）
- **现状**：每条上行 30 ms 内必有一条下行；c3 下行恰好 2 条/s、尺寸与上行同源；上/下比 2.09 与 persona 相反；无 >5 KB 响应。
- **改动**：SSE 聚合多条记录一次推、延迟 50–500 ms 抖动；空闲期双向归零；按 persona 塑形下行批量（制造"用户在看页面"的下行突发）。
- **注意**：§5 已声明抓包里没有大流量段，C3.3 的验收要补一次 100 KiB 下载场景的抓包。

## 5. 批次 C4：TLS 栈画像（F3，独立立项，高风险后置）

- **现状**：rustls 0.23.45 按连接随机化扩展顺序（`hs.rs` `exts.order_seed`），7 连接 7 个 JA3——只骗过 JA3、骗不过 JA4，还白送"随机化客户端"信号；CH 253 B、无 GREASE、无 PQ、10 套件含 SCSV。
- **改动分两步**：
  1. **停止随机化**：查 rustls 是否暴露固定 `order_seed`/禁用随机化的入口（`ClientConfig`/Provider 层）。没有就评估 fork 或 vendor 一份带开关的 rustls——这一步相对便宜且独立成章。
  2. **换画像**：固定一份真实 Chrome ClientHello（套件表、组表含 `X25519MLKEM768`、GREASE、扩展集合与顺序、sigalgs）。rustls 原生不支持 GREASE/PQ 注入，Rust 生态也没有 uTLS 等价物——这是整个计划里唯一可能需要自维护 fork 的部分。
- **会话恢复（552 B 的 `pre_shared_key`）保留**：真实浏览器也发。

## 6. 度量与回归门（贯穿，第一批就建）

把 `tmp/mitm/proxy.mjs` + 分析脚本固化成常驻测试（建议 `web/e2e/test-camo-regression.cjs`，与现有 e2e 同构：本地 Hub + 客户端 + mitm，抓 90 s）：

1. `user-agent` 不含 "wsnet"；
2. 每个头名都属于浏览器标准头白名单（C2 后启用；实现时比"首行头 ∈ {host, user-agent}"更严——C2.2 后证明本来就住在 `Cookie` 里，白名单才是真正守得住的形式）；
3. 无 `x-wsnet-gate` 字面量与 64-hex 恒定值（C2 已启用）；
4. 空闲窗口 `max_idle ≥ 10 s`（C3 后启用）；
5. 上行记录熵 ≥ 4 bit（C3 后启用）；
6. JA3 唯一值 = 1（C4 后启用）；
7. 壳请求 `sec-fetch` 组合合法（`dest=document ⇒ mode=navigate`）；
8. `Cookie` 同时回带站点 `sid` 与不透明 `session` 证明（C2.3）；
9. 壳响应带 `Set-Cookie` / `ETag` / `Last-Modified`（C2.3）；
10. 命中 `If-None-Match` 的条件 GET 返回无 body 的 304（C2.3）。

未启用的断言先以 skip + TODO 标注，批次落地时逐条打开。**不许靠放宽断言换绿**——阈值只随批次收紧。

**实施状态（2026-11-04）**：门已建成 `web/e2e/test-camo-regression.cjs` 并挂进 `web/e2e/run.sh`：自起 Hub + 客户端，中间垫 Node TLS MITM（`camo-ca.pem` / `camo-server.pem` 测试证书，客户端经 `extra_ca_files` 信任 CA）解密并记录全部请求头；断言 9/10 的站点状态探针直连 Hub 的 plain 监听口，不污染 MITM 的客户端流量样本。1/2/3/7/8/9/10 启用，4/5/6 保持 skip。抓包窗口 `CAMO_SECS`（默认 25 s，C3 需 ≥ 90），另有 0 样本守卫防假绿与 `CAMO_DUMP=1` 逐请求 dump。**首跑即抓到 C2.1 客户端呈递漏拼 `Bearer` scheme 的接线 bug**（单测全绿但真实会话建不起来），已修并补单测——这正是本条要求的价值。

## 7. 里程碑

| 里程碑 | 内容 | 完成后三层判定 |
|---|---|---|
| M1（1 天） | C1 全部 | 中间盒：不再自报家门；被动/流级不变 |
| M2（1 周） | C2 全部 | 中间盒：降到"可疑客户端"，有 Cookie/304；被动不变 |
| M3（2 周） | C3 全部 | 被动：`max_idle` 达标；流级：熵/锁步达标 |
| M4（后置） | C4 | 被动：JA3/JA4 稳定 + 浏览器 CH 画像 |

每个里程碑：部署 → 同一台架抓 90 s → 出 §7 式对照表 → 回归测试更新 → 提交。

## 8. 风险与顺序约束

1. **双端兼容矩阵**：C2 的头改动必须 Hub 先升（过渡版本双读新旧），客户端后升；回滚路径同向。
2. **C3 是设计级改动**：动 §5.3 liability 语义会影响断线检测、公平性（`r08_residency_fairness` 已是 Linux 侧已知失败点，别把它再搞红）；测试是迁移语义，不是放宽超时。
3. **UA/画像一致性**：C1 说自己是 Chrome、C4 之前 CH 不是 Chrome——可接受的过渡矛盾，但 UA 版本必须钉死不随 wsnet 版本漂移。
4. **回归断言面广**：`r14_front`、`r16_vertical`、`portal_assets`、`r12_release_cli` 都钉过头/UA/时间常量，改动的提交要一次带齐断言迁移。
5. **度量局限**（报告 §5）：现抓包无真实浏览器基线、无 TCP/IP 层指纹、无大流量段；M3 验收前应补一次大流量场景抓包，M4 评估时可加一份 Chrome 访问同站点的对照抓包。
