# V3-2/3/4 最终二进制重抓方案（2026-11-27 设计，待 V3-6 长窗口完成后执行）

> 目标：用最终二进制 `d82433f2…` 在**单窗口**同时铺够 ≥20 个不同尺寸 POST +
> ≥100KB 大下载，替代 11-11 旧二进制外部负载证据，闭环 V3-2/3/4 的证据身份缺口。
> 不改正式门、不改产品、不改判据阈值。

## 1 为什么需要重抓
R8 汇总中 V3-2(0.335)/V3-3(372)/V3-4(770条/8.98MB/16401B) 达标，但证据来自
11-11 curl SOCKS5 外部负载台架（旧二进制）。等价性论证（流级长度分布与 cipher 改动
无关）成立，但严格循环协议要求最终二进制同口径证据。V3-2/3 取 `active` 窗口、
V3-4 取 `active-buffer` 窗口（两个不同 120s 窗口）——理想应单窗口同时铺够。

## 2 camo 门导出格式已核实可用（smoke 证据 `tmp/r8-work/reconnect-smoke/`）
- `http.log` 请求行含完整 headers，POST 有 `content-length` → 可算 V3-3 去重尺寸。
- `wire.log` 含每条 tls_record 的 `dir`/`record_bytes` → 可算 V3-2（C>S top3 占比）
  与 V3-4（S>C >5120B 条数/合计/峰值）。
- 门用最终二进制 `target/debug/wsnet.exe`（SHA 绑定在 run-meta），自包含本地 hub+client。

## 3 负载注入设计（改临时副本，不碰 `web/e2e/test-camo-regression.cjs`）
1. 复制门脚本到 `tmp/r8-work/camo-active-gate.cjs`，改动仅三处：
   a. 把内部随机 `socksPort` 通过环境变量或日志暴露给驱动脚本；
   b. 在主窗口 `sleep(CAMO_SECS)` 期间，并发驱动 curl 走该 SOCKS5 出口；
   c. 负载驱动结束后再收口 exporter。
2. 负载驱动（参考 11-11 `business-curl.py`，改用本地可达源）：
   - **POST**：curl `--data-binary` 不同尺寸 body（28B…16KB 递增，≥20 个不同尺寸）
     到 `httpbingo.org/post`（已验证代理关闭下可达 200）；读回显校验字节一致。
   - **大下载**：curl `httpbingo.org/range/262144` 或本地 hub `/download/wsnet`
     （21MB，gate 保护，需注入 Basic）→ 产生 S>C >5KB 满记录。
   - 每 6s 一个循环，120s 窗口内 20 轮。
3. 关键约束：camo 门 client 的 `[router] final="server"`，流量走 hub 出口到公网。
   本地 hub 的出口能力需在 smoke 中确认（curl 经 client SOCKS5 能否达 httpbingo.org）。
   若本地 hub 无公网出口，则 path A 改用生产 hub（需出口节点在线，不碰 SgyyPT）。

## 4 判据适配（写 `tmp/r8-work/v3-camo-metrics.py`）
从 camo 导出的 wire.log/http.log 直接算（r3_metrics.py 依赖的
business-curl-v2.json/tls-metrics.json/request-audit.json 是 11-11 专用，camo 不产出）：
- V3-2：`up=[r.record_bytes for C>S tls_record]`；top3 占比；阈值 <=0.60 不变。
- V3-3：`cl=[int(headers.content-length) for POST]`；去重数；阈值 >=20 不变；
  N<20 判 UNDETERMINED（不放宽）。
- V3-4：`big=[S>C record_bytes>5120]`；条数>=6 且合计>=102400 且峰值>=8000。
- V3-1：仍 DEFERRED（用户裁定），只记录观测熵，不判。
- 输入/脚本 SHA 入产物；单窗口声明 `capture_profile=active`。

## 5 串行约束与现场
- V3-6 长窗口任务（HEQCTW，4700s）正占用 exe/证书/关代理状态，**本方案须等它完成后执行**，
  避免两个门争用同一 exe 与写盘目录。
- 执行时系统代理须关闭（本地回环门），完成后恢复为 1（ProxyServer 原值 127.0.0.1:7897）。
- 不碰后台客户端任务 SgyyPT；不碰生产配置；hosts 不改（本地 127.0.0.1）。
- 临时副本用后保留在 tmp 供复算，正式门未改。

## 6 成功判据
- 单窗口 120s，final exe，导出三件日志；
- v3-camo-metrics 判 V3-2/3/4 全 PASS，V3-1 DEFERRED；
- 产物入 `tmp/r8-work/active-final/`，SHA 与最终 exe 绑定；
- 更新 R8 汇总器：V3-2/3/4 来源替换为最终二进制单窗口证据，去掉"旧二进制身份缺口"。

## 7 风险
- 本地 hub 出口能否到公网未验证（§3 关键约束）——若否，改用生产 hub 需用户裁定。
- 负载注入会改变 camo 流量形状，但断言 4/4b 在 active 剖面已是 PROFILE_N/A，不影响门本身。
- 外部站点速率限制可能导致 POST 尺寸不全——用本地 hub 回显路由更稳（若存在）。
