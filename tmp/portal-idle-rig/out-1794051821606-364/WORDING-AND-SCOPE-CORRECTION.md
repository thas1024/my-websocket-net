# A-5 before 基线：措辞补正与证据力边界（追加文件，不覆盖原始证据）

批次目录：`tmp/portal-idle-rig/out-1794051821606-364/`
抓包时间：2026-11-07（stdout 汇总生成时间 `2026-11-07T11:45:45.517Z`）
产物性质：**A-5 改产品前的 before 基线**，只观测、不下结论，不参与三视角判定，需另经同口径判定与独立只读复核。

## 1. 本批次如何跑成

`CAPTURE_EXIT=0`。命令形态：

```text
env -u http_proxy -u HTTP_PROXY -u https_proxy -u HTTPS_PROXY -u all_proxy -u ALL_PROXY \
  GATE_KEY=<108B /enter 票据> HUB_HOST=125.121.0.247 HEADFUL=1 PORTAL_IDLE_MS=120000 \
  node tmp/portal-idle-rig/portal-idle-capture.cjs --run
```

跑前预检：`HUB_IP=125.121.0.247`、`TICKET_BASIC_API_PEERS_HTTP=200`、
`UNAUTH_PORTAL_HTTP=404`。收尾：`[restore] hosts 逐字节复原: OK (Buffer.equals=true)`、
`[restore] 六个 *_proxy 已按快照还原`，`hosts.before` 与 `hosts.after` 用 `cmp -s` 核对一致，
`git status --short` 为空，`tmp/mitm/` 既有证据树未被写入。

四要素成立：

| 要素 | 本批次证据 |
| --- | --- |
| 真实 Edge | `portal-idle-events.jsonl` → `edge_started version=156.0.4314.58 headful=true` |
| 打开 `/portal/` 且 `main.js` 加载 | `portal_document status=200`；`GET /portal/main.js` 200；`load-proof.json main_js_200=true` |
| TLS MITM 解密 C>S | `http.log` 49,390 B、`wire.log` 29,697 B、`tls.jsonl`；`proxy.log` 显示 tee :8443 → mitm :8444 → 125.121.0.247:8443 |
| ≥120 s Idle + `/api/peers` 计数 | `window.json` `[2058, 122064]`（proxy t_ms 轴），`elapsed_ms=120006`；窗口内 25 次 |

## 2. 观测数值（before，只陈述，不判定）

```text
http.log 中 GET /api/peers C>S 总数(全时段) : 26
窗口内 GET /api/peers C>S 次数             : 25
窗口内首个 t_ms / 末个 t_ms                : 2210 / 121894
相邻 gap (ms)                             : n=24 min=4685 max=5002 mean=4986.8 median=5000
```

`portal-idle-events.jsonl` 事件计数：`rig_mark=12, portal_document=1, request=27,
response=1, api_peers_response=26`；尾部逐条 `api_peers_response status=200`。
`http.log` 解析：26/26 个 `GET /api/peers` 都带 `authorization` 头，值长 154
（`Basic ` 6 + base64(":" + 108 B 票据) 148）；`S>C` 200 响应共 30 条。

窗口内 25 次、gap 中位数 5000 ms、min 4685 / max 5002，无任何初始化突发，
是稳态的 5 s 节拍。这与 `web/portal/main.js:1197`
`setInterval(refreshPeers, PEERS_INTERVAL_MS)`（`:995` `PEERS_INTERVAL_MS = 5000`，
无条件、无 `clearInterval`）一致：**Idle 剖面被管理面轮询污染，与 `LiabilityPhase` 无关**。

## 3. 前两次失败的根因（台架问题，不是产品问题）

| 批次 | 失败 | 根因 |
| --- | --- | --- |
| `out-1794050565586-16796` | `page.goto net::ERR_EMPTY_RESPONSE` | `tmp/mitm/proxy.mjs:25` 硬编码上游 `125.121.183.196` 已失效，`tls.jsonl` = `connect ETIMEDOUT 125.121.183.196:8443`；改为运行时 `HUB_HOST` 注入当前 IPv4 |
| `out-1794050809365-6388` | `main_js_200=false, api_peers_get_count=0` | `http.log:1-2` = `GET /portal/ HTTP/1.1` → `HTTP/1.1 404 Not Found`（947 B 同形页）。`#gate=` 在 fragment 里不随请求发送；`crates/wsnet-hub/src/server.rs:189` 的 `front_door` → `gate.admits()` 只认 header 中 Basic/Bearer，且无凭据时回**同形 404 而非 401**，浏览器只加载了 404 页引用的 `/style.css`，`main.js` 从未请求 |

第三次修复（**只改台架**）：`context.setExtraHTTPHeaders({Authorization: Basic <ticket>})`
等价呈递真实浏览器在 `/enter` 输入 Basic 后缓存到该 origin 的凭据；
`gate.admits()`（gate.rs:296-301）对 `/enter` 票据同样接受。产品源码、闸门、
`proxy.mjs`、`verdict.py`、camo 门断言、任何阈值/超时一律未改。同时把
「portal 文档响应必须 200」加为**更严**的证据门槛（原只需 `main.js 200` + `/api/peers >= 1`）。

## 4. 措辞补正（本节要点）

`summary.txt` 中这一行标签不实：

```text
加载证据: ... api_peers_get_count(全流程)=1 api_peers_last_status=null
```

`load-proof.json` 是在导航后约 20 ms、`page.goto(..., waitUntil:'domcontentloaded')`
返回且「`main.js 200` + 首个 `/api/peers`」刚满足时立即取的**快照**，
不是全流程计数，也不是 120 s 窗口计数。正确读法：

- `api_peers_get_count=1` → 快照时刻已发出的 `/api/peers` 请求数；
  窗口内 25 次、全时段 26 次，以 `http.log` / `api-peers-requests.jsonl` /
  `api-peers-all.jsonl` 为准。
- `api_peers_last_status=null` → 快照时刻首个响应尚未返回；
  `portal-idle-events.jsonl` 尾部有 26 条 `api_peers_response status=200`。
- `gate_key_field_set=false` / `gate_key_field_matches=false` → **取值时机，不是产品缺陷**。
  `web/portal/main.js:1215` 调用 `async loadCore()`，其 `:250-251` 要先
  `await import('./pkg-web/wsnet_web.js')` + `await mod.default()`，
  直到 `:259 applyBootstrap()` / `:287 fillForm(cfg)` 才把 fragment 票据写进 `#gate-key`；
  而 `:1197 setInterval` 与 `:1196` 首次 `refreshPeers()` 是模块顶层同步语句，先于它执行。
  源码 `:288-291` 自己的注释就写明「The first `refreshPeers()` runs at module load,
  before this function has filled the key in」。

处理口径：**原始证据不可覆盖** —— 本批次 `summary.txt` / `load-proof.json` / `http.log`
等逐字保留、不重算、不重跑；本节为追加补正。台架脚本
`tmp/portal-idle-rig/portal-idle-capture.cjs` 已把该标签改为
「load-proof 时刻快照，非全流程」并补上时机说明，供后续 after 抓包使用。
本批次数值本身无误，仅标签措辞不准。

## 5. 证据力边界（不得外推）

1. **凭据呈递差异**：真实流程是浏览器带 Basic 访问 `/enter` → 401 challenge →
   浏览器缓存该 origin 凭据 → 303 → `/portal/#gate=<ticket>`。本台架由外部步骤
   取得票据后直接打开 `/portal/`，用 context 级 `Authorization` 等价补偿。
   差异只在凭据呈递路径，不影响本台架唯一观测目标（`main.js` 是否每 5 s 发
   `GET /api/peers`）。**该产出不得用于任何头形类判定（V2-* 等）**。
2. `http.log` 26/26 请求都带 `authorization`，但首次请求可能由台架 context 头提供、
   之后由 `main.js` 的 `gateHeaders()`（main.js:801-809）提供，两者取值相同，
   该日志**不能单独用来区分归属**，因此不能用来证明门户自身凭据链正常。
   本批次也不需要证明这一点。
3. `http.log` 是解密后的 C>S 原文，含 `Authorization` 头（24 h 短期票据，
   非永久 deployment key）。证据仅限工作区内，不得外传；不改写、不脱敏覆盖。
4. 本台架**没有实现任何判定阈值/断言**，不产生 PASS/FAIL，不改动
   `verdict.py`、`test-camo-regression.cjs` 断言 4/4b/13，不计入三视角表。
   要把它纳入同口径判定，须另立观测指标并经独立只读复核。

## 6. 立场

本批次只补齐 round4 §5.4 第 2 步所缺的「真实浏览器 `/portal/` ≥120 s Idle
解密 C>S」before 基线，**不闭环 A-5**：P2 产品整改、wasm/release 重建、同批部署、
after 同口径抓包、三端 Idle 零上行反例测试均未完成。
总体裁定仍为 **NO-GO**，不得部署上线，不得宣布任何视角「正常」；
`DEFERRED` / `FAIL` / `UNDETERMINED` 未清零。
