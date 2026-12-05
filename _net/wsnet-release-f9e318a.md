# wsnet 第 6 轮 A-5 验证性部署收据（f9e318a，stamp `20261107-201229`）

> **性质：验证性部署**，只用于补齐 `docs/CAMO-REMEDIATION-PLAN.md` §5 固定收尾与
> round4 §5.4 / round5 §6.4 第 2 步所要求的真实二进制取证。
> **本收据不撤销 round3 / round4 / round5 的 NO-GO 裁定，不宣布任何视角「正常」，
> 不清除任何 `DEFERRED` / `FAIL` / `UNDETERMINED`。**
> 前序收据：`_net/wsnet-release-20261107.md`（`7b6f2e9`，stamp `20261107-152215`）。
> 循环账：`tmp/mitm/loop-round3.md §10.11`（before）、`§10.12`（本轮）。

## 1. 源码身份（唯一依据 `git archive HEAD`）

| 项 | 值 |
|---|---|
| HEAD | `f9e318a @ R2/A-5: gate the portal peers poll on LiabilityPhase` |
| 提交前工作树 | 干净（`git status --short` 空） |
| 源码包 | `git archive --format=tar.gz HEAD` → `tmp/wsnet-f9e318a.tgz` |
| 包大小 / md5 | 4,883,156 B / `a1fe8a688d8dbda85884bcd52998feb3` |
| 本机展开树 | `tmp/export-f9e318a/` |
| 远端源码包 | `/root/wsnet-src-f9e318a.tgz`，md5 **逐字节一致** |
| 远端展开树 | `/root/wsnet-f9e318a/`，`NO_GIT=yes`（无 `.git`） |
| wasm | 三处 `wsnet_web_bg.wasm` md5 均 `f503dbb8b9e07babd72c7fad46a2d82b`，与 HEAD 一致 |
| `web/portal/main.js` | `bdc1c3c9385435eb9104674d57e84d7f`，导出树 / 工作区 / 远端展开树三处一致 |

`tmp/` 被 `.gitignore` 忽略：`verdict.py`、`a5-compare.py`、`deployed-compare.py`、
独立复核正文、循环账、全部证据日志均属**本地 ignored 证据**，不进入 tracked 源码包。

**本轮未修改任何 tracked 源码**：三端 Idle 零上行反例测试（`uplink-source-audit.md §5`
的 (i)(ii)(iii)）若在本轮新增会改变 HEAD 并与导出树身份错位，故按循环顺序留到下一轮，
本轮如实登记为「仍缺」（见 §8）。

## 2. A-5 产品改动（已在 HEAD，非本轮新增）

- `crates/wsnet-web/src/wasm_bindings.rs`：新增实例方法
  `BrowserClient.session_is_liability_active() -> bool`，读
  `SessionHandle::liability_phase()`；driver 尚未建立时 fail-open（`true`）。
- `web/portal/main.js` `:1221` 新增 `peersPollAllowed()`，`setInterval` 改为
  `if (peersPollAllowed()) refreshPeers();`（`:1233`）。
  语义：**无活动会话 ⇒ 静默**；有会话 ⇒ 查 `LiabilityPhase`；getter 缺失 / 异常 ⇒ fail-open。
  `:1196`（模块加载一次性）、`:292`（`loadCore()` 一次性）、`:1183`（gate-key change）
  三处一次性刷新**逐字未改**；timer 不删。
- `docs/DESIGN.md`：记录相位门、fail-open 兼容路径、无会话静默与可用性代价。
- `scripts/build-wasm.sh` 同刷 `web/portal/pkg-web`、`web/portal/pkg`、`web/extension/pkg`。

## 3. 三件发布产物（同源，均由导出树构建）

| 产物 | 路径 | 大小 (B) | md5 |
|---|---|---:|---|
| Linux Hub | `/root/wsnet-f9e318a/target/release/wsnet` | 21,309,664 | `1d0985c8b18a9c3ff62669461d3b7e5c` |
| Windows 客户端 | `tmp/export-f9e318a/release/wsnet-0.2.0-x86_64-pc-windows-gnu.exe` | 21,342,005 | `28834f78513512254e2794856f5ef2af` |
| 伪装扩展 | `tmp/export-f9e318a/release/extension-disguise.zip` | 681,464 | `88e7cd4edec1275935bb8c9602f26eb1` |

- 本机 `tmp/p2-release-f9e318a.log`：`RELEASE_F9E318A_EXIT=0`，耗时 8m48s。
- 远端 `/root/wsnet-build-f9e318a.log`：`Finished release profile ... in 6m 32s`，
  `LINUX_BUILD_EXIT=0`，`cargo build --release -p wsnet --offline`（cargo 1.98.1）。
- **minifier 未降级**：日志 `terser: yes`、`strings: 398 literal(s) encrypted`、
  zip 681,464 B。导出树相对位置依赖 `tmp/.tools/node-tools/node_modules` 已就位，
  未复现 `7b6f2e9` 首次构建的 764,325 B / `strings: 0` 静默降级。
- 两件 Windows 产物上传前后 md5 逐一对齐（`/root/dl-f9e318a/*.new`）。
- `crates/wsnet-hub/build.rs` 会把构建时刻注入 `WSNET_BUILD_HTTP_DATE`，
  故不同平台 / 不同时刻构建的二进制必然字节不同；**发布口径以导出树产物为唯一依据**，
  不以 exe 字节差判源码差异。

## 4. 部署过程（stamp `20261107-201229`）

`tmp/mitm/deploy-f9e318a.sh`（日志 `tmp/mitm/deploy-f9e318a.stdout.log`）顺序：

三件 md5 预检（3/3）→ 全量备份 `.bak-20261107-201229` → `systemctl stop wsnet` →
**停机状态旧件 `hub check` exit 0** → `install -m 755` 换 Hub →
**停机状态新件 `hub check` exit 0** → 两件下载物 `.new` + md5 复核 + `mv -f` 原子替换 →
`systemctl start wsnet` → active（PID 3935784）→ 终检 md5 3/3。
脚本带 `trap cleanup EXIT`：任何异常自动回滚三件并重启服务。

| 回滚件 | md5 |
|---|---|
| `/usr/local/bin/wsnet.bak-20261107-201229` | `2b3977c02a13a1a8e83471570469382b` |
| `/opt/wsnet/downloads/wsnet-x86_64-pc-windows-gnu.exe.bak-20261107-201229` | `eb27b8bd6354cfa0b8a8da89aa605e06` |
| `/opt/wsnet/downloads/tab-helper.zip.bak-20261107-201229` | `643af51c3332240f9ca7e385d50a1a19` |

`DEPLOY_F9E318A_OK`、`DEPLOY_SSH_EXIT=0`。`/etc/wsnet/server.toml` 未改
（`listen=127.0.0.1:18443`、`admin 0.0.0.0:18444`、`enter=true`、`expose_peers=true`）。

### 4.1 部署后健康验证（确认浏览器拿到的是新版资产）

- `/enter`（loopback，raw key Basic）→ `HTTP/1.1 303`，`location: /portal/#gate=<ticket>`，
  `cache-control: no-store`。
- **线上 `GET /portal/main.js` 200、52,209 B，md5 `bdc1c3c9…` 与 `git archive f9e318a`
  导出树逐字节一致**；`peersPollAllowed` 出现 2 次、`session_is_liability_active` 2 次，
  `:1233` 门控行存在。
- ticket Basic `/api/peers` = 200；无凭据 `/portal/` = 404（同形页，非 401）。
- `journalctl`：`publishing a download ... bytes=21342005 / 681464`，管理页 0.0.0.0:18444。

## 5. A-5 before / after 同口径证据（真实浏览器 `/portal/` ≥120 s Idle）

台架 `tmp/portal-idle-rig/portal-idle-capture.cjs`（md5 `ec4af755eabf7c81cf64753f6269a74f`，
两批次**同一文件**），参数逐字一致：

```text
env -u http_proxy -u HTTP_PROXY -u https_proxy -u HTTPS_PROXY -u all_proxy -u ALL_PROXY \
  GATE_KEY=<108B /enter 票据> HUB_HOST=125.121.0.247 HEADFUL=1 PORTAL_IDLE_MS=120000 \
  node tmp/portal-idle-rig/portal-idle-capture.cjs --run
```

两批次预检一致：`TICKET_LEN=108`（`expiry.sid.tag` 线格式）、`HUB_PROBE=401`、
`TICKET_BASIC_API_PEERS_HTTP=200`、`UNAUTH_PORTAL_HTTP=404`。
收尾均为 hosts 逐字节复原（`cmp -s` identical）、六个 `*_proxy` 按快照还原、
`git status --short` 空。

| 批次 | 目录 | 窗口 (proxy t_ms) | 全时段 `GET /api/peers` | **窗口内** | gap |
|---|---|---|---:|---:|---|
| before（线上 `7b6f2e9`） | `out-1794051821606-364` | `[2058, 122064]` | 26 | **25** | n=24, min 4685 / median 5000 / max 5002 ms |
| after（线上 `f9e318a`） | `out-1794053611758-17956` | `[2469, 122477]` | 2 | **1** | n=0（无相邻间隔） |

四要素两批次均成立：真实 Edge 156 headful、`portal_document_status=200` +
`main_js_200=true`、TLS MITM 解密 C>S（`http.log` / `wire.log` / `tls.jsonl`）、
Idle 120,000 ms。事件计数 before `request=27 / api_peers_response=26`，
after `request=3 / api_peers_response=2`。

**独立对比器** `tmp/mitm/a5-compare.py`（只读原始证据，不改写、不重跑）结果落盘
`tmp/mitm/out-loop-r3/a5-after/{comparison.json,comparison.md}`：

```text
before_window_peers=25 after_window_peers=1 threshold=0
parameter_drift=0 a5_s6s7_literal_gate=NOT_MET   (exit 1)
```

对比器自测：把同一份 before 同时当 before / after → `25/25/NOT_MET`（exit 1），
证明它不会自行换绿。`tmp/mitm/a5-selftest/` 留存自测产物。

### 5.1 关键判读：改善成立，但 S6/S7 字面门槛未达

after 的 2 次请求在 `t_ms = 2294 / 2584`，间隔 **290 ms**，都不是 5 s 周期：

- `2294` → `main.js:1196` 模块顶层一次性 `if (!rememberedConfig()?.gateKey) refreshPeers();`
- `2584` → `main.js:292` `loadCore()` 内 `if (cfg.gateKey) refreshPeers();`
  （`GET /portal/pkg-web/wsnet_web_bg.wasm` 在 `2338` 落地后异步完成触发）
- `setInterval` 已被 `peersPollAllowed()` 门控：台架页面**没有活动会话**，
  `link.client == null` ⇒ 返回 `false`，周期请求不再发射。

因此 **A-5 的核心风险「与 `LiabilityPhase` 解耦的固定 5 s 上行节拍」确已消除**
（25 → 1、gap n=0、无 5000 ms 间隔）。但 `2584` 落在 Idle 窗口起点 `2469` 之后
115 ms，属**加载期一次性刷新的窗口边界效应**，使窗口内计数为 1 而非 0。

**按「不放宽阈值、不降级断言、不删测试换绿」铁律，`uplink-source-audit.md §2 S6/S7`
的字面门槛「`/api/peers` 请求数为 0」判定为 `NOT_MET`。** 本收据不把 1 粉饰成 0、
不把「无 5 s 周期」写成「零上行」、不调整窗口定义（改台架须同口径重抓 before）。
A-5 **仍未完全闭环**。

## 6. §5 固定收尾：原生二进制 120 s camo 回归门

`tmp/mitm/deployed-idle-f9e318a-gate.log`：`HUB_EXE=f9e318a` 导出树件、
`CAMO_SECS=120`、`CAMO_DUMP=1`、`CAMO_PROFILE=idle`、
`CAMO_EXPORT_DIR=tmp/mitm/out-loop-r3/deployed-idle-f9e318a`。

```text
capture_profile=idle window=120s profile_skips=0 failures=0
F9E318A_GATE_EXIT=0
```

断言 13 仍显式 `DEFER`（需 ≥5 次真实重连 / ≥250 s 窗口，未制造断连）；
5 / 6 按批次顺序 skip，未 weaken；4 / 4b 的 10 s 线、30 s 收紧线、
`cluster_frac < 0.5`、`gaps >= 3` 一字未动。

### 6.1 同一把 rev2 尺子重判两个部署窗口

`tmp/mitm/verdict.py` 版本 `r3-calibrated-20261107-rev2`
（**md5 `5d66994fb6b0f02c54142e14358fc68e`，本轮未改一字**），
`--capture-profile idle` 分别重判：

| 窗口 | 目录 | overall | 三视角 | counts |
|---|---|---|---|---|
| before `deployed-idle`（7b6f2e9） | `rev2-deployed-7b6f2e9/verdict.json` | 未达标 | ①未达标 / ②未闭环 / ③未达标 | `10P/5F/6D/3NA/1U` |
| after `deployed-idle-f9e318a`（f9e318a） | `rev2-deployed-f9e318a/verdict.json` | 未达标 | ①未达标 / ②未闭环 / ③未达标 | `10P/5F/6D/3NA/1U` |

`tmp/mitm/deployed-compare.py` → `tmp/mitm/out-loop-r3/rev2-deployed-compare/comparison.md`：

- **25 项逐项状态差异 0、阈值差异 0**，三视角与 overall 全部一致；
  8 项观测值差异（`V1-5 30731→31002`、`V3-3 14→13` 等）属独立 120 s 窗口自然波动。
- `verdict.py main()` 两次均 exit 1（overall 非「正常」），**这是预期行为，不是脚本失败**。
- 首次用 shell 内联生成 Markdown 时被反引号命令替换污染，坏产物已留档为
  `comparison.shell-quoting-corrupted.md`，改用独立脚本重生成干净版；
  `comparison.json` 自始完好，未覆盖。
- **camo 门台架只 spawn 原生 `wsnet.exe`、不加载 portal UI**，其 25 项结构性
  不含 `/api/peers`；A-5 浏览器腿证据见 §5，两者**不拼接**。

## 7. 尺子边界与「A-5 不并入 25 项」的理由

- `verdict.py` 25 项清单（`V1-1..V1-6 / V2-1..V2-9 / V3-1..V3-6`）
  **不存在 `/api/peers` 指标**。A-5 是 `uplink-source-audit.md §2 S6/S7`
  与 round4 §5.4 / round5 §6.4 定义的**证据项**，不是 `V*` 指标项；
  硬塞进 25 项会改变三视角状态口径，属于「动尺子」。
- 故本轮 `verdict.py` 一字未动、25 项判定表未重算成新口径，
  A-5 另由 `a5-compare.py` 以 `MET / NOT_MET` 独立落盘。
- 全程：无阈值放宽、无断言降级、无超时调整、无剖面拼接、无测试删除、
  无原始证据覆盖；`PROFILE_N/A` 双重硬守卫未触碰。

## 8. 证据力边界与仍缺项（不得外推）

1. **凭据呈递差异**：两批次均为台架侧 context 级 `Authorization: Basic <ticket>`
   等价补偿真实 `/enter` 401 challenge 后的 origin 级 Basic 缓存；
   差异只在呈递路径，**不得用于任何头形类 `V2-*` 判定**。
2. `http.log` 为解密 C>S 原文，含 24 h 短期票据 `Authorization` 头；
   证据仅限工作区内，不外传、不改写、不脱敏覆盖。
3. **本台架打开 `/portal/` 后不建立活动会话**，故 after 只覆盖
   `peersPollAllowed()` 的「无活动会话 ⇒ 静默」分支；
   「有会话且 `LiabilityPhase::Idle` ⇒ 门控」分支**未被本抓包证明**。
4. `uplink-source-audit.md §5` 的三端反例测试（wasm 腿 / node supervisor /
   Hub supervisor 的 Idle 零上行）**仍全部缺失**，本轮未新增（见 §1 身份理由）。
5. S6/S7 字面「0」门槛 `NOT_MET`（§5.1）；下一轮须处置 `main.js:292`
   加载期一次性刷新并重新 `git archive` → 重建 → 同批部署 → 同口径重抓，
   **不得**用改窗口定义 / 改判据的方式换绿。
6. P0-1 出口节点仍离线（`/api/state online=[]`）；A-1 稳定性 flake、
   A-4 真实 active 负载、A-3 连接维度、`V2-9` 生产 h2、`V3-6` 长窗口
   均按前序复核结论维持未闭环。

## 9. 裁定

**维持 NO-GO，不得宣布任何视角「正常」，不得视为 A-5 已闭环。**

本轮完成的是：A-5 产品整改落地 → 同源导出树重建三件 → 同批验证性部署 →
部署后健康验证 → A-5 before/after 同口径抓包 → §5 固定收尾原生二进制门 +
rev2 逐项重判。结果是「5 s 定时上行节拍已消除、部署未引入三视角状态回归」，
但 S6/S7 字面门槛未达、三端反例测试仍缺、`DEFERRED`/`FAIL`/`UNDETERMINED`
未清零。下一步交**独立只读复核**，由复核员裁定缺陷清单与下一轮顺序。
