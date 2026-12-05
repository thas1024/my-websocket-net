# wsnet 验证性部署收据 — HEAD `7b6f2e9`（2026-11-07）

## 0. 定位与裁定（先读这一节）

**这是验证性部署，不是验收通过。** 第 3 轮独立只读复核
`tmp/mitm/expert-review-round3.md` 裁定「不通过（不得部署上线）」，该裁定在本批
**仍然成立**。本次换件的唯一目的，是按 `docs/CAMO-REMEDIATION-PLAN.md` §5 的固定
收尾补齐「部署 → 真实二进制 ≥90 s 抓包 → 同口径重判」证据链，并验证导出树产物
可部署、可服务。

- 三视角结论（部署后实测）：① **未达标** / ② **未闭环** / ③ **未达标**，overall **未达标**。
- `DEFERRED` 6 项、**未清零**；`FAIL` 5 项、`UNDETERMINED` 1 项。
- **不宣布任何视角「正常」**，不清除任何 DEFERRED，不放宽任何阈值、断言、超时。
- 复核 8 条阻断项中本批仅补齐 A-2 的取证部分；A-1（r08）等仍红，详见 §7。
- 完整回滚件已保留，见 §4。

## 1. 源码身份（未 tar 工作区）

| 项 | 值 |
|---|---|
| HEAD | `7b6f2e9 feat(camo): R1-d enter tickets and R2 dual-clock idle phase` |
| 提交前工作树 | 干净（`git status --short` 空） |
| 源码包 | `git archive --format=tar.gz HEAD` → `tmp/wsnet-7b6f2e9.tgz` |
| 包大小 / md5 | 4,878,382 B / `7523fd91dc6fadafc2ef175425b0e497` |
| 远端 | `/root/wsnet-src-7b6f2e9.tgz`，md5 一致；展开树 `/root/wsnet-7b6f2e9`，`NO_GIT=no`（无 `.git`） |
| wasm | 三处 `wsnet_web_bg.wasm` md5 均 `e7c0c6776e89e8a76d42ac0c94a40a84`，与 HEAD 一致 |
| 内容自检 | `r2_dual_clocks.rs`、`camo-export.cjs`、`web/portal/index.html`、两处 pkg wasm 均在包内 |

`tmp/` 被 `.gitignore` 忽略：`verdict.py`、独立复核正文、循环账、全部证据日志均属
**本地 ignored 证据**，不进入 tracked 源码包；`7b6f2e9` 的提交信息提到这些文件属
账目表述，需按此边界理解。

## 2. 三件发布产物（同源，均由导出树构建）

| 产物 | 路径 | 大小 (B) | md5 |
|---|---|---|---|
| Linux Hub | `/root/wsnet-7b6f2e9/target/release/wsnet` | 21,305,568 | `2b3977c02a13a1a8e83471570469382b` |
| Windows 客户端 | `tmp/export-7b6f2e9/release/wsnet-0.2.0-x86_64-pc-windows-gnu.exe` | 21,337,909 | `eb27b8bd6354cfa0b8a8da89aa605e06` |
| 伪装扩展 | `tmp/export-7b6f2e9/release/extension-disguise.zip` | 680,990 | `643af51c3332240f9ca7e385d50a1a19` |

Linux Hub 由远端从同一 `git archive` 展开树离线构建（`/root/wsnet-build-20261107.log`，
`Finished release profile ... in 4m 54s`）。三件上传前后 md5 逐一对齐：
`/root/dl-7b6f2e9/wsnet.exe.new`、`tab-helper.zip.new`。

### 2.1 发布件降级问题（已修复，原始证据保留）

从导出树首次构建时 `extension-disguise.zip` 变成 764,325 B（`c5e05db…`），
JS 未压缩、`strings: 0 literal(s) encrypted`。根因：
`scripts/extension-variant.mjs` 的 `loadModule()` 回退路径写死
`ROOT/../.tools/node-tools/node_modules`；导出树位于 `tmp/export-7b6f2e9` 时该路径
解析到 `tmp/.tools/...`（不存在），`terser`/`acorn` 静默缺失，脚本降级输出且
`release.sh` 无 fail-fast。**源码身份未改**（HEAD / 源码包 md5 未变）：在工作区相对
位置补齐 `node_modules`（4.7 MB）后从同一导出树重生成，得到
`terser: yes`、398 处字面量加密、680,990 B。

**关键复现证据**：重生成 zip 与提交前工作区产物 md5 **逐字节相同**
（`643af51c…`），证明降级纯属构建环境、源码与资产无差异。降级件已留档
`tmp/mitm/out-loop-r3/extension-disguise-unminified.zip`，日志
`release-variant-fixed.log`。

### 2.2 Windows exe 4,674 B 差异归因（已坐实）

导出树件 21,337,909 B (`eb27b8bd…`) vs 工作区旧件 21,333,235 B (`726b7f3b…`)。

- `crates/wsnet-hub/build.rs:63-67` 把构建时刻注入 `WSNET_BUILD_HTTP_DATE`，
  `server.rs:1810` 以 `BUILD_LAST_MODIFIED` 内嵌。二进制提取：
  旧件 `Sat, 07 Nov 2026 04:40:36 GMT`，新件 `Sat, 07 Nov 2026 06:57:58 GMT`。
- 其余独有可打印串只有 200 / 206 条，且成对呈现「相同源码行号 + 不同邻接机器码」，
  属编译器布局 / 重定位差异。
- **真实流量直接印证**：部署后 camo 门抓到的壳响应
  `last-modified: Sat, 07 Nov 2026 06:57:58 GMT`，与导出树件内嵌值完全一致，
  同时证明本次取证用的确是与部署同源的二进制。
- 排除项：wasm 三处 md5 一致；web 资产集合 `workspace-only: 0 / export-only: 0 /
  total 80/80`；zip 逐字节一致。

结论：差异为构建时注入的时间戳 + 编译布局，**非源码 / 嵌入资产差异**。
**发布口径以导出树产物为唯一依据**，工作区旧件不再作为发布依据。
首次导出树构建曾因 C 盘写满报 `os error 112`，清理 `target/debug/deps`
（`robocopy /MIR /MT:32`，释放 38.21 GB）后重建成功。

## 3. 部署前基线（同一把尺子）

`verify-deploy-before-7b6f2e9.log`，线上旧件 `2f016ceb…`、active PID 2017127：
**服务端 1–19：16 PASS / 3 FAIL / 0 DEFER**。3 个红均为预期版本差异：

| # | 项 | before 实测 |
|---|---|---|
| 2 | R1-d 票据 | `loc=/portal/#gate=59b3bb0a…`（64 字符纯 hex）、`shape_ok=no`、`differ=no` —— 部署级常量标签，正是 R1-d 要消除的对象 |
| 8 | zip md5 | `d425f6e4…` ≠ `643af51c…` |
| 9 | exe md5 | `34171643…` ≠ `eb27b8bd…` |

**尺子修正记录（3 处，全部为收紧或纠错，无一处放宽）**：

1. `expect()` 参数顺序写反（调用 `<id> <描述> <实际> <期望>`，函数按
   `<id> <实际> <期望> <描述>` 解析），产生 12 个假 FAIL。修正后重跑，假红清零。
   坏尺子日志留档 `verify-deploy-before-RULER-BUG.log`、
   `verify-deploy-before-ruler-v2.log`。
2. 断言 2 **新增**线格式硬判据 `^[0-9]+\.[0-9a-f]{32}\.[0-9a-f]{64}$`
   （源码 `gate_token.rs::enter_ticket` 的 `expiry.sid.tag`），并保留
   「两次 `/enter` 票据不同」（`fresh_sid()` CSPRNG）。新增判据，非放宽。
3. #19 的第 4 个关键词 `admin` 在管理页**从来不存在**（`web/admin/index.html` 0 次、
   线上页面 0 次），旧收据「命中 4/4」不可能用它。换成 4 个结构标记
   `overlay` / `id="acl-form"` / `id="config-section"` / `id="overlay-path-display"`，
   4/4 门槛不变，判据更严格。

客户端 20–31 项只在部署后跑（无 before 对照），不拼接。

## 4. 部署过程（stamp `20261107-152215`）

`deploy-7b6f2e9.sh`：三件 md5 预检 → `systemctl stop wsnet` → 全量备份 →
**停机状态旧件 `hub check`（exit 0）** → `install -m 755` 换 Hub →
**停机状态新件 `hub check`（exit 0）** → 下载件 `.new` + md5 + `mv -f` 原子替换 →
`systemctl start wsnet` → active（PID 3803374）。脚本带 `trap cleanup EXIT`：
任何异常自动恢复二进制、两件下载件并重启服务。

| 回滚件 | md5 |
|---|---|
| `/usr/local/bin/wsnet.bak-20261107-152215` | `2f016ceb2e7ec2c250c4c4ca7bb4d9b3` |
| `/opt/wsnet/downloads/wsnet-x86_64-pc-windows-gnu.exe.bak-20261107-152215` | `341716431643661a2ce64a85765726ca` |
| `/opt/wsnet/downloads/tab-helper.zip.bak-20261107-152215` | `d425f6e44459e2105f01732b82b16498` |

部署后线上：Hub `2b3977c0…`，下载件 `eb27b8bd…` / `643af51c…`，
`journalctl` 显示 `publishing a download ... bytes=21337909 / 680990`。
`/etc/wsnet/server.toml` 未改；admin 端点须走 `http://192.168.100.71:18444`
（`127.0.0.1:18444/api/state` 回 403）。

## 5. 31 项部署验收（部署后）

| 范围 | PASS | FAIL | DEFER |
|---|---|---|---|
| 服务端 1–19 | **19** | **0** | **0** |
| 客户端 20–31 | **10** | **0** | **2** |
| 合计 | **29** | **0** | **2** |

- #2 转绿：`status=303 len=108 shape=expiry.sid.tag differ=yes
  ticket_basic=200 raw_basic=200`，raw key 兼容保留，`Location` 无 userinfo。
- #8/#9 转绿：md5 与本地导出树产物一致。
- #29/#30 **DEFER（不假 PASS）**：SOCKS5 `status=000`，Hub `/api/state` `online=[]`
  —— P0-1 出口节点离线，属环境状态，不是本次部署回归。
- 客户端尺子修正：#24 当前 `/api/config` 有第五键 `kind: "client"`（配置信封鉴别
  字段），判据由「恰好四键」改为「四必需键齐全 **且** `kind == client`」（多加一条
  硬断言）；#27 overlay 路径改为从 `/api/config` 的 `overlay_path` 动态读取
  （实际为 `tmp/client-verify.overlay.json`，脚本原先猜成 `.toml.overlay.json`），
  并收紧为「文件存在 **且** 内容含保存值」。坏尺子日志
  `verify-client-RULER-BUG.log` 留档；临时配置已复原（overlay 文件已删除）。
- 临时客户端用 `tmp/client-verify.toml`（SOCKS 11081 / admin 18445），
  不触碰 `C:/Users/Administrator/wsnet/client.toml`；daemon 日志 0 error / 0 panic。
  验收后已停止该临时 daemon。

## 6. §5 固定收尾：部署后真实二进制 ≥90 s 取证

`web/e2e/test-camo-regression.cjs`，`CAMO_SECS=120`、`CAMO_DUMP=1`、
`HUB_EXE=导出树 release 件`、`CAMO_EXPORT_DIR=deployed-idle`，退出码 0。

- 21 条解密请求 / 120 s；`max_gap=46.09s`。
- 断言 15：`frag1=d7caac2c…(108B)`、`frag2=4ce25045…(108B)` 两次不同，
  `basic=200 query=101 forged=404` —— `query=101` 是**真实 WS upgrade 探针**，
  证明中间件确实放行；forged 同形 404。
- 断言 4 `max_gap=46.09s ≥ 10s`（原线未动）；4b `gaps=20 clustered@20s±10%=0
  cluster_frac=0.000 max_gap=46.09s`，30 s 线是新增收紧守卫，不是改 4 的线。
- 断言 13 显式 **DEFER**（需 ≥5 次真实重连 / ≥250 s 窗口，不制造断连）；
  5 / 6 按批次顺序 skip，未 weaken。
- 导出 `deployed-idle/{wire.log,http.log,clienthello.jsonl}`。

### 6.1 同口径重判（`r3-calibrated-20261107`，`capture_profile=idle`）

| 样本 | PASS | FAIL | DEFERRED | N/A | UNDETERMINED | overall |
|---|---|---|---|---|---|---|
| `idle`（修复前，本次用当前尺子重算） | 9 | 7 | 6 | 3 | 0 | 未达标 |
| `deployed-idle`（部署后） | 10 | 5 | 6 | 3 | 1 | **未达标** |

状态迁移仅两项：`V1-5b` FAIL→PASS（静默量级贴近基线，实测 `0.518×`）；
`V3-3` FAIL→**UNDETERMINED**（POST 去重尺寸 14、N=16，阈值 ≥20 物理不可达，
按 0 样本 / N 门槛守卫不判 FAIL 也不判 PASS，**不是换绿**）。

**部署前后同批代码对照**（`idle-r2` 修复后/部署前 vs `deployed-idle`，同一尺子、
同为 idle 剖面）：counts 完全相同（10/5/6/3/1）、三视角结论完全相同、
**逐项状态差异 0**。指标仅在正常波动内：`V1-5` 31002→30731 ms、
`V1-5b` 0.523→0.518×、`V3-1` 4.374→4.294 bit、`V3-2` 0.24→0.28、
`V3-3` 15→14、`V3-5` 1→1。结论：**部署未引入流量回归**；
R1-d / R2 行为在导出树件与本地台架一致。

仍开项：`FAIL` = `V1-1..V1-4`（R4 未实施）、`V3-5`；
`DEFERRED` = `V2-8`、`V2-9`、`V3-1`、`V3-2`、`V3-4`、`V3-6`；
`UNDETERMINED` = `V3-3`。三视角 ① 未达标 / ② 未闭环 / ③ 未达标。

## 7. 仍未闭环（复核 NO-GO 仍成立）

1. **A-1 全工作区测试未全绿**：`r08_residency_fairness` 时间敏感失败仍在。
   低负载串行 `--test-threads=1` 为 `13 passed; 1 failed`
   （`workspace-test-serial-lowload.log`，`SERIAL_TEST_EXIT=101`）。
   `CONTROL_DEADLINE=100ms` 一行未改、测试未删；按计划 §8.4 已知 advisory 如实记账，
   不算 R2 引入的红，也不借机掩盖。
2. **A-2 §5 固定收尾**：本批已补齐「部署 + ≥90 s 取证 + 同口径重判」，
   但「整改后再次独立只读复核」**尚未发起**。
3. `V1-5b` 独立复采（≥250 s 或多轮 ≥120 s）、每个 gap 的连接角色 / 方向 / profile
   标注：未做。本次 `capture_profile=idle` 已显式写入产物，不拼接其它剖面。
4. **active 剖面未取证**：`V3-1/2/3/4` 仍 DEFERRED / UNDETERMINED；
   `V3-2` 的 idle PASS 不得拼接进 active（profile gate 已把不匹配剖面的 PASS
   降级 DEFERRED，原 value/threshold/N 不变）。
5. **web 层定时上行源**：`web/portal/main.js:995,1003,1196-1197` 的 5 s
   `GET /api/peers` 不经 `LiabilityPhase`；camo 门不加载 portal UI，属台架结构性
   缺席（`tmp/mitm/uplink-source-audit.md`），生产浏览器打开门户会污染 idle 剖面。
   三端 + wasm 腿 / node supervisor / Hub supervisor 反例测试未完成。
6. `force_phase` 证据边界：`r2_dual_clocks.rs` 的 C0/C1/C2/C3 用强制相位，
   不得据此声称真实三端进入 Idle。
7. `V2-9` 生产 h2 头形（HPACK）、`V2-8` 第二会话共享声明、`V3-6` ≥250 s 重连窗口：
   均未取证。
8. `V1-1..V1-4`：R4 仍 NO-GO；`R4-p`（切 provider 零 fork 补 PQ）需联网 +
   `cmake` + 统一 provider，**待用户裁决**，本批未触发。
9. P0-1：生产 `/api/state` `online=[]`，出口节点离线（不是旧客户端）。
10. Idle 代价披露：主动探测式判死与绝对时间边界停摆；被动
    `Wake::CarrierGone → Degraded → grace 10s → give_up_degraded` 与
    `SessionState::Closed` 仍在。见 `docs/DESIGN.md §5.3`、`loop-round3.md §10.5`。

## 8. 回滚

```bash
systemctl stop wsnet
cp -a /usr/local/bin/wsnet.bak-20261107-152215 /usr/local/bin/wsnet
cp -a /opt/wsnet/downloads/wsnet-x86_64-pc-windows-gnu.exe.bak-20261107-152215 \
      /opt/wsnet/downloads/wsnet-x86_64-pc-windows-gnu.exe
cp -a /opt/wsnet/downloads/tab-helper.zip.bak-20261107-152215 \
      /opt/wsnet/downloads/tab-helper.zip
systemctl start wsnet
```

## 9. 证据文件（均在 ignored `tmp/mitm/out-loop-r3/` 等本地目录）

`release-from-archive.log`、`release-variant-fixed.log`、
`extension-disguise-unminified.zip`、`deploy-7b6f2e9.sh` / `.log`、
`verify-deploy-7b6f2e9.sh`、`verify-deploy-before-7b6f2e9.log`、
`verify-deploy-after-7b6f2e9.log`、`verify-deploy-before-RULER-BUG.log`、
`verify-deploy-before-ruler-v2.log`、`verify-client-7b6f2e9.sh` / `.log`、
`verify-client-RULER-BUG.log`、`client-verify-7b6f2e9.log`、
`deployed-idle-gate.log`、`deployed-idle/{wire.log,http.log,clienthello.jsonl,
verdict-r3-gated.json,verdict-r3-gated.md}`、`deployed-idle-verdict.log`、
`idle/verdict-r3-gated-current.{json,md}`、`workspace-test-serial-lowload.log`。

## 10. 后续批次补正记录（不改变本收据的部署结果）

> 本收据记录的是 `stamp=20261107-152215` 的**验证性部署**。以下为之后第 4 轮补证与
> 第 5 轮「先修尺子」的补正登记，**不改写 §1–§9 的历史陈述**，也不改变部署本身的三件
> md5、31 项验收（29 PASS / 0 FAIL / 2 DEFER）与「部署未引入流量回归」结论。
> 完整循环账 `tmp/mitm/loop-round3.md §10.8 / §10.9`，索引补正
> `tmp/mitm/out-loop-r3/round4-evidence-index.md §8`。

1. **A-2 收尾**：§7(2) 所写「整改后再次独立只读复核尚未发起」是 15:22 时点陈述。
   第 4 轮独立只读复核已发起并落盘 `tmp/mitm/expert-review-round4.md`（175 行），
   裁定 **不通过（维持 NO-GO，不得部署上线；仍不得宣布任何视角「正常」）**。
   第 5 轮整改后复核仍待发起。
2. **A-4 active 剖面**：§7(4) 所写「active 剖面未取证」也是 15:22 时点陈述。
   第 4 轮已产出 `active-r4/`（150 s、372 条解密请求、367 条 `POST /api/events`、
   `V3-3 PASS 163 (N=367)`），但同批必须披露：**76/76 SOCKS CONNECT 全部 `REP=1`、
   业务成功率 0**（P0-1 出口节点离线），**该窗口不是 P0′「持续活跃浏览」基线**，
   `V3-1` / `V3-4` 不得据此判 PASS。
3. **N3 `ACTIVE_GATE_EXIT=1` 披露（此前未写入本收据）**：
   `tmp/mitm/out-loop-r3/active-r4-orchestrator.log:1` 记
   `ACTIVE_GATE_EXIT=1 ACTIVE_DRIVER_EXIT=0 elapsed=151.9s`；
   `active-r4-gate.log:4777-4778` 为 `FAIL 4 / 4b max_gap=1.25s`。
   **active 窗口不是「门全绿」**。4/4b 是修尺子前 idle-only 节拍断言在密集 active 负载下的
   剖面不适用系统性假红，既不是产品回归，也不是放宽断言；历史日志保留不改。
4. **A-1**：§7(1) 的「未全绿」在后续批次出现了**一次概率性全绿**
   （`workspace-test-round4.log`，75 targets / 0 FAILED / 0 panicked，r08 `14 passed; 0 failed`），
   但同一 `r08_tcp_saturation` 用例 10 次独立单跑为 **6 通过 / 4 失败**，
   `CONTROL_DEADLINE=100ms` 未改、测试未删 ⇒ 仍按 §8.4 既有 flake 如实记账，
   **不写成「A-1 稳定闭环」**。另：该日志的「exit 0 / 18 m 49 s」来自后台任务运行记录，
   不能从日志本身独立核验（按存疑须澄清处理）。
5. **第 5 轮修尺子（只改尺子 / 台架 / 账目，未重新部署）**：
   `tmp/mitm/verdict.py` → `r3-calibrated-20261107-rev2` 引入 `PROFILE_N/A`；
   `web/e2e/test-camo-regression.cjs` 增加 `--capture-profile` 感知（默认 idle 行为不变）；
   `rev2/comparison.md` 用同一把修好的尺子重判全部落盘证据，
   **六份正式判定表三视角与 overall 全部不变**，唯一迁移是 3 项剖面不适用的假红
   `FAIL → PROFILE_N/A`；原始 `verdict-r3-gated.*` 一字未动，未重跑抓包，
   未放宽任何阈值 / 断言 / 超时，无真实 FAIL 被降级。
   修尺子后的 active 门虽变 `ACTIVE_GATE_EXIT=0`（`profile_skips=2`），但同窗口 driver
   仍 47/47 全失败、业务成功率 0 ⇒ **门变绿不等于 A-4 闭环**。
6. **第 6 轮第 1 步 M5 显式记账（对应 `expert-review-round5.md §6.2 M5`）**：
   第 5 轮 rev2 重判 3 项 `FAIL → PROFILE_N/A` 迁移之一为修复前 `idle` 的
   `V3-3 FAIL 14 (N=20) → PROFILE_N/A`（`rev2/idle.json`、`rev2/comparison.md`），
   也是 before 样本里唯一 N≥20 的 V3-3 数值。这是**剖面适用性纠错**（active-only
   指标在 idle 剖面不适用），`value / threshold / n` 原样留存可复算；改为
   `PROFILE_N/A` 后 before/after 对照失去一个可比 V3-3 数值。**此为纠错，
   非尺寸分布改善、非流量退化，不改变 NO-GO**。同义登记见
   `tmp/mitm/loop-round3.md §10.10 M5` 与
   `tmp/mitm/out-loop-r3/round4-evidence-index.md §8.6`。

**结论不变**：`DEFERRED` / `FAIL` / `UNDETERMINED` 均未清零，三视角
①未达标 / ②未闭环 / ③未达标；A-5 仍未闭环。**维持 NO-GO、不得部署上线、
不得宣布任何视角「正常」**。
