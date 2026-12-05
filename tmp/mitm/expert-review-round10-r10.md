# 独立只读复核报告：R10 证据链（2026-11-28）

**复核人身份声明**：本复核未参与任何前序轮次的实现、修复、抓取或裁定；全程只读。未修改/删除/重命名任何产品代码、测试、尺子（verdict*.py）、阈值/断言/超时、证据日志、裁定产物、脚本、台账或 git 状态；未运行 build / cargo test / e2e / camo gate / deploy；未触碰 hosts、系统代理或后台进程（仅用 `Get-ItemProperty` 只读读取注册表值）。唯一写入即本文件（写入前确认 `tmp/mitm/expert-review-round10-r10.md` 不存在）。

**结论依据**：仅基于本人用 Read / Grep / 只读 python / sha256sum / `git diff`（只读）亲自读取的落盘文件。凡无法独立验证者Explicitly标为「存疑须澄清」。

---

## 一、总体结论

**R10 证据链的核心事实均可独立复算成立，未发现阈值放宽、断言/超时放宽、删测试、跨剖面拼接 PASS 或证据伪造。NO-GO 继续有效且判定正确：③ 因 V3-1 按用户裁定维持 DEFERRED 而为「未闭环」，总体「未闭环」。**

分项：①正常 / ②正常 / ③未闭环，总体未闭环；21 PASS / 3 N/A / 1 DEFERRED，0 FAIL / 0 UNDETERMINED，唯一 DEFERRED = V3-1 —— 均与本人只读复算一致。

三处「存疑须澄清」（均为披露口径/证据身份表述精度问题，不改变上述结论）：

1. hub.rs 的 TTL 改动行号实际为 `crates/wsnet-hub/src/hub.rs:2442`（说明性注释在 2424–2435，其中 2429 提到 `[450,1350]`），非提示词所称「~hub.rs:2429」。
2. 提示词称 V3-6「gaps ranging 546150–1224147ms」；本人从原始 `wire.log` 重算的**全部 12 个** gap 实际范围为 **494035–1224147ms**。546150 只是尺子 `note` 中 `gaps[:8]` 截断显示的下界（`verdict-r8.py:701` 明写 `gaps[:8]`），并非完整范围。裁定产物未写错，仅提示词表述不完整。
3. `source_binary_gaps=[]` 的严格性：①/②/V3-5 证据仍来自早于最终二进制 405a6114 的旧 exe（V2-9 `h2-headers.json` 明写 `exe_sha256=d82433f2…`，`verdict-r8.py:181` 的期望 SHA 亦为 d82433f2；V3-5 的 h2-inflight 证据来自 2026-11-11）。r9/r10 汇总器的等价性论证是「TTL 改动仅在 hub 侧 AuthOk `expires_at`，不影响客户端侧 ①/②/V3-5」，该论证在代码层成立且 note 中如实披露 SHA/路径，但严格意义上这些项并非用 405a6114 重抓；若循环协议要求「所有项均为最终二进制」，则此处口径须澄清。不构成放宽/伪造。

---

## 二、逐项发现

### 0. 前置：尺子与时间线

- `tmp/mitm/verdict-r8.py` SHA256 = `d57c29f64ab646b26491843c6ba12d77bc4a475e57d4c1102bdca2d779d2a014`（本人 sha256sum），与提示词所称 SHA **完全一致**。只读通读全文：V3-6 判据仍在 `verdict-r8.py:693-701`，`shown=1-tight`、PASS 条件 `tight < 0.60`、阈值字符串 `">= 0.40（N>=5，无稳定周期）"`（第 700 行）、gap 门 `>= 5000` ms（第 694 行）均逐字未变。裁定产物中 V3-6 阈值字符串与尺子一致。
- 官方门 `web/e2e/test-camo-regression.cjs` SHA256 = `b072d9522992098820a20b08cb9a22e01af605b20b6ed321066f3049c2781a58`，mtime **2026-11-11 19:59**，R10（11-28）期间未改。`git diff` 显示其相对 HEAD 仅有 19 行**新增**（断言 16「API same-origin fetch context」），无删除/放宽，且为 11-11 的收紧改动（早于 R10）。

### 1. V3-6 修复证据链 —— 成立

- **代码改动**：`crates/wsnet-hub/src/hub.rs:2436-2443`：`let ttl_secs = { let nominal = self.session_ttl_secs; rand::thread_rng().gen_range(nominal / 2..=nominal * 3 / 2) };`；`AuthOkFields.expires_at = now.wall_secs + ttl_secs`（第 2449 行）。注释（2424–2435）明确「只改 AuthOk 的 signed expires_at；两个 250ms driver period 与 20s keepalive phase gate 均不动」。只读核对常量：`RECOVERY_SUPERVISOR_INTERVAL_MS: u64 = 250`（`hub.rs:154`）、Node `LIABILITY_TICK_INTERVAL = Duration::from_millis(250)`（`crates/wsnet-node/src/hub.rs:99`）、`KEEPALIVE_INTERVAL_SECS: u64 = 20`（`crates/wsnet-limits/src/lib.rs:374`）——均为文档值，未见放宽/删除测试。
- **可验证性限制（存疑须澄清）**：未找到 2026-11-27（修复前）工作树快照，`find tmp -name hub.rs` 仅见 11-08/11-09 旧快照，无法对「本轮只改了 TTL 一处」做逐字节基准确认。但可见事实是 TTL 代码正确存在、周期/保活常量未变、尺子 SHA 未变、无测试删除迹象。
- **最终二进制**：`target/debug/wsnet.exe` SHA256 = `405a61145200b098bad859d9abb08d2ac35bc1682c40d0bfe9b75a7237a58092`（本人 sha256sum，与 `deps/wsnet-8fcc551309334188.exe` 同 SHA），与 `run-meta.txt:2` 一致。
- **采集真实性**：`tmp/r8-work/run-reconnect-10800.sh:15` 显示使用**官方门** `node web/e2e/test-camo-regression.cjs --capture-profile=reconnect`（非临时副本）。`tmp/r8-work/reconnect-10800-jitter/run-meta.txt`：`WINDOW=10800s`、`NO_MANUFACTURED_DISCONNECT=1`、`GATE_EXIT=0`、START/END 相差 10805s。`gate.log`:2-19 全部硬断言 `ok`、`failures=0`（第 28 行）；断言 13 为 `DEFER`（门自身重连检查按 §4 R2 A5  deferred，需另开窗口），V3-6 PASS 来自尺子对 `wire.log` 的独立判定，不是门断言翻绿。
- **独立重算（只读 python）**：从 `wire.log` 按尺子逻辑取 `kind=open` 的 `t_ms`，得 39 个 open，`gaps>=5000ms` 共 **N=12**，全部 gaps = `[1070018,1224147,924125,827221,546150,641176,958026,1009058,787141,711192,494035,642014]`，中位数 807181，±20% 带内 5/12 → `tight=0.4167<0.60`，`shown=0.583`。与 `reconnect-10800-jitter-r8.json:281-288` 的 V3-6 `value=0.583,N=12,status=PASS` **完全一致**；其 `script_sha256=d57c29f…` 与尺子一致，`capture_profile=reconnect`。
- **旧 exe 基线证伪**：独立重算 `reconnect-4700/wire.log`（`run-meta.txt` EXE_SHA=d82433f2…）得 N=5、gaps=`[901005,902021,901020,902015,902009]`（恒定 901–902s），`tight=1.0,shown=0.0` → 真实 FAIL。修复依据真实，非编造。

### 2. V3-2/3/4 regrab —— 成立

- **临时门补丁**：`tmp/r8-work/make-active-gate.py` 仅 4 处 test-rig 补丁（暴露 socks/hub 端口、gate key、hub.toml 加 `connect_address` public + `127.0.0.0/8` ACL）。`diff -u web/e2e/test-camo-regression.cjs tmp/r8-work/camo-active-gate.cjs` 仅显示这 4 处，**无任何断言/阈值/超时改动**。本人将 `make-active-gate.py` 在内存中回放（拦截写盘）得到 SHA `53e64f78a455b5bd8c9c31691f0cc828469c5ae1dccc5e5731248b96ceb65cd3`，与落盘 `camo-active-gate.cjs` SHA **逐字节一致**，确认无隐藏补丁。官方门 mtime 11-11 未改（见 §0）。
- **阈值**：`tmp/r8-work/v3-camo-metrics.py:11-16`：`BIG_RECORD=5120`、`BIG_MIN_RECORDS=6`、`BIG_MIN_BYTES=100*1024`、`BIG_MIN_PEAK=8000`、`TOP3_MAX=0.60`、`POST_DISTINCT_MIN=20`，与计划逐字一致，未放宽。脚本 SHA256 = `6e798b810b1bf456f6dc0b6ba76405f7f4f3e2875142baf115579a55b6b1e41c`，与 `v3-metrics.json:10` 一致。
- **独立重算（只读 python）**：从 `active-final/wire.log`（6874 行）+ `http.log`（1542 行）按 `v3-camo-metrics.py` 同逻辑重算：V3-2 `top3=0.304`（N_up=784，top3=1121×101/1117×96/3891×41）≤0.60；V3-3 POST content-length 去重 `distinct=282`（N_post=766）≥20；V3-4 `records>5120=5144`、`bytes=81496384`（81.5MB）、`peak=16401`（N_dn=6086），三门槛均满足。与 `active-final/v3-metrics.json` **完全一致**。
  - 补充排查：5144 条大记录全部位于单一连接 `c2`（非跨腿重复计数）。`big-*.bin` 三文件合计约 60MB 小于 wire.log 的 81.5MB，源于 `run-meta.txt:8-16` 记录的 curl `--max-time 25` 截断/连接重置（下载 374MB 的原文件仅部分落盘），wire 层已收到的字节被如实记录；非伪造。
  - 另一个 v3metrics 产物 `reconnect-10800-jitter-v3metrics.json`（诊断用，非汇总输入）中 V3-4 为 DEFERRED（0 条大记录），进一步证明未用别的窗口的大响应拼接凑 PASS。
- **元数据/门**：`active-final/run-meta.txt`：`EXE_SHA=405a6114…`（=最终 exe）、`WINDOW=120s`、`GATE_EXIT=0`、`PROXY_RESTORED=1`。`gate.log`:2-19 全部硬断言 `ok`、`failures=0`，`capture_profile=active`（第 28 行）。采集用临时门（`run-active-final.sh:22-25`），补丁仅为测试工装。

### 3. 聚合器与 R10 结果 —— 成立

- **diff 审计**：`aggregate-r8.py`→`r9.py` 仅改 `FINAL_EXE_SHA`（d82433f2→405a6114）、版本标签、V3-6 来源 4700s→10800s 及注记；`r9.py`→`r10.py` 仅改 V3-2/3/4 来源（11-11 旧二进制台架→active-final 单窗口）、CLI 参数名、`source_binary_gaps=[]`、标签/元数据。**`view_status()`、`overall` 逻辑、V3-1 强制 DEFERRED（`aggregate-r10.py:98-105`）、阈值字段来源均未改**。SHA：r8=`594fb5e6…`、r9=`902bcee9…`、r10=`dc51d79b…`（与 `r10-aggregate.json:19` script_sha256 一致）。
- **R10 产物只读复算**：`tmp/r8-work/r10-aggregate.json`：`views={①:正常,②:正常,③:未闭环}`、`overall=未闭环`、`counts={PASS:21,N/A:3,DEFERRED:1}`、`source_binary_gaps=[]`。本人用其 `items` 重放 `view_status` 逻辑得相同 views/counts；唯一 DEFERRED=`V3-1`；`V2-9=PASS`（满足 ②「正常」硬绑定）；三个 N/A（V2-7/V2-5c/V2-5d）note 均含「实测差异/已裁决/风险台账」三要素。整体判定、③未闭环与提示词一致。
- **V3-1 依据**：`p0prime-entropy-evidence.md:26-39` 两份真实浏览器 300s 活跃基线 C>S 熵 1.484 / 1.465 bit，远低于 §2 ≥4 bit；43/56 同一 949B GET。`idle-r8.json:226-233` V3-1=4.317 bit、DEFERRED、阈值「§2 标记『阈值待重定、先补证据』」。维持 DEFERRED 不放宽正确。

### 4. 证据未覆盖与代理恢复 —— 成立

- 元数据 input SHA 与本人 sha256sum **逐项一致**：`r10-aggregate.json` 的 `idle-r8=3bc6ac96…`、`active-final=1716996f…`、`p0prime-evidence=487352a1…`、`reconnect-r8=21807f11…`；`active-final/v3-metrics.json` 的 `wire.log=85ab371f…`、`http.log=4fffc915…`、`clienthello.jsonl=bd1dc125…`；`reconnect-10800-jitter-v3metrics.json` 的三项输入 SHA 亦与 reconnect 目录实际文件一致。`reconnect-10800-jitter-r8.json:20` 的输入规模（232440B/1891 行、600710B/850 行、38133B/39 行）与 `wc` 一致。**未见原始证据被覆盖或改写。**
- 代理：只读 `Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings` → `ProxyEnable=1`、`ProxyServer=127.0.0.1:7897`，与 `v3-234-regrab-plan.md` 记录的「恢复为 1，ProxyServer 原值 127.0.0.1:7897」及 `run-meta.txt:19 PROXY_RESTORED=1` 一致。**已恢复。**

---

## 三、最终判定

- **NO-GO 正确仍然有效**：③ 因 V3-1 按用户裁定 DEFERRED 而「未闭环」（P0′ 基线证伪 ≥4 bit 支撑，降阈值属放宽被禁），据尺子 `view_status`（`verdict-r8.py:723-754`）与铁律「DEFERRED 清零前不宣布正常」，总体「未闭环」，不可放行。
- **阈值放宽**：未发现。尺子 SHA、V3-6 判据字符串、metrics 六项阈值、官方门断言、聚合器 view_status/overall 均未放宽；hub.rs TTL 抖动为产品侧修复，不触碰判据。
- **跨剖面拼接 PASS**：未发现。每指标单源（①/②/V3-5←idle-r8；V3-2/3/4←active-final；V3-6←reconnect-10800），`capture_profile` 声明完整；重连窗口的 V3-4 如实为 DEFERRED，未挪用。
- **证据伪造**：未发现。V3-6 与 V3-2/3/4 均由本人从原始 wire.log/http.log 独立重算复现；采集用官方门（重连）或仅 4 处工装补丁的临时门（active）；门日志 `failures=0`。
- **两个新指标产物是否诚实重算**：**是**。`active-final/v3-metrics.json`（脚本 SHA `6e798b81…`）与 `reconnect-10800-jitter-r8.json`（尺子 SHA `d57c29f…`）的数值均与本人从原始日志独立重算逐项吻合，脚本/输入 SHA 自洽，未见为过关而调整数据或阈值。

**（报告完）**
