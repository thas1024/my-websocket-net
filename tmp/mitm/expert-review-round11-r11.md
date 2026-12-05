# 独立只读复核报告：R11 证据链（2026-11-28）

**复核人身份声明**：本人未参与任何前序轮次（含今日 R11）的实现、修复、抓取、裁定或汇总；全程严格只读。未修改/删除/重命名任何产品代码、测试、尺子（verdict*.py）、阈值/断言/超时、证据日志、裁定产物、脚本、台账或 git 状态；未运行 build / cargo test / e2e / camo gate / deploy；未触碰 hosts、系统代理或后台进程。全程仅用 Read / Grep / 只读 python / sha256sum / diff / stat / git status（只读）。唯一写入即本文件（写入前后均确认 `tmp/mitm/expert-review-round11-r11.md` 不存在，未覆盖任何前序报告）。

**结论依据**：仅基于本人亲自读取的落盘文件。凡无法独立验证者均标为「存疑须澄清」。提示词中的结论、摘要、台账、索引均未作为依据。

---

## 一、总体结论

**R11 证据链的核心事实均可独立复算成立。未发现阈值放宽、断言/超时放宽、删测试、跨剖面拼接 PASS 或证据伪造。NO-GO 继续有效且判定正确：③ 因 V3-1 按用户裁定维持 DEFERRED 而为「未闭环」，总体「未闭环」，不可放行。**

- `tmp/r8-work/r11-aggregate.json`：`views={①:正常, ②:正常, ③:未闭环}`、`overall=未闭环`、`counts={PASS:21, N/A:3, DEFERRED:1}`、0 FAIL / 0 UNDETERMINED、唯一 DEFERRED=V3-1、`source_binary_gaps=[]` —— 本人用其 items 重放 `view_status()` 逐项复算，与声明值完全一致。
- R10 的唯一实质存疑（①/②/V3-5 仍为旧 exe d82433f2 的等价性论证）在 R11 已实质性消除：**②/V3-5 有直接 exe 哈希绑定（405a6114）；① 为同批新抓、原始证据 SHA 与旧批不同、exe 在同一路径且 mtime 早于全部抓取**。但 ① 缺少专门的 exe.sha256 侧车文件，属形式性遗留，详见 §3.4。

---

## 二、逐项发现

### 1. 尺子派生 r8→r9（`tmp/mitm/verdict-r9.py`）—— 合规

- `verdict-r8.py` SHA256 = `d57c29f64ab646b26491843c6ba12d77bc4a475e57d4c1102bdca2d779d2a014`（本人 sha256sum mtime 2026-11-27 18:22），与 R10 复核报告记录及提示词声称完全一致，**未被 R11 触碰**。
- `diff -u verdict-r8.py verdict-r9.py` 仅 3 个 hunk：
  1. `verdict-r9.py:89-93` 新增 R9 docstring 说明块（纯注释）；
  2. `verdict-r9.py:185` `H2_EXE_SHA256`：`d82433f29ba9edfc56019f81ea041ef163c807fa59cef6b69f1eda5cb98c51ef` → `405a61145200b098bad859d9abb08d2ac35bc1682c40d0bfe9b75a7237a58092`；
  3. `verdict-r9.py:778` 元数据 ruler tag：`r8-20261127` → `r9-20261128-finalexe`。
- **未改动的核查**：`verdict-r9.py:160` `CH_SIZE_MIN, CH_SIZE_MAX = 1718, 2125`（V1-1 下界仍为 1718，未下调）；`:161` `CH_EXT_MIN, CH_EXT_MAX = 18, 19`；`:535` V1-1 `ok_size` 全样本 `1718<=s<=2125`；`:324` V2-9 `exe == H2_EXE_SHA256`；`:658-677` V3-5 `>= 2` 阈值与 `max_inflight >= 2`；`:703-713` V3-6 `">= 0.40（N>=5，无稳定周期）"` 与 `tight < 0.60`；`:737` `view_status()` DEFERRED→未闭环。diff 中无任何阈值/断言/超时/剖面门/V3-6 判定字符串变更。
- r7→r8 先例 diff 亦仅为版本标签 + docstring；R7 先例叙事属实、无放宽。

### 2. 重捕获 runner 派生（`tmp/r11-work/`）—— 合规

- `diff -u tmp/decision-b-20261124/run-sni-main.sh tmp/r11-work/run-sni-main.sh`：仅 `OUT` 路径 `decision-b-20261124/sni-main` → `r11-work/sni-main` 一处。
- `diff -u .../run-realdomain-safe.py .../run-realdomain-safe.py`：仅 `OUT`、`BACKUP` 两处路径。
- `diff -u .../run-h2-front-safe.py .../run-h2-front-safe.py`：仅 `OUT`、`BACKUP` 两处路径 + `web/e2e/test-camo-h2-evidence-decisionb.cjs` → `web/e2e/test-camo-h2-evidence.cjs`（`run-h2-front-safe.py:66`）。**无断言/阈值/超时变化。**
- decisionb gate 副本与官方 `web/e2e/test-camo-h2-evidence.cjs` 的实质 diff 仅 1 行：decisionb 多一句 `stream.on('error', () => {})`（证据采集防崩硬化，注释明写「Does not touch any assertion」）。判定逻辑等价。
- `diff -u web/e2e/test-camo-h2-evidence.cjs tmp/r11-work/test-camo-h2-inflight.cjs` 仅 4 类新增：
  1. `:48-52` HEADERS 条目加 `requestAt`/`responseAt` 与 `const rec`；
  2. `:62` `stream.respond()` 后盖 `rec.responseAt = Date.now()`；
  3. `:64` 新增 `stream.on('error', () => {})`（逐流吞错）；
  4. `:141-163` 新增 `h2-inflight.json`（含 `per_connection_peak`/`max_per_connection`）与 `H2_INFLIGHT_PEAK` 日志。
  **其自身的 `process.exit(HEADERS.length > 0 && pseudoOk && noDoubleHost && noConn ? 0 : 1)`（`:165`）逐字未变，无阈值/断言/超时变化。** 官方门 mtime 2026-11-21 15:21、SHA `8a6328d3...`，R11 期间未改。

### 3. ① 被动观察者重捕获 —— 成立

**3.1 真实域名 SNI 抓包（V1-1..V1-4/V1-6）**
- 源：`tmp/r11-work/realdomain-final/export/{wire.log,http.log,clienthello.jsonl}`；hosts 映射 `wsnet.thas.cc→127.0.0.1`（`run-realdomain-safe.py:29`）。
- gate exit=1（`tmp/r11-work/realdomain-final/gate.exit`）。`gate.log:353` 为 `FAIL 11. Host is the first header on >=95% of requests — 0/19 host-first; first={"sec-ch-ua":19}`；**旧批 `tmp/decision-b-20261124/realdomain-final/gate.log:353` 逐字同为这一 FAIL**。两份日志全文 diff 仅端口/cookie/token 等动态值，断言块完全一致。属长期待裁决项，非新增回归。
- **本人只读重算**（`verdict-r9.py:528-543,547-555,577-585` 同逻辑，bounds 1718/2125 与 18/19）：
  - V1-1 sizes=`[1814,1718,2085]`，median=1814，全部在 [1718,2125] → **PASS**（1718 恰为下界，证明下界未放宽）；
  - V1-2 ext=`[18,18,19]` 全部在 [18,19] → PASS；
  - V1-3 GREASE=3/3 → PASS；V1-4 PQ=3/3 → PASS；V1-6 ALPN=3/3 `[h2,http/1.1]` → PASS；SNI 均为 `wsnet.thas.cc`。
  - 与 `tmp/r11-work/idle-final-r9.json`（r9 重判，脚本 SHA `ad8e3277...`）中 V1-1..V1-6 全 PASS 一致。
- 口径澄清：`verdict-orig.json` 中 V1-1 显示 FAIL，因其由旧 `tmp/mitm/verdict.py:119` 生成（`CH_SIZE_MIN=1790`，1718<1790）；该产物只是诊断副产物，不是 r9 判定，不构成矛盾。

**3.2 localhost camo 抓包（V1-5/5b）**
- 源：`tmp/r11-work/sni-main/export`；`gate.exit=0`，`gate.log` 尾部 `profile_skips=0 failures=0`，全部硬断言 `ok`、断言 13 为 `DEFER`、断言 5/6 为 `skip`，无 FAIL。
- 本人从 `sni-main/export/wire.log` 重算：idles=`[55183,32008,54]`，median V1-5=32008 ms ≥10000 → PASS；V1-5b ratio=0.54 ≥0.50 → PASS，与 `idle-final-r9.json` 一致。

**3.3 hosts 恢复**：三处 runner 的 `hosts.md5.before` 与 `.after` 均为 `eb1f0d246b9bfc2067da9f8932cae9b5`（realdomain-final / h2-front / h2-inflight）；当前 `C:/Windows/System32/drivers/etc/hosts` 无 `wsnet.thas.cc` 条目。

**3.4 轻微形式性问题（见 §三）**：① 两个目录未写 exe.sha256 侧车。

### 4. ② V2-9 重捕获 —— 成立

- `tmp/r11-work/h2-front/h2-headers.json`：`exe_sha256=405a611452...58092`、`count=18`、`headers` 长度 18；**全部 18 条** `pseudo=[":method",":authority",":scheme",":path"]`，`hasAuthority=true`、`hasHostPlain=false`、`connectionHeader=null`（本人逐条校验，不匹配数=0）。
- `exe.sha256` 侧车 = `405a6114...`，与当前 `target/debug/wsnet.exe` SHA 一致；`gate.exit=0`，`gate.log` 含 `H2_HEADERS_COUNT 18 / PSEUDO_ORDER_OK true / NO_HOST_DOUBLE true / NO_CONNECTION_HEADER true`。
- `verdict-r9.py:324` 要求 `exe == H2_EXE_SHA256`（现为 405a6114），`idle-final-r9.json` V2-9=`PASS`、value=`h2=18, authority=18, host=0, connection=0`。**直接最终二进制证据成立。**

### 5. ③ V3-5 重捕获 —— 成立（附方法学披露）

- `tmp/r11-work/h2-inflight/h2-inflight.json`：`exe_sha256=405a6114...`、`headers=18`、`per_connection_peak={c1:2}`、`max_per_connection=2`、`events=36`；`exe.sha256` 侧车同为 405a6114；`gate.exit=0`；`h2-inflight/h2-headers.json` `exe_sha256=405a6114`、`count=18`、伪头序全对；`result.json={pseudoOk:true,noDoubleHost:true,noConn:true,count:18}`。
- `verdict-r9.py:675` 阈值 `">= 2（无逐条锁步）"` 与 `:676` `max_inflight >= 2` 与 r8 逐字未变（diff 无此 hunk）；`idle-final-r9.json` V3-5=`PASS`, value=2。
- **峰值归属独立核验**：观察门代码把全局 in-flight 峰值硬编码标为 `per_connection_peak:{c1:peak}`，并未按连接分组。本人从 `session.log`/`stream.log`/`h2-headers.json` 独立复核：`peak=2` 唯一一次并发出现在 `t=1795870169802`，在飞条目 #6/#7，**两者同属 h2 session `1795870169775`**（18 条 HEADERS 分属 session 1795870169716×4 与 1795870169775×14）。因此「每连接峰值≥2」在本抓包中确实成立，非跨连接拼接。方法学披露见 §三。

### 6. 聚合器 r10→r11 与结果 —— 成立

- `diff -u tmp/r8-work/aggregate-r10.py tmp/r8-work/aggregate-r11.py` 仅：docstring、CLI `--idle-r8`→`--idle-final`（`:65`）与 `a.idle_r8`→`a.idle_final`（`:76`）、5 处 source 标签改 `idle-final-r9-subject(最终二进制)` 等、V3-1 note 去掉 `old_bin_note`、inputs key `idle-r8`→`idle-final-r9`、meta 的 `aggregate`/`sample`/`ruler` 版本标签并新增 `ruler_r9_sha256`、MD 标题。
- 逐函数比对：`view_status`（`:49`）、`make`（`:52`）、`load_json`、`sha256` 四函数**逐字节 IDENTICAL**；`overall` 逻辑（`:159-165`）、V3-1 强制 `"DEFERRED"`（`:100-106`）、各阈值取值来源均未变。
- `r11-aggregate.json` 25 项 source 全部含 `(最终二进制)`：①/V1 与②/V2 来自 `idle-final-r9-subject(最终二进制)`；V3-1 同 + P0′基线作证（状态仍强制 DEFERRED）；V3-2/3/4 来自 `active-final-single-window(最终二进制)`；V3-5 来自 `idle-final-r9-h2-inflight(最终二进制)`；V3-6 来自 `reconnect-10800-jitter-r8-subject(最终二进制)`。每项单一 source 字符串，无跨窗口/跨剖面 PASS 拼接。
- 元数据 SHA 全部本人复算一致：`script_sha256=840cf64b...480ba` = `aggregate-r11.py`；`final_exe_sha256=405a6114...` = 当前 exe；`ruler_r9_sha256=ad8e3277...df4f2` = `verdict-r9.py`；`inputs_sha256`：`idle-final-r9=1814e008...c11`、`active-final=1716996f...f63`、`p0prime-evidence=487352a1...c81`、`reconnect-r8=21807f11...99f` 均与落盘文件逐字节一致。`source_binary_gaps=[]`。

### 7. 前序证据未被覆盖 / exe 身份 —— 成立

- 与 R10 复核报告记录的 SHA 逐一比对无变化：`idle-r8.json=3bc6ac96...`、`active-final/wire.log=85ab371f...`、`http.log=4fffc915...`、`clienthello.jsonl=bd1dc125...`、`p0prime-entropy-evidence.md=487352a1...`、`reconnect-10800-jitter-r8.json=21807f11...`、`web/e2e/test-camo-regression.cjs=b072d952...`（mtime 11-11）。
- 前序裁定产物 mtime 未变：`expert-review-round10-r10.md` 15:12、`r10-aggregate.json` 15:05、`verdict-r8.py` 11-27 18:22、decision-b gate.log 11-24。
- 旧 exe `d82433f2` 仅存在于 `tmp/decision-b-20261124/final-binary-sha256.txt` 等历史记录；当前 `target/debug/wsnet.exe`=405a6114，mtime 2026-11-28 11:19，**早于全部 R11 抓取（20:29–20:46）**。`reconnect-10800-jitter/run-meta.txt` 与 `active-final/run-meta.txt` 均明写 `EXE_SHA=405a6114...`。

---

## 三、存疑须澄清 / 口径披露（均不改变上述结论）

1. **① 缺少 exe.sha256 侧车（形式性）**：`realdomain-final/`、`sni-main/` 未像 h2-front/h2-inflight 那样写 per-capture `exe.sha256`。R11「① 用最终 exe 重抓」由以下事实支撑：同批同路径 `target/debug/wsnet.exe`（mtime 11:19 < 全部抓取）、②/③ 侧车哈希均为 405a6114、原始 clienthello.jsonl SHA 与旧批不同（新 `49c95c41...`/`9a07c76a...` vs 旧 `d38559c1...`/`f692cf5c...`）、CH sizes 由旧 `[1782,1782,2085]` 变为新 `[1814,1718,2085]`，确为重新抓取而非复制。严格按「每个 ① 文件须自带 exe 哈希」的字面要求，此处须澄清；但无证据表明使用了旧 exe。
2. **`h2-inflight/gate.log` 为 0 字节**：`run-h2-inflight-final.py:70` 未把子进程 stdout 重定向到 `gate.log`（h2-front 则有）。该门的判定仍可独立验证：`gate.exit=0`（即 `process.exit(... ? 0 : 1)` 走 0 分支）+ `result.json` 三项断言全 true + `h2-inflight.json` 落盘。属日志留存口径问题，非判定缺失。
3. **观察门的「per_connection」标签非代码保证**：`test-camo-h2-inflight.cjs:142-155` 的峰值计算未按连接分组而硬编码 `{c1:peak}`。本人已独立核验峰值对发生在同一 session（§5），故 V3-5 PASS 成立；但若要使该门本身自证「每连接」，需在证据中补充 per-connection 分组（本次未改门，符合只读约束）。
4. **V3-1 的 source 含两个文本来源**：`r11-aggregate.json` 中 V3-1 source=`idle-final-r9-subject(最终二进制) + P0′基线作证`，但 P0′ 仅作 DEFERRED 裁定证词，状态被强制为 `DEFERRED`，未把任何 PASS 拼接进 ③，不构成跨剖面 PASS 拼接。

---

## 四、最终判定

- **NO-GO 正确仍然有效**：V3-1 按用户裁定维持 DEFERRED（P0′ 真实浏览器 300s 基线 C>S 熵仅 1.46–1.48 bit，远低于 §2 ≥4 bit；降阈值属放宽被禁），据尺子 `view_status()`（`verdict-r9.py:737`）与铁律「DEFERRED 清零前不宣布正常」，③ 与总体为「未闭环」，不可放行。
- **阈值放宽**：未发现。r8/r9 尺子阈值与 V1-1 下界 1718、V3-5 `>=2`、V3-6 判据字符串、官方门断言、聚合器 `view_status`/`overall`/V3-1 强制 DEFERRED 均未放宽。
- **断言/超时放宽或删测试**：未发现。三个派生 runner 与两个 gate 副本的 diff 均无断言/超时/阈值改动；官方门未改。
- **跨剖面拼接 PASS**：未发现。25 项每项单一 source；V3-2/3/4 仅取 active-final 单窗口，V3-6 仅取 reconnect-10800，V3-1 强制 DEFERRED。
- **证据伪造**：未发现。V1 指标与 V3-5 峰值均由本人从原始 wire.log/clienthello.jsonl/h2-headers.json 独立重算复现；① 原始 SHA 与旧批不同证明为真重抓。
- **R10 存疑是否闭合**：**实质闭合**。②（V2-9）与 ③（V3-5）现有直接 exe_sha256=405a6114 的最终二进制证据；① 为同批真实重抓（CH 值/原始 SHA 均变化，exe 为同一最终文件且时间顺序确定），r9 下 V1-1..V1-6 全 PASS。仅余 §三.1–3 的形式性/方法学披露，无残留的「旧 exe 等价性论证」证据身份缺口。**结论：①/②/③ 均正常运行，NO-GO 仅由 V3-1 的 DEFERRED 维持，不由证据身份问题维持。**

**（报告完）**
