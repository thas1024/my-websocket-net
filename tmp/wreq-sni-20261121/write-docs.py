#!/usr/bin/env python3
"""Write the 2026-11-21 SNI-evidence receipt and development-ledger entry."""
import pathlib

ROOT = pathlib.Path("C:/Users/Administrator/Desktop/workspace/my-websocket-net")

receipt = """# ClientHello SNI 取证与判定修正（2026-11-21）

日期：2026-11-21，Asia/Shanghai。性质：**单执行者自检收据**，不是独立专家测试或复核；
按用户本轮裁定「沿用主 Agent 自检」执行，不冒称独立，闭环按契约**仍不解除**。
本轮不改产品源码、不改判据/阈值/断言/超时、不提交、不部署、不更新公开下载、不放行 NO-GO。

## 1. 用户裁定与本轮目标

- V1-1 尺寸门槛不自洽：用户裁定「修台架 + 如实记账」——让 camo 连域名取真实 SNI 画像，
  用原封不动的判据重判；尺寸仍落区间外就如实记 FAIL，不硬刷绿。
- 生产取证：用户授权、访问方式为既有 `ssh -p 5822 root@1.thas.cc`（本轮已连通核实）。
- 独立复核：用户裁定沿用主 Agent 自检；`expert-review-round6.md` 仍缺失，不冒称独立。

## 2. 根因（关键结论）

- camo 门客户端 URL 原为 `https://127.0.0.1:<port>`。BoringSSL 对 IP 字面量**不发 SNI**，
  导致 ClientHello 少 1 个 `server_name` 扩展：11-17 表 V1-2 = 17/17/18（FAIL）。
  这是**台架假象**，不是产品画像缺陷。
- 生产 hub URL 是域名 `wsnet.thas.cc`，真实客户端连域名必带 SNI。隔离台架
  `persona-frozen-capture/comparison.json` 已证 wreq 连域名时扩展集合含 `0`(SNI)、18 扩展，
  与真实 Edge 一致。
- V3-5 在 camo idle 表判 1，是 h1.1 MITM 逐条锁步的台架限制；产品功能由 11-11
  隔离 h2 台架 `h2-inflight-native-final.json` 实证：8 连接 per-connection 头在途峰值 2–3、
  max=3，阈值 `>=2` 判 PASS，5 个反例/守卫全过。功能正常，非缺陷。

## 3. 台架修正（仅取证 runner，正式门逐字不动）

- 由备份 `test-camo-regression.cjs.orig`（= 当前正式门逐字节相同）生成
  `web/e2e/test-camo-sni-evidence.cjs`，**仅两处**改动：客户端 URL host `127.0.0.1` →
  `localhost`；TCP tee 由 `listen(0,'127.0.0.1')` → `listen(0)` 双栈（localhost 走 ::1）。
  证书 SAN 已含 `DNS:localhost`、CA 已由 `extra_ca_files` 信任，无需改系统 hosts/证书。
- 12 s 短窗验证：`sni=localhost`、扩展 18/18/19，SNI 假设成立。
- 正式 `tmp/wreq-sni-20261121/sni-final/`：120 s idle 真实二进制抓包，门 exit 0、
  failures=0、profile_skips=0；runner SHA `c13cc68a…f665`。
- 身份：正式门 `cmp` 与备份相同（0）、`verdict.py` SHA `d2a9ac5b…206fed` 未变、
  359 文件清单仅 `target/r06-hub-os-process-child.log` 运行时文件变化（非产品源）。

## 4. 原尺子重判（未改阈值）

用未改的 `verdict.py`、`--capture-profile idle` 重判：

| 项 | 11-17 表 | 本轮 SNI 表 | 依据 |
| --- | --- | --- | --- |
| V1-2 扩展数 | FAIL 17/17/18 | **PASS** [18,18,19] | SNI 恢复，落 18–19 基线 |
| V1-1 尺寸 | FAIL 1688 | FAIL 1770（另 1706/2041） | ECH 随机；仍低于下限 1790，如实记 |
| V3-5 在途 | FAIL 1 | FAIL 1 | h1.1 台架锁步；h2 台架另有 PASS 证据 |

- 基础 SNI 重判：13 PASS / 2 FAIL / 6 DEFERRED / 3 N/A / 1 UNDETERMINED。
- 补充 V2-8 证据后：`tmp/wreq-sni-20261121/verdict-final.json` =
  **14 PASS / 2 FAIL / 5 DEFERRED / 3 N/A / 1 UNDETERMINED**，整体仍「未达标」，
  三视角仍是 ①未达标 ②未闭环 ③未达标。
- V2-8 依据：同部署双会话 `wsnet.thas.cc:8443`（历史 C2 主样本 + s2）、Bearer 令牌集合不重叠
  （`.c5843d…` vs `.055ad1…`），生产 `server.toml` 单一 `key_file=/etc/wsnet/gate.key` 证明同部署
  双会话共享同一 gate key。声明已写入 `--peer-note`。**注意**：peer 是历史 pre-wreq C2 会话，
  仅用于 V2-8 令牌集合不相交，不冒充当前 wreq 产品的第二会话。

## 5. 生产取证探查结论（只读，未改生产）

- 生产 SSH 连通、Hub PID 1654901、OpenResty（1Panel 容器 `openresty` 1.31.1.1）运行中。
- `wsnet.thas.cc.conf`：`http2 on`、`listen 443/8443 ssl`、证书
  `/www/sites/wsnet.thas.cc/ssl/{fullchain,privkey}.pem`、`ssl_protocols TLSv1.3 TLSv1.2`。
- **V2-9 生产 h2 解密抓包受阻**：前置 OpenSSL 3.5.7、无 `ssl_keylog`、无 tshark；
  TLS 1.3 会话用私钥无法解密。在不改生产配置（用户约束）的前提下无法取得 h2 解密 HEADERS 帧。
  如实保持 V2-9 DEFERRED，②「正常」硬绑定该项，不提前判 PASS。未改任何生产配置/进程。

## 6. 结论与剩余缺口

- **功能正常**（V3-5 h2 台架 PASS、双平台门全绿）与**正确伪装的一维**（V1-2 SNI PASS）已取证；
  但**整体不闭环**：V1-1 尺寸、V3-5 在途两项 FAIL 保留，V2-9/V3-1/V3-3/V3-4/V3-6 五项 DEFERRED，
  V3-3 一项 UNDETERMINED，独立复核报告缺失。NO-GO 不放行。
- 仍未执行：源码提交、发布、部署、公开下载更新、第 6 轮独立 REVIEW。

## 7. 主要证据路径

- `tmp/wreq-sni-20261121/{make-runner.py,run-sni-probe.sh,run-sni-final.sh,probe-12s/,sni-final/}`
- `tmp/wreq-sni-20261121/verdict-final.{json,md}`、`v28-probe.{json,md}`、`active-r4-recheck.*`
- 复用：`tmp/camo-completion-20261111/h2-inflight-native-final.json`、`tmp/mitm/out-c2-20261104{,-s2}`
- 证据 runner：`web/e2e/test-camo-sni-evidence.cjs`（新增、取证专用、非生产门）
"""

ledger = """### 2026-11-21 ClientHello SNI 取证与判定修正（单执行者）

用户裁定：V1-1 走「修台架 + 如实记账」、生产取证授权（既有 SSH 访问方式）、独立复核沿用主 Agent
自检（不冒称独立、闭环不解除）。根因查明：11-17 表 V1-2 = 17/17/18 是 camo 门连 `127.0.0.1`
致 BoringSSL 不发 SNI 的台架假象；V3-5 = 1 是 h1.1 MITM 锁步，功能由 11-11 h2 台架 per-conn 峰值
2–3（PASS、5 反例）证明正常。生成取证专用 runner（由正式门备份仅改 URL host→localhost 与 tee
双栈，正式门/verdict.py 逐字节未改、359 源清单仅 target 运行时日志变化），120 s 真实二进制抓包
exit 0。原尺子重判：V1-2 FAIL→**PASS**[18,18,19]，V1-1 FAIL 1688→FAIL 1770（仍低于 1790，如实记），
V3-5 维持 FAIL 1。补同部署双会话 V2-8 证据（令牌不重叠 + 生产单一 gate key_file 声明，peer 为历史
pre-wreq C2 会话、仅用于令牌集合）后，`tmp/wreq-sni-20261121/verdict-final.json` =
**14 PASS / 2 FAIL / 5 DEFERRED / 3 N/A / 1 UNDETERMINED**，三视角仍全红、整体未达标。生产探查：
SSH 通、Hub+OpenResty 在跑、wsnet.thas.cc `http2 on`；V2-9 h2 解密因前置 OpenSSL 3.5.7 无 keylog、
TLS1.3 私钥不可解、不改生产配置前提下受阻，保持 DEFERRED。本批为同一执行者自检，交接见
`_net/wsnet-sni-evidence-20261121.md`；未提交/部署/放行，NO-GO 不变，独立复核仍缺失。

"""

receipt_path = ROOT / "_net/wsnet-sni-evidence-20261121.md"
receipt_path.write_text(receipt, encoding="utf-8", newline="\n")

plan_path = ROOT / "docs/DEVELOPMENT-PLAN.md"
plan = plan_path.read_text(encoding="utf-8")
anchor = "### 2026-11-17 wreq 批次收尾自检（单执行者）"
assert anchor in plan
plan = plan.replace(anchor, ledger + anchor, 1)
plan_path.write_text(plan, encoding="utf-8", newline="\n")

print("receipt", len(receipt), "bytes")
print("ledger inserted before 11-17 entry")
