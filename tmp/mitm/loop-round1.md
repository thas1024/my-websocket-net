# 循环验收 第 1 轮取证简报（2026-11-05）

> 循环协议：修复 → 真实二进制抓包 → `verdict.py` 同口径重判 → 独立专家复核 → 缺陷清单 → 再修复。
> 本轮证据：`tmp/mitm/out-loop-r1/`（wire.log 589 行 / http.log 378 行 / clienthello.jsonl 3 行 / verdict.json / verdict.md）。
> 上轮基线：`tmp/mitm/out-loop-r0/`（15 s 台架试跑）、`tmp/mitm/out-c2-20261104/`（生产主样本）、`tmp/mitm/out-baseline-headful-20261105/`（真实 Chromium 基线）。
> 第 0 轮独立复核：`tmp/mitm/expert-review-round0.md`。

## 1. 本轮做了什么

### 1.1 判定器校准（按专家 §4.1，不作验收锤 → 可作验收锤）

`tmp/mitm/verdict.py` 版本 `r1-calibrated-20261105`，17 → 21 项（拆 V2-5 为 a/b/c、新增 V2-7/V2-8）：

| 变更 | 依据 | 效果 |
|---|---|---|
| V2-6 按 conn 豁免 Auth bootstrap 首条 | §9 B9 两段式引导，确定误报 | 670/670 载体合规，不再把合法首包判 FAIL |
| V2-5a 只判 UA-CH 三头 + Connection | §4 R1-b「不接受假声明」 | 齐备率可判定 |
| V2-5b 新增 UA-CH 版本一致性 | 同上 | 防止为凑齐备率假声明版本 |
| V2-5c `accept-encoding` 记 N/A | §9「h2/gzip 不重新立项」；reqwest 无解压 feature，声明会破坏 carrier decode | 已裁决不修，单独记账 |
| V3-1 标 DEFERRED，主判据换 V3-2/V3-3 | §2 明标「阈值待重定、先补证据」 | 不再用存疑的 4 bit 判确定 FAIL |
| V3-4 阈值收回计划口径 >5 KB；无大下载负载时 DEFERRED | §1.1 指出 >8000 B 是计划外自定；§3.1 定性为负载/部署缺失 | 消除负载场景误报 |
| V3-6 N<5 时 DEFERRED 并写明需 ≥250 s 窗口 | 90 s 窗口与 ≥5 次重连物理冲突 | 不再假判 |
| V1-1 / V1-2 阈值收回 1790–2125 B / 18–19 扩展 | §3.2 基线；原 1700–2200 / 16–21 是漏报面 | 收紧，不是放宽 |
| V1-5 补基线锚（59317 / 60002 ms） | §2 只给下限 10 s | 量级可对照 |
| 新增 V2-7 域名产品名（R5，N/A） | 原 V2-2 排除域名类头造成漏报 | 部署侧决策单独记账 |
| 新增 V2-8 Bearer 跨会话差异（`--peer`） | 原 V2-3 不查令牌变化 | 两会话令牌集合不相交才 PASS |

新增 `DEFERRED` 状态；**存在 DEFERRED 即不宣布「正常」**，总体按三视角分别给结论。所有 0 样本仍判 UNDETERMINED。

同口径重算结果：

| 样本 | round0 | r1 校准后 |
|---|---|---|
| C2 主样本（含 `--peer out-c2-20261104-s2`） | 3 PASS / 14 FAIL | **6 PASS / 11 FAIL / 1 UNDETERMINED / 1 DEFERRED / 2 N/A** |
| Chromium 基线 | 12 PASS / 2 N/A / 3 UNDETERMINED | 13 PASS / 1 UNDETERMINED / 2 DEFERRED / 5 N/A（尺子） |

### 1.2 R1-a / R1-b（客户端身份层）

`crates/wsnet-node/src/http.rs`：新增 `url_authority()` + `browser_lead(url, ua)`，在**所有五种请求形态**（壳 4 连、`Auth` bootstrap、health probe、POST/GET carrier、SSE 订阅）的 RequestBuilder 上作为第一个 `.headers()` 注入 `Host`、`sec-ch-ua*`、`Connection: keep-alive`。

- 不用 `Client::default_headers()`：reqwest 把默认头追加在显式头之后，放那里 `Host` 仍会排在末尾（2026-11-04 抓包里 `host` 位置 5/670、8/4、4/1）。
- UA-CH 的 major 从**会话实际 UA** 解析（`Chrome/(\d+)`），品牌按是否含 `Edg/` 选 `Google Chrome` / `Microsoft Edge`；非 Chromium UA 则完全不发 hints，避免假声明。
- `accept-encoding` **没有补**（见上）。
- 未改 `client_with_gate()`，gate Bearer 仍走 default headers，C2.1 语义不变。

### 1.3 R1-c（Hub 中性 realm）

`crates/wsnet-hub/src/gate.rs`：`GATE_REALM` 从 `"wsnet"` 改为 `"restricted"`。无凭据 401 不再回显产品名。

### 1.4 打开回归断言

`web/e2e/test-camo-regression.cjs` 新增 11（Host 首行 ≥95%）、12（UA-CH + Connection 齐备 ≥95%）、12b（hints major == UA major）、14（401 realm 中性）；15（R1-d）保持 skip。`run.sh` 无需改。另加 `rawProbe()` 直连 Hub 做无凭据 401 探测，绕过 MITM 不污染解密样本。

## 2. 真实二进制验证结果

```
CAMO_EXPORT_DIR=tmp/mitm/out-loop-r1 CAMO_SECS=90 node web/e2e/test-camo-regression.cjs
→ 189 decrypted requests，14 项启用断言全绿
  11.  189/189 host-first（first={"host":189}）
  12.  sec-ch-ua / -mobile / -platform / connection 各 189/189
  12b. UA major=156，hints 首值 "Not:A-Brand";v="8", "Chromium";v="156", "Google Chrome";v="156"
  14.  status=401 www-authenticate=Basic realm="restricted", charset="UTF-8"
  1/2/3/7/8/9/10 沿用断言全绿；4/5/6/15 仍 skip
```

`cargo check -p wsnet-node -p wsnet-hub --offline --all-targets` 通过；`cargo build -p wsnet --offline --bins` 通过。

## 3. 三视角同口径判定（out-loop-r1）

`python tmp/mitm/verdict.py tmp/mitm/out-loop-r1 --baseline tmp/mitm/out-baseline-headful-20261105 --peer tmp/mitm/out-loop-r0`

**总体：未达标；① 未达标 / ② 正常 / ③ 未达标**（8 PASS / 8 FAIL / 3 DEFERRED / 2 N/A）

- ② 全部适用项 PASS：V2-1 0 越界头、V2-2 0 产品名、V2-3 Bearer 形态、V2-4 **1.0**（修复前 C2 主样本 0.0）、V2-5a **1.0**（修复前 0.0）、V2-5b PASS、V2-6 PASS、V2-8 两会话不重叠。
- ① 5 项全 FAIL 且方向真实：CH 231/231/530 B（基线 1790–2125）、10 扩展（基线 18–19）、GREASE 0/3、PQ 0/3、`max_idle` 1006 ms（基线 59–60 s）。属 R4（TLS 栈）与 R2（轮次时钟），本轮未动。
- ③ V3-2 0.85、V3-3 9 个去重尺寸、V3-5 最大在途 1 仍 FAIL（R3-a / R3-b）；V3-1 / V3-4 / V3-6 为 DEFERRED（需 P0′ 基线、≥100 KiB 下载负载、≥250 s 窗口）。

## 4. 明确未做 / 待复核风险

1. **R1-d 未做**：`/enter` 303 的 `location: /portal/#gate=<部署恒定 key>` 仍在。它涉及门户 fragment「一次性副本」消费链（`applyBootstrap` 读完即 `replaceState`），改票据必须同时迁移门户落盘与 `test-gate-key-persist.cjs` 回归，独立批次处理。
2. **`Connection: keep-alive` 在 HTTP/2 下是 connection-specific 头**，h2 端点 MUST NOT 生成。本轮台架（Node TLS server 不协商 ALPN）跑 h1.1，断言通过；生产前置 nginx 是否启用 http2 尚未核实。**部署前必须确认**，否则可能整条 carrier 失败。
3. **显式 `Host` 头**：值直接取自请求 URL 的 authority，与 SNI/虚拟主机应一致；本地 e2e 是 `127.0.0.1:<port>`，生产是 `wsnet.thas.cc:8443`，需在部署验收时用 `curl --resolve` 复核。
4. **本地台架与生产样本不可直接比**：本地无 SNI、CH 231 B；生产 253/552 B。① 视角数值只作方向对照。
5. **V3-4 的口径纠正**：由 >8000 B 改回计划 §2 的 >5 KB，是**纠口径**不是放宽；C2 主样本因此出现 1 条 5147 B 记录而 PASS，报告已显式标注「不构成大流量段证据」。
6. **R2 / R3 / R4 / P0′ / P0-1 待人工项**均未按计划前移；`docs/DEVELOPMENT-PLAN.md` 未记关闭结论。

## 5. 请求独立复核的重点

- 判定器校准是否真的消除了误报，有没有引入新的漏报或「为变绿放宽」（尤其 V3-4 与 V1-1/V1-2 的方向）。
- `browser_lead()` 的五种请求形态是否覆盖了全部客户端出站；`Host` 显式注入有无破坏 SNI/虚拟主机/重定向语义；`connection` 头的 h2 风险如何处置。
- R1-c 的 realm 改动对 `/enter` Basic 流程、`hub.rs` 相关断言有无副作用。
- ② 视角能否据本轮证据宣布「正常」；①③ 剩余 FAIL 的批次归属是否正确；R1-d 的最小可行方案与风险。
