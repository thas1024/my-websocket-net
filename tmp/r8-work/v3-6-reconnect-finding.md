# V3-6 长窗口取证发现：稳定重连周期（真实 FAIL）

日期：2026-11-27
最终二进制：`d82433f29ba9edfc56019f81ea041ef163c807fa59cef6b69f1eda5cb98c51ef`
捕获剖面：`reconnect`，窗口 4700s（约 78 分钟），全程无人为制造断连

## 证据

- 导出目录 `tmp/r8-work/reconnect-4700/`：`wire.log`（846 行，18 个 open 事件）、`http.log`（268KB）、`clienthello.jsonl`（17KB）、`gate.log`、`run-meta.txt`
- `open` 事件时间戳（ms）：1544, 1699, 1752, **902757, 1804842, 2705921, 3607986, 4510053**（每组三连为同一会话并行载体连接，间隔几十 ms）
- 会话级重连间隔（只算 >=5000ms）：`[901005, 902021, 901020, 902015, 902009]` ms —— 5 次，全部落在 901~902s

## 判定（R8 尺子逐字未改）

`verdict-r8.py:693-701` V3-6 判据：
- `med = median(gaps) ≈ 901020`
- `tight = 落在 [0.8*med, 1.2*med] 的比例 = 5/5 = 1.0`
- `shown = 1 - tight = 0.000`，阈值 `>= 0.40` → **FAIL**（条件 `tight < 0.60` 不成立）

`tmp/r8-work/reconnect-4700-r8.json`（capture_profile=reconnect）：V3-6 FAIL，N=5。

## 根因（代码级事实链，已逐一核对）

- `DEFAULT_SESSION_TTL_SECS = 900`（`crates/wsnet-node/src/hub.rs:167`），**无配置入口**，仅构造函数默认值。
- Hub 签发 `AuthOk.expires_at = now + session_ttl_secs`（`hub.rs:2429`），到期发 Bye。
- Node supervisor `wait_closed()` → `health_check()` → unhealthy 时 close + reconnect（backoff+jitter 只作用于**失败重试**，不作用于**TTL 到期**）。
- R2 整改前的"48–50s 周期重连"已被 900s TTL 取代；TTL 是**固定绝对期限**，无相位/无大幅抖动。
- 结果：5 次会话级重连间隔恒定 901~902s，抖动 <0.2%，形成可被旁路观察者识别的稳定周期。

## 意义

这是循环协议中"只有真实二进制 e2e 抓包才能抓到的真 bug"的又一例（前例：gate_bearer 缺 `Bearer `）。
单看门断言 13 显示 `DEFER`（门自身在 reconnect 剖面不改判 V3-6），但用最终二进制 wire.log 按 verdict 判据重算，V3-6 是确凿 FAIL。
**不是台架假象、不是判据放宽、不是 N 不足**——5 次样本齐全，间隔确实稳定。

## 对汇总判定的影响

`tmp/r8-work/r8-aggregate.json` 已接入 reconnect 证据：
- ③ 由"未闭环"→ **"未达标"**（V3-6 真实 FAIL）
- overall 由"未闭环"→ **"未达标"**
- 计数：20 PASS / 3 N/A / 1 DEFERRED（V3-1 用户裁定）/ **1 FAIL（V3-6）**
- 这是 R7/R8 以来**首个真实 FAIL**。NO-GO 不放行结论不变，且理由从"证据缺口"升级为"确认存在伪装缺陷"。

## 修复方向（未实施，需用户裁定）

R2 目标本就是"消除稳定重连周期"。当前 TTL 固定 900s 使该目标对"会话级重连"这一路未达成。
候选修复：给 TTL 到期时刻注入大幅抖动（例如 900s ± 20%~30%，或随机化 `expires_at`），使 5 次间隔的宽度落到 ±20% 带外比例 >=0.40。
约束：不得改两个 250ms 驱动周期（505ms 容差）、不得动 20s keepalive 相位门、不得放宽 V3-6 判据（>=0.40 / tight<0.60 逐字不动）。
任何修复都必须：改产品代码 → 同源重建最终二进制 → 重跑 4700s reconnect 窗口 → R9 重判 → 独立复核。
**这一步是产品变更，需用户授权后才实施。**
