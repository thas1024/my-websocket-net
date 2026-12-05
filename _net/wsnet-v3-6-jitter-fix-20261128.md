# V3-6 修复收据：会话 TTL 抖动（2026-11-28）

## 裁定链
1. 4700s 长窗口（旧 exe d82433f2…）取证得 V3-6 真实 FAIL：5 次重连间隔恒定 901~902s、
   抖动<0.2%（`tmp/r8-work/v3-6-reconnect-finding.md`）。根因 `DEFAULT_SESSION_TTL_SECS=900`
   固定绝对期限，backoff+jitter 只作用于失败重试、不作用于 TTL 到期。
2. 用户裁定"先修 V3-6 再全链"：授权改产品（TTL 抖动）+ 同源重建 + 重跑验证 + V3-2/3/4
   重抓 + 独立复核。
3. 统计预研（`tmp/r8-work/v3-6-jitter-feasibility.md`）发现判据悖论：N=5 下 ±30% 均匀随机
   PASS 率仅 4.8%，确定性轮换 100%（但那是新周期=人为凑判据，禁）。用户先后裁定
   "加量到 N≥10"、"±50% + N=12"（PASS 率 83%，真随机无周期、不凑判据、不放宽判据）。

## 产品改动（唯一一处）
`crates/wsnet-hub/src/hub.rs`，AuthOk 签发点（原 2429 行）：
```rust
let ttl_secs = {
    use rand::Rng as _;
    let nominal = self.session_ttl_secs;
    rand::thread_rng().gen_range(nominal / 2..=nominal * 3 / 2)  // 900 → [450,1350]
};
// expires_at: now.wall_secs + ttl_secs   (原为 + self.session_ttl_secs)
```
- `expires_at` 在 AuthOkFields 内被 `authok_mac` 签名 → 抖动值经认证，无 replay 问题。
- `DEFAULT_SESSION_TTL_SECS=900` 保留为名义基准，`session_ttl_secs` 字段仍被读取（无 dead_code 警告）。
- **未动**两个 250ms 驱动周期、20s keepalive 相位门、V3-6 判据阈值、任何测试。
- 编译：`cargo check -p wsnet-hub` 无警告；`cargo test -p wsnet-hub --lib` 174 passed/0 failed
  （日志 `tmp/r8-work/hub-tests.log`）。

## 重建（新最终二进制）
- 旧 exe SHA `d82433f29ba9edfc56019f81ea041ef163c807fa59cef6b69f1eda5cb98c51ef`
- **新 exe SHA `405a61145200b098bad859d9abb08d2ac35bc1682c40d0bfe9b75a7237a58092`**
- 构建环境坑（本次踩到并解决，供复现）：直接 `cargo build` 缺 cmake/git 路径 → boring-sys2
  `os error 5`；缺 `BINDGEN_EXTRA_CLANG_ARGS` → bindgen `stddef.h not found`。最终用
  `tmp/decision-b-20261124/windows-gates.sh` 的完整 env（专用 cmake + git + clang args）成功，
  命令 `cargo build --locked --offline -j2 -p wsnet --bin wsnet`（log `tmp/r8-work/build-final4.log`）。
- wasm 由 release.sh --debug 阶段重建（605200 B，md5 `eb7c4f9ab2a02a6dfb7ef4f84b896dc0`）；
  未动 wasm 源码，内容与修复前同源。release.sh 的 `--debug` 模式因 cargo 1.99 保留
  `debug` 为关键字而失败（`cargo build --profile debug`），这是台架脚本问题、非产品。

## 验证（已完成）
- 20s smoke（`tmp/r8-work/ttl-smoke.log`）：新 exe 起门成功，协议断言 1/2/3/7/8/9/10/11/12/
  12b/12c/14/15/16 全过；断言 4/4b 因 20s 窗口采不到 idle 静默而 FAIL（已知窗口 flake，非回归）。
- **10800s 长窗口**（task eLsKHQ，`tmp/r8-work/reconnect-10800-jitter/`，新 exe、纯自然等待、
  无制造断连、关系统代理）：gate exit 0，N=12 次自然重连，用未改阈值的 verdict-r8.py 重判
  **V3-6 PASS**：shown=0.583≥0.40、tight=0.417<0.60、全 gaps 494035~1224147ms（verdict note
  仅显 gaps[:8]，故最小显示 546150）。产物 `reconnect-10800-jitter-r8.{json,md}`。
  完成后系统代理已恢复 1（ProxyServer 127.0.0.1:7897）。
- **V3-2/3/4 重抓**（全链第②项）：临时门副本 `tmp/r8-work/camo-active-gate.cjs`（仅 4 处工装
  补丁，正式门未改）；公网出口因沙箱 DNS=198.18.0.116 被 §9.3 拒，改走 SOCKS→hub loopback
  `/download/wsnet`。`tmp/r8-work/active-final/` 120s 单窗口 final exe：`v3-camo-metrics.py`
  V3-2=0.304≤0.60、V3-3=282≥20、V3-4=5144条/81.5MB/峰值16401 全 PASS，阈值未改，消除旧
  二进制证据缺口。
- **汇总与复核**：`aggregate-r9.py`（接入 V3-6 PASS）→ `aggregate-r10.py`（V3-2/3/4 换 final
  exe 单窗口，`source_binary_gaps=[]`）。**R10=①正常/②正常/③未闭环，overall 未闭环，
  21 PASS/3 N/A/1 DEFERRED，0 FAIL/0 UNDETERMINED，唯一 DEFERRED=V3-1（用户裁定）**。独立
  只读复核 `tmp/mitm/expert-review-round10-r10.md` 确认无阈值放宽/拼接/伪造、NO-GO 有效。

## 纪律与当前状态
- 判据/阈值/断言/门控逐字未动（`verdict-r8.py` SHA `d57c29f6…a014` 全程未变）；未删测试换绿；
  未用确定性轮换凑判据；未碰生产/SgyyPT/hosts；每次门跑完系统代理均恢复 1。
- **唯一产品改动仍为 hub.rs TTL 抖动一处**；temp gate 副本 4 处补丁仅工装（端口/key 暴露 +
  loopback/public ACL），不改任何断言。
- **仍不宣布任何视角「正常」、NO-GO 不放行、未提交/未部署**。V3-1 按用户裁定维持 DEFERRED
  （P0′ 证伪 ≥4 bit），③与 overall 未闭环。独立复核存疑：①②/V3-5 靠等价性论证仍基于旧 exe。
