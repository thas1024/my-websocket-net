# R16 runbook（可复现入口 · 固定预算 · 诚实分类）

本文件是 R16 的唯一运行说明。**Task39（coder）只交付自检证据**；正式门由另一成员（Task40）按下面的命令执行。

## 0. 一句话范围

5 组 seeded harness 真实调用生产 parser；`G1` protocol(record+canon)、`G2` POST framing/batch、
`G3` SSE 流式 line/事件+base64、`G4` WS 边界+profile(HTML/JS/CSS/JSON)、`G5` 已认证纵向。
**不是** coverage-guided、**不是** sanitizer/ASAN、**不是** libFuzzer，**没有**仪器化覆盖率。

## 1. 环境（每次运行前）

```powershell
Set-Location C:\Users\Administrator\Desktop\workspace\my-websocket-net
. ..\_net\env.ps1                                            # 便携工具链
$env:TEMP = $env:TMP = 'C:\Users\Administrator\Desktop\workspace\my-websocket-net\target\rust-tmp'
```

全部命令 `--offline`；cargo 输出重定向到文件再读，**不要**接管道，否则 `$LASTEXITCODE` 会被伪造成过滤器的退出码。

## 2. 正式 100 分钟连续运行的确切命令（Task40 用）

```powershell
Set-Location C:\Users\Administrator\Desktop\workspace\my-websocket-net
. ..\_net\env.ps1
$env:TEMP = $env:TMP = 'C:\Users\Administrator\Desktop\workspace\my-websocket-net\target\rust-tmp'
pwsh -File tools\r16\run.ps1 -Mode formal -Label r16-formal-1
```

- 5 组 × 20 分钟 = 100 分钟；单 worker、单 Cargo 执行者；运行中不改任何源/锁/账。
- runner 每组允许 `20min + 3min` 的墙钟余量（只覆盖该组自己**有界**的失败 minimize，最多 32 个红样本 × ≤60s）；真实周时写入 receipt。
- 不因「没跑满」或「没崩」加时；预算固定，不追加。
- 逐组等价的手工命令（若要单跑某组）：

```powershell
$env:R16_SECONDS='1200'; $env:R16_SEED='<seed>'; $env:R16_QUIET='1'
cargo test --offline -p wsnet-protocol  --test r16_fuzz     -- --nocapture r16_g1_protocol_decode *> target\r16-logs\G1-manual.log
cargo test --offline -p wsnet-transport --test r16_fuzz     -- --nocapture r16_g2_post_framing   *> target\r16-logs\G2-manual.log
cargo test --offline -p wsnet-transport --test r16_fuzz     -- --nocapture r16_g3_sse_stream     *> target\r16-logs\G3-manual.log
cargo test --offline -p wsnet-transport --test r16_fuzz     -- --nocapture r16_g4_ws_profile     *> target\r16-logs\G4-manual.log
cargo test --offline -p wsnet-hub       --test r16_vertical -- --nocapture r16_g5_authenticated_vertical *> target\r16-logs\G5-manual.log
```

## 3. coder 自检 smoke（30 秒/组，≤3 分钟，**绝不当作持续 fuzz 证据**）

```powershell
pwsh -File tools\r16\run.ps1 -Mode smoke -Label r16-smoke-1
```

只证：harness 编译通过、真的调用生产入口、观测面（拒绝/接受/计数/峰值采样）可用。它**不能**证明持续 fuzz。

## 4. 单例复现（R16_REPRO）

任一组都可用 `(group, seed, caseIndex)` 逐 byte 复现一个 case：

```powershell
$env:R16_REPRO='G1:4242:178'; $env:R16_SECONDS='5'
cargo test --offline -p wsnet-protocol --test r16_fuzz -- --nocapture r16_g1_protocol_decode
```

G5 的复现入口是定向诊断用例（坏 BindProof 不得结束会话）：

```powershell
cargo test --offline -p wsnet-hub --test r16_vertical -- --nocapture r16_g5_diagnose_damaged_bindproof_does_not_end_the_session
```

## 5. 退出码分类（必须分开记录）

| 观察 | 分类 | 含义 |
| --- | --- | --- |
| `test result: ok` 且进程退出码 `0` | `natural_ok` | 自然跑完且无红 |
| 退出码 `101` | `natural_failure` | 自然失败：harness 找到 red 或 panic（看 `R16_SUMMARY` 与 `target/r16-fail`） |
| 退出码 `86` | `monitored_kill` | per-case 看门狗判定某例 hang，已先落 preimage 再退出 |
| runner 因工作集上限/墙钟上限杀掉 | `terminated` | **既不算自然失败也不算通过**，必须按原因单列 |

`R16_SUMMARY {...}` 是每组的机器可读汇总：`cases / accepted / typed_errors / reds / panics /
corpus_persisted_* / max_input_bytes / entries{...} / notes[]`。`wall_seconds` 是真实墙钟，含失败 minimize。

## 6. 峰值口径（不得改写）

- Windows `PeakWorkingSet64`，每 500 ms 采样一次，取组内 max；receipt 记 `peak_working_set_bytes`、
  `peak_sample_count`、`peak_sample_ms`、`observed_pid`。
- 这是**进程 working set 峰值**；**不是** Linux kernel RSS，**不是** per-case 内存，**不是** bounded memory 证明。
- 不填未测数字；未采样的组写 `null`/0 并在 notes 说明。

## 7. 失败样本纪律

1. 先落**原始 input byte**（`.raw`）+ `.hex` + `.json`（SHA256、seed、caseIndex、入口、参数、期望谓词、层、观测）。
2. 再在 **≤60s** 预算内 minimize 并复放；minimize 写独立 `-minimized` stem，**不覆盖** raw。
3. unique 红样本不覆盖、不删除；`target/r16-fail/NOTES.md` 记录每个样本的归属与判定。
4. 损坏记录必须**无非法业务副作用**；合法完整 prefix **可以**被消费（是允许不是必须）；不升成整批事务。

## 8. 分层口径

- `post::decode` 等纯解码层：非法/不完整输入返回 `Err` 且**零副作用**即合规；**不**断言前缀必须被消费。
- profile/base64 坏 = 整体前置拒；SSE 网络 chunk ≠ record 边界（事件终止才 decode）；WS fragmentation 由库重组，
  不把 TCP read 当消息边界。
- MAC 前被拒**不计**深层覆盖：`pre_mac_envelope` / `bind_proof` 与 `resealed_plaintext` 分桶统计。
  G5 的 `Expected-refusal` 与 `real-dials` 逐家族分开记录。
- G5 只用真实 loopback target 的 accept 计数与生产 `auth_open_counts()`；无假 mock 计数器、不绕验证、
  不改 registry、不注入 callback/ticket。

## 9. 运行中禁止

- 不改任何产品 `src`（`crates/*/src/**`、`Cargo.toml`、`Cargo.lock`、`bins/**`）、既有测试、`docs/DESIGN.md`、开发账。
- 同时只有一个写入者/一个 Cargo 执行者。
- 不 SSH/联网/下载/安装/启动服务/改系统设置；不触发公网 TLS。
