# wreq 产品接入批次收尾自检（2026-11-17）

日期：2026-11-17，Asia/Shanghai。性质：**单执行者自检收据**，不是独立专家测试或复核，不替代
`tmp/mitm/expert-review-round6.md`（该文件仍不存在）。本次不提交源码、不替换本机常驻 Client /
远端 Hub、不更新公开下载、不解除 NO-GO、不改任何判据、阈值、断言或部署配置。

## 1. 源码与产物身份

- 实查 `git HEAD=f9e318a`；工作树仍是 46 条未提交改动/未跟踪文件，没有新增提交。
- 受控源清单沿用 11-12 批次的同一规则（git 跟踪文件 + `crates/`、`bins/` 下全部文件，过滤到产品路径）：
  `tmp/wreq-final-20261117/final-source-manifest.json`，**359 个文件**，归档
  `final-linux-input.tar.gz` SHA-256 `2051b43f7b66b33b727202745d62661d3c94378c74a53f62e64d80b04be14b58`。
- 门运行结束后本地 359 个文件哈希全部未变。相对 11-12 批次清单变化的 4 个文件是当时已记录的
  Host-order 恢复与 PFS 密码套件修正：`crates/wsnet-node/Cargo.toml`、`src/browser_tls.rs`、
  `src/tls.rs`、`src/ws.rs`；本次未再改产品源码。
- 最终调试二进制 SHA-256：Windows `ace259df81916f2ac24a54a4e4cfd40451b5ed0f7349c1126b9ad5143aceddc9`；
  Linux `d0ae5d54dfe5db0a795b44086af9c68268d6654fce64f705e72b6f8e9cd54ecf`（平台不同，非同一字节）。

## 2. 双平台门结果（原生退出码）

| 侧 | 门 | 结果 |
|---|---|---|
| Windows | `final-clippy`、`final-msrv`、`final-build` | 0 / 0 / 0 |
| Windows | `final-node-lib`、`final-ws-carrier`、`final-recovery`、`final-carrier-grace`、`final-post-lanes`、`final-supervisor` | 全部 0 |
| Windows（11-12 已过，本批未重跑） | `pfs-tls-front` TLS 策略门 6/0，静态 RSA 负控被拒；前向保密保留 | 0 |
| Linux | `node-lib`、六个串行真实载体组 | 全部 0 |
| Linux | `saturation`、`strict-lint`、`msrv`、`binary` | 全部 0 |

台架级失败均保留原始日志，未以放宽断言/超时处理，也未改产品：
- `node-lib.invalid-cli.log` / `results.invalid-cli.json`：runner 把 `-j2` 放在 Cargo 子命令前；
- `source-identity-finding.txt`：唯一差异是测试写入的
  `crates/wsnet-node/target/r06-hub-os-process-child.log` 运行时文件，非产品源；后续门对非 `target/`
  路径逐项校验，结果均为 `source_unchanged=true`；
- `final-clippy.invalid-git-path.*`、`*.invalid-cmake-path.*`、`*.invalid-clang-include.*`：
  分别是错误的 `git` shim、`CMAKE_ROOT`、`mm_malloc.h` 搜索路径；修正 runner 环境后重跑为 0；
- `final-ws-carrier.proxy-env.*`：桌面 shell 注入的回环 HTTP 代理使本地 `/ws` 升级返回非 101；
  清除代理并设置 `NO_PROXY='*'` 后 0。

## 3. 真实二进制与全表重判

- 120 s idle 真实二进制伪装门：`camo-final/gate.exit=0`，19 个请求，`max_gap=52.00 s`，
  20 s 节拍簇 0，`profile_skips=0`，13 显式 DEFER、5/6 仍 skip；没有改门或尺子。
- 用未改动的 `tmp/mitm/verdict.py`（SHA-256 `d2a9ac5b…206fed`）在同一 `--capture-profile idle`
  下重判：`camo-final/verdict.json` =
  **12 PASS / 3 FAIL / 6 DEFERRED / 3 N/A / 1 UNDETERMINED，整体未达标**；
  三视角仍是 ①未达标 ②未闭环 ③未达标。
- 相对 11-07 旧表的实质变化：V1-3 GREASE、V1-4 PQ 从 FAIL 变 PASS（3/3）；
  V1-1 从 231 B 变 1688 B、V1-2 从 10 变 17/17/18，仍低于 1790–2125 B / 18–19 的既定基线；
  V3-5 每连接最大在途请求仍为 1（需 ≥2）。V2-8/V2-9、V3-1/2/4/6 与 V3-3 全部保持原判定。
- 最终二进制隔离 TLS/H2 观察：HTTP 5 请求/12.0 s、WSS 5 请求/0.886 s，字节完整；
  product HTTP ClientHello 1738–1770 B / 18 扩展，WSS 1694–2029 B / 17–18 扩展，
  GREASE 与 PQ `0x11ec` 全部存在；H2 SETTINGS、连接窗口增量与伪头顺序与 Edge157 样本一致；
  因 PFS 修正有意保留 4 个静态 RSA 套件差异，普通头形与 `host` + `:authority` 并列仍非完全同画像。
  该台架不是生产 h2 解密证据，V2-9 仍 DEFERRED。

## 4. 结论与剩余缺口

- **11-12 wreq 批次的实现/自检出口已补齐并可交接；产品没有 PASS 放行，NO-GO 不变。**
- 仍未闭环：V1-1、V1-2、V3-5 三个 FAIL；6 个 DEFERRED；V3-3 UNDETERMINED；
  V2-9 生产 h2 头形；第 6 轮独立复核报告缺失；正式独立 TEST/REVIEW、提交、发布、部署均未执行。
- `wreq-util` 仍按既有裁决暂停；R4-p（provider/PQ/fork）仍需用户单独裁决；远端线上实况本批未探测。

## 5. 主要证据路径

- 源码/门：`tmp/wreq-final-20261117/final-source-manifest.json`、`final-linux-input.tar.gz`、
  `windows-runner.log`、`windows-tests-runner.log`、`results.json`、`results-remainder.json`、
  `runner-fixed.log`、`runner-remainder.log`、`source-identity-finding.txt`。
- 抓包与判定：`tmp/wreq-final-20261117/camo-final/{gate.log,gate.exit,export,verdict.json,verdict.md}`。
- TLS/H2：`tmp/wreq-final-20261117/h2-observation-summary.json`、`h2-*-runner.log`、`live-final/`。
- 历史身份与契约：`tmp/wreq-integration-20261112/`、`docs/DEVELOPMENT-PLAN.md`、
  `docs/CAMO-REMEDIATION-PLAN.md`、`tmp/mitm/INDEX-20261108.md`。
