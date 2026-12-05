# 剩余任务接续自检（2026-11-08）

执行者：主 Agent。用户本轮明确不使用独立执行者；本文不是独立专家复核，不替代或改写历史报告。

## 接续判读

原始 `rev2-deployed-f9e318a/verdict.json` 保持 10 PASS / 5 FAIL / 6 DEFERRED / 3 N/A / 1 UNDETERMINED，整体未达标。判定器当前 SHA-256 为 `D2A9AC5B0D4410EE5D9696AD1E1BC4F276C4772311257486CB8568C635206FED`，与判定表 metadata 一致。

`a5-after/comparison.json` 保持窗口请求 25→1、参数漂移空、阈值 0、NOT_MET。加载期一次性请求也属于既定窗口计数；本次选择消除重复初始化请求，不移动窗口或改阈值。

当前台架“无会话”不能证明“真实会话自然 Idle”。补充真实 Node/Hub 回路、真实 WASM driver 与浏览器会话；使用真实单调墙钟，不改引擎时钟，不调用 `liability_force_phase`。45–75 s 合法 legacy Ping/Pong 是保活，不将其偷换为“全部 wire 字节为 0”；分别断言 proof issuance 与管理面 peers/健康探测静默。

源码定向检查另发现：Node supervisor 以睡眠前的 `idle` 决定睡眠后的 `health_check()`，Active→Idle 期间可能多发一次 20 s 探测。该问题纳入同一 A-5 批次，以真实循环和 wire 请求计数判别。

R4-p 未批准；生产部署和全面专项放行均未执行。后续实现、命令、退出码与关闭判断在本文件追加，原始证据按新目录隔离。

## A-5 实现与同一执行者自检结果

源码：HEAD `f9e318a` 加本轮工作树；没有提交或部署。产品修改为门户初始化顺序、Node supervisor 睡醒后重读相位，以及 `wsnet-node/src/gate.rs` 一处不改变行为的 doc-comment 空行修正。新增两个 Rust 真实墙钟用例与 `web/e2e/test-portal-idle.cjs`。

环境：`../_net/env.ps1`；TEMP/TMP/TMPDIR 均为项目 `tmp/`，`CARGO_INCREMENTAL=0`，Cargo `--offline -j 2`。全部 Cargo 串行，运行期间源码/锁/账冻结。Git `2.55.0.windows.5` 的 version/status/diff 当前均 native 0；没有重装。此前只在受限启动环境出现的 `0xC0000142` 不再复现，不能据此推断可执行文件损坏。

原始目录：`tmp/mitm/a5-20261108/`（本地 ignored，未加入版本库；包含本地 fixture 凭据，不作为公开归档）。

| 命令/阶段 | 原生退出码 | 原始证据与结论 |
|---|---:|---|
| `cargo test --offline -j 2 -p wsnet-node --test r2_native_idle -- --nocapture` 初版 | 0 | `native-before.log`：只观测 empty POST，遗漏实际 WS probe；**不接受为判别绿** |
| 同命令，补 WS 计数，产品未改 | 101 | `native-before-discriminating.log`：20.14s，认证 WS 1→2；真正检出旧 supervisor |
| 同命令，修复后 | 0 | `native-after.log`：90.087s Idle，Node/Hub completed 各 5，empty probe 不增、认证 WS 总数 1 |
| `cargo test --offline -j 2 -p wsnet-web --test r2_wasm_idle_uplink -- --nocapture` | 0 | `wasm-driver.log`：真实 driver 359 tick / 90.006s / 0 frames，业务事件恢复 Active 与发行 |
| 移除 WASM phase gate，再跑同用例 | 101 | `wasm-negative.log`：5.03s 后 Idle tick 产生 1 帧；不是编译失败 |
| 逐字节恢复后重编译/重跑 WASM 用例 | 0 | `wasm-restored.log`：360 tick / 90.233s / 0 frames；`wasm-mutation-identity.txt` 前后 SHA 一致 |
| 分别移除 Node / Hub 发行门控，重跑原生用例 | 101 / 101 | `node-proof-negative.log` / `hub-proof-negative.log`：6.81s / 6.57s，明确命中对应证明计数 6→7；Hub 变异的 unused import 是警告，运行期断言才是失败原因 |
| 分别逐字节恢复，并再次重编译/重跑原生用例 | 0 | `native-restored.log`：90.072s Idle；两份 `*-proof-identity.txt` 前后 SHA 一致；Git 检查三个临时变异的生产文件 diff 为 0 |
| `node web/e2e/test-portal-idle.cjs`，`PORTAL_MAIN=main-before.js`、`IDLE_NO_LIVE=1` | 1 | `browser-before.log`、`browser-before/result.json`：120s 内 1 次追加请求、总共 2 次，旧产品反例 |
| 同脚本，修复后 | 0 | `browser-after.log`，首次真实会话与无会话双窗口通过 |
| 同脚本，最终台架补显式启动时间/servedMain 身份/WASM 缺失断言 | 0 | `browser-final.log`、`browser-final/result.json`：无会话 120001ms / 0、真实 Idle 120196ms / 0，Ready/同一 client 保持，业务恢复/手工刷新/WASM 缺失初始列表通过 |
| `node web/e2e/test-gate-key-persist.cjs` | 0 | `gate-key-persist.log`：真实 `/enter` 303、票据持久化、重载重连、无 page error |
| `cargo test --offline -j 2 -p wsnet-node --test supervisor -- --nocapture` | 0 | `supervisor.log`：4 passed / 0 failed，含真 Hub 死亡/重建及新流切换 |
| `cargo clippy --offline -j 2 -p wsnet-node -p wsnet-web --all-targets -- -D warnings` | 101 → 0 | `clippy.log` 的旧 doc-comment 空行错误保留；仅排版修正后 `clippy-fixed.log` 严格全 target 通过 |
| 新增 Rust 测试 `rustfmt --check --edition 2021`；两个 JS `node --check`；`git diff --check` | 0 / 0 / 0 | `fmt-new-tests.log` 与本轮工具输出；不全仓格式化 |
| `cargo build --offline -j 2 -p wsnet` | 0 | `build.log`；`embedded-assets.json` 验证内嵌 main.js 与磁盘同 SHA，真实 `/enter` 票据访问返回 200 |
| `CAMO_SECS=120 CAMO_DUMP=1 CAMO_EXPORT_DIR=... node web/e2e/test-camo-regression.cjs --capture-profile=idle` | 0 | `camo.log`、`camo-export/`：19 解密请求、max_gap=63.50s、20s cluster=0、profile_skips=0、failures=0；13 DEFER、5/6 skip 仍然未通过 |

台架边界与身份：

- 本地 Edge + TLS termination + 真 Hub；只在该次临时浏览器使用准确 leaf SPKI 例外，无系统 Root 变更、无全局 `ignoreHTTPSErrors`。不代表公共证书验证、生产 h2 或已部署流量。
- WASM glue 仅由台架在响应尾部包裹原 `session_is_liability_active` getter，原方法调用一次、保留原返回；不替换相位、计时器或引擎。台架将 glue 延迟 1500ms，以保留旧加载竞态；before/after 参数相同。
- 最终无会话窗口起点为 document 200、main.js 200、首个 peers 请求三者均已观察的最晚时间。原始三个时间均落在 JSON，不等异步 WASM 初始化，也不等待第二次请求。
- `browser-before` 的早期台架 metadata `sources` 记录磁盘源身份，没有记录 override 身份；实际由命令显式 `PORTAL_MAIN=tmp/mitm/a5-20261108/main-before.js` 提供 HEAD 导出的旧 JS。该缺口如实保留；最终台架另有 `servedMain` 的实际路径/SHA 字段。文件仍可用，由本目录清单绑定，不改原 JSON。
- 新二进制 SHA-256 `b1cf9b76c5746dcfd2e07a34ee7dd0a6a659850e14efc0782d95f9c84ea3c62e`。内嵌及磁盘 main.js 均为 `84184b9486b069ee0584200ec2802c9e242391564f42edb19e924d81c35bd3b4`。
- 浏览器局部绿、真实二进制门 exit 0 均不替代三视角正式表。历史 `a5-after/comparison.json` 的 25→1 NOT_MET、原整体 verdict 与 NO-GO 未改写。生产同口径收尾仍未执行。

本地编码/自检出口通过，可接续 A-1 诊断；不宣称全部剩余任务或专项完成。

## A-1 Windows 因果修复与同一执行者自检

本节接续 A-5；源码为同一 HEAD `f9e318a` 加本轮工作树。原 `r08_residency_fairness.rs` 与 Node `http.rs` 的诊断已逐字节恢复；原测试 SHA-256 `5ac92d6a7d57264e7174d7663852c3e2b58f1d85bb930c7b26e4e0b931c6d4dd`。锁文件仍为 `15fe832776c68d8ee50938b646a1b9cb7cc1bf93445ab99b42f2de55222d0338`，未改依赖、预算、线协议、100ms、公平性、时钟或采样起止点。

因果与修复：

1. Hub SSE 原循环只有业务暂空才读取 fan-out。现在先检查一个 fan-out 头，只有现有 provenance 标记的真控制可先发；legacy Data/Datagram/Fin/OpenResult/Ready 仍等业务 backlog，保留 fan-out FIFO。新增只读载荷分类，不改 bytes owner/permit/提交路径；最多一个待发头。
2. 普通控制实例满时 Node 旧驱动丢掉已接受的 keepalive 命令。现在只保留一个意图，以 5ms 绝对截止退避重试 QueueFull/ControlStagingFull；其他事件不重置该截止。成功/终止清除，无新任务或预算扩容，Idle 不启动 Active black-hole 时钟。
3. 拒绝的 Ping 不再写入 RTT 标记；同一锁覆盖成功入队与标记发布，保留实际入队时钟。proof COMMIT 仅完成自己的 proof，不再冒充另一个 legacy Ping 的答复；proof 应用/生命周期不变。
4. `r2_dual_clocks.rs` 一处既有严格 lint 的常量断言等价移入 const，原表达式/错误文本保留，无 allow。

证据目录：`tmp/mitm/a1-20261108/`，本地 ignored，不是已提交或发布归档。

| 门/实际命令 | 原生码 | 证据与判读 |
|---|---:|---|
| 原饱和门 10 次独立 Cargo 进程 | 8×0 / 2×101 | `runs.json`、`run-*.log`；750.9312ms、797.4726ms 两红保留 |
| 原门临时分段观测，失败后还原重编译 | 101 | `http-hop-2.log`：819.9377ms，17 控制请求成功、无重试/预算等待，最大轮询间隔81.1399ms；`http-restore-identity.json`、`restored-build.log` 绑定恢复与重编译 |
| `cargo test --offline -j 2 -p wsnet-hub --lib server::sse_scheduling_tests::sse_control_precedes_a_nonempty_accounted_business_backlog -- --exact --nocapture`，旧调度 | 101 | `sse-before-runtime2.log` 在“真控制仍被业务越过”的原生断言失败；更早的 fixture 编译错误/零端口错误单独保留，不能作为运行期负控 |
| `cargo test --offline -j 2 -p wsnet-hub --lib sse_scheduling_tests -- --nocapture`，修复后 | 0 | `sse-fixed.log`：2/0，解密验证业务 FIFO，以及五种 legacy business 均无控制优先 |
| SSE 单修后原门预定 10 次 | 9×0 / 1×101 | `fixed-runs.json`；第9次仍 Ping 2s未应答，不关闭 |
| 超时快照 / 现有驱动 debug 日志诊断，遇首红停 | 101 / 101 | `timeout-diagnostic-20.log`、`admission-diagnostic-17.log`：入队时间未更新；明确 `ordinary_instance_cap`。`timeout-diagnostic-restored.json` 绑定原测试字节还原 |
| `cargo test --offline -j 2 -p wsnet-node --lib a_keepalive_refused_by_staging_retries_after_the_real_owners_release -- --nocapture` | 101→0 | `keepalive-before.log` 在实际 owner 释放后仍无输出，0.23s；`keepalive-fixed.log` 0.05s，真实 carrier 队列拿到并解密 Ping，无第二条命令 |
| `cargo test --offline -j 2 -p wsnet-session --lib round_trip -- --nocapture` | 101→0 | `round-trip-identity-before.log`：真实 proof COMMIT 误把暂扣 legacy Ping 的 RTT计为1；`round-trip-identity-fixed.log` 12/0，包括真实 legacy Pong 最后才完成 RTT。拒绝 Ping 不产生假样本亦通过 |
| 最终原饱和门预定 10 次独立进程 | 10×0 | `final-runs.json`、`final-run-*.log`、`final-observation-summary.json`：30 个饱和样本，max enqueue→peer55.8677ms、command→peer64.1016ms，原字节/公平性/退出断言保留 |
| `cargo test --offline -j 2 -p wsnet-session -p wsnet-hub -p wsnet-node --lib -- --test-threads=1` | 0 | `affected-libs.log`：Hub173、Node234、Session234，合641/0 |
| `cargo test --offline -j 2 -p wsnet-hub --test hub -- --test-threads=1` | 0 | `hub-integration.log`：61/0，包含真实 HTTP/WS/SSE、路由和资源所有权 |
| `cargo test --offline -j 2 -p wsnet-node --test r08_residency_fairness -- --nocapture --test-threads=1` | 0 | `r08-full.log`：14/0，含控制、真实故障换代、TCP/UDP 完整性与资源回落 |
| `cargo clippy --offline -j 2 -p wsnet-session -p wsnet-hub -p wsnet-node --all-targets -- -D warnings` | 101→0 | `clippy.log` 首红为既有常量 assert；等价 const 修正后 `clippy-fixed.log` 0 |
| `cargo test --offline -j 2 -p wsnet-session --test r2_dual_clocks -- --nocapture` | 0 | `r2-dual-clocks.log`：4/0，原常量关系和相位用例保留；不是自然 Idle 取证 |
| 改动区域 rustfmt / Git diff check | 0 / 0 | `changed-format-check.json`：4个相关源文件改动区域均无差异；原有区域 fmt 差异未全仓改写 |
| `cargo build --offline -j 2 -p wsnet-web --target wasm32-unknown-unknown --release`、两种 wasm-bindgen、共享副本同步 | 0 / 0 / 0 | `wasm-build.log`、`bindgen-*.log`、`wasm-assets.json`；按构建脚本等价步骤在 PowerShell 执行，无删除历史目录 |
| `cargo build --offline -j 2 -p wsnet` / 真实 Hub 嵌入资产核对 | 0 / 0 | `binary-build.log`、`binary-identity.json`、`embedded-check/result.json`：main/glue/WASM 均200且与磁盘同SHA |
| 当前源码 `r2_native_idle` / `r2_wasm_idle_uplink` | 0 / 0 | `native-idle-current.log`：90.200s、两端 completed5、empty probe0、WS1；`wasm-idle-current.log`：90.244s、360tick、0frames |
| 当前新 WASM/二进制 `node web/e2e/test-portal-idle.cjs` | 0 | `browser-current.log`、`browser-current/result.json`：无会话120001ms0次追加；真实Idle120188ms0次、同一Ready客户端、业务恢复/手动刷新/WASM缺失初始列表通过 |
| `CAMO_SECS=120 CAMO_DUMP=1 CAMO_EXPORT_DIR=... node web/e2e/test-camo-regression.cjs --capture-profile=idle` | 0 | `camo-current.log`、`camo-export/`：20请求、max_gap60.72s、20scluster0、failures0。13仍DEFER，5/6仍skip |

当前三处 WASM SHA-256 同为 `29b94eb3c72c316c309a8e5a11f627df115766e8938914b65f2fd27ac27c4f31`，glue 未变。新 Windows debug 二进制为 `13ff7254a69180692e66f827ba87a20630b0969231ce0b68175d3fbff50e149a`；这不是发布产物。`final-inputs.json` 绑定本批3个产品源、原测试与锁文件；改动常量断言后只重跑受影响 target/lint，不重置已通过且产品身份不变的门。

Windows 本地实现/自检出口满足；Linux 平台接续需另取同源证据，不将本结果冒称独立 TEST/fresh REVIEW、MSRV1.88、生产 h2 或全专项通过。没有提交、部署、服务重启或历史判定改写。`tmp/mitm/remaining-preflight-20261108/` 的只读生产复查确认现有服务 active/原PID、Hub md5仍与 f9e318a 收据一致；2026-11-08 15:14（Asia/Shanghai）管理面200且online为空。首次loopback403是现有来源ACL，后续用机器本来已有且在获准CIDR的真实地址，未改ACL/凭据。R4-p仍未批准，整体NO-GO保留。

## A-1 Linux 退回与 Pong / E2 追加修复

Linux 首个逐字节工作树快照为380文件，归档SHA `c40205ca0bb08c3914bce8e381594c3f2d626352ea926838ff7a753b0f872b81`；前后身份漂移0。预定原门10次7/3：run5/7 Ping 2s未答，run6为101.304916ms。下游平台门未执行，证据 `a1-20261108/linux-first-evidence/`。诊断 `linux-admission-diagnostic/run-1.log` 确认Hub收到Ping后因 `ordinary_instance_cap` 丢弃Pong：普通staging14、总实例14、控制字节2058；Node控制POST80次成功、无错误/重试/预算等待。诊断原测试及Hub源逐字节恢复，身份见该目录result.json。101ms原因未判，不归因环境，不放宽阈值。

追加实现：Hub SessionEntry只持有一个合并Pong意图，现有全局supervisor收到通知后尝试，仅仍待答复时5ms重试，原250ms恢复/proof门独立；没有新增任务、密文缓存或预算。Node驱动对称保留一个Pong意图。关闭清除待答复。Session legacy send先预留原staging，再seal，避免拒绝消耗不可逆nonce。

| 自检 | 原生码 | 证据 |
|---|---:|---|
| Hub真实14 owner持有、Ping拒绝、释放后真实downlink解密Pong | 101→0 | `pong-before.log`运行期超时；`pong-after.log`还验证关闭后不再输出 |
| Session legacy拒绝20次，packet_no应保持 | 101→0 | `e2-refusal-before-runtime.log`实测14→34；`e2-refusal-after.log`0；最初`e2-refusal-before.log`为新增测试类型错误，不作运行期负控 |
| Node真实carrier的Ping/Pong owner释放重试 | 0 | `node-pong-after.log`2/0 |
| Windows原门预定10次 | 10×0 | `pong-windows-original-result.json`及各次日志，保持原断言 |
| Windows三库 | 0 | `pong-windows-libs.log`：Hub174/Node235/Session235，合644/0 |
| Windows changed-crate all-target严格Clippy | 0 | `pong-windows-clippy.log`，无allow |

以上同一执行者自检。Linux追加修复平台门、Windows受影响集成及新资产仍待执行；前节资产SHA对应更早身份，不直接复用为本次新产物。整体NO-GO保留。

### 追加修复最终双平台收据

Linux `pong-linux-evidence/result.json`：归档SHA `22753759407e2516cfbd1f60b4e0db603e2c2e3bdfe32fbfddffae006578bef0`，380文件前后漂移0；原门10×0、R08 14/0、Hub61/0、库174+235+235=644/0、Clippy0、构建0。SSH曾255/Connection reset，重连取得完整持久收据并确认无Cargo/rustc残留；实际退出码以远端逐命令自然结果为准。Linux debug二进制SHA `b962b098086f76dee4cfba70f276af1f81d979b125e39d2e087c0c2288b8c8c1`，携带快照较早WASM，仅是平台构建件。

Windows受影响集成 `pong-windows-hub-integration.log`61/0、`pong-windows-r08-full.log`14/0。`pong-dual-platform-observations.json`绑定60饱和样本，Windows/Linux最慢入队→对端53.0502/93.859262ms；命令→对端57.1723/165.566951ms另列，后者不是100ms断言起点。原101ms红保留，不宣称已隔离该样本唯一因果。

当前Session输入重建WASM，bindgen两种target与扩展共享文件同步：三份SHA均 `8e2570f45a60dd40dceeecd501bd7d096b5c40b701849f38f3512ab8b291b1c9`，`pong-wasm-build.log`/`pong-bindgen-*.log`/`pong-wasm-assets.json`；新Windows EXE SHA `1285835a7393a6148a5bdf6a73224177424cb0626f20efd905ee3e33b37e10af`。`pong-native-idle.log`90.053s、Node/Hub各completed5、emptyprobe0、WS1、exit0；新二进制 `pong-camo.log` idle120s/19请求/maxgap56.75s/cluster0/failures0/exit0，13DEFER和5/6skip保留。格式：Hub两文件完整fmt0；Node仅基线import、Session仅基线import/stalled_streams/错误match排版差异，追加改动无fmt差异；diffcheck0，原测试/锁SHA不变。

A-1本次编码与双平台自检出口满足；未冒称独立验收、MSRV1.88、生产h2或正式发布。不改历史生产NO-GO。

## 连接、活跃基线与MSRV补证

- 当前同一新Windows二进制的两个独立120s idle窗口，gate均0；逐连接/方向见 `a3-current-two-20261108/report.md`、原始时间对见 `result.json`、输入身份见 `identity.json`。每窗口原双向median35.003/34.001s，原V1-5/V1-5b分别通过；POST载体56.748/52.247s、混合POST→SSE载体35.003/34.001s、站点短连接35/6ms。原完整rev2各exit1/10P/5F/6D/3NA/1U，未把单个gate0当全专项通过。历史两窗口median33.002/35.003s也与原verdict逐值相等，见 `a3-annotation-20261108/original-verdict-check.json`。
- `p0prime-20261108/SCOPE.md`：Edge157.0.4341.42真实headless UA，无替换，300001ms持续普通重载43次，3次真实下载各21,309,664B，浏览器135响应全200、失败0、配置未变。实际网络请求50，C>S应用记录52/7种长度/熵1.083bit/前3值92.3%，POST0。原分析器自然0，baseline完整verdict自然1，阈值不变。旧HTTP tap的chunked状态导致只记录2个响应头，原V3-5=47/PASS明确不可用于并发结论；原输出和台架drain listener警告保留。尺寸观察可用，POST/聚合校准仍不足；不与idle拼接。
- Rust1.88.0 GNU的 `cargo +1.88.0 check --locked --offline -j 2 --workspace --all-targets` 自然0/3m14s；源锁账冻结、独立target、项目tmp、无安装/依赖升级。只补Windows MSRV编译门；Linux MSRV及全运行期矩阵未执行，不自动声称正式发布通过。
- `a1-20261108/pong-embedded-check/result.json`：当前EXE实际返回main/glue/WASM均200、SHA等于磁盘，新WASM604549B。门户JS相同的历史矩阵不机械重跑。
- 2026-11-08 **20:18:22 Asia/Shanghai** 生产只读复查仍online=[]、HTTP200、原Hub md5不变（`remaining-preflight-20261108/production-state-evening.log`）。未变更ACL/凭据/节点身份或服务。本机无法触达Mac；真实出口上线前P0-1/A-4不满足。

剩余明确为：Mac真实出口上线及成功active、P0′POST/聚合有效测量与阈值裁定/R3、生产Rust h2 HEADERS、自然重连长窗口、R4-p单独裁决及最终发布门。当前未提交、未部署、未启动下一实现批次；整体NO-GO。
