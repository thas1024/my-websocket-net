# Linux 侧测试遗留问题（交接给新会话）

状态：**两个问题均已在真实 Linux 上复现并定性为「测试观测前提」问题，不是产品缺陷；断言一行未改，
仍未修复（修复属于开发账范围）**。2026-11-01 记录，同日复现+定性，见 §1.5 与 §4。

## 0. 先看这条

这两个问题**只在 Linux runner 上出现**，Windows 上套件全绿。CI 现在把 `test` job 放在
`windows-2022`（原因见 §3），所以 **Linux 侧目前完全没有测试覆盖**。这是已知缺口，
不是已修复。

约束（来自 AGENTS.md，必须遵守）：**不得放松断言/超时、不得改产品契约来换绿**；
同一时间只允许一个 Cargo 执行者；范围和关闭决策只在 `docs/DEVELOPMENT-PLAN.md` 维护。

## 1. 观测事实（两次 Linux 运行，断言行不同 → 时序相关）

环境：GitHub Actions `ubuntu-22.04`，`cargo test --workspace --no-fail-fast`。

### A. `r06_snapshot_carrier` — 共享入站账本/流控没有真正 bind

测试：`multi_carrier_shared_inbound_bytes_stay_bounded_and_lose_nothing`
文件：`crates/wsnet-node/tests/r06_snapshot_carrier.rs`
常量：`SHARED_PAYLOAD = 2 * 1024 * 1024`（1082 行）、`BLOCKED_SETTLE = 300ms`（1091 行）

| 运行 | 断言行 | 断言 | 实测 |
| --- | --- | --- | --- |
| 41258610781 | 1221 | `written_while_blocked < SHARED_PAYLOAD` | 写满了：`could only write 2097152 of 2097152 bytes` |
| 41260836395 | 1202 | `blocked.in_flight_bytes > 0` | `real bytes are really charged while the consumer is blocked` 失败 → in_flight 为 0 |

两次失败方向相反：一次是全部写穿（账本没拦住），一次是一个字节都没记（什么都没在飞）。
说明观测点 `BLOCKED_SETTLE` 之后的状态在 Linux 上不稳定，而不是某个固定偏移。

### B. `r08_residency_fairness` — 代次回收与控制车道延迟

文件：`crates/wsnet-node/tests/r08_residency_fairness.rs`

| 运行 | 测试 | 断言行 | 实测 |
| --- | --- | --- | --- |
| 41258610781 | `r08_real_ws_carrier_exit_installs_a_new_generation_on_the_same_session` | 4329 | `core_live_after <= core_live_baseline` 失败：`baseline=0 observed=3`（3 个 prepared instance 活过了退役代次） |
| 41260836395 | `r08_tcp_saturation_keeps_control_under_100ms_and_releases_to_baseline` | 1560 | 控制车道 enqueue→peer `113.88ms` 超 `100ms` 上限（样本 2.58 / 113.88 / 96.01 ms） |

`r08` 有 `R08_TRACE=1` 诊断开关（1546 行附近），会打印饱和时的 `stream_count`、
`residency_snapshot`、`hub_residency().session` 和三个 writer 的完成状态——**先打开它再复现**。

## 1.5 复现结果（2026-11-01，真机 192.168.10.61）

环境：Ubuntu 24.04 / kernel 6.17 / 4 核 10G（`taskset -c 0,1` 模拟 CI 的 2 vCPU），
源码 = `git archive HEAD`（`f733a1c`，工作区脏改动未带入），debug profile，
`tcp_wmem = 4096 16384 4194304`。r06/r08 测试文件哈希与 HEAD 一致。

**A. `r06_snapshot_carrier` — 两个方向都稳定复现，100% 失败**

| 跑法 | 结果 |
| --- | --- |
| 原样连跑 6 轮 | 全部失败；4 轮停在 1221（`written = 2097152/2097152`），2 轮停在 1202（`in_flight_bytes = 0`）|

诊断（`R06_TRACE`，只加打印）5 轮，**每轮 `written` 都是 2097152**，且：

- `data_queued_bytes` 只有 0 / 145 / 725 / 2058 —— 节点自己几乎没囤数据
- `in_flight_bytes` 只有 7K–139K，`flow_granted_bytes` 恒为 262144（= `FLOW_WINDOW_BYTES` 满额）
- 即：节点把 2 MiB 全部「消费」掉了，流控窗口自然一直放行

**独立控制实验**（与本项目无关，Python 环回）：客户端 `SO_RCVBUF=8192`（内核实际 16384）且
从不读，服务端 `SO_SNDBUF` 自动涨到 **2 626 560**，一次 `send` 循环在 3 秒内仍写进
**1 441 792 / 2 097 152 字节**。→ Linux 环回内核发送缓冲本身就吞得下整个 2 MiB。

**B. `r08_residency_fairness` — 与 CPU 配额强相关**

| 测试 | 4 核 | 2 核（整套 14 个并发） |
| --- | --- | --- |
| `r08_tcp_saturation…`（1560） | 3 轮 0 失败，最差 49/62/52 ms | 8 轮 5 失败、6 轮 5 失败；样本 101 / 113 / 118 / 132 / 139 / 161 / 707 / 838 / 868 ms |
| `r08_real_ws_carrier_exit…`（4329） | 10 轮单独 + 3 轮整套 0 失败，`core_live=0->0` | 5 轮 3 失败（`0->1`、`0->1`、`0->2`）、6 轮 1 失败 |

- 1560 旁证：每样本 `control_queued_bytes = 0`（控制车道从未积压）；该进程**所有线程**的
  run-queue 等待在通过轮和失败轮里都是 141–182 ms/100 ms 窗口 → 2 核下整套并发把进程压死，
  通过/失败只差调度运气。
- 4329 定性探测（只在超基线分支里打印+探测，测量点之前不动）：失败瞬间是
  `business=0 control=1 total=1`，**10.65 ms 后自行归零**。

## 2. 复现方式（已验证可用）

本机 Windows 跑不出这两个（`wsl.exe` 被安全策略拉黑、无 Docker）。**已跑通的路子**：
独立 Linux 机 `root@192.168.10.61`（Ubuntu 24.04 / 4 核，不是生产 Hub）。要点：

- 源码必须 `git archive HEAD` 导出再传，别 tar 工作区（工作区常年有未提交改动）。
- 该机原装 rustc 1.75，项目 MSRV 1.88 → 装 rustup 时**必须走 USTC 镜像**
  （`static.rust-lang.org` 只有 ~48 KB/s，装不完；USTC 9 MB/s）：
  `RUSTUP_DIST_SERVER=https://mirrors.ustc.edu.cn/rust-static`
  `RUSTUP_UPDATE_ROOT=https://mirrors.ustc.edu.cn/rust-static/rustup`；
  cargo 源同样换 `sparse+https://mirrors.ustc.edu.cn/crates.io-index/`。
- 只需要这两个测试目标时不必 `--release --bins`（r12/e1..e4 才要）：
  `cargo test -p wsnet-node --test r06_snapshot_carrier --test r08_residency_fairness --no-run`
  约 4.5 分钟 / 2 GB。盘只有 7 GB 可用时要盯 `df`。
- **必须 `taskset -c 0,1` 限制到 2 核**，否则 r08 两组都复现不出来（4 核全绿）——
  CI 的 `ubuntu-22.04` runner 就是 2 vCPU。

```bash
# A：原样必红（两个方向交替出现）
cargo test -p wsnet-node --test r06_snapshot_carrier \
  multi_carrier_shared_inbound_bytes_stay_bounded_and_lose_nothing -- --nocapture --test-threads=1

# B：2 核整套并发才有 flake
taskset -c 0,1 cargo test -p wsnet-node --test r08_residency_fairness -- --nocapture
```

## 3. 已经排除的（不要重复排查）

Linux 上的 `test` 曾经红 11 个，其中 9 个**不是这两个问题**，已修：

- `release binary ... is missing`：`cargo test` 只建 test profile，而这些门要 spawn
  `target/release/wsnet`。已在 job 里加 `cargo build --release --bins`。
- `no running node on r12-…: No such file or directory`：`r12_process.rs::unique_endpoint()`
  返回**裸管道名** `r12-<tag>-<pid>-<n>`，`Endpoint::os_name()` 在 Unix 上原样返回当相对
  socket 路径，必然不存在。这批 `r12`/`e1..e4` 门**天生是 Windows 形状**，在 Linux 上
  不可能全绿——这是 §3 把 `test` 放到 Windows 的直接原因，见
  `.github/workflows/ci.yml` 里 `test` job 的注释。

## 4. 结论（2026-11-01 已定性）

三个失败点全部归到**测试观测前提**，没有一条指向产品流控/回收缺陷。断言一行未改，
下面只是「为什么它会红」和「改的话该往哪改」——改不改属于开发账。

**A. r06 `written_while_blocked` / `in_flight_bytes`：Linux 内核发送缓冲**

`BLOCKED_SETTLE` 之后 `written` 恒为满额 2097152、`in_flight` 在 7K–139K 之间抖（偶尔为 0），
`data_queued_bytes` 近 0、`flow_granted_bytes` 满额 262144。这三组数一起说明：
节点把 2 MiB 真的「交付」出去了，字节不在节点队列里，而在**内核 socket 缓冲**里。
`InboundCharge` 是 RAII，写进内核缓冲即释放，所以账本自然归零；流控窗口随之不断放行。

独立控制实验证实容量：8 KB 接收缓冲 + 对端不读，Linux 仍接受 1.4 MB（sndbuf 自增到 2.5 MB）。
`carrier.rs:242` 的注释本来就写明「kernel socket buffers … are outside the ledger」，
所以这不是隐藏的流控漏洞，而是**测试把「内核缓冲很小」当成了前提**（Windows 默认 sndbuf 64 KB，
恰好成立）。两个失败方向是同一根因的两个采样瞬间：写穿了 → 1221；账本刚好清空 → 1202。

> 若要修：观测对象应从「对端写了多少字节」改成「账本/流控是否停止放行」，
> 或把 payload 提到远超 `tcp_wmem` 上限（4 MiB）以重新建立阻塞前提。
> **不要**只调大 `BLOCKED_SETTLE`（治不了）。

**B1. r08 4329 `core_live_after <= core_live_baseline`：控制实例的瞬时残留**

失败瞬间实测 `business=0 control=1 total=1`，10.65 ms 后自行归零。基线是在「刚 Ready、零流量」
时取的 0，而观测点是「刚切完代次、新代次的控制记录还在冲刷」，两者本来不是同一状态。
业务实例一个都没漏 → **不是泄漏**，`r12/r08` 那条「持续资源泄漏不可放行」的红线没有触发。

> 若要修：把采样点放到新代次控制残留排空之后（有界等待），或把基线改成
> 「attach 完成后」的同类状态，而不是切代次前的零流量状态。

**B2. r08 1560 `CONTROL_DEADLINE`：2 vCPU 下整套并发把进程压死**

4 核 3 轮全绿（最差 49–72 ms）；`taskset -c 0,1` 后 14 个测试并发，5/8 与 5/6 失败，
样本 101–868 ms。判据：每样本 `control_queued_bytes` 恒为 0（控制车道从未积压），
而该进程**所有线程**的 run-queue 等待在每个 100 ms 窗口都到 141–182 ms——
进程根本抢不到 CPU，通过/失败只差调度运气。CI 的 `ubuntu-22.04` 正好是 2 vCPU，
所以这条在 CI 上必然间歇红。

> 若要修：给 runner 更多 CPU、或让测试台架别把 Hub/节点/代理/3 个写者塞进同一进程的
> 4-worker runtime。**不要**放宽 `CONTROL_DEADLINE`。

**仍未覆盖的**：本次只在 4 核 + 手工 2 核约束上跑过，没有在真 CI runner（2 vCPU、
`cargo test --workspace`）上验证；Linux 侧 CI 覆盖依旧缺失。

## 5. 相关事实

- CI 现状（2026-11-01 10:5x）：`CI` run `41262529878` 全绿（25m12s）；`Release` run
  `41260848827` 全绿，`v0.1.0` 有 6 平台制品 + 伪装扩展。
- 调试 CI 需要 `gh` + 代理：`gh` 在 `C:\Users\Administrator\Desktop\workspace\.tools\gh\bin\gh.exe`，
  走 `HTTPS_PROXY=socks5://192.168.100.69:7890`（沙箱默认代理挡 `objects.githubusercontent.com`）。
  需要一个对该私有仓库有 Actions 读权限的 fine-grained PAT。
