# A1 长跑数据损坏：定向因果分析

日期：2026-10-26  
范围：只分析 A1 的 caller→Hub relay→publisher→target 上行字节完整性；不改源码，不运行 Cargo、测试或构建。

## 结论

**已证实的是端到端上行字节损坏；现有证据尚不能归责到某个具体 hop，也没有足够证据支持直接改某一处实现。** 32 MiB 已全部到达 target，但 target 收到内容不等于 caller 发送内容：首次不一致在绝对偏移 `5,644,288`，期望 `0x04`、实际 `0xCF`。这排除单纯少收/截断，却不能区分 caller SOCKS/Node 发出、Hub 收取/relay、publisher Node 接收或其 target socket 写入之间的责任边界。

测试 fixture 的分块生成/期望值计算，及所读发送/relay 代码的前缀保留路径，当前均**未显示已证明的确定错误**。因此不要基于这批材料猜测并修复加密、PRNG 或某个单一 pump。下一步应由一个 coder 接手完整的因果定位与修复批次：在现有 32 MiB 真实纵向链路中，观测/比对各 hop 的字节数与按绝对 offset 计算的 digest（必要时只对首次错位邻域采样），定位第一个输入/输出不同的边界后，在同批次修复其根因并自检。定位之前不要拆成单行微轮，也不要改变 A1 的断言或缩小负载。

Native 建议：**0**。这是严重数据完整性红点；在精确字节与 digest 通过前，保持 A1 红、A2/A3 及其下游门阻塞。

## 直接证据

1. `_net/wsnet-remediation-20261026/raw/A1-long-run-origin-diagnostic.log`：target 收到 `33,554,432` 字节，target digest 不同；`first_mismatch: Some((5644288, 4, 207))`。该结果意味着第一个错误字节位于 target 实际接收数据中，而非只由 echo 返回路径上的差异造成。日志所记 test-source SHA-256：`8432EE2F80DCA3E7138FF5B2D1D44FB105A507C552D0B7E745A7896F46BB388F`。
2. 同一日志的原生退出码为 `101`，失败位于 `long_run.rs:464` 的 target uplink digest assertion。`_net/wsnet-remediation-20261026/raw/A1-long-run-baseline.log` 与 `A1-long-run-diagnostic.log` 也记录先前 end-to-end/target digest 失败，但没有比 origin-diagnostic 更强的 hop 定位信息。
3. 当前 `crates/wsnet-node/tests/long_run.rs:272-297`：测试 writer 每轮用 `fill_from(offset, &mut buffer[..want])` 生成内容，`write_all` 后对同一缓冲区切片更新 `sent` digest，并按实际 `want` 推进 offset。测试默认 chunk 为 64 KiB（273行），32 MiB 以及 64 KiB chunk 均按 8 字节整除。故 fixture 每轮 PRNG 的绝对 offset 对齐，未发现“跨分块丢弃 PRNG 未用完字节”的原因。target 校验在 `:108-166` 累计实际收到内容、按 64 KiB 段重新生成期望字节并记录首个不匹配；target 的字节数/digest断言位于 `:459-468`。这是独立的 target-side 实际字节观察，不只是 caller echo digest。
4. `crates/wsnet-session/src/engine.rs:4701-4728` 明确允许 `send_data*` 部分接受，调用方须保留/重试余量；`:4773-4809` 按 `chunk_offset` 从 payload 的 `[done..done+chunk_len]` 区间构造发送块；`:4854-4906` 将已接受前缀与 stream offset/retention 一起提交。已读代码中这些索引/推进表达式相互一致，未证实固定偏移或丢尾错误。
5. `crates/wsnet-node/src/stream.rs:484-500` 的 `SessionStream` 写缓存通过 `send_data_business` 发送，并只 drain 返回的 `sent` 前缀；这符合部分写契约。另一个 Node socket-ingress pump（`crates/wsnet-node/src/inbound.rs:411-439`）同样以 pending 暂存、成功后消耗已发送前缀，并仅在 pending 空时继续读。该 inbound pump 未必是此用例的 caller SOCKS 路径，不能将它当作实际故障点。
6. Hub relay 的 caller Data 事件在 `crates/wsnet-hub/src/relay.rs:579-588` 追加到 `to_publisher`；`:484-505` 记录 push 前后长度差并仅为实际转交量消费 caller credit。`push` 调用 pending 发送 helper（`:743-770`，尤其确认 `push_pending_business` 的实际接受/删除量）。所见代码契约体现“部分接收保留余量”，但它不是每字节实际值的观测，故不能凭此排除 relay staging 错误。
7. publisher TCP pump 的 `crates/wsnet-hub/src/dataplane.rs:491-507` 只在 pending 为空时读取 target uplink，`Ok(n)` 将 `buffer[..n]` 追加到 pending；`:438-449` 每轮先 deliver、随后 flush；`:583-597` 通过同一 `push_pending_business` 发送，并按 helper 的 Drained/Backpressure/Failed 处理。与 target TCP 接收写入及 `write_all` 的对称数据路径位于 `:509-530`。这些结构没有显露确定的截断/错误切片，但仍无 byte fingerprint 跨过该边界的证据。

## 已证实 / 尚未证实

**已证实**
- A1 的真实目标端收到完整总字节数但内容损坏；错误存在于 caller 发送至 target 接收的上行链路，或 fixture 的期望生成路径。
- 具体首错位置和字节值如上；因此不能用“只是 echo/downlink 不一致”或“只发生截断”解释。
- 现有 test writer 与 target verifier 对齐使用同一 `fill_from`，而测试的 64 KiB 分段与 PRNG 8 字节 word 对齐；没有发现已证明的 fixture 分块状态错误。

**尚未证实（不得写成根因）**
- caller Session 写路径 / Hub 入站 Data / relay buffer / publisher Session 收包 / target TCP write 中究竟哪一处首次改变字节。
- 是否存在运行期并发、重传、重排、staging 生命周期或 socket 写切片等问题；源码静态检查及总长度/digest不能将其单独定罪。
- 任何加密/传输翻位假设。现有证据只说明 target 的应用层字节与 expected 不同，并没有显示认证失败、哪个封装记录损坏或某个载体本身改写明文。

## 下一 coder 批次（一个完整纵向批次）

1. 保持 32 MiB 的 caller→Hub→publisher→target 真实路径和现有要求不变：target 字节数、target digest、echo 返回字节/digest必须全部精确相等；同时保留半关闭、EOF、任务退出及 session Ready 等 A1 要求（`docs/DEVELOPMENT-PLAN.md` §0.6）。
2. 加入最小、边界对齐的因果观测：同一 stream、同一绝对 offset 区间，在 caller 实际提交/Hub 收到、relay push 输入/输出、publisher 收到、target write 输入处记录字节总数及分段 digest；只在摘要首次分歧时定位到邻近块/字节。不要只增加更多末端 hash 或重复生成相同失败日志。
3. 用一次纵向验证确定最早分歧边界；之后只修复该边界根因，避免把诊断 instrumentation 留成广泛常驻日志。编码者对改动自检后交接源码身份、原生退出码和最小必要证据。
4. 修复验收仍必须证明：32 MiB 全量、逐字节完全相等、digest 相等、无额外字节、正常半关闭/EOF 与相关任务退出；target 首错诊断应不再出现。不得放松/移除现有断言以制造绿灯。

本报告没有提交源码修复，也没有执行任何 Cargo/test/build 命令。
