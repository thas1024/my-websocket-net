# R4 可行性评估：ClientHello 画像对齐（go / no-go）

日期：2026-11-06。第 3 轮循环验收产出。原 `r4-feasibility` agent 因框架 RPC 超时未回信，由 lead 直接做一手源码核实。
**本文件只评估可行性，不改任何产品代码，不打开门 6，不宣布 ① 达标。**

## 0. 结论先行

**NO-GO（按计划书 §4「对齐 Chrome CH 画像」的完整验收线，本轮不立项实施）**，但**理由必须改写**：

| 既有论断 | 一手核实 | 裁决 |
|---|---|---|
| 「rustls 原生不支持 GREASE/PQ 注入」 | **部分错误**。rustls 0.23.45 内置 `NamedGroup::X25519MLKEM768`（`0x11ec`）、`prefer-post-quantum` 下双 keyshare、GREASE ECH、**扩展顺序随机化** | 撤销 |
| 「`ring` 无 `0x11ec` → 必须自维护 fork」 | `ring` provider 确实无 PQ，但 `aws_lc_rs` provider **有**，且是官方 feature，零 fork 可达 | 撤销「必须 fork 才能拿 PQ」 |
| 「rustls 生态无 uTLS 等价物，可能需要 fork」 | **结论保留，理由换**：真正卡点是「无 custom extension API」，rustls 官方 `manual/features.rs` 明写 "We don't support this… we suggest forking rustls" | 保留并强化 |
| 「扩展顺序 shuffle 出 9/9 个 JA3」是本项目随机化 | 实为 rustls 内置 `order_seed` 随机化（`msgs/handshake.rs:977/1044/1076/1089`），不是我们自己的 shuffle | 归因更正；已撤销的 R4-a「停止随机化」更明确是错的 |

**新增一条此前未评估的低成本部分路径 R4-p**：仅切 crypto provider（ring → `aws_lc_rs` + `prefer-post-quantum`）即可拿到 PQ `0x11ec` 与 ~1216 B 的 ML-KEM keyshare，使 CH 从 253 B 跃升到接近基线的 1790–2125 B 量级，**零 fork、官方支持**。但它有离线构建链硬阻塞，且只解决四项 FAIL 中的两项。

## 1. 源码证据（全部为本机 `Cargo.lock` 锁定的 rustls 0.23.45 一手文件）

路径前缀：`C:/Users/Administrator/Desktop/workspace/.tools/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/rustls-0.23.45/`

### 1.1 PQ 是 rustls 原生能力，被 provider 选择关掉了

- `Cargo.toml:57-63` `aws_lc_rs = ["dep:aws-lc-rs", "webpki/aws-lc-rs", "aws-lc-rs/aws-lc-sys", "aws-lc-rs/prebuilt-nasm"]`
- `Cargo.toml:70-76` `default = ["aws_lc_rs", "logging", "prefer-post-quantum", "std", "tls12"]` ← **PQ 是默认 feature**
- `Cargo.toml:83` `prefer-post-quantum = ["aws_lc_rs"]`
- `src/crypto/aws_lc_rs/mod.rs:247,256,261,267,274` 导出 `X25519MLKEM768` / `SECP256R1MLKEM768` / `MLKEM768` 等
- `src/client/test.rs:653,662,680` 官方测试断言 `key_shares[0].group == NamedGroup::X25519MLKEM768`，且 `key_shares.len() == 2`（PQ + X25519）——**这正是 Chrome 的 keyshare 形态**
- `src/manual/defaults.rs:34` "The `prefer-post-quantum` crate feature makes `X25519MLKEM768` the…"

对比 `src/crypto/ring/mod.rs:180-181`：

```rust
pub static ALL_KX_GROUPS: &[&dyn SupportedKxGroup] =
    &[kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
```

项目 `Cargo.toml:115-120`：

```toml
rustls = { version = "0.23", default-features = false, features = [
    "ring", "std", "tls12", "logging",
] }
```

⇒ `default-features = false` 连同 `prefer-post-quantum` 一起关掉，走 `ring` provider。**「无 PQ」是构建配置的结果，不是 rustls 源码能力的缺失。**

### 1.2 扩展顺序随机化也是内置能力

`src/msgs/handshake.rs`：

- `:977` `order_seed: u16`
- `:1044` `used_extensions_in_encoding_order()`
- `:1063-1076` `order_insensitive_extensions_in_random_order()` 注释明确「encoded in random order, controlled by `self.order_seed`」
- `:1089` `order.sort_by_cached_key(|new_ext| { let seed = ((self.order_seed as u32) << 16) | … })`

⇒ 实测「9/9 个 JA3」不是本项目的 shuffle，是 rustls 的 anti-ossification。**§3.2 撤销 R4-a 的判断得到源码级支持**：停掉随机化只会更不像 Chrome。JA3 不唯一不是缺陷。

### 1.3 GREASE：只有 ECH 一处，没有五处

- `src/client/ech.rs:189-285` `EchMode::Grease` → `grease_ext()` 注入 `encrypted_client_hello` 占位扩展
- `src/client/hs.rs:403-438` 只在 `EchStatus::NotOffered && ech_state.is_none()` 且显式配置 `EchMode::Grease` 时添加

⇒ 这是**一个** GREASE 扩展（`0xfe0d`），不是 Chrome 在 cipher suites / extensions / named groups / ALPN / supported_versions 五处插 GREASE 值的形态。

### 1.4 真正的硬卡点：没有公开扩展注入点

- `src/manual/features.rs:64-95`「About "custom extensions"」：以 OpenSSL `SSL_CTX_add_custom_ext` 作对照，明写
  > "We don't support this… For experimentation and pre-standardization testing, we suggest **forking rustls**."
- `src/msgs/handshake.rs:774` `ClientExtensionsInput<'a>` 是 `pub(crate)`，仅 `protocols`（ALPN）与 `transport_parameters`（QUIC）可注入（`client/hs.rs:234,249`）
- `src/client/hs.rs:212-232` `ClientExtensions` 的字段是**硬编码结构体**，不是可插拔列表：`named_groups` 来自 `config.provider.kx_groups`、`cipher_suites` 来自 provider、`signature_schemes` 来自 verifier、`extended_master_secret_request`/`certificate_status_request` 固定
- `src/client/hs.rs:396-410` `ClientHelloPayload` 组装固定

⇒ **GREASE 五处、扩展集合 18–19 项、Chrome 特定扩展顺序规则，均无 hook。这是「必须 fork 或换 TLS 栈」判断的正确依据。**

### 1.5 `custom-provider` 不能绕过 1.4

- `Cargo.toml:69` `custom-provider = []`；`src/crypto/mod.rs:184-214` `CryptoProvider` 的 `kx_groups` / `cipher_suites` 是 `pub`；`src/client/client_conn.rs:354` `builder_with_provider(Arc<CryptoProvider>)` 是 public
- 理论上可自定义 `SupportedKxGroup`（`src/crypto/mod.rs:367` 的 trait）注入 `0x11ec` 这个名字
- **但**：ring 0.17.14 无 ML-KEM 实现，自定义 group 必须真能完成密钥交换（服务端可能选中它）；且它只影响 `named_groups` / `key_shares`，**碰不到 `ClientExtensions` 的字段集合与 GREASE cipher suite**

⇒ 不是 R4 的可行捷径。

## 2. 切 provider 的硬阻塞（R4-p 的现实成本）

| 阻塞 | 一手证据 |
|---|---|
| 离线构建链断裂 | `Cargo.lock` **无任何** `name = "aws-lc…"` 条目；`.tools/cargo/registry/src/*/` 下**无** aws-lc-rs 源码；本会话 `--offline` 铁律下无法解析新依赖 |
| 无 C 工具链 | `command -v cmake` → `NO cmake`；`aws-lc-sys` 需要 cmake/C 编译器 |
| 与既有设计约束冲突 | 项目 `Cargo.toml:127-132` 注释明确记录：`rcgen` 特意用 `ring` 是因 "default crypto backend is `aws-lc-rs`, which would add a cmake/C toolchain requirement to an otherwise pure-Rust build" |
| feature 全链路统一 | `reqwest` 用 `rustls-tls-webpki-roots`(:109-113)、`tokio-tungstenite` 同(:114)、`hyper-rustls 0.27.9`(Cargo.lock:746)、`tokio-rustls`(:121-125) 各自带 provider；只改直接 `rustls` 依赖会造成**两个 provider 并存**，HTTPS 与 WSS 两条腿 CH 画像不一致（新的可关联特征） |
| 生产构建未验证 | 主机 4 G 内存 / `-j 2 --offline`（记忆），`aws-lc-sys` 能否在该环境编译未知 |
| 只解决一半 | PQ 改善 V1-1（尺寸）/ V1-4（PQ），**V1-2（18–19 扩展）/ V1-3（GREASE 0-of-3）仍 FAIL** |

⇒ R4-p 不是「改一行 feature」，是一个**构建链 + 全依赖图 + 部署工具链**的立项。

## 3. 拆分建议（供下一轮裁决，本轮不执行）

| 子项 | 内容 | fork | 风险 | 前置 |
|---|---|---|---|---|
| **R4-p** | provider 切 `aws_lc_rs` + `prefer-post-quantum`，拿 PQ keyshare 与尺寸 | 否 | 中（构建链） | ① 可联网拉包 + 装 cmake；② 全依赖图 provider 统一核对；③ 独立分支 POC 抓真实 CH，与 §3.2 基线同口径比对；④ 主机构建验证；⑤ 单独回滚路径 |
| **R4-g** | fork rustls：GREASE 五处 + 扩展集合 + 顺序规则 | 是 | **最高** | R4-p 结论 + 单独立项 + 明确 fork 维护成本与回滚；transcript hash 一致性必须逐处验证 |

**本轮裁决**：
1. R4 保持「不实施」，门 6 保持 `skip`，V1-1/1-2/1-3/1-4 四项 FAIL 原样保留。
2. 计划 §4 R4 行的「rustls 原生不支持 GREASE/PQ 注入」措辞按本文件 §0 勘误（记为文档缺陷，下批同步）。
3. R4-p 的 POC 列为**需用户裁决的独立事项**：它会推翻项目刻意选择的 pure-Rust 构建约束，且需联网/新工具链，不宜由验收循环擅自触发。
4. 任何 R4 交付都必须先有 `tmp/mitm/out-baseline-headful-20261105/` 同口径 CH 画像断言（门 6 重写，不是改阈值），并由独立复核比对。

## 4. 对循环账本的影响

- `loop-round3.md` §5 `[PD] V1-1..1-4` 的「需自维护 rustls fork」改为「PQ 部分有零 fork 路径但构建链阻塞；GREASE/扩展集合仍需 fork」。
- `.workbuddy-ai/memory/MEMORY.md` 的 R4 条目按 §0 更正。
- **不新增 PASS、不减 FAIL、不改任何阈值**；本文件是可行性评估与账目纠错，不是验收改善。
