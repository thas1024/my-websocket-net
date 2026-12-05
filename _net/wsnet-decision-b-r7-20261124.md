# 裁决 B：补回静态 RSA 套件与 R7 重判（2026-11-24）

> 性质：**用户明确授权的产品安全属性变更 + 同口径重判**。主执行者不自裁，用户在前一轮
> 三选项（B 补 RSA / C 维持 FAIL / D 独立复核）中明确选择 **B**，知情其代价为
> "牺牲前向保密 PFS、推翻 T19 已裁决的安全决策"（见上轮 AskUserQuestion 选项原文）。
> 循环协议：最小产品改动 → 重建 → 全门 → 真实二进制 ≥90 s 抓包 → 同口径重判 → 记账。

## 1 用户裁决与安全取舍（明示留痕）

- **裁决内容**：给 cipher 表补回 4 个静态 RSA 套件，使 ClientHello 尺寸自然落回真浏览器
  区间 1718–2125 B 的**下沿之上**，从而消除 V1-1 的 1710 B FAIL。
- **安全代价（已知情接受）**：静态 RSA 的 TLS1.2 握手**不再具备前向保密（PFS）**；
  `browser_tls.rs` 原先的 **T19 决策（有意不收静态 RSA 以保留 PFS）被本裁决推翻**。
  这属于用户产品层裁决，与"流量像浏览器"验收是两套独立目标，记账互不冲销。
- **未做的事**：未改 V1-1 下限（仍 1718，未为变绿下调）、未改任何阈值/断言/超时、
  未碰正式 camo 门、未动生产配置、未提交/部署/放行。

## 2 产品改动（唯一源码变更）

- 文件：`crates/wsnet-node/src/browser_tls.rs`（`profile()` 的 `cipher_list`）。
- 补回 4 套件（BoringSSL 名，真浏览器 15 套件口径）：
  `TLS_RSA_WITH_AES_128_GCM_SHA256`(0x009c)、`TLS_RSA_WITH_AES_256_GCM_SHA384`(0x009d)、
  `TLS_RSA_WITH_AES_128_CBC_SHA`(0x002f)、`TLS_RSA_WITH_AES_256_CBC_SHA`(0x0035)。
- 顺序：前 11 个 TLS1.3+ECDHE 原样，末尾接 4 个 RSA，与真浏览器 cipher 表**逐项一致**。
- 注释更新：文件头与 cipher_list 内注释均改写为"决策 B 推翻 T19、知情牺牲 PFS"，
  不含旧 T19 保留 PFS 的陈述（避免账实不符）。
- `web/e2e/test-native-tls-policy.cjs`（T19 决策的可执行编码：static-rsa 分支断言
  `accepted.length===0`）**未改断言**——它不在任何自动门链中。该脚本的 static-rsa 分支
  语义已被裁决 B 推翻，**今后单跑该分支的 FAIL 预期出现、不代表产品回归**；
  本轮以账本登记替代"改断言换绿"。

## 3 构建与验证

- 最终二进制：`target/debug/wsnet.exe`
  SHA `d82433f29ba9edfc56019f81ea041ef163c807fa59cef6b69f1eda5cb98c51ef`（`decision-b-20261124/final-binary-sha256.txt`）。
  构建注入构建时刻，与此前 `0a4fd50f…` 的差异是时间戳、非源码外差异。
- **Windows 全门 9/9 原生 exit 0**（`decision-b-20261124/windows-gates.sh`）：
  clippy / msrv1.88 / node_lib / ws_carrier / recovery / carrier_grace / post_lanes /
  supervisor / build。首次门失败的历史根因是系统代理 `127.0.0.1:7897` 干扰回环节点启动；
  本轮临时关闭系统代理后全绿，**跑完已恢复为 1**（ProxyServer 原值不变）。
- 门链 build 后 SHA 仍 `d82433f2…`，与 h2/SNI/R7 证据同身份，未混用。

## 4 真实二进制抓包证据（均用最终 exe，hosts 安全复原）

1. **真实域名 SNI**（`decision-b-20261124/realdomain-final/export`）：
   三条 ClientHello `sni=wsnet.thas.cc`，`record_bytes=[1782,1782,2085]`，
   最低 1782 ≥ 下限 1718（原 1710 消失）。cipher 表实测含
   `0x009c/009d/002f/0035`，去 GREASE **15 套件**，与真浏览器逐项一致。
   → **V1-1 由 FAIL 转 PASS 的直接证据**。
2. **h2 头形**（`decision-b-20261124/h2-front/h2-headers.json`，生产域名语义、
   本地 h2 前置解密）：14 帧，伪头序 `[:method,:authority,:scheme,:path]`，
   普通 `host=0`、`connection=0`，exe SHA 匹配 → **V2-9 仍 PASS**（cipher 改动不影响头形）。
3. **localhost SNI 主表**（`decision-b-20261124/sni-main/export`，≥90 s idle）：
   CAMO_LOCALHOST_MAIN_GATE_EXIT 0，保留 SNI 与 H1 首行 `host`（V2-4 PASS 1.0）。
- hosts 全程 try/finally + 信号复原，before/after MD5 一致 `eb1f0d246b9bfc2067da9f8932cae9b5`，
  无残留 `wsnet.thas.cc` 条目。
- 台架加固（非产品、非判据）：h2 取证 runner 副本加 `stream.on('error')` 防止
  ECONNRESET 崩溃（否则 18 帧已抓到却写不出 JSON）；临时副本用后已删除，正式 `web/e2e/` 门未改。

## 5 R7 同口径重判

- 尺子 `tmp/mitm/verdict-r7.py`（SHA `7454a17d…c06ed`）从冻结的 R6 派生，
  逐行 diff 仅三处：docstring 标注、**V2-9 期望 exe SHA 更新为重建二进制**、版本标签
  `r6-20261121→r7-20261124`。**阈值/断言/剖面门/V1-1 下限 1718 逐字未动。**
  原尺 `verdict.py`（`d2a9ac5b…`）、R4/R5/R6 均保留未覆盖。
- 最终判定（`decision-b-20261124/r7-final.json` / `.md`）：
  **17 PASS / 3 N/A / 4 DEFERRED / 1 UNDETERMINED（0 FAIL）**；
  三视角 **①正常 / ②正常 / ③证据不足**；overall **证据不足**。
  - V1-1 PASS 1782（下限仍 1718，真实新证据）、V1-2 `[18,18,19]`、V1-3 `3/3`、V1-4 `3/3`、
    V2-4 PASS 1.0、V2-9 PASS（14 帧头形）、V3-5 PASS 3。
- 相对 R6（16P/1F/3NA/4D/1U）：**唯一状态变化 V1-1 FAIL→PASS**，②由"正常"维持、
  ①由"未达标"转"正常"；③ 未变。

## 6 仍未闭环（NO-GO 不放行）

- **③ 证据不足**：V3-1 / V3-2 / V3-4 / V3-6 DEFERRED、V3-3 UNDETERMINED（均为
  active/reconnect 剖面项在 idle 抓包下不适用，或证据量为旧二进制/旧尺子），与裁决 B 无关。
- **独立复核**：round7 仅裁 D 方法论、不替代全批次 W1/W3；全批次独立复核报告仍缺。
- 真实域名 h1.1 回退 `host` 首行缺口仍是已知项（本轮主表用 localhost DNS 规避，生产 h2 走
  `:authority` 不受影响）；是否单独立项待裁决。
- **未提交、未部署、未更新公开下载，NO-GO 不变**；不宣布任何视角"正常"（①/②的
  "正常"仅为各自适用项 PASS，③ 未达标且 DEFERRED 未清零）。
