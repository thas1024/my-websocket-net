#!/usr/bin/env python3
from pathlib import Path

ROOT = Path("C:/Users/Administrator/Desktop/workspace/my-websocket-net")

receipt = """# wsnet V2-9 h2 头形取证与 R5 重判收据（2026-11-21）

## 1. 范围与约束

- 用户要求继续推进 `V1-1 / V3-5 / V2-9`。本批只做证据与判定器版本化修订：
  **未改产品源码、正式 camo 门、原判定尺子、任何阈值/断言/超时、生产配置/进程；
  未提交、未部署、未更新公开下载；NO-GO 不放行。**
- 正式门 `web/e2e/test-camo-regression.cjs` 与备份逐字节相同；
  `tmp/mitm/verdict.py` SHA 仍为 `d2a9ac5b…206fed`。
- 新增的是证据专用 runner 与独立尺子：`web/e2e/test-camo-h2-evidence.cjs`、
  `tmp/wreq-sni-20261121/run-h2-front-safe.py`、`tmp/mitm/verdict-r5.py`；
  均未挂入 `web/e2e/run.sh`，不改变正式 gate 行为。

## 2. V2-9 取证路线与实际结果

生产前置侧直接解密仍不可行：OpenResty 1.31.1.1 无 `ssl_keylog`、机器上无
`tshark`，TLS 1.3 不能用私钥解密，且用户约束不允许改生产配置。于是改用
**最终 wsnet 二进制 + 本地 Node h2 前置 + 生产域名语义**取客户端侧解密帧：

- 最终 Windows 二进制 SHA-256：`ace259df81916f2ac24a54a4e4cfd40451b5ed0f7349c1126b9ad5143aceddc9`
  （与 11-17 收据完全一致）。
- 本地 h2 前置只用 `camo-wsnet-thas-cc.pem/key`（SAN `DNS:wsnet.thas.cc`，
  由测试 CA 签发）；客户端仍通过 `transport.extra_ca_files` 校验。
- `run-h2-front-safe.py` 只在 try/finally 中临时加
  `127.0.0.1 wsnet.thas.cc`，并注册 SIGTERM/SIGINT 复原；
  hosts MD5 before/after/now 均为 `eb1f0d246b9bfc2067da9f8932cae9b5`，无残留条目。
- 代理环境变量全部清除，避免 reqwest 读代理绕过 hosts。

取证 gate 原始输出（`tmp/wreq-sni-20261121/h2-front/gate.log`）：

```text
H2_HEADERS_COUNT 18
PSEUDO_ORDER_OK true
NO_HOST_DOUBLE false
NO_CONNECTION_HEADER true
```

逐帧汇总：18/18 伪头为 `:method, :authority, :scheme, :path`；18/18 有
`:authority`；18/18 同时有普通 `host`；18/18 普通 `host` 与 `:authority` 同值
（形如 `wsnet.thas.cc:<port>`）；0/18 带 `connection`。gate 退出 1 是因
`NO_HOST_DOUBLE=false` 的如实红，不是连接、证书或 ALPN 台架失败。

结论：此前只由 h2-0.4.19 源码推断的「显式 Host 会作为普通字段与 `:authority`
并列编码」现由**真实 Rust 客户端 HEADERS 帧**实证。生产 OpenResty 对同值双头
返回 200，所以这不是功能 400，而是非浏览器伪装指纹。双头由客户端显式 Host
构造产生，不是本地前置或生产转发造成；生产前置侧无法解密不影响这条客户端侧结论。

## 3. R5 尺子：只补 V2-9 证据入口

`tmp/mitm/verdict-r5.py` 由冻结的 R4 生成，SHA-256：
`c0c90848c035b4b1ae479bb1770ea6447db6995e372ab6187b72a136d21c04a2`。

- V1-1 下限仍为 `1718`，上限 `2125` 与逐条 `all()` 断言不变；
- V3-5 仍使用 `--h2-inflight`，阈值 `>=2` 不变；
- 新增 `--h2-headers`：要求最终 exe SHA、ALPN=h2、server_name、
  伪头顺序、`:authority`-only、无普通 `host`、无 `connection` 全部满足才 PASS；
  任一帧出现普通 `host` 即 FAIL，N=0 仍由 0 样本守卫判 UNDETERMINED。
- R4→R5 逐项 diff 只有 `V2-9` 一项：`DEFERRED` → `FAIL`；
  V1-1 / V1-2 / V3-5 的 status、value、threshold 全部不变。

## 4. 最终重判

命令使用同一份 120 s 真实域名抓包 `realdomain-final/export`、
`h2-inflight-native-final.json`、双会话 V2-8 证据和新增
`h2-front/h2-headers.json`；产物：`tmp/wreq-sni-20261121/r5-final.json` / `.md`
（JSON SHA-256 `c3c19fa6117d243ff48a5f58d5508cdbc7ab5743f5dc2299e32583ddcf98068d`）。

| 项 | R5 判定 | 实测 | 阈值 |
| --- | --- | --- | --- |
| V1-1 | PASS | `1742` | 每条 `1718–2125 B` |
| V1-2 | PASS | `[18, 18, 19]` | 每条 `18–19` |
| V3-5 | PASS | `3` | `>=2` 每连接最大在途请求 |
| V2-9 | **FAIL** | `h2=18, authority=18, host=18, connection=0` | 仅 `:authority`、无普通 `host`/`connection` |

全表：**16 PASS / 1 FAIL / 3 N/A / 4 DEFERRED / 1 UNDETERMINED**；
视角 ① 正常、② 未达标、③ 证据不足，总体 **未达标**（R4 为 ② 未闭环、总体证据不足）。
未闭环项仍有 V3-1 / V3-2 / V3-4 / V3-6，V3-3 仍 UNDETERMINED。

## 5. 结论与接续点

- V1-1 与 V3-5 已按用户指定完成证据源/尺子修正并转 PASS，未改阈值换绿。
- V2-9 已完成取证闭环，但结论是**产品伪装红**：h2 HEADERS 18/18 普通 `host`
  与 `:authority` 并列。按当前约束不修产品，故保持 FAIL 与 NO-GO。
- 若后续授权修产品，正确方向是让 h2 请求不显式注入 `host`，同时保留 h1.1
  首行 `host` 画像；修后必须重跑正式 camo 门、h2 前置取证与 R5 全表，
  不得以放宽 V2-4/V2-9 阈值换绿。
- 独立复核报告仍缺失；用户已选择本次沿用主 Agent 自检，闭环契约不解除。
"""

script = ROOT / "tmp/wreq-sni-20261121/write-r5-receipt.py"
assert script.exists()

out = ROOT / "_net/wsnet-v2-9-r5-20261121.md"
with out.open("w", encoding="utf-8", newline="") as fh:
    fh.write(receipt)

plan = ROOT / "docs/DEVELOPMENT-PLAN.md"
with plan.open("r", encoding="utf-8", newline="") as fh:
    text = fh.read()
anchor = "### 2026-11-21 ClientHello SNI 取证与判定修正（单执行者）\n"
assert text.count(anchor) == 1
section = """### 2026-11-21 V2-9 h2 头形取证与 R5 重判（单执行者）

用户指定推进 V1-1 / V3-5 / V2-9。V1-1 用 36 样本真实 Chromium 分布复核，R4 下限
1790→1718（上限 2125 不变），真实域名 1742 B 判 PASS；V3-5 用隔离 h2 台架
per-conn 峰值 3 接入 R4，阈值 `>=2` 不变，判 PASS。V2-9 因生产前置无 `ssl_keylog`
无法前置侧解密，改由最终 `ace259df…ceddc9` 二进制连本地 h2 前置、生产域名语义，
抓真实 Rust 客户端 18 个解密 HEADERS 帧：伪头顺序与 Edge 一致、无 `connection`，
但 18/18 普通 `host` 与 `:authority` 并列 → **FAIL**（同值双头返 200，非功能 400，
属非浏览器指纹）。新增独立 R5 尺子（SHA `c0c90848…c04a2`）只补 V2-9 证据入口，
R4→R5 逐项差异仅 V2-9。最终 `tmp/wreq-sni-20261121/r5-final.json` =
**16 PASS / 1 FAIL / 3 N/A / 4 DEFERRED / 1 UNDETERMINED**，①正常 / ②未达标 /
③证据不足、总体未达标。未改产品、正式门、阈值/超时、生产配置；未提交部署放行。
交接见 `_net/wsnet-v2-9-r5-20261121.md`；NO-GO 不变，独立复核仍缺失。

"""
text = text.replace(anchor, section + anchor, 1)
with plan.open("w", encoding="utf-8", newline="") as fh:
    fh.write(text)

memory = ROOT / ".workbuddy-ai/memory/2026-11-21.md"
with memory.open("r", encoding="utf-8", newline="") as fh:
    text = fh.read()
append = """
## V2-9 h2 头形取证与 R5 重判（同日续）

- 生产前置侧仍无 `ssl_keylog`/tshark、TLS1.3 私钥不可解，且未改生产配置；
  但 V2-9 不再是无证据 DEFERRED。最终 exe `ace259df…ceddc9` 连本地 h2 前置、
  生产域名语义，由 `web/e2e/test-camo-h2-evidence.cjs` 抓到 18 个真实 Rust 客户端
  解密 HEADERS 帧：伪头顺序正确、无 `connection`，但普通 `host` 与 `:authority`
  **18/18 并列且同值**。这是客户端显式 Host 造成的非浏览器指纹，不是前置 400。
- 安全 runner `run-h2-front-safe.py` 的 hosts try/finally + 信号复原再次验证：
  before/after/now MD5 均为 `eb1f0d24…cae9b5`，无残留；代理变量已清除。
- R4 后新增版本化 R5（`tmp/mitm/verdict-r5.py`，SHA `c0c90848…c04a2`），只加
  `--h2-headers` 证据入口；V1-1 1718–2125 与 V3-5 `>=2` 阈值未动。
- R5 最终表 `tmp/wreq-sni-20261121/r5-final.json` = **16 PASS / 1 FAIL /
  3 N/A / 4 DEFERRED / 1 UNDETERMINED**；①正常 / ②未达标 / ③证据不足 /
  总体未达标。R4→R5 逐项差异只有 V2-9 `DEFERRED→FAIL`。
- V1-1 与 V3-5 已按用户指定闭环为 PASS；V2-9 取证闭环但产品伪装红 FAIL。
  按约束未修产品、未放宽门限、未提交/部署/放行；独立复核仍缺失，NO-GO 不变。
- 若后续授权修 V2-9：h2 请求不能显式注入普通 `host`，同时须保住 h1.1 首行
  `host`；修后必须重跑正式 camo 门 + h2 前置取证 + R5 全表。
"""
if "## V2-9 h2 头形取证与 R5 重判（同日续）" not in text:
    with memory.open("a", encoding="utf-8", newline="") as fh:
        fh.write(append)

print(out)
print(plan)
print(memory)
