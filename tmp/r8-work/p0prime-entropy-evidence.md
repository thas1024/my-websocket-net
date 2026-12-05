# P0′ 持续活跃浏览基线 · C>S 记录熵离线重算（2026-11-27）

> 性质：**只读离线重算**，不重抓、不改任何阈值、不改 V3-1 状态。用途=为用户裁定
> 「V3-1 维持 DEFERRED、不放宽」提供 P0′ 作证。判定仍以原始证据与权威账为准。

## 1 数据来源（均已存在、passed、未覆盖）

| 批次 | 产物 | 场景 | 结果 |
|---|---|---|---|
| `tmp/mitm/p0prime-20261108/` | `raw/wire.log` 776538 B | 真实 Edge headless，300 s 持续 reload + 3 次真实下载（0/100/200 s），无伪造 POST、不改配置 | `result.json passed=true elapsed=302174ms` |
| `tmp/mitm/p0prime-20261111/` | `raw/wire.log` 773405 B | 同上，spki-pinned CA、独立tee/mitm端口 | `result.json passed=true elapsed=302318ms` |

采集脚本：`tmp/mitm/p0prime-capture-20261108.cjs` / `p0prime-capture-20261111.cjs`。
metadata 自述 scope = "capture usability only; not a product verdict or entropy threshold decision"。

## 2 离线重算口径

`verdict-r7.py::entropy()` 同口径：`-Σ (k/n)·log2(k/n)`，输入 = `wire.log` 中
`kind=tls_record && dir=C>S && record_bytes>0` 的 `record_bytes` 序列（TLS 记录载荷长度，
不含 5 B 头）。仅重算，不写回任何 verdict。

## 3 关键结果

| 批次 | C>S N | distinct | 熵 (bit) | 最高频长度 |
|---|---|---|---|---|
| p0prime-20261108 | 56 | 10 | **1.484** | 949 B ×43 |
| p0prime-20261111 | 57 | 10 | **1.465** | 949 B ×44 |

对照：
- §2 门 5 阈值 **≥4 bit**（标注"待重定、先补证据"）——两份活跃浏览基线均**远低于**门槛。
- §3.2 P0-2「导航+下载+空闲+reload」基线：N=10/2.65 bit（原 analysis）、离线含握手 N=16/3.156 bit。
- wsnet 最终二进制 idle 抓包：C>S N=29/**4.530 bit**（padding 随机化 + 握手多样，idle 剖面下 V3-1 被门控不计）。

## 4 结论（如实记账，不改判据）

1. **真实浏览器越持续活跃，C>S 记录长度熵越低**：43/56 请求都是同一个 949 B 的
   ScriptResource 类 GET，高度集中。P0′ 活跃浏览基线 1.46–1.48 bit，比 P0-2 静默基线
   更低，方向相反——"补活跃浏览基线就能支撑 ≥4 bit"的假设被证据证伪。
2. **≥4 bit 无同量级基线支撑**：降阈值到 ≈1.5 属放宽（铁律禁止）；保持 4 则真实浏览器
   自己都达不到。故 V3-1 无法靠补基线判 PASS。
3. **按用户裁定维持 V3-1 = DEFERRED、不放宽**。③ 因该 DEFERRED 保持「未闭环」；
   overall「未闭环」，NO-GO 不放行。这是诚实结论，不预设任何视角"正常"。
4. 本轮未改任何尺子阈值/断言/超时，未重抓、未覆盖原始证据，未动产品/配置/生产。
