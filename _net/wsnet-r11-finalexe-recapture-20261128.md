# R11 收据：①②/V3-5 最终二进制重抓，消除 round10 唯一实质存疑（2026-11-28）

## 裁定与范围
- 用户裁定「接受 V3-1 长期 DEFERRED」+「重抓消除存疑」。
- 目标：round10 复核唯一实质存疑——①/②/V3-5 证据来自旧 exe `d82433f2…` 的等价性论证，
  而非最终二进制 `405a6114…` 的直接证据——用最终 exe 重抓关闭。
- 纪律：原始证据不覆盖、另落盘 `tmp/r11-work/`；尺子阈值/断言/面门/超时不动（仅按 R7 先例
  更新 V2-9 期望 exe SHA）；hosts/代理逐字节复原；不碰 SgyyPT；不提交/不部署。

## 最终二进制
`target/debug/wsnet.exe` SHA256 = `405a61145200b098bad859d9abb08d2ac35bc1682c40d0bfe9b75a7237a58092`
（hub.rs:2442 TTL ±50% 抖动修复后的同源重建）。

## 尺子派生（r8 → r9）
- `tmp/mitm/verdict-r9.py`，SHA `ad8e32778be6493ced69bb52c8c6a95a94b83ca0675612390aa408f7a79df4f2`。
- 相对 `verdict-r8.py`（SHA `d57c29f6…a014`，未动）仅 3 处：H2_EXE_SHA256 `d82433f2→405a6114`、
  ruler 标签、R9 注释块。CH_SIZE 下限 1718/上限 2125、扩展 18–19、V2-9 伪头判据、
  V3-5 ≥2、V3-6 ≥0.40/tight<0.60、view_status 全逐字未改。

## 三类直接证据
- **①**：`tmp/r11-work/realdomain-final/export`（真实域名 SNI，V1-1..4/6）+
  `tmp/r11-work/sni-main/export`（localhost，V1-5/5b）。r9 判 V1-1..V1-6 全 PASS，
  CH `[1814,1718,2085]`（1718 恰为下界，证明未放宽）、ext `[18,18,19]`、静默 32008ms。
  realdomain 门断言 11「host 首行 0/19」FAIL 与旧批逐字一致，属长期待裁决项非新增回归。
- **②**：`tmp/r11-work/h2-front/h2-headers.json`，exe_sha=405a6114、count=18、伪头顺序
  `[method,authority,scheme,path]`、仅 :authority 无普通 host/connection → V2-9 PASS。
- **③ V3-5**：`tmp/r11-work/h2-inflight/h2-inflight.json`，exe_sha=405a6114、
  per_connection_peak `{c1:2}`、max=2≥2 → V3-5 PASS。用产品 exe 连 h2 前置的观测门副本
  `tmp/r11-work/test-camo-h2-inflight.cjs`（相对官方门仅加时间戳字段、逐流吞错、独立 JSON
  输出；门自身 exit 判据逐字未改）。

## R11 汇总
- `tmp/r8-work/aggregate-r11.py`（仅 ①/②/V3-5 源换 idle-final-r9、输入参数改名、
  标签/元数据；view_status/阈值/V3-1 DEFERRED 逻辑不动）。
- `tmp/r8-work/r11-aggregate.{json,md}`：**①正常 / ②正常 / ③未闭环，overall 未闭环，
  21 PASS / 3 N/A / 1 DEFERRED，0 FAIL / 0 UNDETERMINED，唯一 DEFERRED=V3-1（用户裁定），
  source_binary_gaps=[]，25 项全部最终二进制直接证据**。

## 独立复核
- `tmp/mitm/expert-review-round11-r11.md`：未参与前轮的复核员确认无阈值放宽、断言放宽、
  跨剖面拼接、证据伪造；round10 存疑已实质闭合；NO-GO 正确仍有效。形式性存疑三项
  （① 无 exe 侧车、h2-inflight gate.log 空、单连接标签人工核验）均不改变结论。

## 状态
- round10 唯一实质存疑（旧 exe 等价性论证）已关闭，所有指标在最终二进制上有直接证据。
- V3-1 按用户裁定维持 DEFERRED，③与总体未闭环。**NO-GO 不放行、未提交/未部署**。
- 剩余待裁决：V3-1 是否永久接受；真实域名 h1.1 回退 host 首行 0/20 是否立项。
- hosts 逐字节复原（三 runner before=after md5 `eb1f0d24…`），系统代理已恢复 1。
