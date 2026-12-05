# §5 固定收尾：两个部署窗口 rev2 同口径重判对比

> 两窗口均由同一把尺子 `r3-calibrated-20261107-rev2` 重判；原始 rev1 判定表未覆盖、未改写。
> 本对比只说明「同批升级是否引入三视角状态回归」，**不解除 NO-GO**。

| 项 | before (git archive 7b6f2e9, stamp 20261107-152215) | after (git archive f9e318a, stamp 20261107-201229) |
|---|---|---|
| overall | 未达标 | 未达标 |
| views | {'①': '未达标', '②': '未闭环', '③': '未达标'} | {'①': '未达标', '②': '未闭环', '③': '未达标'} |
| counts | {'PASS': 10, 'N/A': 3, 'DEFERRED': 6, 'FAIL': 5, 'UNDETERMINED': 1} | {'PASS': 10, 'N/A': 3, 'DEFERRED': 6, 'FAIL': 5, 'UNDETERMINED': 1} |
| 项数 | 25 | 25 |
| **状态逐项差异** | **0** | — |
| **阈值差异** | **0** | — |
| 观测值差异（自然波动） | 8 | — |

## 逐项（25 项，状态 / 值 / 阈值 / N 全列）

| ID | 指标 | before 状态 | after 状态 | before 值 | after 值 | 阈值 | N(b/a) |
|---|---|---|---|---|---|---|---|
| V1-1 | ClientHello 尺寸中位数 (B) | FAIL | FAIL | `231` | `231` | 每条 1790–2125 B（§3.2 基线区间） | 3/3 |
| V1-2 | ClientHello 扩展数 | FAIL | FAIL | `[10, 10, 10]` | `[10, 10, 10]` | 每条 18–19（§3.2 基线） | 3/3 |
| V1-3 | 含 GREASE 的 ClientHello 数 | FAIL | FAIL | `0/3` | `0/3` | 全部含 | 3/3 |
| V1-4 | 含 PQ (0x11ec) 的 ClientHello 数 | FAIL | FAIL | `0/3` | `0/3` | 全部含 | 3/3 |
| V1-5 | 每连接最长静默中位数 (ms) | PASS | PASS | `30731` | `31002` | >= 10000（§2；基线 59317 / 60002 ms (N=3, §3.2)） | 3/3 |
| V1-5b | 静默量级贴近真实基线 | PASS | PASS | `0.518× (med=30731 ms / baseline 59317 ms)` | `0.523× (med=31002 ms / baseline 59317 ms)` | >= 0.5（expert-review-round1 §2.4） | 3/3 |
| V1-6 | ClientHello ALPN 广告 | PASS | PASS | `3/3 为 [h2, http/1.1]` | `3/3 为 [h2, http/1.1]` | 全部 == [h2, http/1.1]（生产前置 ALPN h2） | 3/3 |
| V2-1 | 越界头名数 | PASS | PASS | `0` | `0` | == 0 | 21/20 |
| V2-2 | 头名/头值产品名痕迹 | PASS | PASS | `0` | `0` | == 0（域名类头除外） | 21/20 |
| V2-3 | 旧 gate 头 / Bearer 形态 | PASS | PASS | `old=0, bearer=17, unique=1` | `old=0, bearer=16, unique=1` | old==0 且全部 Bearer 三段 | 21/20 |
| V2-4 | 首行头为 host 的比例 | PASS | PASS | `1.0` | `1.0` | >= 0.95（§3.2 基线 7/7） | 21/20 |
| V2-5a | UA-CH 三头最低齐备率 | PASS | PASS | `1.0` | `1.0` | >= 0.95 | 21/20 |
| V2-5b | UA-CH 版本/品牌逐请求自洽 | PASS | PASS | `不一致 0/21` | `不一致 0/20` | 0 条不一致（版本取 UA Chrome 主版本，品牌按 Edg/ 判定） | 21/20 |
| V2-5c | accept-encoding 协商 | N/A | N/A | `N/A` | `N/A` | — | 21/20 |
| V2-5d | Connection 头（h2 协议差异） | N/A | N/A | `N/A` | `N/A` | — | 21/20 |
| V2-6 | Cookie 形态（sid + session 证明） | PASS | PASS | `sid=20/20, session=16/16, bootstrap_exempt=1` | `sid=19/19, session=15/15, bootstrap_exempt=1` | 壳带 sid、载体带 session（豁免 Auth bootstrap） | 20/19 |
| V2-7 | 域名产品名（R5 部署侧） | N/A | N/A | `N/A` | `N/A` | — | 21/20 |
| V2-8 | Bearer 令牌跨会话差异 | DEFERRED | DEFERRED | `own_unique=1` | `own_unique=1` | 需第二会话样本 + gate key 共享声明 | 21/20 |
| V2-9 | 生产 h2 头形证据 | DEFERRED | DEFERRED | `本地 h1.1 台架不可判定` | `本地 h1.1 台架不可判定` | 需生产 h2 链路解密抓包 | 21/20 |
| V3-1 | 上行记录长度熵 (bit) | DEFERRED | DEFERRED | `4.294` | `4.22` | §2 标记「阈值待重定、先补证据」 | 25/24 |
| V3-2 | 上行前 3 长度值占比 | DEFERRED | DEFERRED | `0.28` | `0.292` | <= 0.60（§3.2 基线锚） | 25/24 |
| V3-3 | POST 请求体去重尺寸数 | UNDETERMINED | UNDETERMINED | `14` | `13` | >= 20（§2「显著下降」） | 16/15 |
| V3-4 | 下行大响应证据 | DEFERRED | DEFERRED | `0` | `0` | >= 6 条 >5 KB 且合计 >= 102400 B 且峰值 >= 8000 B | 50/49 |
| V3-5 | 每连接最大在途请求 | FAIL | FAIL | `1` | `1` | >= 2（无逐条锁步） | 3/3 |
| V3-6 | 重连间隔抖动（窄带外比例） | DEFERRED | DEFERRED | `0.0` | `0.0` | 需 ≥5 次会话级重连 / 抓包窗口 ≥250 s | 0/0 |

## 观测值差异明细（非阈值变化）

| ID | before | after |
|---|---|---|
| V1-5 | `30731` | `31002` |
| V1-5b | `0.518× (med=30731 ms / baseline 59317 ms)` | `0.523× (med=31002 ms / baseline 59317 ms)` |
| V2-3 | `old=0, bearer=17, unique=1` | `old=0, bearer=16, unique=1` |
| V2-5b | `不一致 0/21` | `不一致 0/20` |
| V2-6 | `sid=20/20, session=16/16, bootstrap_exempt=1` | `sid=19/19, session=15/15, bootstrap_exempt=1` |
| V3-1 | `4.294` | `4.22` |
| V3-2 | `0.28` | `0.292` |
| V3-3 | `14` | `13` |

## 结论

- 25 项逐项状态差异 **0**，阈值差异 **0**；两窗口三视角与 overall 全部一致。
- 观测值差异 8 项属两个独立 120 s 窗口的自然波动；阈值 / 断言 / 超时一字未动，未拼接剖面。
- **camo 门台架只 spawn 原生 `wsnet.exe`、不加载 portal UI**，故本表结构性不包含 `/api/peers`；A-5 浏览器腿证据另见 `tmp/mitm/out-loop-r3/a5-after/comparison.md`。
- 三视角 ①未达标 / ②未闭环 / ③未达标，`DEFERRED` / `FAIL` / `UNDETERMINED` 未清零，**不宣布任何视角正常，NO-GO 维持**。

> 生成器：`tmp/mitm/deployed-compare.py`（独立脚本，避免 shell 内联转义污染）。 同目录 `comparison.shell-quoting-corrupted.md` 是首次内联生成时被 shell 反引号命令替换污染的坏产物，按「坏尺子留档、不覆盖」保留。
