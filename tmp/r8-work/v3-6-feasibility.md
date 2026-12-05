# V3-6 reconnect 取证可行性（2026-11-27，只读探查）

> 结论：**V3-6 在当前架构下靠自然取证不可行**，属架构/判据不自洽，非执行者偷懒。
> 本轮未改产品、未改判据、未制造断连。

## 1 判据要求（冻结，不放宽）
`verdict-r8.py:684-692`：V3-6 取 `wire.log` 中 `kind=open` 事件的相邻间隔，
只保留 `>=5000ms` 的 gap，需 `len(gaps)>=5` 才判（否则 DEFERRED）；再算
"相对中位数 ±20% 带外比例 >= 0.40"判无稳定周期。门脚本 assertion 13 同口径：
需 **≥5 次真实会话级重连 / ≥250s 窗口**，且**禁人为制造断连**。

## 2 现行架构事实（代码层）
- **会话 TTL = 900s 固定**：`crates/wsnet-hub/src/hub.rs:167`
  `pub const DEFAULT_SESSION_TTL_SECS: i64 = 900`；无配置入口（grep config 结构无
  `session_ttl`），构造时 `session_ttl_secs: DEFAULT_SESSION_TTL_SECS`（hub.rs:1160）。
- Hub 签发 `expires_at = now.wall_secs + session_ttl_secs`（hub.rs:2429）；
  到期发 Bye + `auth_deadline`（hub.rs:1777-1784）。会话级重连由**TTL 到期**驱动。
- 节点 supervisor 仅在 **hub unhealthy / 连接失败** 时重连，backoff 1→30s + 抖动
  （`node.rs:782/862/891`、`RECONNECT_BACKOFF_MIN/MAX_SECS`）。
- 结论：**稳定运行下会话每 900s 才自然到期一次**。

## 3 为什么 250s 窗口给不出 ≥5 次
- 5 次自然 TTL 重连需 `5×900s = 4500s ≈ 75 分钟`抓包窗口，远超计划假设的 250s。
- "48-50s 周期重连"是 **R2 整改前** C2 主样本旧行为（CAMO-REMEDIATION-PLAN §1），
  R2 已改成 900s TTL + 抖动 backoff；判据的窗口假设与现行架构**不自洽**
  （loop-round3.md:352 已记"48-50s 周期来源未定位、须长窗口取证"）。
- 现有所有抓包的 `open` 间隔仅几十毫秒（同会话并行载体连接），`>=5000ms` 的 gap 为 0。

## 4 smoke 实测（本地 camo 台架，最终二进制）
- `CAMO_SECS=20 --capture-profile=reconnect` 门 exit 0、导出 wire/http/clienthello 三件、
  门自包含（本地 hub+client，`target/debug/wsnet.exe` SHA `d82433f2…`），不碰生产/SgyyPT。
- open 事件 3 个，t_ms `[1605,1779,1835]`，间隔 `[174,56]ms` → 会话级重连 gap 数 = 0。
- 台架本身可用；缺的不是台架能力，是**自然重连样本在时间上不可达**。

## 5 两条可能路径（均需用户裁定，不自裁）
1. **维持 DEFERRED（诚实缺口）**：接受 V3-6 在当前架构 + "禁人为制造断连"下不可取证，
   如实记 NO-GO。③ 保留 V3-6 一项 DEFERRED。
2. **测试专用短 TTL Hub**：给 Hub 构造注入短 `session_ttl_secs`（如 30s）或加配置入口，
   在 ≥250s 窗口自然到期 ≥5 次。但这要改产品/测试配置，且"缩短 TTL 加速到期"是否
   属于计划禁止的"人为制造断连"存在口径争议——**须用户明确裁定是否允许**，
   且须用测试专用构建、不污染生产默认值 900s。

## 6 本轮状态
- 系统代理临时关闭用于 smoke、已恢复为 1（ProxyServer 127.0.0.1:7897 未变）。
- 未改产品/判据/原始证据/生产；未制造任何断连；hosts 干净。
- smoke 产物 `tmp/r8-work/reconnect-smoke/`（可作台架可用性证据，非 V3-6 判定证据）。
