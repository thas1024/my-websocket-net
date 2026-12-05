# A-5 before/after 同口径对比（独立观测收据）

> 本收据**不并入** `tmp/mitm/verdict.py` 的 25 项三视角判定表。
> 判定器版本 `r3-calibrated-20261107-rev2 (UNCHANGED; not invoked)`，本轮**未被调用、未被修改**。
> A-5 是 `uplink-source-audit.md` §2 S6/S7 的**证据项**，不是 `V*` 指标项；
> 25 项清单中不存在 `/api/peers` 指标，硬塞进去会改变三视角状态口径。
> 本收据不产生三视角 PASS/FAIL、不重算三视角表、不拼接任何负载剖面。

## 1. 同一把尺子

- 过滤条件（before / after 共用）：`dir=="C>S" && kind=="request" && method=="GET" && path(no-query)=="/api/peers"`
- 窗口：`window.json` 的 `[win_start_ms, win_end_ms]`，由 Idle 起止 wall 按 proxy 启动时刻折算
- gap：`本条 t_ms - 上一条 t_ms`（首条 null）
- 硬门槛：after 窗口内 `GET /api/peers` 计数 **== 0**
- 不放宽：true（未改成「显著减少 / 无 5 s 周期 / 占比下降」）
- 结构性参数漂移项数：**0**

运行期允许变化的字段（票据值 / 上游 IP / OUT_DIR 等，不改变口径）：

```json
{
  "out_dir": {
    "before": "C:\\Users\\Administrator\\Desktop\\workspace\\my-websocket-net\\tmp\\portal-idle-rig\\out-1794051821606-364",
    "after": "C:\\Users\\Administrator\\Desktop\\workspace\\my-websocket-net\\tmp\\portal-idle-rig\\out-1794053611758-17956"
  }
}
```

## 2. 台架四要素（两批次均须成立）

| 要素 | before | after |
|---|---|---|
| `real_edge_portal_200` | true | true |
| `main_js_200` | true | true |
| `idle_window_ge_120s` | true | true |
| `decrypted_cs_http_log` | true | true |

## 3. 观测数值

| 量 | before | after |
|---|---:|---:|
| 窗口 `[2058, 122064]` / `[2469, 122477]` | — | — |
| Idle 时长 (ms) | 120000 | 120000 |
| http.log 行数 | 94 | 23 |
| 全时段 `GET /api/peers` C>S | 26 | 2 |
| **窗口内 `GET /api/peers` C>S** | **25** | **1** |
| 窗口内 gap n | 24 | 0 |
| gap 中位数 (ms) | 5000.0 | None |
| gap min / max (ms) | 4685 / 5002 | None / None |

窗口内逐条 `t_ms`（相对窗口起点偏移）：

- before: `[152, 4837, 9837, 14839, 19839, 24838, 29837, 34839]` … 共 25 条
- after : `[115]`

## 4. S6/S7 字面门槛判定

**`NOT_MET`**

- 依据：after 窗口内计数 `1` vs 门槛 `0`；
  并同时要求两批次四要素全成立、结构性参数零漂移、http.log 零解析错误。
- MET/NOT_MET 只针对 A-5 的 S6/S7 字面证据门槛，不是三视角 PASS/FAIL，不改变 NO-GO、不清除任何 DEFERRED/FAIL/UNDETERMINED、不宣布任何视角正常。

## 5. 证据力边界（不得外推）

1. 两批次的凭据呈递均为**台架侧 context 级 `Authorization: Basic <ticket>`**
   等价补偿真实 `/enter` 401 challenge 后的 origin 级 Basic 缓存；
   差异只在呈递路径，**不得用于任何头形类 `V2-*` 判定**。
2. 本台架打开 `/portal/` 后**不建立活动会话**，故 after 覆盖的是
   `peersPollAllowed()` 的「无活动会话 ⇒ 静默」分支；
   「有会话且 `LiabilityPhase::Idle` ⇒ 门控」分支**未被本抓包覆盖**，
   须另以三端 Idle 零上行反例测试或带会话浏览器场景补证，不得声称已证。
3. `http.log` 为解密 C>S 原文，含 24 h 短期票据的 `Authorization` 头；
   证据仅限工作区内，不得外传、不改写、不脱敏覆盖。
4. A-5 的其余缺口（wasm 腿 / node supervisor / Hub supervisor 的 Idle
   零上行反例测试）不在本收据覆盖范围内，须单独如实登记。
5. 总体裁定仍为 **NO-GO**：三视角全部适用项未 PASS，
   `DEFERRED` / `FAIL` / `UNDETERMINED` 未清零，不宣布任何视角「正常」。
