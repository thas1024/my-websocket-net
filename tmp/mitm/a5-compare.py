#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""A-5 before/after 同口径对比器（独立观测收据，不并入三视角 25 项判定表）。

边界（随输出落盘，供独立只读复核核验）：

* 本脚本只读 ``tmp/portal-idle-rig/out-*`` 下的原始证据，不改写任何文件；
  不重跑抓包、不重写 summary.txt / load-proof.json / http.log。
* ``tmp/mitm/verdict.py`` 版本 ``r3-calibrated-20261107-rev2`` 及其 25 项
  判定表一字未动；本脚本不 import verdict.py、不重算三视角状态、不把任何
  结果写成三视角 PASS/FAIL、不与 idle/active/reconnect 任一剖面拼接。
* 判据出处：``tmp/mitm/uplink-source-audit.md`` §2 S6/S7，
  ``expert-review-round4.md`` §5.4 第 2 步、``expert-review-round5.md`` §6.4
  第 2 步（「改产品 + 同批升级 + 重新导出 / 部署」+「一条真实浏览器打开
  /portal/ 的 ≥120 s Idle 解密 C>S 抓包」+「/api/peers 请求数为 0」）。
* 硬门槛：after 的 ≥120 s Idle 窗口内，解密 C>S 的 ``GET /api/peers``
  计数 **== 0**。不放宽为「显著减少」「无 5 s 周期」「占比下降」；未达 0
  一律记 ``NOT_MET``，绝不写成 PASS。
* 同一把尺子：before / after 逐字共用本文件的过滤条件、窗口折算方式、
  gap 定义；台架 ``portal-idle-capture.cjs`` 两次运行的结构性参数由
  ``run-meta.json`` 逐字段比对，任何差异都会列进 ``parameter_drift``。

用法::

    python tmp/mitm/a5-compare.py <before_dir> <after_dir> <out_dir>

输出 ``comparison.json``（机器可读）与 ``comparison.md``（人类可读）。
"""
from __future__ import annotations

import json
import os
import statistics
import sys
from pathlib import Path

FILTER = 'dir=="C>S" && kind=="request" && method=="GET" && path(no-query)=="/api/peers"'
THRESHOLD_AFTER_WINDOW_PEERS = 0
MIN_IDLE_MS = 120000
VERDICT_RULER_VERSION = "r3-calibrated-20261107-rev2 (UNCHANGED; not invoked)"

# run-meta.json 中必须逐字一致的结构性字段。票据值 / 上游 IP / OUT_DIR /
# 端口占用时间戳等运行期变量刻意不列入，避免把环境差异误判成口径差异。
META_INVARIANTS = (
    "base", "portal_path", "headful", "edge", "idle_ms", "proxy_mjs",
    "pw_core", "tee_port", "mitm_port", "hub_sni", "hosts_path",
    "host_line", "proxy_keys_cleared", "credential_mode",
    "credential_rationale", "stricter_gate", "evidence_caveat", "disclaimer",
)

REQUIRED_FILES = (
    "http.log", "wire.log", "tls.jsonl", "window.json", "run-meta.json",
    "load-proof.json", "api-peers-requests.jsonl", "api-peers-all.jsonl",
    "summary.txt",
)


def jread(p: Path):
    with p.open("r", encoding="utf-8") as f:
        return json.load(f)


def read_http_log(p: Path):
    """解密 C>S 请求逐行解析；坏行不静默丢弃，记进 parse_errors。"""
    rows, errors = [], []
    with p.open("r", encoding="utf-8", errors="replace") as f:
        for i, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except Exception as e:  # noqa: BLE001 - 必须如实登记
                errors.append({"line": i, "error": str(e)})
    return rows, errors


def is_peers_request(r) -> bool:
    if r.get("dir") != "C>S" or r.get("kind") != "request":
        return False
    if r.get("method") != "GET":
        return False
    raw = str(r.get("path") or "")
    # 过滤条件与 portal-idle-capture.cjs 的 analyze() 一致：去 query 后精确匹配。
    return raw.split("?", 1)[0] == "/api/peers"


def gaps_of(ts):
    return [b - a for a, b in zip(ts, ts[1:])]


def gap_stats(gaps):
    if not gaps:
        return {"n": 0, "min": None, "max": None, "mean": None, "median": None}
    return {
        "n": len(gaps),
        "min": min(gaps),
        "max": max(gaps),
        "mean": round(statistics.mean(gaps), 1),
        "median": round(statistics.median(gaps), 1),
    }


def describe_run(d: Path):
    missing = [n for n in REQUIRED_FILES if not (d / n).is_file()]
    if missing:
        raise SystemExit(f"FATAL: {d} 缺证据文件 {missing}（不补造、不推断）")

    meta = jread(d / "run-meta.json")
    window = jread(d / "window.json")
    proof = jread(d / "load-proof.json")
    rows, parse_errors = read_http_log(d / "http.log")

    all_hits = [r for r in rows if is_peers_request(r)]
    all_ts = sorted(int(r["t_ms"]) for r in all_hits)
    w0, w1 = int(window["win_start_ms"]), int(window["win_end_ms"])
    win_ts = sorted(t for t in all_ts if w0 <= t <= w1)
    g = gaps_of(win_ts)

    four_elements = {
        "real_edge_portal_200": proof.get("portal_document_status") == 200,
        "main_js_200": proof.get("main_js_200") is True,
        "idle_window_ge_120s": int(window["idle_ms"]) >= MIN_IDLE_MS,
        "decrypted_cs_http_log": len(rows) > 0 and (d / "wire.log").stat().st_size > 0,
    }

    return {
        "dir": str(d),
        "meta": meta,
        "window": {"start_ms": w0, "end_ms": w1, "idle_ms": int(window["idle_ms"])},
        "load_proof": proof,
        "http_log_lines": len(rows),
        "http_log_parse_errors": parse_errors,
        "all_peers_count": len(all_ts),
        "window_peers_count": len(win_ts),
        "window_peers_t_ms": win_ts,
        "window_peers_offsets_ms": [t - w0 for t in win_ts],
        "window_gaps_ms": g,
        "window_gap_stats": gap_stats(g),
        "four_elements": four_elements,
        "four_elements_all_true": all(four_elements.values()),
    }


def compare(before: dict, after: dict):
    drift = []
    for k in META_INVARIANTS:
        bv, av = before["meta"].get(k), after["meta"].get(k)
        if bv != av:
            drift.append({"field": k, "before": bv, "after": av})

    # 运行期允许变化的字段，逐项列出以便复核员核对差异性质。
    runtime = {}
    for k in ("gate_key", "hub_host", "hub_port", "out_dir", "portal_url"):
        if before["meta"].get(k) != after["meta"].get(k):
            runtime[k] = {"before": before["meta"].get(k), "after": after["meta"].get(k)}

    n_after = after["window_peers_count"]
    meets = (
        before["four_elements_all_true"]
        and after["four_elements_all_true"]
        and len(drift) == 0
        and len(before["http_log_parse_errors"]) == 0
        and len(after["http_log_parse_errors"]) == 0
        and n_after == THRESHOLD_AFTER_WINDOW_PEERS
    )

    return {
        "verdict_ruler_version": VERDICT_RULER_VERSION,
        "ruler_25_items_touched": False,
        "three_view_tables_recomputed": False,
        "profiles_spliced": False,
        "thresholds_relaxed": False,
        "filter": FILTER,
        "threshold_after_window_peers": THRESHOLD_AFTER_WINDOW_PEERS,
        "parameter_drift": drift,
        "runtime_only_differences": runtime,
        "before_window_peers": before["window_peers_count"],
        "after_window_peers": n_after,
        "before_all_peers": before["all_peers_count"],
        "after_all_peers": after["all_peers_count"],
        "before_window_gap_stats": before["window_gap_stats"],
        "after_window_gap_stats": after["window_gap_stats"],
        "before_four_elements": before["four_elements"],
        "after_four_elements": after["four_elements"],
        "a5_s6s7_literal_gate": "MET" if meets else "NOT_MET",
        "note": (
            "MET/NOT_MET 只针对 A-5 的 S6/S7 字面证据门槛，"
            "不是三视角 PASS/FAIL，不改变 NO-GO、不清除任何 "
            "DEFERRED/FAIL/UNDETERMINED、不宣布任何视角正常。"
        ),
    }


def md_report(before, after, c, out: Path):
    def f(v):
        return "true" if v else "false"

    lines = [
        "# A-5 before/after 同口径对比（独立观测收据）",
        "",
        "> 本收据**不并入** `tmp/mitm/verdict.py` 的 25 项三视角判定表。",
        f"> 判定器版本 `{c['verdict_ruler_version']}`，本轮**未被调用、未被修改**。",
        "> A-5 是 `uplink-source-audit.md` §2 S6/S7 的**证据项**，不是 `V*` 指标项；",
        "> 25 项清单中不存在 `/api/peers` 指标，硬塞进去会改变三视角状态口径。",
        "> 本收据不产生三视角 PASS/FAIL、不重算三视角表、不拼接任何负载剖面。",
        "",
        "## 1. 同一把尺子",
        "",
        f"- 过滤条件（before / after 共用）：`{c['filter']}`",
        f"- 窗口：`window.json` 的 `[win_start_ms, win_end_ms]`，由 Idle 起止 wall 按 proxy 启动时刻折算",
        f"- gap：`本条 t_ms - 上一条 t_ms`（首条 null）",
        f"- 硬门槛：after 窗口内 `GET /api/peers` 计数 **== {c['threshold_after_window_peers']}**",
        f"- 不放宽：{f(not c['thresholds_relaxed'])}（未改成「显著减少 / 无 5 s 周期 / 占比下降」）",
        f"- 结构性参数漂移项数：**{len(c['parameter_drift'])}**",
    ]
    if c["parameter_drift"]:
        lines += ["", "```json", json.dumps(c["parameter_drift"], ensure_ascii=False, indent=2), "```"]
    lines += [
        "",
        "运行期允许变化的字段（票据值 / 上游 IP / OUT_DIR 等，不改变口径）：",
        "",
        "```json", json.dumps(c["runtime_only_differences"], ensure_ascii=False, indent=2), "```",
        "",
        "## 2. 台架四要素（两批次均须成立）",
        "",
        "| 要素 | before | after |",
        "|---|---|---|",
    ]
    for k in ("real_edge_portal_200", "main_js_200", "idle_window_ge_120s", "decrypted_cs_http_log"):
        lines.append(f"| `{k}` | {f(before['four_elements'][k])} | {f(after['four_elements'][k])} |")
    lines += [
        "",
        "## 3. 观测数值",
        "",
        "| 量 | before | after |",
        "|---|---:|---:|",
        f"| 窗口 `[{before['window']['start_ms']}, {before['window']['end_ms']}]` / `[{after['window']['start_ms']}, {after['window']['end_ms']}]` | — | — |",
        f"| Idle 时长 (ms) | {before['window']['idle_ms']} | {after['window']['idle_ms']} |",
        f"| http.log 行数 | {before['http_log_lines']} | {after['http_log_lines']} |",
        f"| 全时段 `GET /api/peers` C>S | {c['before_all_peers']} | {c['after_all_peers']} |",
        f"| **窗口内 `GET /api/peers` C>S** | **{c['before_window_peers']}** | **{c['after_window_peers']}** |",
        f"| 窗口内 gap n | {c['before_window_gap_stats']['n']} | {c['after_window_gap_stats']['n']} |",
        f"| gap 中位数 (ms) | {c['before_window_gap_stats']['median']} | {c['after_window_gap_stats']['median']} |",
        f"| gap min / max (ms) | {c['before_window_gap_stats']['min']} / {c['before_window_gap_stats']['max']} | {c['after_window_gap_stats']['min']} / {c['after_window_gap_stats']['max']} |",
        "",
        "窗口内逐条 `t_ms`（相对窗口起点偏移）：",
        "",
        f"- before: `{before['window_peers_offsets_ms'][:8]}` … 共 {len(before['window_peers_offsets_ms'])} 条",
        f"- after : `{after['window_peers_offsets_ms']}`",
        "",
        "## 4. S6/S7 字面门槛判定",
        "",
        f"**`{c['a5_s6s7_literal_gate']}`**",
        "",
        f"- 依据：after 窗口内计数 `{c['after_window_peers']}` vs 门槛 `{c['threshold_after_window_peers']}`；",
        "  并同时要求两批次四要素全成立、结构性参数零漂移、http.log 零解析错误。",
        f"- {c['note']}",
        "",
        "## 5. 证据力边界（不得外推）",
        "",
        "1. 两批次的凭据呈递均为**台架侧 context 级 `Authorization: Basic <ticket>`**",
        "   等价补偿真实 `/enter` 401 challenge 后的 origin 级 Basic 缓存；",
        "   差异只在呈递路径，**不得用于任何头形类 `V2-*` 判定**。",
        "2. 本台架打开 `/portal/` 后**不建立活动会话**，故 after 覆盖的是",
        "   `peersPollAllowed()` 的「无活动会话 ⇒ 静默」分支；",
        "   「有会话且 `LiabilityPhase::Idle` ⇒ 门控」分支**未被本抓包覆盖**，",
        "   须另以三端 Idle 零上行反例测试或带会话浏览器场景补证，不得声称已证。",
        "3. `http.log` 为解密 C>S 原文，含 24 h 短期票据的 `Authorization` 头；",
        "   证据仅限工作区内，不得外传、不改写、不脱敏覆盖。",
        "4. A-5 的其余缺口（wasm 腿 / node supervisor / Hub supervisor 的 Idle",
        "   零上行反例测试）不在本收据覆盖范围内，须单独如实登记。",
        "5. 总体裁定仍为 **NO-GO**：三视角全部适用项未 PASS，",
        "   `DEFERRED` / `FAIL` / `UNDETERMINED` 未清零，不宣布任何视角「正常」。",
        "",
    ]
    (out / "comparison.md").write_text("\n".join(lines), encoding="utf-8")


def main():
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    before_dir, after_dir, out_dir = map(Path, (sys.argv[1], sys.argv[2], sys.argv[3]))
    if out_dir.exists() and any(out_dir.iterdir()):
        raise SystemExit(f"FATAL: 输出目录非空，拒覆盖: {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)

    before, after = describe_run(before_dir), describe_run(after_dir)
    c = compare(before, after)

    (out_dir / "comparison.json").write_text(
        json.dumps({"boundary": {
            "ruler_25_items_touched": False,
            "three_view_tables_recomputed": False,
            "profiles_spliced": False,
            "thresholds_relaxed": False,
            "verdict_ruler_version": VERDICT_RULER_VERSION,
        }, "before": before, "after": after, "comparison": c},
            ensure_ascii=False, indent=2),
        encoding="utf-8")
    md_report(before, after, c, out_dir)

    print(f"before_window_peers={c['before_window_peers']} "
          f"after_window_peers={c['after_window_peers']} "
          f"threshold={c['threshold_after_window_peers']} "
          f"parameter_drift={len(c['parameter_drift'])} "
          f"a5_s6s7_literal_gate={c['a5_s6s7_literal_gate']}")
    print(f"outputs: {out_dir / 'comparison.json'}, {out_dir / 'comparison.md'}")
    return 0 if c["a5_s6s7_literal_gate"] == "MET" else 1


if __name__ == "__main__":
    sys.exit(main())
