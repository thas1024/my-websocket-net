#!/usr/bin/env python3
"""R8 跨剖面汇总器（用户裁定：按指标合并汇总，2026-11-27）。

纪律（不可违背）：
  * 每个指标只从其"匹配剖面 + subject 角色"的证据取唯一来源；
    同一指标多来源时不取最优、不拼接不同窗口的 PASS。
  * baseline 角色的证据只作证，绝不升级为 subject 的 PASS。
  * V3-1 由用户裁定维持 DEFERRED、不放宽（P0′ 基线证伪 >=4 bit 支撑）。
  * 没有匹配剖面 subject 证据的指标记 DEFERRED / UNDETERMINED，不冒充 PASS。
  * 来源若非最终二进制，逐项标注二进制身份与等价性论证，不能悄悄当最终证据。

输入均为已落盘的只读证据；本脚本不重抓、不改尺子、不覆盖原始证据。
"""
import argparse, collections, hashlib, json, os

FINAL_EXE_SHA = "d82433f29ba9edfc56019f81ea041ef163c807fa59cef6b69f1eda5cb98c51ef"
PROFILE_BOUND = {
    "V3-1": "active", "V3-2": "active", "V3-3": "active", "V3-4": "active",
    "V1-5": "idle", "V1-5b": "idle", "V3-6": "reconnect",
}

def sha256(p):
    with open(p, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()

def load_json(p):
    with open(p, encoding="utf-8") as fh:
        return json.load(fh)

def make(cid, view, name, value, threshold, status, n, source, note=""):
    return {"id": cid, "view": view, "name": name, "value": value,
            "threshold": threshold, "status": status, "n": n,
            "source": source, "note": note}

def view_status(items, view):
    xs = [x for x in items if x["view"] == view and x["status"] != "N/A"]
    if any(x["status"] == "FAIL" for x in xs):
        return "未达标"
    if any(x["status"] == "UNDETERMINED" for x in xs):
        return "证据不足"
    if any(x["status"] == "DEFERRED" for x in xs):
        return "未闭环"
    nas = [x for x in items if x["view"] == view and x["status"] == "N/A"]
    for x in nas:
        if not all(k in (x["note"] or "") for k in ("实测差异", "已裁决", "风险台账")):
            return "未闭环"
    return "正常"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--idle-r8", required=True, help="R8 idle subject verdict JSON（底座）")
    ap.add_argument("--active-metrics", required=True, help="11-11 active r3_metrics JSON（V3-2/V3-3/V3-4）")
    ap.add_argument("--active-buffer-metrics", required=True, help="11-11 active-buffer r3_metrics JSON（V3-4 大响应）")
    ap.add_argument("--p0prime-evidence", required=True, help="P0′ 熵作证 MD")
    ap.add_argument("--p0prime-verdict", default=None, help="p0prime baseline verdict（V3-4 作证，可选）")
    ap.add_argument("--reconnect-r8", default=None, help="R8 reconnect subject verdict JSON（V3-6 权威判定，4700s 自然重连窗口）")
    ap.add_argument("--json", required=True)
    ap.add_argument("--md", required=True)
    a = ap.parse_args()

    idle = load_json(a.idle_r8)
    act = load_json(a.active_metrics)
    buf = load_json(a.active_buffer_metrics)
    idle_items = {x["id"]: x for x in idle["items"]}
    act_metrics = {m["id"]: m for m in act["metrics"]}
    buf_metrics = {m["id"]: m for m in buf["metrics"]}

    old_bin_note = (
        "来源=11-11 curl SOCKS5 外部负载台架（HTTPing/SOCKS5 出口），非最终二进制 "
        + FINAL_EXE_SHA[:12] + "…；等价性论证：该项为流级长度分布指标，裁决 B 仅改 "
        "ClientHello cipher 表（①层），不改变 TLS 记录长度或 POST body 尺寸分布。"
        "严格循环协议仍要求用最终二进制重抓该剖面，记为证据身份缺口，不冒充最终证据。"
    )
    p0prime = open(a.p0prime_evidence, encoding="utf-8").read()
    p0prime_bits = "1.46–1.48"  # 见作证 MD；两批 300s 活跃浏览重算值

    out = []
    # ---- ①②：直接取 R8 idle subject（profile-free 项 + idle-only 项在 idle 剖面有效）
    for x in idle["items"]:
        if x["view"] in ("①", "②"):
            out.append(make(x["id"], x["view"], x["name"], x["value"],
                            x["threshold"], x["status"], x["n"],
                            "idle-r8-subject", x.get("note", "")))

    # ---- ③：逐指标按匹配剖面 subject 来源合并
    # V3-1：用户裁定维持 DEFERRED（不放宽）
    v31_src = idle_items["V3-1"]
    out.append(make("V3-1", "③", v31_src["name"], v31_src["value"],
                    v31_src["threshold"], "DEFERRED", v31_src["n"],
                    "idle-r8-subject + P0′基线作证",
                    "用户裁定：维持 DEFERRED、不放宽。P0′ 真实浏览器持续活跃浏览 "
                    "300s 基线 C>S 熵仅 " + p0prime_bits +
                    " bit（43/56 同一 949B GET），远低于 §2 >=4 bit；补基线证伪"
                    "「活跃浏览支撑 4 bit」假设，降阈值属放宽（禁）。" + old_bin_note))

    # V3-2 / V3-3：取 active（11-11）r3_metrics
    for cid in ("V3-2", "V3-3"):
        m = act_metrics[cid]
        out.append(make(cid, "③", {"V3-2": "上行前 3 长度值占比", "V3-3": "POST 请求体去重尺寸数"}[cid],
                        m["value"], m["threshold"], m["status"], m["N"],
                        "active-20261111-r3metrics(subject负载)",
                        (m.get("unit", "") + "；" + old_bin_note)))

    # V3-4：取 active-buffer r3_metrics（大响应达标）；p0prime baseline 仅作证
    m4 = buf_metrics["V3-4"]
    out.append(make("V3-4", "③", "下行大响应证据", m4["value"], m4["threshold"],
                    m4["status"], m4["N"], "active-buffer-20261111-r3metrics(subject负载)",
                    m4.get("unit", "") + "；" + old_bin_note +
                    " p0prime baseline 大响应（3903条/64MB/峰值16401）仅作证，不升级为 subject PASS。"))

    # V3-5：取 idle R8 的 h2-inflight（profile-free，证据源修正）
    v35 = idle_items["V3-5"]
    out.append(make("V3-5", "③", v35["name"], v35["value"], v35["threshold"],
                    v35["status"], v35["n"], "idle-r8-h2-inflight(最终二进制)",
                    v35.get("note", "")))

    # V3-6：取 reconnect 剖面 subject verdict（4700s 自然重连窗口，最终二进制）
    if a.reconnect_r8:
        recon = load_json(a.reconnect_r8)
        recon_items = {x["id"]: x for x in recon["items"]}
        v36 = recon_items["V3-6"]
        recon_meta = recon.get("metadata", {})
        out.append(make("V3-6", "③", v36["name"], v36["value"],
                        v36["threshold"], v36["status"], v36["n"],
                        "reconnect-4700-r8-subject(最终二进制)",
                        "4700s 自然重连长窗口（无制造断连），最终二进制 "
                        + FINAL_EXE_SHA[:12] + "…；" + str(v36.get("note", ""))
                        + "。capture_profile=" + str(recon_meta.get("capture_profile"))
                        + "。" + ("**FAIL：5 次重连间隔恒定 901~902s（抖动<0.2%），"
                                  "存在稳定周期，V3-6 判据 tight=1.0>=0.60 → 真实未达标**。"
                                  if v36["status"] == "FAIL" else "")))
    else:
        out.append(make("V3-6", "③", idle_items["V3-6"]["name"], 0.0,
                        idle_items["V3-6"]["threshold"], "DEFERRED", 0,
                        "无匹配证据",
                        "未提供 reconnect 剖面 subject verdict，如实记 DEFERRED，不冒充 PASS。"))

    views = {v: view_status(out, v) for v in ("①", "②", "③")}
    if any(s == "未达标" for s in views.values()):
        overall = "未达标"
    elif any(s == "证据不足" for s in views.values()):
        overall = "证据不足"
    elif any(s == "未闭环" for s in views.values()):
        overall = "未闭环"
    else:
        overall = "正常"
    counts = dict(collections.Counter(x["status"] for x in out))

    inputs = {
        "idle-r8": sha256(a.idle_r8),
        "active-metrics": sha256(a.active_metrics),
        "active-buffer-metrics": sha256(a.active_buffer_metrics),
        "p0prime-evidence": sha256(a.p0prime_evidence),
    }
    if a.p0prime_verdict:
        inputs["p0prime-verdict"] = sha256(a.p0prime_verdict)
    if a.reconnect_r8:
        inputs["reconnect-r8"] = sha256(a.reconnect_r8)
    meta = {
        "aggregate": "aggregate-r8",
        "script_sha256": sha256(os.path.abspath(__file__)),
        "final_exe_sha256": FINAL_EXE_SHA,
        "rule": "per-metric, matching-profile, subject-only; no cross-window PASS stitch; V3-1 DEFERRED by user ruling",
        "inputs_sha256": inputs,
        "source_binary_gaps": ["V3-2", "V3-3", "V3-4 来自 11-11 旧二进制外部负载台架；"
                               "流级指标与 cipher 改动无关，但严格循环协议需最终二进制重抓"],
    }
    payload = {"sample": "r8-cross-profile-aggregate", "role": "subject",
               "verdict_version": "r3-calibrated-20261107-rev2",
               "ruler": "r8-20261127-aggregate", "overall": overall,
               "views": views, "counts": counts, "metadata": meta, "items": out}
    with open(a.json, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)

    lines = ["# R8 按指标跨剖面合并汇总判定（2026-11-27）", "",
             "**总体判定：" + overall + "**", "",
             "| 视角 | 结论 |", "|---|---|"]
    for v in ("①", "②", "③"):
        lines.append("| " + v + " | " + views[v] + " |")
    lines += ["", "| 视角 | ID | 指标 | 实测 | 阈值 | 判定 | N | 来源 |",
              "|---|---|---|---|---|---|---|---|"]
    for x in out:
        lines.append("| {} | {} | {} | `{}` | {} | **{}** | {} | {} |".format(
            x["view"], x["id"], x["name"], x["value"], x["threshold"],
            x["status"], x["n"], x["source"]))
    lines += ["", "## ③ 来源与缺口说明", ""]
    for x in out:
        if x["view"] == "③":
            lines.append("- **" + x["id"] + "**：" + x["note"])
    lines += ["", "## 产物元数据（逐字复算用）", "",
              "- 汇总器 sha256：`" + meta["script_sha256"] + "`",
              "- 目标最终二进制 sha256：`" + FINAL_EXE_SHA + "`",
              "- 规则：`" + meta["rule"] + "`", "",
              "纪律：每个指标只取匹配剖面 + subject 证据；同指标不拼接、不取最优；"
              "baseline 只作证；V3-1 用户裁定维持 DEFERRED 不放宽；"
              "DEFERRED 清零前不宣布任何视角「正常」，NO-GO 不放行。", ""]
    with open(a.md, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))

    print(json.dumps({"overall": overall, "views": views, "counts": counts}, ensure_ascii=False))

if __name__ == "__main__":
    main()
