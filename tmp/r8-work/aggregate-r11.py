#!/usr/bin/env python3
"""R11 跨剖面汇总器（在 aggregate-r10.py 基础上仅更新：①②/V3-5 证据源）。

R11（2026-11-28）相对 R10 仅一处实质变化：
  * ①/②/V3-5 从 idle-r8（旧二进制 d82433f2… 的等价性论证）替换为 idle-final-r9
    ——用最终二进制 405a6114… 按 r9 尺子（仅更新 V2-9 期望 exe SHA，阈值不动）
    重抓的直接证据：V1-1..V1-4/V1-6 来自新 realdomain 真实域名 CH 抓包，
    V1-5/5b 来自新 sni-main，V2-9 来自新 h2-front（18 条 HEADERS），
    V3-5 来自新产品 exe h2-inflight 观测门（peak=2>=2）。消除最后一项
    "旧二进制身份缺口"；source_binary_gaps 保持 []。
所有其它指标、阈值、门控、判据、规则逐字不变；V3-1 仍按用户裁定维持 DEFERRED。

纪律（不可违背）：
  * 每个指标只从其"匹配剖面 + subject 角色"的证据取唯一来源；
    同一指标多来源时不取最优、不拼接不同窗口的 PASS。
  * baseline 角色的证据只作证，绝不升级为 subject 的 PASS。
  * V3-1 由用户裁定维持 DEFERRED、不放宽（P0′ 基线证伪 >=4 bit 支撑）。
  * 没有匹配剖面 subject 证据的指标记 DEFERRED / UNDETERMINED，不冒充 PASS。
  * 来源若非最终二进制，逐项标注二进制身份与等价性论证，不能悄悄当最终证据。

R9（2026-11-28）相对 R8 仅两处变化：
  * FINAL_EXE_SHA 更新为 V3-6 抖动修复后的同源重建二进制 405a6114…（hub.rs TTL
    gen_range(nominal/2..=nominal*3/2)）；该改动只在 hub 侧 AuthOk 签发 TTL，
    不影响 ①② 与 V3-5 的客户端侧证据，也不改任何阈值/判据。
  * V3-6 来源从 4700s FAIL 窗口替换为 10800s 纯自然抖动窗口（最终二进制、
    无制造断连）的 PASS 证据；FAIL 专属注记改为如实记录 PASS 值。
所有阈值、门控、判据、规则逐字不变；V3-1 仍按用户裁定维持 DEFERRED。

输入均为已落盘的只读证据；本脚本不重抓、不改尺子、不覆盖原始证据。
"""
import argparse, collections, hashlib, json, os

FINAL_EXE_SHA = "405a61145200b098bad859d9abb08d2ac35bc1682c40d0bfe9b75a7237a58092"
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
    ap.add_argument("--idle-final", required=True, help="idle-final-r9 subject verdict JSON（最终二进制 ①②/V3-5 直接证据底座）")
    ap.add_argument("--active-final", required=True, help="active-final 单窗口 v3-camo-metrics.py JSON（最终二进制 V3-2/3/4）")
    ap.add_argument("--p0prime-evidence", required=True, help="P0′ 熵作证 MD")
    ap.add_argument("--p0prime-verdict", default=None, help="p0prime baseline verdict（V3-4 作证，可选）")
    ap.add_argument("--reconnect-r8", default=None, help="R8 reconnect subject verdict JSON（V3-6 权威判定，10800s 抖动窗口）")
    ap.add_argument("--json", required=True)
    ap.add_argument("--md", required=True)
    a = ap.parse_args()

    idle = load_json(a.idle_final)
    act = load_json(a.active_final)
    idle_items = {x["id"]: x for x in idle["items"]}
    act_metrics = {m["id"]: m for m in act["items"]}

    old_bin_note = (
        "来源=11-11 curl SOCKS5 外部负载台架（HTTPing/SOCKS5 出口），非最终二进制 "
        + FINAL_EXE_SHA[:12] + "…；等价性论证：该项为流级长度分布指标，裁决 B 仅改 "
        "ClientHello cipher 表（①层），不改变 TLS 记录长度或 POST body 尺寸分布。"
        "严格循环协议仍要求用最终二进制重抓该剖面，记为证据身份缺口，不冒充最终证据。"
    )
    p0prime = open(a.p0prime_evidence, encoding="utf-8").read()
    p0prime_bits = "1.46–1.48"  # 见作证 MD；两批 300s 活跃浏览重算值

    out = []
    # ---- ①②：直接取 idle-final-r9（最终二进制重抓的直接证据，非等价性论证）
    for x in idle["items"]:
        if x["view"] in ("①", "②"):
            out.append(make(x["id"], x["view"], x["name"], x["value"],
                            x["threshold"], x["status"], x["n"],
                            "idle-final-r9-subject(最终二进制)", x.get("note", "")))

    # ---- ③：逐指标按匹配剖面 subject 来源合并
    # V3-1：用户裁定维持 DEFERRED（不放宽）
    v31_src = idle_items["V3-1"]
    out.append(make("V3-1", "③", v31_src["name"], v31_src["value"],
                    v31_src["threshold"], "DEFERRED", v31_src["n"],
                    "idle-final-r9-subject(最终二进制) + P0′基线作证",
                    "用户裁定：维持 DEFERRED、不放宽。P0′ 真实浏览器持续活跃浏览 "
                    "300s 基线 C>S 熵仅 " + p0prime_bits +
                    " bit（43/56 同一 949B GET），远低于 §2 >=4 bit；补基线证伪"
                    "「活跃浏览支撑 4 bit」假设，降阈值属放宽（禁）。"))

    # V3-2 / V3-3 / V3-4：取 active-final 单窗口（最终二进制，同窗口）
    final_note = (
        "来源=active-final 单窗口（120s，capture_profile=active，最终二进制 "
        + FINAL_EXE_SHA[:12] + "…）；负载=客户端 carrier POST + SOCKS->hub-loopback "
        "/download/wsnet 大下载；同一窗口同时铺够 V3-2/3/4，无旧二进制身份缺口。"
        "阈值未改。p0prime baseline 大响应仅作证，不升级为 subject PASS。"
    )
    for cid in ("V3-2", "V3-3"):
        m = act_metrics[cid]
        out.append(make(cid, "③", {"V3-2": "上行前 3 长度值占比", "V3-3": "POST 请求体去重尺寸数"}[cid],
                        m["value"], m["threshold"], m["status"], m["N"],
                        "active-final-single-window(最终二进制)", final_note))

    m4 = act_metrics["V3-4"]
    out.append(make("V3-4", "③", "下行大响应证据", m4["value"], m4["threshold"],
                    m4["status"], m4["N"], "active-final-single-window(最终二进制)",
                    final_note))

    # V3-5：取 idle-final-r9 的产品 exe h2-inflight 观测门（profile-free，直接证据）
    v35 = idle_items["V3-5"]
    out.append(make("V3-5", "③", v35["name"], v35["value"], v35["threshold"],
                    v35["status"], v35["n"], "idle-final-r9-h2-inflight(最终二进制)",
                    v35.get("note", "")))

    # V3-6：取 reconnect 剖面 subject verdict（10800s 自然抖动窗口，最终二进制）
    if a.reconnect_r8:
        recon = load_json(a.reconnect_r8)
        recon_items = {x["id"]: x for x in recon["items"]}
        v36 = recon_items["V3-6"]
        recon_meta = recon.get("metadata", {})
        out.append(make("V3-6", "③", v36["name"], v36["value"],
                        v36["threshold"], v36["status"], v36["n"],
                        "reconnect-10800-jitter-r8-subject(最终二进制)",
                        "10800s 纯自然重连长窗口（无制造断连），TTL ±50% 抖动修复后"
                        "同源重建最终二进制 " + FINAL_EXE_SHA[:12] + "…；"
                        + str(v36.get("note", ""))
                        + "。capture_profile=" + str(recon_meta.get("capture_profile"))
                        + "。" + ("**FAIL：重连间隔存在稳定周期，tight>=0.60 → 真实未达标**。"
                                  if v36["status"] == "FAIL" else
                                  ("**PASS：N=" + str(v36["n"]) + " 次自然重连，间隔抖动 "
                                   "shown=" + str(v36["value"]) + ">=0.40、tight<0.60，"
                                   "无稳定周期；修复只注入 TTL 抖动，判据未放宽**。"
                                   if v36["status"] == "PASS" else ""))))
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
        "idle-final-r9": sha256(a.idle_final),
        "active-final": sha256(a.active_final),
        "p0prime-evidence": sha256(a.p0prime_evidence),
    }
    if a.p0prime_verdict:
        inputs["p0prime-verdict"] = sha256(a.p0prime_verdict)
    if a.reconnect_r8:
        inputs["reconnect-r8"] = sha256(a.reconnect_r8)
    meta = {
        "aggregate": "aggregate-r11",
        "script_sha256": sha256(os.path.abspath(__file__)),
        "final_exe_sha256": FINAL_EXE_SHA,
        "ruler_r9_sha256": sha256(os.path.join(os.path.dirname(__file__), "..", "mitm", "verdict-r9.py")),
        "rule": "per-metric, matching-profile, subject-only; no cross-window PASS stitch; V3-1 DEFERRED by user ruling",
        "inputs_sha256": inputs,
        "source_binary_gaps": [],
    }
    payload = {"sample": "r11-cross-profile-aggregate", "role": "subject",
               "verdict_version": "r3-calibrated-20261107-rev2",
               "ruler": "r11-20261128-aggregate", "overall": overall,
               "views": views, "counts": counts, "metadata": meta, "items": out}
    with open(a.json, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)

    lines = ["# R11 按指标跨剖面合并汇总判定（2026-11-28，最终二进制全证据+①②/V3-5重抓）", "",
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
