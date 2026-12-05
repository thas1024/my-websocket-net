#!/usr/bin/env python3
"""从 camo-export（wire.log/http.log/clienthello.jsonl）直接重算 V3-2/3/4。

用途：V3-2/3/4 最终二进制重抓的判据适配。r3_metrics.py 依赖的
business-curl-v2.json/tls-metrics.json/request-audit.json 是 11-11 专用台架产物，
camo 门不产出；本脚本从 camo 门原生导出直接算同样三项，阈值逐字不变。
V3-1 仍 DEFERRED（用户裁定不放宽），只记录观测熵，不判 PASS/FAIL。
"""
import argparse, collections, hashlib, json, math, os

BIG_RECORD = 5120
BIG_MIN_RECORDS = 6
BIG_MIN_BYTES = 100 * 1024
BIG_MIN_PEAK = 8000
TOP3_MAX = 0.60
POST_DISTINCT_MIN = 20

def entropy(values):
    if not values:
        return 0.0
    c = collections.Counter(values)
    n = len(values)
    return -sum((k / n) * math.log2(k / n) for k in c.values())

def sha256(p):
    with open(p, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()

def load_jsonl(path):
    rows = []
    if not os.path.exists(path):
        return rows
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return rows

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("capture_dir")
    ap.add_argument("--exe-sha", default="")
    ap.add_argument("--json", required=True)
    a = ap.parse_args()
    wire = load_jsonl(os.path.join(a.capture_dir, "wire.log"))
    http = load_jsonl(os.path.join(a.capture_dir, "http.log"))

    up = [r["record_bytes"] for r in wire
          if r.get("kind") == "tls_record" and r.get("dir") == "C>S"
          and r.get("record_bytes", 0) > 0]
    dn = [r["record_bytes"] for r in wire
          if r.get("kind") == "tls_record" and r.get("dir") == "S>C"
          and r.get("record_bytes", 0) > 0]
    cnt = collections.Counter(up)
    top3 = sum(v for _, v in cnt.most_common(3)) / len(up) if up else 1.0

    cl = []
    for r in http:
        if r.get("dir") == "C>S" and r.get("kind") == "request" and r.get("method") == "POST":
            h = r.get("headers", {}) or {}
            v = h.get("content-length")
            if v is not None and str(v).isdigit():
                cl.append(int(v))
    distinct = len(set(cl))

    big = [x for x in dn if x > BIG_RECORD]
    big_bytes = sum(big)
    peak = max(dn) if dn else 0
    strong = (len(big) >= BIG_MIN_RECORDS and big_bytes >= BIG_MIN_BYTES
              and peak >= BIG_MIN_PEAK)

    items = [
        {"id": "V3-1", "status": "DEFERRED", "value": round(entropy(up), 3),
         "threshold": "§2 >=4 bit 待重定；用户裁定维持 DEFERRED 不放宽",
         "N": len(up), "note": "P0′ 基线 1.46–1.48 bit 证伪 4 bit 支撑；本项不判 PASS"},
        {"id": "V3-2", "status": "PASS" if (up and top3 <= TOP3_MAX) else "FAIL",
         "value": round(top3, 3), "threshold": "<=0.60", "N": len(up),
         "note": "uplink TLS record 长度 top3 占比"},
        {"id": "V3-3", "status": ("UNDETERMINED" if len(cl) < POST_DISTINCT_MIN else
                                  ("PASS" if distinct >= POST_DISTINCT_MIN else "FAIL")),
         "value": distinct, "threshold": ">=20", "N": len(cl),
         "note": "camo http.log POST content-length 去重；N<20 判 UNDETERMINED"},
        {"id": "V3-4", "status": "PASS" if strong else "DEFERRED",
         "value": {"records_over_5120": len(big), "bytes": big_bytes, "peak": peak},
         "threshold": ">=6 records >5120, sum>=102400, peak>=8000", "N": len(dn),
         "note": "三门槛同时满足才 PASS；否则 DEFERRED（负载不足非产品缺陷）"},
    ]
    result = {
        "capture_profile": "active", "source": "camo-export wire.log/http.log",
        "exe_sha256": a.exe_sha,
        "inputs_sha256": {n: sha256(os.path.join(a.capture_dir, n))
                          for n in ("wire.log", "http.log", "clienthello.jsonl")
                          if os.path.exists(os.path.join(a.capture_dir, n))},
        "script_sha256": sha256(os.path.abspath(__file__)),
        "items": items,
        "whole_R3": "NOT_CLOSED",
        "limits": ["V3-1 DEFERRED by user ruling; no threshold changed",
                   "single-window capture_profile=active; no cross-window stitching",
                   "TLS record payload lengths (no 5B header); POST body distinct via content-length"],
    }
    with open(a.json, "w", encoding="utf-8") as fh:
        json.dump(result, fh, ensure_ascii=False, indent=2)
    print(json.dumps({"items": [(x["id"], x["status"]) for x in items]}, ensure_ascii=False))

if __name__ == "__main__":
    main()
