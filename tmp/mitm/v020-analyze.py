#!/usr/bin/env python3
# 临时分析脚本（只读 out/ 下的证据，输出统计到 stdout）
import json, collections, statistics, re

D = "out-v020/"

def load(p):
    rows = []
    for i, line in enumerate(open(D + p, encoding="utf-8"), 1):
        line = line.strip()
        if line:
            r = json.loads(line)
            r["_ln"] = i
            rows.append(r)
    return rows

wire = load("wire.log")
http = load("http.log")
ch   = load("clienthello.jsonl")

print("=" * 70)
print("[0] 规模")
print("wire 行数", len(wire), " http 行数", len(http), " clienthello 条数", len(ch))
conns = sorted({r["conn"] for r in wire if r.get("conn")})
print("wire 连接", conns)
print("t 范围 %.1f .. %.1f  (%.1f s)" % (wire[0]["t_ms"], wire[-1]["t_ms"],
      (wire[-1]["t_ms"] - wire[0]["t_ms"]) / 1000))

# ---------- 1. 每连接字节/上下行比 ----------
print("=" * 70)
print("[1] 每连接 TLS 记录层字节（record_bytes 之和，含/不含握手）")
per = collections.defaultdict(lambda: {"C>S": 0, "S>C": 0, "n_up": 0, "n_dn": 0,
                                        "app_up": 0, "app_dn": 0, "t0": 1e18, "t1": 0})
for r in wire:
    if r["kind"] != "tls_record":
        continue
    d = r["dir"]; c = r["conn"]
    per[c][d] += r["record_bytes"]
    per[c]["t0"] = min(per[c]["t0"], r["t_ms"]); per[c]["t1"] = max(per[c]["t1"], r["t_ms"])
    if r["type"] == "application_data":
        per[c]["app_up" if d == "C>S" else "app_dn"] += r["record_bytes"]
        per[c]["n_up" if d == "C>S" else "n_dn"] += 1
for c in conns:
    p = per[c]
    tot = p["C>S"] + p["S>C"]
    print(" %-3s 存活 %6.1fs  up=%7d dn=%7d 比=%.2f | app: up=%7d(%3d条) dn=%7d(%3d条) 比=%.2f" % (
        c, (p["t1"] - p["t0"]) / 1000, p["C>S"], p["S>C"],
        p["C>S"] / max(p["S>C"], 1), p["app_up"], p["n_up"], p["app_dn"], p["n_dn"],
        p["app_up"] / max(p["app_dn"], 1)))

tot_up = sum(p["C>S"] for p in per.values()); tot_dn = sum(p["S>C"] for p in per.values())
print(" 合计 up=%d dn=%d 比=%.2f" % (tot_up, tot_dn, tot_up / tot_dn))

# ---------- 2. TLS 记录大小分布 ----------
print("=" * 70)
print("[2] application_data 记录大小分布（record_bytes）")
app = [r for r in wire if r["kind"] == "tls_record" and r["type"] == "application_data"]
for d in ("C>S", "S>C"):
    vals = [r["record_bytes"] for r in app if r["dir"] == d]
    cnt = collections.Counter(vals)
    print(" %s n=%d min=%d max=%d mean=%.1f median=%.1f" % (
        d, len(vals), min(vals), max(vals), statistics.mean(vals), statistics.median(vals)))
    print("   top12:", cnt.most_common(12))
    big = [v for v in vals if v > 8000]
    print("   >8000B 的记录数: %d  (占 %d 条中的 %.1f%%)" % (len(big), len(vals), 100 * len(big) / len(vals)))
    h = collections.Counter(min(v // 512, 20) for v in vals)
    print("   512B 桶直方:", [(k * 512, h[k]) for k in sorted(h)])

# ---------- 3. 握手/记录类型 ----------
print("=" * 70)
print("[3] TLS 记录类型计数")
print(collections.Counter((r["dir"], r["type"]) for r in wire if r["kind"] == "tls_record"))

# ---------- 4. tcp_read 分段 ----------
print("=" * 70)
print("[4] tcp_read 分段大小")
for d in ("C>S", "S>C"):
    v = [r["bytes"] for r in wire if r["kind"] == "tcp_read" and r["dir"] == d]
    print(" %s n=%d max=%d mean=%.0f  >1400 的: %d" % (d, len(v), max(v), statistics.mean(v),
                                                       sum(1 for x in v if x > 1400)))

# ---------- 5. HTTP 概览 ----------
print("=" * 70)
print("[5] HTTP 请求分布")
reqs = [r for r in http if r["kind"] == "request"]
resps = [r for r in http if r["kind"] == "response"]
print("请求 %d 条, 响应 %d 条" % (len(reqs), len(resps)))
print("method+path:", collections.Counter((r["method"], r["path"]) for r in reqs).most_common())
print("按连接:", collections.Counter(r["conn"] for r in reqs).most_common())
print("状态码:", collections.Counter(r["status"] for r in resps).most_common())

# 头部集合
hdr_sets = collections.Counter(tuple(sorted(r["headers"])) for r in reqs)
print("\n请求头集合种类 %d:" % len(hdr_sets))
for k, v in hdr_sets.most_common(10):
    print("  x%-4d %s" % (v, list(k)))
print("\n每个头出现次数:")
hc = collections.Counter()
for r in reqs:
    for h in r["headers"]:
        hc[h] += 1
for h, n in hc.most_common():
    print("   %-18s %d/%d" % (h, n, len(reqs)))

# 关键头缺失
must_have = ["accept-language", "accept-encoding", "sec-ch-ua", "sec-ch-ua-mobile",
             "sec-ch-ua-platform", "cookie", "connection", "upgrade-insecure-requests",
             "accept-language", "priority", "dnt", "origin"]
print("\n真实浏览器常见头在本抓包中的出现次数:")
for h in must_have:
    print("   %-24s %d" % (h, hc.get(h, 0)))

# UA 值
print("\nuser-agent 值:", collections.Counter(r["headers"].get("user-agent") for r in reqs).most_common())
print("host 值:", collections.Counter(r["headers"].get("host") for r in reqs).most_common())

# 头顺序（真实浏览器 Host 在前）
print("\n头顺序样本（page/SSE/POST 各一）:")
seen = set()
for r in reqs:
    key = r["path"]
    if key in seen: continue
    seen.add(key)
    print("  %-14s %s" % (key, list(r["headers"])))
    if len(seen) >= 4: break

# ---------- 6. 请求体大小 ----------
print("=" * 70)
print("[6] 请求体 / 响应体大小分布")
bodies = collections.Counter()
for r in http:
    if r["kind"] == "body_end":
        pass
req_body = [r["headers"].get("content-length") for r in reqs if r["method"] == "POST"]
req_body = [int(x) for x in req_body if x]
print("POST content-length 分布:", collections.Counter(req_body).most_common())
print("POST 数 %d, 去重值 %d 个, min=%d max=%d" % (len(req_body), len(set(req_body)),
                                                 min(req_body), max(req_body)))
resp_body = [r["body_bytes"] for r in http if r["kind"] == "body_end"]
print("响应体大小分布:", collections.Counter(resp_body).most_common(12))

# ---------- 7. 节奏 ----------
print("=" * 70)
print("[7] POST /api/events 节奏（同连接相邻间隔）")
for c in conns:
    ts = [r["t_ms"] for r in reqs if r["conn"] == c and r["path"] == "/api/events"]
    if len(ts) < 3: continue
    d = [b - a for a, b in zip(ts, ts[1:])]
    small = [x for x in d if x < 500]
    big = [x for x in d if x >= 500]
    print(" %s n=%d 间隔 min=%d max=%d median=%.0f" % (c, len(ts), min(d), max(d), statistics.median(d)))
    print("    <500ms 的间隔(%d): %s" % (len(small), small[:14]))
    print("    >=500ms 的间隔(%d): %s" % (len(big), big[:14]))
    # 1s 网格对齐
    print("    模 1000 余数样本:", [x % 1000 for x in big[:12]])

# ---------- 8. 空闲期是否有写入 ----------
print("=" * 70)
print("[8] 空闲期（无业务流量）TLS 记录节奏")
for c in ("c4", "c3", "c2", "c1", "c5"):
    rs = [r for r in app if r["conn"] == c]
    if len(rs) < 4: continue
    gaps = [b["t_ms"] - a["t_ms"] for a, b in zip(rs, rs[1:])]
    g = collections.Counter(gaps)
    print(" %s 记录 %d 条, 相邻间隔 top8: %s" % (c, len(rs), g.most_common(8)))

# 全局：每秒 C>S 记录数
print("\n每秒 C>S application_data 记录数（0-62s）:")
sec = collections.Counter(int(r["t_ms"] // 1000) for r in app if r["dir"] == "C>S")
print("  ", [sec.get(i, 0) for i in range(0, 63)])

# ---------- 9. ClientHello 对比 ----------
print("=" * 70)
print("[9] ClientHello 差异")
for r in ch:
    print(" %s ext=%s ja3md5=%s" % (r["conn"], r["extensions"], r["ja3_md5"]))
print("唯一 JA3 数:", len({r["ja3_md5"] for r in ch}), "/", len(ch))
print("扩展集合是否一致:", len({tuple(sorted(r["extensions"])) for r in ch}) == 1)
print("扩展顺序种类:", len({tuple(r["extensions"]) for r in ch}))
print("密码套件种类:", len({tuple(r["ciphers"]) for r in ch}))
print("支持版本:", ch[0]["supported_versions"], " sigalgs:", ch[0]["sigalgs"])

# 原始 hello 长度
import os
for f in sorted(os.listdir(D)):
    if f.startswith("hello-"):
        print("  %s %d bytes" % (f, os.path.getsize(D + f)))
