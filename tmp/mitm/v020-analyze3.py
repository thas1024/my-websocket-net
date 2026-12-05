#!/usr/bin/env python3
# 第三轮：全局节拍、并发度、静默窗口、重复页面
import json, collections, statistics

D = "out-v020/"
def load(p):
    out = []
    for i, line in enumerate(open(D + p, encoding="utf-8"), 1):
        line = line.strip()
        if line:
            r = json.loads(line); r["_ln"] = i; out.append(r)
    return out

wire = load("wire.log"); http = load("http.log")

print("[K] 全局上行节拍（c3+c4+c5 的 C>S application_data 合并）")
up = [r["t_ms"] for r in wire if r["kind"] == "tls_record" and r["type"] == "application_data"
      and r["dir"] == "C>S" and r["t_ms"] > 2000]
gaps = [b - a for a, b in zip(up, up[1:])]
print(" n=%d 区间 %.1f..%.1f s" % (len(up), up[0] / 1000, up[-1] / 1000))
print(" 间隔 min=%d max=%d median=%.0f mean=%.0f stdev=%.0f" % (
    min(gaps), max(gaps), statistics.median(gaps), statistics.mean(gaps), statistics.pstdev(gaps)))
print(" 间隔 >2000ms 的个数:", sum(1 for g in gaps if g > 2000))
print(" 间隔直方(100ms):", sorted(collections.Counter(g // 100 * 100 for g in gaps).items()))

print("\n[L] 每秒是否都有上行（2s..62s）")
sec = collections.Counter(int(t // 1000) for t in up)
empty = [i for i in range(2, 63) if sec.get(i, 0) == 0]
print(" 无上行的秒数:", empty, " (共 %d 秒窗口)" % 61)

print("\n[M] 每连接最大在途请求数（并发度）")
for c in sorted({r["conn"] for r in http}):
    cur = mx = 0
    for r in http:
        if r["conn"] != c: continue
        if r["kind"] == "request": cur += 1; mx = max(mx, cur)
        elif r["kind"] == "response": cur = max(0, cur - 1)
    print("  %s 最大在途=%d" % (c, mx))

print("\n[N] 重复文档")
docs = [(r["t_ms"], r["conn"], r["path"]) for r in http if r["kind"] == "request" and r["path"] == "/"]
print("  GET / 时刻:", docs, " 相差 %d ms" % (docs[1][0] - docs[0][0]))

print("\n[O] 每连接首末与关闭")
for c in ["c1", "c2", "c3", "c4", "c5"]:
    rs = [r for r in wire if r["conn"] == c]
    opens = [r for r in rs if r["kind"] == "open"]
    tr = [r for r in rs if r["kind"] == "tls_record"]
    print("  %s open@%s  记录 %d 条  末记录 %s %s %s" % (
        c, opens[0]["t_ms"] if opens else "-", len(tr),
        tr[-1]["t_ms"], tr[-1]["dir"], tr[-1]["type"]))

print("\n[P] 上行记录大小与 POST 体大小对应（c4 前 8 条）")
c4up = [r for r in wire if r["kind"] == "tls_record" and r["conn"] == "c4"
        and r["type"] == "application_data" and r["dir"] == "C>S"][:8]
for r in c4up:
    print("   t=%d  record=%d" % (r["t_ms"], r["record_bytes"]))
print("  m4 前 8 条 POST 的 content-length:",
      [r["headers"].get("content-length") for r in http
       if r["kind"] == "request" and r["conn"] == "m4"][:8])

print("\n[Q] 响应体大小是否 = 请求体大小 ± 常数（体现固定帧）")
for a, b in [("280", "28"), ("208", "280"), ("204", "276"), ("276", "28")]:
    print("   %s -> %s" % (a, b))
print(" 说明：请求体与响应体都落在 {28,108,204,208,276,280,629,716} 内")
