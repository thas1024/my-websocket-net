#!/usr/bin/env python3
# 第二轮：节奏、延迟、配对、SSE 相关性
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

print("=" * 70)
print("[A] 请求-响应延迟（同连接，按顺序配对）")
pend = {}
lat = []
for r in http:
    k = r["conn"]
    if r["kind"] == "request":
        pend.setdefault(k, []).append(r)
    elif r["kind"] == "response":
        if pend.get(k):
            q = pend[k].pop(0)
            lat.append((r["t_ms"] - q["t_ms"], q["path"], q["conn"], q["_ln"], r["_ln"]))
d = [x[0] for x in lat]
print(" n=%d min=%d max=%d mean=%.1f median=%.1f stdev=%.1f" % (
    len(d), min(d), max(d), statistics.mean(d), statistics.median(d), statistics.pstdev(d)))
print(" 直方(10ms 桶):", sorted(collections.Counter(x // 10 * 10 for x in d).items())[:20])

print("=" * 70)
print("[B] POST /api/events 节奏（每连接）")
for c in sorted({r["conn"] for r in http}):
    ts = [r["t_ms"] for r in http if r["kind"] == "request" and r["conn"] == c and r["path"] == "/api/events"]
    if len(ts) < 3: continue
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    print(" %s n=%d span=%.1fs" % (c, len(ts), (ts[-1] - ts[0]) / 1000))
    print("   间隔分布:", collections.Counter(g // 10 * 10 for g in gaps).most_common(10))
    print("   前 20 个间隔:", gaps[:20])
    print("   时间戳模 1000 余数:", collections.Counter(t % 1000 for t in ts).most_common(8))
    # 分组：<200ms 视为同一"轮"内的第二条
    rounds = []
    cur = [ts[0]]
    for a, b in zip(ts, ts[1:]):
        if b - a < 200:
            cur.append(b)
        else:
            rounds.append(cur); cur = [b]
    rounds.append(cur)
    rg = [r[-1] - r[0] for r in rounds]
    print("   轮数=%d 每轮条数=%s 轮首间隔(ms)=%s" % (
        len(rounds), collections.Counter(len(r) for r in rounds),
        [b[0] - a[0] for a, b in zip(rounds, rounds[1:])][:12]))

print("=" * 70)
print("[C] 请求体 → 响应体 配对（POST）")
pairs = collections.Counter()
pend2 = {}
for r in http:
    k = r["conn"]
    if r["kind"] == "request":
        pend2.setdefault(k, []).append(r)
    elif r["kind"] == "body_end":
        pass
# 用 response 的 content-length 近似响应体
pend3 = {}
for r in http:
    k = r["conn"]
    if r["kind"] == "request":
        pend3.setdefault(k, []).append(r)
    elif r["kind"] == "response":
        q = pend3[k].pop(0)
        if q["method"] == "POST":
            pairs[(q["headers"].get("content-length"), r["headers"].get("content-length"))] += 1
for k, v in pairs.most_common():
    print("   req=%-5s -> resp=%-5s  x%d" % (k[0], k[1], v))

print("=" * 70)
print("[D] 是否存在大体量传输")
big = [r for r in http if r["kind"] == "body_end" and r["body_bytes"] > 5000]
print(" body_end > 5000B:", [(r["conn"], r["t_ms"], r["body_bytes"]) for r in big])
bigpost = [r for r in http if r["kind"] == "request" and int(r["headers"].get("content-length", 0)) > 1000]
print(" POST body > 1000B:", [(r["conn"], r["t_ms"], r["headers"]["content-length"]) for r in bigpost])

print("=" * 70)
print("[E] SSE 下行节奏（c3）与上行 POST（c4）相关性")
c3 = [r for r in wire if r["kind"] == "tls_record" and r["conn"] == "c3"
      and r["type"] == "application_data" and r["dir"] == "S>C"]
print(" c3 下行记录 %d 条, 大小 top:", collections.Counter(r["record_bytes"] for r in c3).most_common(8))
g3 = [b["t_ms"] - a["t_ms"] for a, b in zip(c3, c3[1:])]
print(" c3 相邻间隔 top10:", collections.Counter(g3).most_common(10))
print(" c3 前 20 间隔:", g3[:20])
# 每秒下行记录数
print(" c3 每秒下行记录数:", [collections.Counter(int(r["t_ms"] // 1000) for r in c3).get(i, 0) for i in range(1, 63)])
# 与 c4 上行记录时间戳匹配
c4 = [r for r in wire if r["kind"] == "tls_record" and r["conn"] == "c4"
      and r["type"] == "application_data" and r["dir"] == "C>S"]
t4 = [r["t_ms"] for r in c4]
t3 = [r["t_ms"] for r in c3]
deltas = []
for t in t3:
    near = min(t4, key=lambda x: abs(x - t)) if t4 else None
    if near is not None:
        deltas.append(t - near)
print(" c3 记录相对最近 c4 记录的时差: median=%.0fms, 落在 ±60ms 内的比例=%.0f%%" % (
    statistics.median(deltas), 100 * sum(1 for x in deltas if abs(x) <= 60) / len(deltas)))

print("=" * 70)
print("[F] 每个连接的时间线（首末记录 + 静默段）")
for c in ["c1", "c2", "c3", "c4", "c5"]:
    rs = [r for r in wire if r["conn"] == c and r["kind"] == "tls_record"]
    if not rs: continue
    gaps = [(b["t_ms"] - a["t_ms"], a["t_ms"]) for a, b in zip(rs, rs[1:])]
    gaps.sort(reverse=True)
    print(" %s 首=%d 末=%d 记录=%d 最长静默: %s" % (c, rs[0]["t_ms"], rs[-1]["t_ms"], len(rs),
                                                   [(g, t) for g, t in gaps[:3]]))

print("=" * 70)
print("[G] 头部顺序与可疑值")
reqs = [r for r in http if r["kind"] == "request"]
first_hdr = collections.Counter(list(r["headers"])[0] for r in reqs)
print(" 首行头字段分布:", first_hdr.most_common())
gates = {r["headers"].get("x-wsnet-gate") for r in reqs if "x-wsnet-gate" in r["headers"]}
print(" x-wsnet-gate 唯一值个数:", len(gates), list(gates)[:1])
bp = [r["headers"]["bindproof"] for r in reqs if "bindproof" in r["headers"]]
print(" bindproof 条数=%d, 唯一=%d" % (len(bp), len(set(bp))))
print(" bindproof 样例:", bp[0] if bp else None)
sids = {x.split("sid=")[1].split(";")[0] for x in bp}
print(" sid 唯一值:", sids)
chans = {x.split("channel=")[1].split(";")[0] for x in bp}
print(" channel 唯一值个数:", len(chans), " (每请求一个随机 channel)")
print(" 是否所有 bindproof 都以 'v=v1;sid=' 开头:", all(x.startswith("v=v1;sid=") for x in bp))

print("=" * 70)
print("[H] 页面壳请求的重复与语义")
for r in reqs:
    if r["path"] in ("/", "/style.css", "/app.js", "/favicon.ico"):
        print("  t=%6d %-4s %-13s site=%-11s mode=%-7s dest=%-8s" % (
            r["t_ms"], r["conn"], r["path"],
            r["headers"].get("sec-fetch-site"), r["headers"].get("sec-fetch-mode"),
            r["headers"].get("sec-fetch-dest")))

print("=" * 70)
print("[I] 响应头特征")
resps = [r for r in http if r["kind"] == "response"]
rh = collections.Counter()
for r in resps:
    for h in r["headers"]: rh[h] += 1
print(" 响应头出现次数:", rh.most_common())
for h in ["strict-transport-security", "etag", "last-modified", "content-encoding", "alt-svc",
          "set-cookie", "x-powered-by", "via", "server-timing"]:
    print("   %-26s %d" % (h, rh.get(h, 0)))
print(" server 值:", collections.Counter(r["headers"].get("server") for r in resps).most_common())
print(" 状态码:", collections.Counter(r["status"] for r in resps).most_common())
print(" date 唯一值个数:", len({r["headers"].get("date") for r in resps}))

print("=" * 70)
print("[J] 记录大小熵（上行/下行）")
import math
def ent(vals):
    c = collections.Counter(vals); n = len(vals)
    return -sum((v / n) * math.log2(v / n) for v in c.values())
up = [r["record_bytes"] for r in wire if r["kind"] == "tls_record" and r["type"] == "application_data" and r["dir"] == "C>S"]
dn = [r["record_bytes"] for r in wire if r["kind"] == "tls_record" and r["type"] == "application_data" and r["dir"] == "S>C"]
print(" 上行 n=%d 熵=%.2f bit 唯一值=%d  前3值占比=%.0f%%" % (
    len(up), ent(up), len(set(up)),
    100 * sum(v for _, v in collections.Counter(up).most_common(3)) / len(up)))
print(" 下行 n=%d 熵=%.2f bit 唯一值=%d  前3值占比=%.0f%%" % (
    len(dn), ent(dn), len(set(dn)),
    100 * sum(v for _, v in collections.Counter(dn).most_common(3)) / len(dn)))
