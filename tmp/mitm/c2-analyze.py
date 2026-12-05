#!/usr/bin/env python3
# C2 复核分析器：对一次 proxy.mjs 抓包产物做三视角统计。
# 用法: python c2-analyze.py <out-dir-name>   (目录相对 tmp/mitm/)
# 只读日志，不改动任何产品代码/配置。所有数字由此脚本从原始日志重算。
import json, collections, statistics, math, os, re, sys

BASE = os.path.dirname(os.path.abspath(__file__))
D = os.path.join(BASE, sys.argv[1] if len(sys.argv) > 1 else "out-c2-20261104") + os.sep

def load(p):
    out = []
    if not os.path.exists(D + p):
        return out
    for i, line in enumerate(open(D + p, encoding="utf-8", errors="replace"), 1):
        line = line.strip()
        if line:
            r = json.loads(line); r["_ln"] = i; out.append(r)
    return out

def ent(vals):
    c = collections.Counter(vals); n = len(vals)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

wire = load("wire.log"); http = load("http.log"); ch = load("clienthello.jsonl"); tls = load("tls.jsonl")
print("#" * 74)
print("# 分析目录:", sys.argv[1] if len(sys.argv) > 1 else "out-c2-20261104")
print("#" * 74)

# ---------------------------------------------------------------- 规模
print("\n[0] 规模 / 连接 / 时间")
conns = sorted({r["conn"] for r in wire if r.get("conn")})
print(" wire 行=%d  http 行=%d  clienthello=%d  tls=%d" % (len(wire), len(http), len(ch), len(tls)))
print(" wire 连接:", conns)
if wire:
    print(" t 范围 %.1f .. %.1f ms  (%.1f s)" % (wire[0]["t_ms"], wire[-1]["t_ms"], (wire[-1]["t_ms"]-wire[0]["t_ms"])/1000))

# ---------------------------------------------------------------- 视角① 被动 / ClientHello
print("\n[1] ClientHello / TLS 协商 (被动旁路可见)")
for r in ch:
    ext = r["extensions"]
    print("  %-3s sni=%-16s alpn=%-16s ext数=%2d ext顺序=%s" % (
        r["conn"], r.get("sni"), ",".join(r.get("alpn", [])), len(ext), ext))
print("  唯一 JA3-md5 数: %d / %d" % (len({r["ja3_md5"] for r in ch}), len(ch)))
print("  扩展顺序种类: %d   扩展集合种类: %d   密码套件种类: %d" % (
    len({tuple(r["extensions"]) for r in ch}),
    len({tuple(sorted(r["extensions"])) for r in ch}),
    len({tuple(r["ciphers"]) for r in ch})))
if ch:
    c0 = ch[0]
    print("  密码套件: %s" % c0["ciphers"])
    print("  supported_groups: %s  sigalgs数=%d  supported_versions=%s  key_share_groups=%s" % (
        c0["groups"], len(c0["sigalgs"]), c0["supported_versions"], c0["key_share_groups"]))
    print("  含 GREASE(0x0a0a 类) 套件:", any(c.startswith("0x0a") or c.startswith("0x1a") or c.startswith("0x2a") or c.startswith("0x3a") or c.startswith("0x4a") or c.startswith("0x5a") or c.startswith("0x6a") or c.startswith("0x7a") or c.startswith("0x8a") or c.startswith("0x9a") or c.startswith("0xaa") or c.startswith("0xba") or c.startswith("0xca") or c.startswith("0xda") or c.startswith("0xea") or c.startswith("0xfa") for c in c0["ciphers"]))
    print("  含 PQ 组 (0x11ec X25519MLKEM768):", any(g=="0x11ec" for g in c0["groups"]))
for f in sorted(os.listdir(D)) if os.path.isdir(D) else []:
    if f.startswith("hello-") and f.endswith(".bin"):
        print("  %s  %d bytes" % (f, os.path.getsize(D+f)))
print("  tls.jsonl 协商:")
for r in tls:
    if r["kind"] == "client_hello":
        print("    %s %s %s alpn=%s client_cert=%s" % (r["conn"], r["tls_version"], r["cipher"], r["alpn"], r["client_cert_present"]))
    elif r["kind"] == "upstream":
        print("    %s upstream authorized=%s ver=%s cipher=%s subject=%s issuer=%s" % (
            r["conn"], r["authorized"], r["tls_version"], r["cipher"], r["peer_subject"], r["peer_issuer"]))
    elif r["kind"] in ("client_error", "upstream_error"):
        print("    %s ERROR %s: %s" % (r["conn"], r["kind"], r["error"]))

# ---------------------------------------------------------------- 记录层
print("\n[2] TLS 记录层 (被动旁路可见: 尺寸/方向/节奏)")
app = [r for r in wire if r["kind"]=="tls_record" and r["type"]=="application_data"]
types = collections.Counter((r["dir"], r["type"]) for r in wire if r["kind"]=="tls_record")
print("  记录类型计数:", dict(types))
per = collections.defaultdict(lambda: {"C>S":0,"S>C":0,"nup":0,"ndn":0,"t0":1e18,"t1":0})
for r in wire:
    if r["kind"]!="tls_record": continue
    c=r["conn"]; d=r["dir"]; per[c][d]+=r["record_bytes"]
    per[c]["t0"]=min(per[c]["t0"],r["t_ms"]); per[c]["t1"]=max(per[c]["t1"],r["t_ms"])
    if r["type"]=="application_data":
        per[c]["nup" if d=="C>S" else "ndn"]+=1
for c in conns:
    p=per[c]
    print("  %-3s 存活%6.1fs 记录字节 up=%8d dn=%8d 比=%.2f | app记录 up=%4d dn=%4d" % (
        c,(p["t1"]-p["t0"])/1000,p["C>S"],p["S>C"],p["C>S"]/max(p["S>C"],1),p["nup"],p["ndn"]))
tu=sum(p["C>S"] for p in per.values()); td=sum(p["S>C"] for p in per.values())
print("  合计记录字节 up=%d dn=%d 比=%.2f" % (tu,td,tu/max(td,1)))
for d in ("C>S","S>C"):
    v=[r["record_bytes"] for r in app if r["dir"]==d]
    if not v: continue
    cnt=collections.Counter(v)
    print("  %s app记录 n=%d min=%d max=%d mean=%.1f median=%.1f 熵=%.2f bit 唯一=%d" % (
        d,len(v),min(v),max(v),statistics.mean(v),statistics.median(v),ent(v),len(set(v))))
    print("    top10:",cnt.most_common(10))
    print("    前3值占比=%.0f%%  >8000B记录=%d" % (
        100*sum(x for _,x in cnt.most_common(3))/len(v), sum(1 for x in v if x>8000)))
# 上行节拍
up_t=sorted(r["t_ms"] for r in app if r["dir"]=="C>S")
if len(up_t)>1:
    g=[b-a for a,b in zip(up_t,up_t[1:])]
    print("  C>S 相邻间隔: min=%d max=%d median=%.0f  >2000ms个数=%d" % (min(g),max(g),statistics.median(g),sum(1 for x in g if x>2000)))
    sec=collections.Counter(int(t//1000) for t in up_t)
    span=int(up_t[-1]//1000)-int(up_t[0]//1000)+1
    print("  每秒 C>S app记录数(前%d秒): %s" % (span,[sec.get(i,0) for i in range(int(up_t[0]//1000),int(up_t[-1]//1000)+1)]))
# 每连接最长静默
print("  每连接最长静默(相邻记录间隔):")
for c in conns:
    rs=sorted(r["t_ms"] for r in wire if r["conn"]==c and r["kind"]=="tls_record")
    if len(rs)<2: continue
    gg=[b-a for a,b in zip(rs,rs[1:])]
    print("    %-3s max_idle=%d ms  (>2000ms个数=%d)" % (c,max(gg),sum(1 for x in gg if x>2000)))

# ---------------------------------------------------------------- 视角② HTTP
reqs=[r for r in http if r["kind"]=="request"]
resps=[r for r in http if r["kind"]=="response"]
print("\n[3] HTTP 概览 (可解密中间盒可见)")
print("  请求=%d 响应=%d" % (len(reqs),len(resps)))
print("  method+path:",collections.Counter((r["method"],r["path"]) for r in reqs).most_common())
print("  状态码:",collections.Counter(r["status"] for r in resps).most_common())
print("  按连接请求数:",collections.Counter(r["conn"] for r in reqs).most_common())

print("\n[4] 'wsnet' 字面量扫描 (头名/头值/请求行/响应行)")
# 分类：UA、头名、Server头、错误页、URL、域名(host/sni/cert)
ua_hits=[]; name_hits=[]; val_hits=[]; startline_hits=[]
for r in reqs+resps:
    for k,v in r.get("headers",{}).items():
        if "wsnet" in k.lower(): name_hits.append((r["_ln"],k))
        if "wsnet" in str(v).lower(): val_hits.append((r["_ln"],k,str(v)[:80]))
    if "wsnet" in r.get("start_line","").lower(): startline_hits.append((r["_ln"],r["start_line"]))
    ua=r.get("headers",{}).get("user-agent","")
    if "wsnet" in ua.lower(): ua_hits.append((r["_ln"],ua))
print("  UA 含 wsnet: %d 条 %s" % (len(ua_hits), ua_hits[:2]))
print("  头名含 wsnet: %d 条 %s" % (len(name_hits), name_hits[:5]))
print("  请求/响应行含 wsnet: %d 条 %s" % (len(startline_hits), startline_hits[:5]))
nonhost_val=[x for x in val_hits if x[1] not in ("host","referer","origin","location")]
host_val=[x for x in val_hits if x[1] in ("host","referer","origin","location")]
print("  头值含 wsnet 且非 Host/Referer/Origin/Location: %d 条 %s" % (len(nonhost_val),nonhost_val[:5]))
print("  头值含 wsnet 且属 Host/Referer/Origin/Location(域名,属站名): %d 条, 样例=%s" % (len(host_val),host_val[:1]))
# Server 头
print("  server 响应头值:",collections.Counter(r["headers"].get("server") for r in resps).most_common())
# 错误页：4xx/5xx 响应体里是否有 wsnet（body 内容不在日志里，仅能看状态/头）
errs=[r for r in resps if r["status"]>=400]
print("  4xx/5xx 响应数=%d (响应体文本不被 proxy.mjs 记录, 故错误页 wsnet 字样无法从本日志判定)" % len(errs))

print("\n[5] 请求头名集合 / 顺序 / 浏览器标准头")
allnames=collections.Counter()
for r in reqs:
    for h in r["headers"]: allnames[h]+=1
print("  全部请求头名(出现次数/请求数=%d):" % len(reqs))
for h,n in allnames.most_common():
    print("    %-28s %d/%d" % (h,n,len(reqs)))
BROWSER={"host","connection","user-agent","accept","accept-encoding","accept-language",
         "sec-fetch-dest","sec-fetch-mode","sec-fetch-site","sec-fetch-user","sec-ch-ua",
         "sec-ch-ua-mobile","sec-ch-ua-platform","upgrade-insecure-requests","referer","cookie",
         "authorization","content-length","content-type","origin","cache-control","pragma",
         "if-none-match","if-modified-since","priority","dnt","sec-gpc","range","te","accept-charset"}
outside=sorted(set(allnames)-BROWSER)
print("  落在浏览器标准头集合之外的头名:",outside if outside else "无")
first=collections.Counter(list(r["headers"])[0] if r["headers"] else None for r in reqs)
print("  首行头字段分布:",first.most_common())
print("  头顺序样本(每路径取第1条):")
seen=set()
for r in reqs:
    if r["path"] in seen: continue
    seen.add(r["path"])
    print("    %-16s %s" % (r["path"], list(r["headers"])))

print("\n[6] UA 与 sec-fetch 组合")
print("  UA 值:",collections.Counter(r["headers"].get("user-agent") for r in reqs).most_common())
print("  host 值:",collections.Counter(r["headers"].get("host") for r in reqs).most_common())
docs=[r for r in reqs if r["path"]=="/"]
print("  GET / 次数=%d  时刻/连接=%s" % (len(docs),[(r["t_ms"],r["conn"]) for r in docs]))
for r in docs:
    h=r["headers"]
    print("    GET / t=%d conn=%s dest=%s mode=%s site=%s user=%s uir=%s al=%s ae=%s sec-ch-ua=%s cookie=%s" % (
        r["t_ms"],r["conn"],h.get("sec-fetch-dest"),h.get("sec-fetch-mode"),h.get("sec-fetch-site"),
        h.get("sec-fetch-user"),h.get("upgrade-insecure-requests"),h.get("accept-language"),
        h.get("accept-encoding"),h.get("sec-ch-ua"),"cookie" in h))
print("  壳子资源请求(style/script/image) 的 sec-fetch 组合:")
for r in reqs:
    if r["path"] in ("/style.css","/app.js","/favicon.ico"):
        h=r["headers"]
        print("    %-13s dest=%-7s mode=%-7s site=%-11s" % (r["path"],h.get("sec-fetch-dest"),h.get("sec-fetch-mode"),h.get("sec-fetch-site")))

print("\n[7] 闸门凭据 (C2.1)")
gate_hdr=collections.Counter()
for r in reqs:
    for k in r["headers"]:
        if "gate" in k.lower(): gate_hdr[k]+=1
print("  名称含 'gate' 的请求头:",dict(gate_hdr) if gate_hdr else "无")
# 恒定 64-hex 值
HEX64=re.compile(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])",re.I)
h64=collections.Counter()
for r in reqs:
    for k,v in r["headers"].items():
        for m in HEX64.findall(str(v)): h64[(k,m)]+=1
print("  头值中匹配 64-hex 的取值:",[(k,m[:16]+"...",n) for (k,m),n in h64.most_common()])
auths=[r["headers"]["authorization"] for r in reqs if "authorization" in r["headers"]]
print("  Authorization 头: 出现=%d 唯一值=%d" % (len(auths),len(set(auths))))
print("    scheme 前缀分布:",collections.Counter("Bearer" if a.startswith("Bearer ") else ("Basic" if a.startswith("Basic ") else "其他") for a in auths).most_common())
if auths:
    print("    样例(截断):",[a[:72] for a in list(dict.fromkeys(auths))[:3]])
    # 结构: <expiry>.<sid-hex>.<tag>
    print("    是否全部为 'Bearer <a>.<b>.<c>' 形态:", all(len(a.split(" "))==2 and len(a.split(" ")[1].split("."))==3 for a in auths))

print("\n[8] BindProof / Cookie (C2.2/C2.3)")
bp=[r["headers"]["bindproof"] for r in reqs if "bindproof" in r["headers"]]
print("  bindproof 具名头: %d 条" % len(bp))
cookies=[r["headers"]["cookie"] for r in reqs if "cookie" in r["headers"]]
print("  Cookie 头: 出现=%d 唯一值=%d" % (len(cookies),len(set(cookies))))
print("  Cookie 样例(截断):",[c[:110] for c in list(dict.fromkeys(cookies))[:4]])
print("  Cookie 含 'sid=' 的: %d/%d" % (sum(1 for c in cookies if "sid=" in c),len(cookies)))
print("  Cookie 含 'session=' 的: %d/%d" % (sum(1 for c in cookies if "session=" in c),len(cookies)))
print("  Cookie 值是否为 'k=v;k=v' 具名语法(分号>1且无session=):", sum(1 for c in cookies if c.count(";")>1 and "session=" not in c))
# session= 值去重与长度
sess=[]
for c in cookies:
    m=re.search(r"session=([^;\s]+)",c)
    if m: sess.append(m.group(1))
print("  session= 值: 出现=%d 唯一=%d 长度分布=%s" % (len(sess),len(set(sess)),collections.Counter(len(s) for s in sess).most_common()))
print("    session 样例(截断):",[s[:60] for s in list(dict.fromkeys(sess))[:3]])
print("  首行头是否全为 host:",all(list(r["headers"])[0]=="host" for r in reqs if r["headers"]))

print("\n[9] 站点状态 (C2.3): Set-Cookie / ETag / Last-Modified / 304 / If-None-Match")
rh=collections.Counter()
for r in resps:
    for h in r["headers"]: rh[h]+=1
for h in ("set-cookie","etag","last-modified","cache-control","content-encoding","server","date"):
    print("  响应头 %-22s %d/%d" % (h,rh.get(h,0),len(resps)))
print("  Set-Cookie 值样例:",[r["headers"].get("set-cookie") for r in resps if "set-cookie" in r["headers"]][:3])
print("  ETag 值样例:",list(dict.fromkeys(r["headers"].get("etag") for r in resps if "etag" in r["headers"]))[:5])
print("  Last-Modified 值样例:",list(dict.fromkeys(r["headers"].get("last-modified") for r in resps if "last-modified" in r["headers"]))[:3])
print("  304 响应数=%d" % sum(1 for r in resps if r["status"]==304))
print("  带 If-None-Match 的请求数=%d" % sum(1 for r in reqs if "if-none-match" in r["headers"]))
print("  If-None-Match 值样例:",[r["headers"].get("if-none-match") for r in reqs if "if-none-match" in r["headers"]][:4])
print("  带 If-Modified-Since 的请求数=%d" % sum(1 for r in reqs if "if-modified-since" in r["headers"]))
print("  304 响应体大小:",collections.Counter(r["body_bytes"] for r in resps if r["status"]==304).most_common())
# 200 大对象 / 404
print("  200 响应体大小分布(body_bytes):",collections.Counter(r["body_bytes"] for r in resps if r["status"]==200).most_common(8))

print("\n[10] 请求体 / 响应体 尺寸码本")
cl=[int(r["headers"]["content-length"]) for r in reqs if r["method"]=="POST" and r["headers"].get("content-length")]
print("  POST content-length: n=%d 唯一=%d 分布=%s" % (len(cl),len(set(cl)),collections.Counter(cl).most_common()))
be=[r["body_bytes"] for r in http if r["kind"]=="body_end"]
print("  body_end 记录数=%d 大小分布=%s" % (len(be),collections.Counter(be).most_common(10)))
print("  最大 POST body=%d 最大 body_end=%d" % (max(cl) if cl else 0,max(be) if be else 0))

print("\n[11] SSE / 流相关 (注释心跳在 proxy.mjs 中不被记录为文本)")
sse=[r for r in reqs if "stream" in (r["path"] or "") or "events" in (r["path"] or "")]
print("  path 含 stream/events 的请求数=%d, path集合=%s" % (len(sse),collections.Counter(r["path"] for r in sse).most_common()))
print("  SSE 请求头样例:",[list(r["headers"]) for r in sse if "stream" in r["path"]][:1])
# 小下行记录的周期性可间接反映注释心跳
sse_conns={r["conn"] for r in sse if "stream" in r["path"]}
print("  SSE 所在连接(mitm侧):",sse_conns)
print("  注: proxy.mjs 对 chunked/stream 体只累计 body_bytes 不记录文本, 故 ': connected'/': keep-alive' 需另行直连探测或看小尺寸下行记录节奏")

print("\n[12] 请求-响应延迟 / 并发度")
pend=collections.defaultdict(list); lat=[]
for r in http:
    if r["kind"]=="request": pend[r["conn"]].append(r)
    elif r["kind"]=="response":
        q=pend[r["conn"]].pop(0) if pend[r["conn"]] else None
        if q: lat.append(r["t_ms"]-q["t_ms"])
if lat:
    print("  请求-响应延迟 n=%d min=%d max=%d median=%.1f mean=%.1f stdev=%.1f" % (
        len(lat),min(lat),max(lat),statistics.median(lat),statistics.mean(lat),statistics.pstdev(lat)))
print("  每连接最大在途请求:")
for c in sorted({r["conn"] for r in http}):
    cur=mx=0
    for r in http:
        if r["conn"]!=c: continue
        if r["kind"]=="request": cur+=1; mx=max(mx,cur)
        elif r["kind"]=="response": cur=max(0,cur-1)
    print("    %s max_inflight=%d" % (c,mx))
print("\n[完成]")
