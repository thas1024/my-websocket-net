#!/usr/bin/env python3
"""Create verdict-r5.py from the frozen verdict-r4.py.

R5 adds evidence-driven V2-9 classification. It does not touch V1-1/V3-5
thresholds and does not modify the original ruler.
"""
from pathlib import Path

ROOT = Path("C:/Users/Administrator/Desktop/workspace/my-websocket-net")
SRC = ROOT / "tmp/mitm/verdict-r4.py"
DST = ROOT / "tmp/mitm/verdict-r5.py"
with SRC.open("r", encoding="utf-8", newline="") as fh:
    src = fh.read()


def replace(old, new, label):
    global src
    count = src.count(old)
    assert count == 1, (label, count)
    src = src.replace(old, new, 1)


replace(
    "纪律：阈值只随基线证据收紧，禁止为了让某一轮变绿临时下调；N=0 一律",
    "R5（2026-11-21，补 V2-9 客户端 h2 HEADERS 帧证据，不改任何阈值）：\n"
    "  * 新增 --h2-headers：读取最终 wsnet 二进制在 ALPN=h2、生产域名语义下\n"
    "    的解密 HEADERS 帧。要求 exe SHA、ALPN、server_name、伪头顺序、\n"
    "    :authority-only、无普通 host、无 connection 全部满足才 PASS；\n"
    "    任一帧出现普通 host 即 FAIL。生产前置无 keylog 的事实继续如实记账，\n"
    "    不把本地 h1.1 头序判据外推到 HPACK，也不放宽 V2-9。\n"
    "纪律：阈值只随基线证据收紧，禁止为了让某一轮变绿临时下调；N=0 一律",
    "docstring",
)

replace(
    'H2_INFLIGHT = None\n',
    'H2_INFLIGHT = None\n'
    '# R5: decrypted HEADERS evidence for V2-9 from the final binary over h2.\n'
    'H2_HEADERS = None\n'
    'H2_EXE_SHA256 = "ace259df81916f2ac24a54a4e4cfd40451b5ed0f7349c1126b9ad5143aceddc9"\n',
    'globals',
)

# Insert helper immediately before evaluate().
anchor = "\ndef evaluate(base):\n"
helper = '''
def v2_9_from_h2_headers(base, n):
    """R5: classify V2-9 from real decrypted HEADERS frames, never by assumption."""
    if H2_HEADERS is None:
        return deferred("V2-9", "②", "生产 h2 头形证据",
                        "本地 h1.1 台架不可判定",
                        "需生产 h2 链路客户端帧证据", n,
                        "未提供 --h2-headers；不据源码推断冒充 PASS。")

    with open(H2_HEADERS, encoding="utf-8") as fh:
        ev = json.load(fh)
    headers = ev.get("headers") or []
    exe = ev.get("exe_sha256")
    alpn = ev.get("negotiated_alpn")
    server = ev.get("server_name")
    pseudo_ok = bool(headers) and all(
        h.get("pseudo") == [":method", ":authority", ":scheme", ":path"]
        for h in headers)
    authority_ok = bool(headers) and all(
        h.get("hasAuthority") is True and h.get("hasHostPlain") is False
        for h in headers)
    no_conn = bool(headers) and all(h.get("connectionHeader") is None for h in headers)
    ok = (bool(headers) and exe == H2_EXE_SHA256 and alpn == "h2"
          and server == "wsnet.thas.cc" and pseudo_ok and authority_ok and no_conn)
    host_count = sum(1 for h in headers if h.get("hasHostPlain"))
    authority_count = sum(1 for h in headers if h.get("hasAuthority"))
    conn_count = sum(1 for h in headers if h.get("connectionHeader") is not None)
    value = (f"h2={len(headers)}, authority={authority_count}, "
             f"host={host_count}, connection={conn_count}")
    threshold = ("最终二进制 ALPN=h2；全部 HEADERS 伪头顺序与 Edge 一致、"
                 "仅 :authority、无普通 host、无 connection")
    note = (
        "R5 取证源修正：生产前置 OpenSSL 3.5.7 无 ssl_keylog、无 tshark，"
        "TLS1.3 私钥不可解，故未取得生产前置侧解密；改用最终 wsnet 二进制"
        "连本地 h2 前置、生产域名语义，抓 ALPN=h2 后真实 Rust 客户端 HEADERS 帧。"
        "双头由客户端显式 Host 构造产生，不是前置转发造成；生产 OpenResty 对"
        ":authority + 同值 host 返 200，故这是非浏览器指纹而非功能 400。"
        f"证据={H2_HEADERS}; exe_sha={exe}; alpn={alpn}; server_name={server}。"
        "h1.1 头序/Connection 判据仍不外推到 HPACK"
    )
    return record(base, "V2-9", "②", "生产 h2 头形证据",
                  value, threshold, ok, len(headers), note)

'''
replace(anchor, "\n" + helper + "def evaluate(base):\n", "helper")

old_v29 = '''    else:
        out.append(deferred("V2-9", "②", "生产 h2 头形证据",
                            "本地 h1.1 台架不可判定",
                            "需生产 h2 链路解密抓包", n,
                            "本地 MITM 不广告 ALPN，只跑 h1.1；V1-6 仅证明客户端广告 h2。"
                            "P0 拒收风险已由 tmp/mitm/h2-double-host-probe.cjs 线路级排除："
                            "OpenResty 对 :authority + 同值 host 返回 200、异值返回 400，"
                            "而 browser_lead() 的 Host 与 hyper 的 :authority 同源于 URL authority，"
                            "故不会 400。但 h2-0.4.19 源码（frame/headers.rs:729/747）证实"
                            "显式 Host 会作为普通字段与 :authority 并列编码，真 Chrome h2 "
                            "只发 :authority → 这是 R1-a 引入的新非浏览器指纹，仍未修复；"
                            "且该探针用的是 Node 而非 reqwest，未捕获 Rust 客户端真实 HEADERS 帧。"
                            "h1.1 头序/Connection 判据一律不外推到 HPACK"))
'''
new_v29 = '''    else:
        out.append(v2_9_from_h2_headers(base, n))
'''
replace(old_v29, new_v29, "V2-9 block")

replace(
    '    ap.add_argument("--h2-inflight", default=None,\n'
    '                    help="R4: per-connection in-flight evidence JSON from an h2 "\n'
    '                         "capture (V3-5 only). Omit to keep original h1.1 behaviour.")\n',
    '    ap.add_argument("--h2-inflight", default=None,\n'
    '                    help="R4: per-connection in-flight evidence JSON from an h2 "\n'
    '                         "capture (V3-5 only). Omit to keep original h1.1 behaviour.")\n'
    '    ap.add_argument("--h2-headers", default=None,\n'
    '                    help="R5: decrypted HEADERS evidence JSON from the final binary "\n'
    '                         "over h2 (V2-9 only). Omit to keep R4 DEFERRED behaviour.")\n',
    'argparse',
)

replace(
    '    global ROLE, PEER, PEER_NOTE, CAPTURE_PROFILE, H2_INFLIGHT\n',
    '    global ROLE, PEER, PEER_NOTE, CAPTURE_PROFILE, H2_INFLIGHT, H2_HEADERS\n',
    'global declaration',
)

replace(
    '    H2_INFLIGHT = os.path.abspath(args.h2_inflight) if args.h2_inflight else None\n',
    '    H2_INFLIGHT = os.path.abspath(args.h2_inflight) if args.h2_inflight else None\n'
    '    H2_HEADERS = os.path.abspath(args.h2_headers) if args.h2_headers else None\n',
    'global assignment',
)

replace(
    '"ruler": "r4-20261121"',
    '"ruler": "r5-20261121"',
    'ruler metadata',
)

replace(
    '        "h2_inflight": H2_INFLIGHT}',
    '        "h2_inflight": H2_INFLIGHT,\n'
    '        "h2_headers": H2_HEADERS}',
    'metadata tail',
)

with DST.open("w", encoding="utf-8", newline="") as fh:
    fh.write(src)
print(DST)
