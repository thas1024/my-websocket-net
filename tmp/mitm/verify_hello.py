#!/usr/bin/env python3
# 独立复核：从原始 handshake 字节解析 ClientHello，不依赖 clienthello.jsonl
import struct, os, hashlib

D = "out/"
GREASE = {0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
          0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa}

def parse(path):
    b = open(path, "rb").read()
    # 该文件是 handshake 消息本体（从 type 0x01 开始），不含 TLS 记录头
    hs = b
    assert hs[0] == 0x01, "not client_hello"
    hl = int.from_bytes(hs[1:4], "big")
    p = 4
    ver = hs[p:p + 2].hex(); p += 2
    p += 32
    sid_len = hs[p]; p += 1 + sid_len
    cs_len = int.from_bytes(hs[p:p + 2], "big"); p += 2
    ciphers = [int.from_bytes(hs[p + i:p + i + 2], "big") for i in range(0, cs_len, 2)]
    p += cs_len
    cm_len = hs[p]; p += 1 + cm_len
    ext_total = int.from_bytes(hs[p:p + 2], "big"); p += 2
    exts = []
    end = p + ext_total
    while p < end:
        et = int.from_bytes(hs[p:p + 2], "big")
        el = int.from_bytes(hs[p + 2:p + 4], "big")
        exts.append((et, el)); p += 4 + el
    return b, ver, ciphers, [e for e, _ in exts], exts, len(b)

for f in sorted(os.listdir(D)):
    if not f.startswith("hello-"):
        continue
    b, ver, ciphers, ext, exts, hl = parse(D + f)
    grease_c = [hex(c) for c in ciphers if c in GREASE]
    grease_e = [hex(e) for e in ext if e in GREASE]
    print("%s  handshake=%dB  ver=%s  ciphers=%d  ext=%d" % (f, hl, ver, len(ciphers), len(ext)))
    print("   ciphers:", [hex(c) for c in ciphers])
    print("   ext order:", ext)
    print("   GREASE in ciphers:", grease_c, " GREASE in exts:", grease_e)
    print("   0x00ff(SCSV) present:", 0x00ff in ciphers, " 0x41(PSK) present:", 0x41 in ext)
    print("   ext sizes:", exts)
    print("   md5(raw):", hashlib.md5(b).hexdigest())
