"""Decode original client HTTP2 frames using independent HPACK decoder state.
Never infer concurrency from a response-head counter. Keep profile/version
differences visible; a Chromium-family match is not an Edge157/R4 pass.
"""
import base64
import collections
import hashlib
import json
import pathlib
import sys

ROOT=pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"tmp/tls-lab-20261109/python-deps"))
from hpack import Decoder

out=pathlib.Path(sys.argv[1])
def load(name):
    p=out/name
    return [json.loads(line) for line in p.read_text().splitlines()] if p.exists() else []
hellos=load("clienthello.jsonl")
frames=load("h2-frames.jsonl")
decoders={}
pending={}
headers=[]
for row in frames:
    conn=row["conn"]
    if row["type"] not in (1,9):continue
    data=base64.b64decode(row["payload"])
    key=(conn,row["stream"])
    if row["type"]==1:
        pad=data[0] if row["flags"]&8 else 0
        start=(1 if row["flags"]&8 else 0)+(5 if row["flags"]&32 else 0)
        data=data[start:len(data)-pad if pad else None]
        assert key not in pending,"overlapping header block"
        pending[key]=bytearray(data)
    else:
        assert key in pending,"continuation without HEADERS"
        pending[key].extend(data)
    if row["flags"]&4:
        block=bytes(pending.pop(key))
        decoder=decoders.setdefault(conn,Decoder(max_header_list_size=1024*1024))
        values=decoder.decode(block)
        headers.append(dict(conn=conn,label=row["label"],stream=row["stream"],
            hpack_bytes=len(block),hpack_sha256=hashlib.sha256(block).hexdigest(),
            names=[name for name,value in values],headers=values))
assert not pending,"truncated header blocks"
(out/"h2-headers-decoded.json").write_text(json.dumps(headers,indent=2))
def grease(x):
    return (x&0x0f0f)==0x0a0a and x>>8==(x&255)
samples=[]
for ch in hellos:
    if not (ch["label"].startswith("edge-") or ch["label"].startswith("curl-") or ch["label"].startswith("wreq-") or ch["label"].startswith("product-")):
        continue
    ff=[f for f in frames if f["conn"]==ch["conn"]]
    hh=next((h for h in headers if h["conn"]==ch["conn"]),None)
    settings=next((f["settings"] for f in ff if f["type"]==4 and not f["flags"]&1),None)
    window=next((f["increment"] for f in ff if f["type"]==8 and f["stream"]==0),None)
    samples.append(dict(label=ch["label"],conn=ch["conn"],
        handshake_bytes=ch["handshake_bytes"],extension_count=len(ch["extensions"]),
        grease_ciphers=ch["grease_ciphers"],grease_extensions=ch["grease_extensions"],
        pq_11ec=ch["pq_11ec"],alpn=ch["alpn"],
        ciphers_without_grease=[x for x in ch["ciphers"] if not grease(x)],
        extension_set_without_grease=sorted(x for x in ch["extensions"] if not grease(x)),
        groups_without_grease=[x for x in ch["groups"] if not grease(x)],
        initial_h2_settings=settings,initial_connection_window_increment=window,
        initial_header_names=hh["names"] if hh else None,
        initial_hpack_bytes=hh["hpack_bytes"] if hh else None,
        user_agent=next((v for k,v in hh["headers"] if k=="user-agent"),None) if hh else None))
baseline=next(s for s in samples if s["label"].startswith("edge-") and s["initial_h2_settings"] is not None)
for sample in samples:
    if sample["initial_h2_settings"] is None:continue
    sample["matches_edge_sample"]={key:sample[key]==baseline[key] for key in (
        "ciphers_without_grease","extension_set_without_grease","groups_without_grease",
        "initial_h2_settings","initial_connection_window_increment")}
    order=lambda names:[n for n in names if n.startswith(":")]
    sample["matches_edge_sample"]["pseudo_header_order"]=order(sample["initial_header_names"])==order(baseline["initial_header_names"])
result=dict(kind="original-ClientHello-and-HTTP2-frames-no-nginx-translation",
    samples=samples,decoded_header_blocks=len(headers),profile_gate="NOT_FULL_R4_ACCEPTANCE",
    limitations=["Browser is actual Edge157; candidate is independently authored observed Edge157 TLS/H2, without wreq-util presets. No ordinary-header or product WS parity claimed.",
        "Lab leaf is pinned only in throwaway browser; candidate trust and hostname negatives checked separately.",
        "HTTP2 SETTINGS and ordered header blocks are direct bytes; no original production HPACK claim.",
        "Length depends on SNI, ECH/GREASE randomness, tickets and profile; JA3 uniqueness is not a pass criterion."])
(out/"comparison.json").write_text(json.dumps(result,indent=2))
print(json.dumps(dict(samples=len(samples),decoded_header_blocks=len(headers),
    candidates=[{k:s[k] for k in ("label","handshake_bytes","extension_count","grease_extensions","pq_11ec","matches_edge_sample")}
        for s in samples if "matches_edge_sample" in s]),indent=2))
