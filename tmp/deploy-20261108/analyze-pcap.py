"""Read tcpdump Ethernet pcap; reassemble TCP before framing TLS (no decryption).
Only complete TLS streams starting with a captured handshake are used.
Retransmits are removed; sequence gaps invalidate the affected direction.
TLS 1.3 outer type 23 includes encrypted handshake and is labelled accordingly.
"""
import collections
import hashlib
import ipaddress
import json
import math
import pathlib
import statistics
import struct
import sys

root = pathlib.Path(sys.argv[1])
data = (root / "actual-front.pcap").read_bytes()
magic = data[:4]
assert magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"), "classic microsecond pcap required"
order = "<" if magic[0] == 0xd4 else ">"
assert struct.unpack_from(order + "I", data, 20)[0] == 1, "Ethernet pcap required"
phases = json.loads((root / "phases.json").read_text(encoding="utf-8-sig"))
streams = collections.defaultdict(list)
offset, packets = 24, 0
while offset + 16 <= len(data):
    sec, usec, size, orig = struct.unpack_from(order + "IIII", data, offset)
    offset += 16
    packet = data[offset:offset+size]
    offset += size
    packets += 1
    assert size == orig, "snaplen truncated packet"
    if len(packet) < 34:
        continue
    ethertype = struct.unpack_from("!H", packet, 12)[0]
    base = 14
    if ethertype == 0x8100:
        ethertype = struct.unpack_from("!H", packet, 16)[0]
        base = 18
    if ethertype != 0x800:
        continue
    ip = packet[base:]
    if ip[9] != 6:
        continue
    assert not (struct.unpack_from("!H", ip, 6)[0] & 0x3fff), "IP fragmentation unsupported"
    ihl = (ip[0] & 15) * 4
    src, dst = str(ipaddress.ip_address(ip[12:16])), str(ipaddress.ip_address(ip[16:20]))
    tcp = ip[ihl:struct.unpack_from("!H", ip, 2)[0]]
    sport, dport, seq = struct.unpack_from("!HHI", tcp)
    if sport != 8443 and dport != 8443:
        continue
    payload = tcp[(tcp[12] >> 4)*4:]
    if not payload:
        continue
    key = (src, sport, dst, dport)
    streams[key].append((seq, sec + usec/1e6, payload))

def phase(t):
    return next((p["name"] for p in phases if p["start"] <= t < p["end"]), "outside")

def hello(b):
    if len(b) < 4 or b[0] != 1:
        return None
    length = int.from_bytes(b[1:4], "big")
    if len(b) < length + 4:
        return None
    b = b[4:length+4]
    pos = 34
    pos += 1 + b[pos]
    n = int.from_bytes(b[pos:pos+2], "big")
    pos += 2
    ciphers = [int.from_bytes(b[x:x+2], "big") for x in range(pos, pos+n, 2)]
    pos += n
    pos += 1 + b[pos]
    n = int.from_bytes(b[pos:pos+2], "big")
    pos += 2
    end, extensions, groups, shares, alpn = pos+n, [], [], [], []
    sni = None
    while pos+4 <= end:
        kind, size = struct.unpack_from("!HH", b, pos)
        pos += 4
        value = b[pos:pos+size]
        pos += size
        extensions.append(kind)
        if kind == 0:
            sni = value[5:5+int.from_bytes(value[3:5], "big")].decode(errors="replace")
        if kind == 10:
            groups = [int.from_bytes(value[x:x+2], "big") for x in range(2, len(value), 2)]
        if kind == 51:
            p = 2
            while p+4 <= len(value):
                group, size = struct.unpack_from("!HH", value, p)
                shares.append(group)
                p += size + 4
        if kind == 16:
            p = 2
            while p < len(value):
                size = value[p]
                alpn.append(value[p+1:p+1+size].decode())
                p += size+1
    grease = lambda v: (v & 0x0f0f) == 0x0a0a and v >> 8 == (v & 255)
    return dict(handshake_bytes=length+4, sni=sni, cipher_count=len(ciphers),
                extension_count=len(extensions), extensions=extensions, alpn=alpn,
                groups=groups, key_share_groups=shares,
                grease_ciphers=any(map(grease, ciphers)),
                grease_extensions=any(map(grease, extensions)), pq_11ec=0x11ec in shares)

records, hellos, audits = [], [], []
for key, chunks in streams.items():
    chunks.sort(key=lambda x: x[0])
    expect = chunks[0][0]
    pending, spans, stream = bytearray(), [], bytearray()
    gaps, duplicate = [], 0
    for seq, t, payload in chunks:
        if seq > expect:
            gaps.append(dict(expected=expect, actual=seq, bytes=seq-expect))
            break
        overlap = expect-seq
        if overlap >= len(payload):
            duplicate += len(payload)
            continue
        duplicate += overlap
        payload = payload[overlap:]
        stream.extend(payload)
        expect += len(payload)
        spans.append((len(stream), t))
    direction = "C>S" if key[3] == 8443 else "S>C"
    conn = "%s:%s" % (key[:2] if direction == "C>S" else key[2:])
    audit = dict(conn=conn, direction=direction, bytes=len(stream), gaps=gaps,
                 duplicate_bytes_removed=duplicate, first_bytes=stream[:5].hex())
    audits.append(audit)
    if gaps or len(stream) < 5 or stream[0] not in (20, 21, 22, 23) or stream[1] != 3:
        audit["excluded"] = "gap or mid-record capture"
        continue
    p, span_index, handshake = 0, 0, bytearray()
    while p+5 <= len(stream):
        typ, version, n = struct.unpack_from("!BHH", stream, p)
        assert typ in (20, 21, 22, 23) and 0x0300 <= version <= 0x0303, "bad TLS framing"
        if p+5+n > len(stream):
            audit["trailing_incomplete_record_bytes"] = len(stream)-p
            break
        while spans[span_index][0] < p+5+n:
            span_index += 1
        t = spans[span_index][1]
        row = dict(conn=conn, direction=direction, time=t, phase=phase(t),
                   outer_type=typ, record_bytes=n)
        records.append(row)
        if direction == "C>S" and typ == 22:
            handshake.extend(stream[p+5:p+5+n])
            ch = hello(handshake)
            if ch and not any(x["conn"] == conn for x in hellos):
                hellos.append(dict(conn=conn, time=t, phase=phase(t), **ch))
        p += 5+n

matched_connections = {h["conn"] for h in hellos if h.get("sni") == "wsnet.thas.cc"}
unmatched_record_count = sum(r["conn"] not in matched_connections for r in records)
records = [r for r in records if r["conn"] in matched_connections]
summary = []
for profile in phases:
    rr = [r for r in records if r["phase"] == profile["name"]]
    stats = {}
    for direction in ("C>S", "S>C"):
        selected = [r for r in rr if r["direction"] == direction and r["outer_type"] == 23]
        counts = collections.Counter(r["record_bytes"] for r in selected)
        n = len(selected)
        stats[direction] = dict(records=n, ciphertext_bytes=sum(k*v for k,v in counts.items()),
            distinct_lengths=len(counts), most_common=counts.most_common(10),
            entropy_bits=-sum((v/n)*math.log2(v/n) for v in counts.values()) if n else None,
            top3_fraction=sum(v for _,v in counts.most_common(3))/n if n else None)
    gap_rows = []
    for conn in sorted(set(r["conn"] for r in rr)):
        tt = sorted(r["time"] for r in rr if r["conn"] == conn)
        if len(tt) > 1:
            a,b = max(zip(tt,tt[1:]), key=lambda pair: pair[1]-pair[0])
            gap_rows.append(dict(conn=conn, max_gap_seconds=b-a, before=a, after=b))
    summary.append(dict(**profile, tls_outer_type23=stats, per_connection_observed_gaps=gap_rows,
                        clienthellos=[h for h in hellos if h["phase"] == profile["name"]]))
result = dict(pcap_sha256=hashlib.sha256(data).hexdigest(), packets=packets, stream_audit=audits,
              matched_connections=sorted(matched_connections), unmatched_records_excluded=unmatched_record_count,
              phases=summary, limitations=["Passive TLS only; type 23 includes encrypted TLS1.3 handshake.",
              "No HTTP headers/HPACK decryption; no full three-view verdict.",
              "Only within-window observed record gaps, no boundary silence imputation.",
              "IPv4 Ethernet only; TCP sequence wrap and IP fragments unsupported and checked."])
(root/"tls-records.jsonl").write_text("".join(json.dumps(r)+"\n" for r in records))
(root/"passive-analysis.json").write_text(json.dumps(result, indent=2))
print(json.dumps(dict(packets=packets, streams=len(streams), hellos=len(hellos),
                     excluded=sum("excluded" in a for a in audits))))
