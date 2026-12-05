"""Compare TCP headers at both capture endpoints; no TLS decryption/body export."""
import collections
import json
import pathlib
import struct
import sys

root = pathlib.Path(sys.argv[1])

def pcap(path):
    data = path.read_bytes()
    assert data[:4] == b"\xd4\xc3\xb2\xa1"
    assert struct.unpack_from("<I", data, 20)[0] == 1
    offset = 24
    while offset + 16 <= len(data):
        sec, usec, length, original = struct.unpack_from("<IIII", data, offset)
        offset += 16
        yield sec + usec / 1e6, 1, data[offset:offset + length]
        offset += length

def pcapng(path):
    data = path.read_bytes()
    offset, interfaces = 0, []
    order = "<"
    while offset + 12 <= len(data):
        if data[offset:offset + 4] == b"\x0a\x0d\x0d\x0a":
            order = "<" if data[offset + 8:offset + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        kind, length = struct.unpack_from(order + "II", data, offset)
        assert length >= 12 and offset + length <= len(data)
        assert struct.unpack_from(order + "I", data, offset + length - 4)[0] == length
        block = data[offset + 8:offset + length - 4]
        if kind == 1:
            link = struct.unpack_from(order + "H", block)[0]
            resolution, options = 1e-6, 8
            while options + 4 <= len(block):
                code, size = struct.unpack_from(order + "HH", block, options)
                options += 4
                if code == 9 and size:
                    value = block[options]
                    resolution = 2 ** -(value & 127) if value & 128 else 10 ** -value
                if code == 0:
                    break
                options += (size + 3) & ~3
            interfaces.append((link, resolution))
        elif kind == 6:
            interface, high, low, size, original = struct.unpack_from(order + "IIIII", block)
            link, resolution = interfaces[interface]
            yield ((high << 32) | low) * resolution, link, block[20:20 + size]
        offset += length

def decode(source):
    flows = collections.defaultdict(list)
    for at, link, packet in source:
        if link == 1:
            if len(packet) < 34 or packet[12:14] != b"\x08\x00":
                continue
            ip = packet[14:]
        elif link in (101, 228):
            ip = packet
        else:
            raise ValueError(f"unsupported link {link}")
        if len(ip) < 40:
            continue
        if ip[0] >> 4 == 6:
            if ip[6] != 6: continue
            ihl=40; total=40+int.from_bytes(ip[4:6], "big")
        elif ip[0] >> 4 == 4:
            if ip[9] != 6: continue
            ihl=(ip[0]&15)*4; total=int.from_bytes(ip[2:4],"big")
        else: continue
        tcp = ip[ihl:total]
        if len(tcp) < 20:
            continue
        src, dst, seq, ack = struct.unpack_from("!HHII", tcp)
        if src != 8443 and dst != 8443:
            continue
        direction = "S>C" if src == 8443 else "C>S"
        port = dst if src == 8443 else src
        header = (tcp[12] >> 4) * 4
        row = dict(at=at, direction=direction, seq=seq, ack=ack, flags=tcp[13],
                   window=int.from_bytes(tcp[14:16], "big"), bytes=total - ihl - header)
        options = tcp[20:header]
        cursor = 0
        while cursor < len(options):
            kind = options[cursor]
            if kind == 0:
                break
            if kind == 1:
                cursor += 1
                continue
            if cursor + 2 > len(options) or options[cursor + 1] < 2:
                break
            size = options[cursor + 1]
            if kind == 8 and size == 10 and cursor + size <= len(options):
                row["tsval"], row["tsecr"] = struct.unpack_from("!II", options, cursor + 2)
            cursor += size
        flows[port].append(row)
    return flows

client = decode(pcapng(root / "client-physical.pcapng"))
server = decode(pcap(root / "capture-diagnostic/actual-front.pcap"))
def identity(rows):
    client_isn = next((r["seq"] for r in rows if r["direction"] == "C>S" and r["flags"] & 2), None)
    server_isn = next((r["seq"] for r in rows if r["direction"] == "S>C" and r["flags"] & 2), None)
    return (client_isn, server_isn) if client_isn is not None and server_isn is not None else None

server_index = {identity(rows): (port, rows) for port, rows in server.items() if identity(rows)}
matched = []
for port, rows in client.items():
    pair = identity(rows)
    if pair not in server_index:
        continue
    other_port, other = server_index[pair]
    matched.append(dict(client_port=port, server_port=other_port, isn=pair,
                        client=rows, server=other))
(root / "tcp-endpoints-v6.json").write_text(json.dumps(matched, indent=2))
print(json.dumps(dict(client_flows=len(client), server_flows=len(server),
                      matched=[dict(client_port=f["client_port"], server_port=f["server_port"],
                                    client_packets=len(f["client"]), server_packets=len(f["server"]),
                                    first_client_at=f["client"][0]["at"], first_server_at=f["server"][0]["at"])
                               for f in matched])))
