"""Read-only HTTP/1.1 timing on the captured nginx-to-Hub leg.

No request credentials or bodies are exported. This cannot observe original h2
header order or infer a client-side send time from a server-side arrival time.
"""
import bisect
import collections
import json
import pathlib
import struct
import sys

root = pathlib.Path(sys.argv[1])
raw = (root / "upstream-loopback.pcap").read_bytes()
assert raw[:4] == b"\xd4\xc3\xb2\xa1"
assert struct.unpack_from("<I", raw, 20)[0] == 1
chunks = collections.defaultdict(list)
offset = 24
while offset + 16 <= len(raw):
    sec, usec, length, original = struct.unpack_from("<IIII", raw, offset)
    offset += 16
    packet = raw[offset:offset + length]
    offset += length
    assert length == original
    if len(packet) < 54 or packet[12:14] != b"\x08\x00":
        continue
    ip = packet[14:]
    if ip[9] != 6:
        continue
    assert not (int.from_bytes(ip[6:8], "big") & 0x3fff)
    tcp = ip[(ip[0] & 15) * 4:int.from_bytes(ip[2:4], "big")]
    source, destination, seq = struct.unpack_from("!HHI", tcp)
    payload = tcp[(tcp[12] >> 4) * 4:]
    if payload:
        chunks[(source, destination)].append((seq, sec + usec / 1e6, payload))

def assemble(rows):
    rows.sort(key=lambda row: (row[0], row[1]))
    expected = rows[0][0]
    data = bytearray()
    ends, times = [], []
    for seq, at, payload in rows:
        if seq > expected:
            return None
        overlap = expected - seq
        if overlap >= len(payload):
            continue
        payload = payload[overlap:]
        data.extend(payload)
        expected += len(payload)
        ends.append(len(data))
        times.append(at)
    return bytes(data), ends, times

def messages(assembled, request):
    data, ends, times = assembled
    def at(pos):
        return times[bisect.bisect_left(ends, pos + 1)]
    result = []
    pos = 0
    while pos < len(data):
        end = data.find(b"\r\n\r\n", pos)
        if end < 0:
            break
        lines = data[pos:end].split(b"\r\n")
        parts = lines[0].decode("ascii", "replace").split()
        if len(parts) < 3 or (request and parts[0] not in ("GET", "POST")):
            break
        if not request and not parts[0].startswith("HTTP/"):
            break
        headers = {}
        for line in lines[1:]:
            name, separator, value = line.partition(b":")
            if separator:
                headers[name.lower()] = value.strip().lower()
        body = end + 4
        row = dict(start=at(pos), head=at(body - 1), complete=None)
        if request:
            row.update(method=parts[0], path=parts[1].split("?", 1)[0])
        else:
            row["status"] = int(parts[1])
            if 100 <= row["status"] < 200 and row["status"] != 101:
                pos = body
                continue
        if not request and (headers.get(b"content-type", b"").startswith(b"text/event-stream")
                            or row["status"] == 101):
            result.append(row)
            break
        if b"chunked" in headers.get(b"transfer-encoding", b""):
            cursor = body
            while True:
                line_end = data.find(b"\r\n", cursor)
                if line_end < 0:
                    cursor = None
                    break
                size = int(data[cursor:line_end].split(b";", 1)[0], 16)
                cursor = line_end + 2
                if size == 0:
                    trailer_end = data.find(b"\r\n\r\n", cursor)
                    if data[cursor:cursor + 2] == b"\r\n":
                        cursor += 2
                    elif trailer_end >= 0:
                        cursor = trailer_end + 4
                    else:
                        cursor = None
                    break
                if cursor + size + 2 > len(data):
                    cursor = None
                    break
                assert data[cursor + size:cursor + size + 2] == b"\r\n"
                cursor += size + 2
            finish = cursor
        elif b"content-length" in headers:
            finish = body + int(headers[b"content-length"])
        elif request or row.get("status") in (204, 304):
            finish = body
        else:
            result.append(row)
            break
        if finish is None or finish > len(data):
            result.append(row)
            break
        row.update(complete=at(finish - 1), wire_bytes=finish - pos)
        result.append(row)
        pos = finish
    return result

rows, audits = [], []
for key, data in chunks.items():
    source, destination = key
    if destination != 18443:
        continue
    request = assemble(data)
    response = assemble(chunks.get((destination, source), [])) if (destination, source) in chunks else None
    if request is None or response is None:
        audits.append(dict(port=source, excluded="sequence gap or no response direction"))
        continue
    requests, responses = messages(request, True), messages(response, False)
    audits.append(dict(port=source, requests=len(requests), responses=len(responses)))
    for index, req in enumerate(requests):
        row = dict(port=source, index=index, request=req)
        if index < len(responses):
            reply = responses[index]
            row["response"] = reply
            row["head_latency_seconds"] = reply["head"] - req["start"]
        rows.append(row)
result = dict(requests=rows, stream_audit=audits,
              limitations="Translated HTTP/1.1 server leg only; no credentials/body export or original h2 inference.")
(root / "upstream-timing.json").write_text(json.dumps(result, indent=2))
print(json.dumps(dict(requests=len(rows), slowest=sorted(
    (row for row in rows if "head_latency_seconds" in row),
    key=lambda row: row["head_latency_seconds"], reverse=True)[:5])))
