"""Audit header-in-flight concurrency from independently decoded H2 headers.

The input is the redacted output of the HPACK decoder, not HTTP/1 proxy logs.
An in-flight request lasts from its HEADERS to the first final response HEADERS
or RST_STREAM. This measures header concurrency, not completed body concurrency.
"""
import argparse
import collections
import hashlib
import json
import pathlib


def audit(headers, frames, start, end):
    pending = collections.defaultdict(set)
    seen = set()
    peaks = collections.defaultdict(int)
    timeline = []
    events = []
    for order, h in enumerate(headers):
        if h['direction'] == 'C>S' and ':method' in h['values']:
            events.append((h['at'], order, 'request', h['conn'], h['stream']))
        elif h['direction'] == 'S>C' and int(h['values'].get(':status', '0')) >= 200:
            events.append((h['at'], order, 'response', h['conn'], h['stream']))
    # Header timestamps can be shared with the RST on a single TCP read. The
    # original frame ordering is needed for a strict interleaving audit. Reject
    # a tie rather than silently sorting an invented HEADERS/RST order.
    for f in frames:
        if f['type'] == 3:
            assert not any(t == f['at'] and c == f['conn']
                           for t, _, _, c, s in events), 'ambiguous HEADERS/RST timestamp'
            events.append((f['at'], len(events), 'reset', f['conn'], f['stream']))
    for at, _, kind, conn, stream in sorted(events):
        key = (conn, stream)
        if kind == 'request':
            assert key not in seen, 'duplicate request stream'
            seen.add(key)
            pending[conn].add(stream)
        else:
            assert key in seen, 'response/reset without captured request'
            pending[conn].discard(stream)
        if start <= at <= end:
            peaks[conn] = max(peaks[conn], len(pending[conn]))
            timeline.append({'at': at, 'conn': conn, 'pending': len(pending[conn])})
    assert timeline, 'empty measurement window'
    return {'definition': 'request HEADERS to final response HEADERS/RST_STREAM',
            'window': [start, end], 'per_connection_peak': dict(peaks),
            'max_per_connection': max(peaks.values()),
            'window_events': len(timeline), 'request_streams': len(seen),
            'pending_at_capture_end': {c: sorted(v) for c, v in pending.items() if v},
            'threshold': '>=2 per connection',
            'status': 'PASS' if max(peaks.values()) >= 2 else 'FAIL',
            'limits': ['header concurrency only; does not prove body completion or TLS equivalence']}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=pathlib.Path)
    parser.add_argument('--start', type=float, required=True)
    parser.add_argument('--end', type=float, required=True)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    args = parser.parse_args()
    assert args.start < args.end
    header_path = args.capture / 'headers-redacted.json'
    frame_path = args.capture / 'h2-frames.jsonl'
    result = audit(json.loads(header_path.read_text(encoding='utf-8')),
                   [json.loads(s) for s in frame_path.read_text(encoding='utf-8').splitlines()],
                   args.start, args.end)
    result['inputs_sha256'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                              for p in (header_path, frame_path)}
    result['script_sha256'] = hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest()
    args.output.write_text(json.dumps(result, indent=2), encoding='utf-8')
    print(json.dumps(result))
    raise SystemExit(0 if result['status'] == 'PASS' else 1)
