"""Strict structural check; never declares complete R4/product acceptance."""
import hashlib
import json
import pathlib
import sys
import tomllib

out = pathlib.Path(sys.argv[1])
load = lambda name: json.loads((out / name).read_text(encoding='utf-8'))
lines = lambda name: [json.loads(s) for s in (out / name).read_text(encoding='utf-8').splitlines()]
hello = lines('clienthello.jsonl')
negotiated = {r['conn']: r for r in lines('negotiated.jsonl')}
completed = [r for r in hello if r['conn'] in negotiated]
grease = lambda x: (x & 0x0f0f) == 0x0a0a and x >> 8 == x & 255
def shape(row):
    return {'ciphers': [x for x in row['ciphers'] if not grease(x)],
            'groups': [x for x in row['groups'] if not grease(x)],
            'extensions': sorted(x for x in row['extensions'] if not grease(x)),
            'alpn': row['alpn']}

checks = []
for label, protocol, resumed in [('HTTP-fresh', 'h2', False),
                                  ('WSS-fresh', 'http/1.1', False),
                                  ('WSS-resumed', 'http/1.1', True)]:
    def select(prefix):
        return [r for r in completed if r['label'].startswith(prefix)
                and negotiated[r['conn']]['alpn'] == protocol
                and (41 in r['extensions']) == resumed]
    browser, candidate = select('edge-'), select('wreq-')
    assert len(browser) >= 3 and candidate, f'{label}: missing reference/candidate'
    reference = shape(browser[0])
    assert all(shape(r) == reference for r in browser), f'{label}: baseline structural variation'
    assert all(shape(r) == reference for r in candidate), f'{label}: structural mismatch'
    assert all(r['grease_ciphers'] and r['grease_extensions'] and r['pq_11ec'] for r in candidate)
    checks.append({'profile': label, 'browser_N': len(browser), 'candidate_N': len(candidate),
                   'structural_match': True, 'browser_bytes': [r['handshake_bytes'] for r in browser],
                   'candidate_bytes': [r['handshake_bytes'] for r in candidate],
                   'length_distribution_status': 'NOT_ADJUDICATED',
                   'extensions_including_grease': len(candidate[0]['extensions'])})
comparison = load('comparison.json')
h2 = [s for s in comparison['samples'] if s['label'].startswith('wreq-') and s['initial_h2_settings'] is not None]
assert len(h2) >= 3 and all(all(s['matches_edge_sample'].values()) for s in h2), 'H2 structure differs'
local, remote = load('wreq-local.log'), load('wreq-real-hub.log')
assert local['passed'] and remote['passed']
for result in (local, remote):
    gets = [c for c in result['checks'] if c['name'] == 'get']
    assert len(gets) == 3 and len({c['sha256'] for c in gets}) == 1
    for check in result['checks']:
        if check['name'] == 'get':
            assert check['status'] == 200 and check['version'] == 'HTTP/2.0' and check['bytes'] > 0
        else:
            assert check['passed'] is True
assert any(c['name'] == 'wreq_upgrade_existing_tungstenite' for c in local['checks'])
root = pathlib.Path(__file__).resolve().parents[2]
packages = tomllib.loads((root / 'tools/tls-persona-lab/Cargo.lock').read_text(encoding='utf-8'))['package']
assert not any(p['name'] == 'wreq-util' for p in packages)
assert hashlib.sha256((root / 'Cargo.lock').read_bytes()).hexdigest() == '15fe832776c68d8ee50938b646a1b9cb7cc1bf93445ab99b42f2de55222d0338'
result = {'isolated_structural_and_behavioral_checks': 'PASS', 'checks': checks,
          'h2_samples': len(h2), 'behavioral_checks': len(local['checks']),
          'wreq_util_in_dependency_tree': False,
          'full_R4_product_acceptance': 'NOT_PASSED',
          'limits': ['Edge157 reference, not Google Chrome distribution equivalence',
                     'ordinary request headers/HPACK policy, deployed product, and product WS accounting not validated',
                     'length distributions recorded without changing existing R4 thresholds'],
          'source_sha256': {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
                            for p in sorted((root/'tools/tls-persona-lab').rglob('*'))
                            if p.is_file() and '__pycache__' not in p.parts},
          'raw_sha256': {name: hashlib.sha256((out/name).read_bytes()).hexdigest()
                         for name in ['clienthello.jsonl','h2-frames.jsonl','negotiated.jsonl','ws-events.jsonl']}}
(out/'structural-verification.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
print(json.dumps({k: result[k] for k in ['isolated_structural_and_behavioral_checks','checks','h2_samples','behavioral_checks','full_R4_product_acceptance']}))
