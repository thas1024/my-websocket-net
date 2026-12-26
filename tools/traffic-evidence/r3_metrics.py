"""Audit existing reports offline. No individual check grants release approval."""
import argparse
import collections
import hashlib
import json
import math
from pathlib import Path
import sys
import unicodedata


LEDGER = Path(__file__).resolve().with_name('v3-1-reviews.json')
INPUTS = ('business-curl-v2.json', 'tls-metrics.json', 'request-audit.json')
MINIMUM_BITS = 4
UNSUPPORTED_EXIT = 3
# The two reference results contradict the premise of the old minimum. A new
# decision must explicitly address the existing finding, not discard it.
PRIOR_BASIS = '487352a15be519f495328d4aa948ad07e99f6f0633edda7c85b5fb759c9d3c81'
PRIOR_PATH = Path(__file__).resolve().parents[2] / 'tmp/r8-work/p0prime-entropy-evidence.md'


def require(condition, message):
    # These are input checks. They must still run under python -O.
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def decode(data):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), 'duplicate JSON field')
        return obj

    def invalid(value):
        raise ValueError(f'invalid JSON number: {value}')

    return json.loads(data, object_pairs_hook=unique, parse_constant=invalid)


def record(directory, name, expected):
    data = (directory / name).read_bytes()
    require(digest(data) == expected, f'{name} digest mismatch')
    obj = decode(data)
    require(isinstance(obj, dict) and obj.get('id') == 'V3-1', f'invalid {name} scope')
    return obj


def required_text(obj, field):
    value = obj.get(field)
    require(isinstance(value, str) and any(c.isalnum() for c in value), f'missing {field}')
    return value


def actor_id(obj, field):
    value = unicodedata.normalize('NFKC', required_text(obj, field)).casefold()
    require(all(c.isalnum() or c in '._/:@+-' for c in value), f'invalid {field} identifier')
    return value


def check_rule():
    """The rule can be audited before any candidate or TEST is available."""
    prior = PRIOR_PATH.read_bytes().replace(b'\r\n', b'\n')
    require(digest(prior) == PRIOR_BASIS, 'historical rule evidence changed')
    data = LEDGER.read_bytes()
    ledger = decode(data)
    require(isinstance(ledger, dict) and isinstance(ledger.get('reviews'), dict),
            'invalid audit ledger')
    rule_hash = ledger['rule_sha256']
    result = dict(minimum_bits=MINIMUM_BITS, prior_basis_sha256=PRIOR_BASIS,
                  ledger_sha256=digest(data), rule_sha256=rule_hash)
    if rule_hash is None:
        return dict(result, rule_status='RULE_CONFLICT',
                    reason='The two archived references do not support the minimum. '
                           'Resolve the rule before repeating candidate checks.'), {}
    rule = record(LEDGER.parent, 'v3-1-rule.json', rule_hash)
    require(rule.get('prior_basis_sha256') == PRIOR_BASIS and
            rule.get('minimum_bits') == MINIMUM_BITS,
            'rule does not address the prior finding at the original minimum')
    rationale = required_text(rule, 'rationale')
    if rule.get('decision') == 'UNSUPPORTED':
        # This resolves the rule review only. No candidate approval applies.
        return dict(result, rule_status='UNSUPPORTED', reason=rationale), {}
    require(rule.get('decision') == 'SUPPORTED', 'unknown rule decision')
    return dict(result, rule_status='SUPPORTED'), ledger['reviews']


def _assess_v31(metric, decision, candidate=None, directory=None, inputs=None):
    """Only the auditor's checkout can supply trust anchors."""
    rule, reviews = decision
    result = dict(metric, **rule)

    def pending(code, reason):
        return dict(result, status='DEFERRED', blocker=code, reason=reason)

    if rule['rule_status'] == 'UNSUPPORTED':
        return pending('RULE_UNSUPPORTED', rule['reason'])
    if candidate is not None:
        with candidate.open('rb') as program:
            result['candidate_sha256'] = hashlib.file_digest(program, 'sha256').hexdigest()
    if rule['rule_status'] == 'RULE_CONFLICT':
        return pending(rule['rule_status'], rule['reason'])
    if candidate is None:
        return pending('MISSING_CANDIDATE', 'Identify the exact executable under review.')
    if not inputs or directory is None:
        return pending('MISSING_EVIDENCE', 'No candidate evidence was supplied.')

    review_hash = reviews.get(result['candidate_sha256'])
    if not review_hash:
        return pending('MISSING_REVIEW', 'No approved review for this executable.')
    review = record(directory, 'REVIEW.json', review_hash)
    test = record(directory, 'TEST.json', review['test_sha256'])
    require(test.get('rule_sha256') == rule['rule_sha256'] and test.get('role') == 'subject' and
            test.get('candidate_sha256') == result['candidate_sha256'] and
            test.get('inputs_sha256') == inputs, 'TEST does not cover this rule, program and evidence')
    actors = {actor_id(test, 'developer'), actor_id(test, 'tester'), actor_id(review, 'reviewer')}
    require(len(actors) == 3, 'TEST and REVIEW must be independent of each other and development')
    result.update(test_sha256=review['test_sha256'], review_sha256=review_hash)
    verdicts = [test.get('status'), review.get('status')]
    require(all(v in ('PASS', 'FAIL', 'DEFERRED') for v in verdicts), 'invalid verdict')
    if 'FAIL' in verdicts:
        return dict(result, status='FAIL', reason='TEST or REVIEW rejected the evidence.')
    if result['observed_uplink_tls_entropy_bits'] < MINIMUM_BITS:
        return dict(result, status='FAIL', reason='Observation below the approved minimum.')
    if 'DEFERRED' in verdicts:
        return pending('REVIEW_PENDING', 'TEST or REVIEW remains deferred.')
    return dict(result, status='PASS')


def entropy(values):
    count=collections.Counter(values)
    return -sum(n/len(values)*math.log2(n/len(values)) for n in count.values()) if values else None


def _measure(business, tls, http):
    require(business['passed'] is True and isinstance(business['events'], list)
            and len(business['events']) == 41,
            'need successful full business window')
    start,end=business['started'],business['ended']
    require(all(type(t) in (int, float) and math.isfinite(t) for t in (start, end))
            and end-start >= 120 and tls['window'] == [start,end], 'capture/window mismatch')
    require(tls['unsupported_packets']==0, 'unsupported packets')
    require(tls['flows'] and all(not f['gaps'] and not f['error'] and not f['trailing_bytes']
                                 for f in tls['flows']), 'incomplete TLS evidence')
    require(not any(r['kind']=='http_parse_error' for r in http), 'HTTP parse errors')
    up=[n for f in tls['flows'] if f['direction']=='up' for n in f['records']]
    down=[n for f in tls['flows'] if f['direction']=='down' for n in f['records']]
    require(up and down, 'missing TLS direction')
    require(all(type(n) is int and n >= 0 for n in up + down), 'invalid record length')
    requests=[r for r in http if r['kind']=='request' and r['method']=='POST'
              and start<=r['at']<=end and 'Chrome/' in r.get('ua','')]
    bodies=[]
    for request in requests:
        ends=[r for r in http if r['conn']==request['conn'] and r['message']==request['message']
              and r['kind']=='body_end']
        require(len(ends)==1, 'missing or duplicate request completion')
        size = ends[0]['bytes']
        require(type(size) is int and size >= 0, 'invalid body length')
        bodies.append(size)
    require(len(bodies)>=20, 'insufficient POST samples')
    up_count=collections.Counter(up);top3=sum(n for _,n in up_count.most_common(3))/len(up)
    big=[n for n in down if n>5120]
    observation = {'id':'V3-1', 'observed_uplink_tls_entropy_bits':entropy(up), 'N':len(up)}
    metrics=[observation,
             {'id':'V3-2','status':'PASS' if top3<=.60 else 'FAIL','value':top3,'threshold':'<=0.60','unit':'uplink TLS record lengths','N':len(up)},
             {'id':'V3-3','status':'PASS' if len(set(bodies))>=20 else 'FAIL','value':len(set(bodies)),
              'threshold':'>=20','unit':'distinct complete POST body lengths','N':len(bodies)},
             {'id':'V3-4','status':'PASS' if len(big)>=6 and sum(big)>=102400 and max(down)>=8000 else 'FAIL',
              'value':{'records_over_5120':len(big),'bytes':sum(big),'peak':max(down)},
              'threshold':'>=6 records over5120, sum>=102400, peak>=8000','unit':'downlink TLS record lengths','N':len(down)}]
    return {'capture_profile':'active','workload':business.get('driver'),'window':[start,end],'metrics':metrics,
            'post_body_entropy_bits_observed':entropy(bodies),'whole_R3':'NOT_CLOSED',
            'limits':['POST body entropy is not TLS record entropy','no cross-window or cross-profile PASS aggregation',
                      'H2 concurrency is audited separately from original HEADERS; no natural reconnect samples manufactured']}


def evaluate(business, tls, http):
    """Ordinary diagnostics report V3-1 without judging a historical rule."""
    result = _measure(business, tls, http)
    result['metrics'][0].update(status='OBSERVED', blocking=False)
    return result


def audit(directory, candidate):
    if candidate is not None:
        # Only the explicit historical check consults the original decision.
        decision = check_rule()
        if directory is None or decision[0]['rule_status'] == 'UNSUPPORTED':
            metric = _assess_v31({'id': 'V3-1'}, decision, candidate)
            return {'metrics': [metric], 'whole_R3': 'NOT_CLOSED'}
    require(directory is not None, 'missing report directory')
    # Hash and parse the same bytes, even if a source path changes later.
    data = {name: (directory / name).read_bytes() for name in INPUTS}
    hashes = {name: digest(raw) for name, raw in data.items()}
    measure = evaluate if candidate is None else _measure
    result = measure(*(decode(data[name]) for name in INPUTS))
    result['inputs_sha256'] = hashes
    if candidate is not None:
        result['metrics'][0] = _assess_v31(result['metrics'][0], decision, candidate, directory, hashes)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture', type=Path, nargs='?')
    parser.add_argument('--output', type=Path)
    checks = parser.add_mutually_exclusive_group()
    checks.add_argument('--check-rule', action='store_true', help='audit the historical rule only')
    checks.add_argument('--check-v31', type=Path, metavar='PROGRAM',
                        help='audit an exact binary under the historical rule')
    args = parser.parse_args()
    if args.check_rule:
        if args.capture is not None:
            parser.error('--check-rule does not read candidate evidence')
        rule, _ = check_rule()
        result = dict(rule, scope='V3-1 rule')
    else:
        if args.capture is None and args.check_v31 is None:
            parser.error('supply a report directory, --check-rule or --check-v31 PROGRAM')
        result = audit(args.capture, args.check_v31)
    result['script_sha256'] = digest(Path(__file__).read_bytes())
    if args.output:
        with args.output.open('x', encoding='utf-8') as output:
            json.dump(result, output, indent=2)
    print(json.dumps(result))
    if args.check_rule or args.check_v31:
        status = result['rule_status'] if args.check_rule else result['metrics'][0]['rule_status']
        if status == 'UNSUPPORTED':
            return UNSUPPORTED_EXIT
    if args.check_rule:
        return 0 if result['rule_status'] == 'SUPPORTED' else 2
    if any(m['status']=='FAIL' for m in result['metrics']):
        return 1
    if args.check_v31 and result['metrics'][0]['status'] != 'PASS':
        return 2
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, OverflowError) as exc:
        sys.exit(f'invalid evidence: {exc}')
