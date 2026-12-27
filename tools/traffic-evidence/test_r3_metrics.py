import importlib.util,pathlib,unittest
import json
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('r3',pathlib.Path(__file__).with_name('r3_metrics.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class Guard(unittest.TestCase):
    def fixture(self):
        business={'passed':True,'started':0,'ended':120,'events':[{} for _ in range(41)]}
        tls={'window':[0,120],'unsupported_packets':0,'flows':[
            {'direction':'up','records':[1000]*30,'gaps':[],'error':None,'trailing_bytes':0},
            {'direction':'down','records':[16384]*7,'gaps':[],'error':None,'trailing_bytes':0}]}
        http=[]
        for i in range(20):
            http.extend([{'at':i+1,'conn':'c','message':i,'kind':'request','method':'POST','ua':'Chrome/156.0'},
                         {'at':i+1,'conn':'c','message':i,'kind':'body_end','bytes':100+i}])
        return business,tls,http
    def test_diverse_POST_does_not_hide_fixed_TLS_sizes(self):
        result=m.evaluate(*self.fixture());states={x['id']:x['status'] for x in result['metrics']}
        self.assertEqual(states['V3-2'], 'FAIL')
        self.assertEqual(states['V3-3'], 'PASS')
        self.assertEqual(states['V3-1'], 'OBSERVED')
        self.assertIs(result['metrics'][0]['blocking'], False)
        self.assertEqual(result['whole_R3'], 'NOT_CLOSED')
    def test_mismatched_window_and_truncated_TLS_are_rejected(self):
        b,t,h=self.fixture();t['window']=[1,120]
        with self.assertRaises(ValueError):m.evaluate(b,t,h)
        b,t,h=self.fixture();t['flows'][0]['trailing_bytes']=1
        with self.assertRaises(ValueError):m.evaluate(b,t,h)
    def test_empty_POST_and_duplicate_completion_are_rejected(self):
        b,t,h=self.fixture()
        with self.assertRaises(ValueError):m.evaluate(b,t,[])
        h.append(dict(h[1]))
        with self.assertRaises(ValueError):m.evaluate(b,t,h)

    def test_failed_business_rejected_also_under_optimization(self):
        b,t,h=self.fixture()
        b['passed']=False
        with self.assertRaisesRegex(ValueError, 'successful'):
            m.evaluate(b,t,h)


class Decisions(unittest.TestCase):
    """Only test the approval chain. Synthetic scores are not product measurements."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = pathlib.Path(tmp.name)
        self.root = base / 'tools/traffic-evidence'
        self.root.mkdir(parents=True)
        prior = base / 'tmp/r8-work' / m.PRIOR_PATH.name
        prior.parent.mkdir(parents=True)
        shutil.copyfile(m.PRIOR_PATH, prior)
        self.enterContext(patch.object(m, 'PRIOR_PATH', prior))
        self.reports = base / 'reports'
        self.reports.mkdir()
        self.candidate = self.root / 'program'
        self.candidate.write_bytes(b'test-only placeholder')
        self.image = m.digest(self.candidate.read_bytes())
        self.script = self.root / 'r3_metrics.py'
        shutil.copyfile(m.__file__, self.script)
        self.ledger = self.root / m.LEDGER.name
        self.enterContext(patch.object(m, 'LEDGER', self.ledger))
        self.write(self.ledger, {'rule_sha256': None, 'reviews': {}})
        self.rule = {'id': 'V3-1', 'decision': 'SUPPORTED', 'minimum_bits': 4,
                     'prior_basis_sha256': m.PRIOR_BASIS, 'rationale': 'test-only'}
        self.test = {'id': 'V3-1', 'role': 'subject', 'candidate_sha256': self.image,
                     'developer': 'A', 'tester': 'B', 'status': 'PASS',
                     'inputs_sha256': {name: self.write(self.reports / name, data)
                                       for name, data in zip(m.INPUTS, Guard().fixture())}}
        self.review = {'id': 'V3-1', 'reviewer': 'C', 'status': 'PASS'}

    def write(self, path, obj):
        data = json.dumps(obj).encode()
        path.write_bytes(data)
        return m.digest(data)

    def approve(self, *, register=True):
        rule = self.write(self.root / 'v3-1-rule.json', self.rule)
        test = self.write(self.reports / 'TEST.json', dict(rule_sha256=rule, **self.test))
        review = self.write(self.reports / 'REVIEW.json', dict(test_sha256=test, **self.review))
        self.write(self.ledger, {'rule_sha256': rule,
                                 'reviews': {self.image: review} if register else {}})

    def check(self, score=4):
        # Isolate policy from the existing measurement code.
        report = {'metrics': [{'id': 'V3-1', 'observed_uplink_tls_entropy_bits': score}],
                  'whole_R3': 'NOT_CLOSED'}
        with patch.object(m, '_measure', return_value=report):
            result = m.audit(self.reports, self.candidate)
        self.assertEqual(result['whole_R3'], 'NOT_CLOSED')
        return result['metrics'][0]

    def cli(self, code, *args):
        process = subprocess.run([sys.executable, '-BO', self.script, *args],
                                 capture_output=True, text=True)
        self.assertEqual(process.returncode, code, process.stderr)
        return json.loads(process.stdout) if process.stdout else None

    def test_ordinary_diagnostics_are_independent_of_the_historical_ledger(self):
        self.ledger.write_text('invalid')
        result = self.cli(1, self.reports)
        observation = result['metrics'][0]
        self.assertEqual(observation['status'], 'OBSERVED')
        self.assertIs(observation['blocking'], False)
        self.assertNotIn('blocker', observation)
        self.assertEqual(result['metrics'][1]['status'], 'FAIL')
        self.assertEqual(result['whole_R3'], 'NOT_CLOSED')
        self.cli(1, '--check-rule')

    def test_conflict_precedes_candidate_and_cannot_be_cleared_by_a_report(self):
        self.write(self.reports / self.ledger.name, {'rule_sha256': 'untrusted'})
        self.assertEqual(self.cli(2, '--check-rule')['rule_status'], 'RULE_CONFLICT')
        self.assertEqual(self.check(5)['blocker'], 'RULE_CONFLICT')
        self.approve(register=False)
        self.assertEqual(self.cli(0, '--check-rule')['rule_status'], 'SUPPORTED')
        self.assertEqual(self.cli(2, '--check-v31', self.candidate)['metrics'][0]['blocker'],
                         'MISSING_EVIDENCE')
        self.assertEqual(self.check()['blocker'], 'MISSING_REVIEW')

    def test_original_bound_and_independent_verdicts(self):
        self.approve()
        self.assertEqual(self.check(3.9999)['status'], 'FAIL')
        self.assertEqual(self.check(4)['status'], 'PASS')
        self.assertEqual(self.check(5)['status'], 'PASS')
        for obj in [self.test, self.review]:
            for status in ['FAIL', 'DEFERRED']:
                obj['status'] = status
                self.approve()
                self.assertEqual(self.check()['status'], status)
            obj['status'] = 'PASS'

    def test_unsupported_is_final_for_the_rule_only(self):
        self.rule['decision'] = 'UNSUPPORTED'
        self.approve()  # Even registered candidate records must not override the rule.
        rule = self.cli(3, '--check-rule')
        self.assertEqual(rule['rule_status'], 'UNSUPPORTED')
        self.assertEqual(rule['reason'], self.rule['rationale'])
        self.assertEqual(m.check_rule()[1], {})
        self.assertEqual(self.check(5)['status'], 'DEFERRED')
        self.candidate.unlink()
        for directory in [[], [self.reports / 'missing']]:
            result = self.cli(3, '--check-v31', self.candidate, *directory)
            self.assertEqual(result['whole_R3'], 'NOT_CLOSED')
            metric, = result['metrics']
            self.assertEqual(metric['status'], 'DEFERRED')
            self.assertEqual(metric['blocker'], 'RULE_UNSUPPORTED')
            self.assertNotIn('candidate_sha256', metric)
            self.assertNotIn('inputs_sha256', result)
        # Diagnostics must still report unrelated failures.
        self.assertEqual(self.cli(1, self.reports)['metrics'][1]['status'], 'FAIL')

    def test_unsupported_needs_the_same_integrity_checks(self):
        self.rule['decision'] = 'UNSUPPORTED'
        for field, value in [('prior_basis_sha256', 'other'), ('minimum_bits', 1.5),
                             ('id', 'other'), ('rationale', ' '), ('decision', 'SKIPPED')]:
            with self.subTest(field=field), patch.dict(self.rule, {field: value}):
                self.approve()
                with self.assertRaises(ValueError):
                    m.check_rule()
        self.approve()
        self.rule['decision'] = 'SUPPORTED'
        self.write(self.root / 'v3-1-rule.json', self.rule)
        self.cli(1, '--check-rule')

    def test_new_rule_decision_does_not_reuse_previous_test(self):
        self.rule['decision'] = 'UNSUPPORTED'
        self.approve()
        self.rule['decision'] = 'SUPPORTED'
        ledger = json.loads(self.ledger.read_bytes())
        ledger['rule_sha256'] = self.write(self.root / 'v3-1-rule.json', self.rule)
        self.write(self.ledger, ledger)
        self.assertEqual(self.cli(0, '--check-rule')['rule_status'], 'SUPPORTED')
        with self.assertRaisesRegex(ValueError, 'TEST does not cover'):
            self.check()
        self.approve()
        self.assertEqual(self.check()['status'], 'PASS')

    def test_audit_exit_requires_full_chain_and_never_grants_release(self):
        # Exercise the CLI decision independently of product measurements.
        def status():
            report = {'metrics': [{'id': 'V3-1', 'observed_uplink_tls_entropy_bits': 4}],
                      'whole_R3': 'NOT_CLOSED'}
            with patch.object(m, '_measure', return_value=report), \
                    patch.object(sys, 'argv', ['audit', str(self.reports), '--check-v31',
                                               str(self.candidate)]), patch('builtins.print') as out:
                code = m.main()
                self.assertEqual(json.loads(out.call_args.args[0])['whole_R3'], 'NOT_CLOSED')
                return code

        self.assertEqual(status(), 2)
        self.approve()
        self.assertEqual(status(), 0)
        self.review['status'] = 'FAIL'
        self.approve()
        self.assertEqual(status(), 1)

    def test_prior_evidence_is_pinned_across_line_endings(self):
        prior = m.PRIOR_PATH.read_bytes().replace(b'\r\n', b'\n')
        m.PRIOR_PATH.write_bytes(prior.replace(b'\n', b'\r\n'))
        self.cli(2, '--check-rule')
        m.PRIOR_PATH.write_bytes(prior + b'changed')
        self.cli(1, '--check-rule')

    def test_reject_bad_criteria_identity_scope_and_status(self):
        for obj, field, value in [
            (self.rule, 'minimum_bits', 1.5), (self.rule, 'prior_basis_sha256', 'other'),
            (self.rule, 'rationale', ' '), (self.rule, 'decision', 'DEFERRED'),
            (self.test, 'role', 'baseline'), (self.test, 'candidate_sha256', 'old'),
            (self.test, 'tester', 'a'), (self.review, 'reviewer', ' B '),
            (self.review, 'id', 'other'), (self.review, 'status', 'SKIPPED'),
        ]:
            with self.subTest(field=field), patch.dict(obj, {field:value}):
                self.approve()
                with self.assertRaises(ValueError):
                    self.check()

    def test_substitution_invalidates_approval(self):
        self.approve()
        reports = [self.reports / name for name in (*m.INPUTS, 'TEST.json', 'REVIEW.json')]
        for path in [*reports, self.root / 'v3-1-rule.json']:
            data = path.read_bytes()
            path.write_bytes(data + b' ')
            with self.subTest(name=path.name), self.assertRaises(ValueError):
                self.check()
            path.write_bytes(data)
        self.candidate.write_bytes(b'different')
        self.assertEqual(self.check()['blocker'], 'MISSING_REVIEW')

    def test_identity_variants_and_invisible_characters(self):
        for tester, reviewer in [('José', 'Jose\u0301'), ('b', 'Ｂ'), ('b', '\u200b'),
                                 ('b', 'b\u200b'), ('b', 'b\x00')]:
            with self.subTest(reviewer=reviewer):
                self.test['tester'] = tester
                self.review['reviewer'] = reviewer
                self.approve()
                with self.assertRaises(ValueError):
                    self.check()

    def test_exit_and_preservation(self):
        self.approve()
        before = self.candidate.read_bytes()
        self.cli(1, '--check-rule', '--output', self.candidate)
        self.assertEqual(before, self.candidate.read_bytes())
        report = self.cli(1, self.reports, '--check-v31', self.candidate)
        self.assertEqual(report['metrics'][0]['status'], 'FAIL')
        self.ledger.write_text('{"rule_sha256":null,"rule_sha256":null,"reviews":{}}')
        self.cli(1, '--check-rule')

if __name__=='__main__':unittest.main()
