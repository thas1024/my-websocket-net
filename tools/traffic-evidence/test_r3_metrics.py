import importlib.util,pathlib,unittest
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
        self.assertEqual(states['V3-2'],'FAIL');self.assertEqual(states['V3-3'],'PASS');self.assertEqual(states['V3-1'],'DEFERRED')
    def test_mismatched_window_and_truncated_TLS_are_rejected(self):
        b,t,h=self.fixture();t['window']=[1,120]
        with self.assertRaises(AssertionError):m.evaluate(b,t,h)
        b,t,h=self.fixture();t['flows'][0]['trailing_bytes']=1
        with self.assertRaises(AssertionError):m.evaluate(b,t,h)
    def test_empty_POST_and_duplicate_completion_are_rejected(self):
        b,t,h=self.fixture()
        with self.assertRaises(AssertionError):m.evaluate(b,t,[])
        h.append(dict(h[1]))
        with self.assertRaises(AssertionError):m.evaluate(b,t,h)
if __name__=='__main__':unittest.main()
