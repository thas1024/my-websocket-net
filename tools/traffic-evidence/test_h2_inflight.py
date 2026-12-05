import importlib.util
import pathlib
import unittest

spec = importlib.util.spec_from_file_location('audit', pathlib.Path(__file__).with_name('h2-inflight.py'))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def header(at, conn, stream, response=False, status='200'):
    return {'at': at, 'conn': conn, 'stream': stream,
            'direction': 'S>C' if response else 'C>S',
            'values': {':status': status} if response else {':method': 'POST'}}


class Inflight(unittest.TestCase):
    def test_separate_serial_connections_do_not_pass(self):
        rows = [header(1, 'a', 1), header(1, 'b', 1),
                header(2, 'a', 1, True), header(2, 'b', 1, True)]
        result = module.audit(rows, [], 0, 3)
        self.assertEqual(result['max_per_connection'], 1)
        self.assertEqual(result['status'], 'FAIL')

    def test_one_connection_multiplexes_and_informational_is_not_final(self):
        rows = [header(1, 'a', 1), header(2, 'a', 1, True, '100'),
                header(3, 'a', 3), header(4, 'a', 1, True), header(5, 'a', 3, True)]
        self.assertEqual(module.audit(rows, [], 0, 6)['max_per_connection'], 2)

    def test_reset_closes_pending_and_pre_window_request_counts(self):
        rows = [header(1, 'a', 1), header(3, 'a', 3), header(5, 'a', 3, True)]
        resets = [{'at': 2, 'type': 3, 'conn': 'a', 'stream': 1}]
        self.assertEqual(module.audit(rows, resets, 2.5, 6)['max_per_connection'], 1)

    def test_missing_request_and_empty_sample_rejected(self):
        with self.assertRaises(AssertionError):
            module.audit([header(1, 'a', 1, True)], [], 0, 2)
        with self.assertRaises(AssertionError):
            module.audit([], [], 0, 2)

    def test_same_connection_reset_and_new_stream_tie_is_ambiguous(self):
        rows = [header(1, 'a', 1), header(2, 'a', 3), header(3, 'a', 3, True)]
        resets = [{'at': 2, 'type': 3, 'conn': 'a', 'stream': 1}]
        with self.assertRaises(AssertionError):
            module.audit(rows, resets, 0, 4)


if __name__ == '__main__':
    unittest.main()
