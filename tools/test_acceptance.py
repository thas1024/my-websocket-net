"""Offline checks for the engineering runner, using synthetic libtest output."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import acceptance as a
else:
    import acceptance as a


def sample():
    return {
        "enqueue_to_peer_ns": [1_000_000, 100_000_000, 2_000_000],
        "transfer_ns": 2_000_000_000,
        "written_bytes": [8192, 1024],
        "target_bytes": [8192, 1024],
        "echoed_bytes": [8192, 1024],
        "remaining_streams": 0,
        "remaining_sealed_bytes": 0,
    }


def fixtures(raw=None):
    runs = {}
    for key, areas in a.SUITES.items():
        names = [name for cases in areas.values() for name in cases]
        lines = [f"test {name} ... ok" for name in names]
        if key[1] == a.SATURATION:
            lines.append("WSNET_R08 " + json.dumps(sample() if raw is None else raw))
        lines.append(f"test result: ok. {len(names)} passed; 0 failed; 0 ignored; 0 measured; 9 filtered out")
        runs[key] = ({"exit": 0}, "\n".join(lines))
    return runs


class Checks(unittest.TestCase):
    def test_scope_and_units(self):
        report = a.assess(fixtures())
        self.assertEqual(set(report["areas"]), {"protocol", "security", "privacy", "recovery",
                                               "performance", "statistics"})
        self.assertEqual(report["planned_tests"], 26)
        self.assertEqual(len(report["runs"]), 9)
        self.assertEqual(report["engineering"], "PASS")
        self.assertEqual(report["measurements"]["max_ns"], 100_000_000)
        self.assertEqual(report["measurements"]["echo_bytes_per_second"], 4608)
        self.assertFalse(report["observations"]["V3-1"]["blocking"])
        self.assertEqual(report["anti_censorship"], "UNVERIFIED")
        self.assertEqual(report["release"], "NOT_EVALUATED")

    def test_thresholds_and_resource_recovery(self):
        for bad in [
            {"enqueue_to_peer_ns": [1, 100_000_001, 1]},
            {"written_bytes": [8192, 0]},
            {"target_bytes": [8192, 1023]},
            {"remaining_streams": 1}, {"remaining_sealed_bytes": 1},
            {k: [8193, 1024] for k in ("echoed_bytes", "target_bytes", "written_bytes")},
        ]:
            with self.subTest(bad=bad):
                report = a.assess(fixtures(sample() | bad))
                self.assertEqual(report["areas"]["performance"], "FAIL")
                self.assertEqual(report["engineering"], "FAIL")

    def test_incomplete_or_invalid_measurements(self):
        for bad in [
            {}, {"enqueue_to_peer_ns": []}, {"enqueue_to_peer_ns": [1, 2, 3, 4]},
            {"enqueue_to_peer_ns": [1, True, 3]}, {"transfer_ns": -1}, {"transfer_ns": 0},
            {"echoed_bytes": [8192, "1024"]}, {"remaining_sealed_bytes": False},
        ]:
            with self.subTest(bad=bad):
                report = a.assess(fixtures(sample() | bad if bad else {}))
                self.assertEqual(report["engineering"], "INCOMPLETE")
                self.assertEqual(report["areas"]["statistics"], "INCOMPLETE")

    def test_absent_duplicated_or_ambiguous_records(self):
        line = "WSNET_R08 " + json.dumps(sample())
        for log in ["", line + "\n" + line, line + "\n " + line, line + "\nWSNET_R08",
                    line[:-1], line[:-1] + ', "transfer_ns": 1}']:
            with self.assertRaises(ValueError):
                a.check_samples(log)

    def test_ci_checks_one_release_log(self):
        script = Path(__file__).with_name("check_r08.py")
        command = [sys.executable, "-BO" if sys.flags.optimize else "-B", str(script)]
        _, log = fixtures()["wsnet-node", a.SATURATION]
        trace = "R08 CONTROL saturated samples=[...]\n"
        good = trace + log
        for ending in ["\n", "\r\n"]:
            result = subprocess.run(command, input=good.replace("\n", ending).encode(), capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, b"")
        for bad in [
            log, trace + good, good.replace("WSNET_R08 {", "WSNET_R08 {broken"),
            good + "\nWSNET_R08 " + json.dumps(sample()),
            good.replace("100000000", "100000001"), good.replace("0 ignored", "1 ignored"),
            good.replace("r08_tcp_saturation", "another_test"),
        ]:
            with self.subTest(log=bad):
                result = subprocess.run(command, input=bad.encode(), capture_output=True)
                self.assertNotEqual(result.returncode, 0)

    def test_exact_coverage_required(self):
        summary = "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 8 filtered out"
        log = "test x ... ok\ntest y ... ok\n" + summary
        for bad in ["", summary, log.replace("test y", "test x"),
                    log.replace("test y", "test xy"), log + "\n" + summary,
                    log.replace("0 ignored", "1 ignored"),
                    log.replace("y ... ok", "y ... ignored"), log.replace("2 passed", "0 passed")]:
            with self.subTest(bad=bad):
                self.assertEqual(a.check_tests(["x", "y"], 0, bad), ("INCOMPLETE", None))
        self.assertEqual(a.check_tests(["x", "y"], 1, log), ("FAIL", None))
        self.assertEqual(a.check_tests(["x", "y"], 0, log.replace("ok.", "FAILED.")), ("FAIL", None))

    def test_a_single_failure_does_not_fail_unrelated_areas(self):
        runs = fixtures()
        key = ("wsnet-hub", "lib")
        name = a.SUITES[key]["security"][0]
        log = runs[key][1].replace(f"{name} ... ok", f"{name} ... FAILED")
        log = log.replace("ok. 6 passed; 0 failed", "FAILED. 5 passed; 1 failed")
        runs[key] = ({"exit": 101}, log)
        report = a.assess(runs)
        self.assertEqual(report["areas"]["security"], "FAIL")
        self.assertEqual(report["areas"]["protocol"], "PASS")
        self.assertEqual(report["areas"]["privacy"], "PASS")
        self.assertEqual(report["engineering"], "FAIL")

    def test_missing_run_and_failure_precedence(self):
        runs = fixtures()
        del runs[("wsnet", "bin")]
        report = a.assess(runs)
        self.assertEqual(report["areas"]["privacy"], "INCOMPLETE")
        self.assertEqual(report["engineering"], "INCOMPLETE")
        runs[("wsnet-node", "supervisor")][0]["exit"] = 101
        self.assertEqual(a.assess(runs)["engineering"], "FAIL")

    def test_runner_preserves_logs_and_rejects_mixed_source(self):
        outputs = list(fixtures().values())

        def cargo(argv, *, cwd, env, stdout, stderr):
            self.assertEqual(env["WSNET_ACCEPTANCE_DIR"], tmp)
            self.assertIn("--locked", argv)
            self.assertIn("--offline", argv)
            self.assertIn("--exact", argv)
            self.assertIn("--test-threads=1", argv)
            if a.SATURATION in argv:
                self.assertIn("--release", argv)
                self.assertIn("--show-output", argv)
            else:
                self.assertNotIn("--show-output", argv)
            stdout.write(outputs.pop(0)[1].replace("\n", "\r\n").encode())
            return 0

        with tempfile.TemporaryDirectory() as tmp, patch.object(subprocess, "call", cargo), \
                patch.object(a, "revision", side_effect=[{"commit": "a"}, {"commit": "b"}]), \
                patch("builtins.print"):
            with self.assertRaisesRegex(ValueError, "source identity"):
                a.run(Path(tmp), offline=True)
            self.assertTrue((Path(tmp) / "wsnet-transport-acceptance.log").exists())
            self.assertEqual(len(outputs), len(a.SUITES) - 1)
            self.assertFalse((Path(tmp) / "report.json").exists())

    def test_preexisting_evidence_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(sys, "argv", ["check", "--output", tmp]):
            with self.assertRaises(FileExistsError):
                a.main()


if __name__ == "__main__":
    unittest.main()
