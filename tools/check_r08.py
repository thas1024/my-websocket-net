"""Check one release R08 log after the CI shell has verified Cargo's exit code."""
import sys

from acceptance import SATURATION, SUITES, check_samples, check_tests


def main():
    log = sys.stdin.buffer.read().decode("utf-8").replace("\r\n", "\n")
    names = SUITES["wsnet-node", SATURATION]["performance"]
    verdict, _ = check_tests(names, 0, log)
    if verdict != "PASS":
        sys.exit(f"R08 test results: {verdict}")
    if sum(line.startswith("R08 CONTROL saturated samples=") for line in log.splitlines()) != 1:
        sys.exit("Expected one R08 control trace")
    checks = check_samples(log)["checks"]
    failed = [name for name, passed in checks.items() if not passed]
    if failed:
        sys.exit("R08 failed: " + ", ".join(failed))


if __name__ == "__main__":
    try:
        main()
    except ValueError as exc:
        sys.exit(f"Invalid R08 log: {exc}")
