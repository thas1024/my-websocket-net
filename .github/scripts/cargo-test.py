"""Run a CI test step, reporting long-running Linux test binaries without argv."""

from contextlib import suppress
import datetime
import subprocess
import sys


def main():
    with subprocess.Popen(["cargo", "test", *sys.argv[1:]]) as cargo:
        while True:
            try:
                status = cargo.wait(timeout=60 if sys.platform == "linux" else None)
                return status if status >= 0 else 128 - status
            except subprocess.TimeoutExpired:
                print("Cargo test progress", datetime.datetime.now(datetime.UTC), flush=True)
                # The observer must not change a test result or disclose command arguments.
                with suppress(OSError):
                    subprocess.run(["ps", "-o", "etime,comm", "--ppid", str(cargo.pid)], check=False)


if __name__ == "__main__":
    sys.exit(main())
