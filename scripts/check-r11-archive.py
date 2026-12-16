"""Replay the archived R11 summary offline. Success verifies reproduction only."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

# Pin the reviewed summary before trusting its script and input hashes.
SUMMARY_SHA256_LF = "fefa934f235dc81d42aae222a89a22bc4061234adbd4e0d270cfa92280a1e662"
INPUTS = {
    "idle-final": ("idle-final-r9", "r11-work/idle-final-r9.json"),
    "active-final": ("active-final", "r8-work/active-final/v3-metrics.json"),
    "p0prime-evidence": ("p0prime-evidence", "r8-work/p0prime-entropy-evidence.md"),
    "reconnect-r8": ("reconnect-r8", "r8-work/reconnect-10800-jitter-r8.json"),
}


def lf(data):
    return data.replace(b"\r\n", b"\n")


def stage(archive, scratch, name, expected):
    """Only stage exact hashes. Git may have converted the archived line endings."""
    data = (archive / name).read_bytes()
    for mode, candidate in (("original", data), ("LF", lf(data)),
                            ("CRLF", lf(data).replace(b"\n", b"\r\n"))):
        if hashlib.sha256(candidate).hexdigest() == expected:
            target = scratch / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(candidate)
            print(f"SHA-256 verified ({mode}): {name}", flush=True)
            return target
    raise ValueError(f"SHA-256 mismatch: {name}")


def replay(archive):
    summary = archive / "r8-work/r11-aggregate.json"
    expected = lf(summary.read_bytes())
    if hashlib.sha256(expected).hexdigest() != SUMMARY_SHA256_LF:
        raise ValueError("Archived R11 summary changed")
    metadata = json.loads(expected)["metadata"]
    with tempfile.TemporaryDirectory(prefix="wsnet-r11-") as work:
        scratch = Path(work).resolve()
        script = stage(archive, scratch, "r8-work/aggregate-r11.py", metadata["script_sha256"])
        stage(archive, scratch, "mitm/verdict-r9.py", metadata["ruler_r9_sha256"])
        args = [sys.executable, "-I", "-X", "utf8", str(script)]
        for flag, (key, name) in INPUTS.items():
            source = stage(archive, scratch, name, metadata["inputs_sha256"][key])
            args.extend(["--" + flag, str(source)])
        subprocess.run(args + ["--json", "result.json", "--md", "result.md"],
                       cwd=scratch, check=True)
        for ext in ("json", "md"):
            new = lf((scratch / f"result.{ext}").read_bytes())
            if new != lf(summary.with_suffix("." + ext).read_bytes()):
                raise ValueError(f"R11 {ext} replay differs from archive")
    print("R11 summary reproduced. Historical NO-GO. No binary or live traffic verified.")


if __name__ == "__main__":
    try:
        replay(Path(__file__).resolve().parents[1] / "tmp")
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
