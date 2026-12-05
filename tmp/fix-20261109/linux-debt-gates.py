import json
import os
import pathlib
import subprocess

root = pathlib.Path("/root/wsnet-fix-20261109")
source = root / "source"
env = dict(os.environ)
env.update(PATH="/root/.cargo/bin:" + env["PATH"],
           CARGO_INCREMENTAL="0", CARGO_BUILD_JOBS="2",
           CARGO_TARGET_DIR="/root/wsnet-f9e318a/target",
           TEMP=str(root / "tmp"), TMP=str(root / "tmp"), TMPDIR=str(root / "tmp"))
tasks = [
    ("debt-contract", ["test", "-p", "wsnet-session", "--test", "liability"]),
    *[(f"recovery-after-{i}", ["test", "-p", "wsnet-node", "--test", "recovery",
                             "--", "--nocapture", "--test-threads=2"]) for i in range(1, 6)],
    ("debt-libraries", ["test", "-p", "wsnet-session", "-p", "wsnet-hub", "-p", "wsnet-node",
                        "--lib", "--", "--test-threads=4"]),
    ("carriers-remaining", ["test", "-p", "wsnet-node", "--test", "supervisor",
                          "--test", "tls_front", "--test", "ws_carrier",
                          "--", "--test-threads=2"]),
    ("debt-r08", ["test", "-p", "wsnet-node", "--test", "r08_residency_fairness",
                 "r08_tcp_saturation_keeps_control_under_100ms_and_releases_to_baseline",
                 "--", "--nocapture"]),
    ("debt-strict-lint", ["clippy", "-p", "wsnet-session", "-p", "wsnet-node",
                         "--all-targets", "--", "-D", "warnings"]),
]
result = {}
for name, args in tasks:
    cmd = ["cargo", args[0], "--locked", "--offline", *args[1:]]
    with (root / f"{name}.log").open("w") as output:
        task = subprocess.run(cmd, env=env, cwd=source, stdout=output, stderr=subprocess.STDOUT)
    result[name] = task.returncode
    (root / f"{name}.exit").write_text(str(task.returncode))
    (root / "debt-result.json").write_text(json.dumps(result, indent=2))
    print(f"{name} native exit={task.returncode}", flush=True)
    if task.returncode:
        raise SystemExit(task.returncode)
