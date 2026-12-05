"""Run the same frozen probe on Linux; uses only stdlib and temporary lab certs."""
import json
import pathlib
import subprocess
import sys
import time

root = pathlib.Path(sys.argv[1]).resolve()
out = root / "capture-linux"
out.mkdir(exist_ok=False)
for name in ("ca.pem", "leaf.pem", "leaf-key.pem"):
    (out / name).write_bytes((root / "certs" / name).read_bytes())
log = (out / "capture.log").open("w")
helper = subprocess.Popen(
    ["node", str(root / "lab/capture.cjs"), str(out)],
    stdout=log, stderr=subprocess.STDOUT,
)
result = {}
try:
    for _ in range(100):
        if (out / "ready.json").exists():
            break
        assert helper.poll() is None, "capture exited before ready"
        time.sleep(0.1)
    ready = json.loads((out / "ready.json").read_text())
    configs = {
        "local": dict(origin=ready["origin"], resolve=f"127.0.0.1:{ready['port']}",
                      ca=str(out / "ca.pem"), fixtures=True),
        "real-hub": dict(origin="https://wsnet.thas.cc:8443"),
    }
    for kind, config in configs.items():
        file = out / f"wreq-{kind}.json"
        file.write_text(json.dumps(config))
        (out / "label.txt").write_text("wreq-linux-" + kind)
        with (out / f"wreq-{kind}.log").open("w") as output:
            run = subprocess.run(
                [str(pathlib.Path("/root/wsnet-tls-lab-20261109/target/debug/wsnet-tls-persona-lab")), str(file)],
                stdout=output, stderr=subprocess.STDOUT, timeout=90,
            )
        result[kind + "_exit"] = run.returncode
        assert run.returncode == 0, f"{kind} native exit {run.returncode}"
except Exception as error:
    result["error"] = repr(error)
finally:
    helper.terminate()
    helper.wait(timeout=10)
    log.close()
    result["capture_stopped"] = helper.poll() is not None
    (out / "run-result.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result))
raise SystemExit(1 if "error" in result else 0)
