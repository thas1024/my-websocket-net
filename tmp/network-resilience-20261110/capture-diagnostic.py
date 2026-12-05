import json
import os
import pathlib
import signal
import subprocess
import sys
import time

root = pathlib.Path("/root/wsnet-network-resilience-20261110/capture-diagnostic")
if sys.argv[1] == "start":
    root.mkdir(exist_ok=False)
    for iface, name, port in [("eth0", "actual-front", 8443), ("lo", "upstream-loopback", 18443)]:
        subprocess.Popen([sys.executable, __file__, "worker", iface, name, str(port)],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    for _ in range(40):
        if len(list(root.glob("*.pid"))) == 2:
            break
        time.sleep(0.1)
    print("CAPTURE_STARTED", [p.name for p in root.glob("*.pid")])
elif sys.argv[1] == "worker":
    iface, name, port = sys.argv[2:]
    with (root / f"{name}.log").open("w") as output:
        proc = subprocess.Popen(["tcpdump", "-i", iface, "-s", "0", "-U",
                                 "-w", str(root / f"{name}.pcap"), "tcp", "port", port],
                                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT)
        (root / f"{name}.pid").write_text(str(proc.pid))
        try:
            code = proc.wait(timeout=480)
        except subprocess.TimeoutExpired:
            proc.send_signal(signal.SIGINT)
            code = proc.wait(timeout=10)
        (root / f"{name}.exit").write_text(str(code))
elif sys.argv[1] == "stop":
    for file in root.glob("*.pid"):
        pid = int(file.read_text())
        cmdline = pathlib.Path(f"/proc/{pid}/cmdline")
        if cmdline.exists():
            command = cmdline.read_bytes()
            assert b"tcpdump" in command and str(root / f"{file.stem}.pcap").encode() in command
            os.kill(pid, signal.SIGINT)
    for _ in range(50):
        if len(list(root.glob("*.exit"))) == 2:
            break
        time.sleep(0.1)
    print(json.dumps({p.name: p.read_text() for p in root.glob("*.exit")}))
