#!/usr/bin/env python3
"""External ACTIVE-profile load driver for the camo regression rig.

The camo gate (web/e2e/test-camo-regression.cjs) holds its capture window open
but generates only idle traffic. This driver attaches to the gate's own native
wsnet client through the SOCKS5 listener it writes into
target/bg-e2e/camo-*/client.toml, and ATTEMPTS to push a deterministic,
steadily varying sequence of POST bodies through the tunnel.

HONEST EVIDENCE BOUNDARY (round4 review §2(b) / §2(f) item 2): on the
2026-11-07 `active-r4` window **none** of those bodies reached the tunnel.
All 76 SOCKS CONNECTs were refused with REP=1 (GeneralFailure) because the
isolated rig has no online exit node (P0-1: /api/state online=[]; the Hub is
the exit under [router] final="server"). Business success rate = 0 and the
largest downlink record was 859 B. What the window actually contains is
failed-connection attempts that keep LiabilityPhase::Active through the real
event classifier, which in turn produces genuine decrypted /api/events
carrier POSTs. That is NOT the P0′ "sustained active browsing" baseline:
V3-1 / V3-4 must not be judged PASS from it, and V3-3's 163 distinct
content-lengths come from product padding + real carrier framing, NOT from
this driver's body sizes (see the note at the size calculation below).

No product code, test code, assertion or threshold is touched: this is a
standalone evidence tool in the ignored tmp/ tree, kept for reproducibility.
"""
import argparse
import json
import os
import re
import socket
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BG = ROOT / "target" / "bg-e2e"


def log(msg):
    print(f"[active-driver {time.strftime('%H:%M:%S')}] {msg}", flush=True)


def find_socks_port(min_mtime: float, timeout: float):
    """Find the freshest camo client.toml; also parse the sibling hub.toml.

    The gate's client uses `[router] final = "server"`, i.e. the Hub itself is
    the exit. Dialing a public host from this isolated rig fails (REP=1), so
    the driver points the SOCKS CONNECT at the gate's own Hub listener instead.

    Observed result (round4 §2(f) item 2): this fallback STILL fails. On
    active-r4 all 76 CONNECTs were refused (REP=1); the earlier docstring's
    claim of "genuinely successful business requests and real downlink bytes"
    was false and is retained here only as a corrected record. Nothing in the
    product or its assertions is touched by this helper.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        candidates = []
        if BG.is_dir():
            for cfg in BG.glob("camo-*/client.toml"):
                try:
                    if cfg.stat().st_mtime >= min_mtime - 2:
                        candidates.append((cfg.stat().st_mtime, cfg))
                except OSError:
                    pass
        for _, cfg in sorted(candidates, reverse=True):
            text = cfg.read_text(encoding="utf-8", errors="replace")
            m = re.search(r'socks_listen\s*=\s*"127\.0\.0\.1:(\d+)"', text)
            hub_cfg = cfg.parent / "hub.toml"
            hm = (re.search(r'listen\s*=\s*"127\.0\.0\.1:(\d+)"',
                            hub_cfg.read_text(encoding="utf-8", errors="replace"))
                  if hub_cfg.is_file() else None)
            gate_file = cfg.parent / "gate.key"
            gate = gate_file.read_text(encoding="utf-8").strip() if gate_file.is_file() else ""
            if m:
                return (int(m.group(1)), int(hm.group(1)) if hm else 0, gate, cfg)
        time.sleep(0.4)
    raise RuntimeError("camo client.toml with socks_listen not found in time")


def socks_connect(port: int, dest: str, dest_port: int, timeout=8.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    greet = s.recv(2)
    if len(greet) < 2 or greet[0] != 5 or greet[1] != 0:
        s.close()
        raise RuntimeError(f"bad SOCKS greeting: {greet!r}")
    # ATYP=1 (IPv4) when the destination is a literal; the gate's Hub listens
    # on 127.0.0.1 and is itself the `final = "server"` exit.
    packed = socket.inet_aton(dest)
    req = b"\x05\x01\x00\x01" + packed + dest_port.to_bytes(2, "big")
    s.sendall(req)
    head = s.recv(4)
    if len(head) < 4 or head[1] != 0:
        s.close()
        raise RuntimeError(f"SOCKS connect refused: {head!r}")
    atyp = head[3]
    if atyp == 1:
        s.recv(4 + 2)
    elif atyp == 3:
        n = s.recv(1)[0]
        s.recv(n + 2)
    elif atyp == 4:
        s.recv(16 + 2)
    return s


def one_request(port: int, seq: int, size: int, host: str,
                dest: str, dest_port: int, gate: str, big: bool):
    import base64
    auth = "Basic " + base64.b64encode((":" + gate).encode()).decode() if gate else ""
    if big:
        path = "/download/wsnet"
        head = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                + (f"Authorization: {auth}\r\n" if auth else "")
                + "Connection: close\r\n\r\n")
        payload = head.encode("ascii")
        method = "GET"
    else:
        body = bytes(((i * 31 + seq * 17) % 251) for i in range(size))
        head = (f"POST /upload?n={seq}&s={size} HTTP/1.1\r\nHost: {host}\r\n"
                + (f"Authorization: {auth}\r\n" if auth else "")
                + "Content-Type: application/octet-stream\r\n"
                + f"Content-Length: {size}\r\nConnection: close\r\n\r\n")
        payload = head.encode("ascii") + body
        method = "POST"
    s = socks_connect(port, dest, dest_port)
    s.sendall(payload)
    first = b""
    total = 0
    try:
        while total < (4_000_000 if big else 8192):
            chunk = s.recv(8192)
            if not chunk:
                break
            if not first:
                first = chunk[:200]
            total += len(chunk)
    except socket.timeout:
        pass
    finally:
        s.close()
    status = first.decode("latin1", "replace").split("\r\n")[0]
    return f"{method} {status} down_bytes={total}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--secs", type=float, default=130)
    ap.add_argument("--interval", type=float, default=2.0)
    ap.add_argument("--host", default="wsnet.thas.cc")
    ap.add_argument("--min-mtime", type=float, required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    port, hub_port, gate, cfg = find_socks_port(args.min_mtime, 45)
    if not hub_port:
        raise RuntimeError("hub.toml listen port not found; cannot target the local exit")
    log(f"attached: {cfg} socks=127.0.0.1:{port} "
        f"exit=127.0.0.1:{hub_port} host_header={args.host} gate={'yes' if gate else 'NO'}")
    t0 = time.time()
    seq = 0
    sizes = []
    with out.open("w", encoding="utf-8") as f:
        while time.time() - t0 < args.secs:
            # Historical design intent (NOT realised, round4 §2(b)/§2(f)):
            # strictly varying body sizes were meant to raise V3-3's distinct
            # carrier POST content-length count. Because every CONNECT is
            # refused, none of these bodies ever enters the tunnel. The 163
            # distinct lengths in active-r4 come from product padding inside
            # the sealed AEAD envelope + real carrier framing, NOT from this
            # calculation. Kept for reproducibility only; do not cite it as
            # evidence that the driver shaped the observed size distribution.
            size = 173 + (seq * 397) % 5600 + (seq % 7) * 29
            sizes.append(size)
            big = seq > 0 and seq % 20 == 0
            try:
                status = one_request(port, seq, size, args.host,
                                     "127.0.0.1", hub_port, gate, big)
            except Exception as exc:  # noqa: BLE001 - evidence log, keep going
                status = f"ERR {type(exc).__name__}: {exc}"
            f.write(json.dumps({
                "t_ms": int((time.time() - t0) * 1000), "seq": seq,
                "body_bytes": size, "big_get": big, "socks_status": status,
            }) + "\n")
            f.flush()
            if seq % 10 == 0:
                log(f"seq={seq} body={size} status={status}")
            seq += 1
            time.sleep(args.interval)
    log(f"done: {seq} requests, {len(set(sizes))} distinct body sizes, "
        f"elapsed={time.time() - t0:.1f}s")


if __name__ == "__main__":
    sys.exit(main())
