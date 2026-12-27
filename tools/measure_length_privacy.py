"""Compare wsnet TLS record lengths on a private Linux loopback WSS echo.

Run from the repository root with an explicit path to a length-privacy build.
Only report aggregates. Neither this fixture nor its traffic is representative
of the public Internet. No remote endpoints, user keys or traffic captures.
"""
import argparse
import asyncio
import contextlib
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import statistics
import tempfile

HOST = "127.0.0.1"
CERTS = Path("web/e2e").resolve()
SIZES = (2048, 2112)
PAIRS = 16


def reserve_ports(count):
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in sockets:
            sock.bind((HOST, 0))
        return [sock.getsockname()[1] for sock in sockets]


async def copy(reader, writer, sizes=None):
    try:
        while True:
            if sizes is None:
                data = await reader.read(65536)
                if not data:
                    return
            else:
                # Count TLS payload lengths outside the local terminator.
                # Never interpret TCP read boundaries as TLS record boundaries.
                head = await reader.readexactly(5)
                size = int.from_bytes(head[3:5], "big")
                data = head + await reader.readexactly(size)
                if head[0] == 23 and size >= min(SIZES):
                    sizes.append(size)
            writer.write(data)
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        writer.close()


def relay(port, lengths=(None, None)):
    async def handle(reader, writer):
        other, back = await asyncio.open_connection(HOST, port)
        await asyncio.gather(copy(reader, back, lengths[0]), copy(other, writer, lengths[1]))

    return handle


async def ready(port, processes):
    async with asyncio.timeout(15):
        while True:
            if any(proc.returncode is not None for proc in processes):
                raise RuntimeError("fixture process exited, check build features and config")
            try:
                return await asyncio.open_connection(HOST, port)
            except ConnectionRefusedError:
                await asyncio.sleep(0.05)


async def terminate(proc):
    if proc.returncode is None:
        proc.terminate()
        try:
            await asyncio.wait_for(proc.wait(), 4)
        except TimeoutError:
            proc.kill()
            await proc.wait()


def write_configs(work, mode, hp, forward, socks, target, tap):
    (work / "test.key").write_text(os.urandom(32).hex())
    (work / "test.key").chmod(0o600)
    down = "" if mode != "grouped" else """
[server.length_privacy]
max_padding_bytes = 512
max_bytes_per_sec = 4096
"""
    (work / "hub.toml").write_text(f"""
[server]
hub_id = "local"
listen = "{HOST}:{hp}"
{down}
[[nodes]]
id = "fixture"
key_id = "one"
secret_file = "test.key"
[[acl]]
caller = "fixture"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true
""")
    up = {"off": "padding_max_bytes = 0", "default": "",
          "grouped": 'padding_shape = "grouped"'}[mode]
    (work / "client.toml").write_text(f"""
[client]
node_id = "fixture"
carrier = "ws"
socks_listen = "{HOST}:{socks}"
[[servers]]
hub_id = "local"
url = "https://{HOST}:{tap}"
key_id = "one"
secret_file = "test.key"
[transport]
extra_ca_files = [{json.dumps(str(CERTS / "camo-ca.pem"), ensure_ascii=False)}]
{up}
[router]
final = "server"
[[forwards]]
name = "echo"
listen = "{HOST}:{forward}"
proto = "tcp"
hub = "auto"
destination = {{ type = "address", host = "{HOST}", port = {target} }}
""")


async def trial(exe, work, mode):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(CERTS / "camo-server.pem", CERTS / "camo-server.key")
    lengths = ([], [])
    async with contextlib.AsyncExitStack() as stack:
        async def serve(handle, **kwargs):
            server = await asyncio.start_server(handle, HOST, 0, **kwargs)
            await stack.enter_async_context(server)
            return server.sockets[0].getsockname()[1]

        async def spawn(*args):
            proc = await asyncio.create_subprocess_exec(
                exe, *args, cwd=work, stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            stack.push_async_callback(terminate, proc)
            return proc

        hp, forward, socks = reserve_ports(3)
        target = await serve(copy)
        front = await serve(relay(hp), ssl=tls)
        tap = await serve(relay(front, lengths))
        write_configs(work, mode, hp, forward, socks, target, tap)
        hub = await spawn("hub", "serve", "--config", "hub.toml")
        _, probe = await ready(hp, [hub])
        probe.close()
        node = await spawn("run", "--config", "client.toml", "--endpoint", str(work / "ctl"))
        rd, wr = await ready(forward, [hub, node])
        stack.callback(wr.close)

        async def echo(size):
            message = os.urandom(size)
            wr.write(message)
            await wr.drain()
            if await asyncio.wait_for(rd.readexactly(size), 10) != message:
                raise ValueError("echo integrity failed")

        await echo(16)
        samples = []
        for i in range(PAIRS):
            # Alternate order. Allow a fresh budget window before each pair.
            await asyncio.sleep(1.10)
            pair = {}
            for size in (SIZES if i % 2 else reversed(SIZES)):
                for values in lengths:
                    values.clear()
                await echo(size)
                if any(len(values) != 1 for values in lengths):
                    raise ValueError(f"missing or ambiguous TLS sample at pair {i}")
                pair[size] = [values[0] for values in lengths]
            samples.append([pair[size] for size in SIZES])
        if any(proc.returncode is not None for proc in (node, hub)):
            raise RuntimeError("unexpected exit")
        return samples


def summary(values):
    return dict(min=min(values), mean=round(statistics.mean(values), 2), max=max(values))


async def main(exe):
    rows = []
    for mode in ("off", "default", "grouped"):
        with tempfile.TemporaryDirectory(prefix="len-") as folder:
            samples = await trial(exe, Path(folder), mode)
        for index, direction in enumerate(("uplink", "downlink")):
            short, long = zip(*((a[index], b[index]) for a, b in samples))
            rows.append(dict(
                mode=mode, direction=direction, pairs=len(samples),
                short=summary(short), long=summary(long), tls_payload_bytes=sum(short) + sum(long),
                short_was_shorter=sum(a < b for a, b in zip(short, long)),
                ties=sum(a == b for a, b in zip(short, long)),
            ))
    print(json.dumps(dict(binary_sha256=hashlib.sha256(exe.read_bytes()).hexdigest(),
                          payload_sizes=SIZES, observations=rows), indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    asyncio.run(main(parser.parse_args().binary.resolve(strict=True)))
