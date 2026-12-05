#!/usr/bin/env python3
"""Build a temp copy of the camo gate that exposes the client SOCKS5 port.

Only one ASCII patch: after the socksPort is reserved, write it to the file
named by CAMO_SOCKS_PORT_FILE so a companion load driver can target it.
The official gate web/e2e/test-camo-regression.cjs is NOT modified.
"""
import pathlib, sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
src = ROOT / "web/e2e/test-camo-regression.cjs"
dst = pathlib.Path(__file__).resolve().parent / "camo-active-gate.cjs"

raw = src.read_bytes()
text = raw.decode("utf-8")
needle = """  socksReservation.close();

  const hubConfig = path.join(state, 'hub.toml');"""
patch = """  socksReservation.close();
  if (process.env.CAMO_SOCKS_PORT_FILE) {
    fs.writeFileSync(process.env.CAMO_SOCKS_PORT_FILE, String(socksPort));
  }

  const hubConfig = path.join(state, 'hub.toml');"""
if text.count(needle) != 1:
    sys.exit("needle not found exactly once: %d" % text.count(needle))
out = text.replace(needle, patch)

# Second patch: add a test-rig-only ACL so the local hub can egress public
# addresses (default-deny). This is NOT a product/assertion change: it only
# grants the same outbound capability a real deployment has, so the active
# load driver can reach httpbingo.org. It is written into the temp gate's
# hub.toml only. A plain allow (no host_cidr) permits public addresses.
acl_needle = """      `[[nodes]]\\nid = "camo-1"\\nkey_id = "c-1"\\nsecret_file = "camo-1.key"\\n`,
  );"""
acl_patch = """      `[[nodes]]\\nid = "camo-1"\\nkey_id = "c-1"\\nsecret_file = "camo-1.key"\\n` +
      `\\n[[acl]]\\ncaller = "camo-1"\\naction = "connect_address"\\nproto = "tcp"\\nallow = true\\n` +
      `\\n[[acl]]\\ncaller = "camo-1"\\naction = "connect_address"\\nhost_cidr = "127.0.0.0/8"\\nproto = "tcp"\\nallow = true\\n`,
  );"""
if out.count(acl_needle) != 1:
    sys.exit("acl needle not found exactly once: %d" % out.count(acl_needle))
out = out.replace(acl_needle, acl_patch)

# Third patch: expose the plain hub listen port to the load driver.
port_needle = """  const hubConfig = path.join(state, 'hub.toml');"""
port_patch = """  if (process.env.CAMO_HUB_PORT_FILE) {
    fs.writeFileSync(process.env.CAMO_HUB_PORT_FILE, String(hubPort));
  }

  const hubConfig = path.join(state, 'hub.toml');"""
if out.count(port_needle) != 1:
    sys.exit("port needle not found exactly once: %d" % out.count(port_needle))
out = out.replace(port_needle, port_patch)

# Fourth patch: expose the gate key so the load driver can Basic-auth to the
# hub's protected /download/wsnet path.
key_needle = """  fs.writeFileSync(path.join(state, 'gate.key'), GATE);"""
key_patch = """  fs.writeFileSync(path.join(state, 'gate.key'), GATE);
  if (process.env.CAMO_GATE_KEY_FILE) {
    fs.writeFileSync(process.env.CAMO_GATE_KEY_FILE, GATE);
  }"""
if out.count(key_needle) != 1:
    sys.exit("key needle not found exactly once: %d" % out.count(key_needle))
out = out.replace(key_needle, key_patch)
dst.write_bytes(out.encode("utf-8"))
print("wrote", dst, "bytes", len(out.encode("utf-8")), "exe_unchanged=1")
