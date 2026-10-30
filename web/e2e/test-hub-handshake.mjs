// End-to-end: the WASM browser core authenticates against a REAL Hub process.
//
//   wsnet hub (real Hub, separate process)  <-WebSocket /ws->  Node 22  <-wasm->  wsnet-web core
//
// The JS driver owns the socket and the clock (exactly what the portal does in
// a browser); the wasm core owns the handshake and the crypto. The wire shape
// is the Hub's own bootstrap: one `{"t":"auth","d":"<base64>"}` text frame out,
// one of the same shape back (wsnet-hub/src/server.rs `bootstrap_auth`).
//
// Run (repo root):
//   node web/e2e/test-hub-handshake.mjs
// with the Hub started by web/e2e/run.sh.

// `--target nodejs` glue loads the wasm synchronously at import time and
// exports the items directly — there is no `init()` to await.
import { BrowserClient } from "../portal/pkg/wsnet_web.js";

const HUB = process.env.HUB_URL ?? "ws://127.0.0.1:18701/ws";
const PSK_HEX = process.env.PSK_HEX ?? "5a".repeat(32); // default: web/e2e/browser-1.key

/// The subprotocol the Hub selects; it refuses an upgrade that offers none.
const PROTOCOL = "chat";

function toB64(bytes) {
  return Buffer.from(bytes).toString("base64");
}

function frame(kind, bytes) {
  return JSON.stringify({ t: kind, d: toB64(bytes) });
}

function parseFrame(text) {
  const value = JSON.parse(text);
  if (typeof value?.t !== "string" || typeof value?.d !== "string") {
    throw new Error("not a carrier text frame");
  }
  return { kind: value.t, bytes: new Uint8Array(Buffer.from(value.d, "base64")) };
}

function fromHex(hex) {
  return new Uint8Array(Buffer.from(hex, "hex"));
}

console.log("[wasm] core initialised");

const client = new BrowserClient(
  PSK_HEX,
  "hub-a",
  "b-1",
  "browser-1",
  // `flow.credit` is REQUIRED by §4.1 capability negotiation; `client.browser`
  // is not yet a registered Hub capability and is filtered out of the
  // accepted list (RESEARCH-BROWSER-CLIENT.md §5).
  "flow.credit,carrier.ws,client.browser,recovery.challenge,transport.liability",
);

const nowSecs = BigInt(Math.floor(Date.now() / 1000)); // wasm-bindgen maps i64 → BigInt
const authHex = client.begin_auth(nowSecs);
console.log(`[wasm] Auth record signed, ${authHex.length} hex chars`);

let finished = false;

const ws = new WebSocket(HUB, [PROTOCOL]);

ws.onopen = () => {
  console.log(`[ws] open ${HUB}`);
  ws.send(frame("auth", fromHex(authHex)));
  console.log("[ws] Auth bootstrap sent (JSON text frame)");
};

ws.onmessage = (ev) => {
  if (typeof ev.data !== "string") {
    console.error("E2E FAIL: expected a text frame for AuthOk");
    process.exit(1);
  }
  const parsed = parseFrame(ev.data);
  if (parsed.kind !== "auth") {
    console.error(`E2E FAIL: expected an auth frame, got "${parsed.kind}"`);
    process.exit(1);
  }
  const info = JSON.parse(client.finalize_authok(Buffer.from(parsed.bytes).toString("hex")));
  console.log(`[wasm] AuthOk verified — session_id=${info.session_id} hub=${info.hub_id}`);

  // Directional key isolation on the LIVE wasm session: the client's own
  // outbound (c2s) envelope must NOT open as an inbound one — c2s and s2c are
  // different HKDF branches (DESIGN §4.2), the same property the native test
  // `wrong_direction_open_fails` asserts.
  const envelope = client.seal(new TextEncoder().encode("outbound"));
  let refused = false;
  try {
    client.open(envelope);
  } catch {
    refused = true; // "envelope authentication failed"
  }
  if (!refused) {
    console.error("E2E FAIL: own outbound envelope opened as inbound — direction keys leaked!");
    process.exit(1);
  }
  console.log("[wasm] direction isolation holds: own c2s envelope refused as s2c");

  finished = true;
  ws.close();
  console.log("E2E OK: wasm core authenticated against a real Hub");
  process.exit(0);
};

ws.onclose = (ev) => {
  if (!finished) {
    console.error(`E2E FAIL: hub closed before AuthOk (code=${ev.code} reason="${ev.reason}")`);
    process.exit(1);
  }
};

ws.onerror = () => {
  if (!finished) {
    console.error("E2E FAIL: websocket error");
    process.exit(1);
  }
};

setTimeout(() => {
  if (!finished) {
    console.error("E2E FAIL: no AuthOk within 15s");
    process.exit(1);
  }
}, 15_000);
