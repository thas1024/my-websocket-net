// End-to-end EXIT CHECK against a Hub this machine does not host.
//
// `test-proxy-flow.mjs` echoes against a target on the Hub's OWN host, so it
// needs the Hub and the echo to be co-located (loopback from the Hub's point of
// view). That is exactly what a Hub's ACL refuses by default: an ordinary
// `allow = true` rule covers public addresses only, and loopback or LAN needs
// an explicit CIDR rule. On a deployed Hub we do not want to punch such a hole
// just to run a test.
//
// So this check dials a PUBLIC target instead — an ordinary HTTP GET, whose
// response is read back through the tunnel. It proves the same three things
// (session Ready, exit dials, bytes flow both ways) without touching the ACL:
//
//   example.com:80 <-TCP- wsnet hub (deployed) <-WebSocket /ws-> Node 22 <-wasm-> wsnet-web core
//
// Run (repo root):
//   HUB_URL=wss://hub.example:8443/ws PSK_HEX=<hex> node web/e2e/test-hub-exit-http.mjs

import { randomUUID } from "node:crypto";
import * as core from "../portal/pkg/wsnet_web.js";
import { SessionLink } from "../portal/session-link.js";

const HUB = process.env.HUB_URL ?? "ws://127.0.0.1:18701/ws";
const PSK_HEX = process.env.PSK_HEX ?? "5a".repeat(32); // default: web/e2e/browser-1.key
const TARGET_HOST = process.env.TARGET_HOST ?? "example.com";
const TARGET_PORT = Number(process.env.TARGET_PORT ?? 80);

function fail(msg) {
  console.error(`E2E FAIL: ${msg}`);
  process.exit(1);
}

const link = new SessionLink({
  core,
  hubUrl: HUB,
  pskHex: PSK_HEX,
  hubId: process.env.HUB_ID ?? "hub-a",
  keyId: process.env.KEY_ID ?? "b-1",
  nodeId: process.env.NODE_ID ?? "browser-1",
  onLog: (line) => console.log(`[link] ${line}`),
  onState: (s) => console.log(`[link] state: ${s}`),
  onEvent: (ev) => {
    if (ev.type === "reset") fail(`stream ${ev.stream_id} reset (${ev.reason})`);
    if (ev.type === "bye") fail(`hub said bye: ${ev.reason}`);
  },
});

try {
  await link.connect(); // Auth -> AuthOk -> Hello -> HelloOk (Ready)
} catch (e) {
  fail(e.message);
}
if (!link.client.session_is_ready()) fail("connect() resolved but engine is not Ready");

// -- one real HTTP request through the Hub's exit -----------------------------

const stream = link.open(TARGET_HOST, TARGET_PORT);
await stream.opened;
console.log(`[e2e] stream ${stream.id} opened to ${TARGET_HOST}:${TARGET_PORT}`);

// A Host header and Connection: close, so the target answers once and hangs up
// — the tunnel then sees Fin and `stream.done` resolves with the whole body.
const request = [
  `GET /?wsnet=${randomUUID()} HTTP/1.0`,
  `Host: ${TARGET_HOST}`,
  "User-Agent: wsnet-e2e",
  "Accept: */*",
  "Connection: close",
  "",
  "",
].join("\r\n");
// `send` returns how many bytes the engine ACCEPTED; a short count is
// backpressure, not an error. Sending past it would silently truncate the
// request — a target that receives half a request just closes, and the tunnel
// reports a clean Fin with no bytes, which reads like a broken exit.
const payload = new TextEncoder().encode(request);
let sent = 0;
const deadline = Date.now() + 5_000;
while (sent < payload.length) {
  sent += stream.send(payload.subarray(sent));
  if (sent >= payload.length) break;
  if (Date.now() > deadline) fail(`backpressure stalled at ${sent}/${payload.length} bytes`);
  await new Promise((r) => setTimeout(r, 5));
}
// No `stream.fin()` here, deliberately.
//
// wsnet's half-close is correct — a local Hub plus a target that answers only
// AFTER it sees EOF returns the answer intact. But a DEPLOYED Hub often sits
// behind a transparent proxy (this one resolves every name into 198.18.0.0/15),
// and that middlebox tears the whole connection down on a client FIN: the same
// send-then-`shutdown(SHUT_WR)` from a plain Python socket to the same host
// returns 0 bytes. Since `Connection: close` makes the target hang up on its
// own, waiting for ITS Fin tests the tunnel without borrowing that quirk.
// Set `HALF_CLOSE=1` to send ours first and see what the deployment does.
if (process.env.HALF_CLOSE === "1") {
  stream.fin();
  console.log("[e2e] client half-close sent (HALF_CLOSE=1)");
}
console.log(`[e2e] request sent, ${sent} bytes`);

let response;
try {
  response = await Promise.race([
    stream.done,
    new Promise((_, rej) => setTimeout(() => rej(new Error("timed out after 15 s")), 15_000)),
  ]);
} catch (e) {
  fail(e.message);
}

const text = Buffer.from(response).toString("utf8");
const statusLine = text.split("\r\n", 1)[0];
console.log(`[e2e] ${response.length} bytes back, status line: ${statusLine}`);

if (!/^HTTP\/1\.[01] 2\d\d/.test(statusLine)) {
  fail(`expected a 2xx status line, got: ${statusLine || "(empty)"}`);
}
if (!/^server:|^content-type:/im.test(text)) {
  fail("the response carries no headers — the tunnel returned something other than HTTP");
}

link.close();
console.log(`E2E OK: ${HUB} exited a real HTTP request to ${TARGET_HOST}:${TARGET_PORT} and returned it intact`);
process.exit(0);
