// End-to-end PROXY FLOW: the WASM browser core proxies real traffic through a
// REAL Hub process to a real TCP target — via the SAME shared module the
// browser portal drives (`web/portal/session-link.js`). If this passes, the
// portal's session logic is proven byte-for-byte against a live Hub.
//
//   echo target <-TCP- wsnet hub (real Hub, HubExit) <-WebSocket /ws-> Node 22 <-wasm-> wsnet-web core
//
// Run (repo root, Hub started by web/e2e/run.sh):
//   node web/e2e/test-proxy-flow.mjs

import net from "node:net";
import { randomUUID } from "node:crypto";
import * as core from "../portal/pkg/wsnet_web.js";
import { SessionLink } from "../portal/session-link.js";

const HUB = process.env.HUB_URL ?? "ws://127.0.0.1:18701/ws";
const PSK_HEX = process.env.PSK_HEX ?? "5a".repeat(32); // default: web/e2e/browser-1.key
const PROBE = new TextEncoder().encode(`wsnet-proxy-probe/${randomUUID()}`);

function fail(msg) {
  console.error(`E2E FAIL: ${msg}`);
  process.exit(1);
}

// -- a real TCP echo target the Hub exits to ---------------------------------
//
// Default: start one here (same host as this script). With ECHO_PORT set, use
// an echo ALREADY RUNNING on the Hub's host instead — right for a REMOTE Hub,
// whose exit dials 127.0.0.1 from ITS OWN machine (e.g. via an SSH tunnel).

let echo = null;
let echoPort;
if (process.env.ECHO_PORT) {
  echoPort = Number(process.env.ECHO_PORT);
  console.log(`[echo] using the Hub-host echo on 127.0.0.1:${echoPort}`);
} else {
  echo = net.createServer((socket) => {
    socket.on("data", (chunk) => socket.write(chunk));
  });
  await new Promise((resolve) => echo.listen(0, "127.0.0.1", resolve));
  echoPort = echo.address().port;
  console.log(`[echo] listening on 127.0.0.1:${echoPort}`);
}

// -- the session link (portal logic, Node host) -------------------------------

const link = new SessionLink({
  core,
  hubUrl: HUB,
  pskHex: PSK_HEX,
  hubId: "hub-a",
  keyId: "b-1",
  nodeId: "browser-1",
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

// -- one-shot request/response through the Hub's exit -------------------------

const stream = link.open("127.0.0.1", echoPort);
await stream.opened;
console.log(`[e2e] stream ${stream.id} opened, sending ${PROBE.length} bytes`);
stream.send(PROBE);
stream.fin();

let echoed;
try {
  echoed = await Promise.race([
    stream.done,
    new Promise((_, rej) => setTimeout(() => rej(new Error("timed out")), 10_000)),
  ]);
} catch (e) {
  fail(e.message);
}

if (echoed.length !== PROBE.length || Buffer.compare(Buffer.from(echoed), Buffer.from(PROBE)) !== 0) {
  fail(`echo mismatch: got ${Buffer.from(echoed).toString("utf8")}`);
}
console.log(`[e2e] echoed ${echoed.length} bytes back — payload matches, Fin round-trip done`);

link.close();
echo?.close();
console.log("E2E OK: portal session-link proxied real TCP traffic through the Hub");
process.exit(0);
