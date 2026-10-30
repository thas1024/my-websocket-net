// Liability probe: connect, stay idle, and report every proof event.
//
// The Hub enforces the independent proof on its own timer (2 s due, 12 s
// expiry). A browser client that never answers a challenge is closed 12 s after
// the last complete proof, which is exactly what this probe exposes:
//
//   HUB_URL=wss://... PSK_HEX=<hex> node web/e2e/probe-liability.mjs
import * as core from '../portal/pkg/wsnet_web.js';
import { SessionLink } from '../portal/session-link.js';

const SECONDS = Number(process.env.SECONDS ?? 25);
const link = new SessionLink({
  core,
  hubUrl: process.env.HUB_URL ?? 'ws://127.0.0.1:18701/ws',
  pskHex: process.env.PSK_HEX ?? '5a'.repeat(32),
  keyId: process.env.KEY_ID ?? 'b-1',
  nodeId: process.env.NODE_ID ?? 'browser-1',
  exitService: process.env.EXIT_SERVICE ?? '',
  onLog: (l) => console.log('[log]', l),
  onState: (s) => console.log('[state]', s),
  onEvent: (e) => {
    if (e.type === 'liability_ping') {
      console.log('[proof]', e.attested ? 'attested' : `REFUSED ${e.reason}`);
    } else if (e.type !== 'pong' && e.type !== 'ping') {
      console.log('[event]', JSON.stringify(e).slice(0, 120));
    }
  },
});

await link.connect();
console.log('ready; idling', SECONDS, 's');
await new Promise((r) => setTimeout(r, SECONDS * 1000));
console.log('final state:', link.ready ? 'ready' : 'not ready');
link.close();
process.exit(link.ready ? 0 : 1);
