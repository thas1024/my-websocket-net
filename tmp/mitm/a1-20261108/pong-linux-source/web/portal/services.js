// The browser's published-service table: one inbound handler, two roles.
//
// A portal publishes a *catalogue*, not a single service. Every entry is one of
// two shapes, and the difference is who chooses the destination:
//
//   exit — the peer writes `{"method":…,"url":…}` and names any URL; the browser
//          replays it through the arm (exit-service.js, §10.2).
//   map  — the peer writes plain `GET /path HTTP/1.1`; the target configured
//          here decides where it goes (map-service.js).
//
// The Hub only knows names, so the split lives entirely here: an inbound
// `Open(Service{node,name})` is dispatched on `destination.name`.
//
// One arm serves them all. The arm is per-tab (and per-document in the
// background), not per-service, so a portal with one exit and three maps still
// pairs the extension once.

import { createExitService } from './exit-service.js';
import { createMapService } from './map-service.js';

/// @param {object} deps
/// @param {Array<{name: string, kind: string, target?: string}>} deps.services
/// @param {(line: string) => void} deps.log
/// @param {(text: string) => void} deps.setState
/// @param {() => boolean} deps.isPaired
/// @param {{call: Function, stream: Function}} [deps.dial]  test seam
export function createBrowserServices({
  services = [],
  log = () => {},
  setState = () => {},
  isPaired = () => true,
  dial = null,
}) {
  const table = new Map();
  const exit = createExitService({ log, setState, isPaired });

  for (const spec of services) {
    if (!spec || !spec.name) continue;
    if (spec.kind === 'map') {
      try {
        table.set(spec.name, {
          kind: 'map',
          service: createMapService({
            target: spec.target,
            log,
            setState,
            isPaired,
            dial,
          }),
        });
      } catch (error) {
        // A bad target must not take the whole catalogue down: the exit and the
        // other maps are still publishable, and the Hub was already told about
        // this name.
        log(`映射服务“${spec.name}”无法启用：${error.message}`);
      }
      continue;
    }
    table.set(spec.name, { kind: 'exit' });
  }

  function handleInboundOpen(info) {
    const name = info?.destination?.name ?? '';
    const entry = table.get(name);
    if (!entry) {
      info.reject('refused', 'no such published service');
      log(`入站流 ${info.streamId} 指向未发布的服务“${name}”——已拒绝`);
      return;
    }
    if (entry.kind === 'exit') {
      exit.handleInboundOpen(info);
      return;
    }
    entry.service.handleInboundOpen(info);
  }

  return {
    handleInboundOpen,
    /// Names actually served, for the status line. A map whose target failed to
    /// parse is absent: saying it is published would be a lie.
    names: [...table.keys()],
  };
}
