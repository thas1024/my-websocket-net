// wsnet Exit Arm — arm bridge inside the offscreen document.
//
// This is the same relay as `content.js`, minus the trust gate: the offscreen
// document *is* the extension, so there is no page origin to judge. It exists
// only because the arm transport (`shared/arm.js`) speaks `window.postMessage`,
// and a worker is one hop too far from `chrome.runtime`.
//
//   shared/arm.js  --window.postMessage({target})-->  this file
//                  --chrome.runtime Port-->          background.js (the dialler)
//
// Frames stay opaque: no PSK, no session keys, no request bodies cross here
// beyond what the arm already carries.

'use strict';

(() => {
  const TOKEN = 'wsnet-exit-arm';
  let port = null;

  function ensurePort() {
    if (port) return port;
    port = chrome.runtime.connect({ name: TOKEN });
    port.onMessage.addListener((msg) => {
      window.postMessage({ source: TOKEN, payload: msg }, window.location.origin);
    });
    port.onDisconnect.addListener(() => {
      // Mandatory read: an unclean disconnect (worker killed) carries a
      // `lastError`, and leaving it unread logs "Unchecked runtime.lastError".
      void chrome.runtime.lastError;
      port = null;
      // Tell whoever is driving the arm that it went away, so a pending call
      // fails instead of waiting for a reply that cannot arrive.
      window.postMessage(
        { source: TOKEN, payload: { op: 'ARM_DISCONNECTED' } },
        window.location.origin,
      );
    });
    return port;
  }

  window.addEventListener('message', (ev) => {
    if (ev.source !== window) return;
    const data = ev.data;
    if (!data || data.target !== TOKEN || !data.frame) return;
    try {
      ensurePort().postMessage(data.frame);
    } catch {
      // Extension context invalidated (reload/update) — nothing to do here.
    }
  });
})();
