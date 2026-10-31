// wsnet Exit Arm — content-script bridge.
//
// Injected into every page (manifest `content_scripts.matches` = `<all_urls>`),
// because the portal can be served from ANY origin — a Hub on a public host, a
// `wsnet portal` on loopback, a `portal.local` dev server. The manifest cannot
// enumerate those, so the *origin* gate moved out of `matches` and into the
// service worker's trusted-origin list (see background.js): this script relays,
// and the worker refuses to dial for an origin the user has not trusted.
//
// Consequence worth stating plainly: on an untrusted site this script still
// answers `ARM_PROBE`, because the page needs to be told *why* nothing works
// ("installed, not trusted" reads very differently from "not installed"). It
// relays no capability until the user grants the origin in the popup.
//
// It never touches the PSK or the session — only opaque frames (§10.2/§10.3).

'use strict';

(() => {
  const PORT_TOKEN = 'wsnet-exit-arm';

  // `null` until the worker answers; the page treats null as "not trusted yet"
  // and re-probes, so a slow worker delays the arm but never breaks it.
  let trusted = null;

  let port = null;
  function ensurePort() {
    if (port) return port;
    port = chrome.runtime.connect({ name: PORT_TOKEN });
    port.onMessage.addListener((msg) => {
      // SW -> page: re-emit as a window message the portal driver listens for.
      window.postMessage({ source: PORT_TOKEN, payload: msg }, window.location.origin);
    });
    port.onDisconnect.addListener(() => {
      // Mandatory read: a disconnect the page did not cause (worker killed,
      // extension reload) carries a `lastError`, and leaving it unread logs
      // "Unchecked runtime.lastError" in the page's console.
      void chrome.runtime.lastError;
      port = null;
      window.postMessage(
        { source: PORT_TOKEN, payload: { op: 'ARM_DISCONNECTED' } },
        window.location.origin,
      );
    });
    return port;
  }

  /// Close the channel ourselves before the browser tears it down for us.
  /// When this page is navigated away it goes into the back/forward cache, and
  /// Chrome closes any extension port it holds *with an error* — the source of
  /// "Unchecked runtime.lastError: The page keeping the extension port is moved
  /// into back/forward cache…". Disconnecting on `pagehide` is correct in every
  /// case (the document is leaving either way), and it makes the close an
  /// ordinary one instead of a bfcache eviction. Telling the page here (rather
  /// than relying on `onDisconnect`, which does not fire for the side that
  /// initiated it) lets the driver reset its pairing state immediately.
  function dropPort() {
    if (!port) return;
    try {
      port.disconnect();
    } catch {
      /* already gone */
    }
    port = null;
    window.postMessage(
      { source: PORT_TOKEN, payload: { op: 'ARM_DISCONNECTED' } },
      window.location.origin,
    );
  }

  window.addEventListener('pagehide', dropPort);

  // Restored from the back/forward cache: the same script instance resumes,
  // but its port (dropped above) and trust answer are history. Re-probe and
  // re-announce so the driver re-pairs without a reload.
  window.addEventListener('pageshow', (ev) => {
    if (!ev.persisted) return;
    trusted = null;
    refreshTrust();
  });

  function announce() {
    // `version` is how the page knows which control calls exist. An older
    // extension would silently swallow `CTL` (it answers a RESET it cannot
    // attribute), and the portal would sit on a timeout before connecting —
    // so the page is told the version up front and skips what is not there.
    window.postMessage(
      {
        source: PORT_TOKEN,
        payload: {
          op: 'ARM_PRESENT',
          trusted: trusted === true,
          version: chrome.runtime.getManifest().version,
        },
      },
      window.location.origin,
    );
  }

  /// Ask the worker whether this origin may drive the arm.
  ///
  /// `sendMessage` rather than a Port on purpose: a Port opened at
  /// `document_start` on every page would pin the MV3 service worker alive for
  /// as long as any tab is open. The Port is opened on first real frame
  /// instead, i.e. only when the arm is actually in use.
  function refreshTrust() {
    try {
      chrome.runtime.sendMessage({ op: 'ARM_STATUS' }, (reply) => {
        // Reading `lastError` is mandatory: without it a worker that is still
        // starting (or an extension reload) surfaces as an uncaught error.
        void chrome.runtime.lastError;
        if (typeof reply?.trusted !== 'boolean') return;
        const changed = reply.trusted !== trusted;
        trusted = reply.trusted;
        if (changed) announce();
      });
    } catch {
      /* extension context invalidated — nothing to do */
    }
  }

  // page -> SW
  window.addEventListener('message', (ev) => {
    if (ev.source !== window) return;
    const data = ev.data;
    if (!data || data.target !== PORT_TOKEN) return;
    // `ARM_PROBE` is the page's liveness check. This script runs at
    // `document_start`, so the one-shot announcement below usually fires
    // *before* the portal's module script installs its listener; the probe is
    // what makes detection reliable in both orders.
    if (data.frame && data.frame.op === 'ARM_PROBE') {
      // Do NOT answer before trust is known. Announcing `trusted:false` while
      // the worker is still deciding would make a trusted portal believe it
      // had been refused — and its "may I?" request would then be auto-granted
      // on loopback, silently pairing without the user ever seeing the code.
      // The portal re-probes every 300 ms, so waiting one round-trip is free.
      if (trusted === null) refreshTrust();
      else announce();
      return;
    }
    ensurePort().postMessage(data.frame);
  });

  // Trust can be granted (or revoked) while the page is open — the popup writes
  // `chrome.storage.local`, and content scripts can watch it. Re-announce so
  // the portal flips to "extension present" without a reload.
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'local' || !('wsnet.trustedOrigins' in changes)) return;
    refreshTrust();
  });

  refreshTrust();
})();
