// Byte helpers shared by the portal, the exit service and the offscreen host.
//
// They live in one file because a silent divergence here is expensive: an
// earlier version of the arm transport called `b64()` that only existed as
// `unb64()` on the portal side, and every request with a body hung forever
// while plain GETs worked.

/// Uint8Array -> base64 (binary-safe, no UTF-8 round-trip).
export function b64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

export function unb64(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function concat(chunks) {
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}
