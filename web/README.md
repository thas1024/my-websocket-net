# wsnet browser client (`web/`)

The browser half of wsnet: a wasm protocol core (`crates/wsnet-web`), a portal
that runs it, an MV3 extension ("exit arm") that lifts the cross-origin limit,
and a Node-based end-to-end test against a real Hub. Design rationale:
[`docs/RESEARCH-BROWSER-CLIENT.md`](../docs/RESEARCH-BROWSER-CLIENT.md).

```
web/
├── portal/     index.html + main.js + style.css — the web app that IS the client
│   ├── session-link.js  WebSocket↔engine pump, shared with the e2e (see below)
│   ├── services.js      the published catalogue: dispatch exit vs map by name
│   ├── exit-service.js  the exit role (peer picks the URL)
│   ├── map-service.js   the map role (publisher picks the target)
│   ├── pkg/        wasm-bindgen glue, --target nodejs (used by web/e2e)
│   └── pkg-web/    wasm-bindgen glue, --target web (loaded by the portal page)
├── admin/      index.html + app.js + style.css — the Hub's management page
│               (served by the separate admin listener, DESIGN §9.4)
├── extension/  manifest.json + background.js + content.js — the exit arm (§10.2)
│               + popup.html/popup.js — the per-origin trust grant (§10.7)
└── e2e/        hub.toml + hub-map.toml + test-hub-handshake.mjs + test-proxy-flow.mjs
                + test-exit-node.cjs + test-exit-trust.cjs + probe-liability.mjs + run.sh
                + test-arm-protocol.cjs + test-exit-service.cjs + test-map-service.mjs
                + test-map-background.mjs (real extension, offscreen document)
                + lib/exit-target.cjs + lib/map-wire.mjs (the bytes both map tests speak)
crates/wsnet-web/  the Rust protocol core compiled to wasm
```

## Local checks from the repository root

With Node 24 and the generated WASM bindings in place, run the native Hub and
WASM integration suite using a single build for every fixture.

```bash
cargo build --locked --release -p wsnet
HUB_EXE=./target/release/wsnet bash web/e2e/run.sh
```

To check the embedded files, use Node 24 and Python 3.12. Run these commands
in a disposable checkout because the WASM build replaces generated files.
Keep the digest from the producer when testing on another host. Computing
it from a potentially stale download would defeat the comparison.

```bash
bash scripts/build-wasm.sh
export WSNET_WASM_SHA256="$(python3 -c 'import hashlib, pathlib; print(hashlib.sha256(pathlib.Path("web/portal/pkg-web/wsnet_web_bg.wasm").read_bytes()).hexdigest())')"
cargo build --locked --release -p wsnet
node --test web/e2e/test-fixture-process.cjs
python3 web/e2e/test_embedded_assets.py
node web/e2e/test-embedded-assets.mjs
```

The asset test starts a local release Hub on 127.0.0.1 port 18701.
`HUB_EXE` selects another binary and `PYTHON` selects the interpreter.
It compares the executable and portal downloads with local files, verifies
the three WASM copies against the build digest and reads every entry in
the standard extension ZIP. It does not install the extension or test its
permissions. Keep the expected ZIP inventory in `e2e/lib/check_assets.py`
in sync with intentional changes to packaged files.

Before extracting `wasm-bindings.tar.gz`, the CI build, unit and end-to-end
jobs run `python web/e2e/check_bindings.py` with `WSNET_BINDINGS_SHA256`
from the producer job. The check reads the archive itself so a tracked file
in the checkout cannot stand in for a missing member. Its inventory covers
the two portal packages, the extension bindings and six shared modules.

The separate `run.sh` suite defaults to the debug executable for the current platform. It owns
the local Hub ports 18701 and 18702 and the mapped HTTP target on 18799.
For remote fixtures use the individual tests. The local TLS test uses only
the fixtures' test CA. Never add that CA to system trust. Its 90-second idle
window reports passed, failed, skipped, deferred and profile-inapplicable
checks separately. A successful process exit covers the executed checks only.

With Playwright Core available, run the portal in headless Linux Chromium.
The extension check also needs a test browser that allows unpacked extensions.
Omitting WSNET_CHROMIUM keeps the default headed Edge configuration.
To exercise the actual download, set WSNET_EXTENSION_OUTPUT to a new directory
under an existing temporary folder when running test-embedded-assets.mjs.
Use that same path as EXT_DIR for both browser tests. The trust test maps
trust.test to loopback inside the test browser, so the server stays local.

```bash
WSNET_CHROMIUM=/usr/bin/chromium WSNET_BIN=./target/release/wsnet node web/e2e/test-hub-portal.cjs
WSNET_CHROMIUM=/usr/bin/chromium node web/e2e/test-exit-trust.cjs
WSNET_CHROMIUM=/usr/bin/chromium node web/e2e/test-arm-protocol.cjs
```

## Historical checks and scenarios

1. **Protocol core, host-tested.** `cargo test -p wsnet-web`: handshake +
   directional ChaCha20-Poly1305 seal/open + WS carrier framing, 6/6.
2. **Native e2e vs a real in-process Hub.** `tests/hub_handshake.rs` stands up a
   production `wsnet_hub::Hub` and drives `ClientHandshake` through the actual
   `GET /ws` bootstrap (text frame `{"t":"auth","d":"<base64>"}` → the same
   shape back); a wrong PSK is
   refused by the Hub. 2/2.
3. **wasm build.** `cargo build -p wsnet-web --target wasm32-unknown-unknown`
   succeeds (see "wasm recipe" below for the two non-obvious bits).
4. **wasm e2e vs a REAL Hub process.** `bash web/e2e/run.sh`: starts `wsnet hub serve`
   with `web/e2e/hub.toml`, then Node 22 loads the wasm and completes the real
   handshake over a real WebSocket — `Auth` signed in wasm, `AuthOk` verified in
   wasm, session keys derived, direction isolation asserted on the live keys.
   Output ends with `E2E OK: wasm core authenticated against a real Hub`.
5. **Full proxy traffic.** `web/e2e/test-proxy-flow.mjs` (part of `run.sh`):
   the FULL engine runs in wasm — `Hello` → `HelloOk` (Ready) → `Open` to a real
   TCP echo target → Hub exit dials it → `Data` round-trips → `Fin` closes.
   Output ends with
   `E2E OK: portal session-link proxied real TCP traffic through the Hub`.
6. **The real browser.** Load `http://127.0.0.1:8080` (`bash web/portal/serve.sh`,
   Hub up), fill Hub URL / key_id / node_id / PSK, Connect → the UI goes
   `ready (proxy active)`; the proxy panel opens a Hub-exit stream and shows the
   target's reply (screenshot: `portal/portal-live.png`).
7. **The browser as an exit node (§10).** `web/e2e/test-exit-node.cjs`: two
   portal pages on two origins act as two real wasm clients —

   ```
   page B (node b-2)  --Open(Service{browser-1/web-exit})-->  Hub
        Hub --relay-->  page A (node browser-1, exit node)
        A: extension DIAL (CORS-exempt fetch) --> https://www.google.com
        response streams back the same way: status 200 · 245 KB · title "Google"
   ```

   Both sessions are still `ready` after 12 s idle (the liability proof pump is
   live). Screenshots: `portal/exit-node-A.png`, `portal/exit-node-B.png`.
   Output ends with
   `E2E OK: browser exit node served the request, sessions still live after idle`.

8. **The arm's origin gate and its visibility (§10.7).** `web/e2e/test-exit-trust.cjs`
   serves the portal from **two** origins — loopback and this machine's LAN
   address — and checks the whole grant lifecycle in a real browser: loopback
   pairing with no click at all, LAN address refused without pretending the
   extension is missing, the refusal recorded as a pending request, the popup
   grant taking effect on the already-open page without a reload, pairing then
   succeeding on its own, the popup reporting that same tab as paired, and
   revocation flipping both back. Output ends with `E2E OK: origin trust gate`.

9. **What the arm can carry.** Two tests, two layers:
   `web/e2e/test-arm-protocol.cjs` talks to the content script exactly the way
   the portal does (no Hub, no wasm) and proves a POST arrives with its method,
   headers and body intact, a 256-byte binary body comes back byte-for-byte, and
   a WebSocket opens and echoes. `web/e2e/test-exit-service.cjs` does the same
   three things through a **real Hub with two real wasm clients**, which is what
   covers the service-stream framing (`{"method":…,"body_len":…}` line, then raw
   reply bytes). Output ends with `E2E OK: arm protocol` / `E2E OK: service
   stream`.

10. **A mapped service (USAGE §18).** `web/e2e/test-map-service.mjs` publishes
    **two** services in one `Hello` — a live map and one whose target refuses
    every connection — and reaches the live one with plain HTTP bytes through a
    real Hub: `GET`, a `POST` with headers and a body, a 256-byte binary body
    byte-for-byte, a target 404 passed through, a 200 KiB body (which exercises
    the short-write retry), a `101` whose accept key the page computed itself,
    an echoed WebSocket message, and a `502` from the dead entry. Output ends
    with `E2E OK: mapped service served HTTP and WebSocket through a real Hub`.

11. **The session outlives the tab (§10.8).** `web/e2e/test-exit-background.cjs`
    hands a running session from the portal tab to the extension's **offscreen
    document**, then *closes the tab* and keeps going: a peer still POSTs a body
    through the (now headless) exit node and gets a byte-identical echo, the
    popup reports `running as "browser-1"`, reopening the portal adopts the
    background session instead of opening a second one for the same node, and
    `Take over in this tab` moves it back. Output ends with
    `E2E OK: background session`. Screenshots: `portal/exit-background.png`,
    `portal/exit-background-popup.png`.

12. **A mapped service in the background session.** `web/e2e/test-map-background.mjs`
    is the one test where nothing is faked: a real Edge with the real extension
    publishes `map:local-web` + `map:dead-web` from the fragment, hands the
    catalogue to the offscreen document, and the tab is **closed**. A Node peer
    then reaches `local-web` through the Hub with plain HTTP — GET, POST with a
    header and a body, a 256-byte binary body, a target 404 — and upgrades to
    WebSocket, getting a `101` whose accept key the offscreen document computed
    and an echoed message back over the worker's socket. The dead entry is still
    a 502, the popup reports `serving local-web（映射）`, and stopping the session
    makes the peer's next `Open` be refused rather than hang. Output ends with
    `E2E OK: mapped service served from the background session after the tab
    closed`. Needs a browser, so it is not part of `run.sh`:
    `NODE_PATH=$PWD/tmp/pw/node_modules node web/e2e/test-map-background.mjs`
    (headless by default; `HEADFUL=1` shows the window).

## Two roles, one page

The portal publishes a **catalogue** — one row per service, any mix of the two
roles — in a single `Hello`:

* **exit** — the peer names the URL. Every inbound `Open(Service)` is accepted
  and served by the exit arm, so the *browser* is the egress and the Hub only
  relays sealed frames. The Hub never dials the target on this path.
* **map** — the publisher names the target, once. The peer sends ordinary HTTP
  bytes and the page terminates them (USAGE §18). No JSON line, no caller-side
  knowledge of where the service actually lives.

Reaching a target through someone else's browser is the third thing the page
does, and it is not a publication at all: give the peer's `node_id` + service
name + URL, and the page opens a service stream. For an *exit* service it sends
one JSON line (`{"method":…,"url":…,"body_len":…}`) plus the body; a `ws(s)://`
URL instead relays a live socket both ways. For a *map* service the same stream
carries plain HTTP instead — the caller cannot tell the two apart at the Open,
only at the first byte.

The wire protocol for the exit role is deliberately tiny:

```
B -> A   {"method":…,"url":…,"headers":…,"body_len":N}\n   then exactly N bytes
         {"kind":"ws","url":…}\n                        for a live socket
A -> B   {"status":…,"headers":[[k,v],…]}\n               then raw bytes
```

The reply bytes are never decoded as UTF-8 on the way through — an earlier
version did that and shifted binary responses by a few bytes. A bare
`GET <url>\n` is still accepted, because that is what the first version sent.

## Language, and the machine-readable state

All three browser-facing surfaces are Chinese: the portal (`web/portal`), the
management page (`web/admin`) and the extension popup (`web/extension`), plus the
generated `/download/` page. Prose, labels, placeholders and status lines are
Chinese; identifiers, protocol names (`AuthOk`, `HelloOk`, `Open`), config keys
and status codes stay as they are — they are what the Hub and the docs call them.

The status elements (`#conn-state`, `#arm-state`, `#bg-state`, the popup's two
live cards, the admin page's `#status`) carry **two** things: the Chinese text a
person reads, and a stable English token on `data-state`
(`idle | connecting | authenticating | ready | closed | error | gate-needed |
background | probing | untrusted | paired | pair-failed | missing | none |
running | needs-extension | too-old`). The e2e suite asserts on the token, never
on the wording, so a translation or a rewording cannot break the acceptance
suite — and no English substring has to survive inside the Chinese sentence just
to keep a test green.

The two proxy result panes are prose rather than state (`状态 200 · 256 字节`),
so the tests match those strings directly; they are the only text assertions
left in `web/e2e`.

## The shared session link

`web/portal/session-link.js` is the WebSocket↔engine pump used by the portal UI,
the extension's offscreen host and the e2e suite — one file, three hosts, so the
browser's exact logic is what the e2e proves. The host injects the wasm module
(`core`) because the glue differs (`pkg-web` async-init in the browser vs `pkg`
sync import in Node; Node 22 ships a native WebSocket with the same browser
shape).

`scripts/build-wasm.sh` copies it (plus `arm.js`, `bytes.js`, `services.js`,
`exit-service.js`, `map-service.js`) into `web/extension/shared/` so the
background host runs the same code rather than a second implementation. Adding a
module to the portal without adding it to that copy list is how the offscreen
host ends up with an import it cannot resolve — and it only shows up at handover
time, not at page load.

API: `connect()` (resolves when `HelloOk` lifts the Ready barrier),
`open(host, port)` / `openService(node, name)` → `{ id, opened, done, send, fin }`
where `done` resolves with ALL inbound bytes once the target half-closes
(one-shot request/response), plus `onLog/onState/onEvent` callbacks for the UI.
As an exit node, `onInboundOpen(info)` receives each peer stream with
`accept/reject/write/fin` and `onData/onEnd` hooks.

## Module files, and how to check them

| File | Role |
| --- | --- |
| `portal/main.js` | the page: form, connect, both roles, background controls |
| `portal/session-link.js` | WebSocket ⇄ wasm engine pump |
| `portal/arm.js` | the arm transport (`DIAL/DATA/EOF/RESET` frames + `CTL` calls) |
| `portal/exit-service.js` | the exit role: serves an inbound `Open(Service)` |
| `portal/map-service.js` | the map role: terminates HTTP/1.1 + WebSocket against a publisher-chosen target |
| `portal/services.js` | the catalogue: one inbound handler, dispatched on `destination.name` |
| `portal/bytes.js` | base64 + concat, shared by all three hosts |
| `extension/offscreen.js` | the background host (same modules, no UI) |
| `extension/arm-bridge.js` | `window.postMessage` ⇄ Port relay inside the extension |
| `extension/background.js` | the dialler, the origin gate, the session supervisor |

`node --check file.js` is **not** a module check: it let a duplicate `const`
through, and the module then failed to evaluate in the browser, which surfaces
only as `Receiving end does not exist` from the worker. Use:

```bash
node --experimental-vm-modules web/e2e/check-modules.cjs   # every web/**/*.js
```

## Running the portal

**Release path — no Python, no pasted key:**

```bash
wsnet portal --config ./wsnet-client/client.toml            # plain client
wsnet portal --config ./wsnet-client/client.toml --exit-service web-exit
wsnet portal --config ./wsnet-client/client.toml --map local-web=http://127.0.0.1:8080
```

`--map` is repeatable and pre-fills the page's service table with a **mapped**
service: peers reach `http://127.0.0.1:8080` on this machine as the wsnet
service `local-web`, over HTTP/WS (USAGE §18).

`wsnet portal` (`bins/wsnet/src/portal.rs`) serves this directory itself, refuses
to bind anything but loopback, and — with `--config` — answers
`/bootstrap.json` with the Hub URL / node / key from `client.toml`, so the page
opens **already connected**. That route is loopback-only and `no-store`, and the
key never appears in the URL. The directory is found automatically
(`<exe>/portal` in a release, `web/portal` in a checkout).

**Static path — any web server:**

```bash
bash web/portal/serve.sh        # python http.server on 127.0.0.1:8080
# Hub: wsnet hub serve --config web/e2e/hub.toml (node browser-1 / key b-1)
```

Fill Hub URL `ws://127.0.0.1:18701/ws`, the registered `key_id`/`node_id` pair,
the node PSK (hex), Connect. The `node_id` MUST be one the Hub config registers
(an unregistered id is dropped with a clean `code=1000` close). The proxy panel
sends your raw bytes through a Hub-exit stream — the default template is an
`HTTP/1.0` GET, and any raw TCP service works (the e2e uses a dumb echo).

The exit arm needs the extension loaded (see below); without it the page still
works as a plain client, and an inbound `Open` is answered `502 arm not paired`.

## Release

There is **one artifact**: `wsnet`. It is the Hub and the client, and the Hub
serves the portal, the wasm core, the extension and its own executable from
`/portal/` and `/download/` — all compiled in by
`crates/wsnet-hub/build.rs`. `scripts/release.sh` produces it;
`docs/RELEASE.md` covers the shapes and the remaining gaps.

Two regression tests guard the release-facing properties:

* `web/e2e/test-hub-portal.cjs` — the Hub serves everything, a browser opens
  `http://<hub>/portal/#node=…&key=…&psk=…`, derives `ws://<hub>/ws` from the page
  origin and reaches `ready (proxy active)`; the downloads are byte-checked
  (wasm magic, PE/ELF header, ZIP central directory) and the session survives
  12 s idle.
* `web/e2e/test-portal-bootstrap.cjs` — the loopback path: `wsnet portal
  --config client.toml` serves `/bootstrap.json`, so the page opens already
  connected with zero input.

## The exit arm (MV3 extension)

`web/extension/` is the privileged egress: the portal page cannot make
cross-origin requests, an extension with `host_permissions: <all_urls>` can. The
content script is a pure opaque-frame relay — the PSK and the session never
cross that boundary.

**It injects everywhere, and that is on purpose.** The portal can be served from
any origin (a public Hub, a LAN address, a dev server, any port), and a manifest
`matches` list is fixed at install time, so an enumeration can never be
complete. Trust is therefore a *runtime* per-origin grant kept in
`chrome.storage.local`: `127.0.0.1` / `localhost` / `portal.local` / `::1` are
implicitly trusted (the user's own machine), everything else is refused until
the user clicks **Trust this site** in the popup. A refused `PAIR` is recorded
as a "requested access" row, so the popup can offer a one-click grant instead of
making anyone copy an origin around.

The popup also reports the arm's **live state for the current tab** —
`not connected in this tab` / `connected, not paired yet` / `paired — this tab
may dial`, plus how many requests it has carried and the last target. A grant
and actual use look identical otherwise, and "paired" is a per-tab fact the
portal keeps in its own memory, so the worker tracks it per Port. Pairing itself
grants nothing, so the portal asks once per page load instead of making anyone
click a button. Design note: `docs/RESEARCH-BROWSER-CLIENT.md` §10.7.

```
web/e2e/test-exit-node.cjs     # loads the extension, drives both roles
web/e2e/test-exit-trust.cjs    # the origin gate: loopback / refused / grant / revoke
web/e2e/test-arm-protocol.cjs  # what the arm carries: POST body, binary, websocket
web/e2e/test-exit-service.cjs  # the same three, through a real Hub and two portals
```

The arm's protocol is `DIAL {addr, kind, method?, headers?, body_len?}` + `DATA…` + `EOF`, answered
with `META` (status/headers) and `DATA` frames. A DIAL that promises `body_len` bytes parks the
`fetch` until they arrive — that is what makes POST possible without buffering the whole body
somewhere else. Between two portals the service stream is one JSON line plus exactly `body_len`
bytes, and the reply is a JSON line plus **raw** bytes (a UTF-8 round-trip would corrupt every
image and gzip). `ws(s)://` targets skip the one-shot framing and relay until either side closes.

Chromium/Edge loading the extension from the command line needs
`--load-extension=<dir>` **and** `--disable-features=DisableLoadExtensionCommandLineSwitch`
(Chromium 137+ turned the flag into a no-op outside dev builds; without it the
extension silently never loads and the arm never pairs).

### Running the exit tests locally (two nodes, no public Hub)

`web/e2e/hub-bg.toml` is the two-node fixture the exit tests need (`browser-1`
publishes `web-exit`, `b-2` calls it):

```bash
./target/release/wsnet.exe hub serve --config web/e2e/hub-bg.toml &

export HUB_URL=ws://127.0.0.1:18702/ws
export PSK_A=$(cat web/e2e/browser-1.key)   # exit node
export PSK_B=$(cat web/e2e/b-2.key)         # caller
export NODE_PATH=<managed node>/node_modules
node web/e2e/test-exit-background.cjs
```

Three ACL details that fail with unhelpful messages when missing:

* the exit node needs `connect_address` for the range it dials — loopback is a
  reserved range and is **refused by default** (`egress refused a reserved
  address`);
* the caller needs `connect_service` naming `node` **and** `service` — without
  it the Hub answers `no acl rule permits this access` before the publisher is
  ever asked;
* `connect_address` on the caller does **not** cover opening a service; they are
  different actions.

## wasm recipe (the non-obvious parts)

```bash
# one-time
rustup target add wasm32-unknown-unknown                      # (installed)
cargo install wasm-bindgen-cli --version 0.2.128              # must match the wasm-bindgen crate EXACTLY

# build + glue
cargo build -p wsnet-web --target wasm32-unknown-unknown
wasm-bindgen --target nodejs --out-dir web/portal/pkg  target/wasm32-unknown-unknown/debug/wsnet_web.wasm
wasm-bindgen --target web    --out-dir web/portal/pkg-web target/wasm32-unknown-unknown/debug/wsnet_web.wasm

# e2e against a real Hub
bash web/e2e/run.sh
```

Footguns learned on the way, all handled in-tree:

* **`wsnet-session` feature split.** `default = ["registry"]` keeps engine/bind/
  recovery-budget for native consumers; the wasm build uses
  `wsnet-session = { path = "../wsnet-session", default-features = false }` —
  a **direct path dep**, because a member's `default-features = false` is
  ignored when the dep comes from `[workspace.dependencies]`.
* **tokio feature set.** `wsnet-session` pins a minimal tokio
  (`rt, sync, time, macros`) instead of the workspace entry: cargo *unions*
  features, so a `cfg(wasm32)` override cannot subtract `net`, and `net` pulls
  `mio`, which does not compile for wasm32. Nothing in the crate actually needs
  net/fs/signal.
* **getrandom, twice.** The graph carries getrandom 0.2 (rand 0.8) and 0.4
  (rand_core 0.10); wasm needs `js` on the former and `wasm_js` on the latter,
  enabled under renamed aliases in `wsnet-web`'s wasm32 deps.
* **i64 ↔ BigInt.** `begin_auth(now_secs)` takes a JS `BigInt`
  (`BigInt(Math.floor(Date.now()/1000))`); so do the u64 stream-id params —
  `session_send_data`/`session_fin` must be handed a `BigInt`, not a number.
* **nodejs glue shape.** `--target nodejs` loads the wasm synchronously at
  import and exports the items directly — there is no `init()` to await.
* **CSP vs WebAssembly.** A `script-src 'self'` policy silently blocks wasm
  compilation in every browser (`WebAssembly.instantiateStreaming` violates
  CSP). The portal adds **`'wasm-unsafe-eval'`** — the minimal, eval-free
  permission that allows compiling wasm without opening inline/eval holes.
  Node e2e cannot catch this; only a real browser run can.
* **Outbound envelopes.** Take engine output with `session_poll_outgoing` (it
  wraps `as_bytes().to_vec()` + `ws::encode`); the raw `into_vec()` asserts on
  control envelopes that carry a staged-liability lease.
* **A service `target` must parse as `host:port`.** The browser publishes a
  *label*, not an address, but `wsnet_registry::parse_target` still rejects
  port 0 — `target: "browser-exit:0"` fails `publish` with
  `BadServiceName`/`BadTarget`, the Hub logs one `WARN refusing service
  registration`, and every peer `Open(Service)` then fails with
  `the publishing node has no live lease on this hub`. Use a non-zero
  placeholder port.
* **The strict liability gate is host-driven.** `AuthOk` alone does not turn
  proofs on: the host must call `liability_activate(authok_capabilities, [])`
  before `Hello` (the engine then completes the gate from `HelloOk`). Skipping
  it leaves the proof receiver inactive, so every inbound challenge is refused
  with `liability_inactive` and the Hub closes the session ~12 s later
  (`the independent liability proof scope expired`) while both sides still look
  healthy. Two engine calls are needed on the browser side:
  `liability_tick(now)` on the interval (advance the clocks, then issue or retry
  a round) **and** `liability_service_attestor(now, &fields)` for each
  `SessionEvent::LiabilityPing`. Ticking without draining the outbound lanes
  sends nothing either — `session_tick` only *queues* the frames.
* **Content-script handshake races `document_start`.** The arm announces itself
  when the content script runs, which is before the portal's module script
  installs its listener, so the announcement is lost. The page probes
  (`ARM_PROBE`) for a few seconds and the content script answers.
* **A stale `pkg-web` looks exactly like a protocol bug.** `build.rs` embeds
  `web/portal/pkg-web/` **byte for byte** — it never rebuilds the core. So any
  edit under `crates/wsnet-{web,session,crypto,transport,limits}/src/` needs
  `scripts/build-wasm.sh` **before** `scripts/release.sh`, or the shipped binary
  pairs a fresh Hub with a two-day-old browser core. The failure is deceptive:
  the handshake is fine (`Auth`/`AuthOk` both pass, the socket stays open, the
  UI reports "authenticating"), but the `Hello` the old core seals does not open
  under the new engine, so the Hub logs exactly one
  `dropping an unauthenticated envelope` and never answers `HelloOk`. Nothing
  crashes, nothing warns, and the native node client is unaffected — only a real
  browser run shows it. Check before every release:

  ```bash
  ls -la web/portal/pkg-web/wsnet_web_bg.wasm          # must be NEWER than:
  ls -la crates/wsnet-session/src/engine.rs \
         crates/wsnet-transport/src/ws.rs \
         crates/wsnet-web/src/*.rs
  ```

  `wasm-bindgen` lives at `../.tools/cargo/bin/wasm-bindgen.exe` and
  `wasm32-unknown-unknown` is installed only on the **stable** toolchain, so run
  the script with `RUSTUP_TOOLCHAIN=stable` and `CARGO_HOME=../.tools/cargo`.
* **Chromium 137+ kills `--load-extension`.** See the exit-arm section: the
  `DisableLoadExtensionCommandLineSwitch` feature has to be disabled or the
  extension never loads.

## Host build / test (offline)

```bash
MW=/c/Users/Administrator/Desktop/workspace/.tools/mingw64
TC=/c/Users/Administrator/Desktop/workspace/.tools/rustup/toolchains/stable-x86_64-pc-windows-gnu
cd /path/to/my-websocket-net
mkdir -p target/tmp
export PATH="$MW/bin:$TC/bin:$TC/lib/rustlib/x86_64-pc-windows-gnu/bin/self-contained:$PATH"
export CARGO_HOME=/c/Users/Administrator/Desktop/workspace/.tools/cargo
export NO_PROXY="127.0.0.1,localhost"
export TMP="$PWD/target/tmp" TEMP="$TMP" TMPDIR="$TMP"          # sandbox forbids the system Temp
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="x86_64-w64-mingw32-gcc"
cargo test -p wsnet-web --offline
```

* `mingw64/bin` **first** so the real `x86_64-w64-mingw32-gcc` (with its
  sysroot) is used; rust's bundled `self-contained` wrapper cannot find the CRT.
* `TMP/TEMP/TMPDIR` inside the workspace — the sandbox denies the system temp
  dir, which breaks `dlltool` during any `windows-sys`/`getrandom` rebuild.
* `CARGO_TARGET_..._LINKER` (not `RUSTFLAGS`) so the rlib cache is not
  invalidated into a full rebuild.
* Use the `stable` toolchain: the existing `target/` cache was built with it.
