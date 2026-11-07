/* tslint:disable */
/* eslint-disable */

/**
 * One browser-side wsnet client. Construct one per Hub session.
 */
export class BrowserClient {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Builds and signs the `Auth` bootstrap, returning it hex-encoded — base64
     * it and send it as the envelope of the first `{"t":"auth","d":"…"}` text
     * frame on `GET /ws`.
     *
     * `now_secs` is the wall-clock seconds the driver reads from its host
     * (`Date.now() / 1000`), so the clock source stays in JS.
     */
    begin_auth(now_secs: bigint): string;
    /**
     * Verifies the Hub's hex-encoded `AuthOk` record and derives the session
     * keys. On success returns a JSON string:
     * `{ "session_id": "...", "session_epoch": "...", "hub_id": "..." }`.
     */
    finalize_authok(authok_hex: string): string;
    /**
     * The negotiated hub id, once the session exists.
     */
    hub_id(): string | undefined;
    /**
     * Starts a handshake against `hub_id`.
     *
     * `capabilities` is comma-separated (e.g. `"flow.credit,carrier.ws"`).
     * `flow.credit` is REQUIRED by the Hub's capability negotiation — an Auth
     * without it is refused before AuthOk.
     */
    constructor(psk_hex: string, hub_id: string, key_id: string, node_id: string, capabilities: string);
    /**
     * Opens one Hub→client envelope back into its record plaintext.
     */
    open(envelope: Uint8Array): Uint8Array;
    /**
     * Seals one client→Hub record; returns the full AEAD envelope.
     */
    seal(plaintext: Uint8Array): Uint8Array;
    /**
     * Seals a record and wraps it in the WebSocket carrier frame (carrier=ws).
     */
    seal_ws(plaintext: Uint8Array): Uint8Array;
    /**
     * Accepts an inbound `Open` (this browser is the exit). `request_id_hex`
     * is the `request_id` carried by the `open` event.
     */
    session_accept(stream_id: bigint, request_id_hex: string): void;
    /**
     * Feeds one inbound WebSocket **Binary** frame into the engine.
     *
     * Returns a JSON string `{"outcome":"Fresh|Duplicate|...","events":[...]}`
     * with every event the frame produced (hello_ok / open_result / ready /
     * data / fin / reset / ping / pong / bye / state / dropped). Legacy
     * keepalive `Ping` records are answered automatically (Pong queued on the
     * control lane; drain it with `session_poll_outgoing`).
     */
    session_feed(frame: Uint8Array): string;
    /**
     * Half-closes the caller's side of a stream.
     */
    session_fin(stream_id: bigint): void;
    /**
     * Queues the `Hello` registration (no services — the browser publishes
     * none). `HelloOk` is the business barrier: `session_open_*` and
     * `session_send_data` work only after it.
     */
    session_hello(): void;
    /**
     * Queues `Hello` **publishing one exit service** (browser as an exit node,
     * §10.2). Kept for drivers that only publish that one role; it is exactly
     * `session_hello_services(["exit\t<name>"])`.
     *
     * Peers then reach this browser with
     * `Open(Service { node: <our node_id>, name: <service> })`; every inbound
     * `Open` surfaces as a `{"type":"open",...}` event from `session_feed`,
     * which the host answers with `session_accept` / `session_reject`.
     */
    session_hello_exit(service_name: string): void;
    /**
     * Queues `Hello` publishing **a list of services** — the browser's whole
     * catalogue in one registration.
     *
     * Each spec is `"<kind>\t<name>"`:
     *
     * * `kind = "exit"` — the browser replays a *caller-chosen* URL through the
     *   exit arm (§10.2). The peer decides the target.
     * * `kind = "map"`  — the browser terminates HTTP/WS itself and dials a
     *   *publisher-chosen* target (the portal's own `http://127.0.0.1:8080`).
     *   The peer only sends ordinary request bytes.
     *
     * Both are `proto = tcp` on the wire: that is the transport the Hub opens a
     * stream over, not a promise that the browser can speak raw TCP. The
     * registered `target` is a **label**, never the publisher's local URL — the
     * browser cannot dial it, and a Hub-side registry entry must not leak where
     * a publisher's own service lives. It still has to be a syntactically valid
     * `host:port` for the Hub's registry (`wsnet_registry::parse_target`
     * rejects port 0), hence the placeholder port.
     *
     * An empty list is the same as `session_hello` (publish nothing).
     */
    session_hello_services(specs: string[]): void;
    /**
     * The session id (hex) — a routing label, never a bearer credential (§4.4).
     */
    session_id_hex(): string | undefined;
    /**
     * A-5 / R2: whether this session's liability clock is in `Active`.
     *
     * The portal's periodic `GET /api/peers` is management-plane traffic that
     * used to run completely outside the liability phase gate: a fixed 5 s
     * `setInterval` kept producing a C>S request even while the browser leg had
     * nothing to say. The portal now asks this getter before each poll tick and
     * skips the tick while the clock is `Idle`. A bool keeps the JS side to one
     * comparison — the enum has exactly two variants today.
     *
     * `true` is also the answer before `session_start` has built a driver.
     * That is a fail-open default for a *live client* whose phase is not yet
     * knowable; the portal separately decides what "no client at all" means,
     * because a page with no session has no liability clock to consult and
     * must not keep emitting periodic uplink either.
     */
    session_is_liability_active(): boolean;
    /**
     * Whether the `HelloOk` barrier has lifted.
     */
    session_is_ready(): boolean;
    /**
     * Opens a stream to `host:port` (Hub exit, tcp for now). Returns the
     * stream id (BigInt in JS). `request_id_hex` is 32 hex chars; a fresh one
     * per logical operation makes the open idempotent (§5.2).
     */
    session_open_address(host: string, port: number, request_id_hex: string): bigint;
    /**
     * Opens a stream to a **published service** on `node` (this is how a
     * client reaches a browser exit node: `node = "browser-1"`,
     * `name = "web-exit"`). Returns the stream id (BigInt in JS).
     */
    session_open_service(node: string, name: string, request_id_hex: string): bigint;
    /**
     * Drains one sealed, ws-carrier-encoded frame from the engine's lanes
     * (control first, §7.5). Send the returned bytes as one WebSocket
     * Binary frame; `null` when both lanes are empty.
     */
    session_poll_outgoing(): Uint8Array | undefined;
    /**
     * Refuses an inbound `Open` (`status` is a wire name: refused / denied /
     * offline / unreachable / timeout).
     */
    session_reject(stream_id: bigint, request_id_hex: string, status: string, detail: string): void;
    /**
     * Sends ordered bytes on a stream. Returns how much was queued
     * (backpressure is a short count, not an error).
     */
    session_send_data(stream_id: bigint, payload: Uint8Array): number;
    /**
     * Builds the full session engine from the verified handshake.
     *
     * Consumes the handshake crypto: from here the ENGINE seals every
     * envelope (it owns the packet-number allocator), and the JS side talks
     * only through `session_*` methods plus the raw WebSocket.
     */
    session_start(): void;
    /**
     * One liability pump round at `now_ms` (call on an interval, like the
     * native driver does; `Date.now()` in JS).
     */
    session_tick(now_ms: number): void;
}

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_browserclient_free: (a: number, b: number) => void;
    readonly browserclient_begin_auth: (a: number, b: bigint) => [number, number, number, number];
    readonly browserclient_finalize_authok: (a: number, b: number, c: number) => [number, number, number, number];
    readonly browserclient_hub_id: (a: number) => [number, number];
    readonly browserclient_new: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number) => [number, number, number];
    readonly browserclient_open: (a: number, b: number, c: number) => [number, number, number, number];
    readonly browserclient_seal: (a: number, b: number, c: number) => [number, number, number, number];
    readonly browserclient_seal_ws: (a: number, b: number, c: number) => [number, number, number, number];
    readonly browserclient_session_accept: (a: number, b: bigint, c: number, d: number) => [number, number];
    readonly browserclient_session_feed: (a: number, b: number, c: number) => [number, number, number, number];
    readonly browserclient_session_fin: (a: number, b: bigint) => [number, number];
    readonly browserclient_session_hello: (a: number) => [number, number];
    readonly browserclient_session_hello_exit: (a: number, b: number, c: number) => [number, number];
    readonly browserclient_session_hello_services: (a: number, b: number, c: number) => [number, number];
    readonly browserclient_session_id_hex: (a: number) => [number, number];
    readonly browserclient_session_is_liability_active: (a: number) => number;
    readonly browserclient_session_is_ready: (a: number) => number;
    readonly browserclient_session_open_address: (a: number, b: number, c: number, d: number, e: number, f: number) => [bigint, number, number];
    readonly browserclient_session_open_service: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [bigint, number, number];
    readonly browserclient_session_poll_outgoing: (a: number) => [number, number, number, number];
    readonly browserclient_session_reject: (a: number, b: bigint, c: number, d: number, e: number, f: number, g: number, h: number) => [number, number];
    readonly browserclient_session_send_data: (a: number, b: bigint, c: number, d: number) => [number, number, number];
    readonly browserclient_session_start: (a: number) => [number, number];
    readonly browserclient_session_tick: (a: number, b: number) => void;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
