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
     * §10.2). Peers then reach this browser with
     * `Open(Service { node: <our node_id>, name: <service> })`; every inbound
     * `Open` surfaces as a `{"type":"open",...}` event from `session_feed`,
     * which the host answers with `session_accept` / `session_reject`.
     *
     * The registered `target` is a label only — the browser cannot dial TCP;
     * it serves the stream through the exit arm (CORS-exempt fetch). It must
     * still be a syntactically valid `host:port` for the Hub's registry
     * (`wsnet_registry::parse_target` rejects port 0), so the label carries a
     * non-zero placeholder port.
     */
    session_hello_exit(service_name: string): void;
    /**
     * The session id (hex) — a routing label, never a bearer credential (§4.4).
     */
    session_id_hex(): string | undefined;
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
