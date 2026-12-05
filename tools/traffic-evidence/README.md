# HTTP/1 evidence parser

`http1-tap.mjs` is a dependency-free byte-stream observer for the project's
GET/POST capture fixtures. Run its focused checks with:

```sh
node --test tools/traffic-evidence/http1-tap.test.mjs
```

Pass `makeHttpTap(direction, connectionId, emit)` successive, correctly
reassembled TCP payloads. Call the returned function's `end()` at EOF.
Events distinguish request/final-response headers, informational responses,
decoded body completion, and parse errors. Message IDs belong to one direction
of one connection; they are not cross-direction request IDs. Pair final
responses with requests in FIFO order. Body completion is a separate metric
from response-header latency or in-flight requests.

The parser handles fixed-length bodies, chunked bodies including trailers,
zero-length/no-body responses, streaming bodies, and response-side upgrades.
It is not a general HTTP stack: HEAD/CONNECT require request-method context,
and upgraded WebSocket payloads need their own frame parser. Do not use this
observer to certify those exchanges. Unsupported framing, truncation, TCP
reassembly gaps, or mismatched counts invalidate the affected evidence;
ignoring an error and retaining a positive concurrency number is not valid.

The native TCP test alternates chunked and fixed-length responses for 30
serial requests on **one actual keepalive connection**. It requires 30 final
responses, 30 completed response bodies, no parse errors, and peak in-flight
count one. Byte-split tests cover the historical failure where the old tap
stayed in `body_chunked` and lost subsequent response headers.

The local capture entry point `tmp/mitm/proxy.mjs` imports this module. That
entry point and raw captures are ignored local evidence, not release assets;
archive their exact source and this module's SHA when handing off a run.
Historical raw logs and verdicts must remain unchanged. Fixing the parser does
not repair previously lost observations or validate their old concurrency
scores. Read the current ledger for capture identities and scope.

HTTP/1 MITM observations are not production HTTP/2 header order, HPACK,
multiplexing, or server TLS segmentation evidence. Record protocol and capture
leg explicitly. A browser baseline with zero POSTs cannot calibrate a POST
entropy threshold. An open TCP connection, a transport-pool connection
replacement, and a newly authenticated session are different observations.

`h2-inflight.py CAPTURE --start EPOCH --end EPOCH --output RESULT` audits
per-connection concurrency from independently decoded original H2 headers and
frames. It counts request HEADERS until a final response HEADERS or reset;
informational responses do not finish a request. It rejects missing requests,
empty windows and ambiguous reset/header timestamp ties. The peak across all
connections is not a substitute for the per-connection peak. Run its negative
and boundary checks with `python tools/traffic-evidence/test_h2_inflight.py`.

`fetch-context.py HEADERS --output RESULT` checks redacted original H2 fields
for same-origin API fetches. It requires at least 20 API samples and checks
POST/GET Origin semantics, an origin-only referrer, fetch/navigation separation
and language. It does not certify header order or ClientHello equivalence.

`r3_metrics.py CAPTURE --output RESULT` reads a successful 120s/41-request
business result, complete passive TLS observations and reassembled HTTP request
body observations from the **same** window. It reports the existing top-three
TLS-length fraction, distinct POST lengths and large downlink criteria. TLS
record payload lengths and POST entity lengths are separate units; these TLS
lengths exclude the five-byte record header. Entropy calibration remains
DEFERRED and whole R3 remains NOT_CLOSED. Its native exit zero means only the
enabled criteria passed, never complete camouflage acceptance. Run corruption,
sample and unit-separation guards with `python tools/traffic-evidence/test_r3_metrics.py`.
