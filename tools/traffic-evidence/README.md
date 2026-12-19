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
lengths exclude the five-byte record header. Ordinary diagnostics report V3-1
as `OBSERVED` with `blocking=false`. They do not consult the historical ledger.
Other failures still affect the exit code. Use a fresh output filename. The program
refuses to replace an existing file. Always check the exit code of this run.

## V3-1 decision review

These commands reproduce the historical decision only. [Local engineering
acceptance](../../docs/ACCEPTANCE.md) runs independently and leaves
anti-censorship unverified. For historical audits, use Python 3.11 or later
in a trusted checkout.

```sh
python3 tools/traffic-evidence/r3_metrics.py --check-rule
```

`RULE_CONFLICT` means no ruling has been recorded. The [current decision](v3-1-rule.json)
is `UNSUPPORTED`. Both [archived references](../../tmp/r8-work/p0prime-entropy-evidence.md)
fell below the proposed minimum. They establish neither the necessity of that
minimum nor a replacement value. This concludes the review of that evidence.
The archive retains the original minimum and the deferred V3-1 verdict.

| Check | Exit 0 | Exit 1 | Exit 2 | Exit 3 |
| --- | --- | --- | --- | --- |
| `--check-rule` | Supported rule | Invalid record or digest | Unresolved conflict | Reviewed and unsupported |
| `--check-v31 PROGRAM [REPORT_DIRECTORY]` | Reviewed V3-1 pass and no failed local criteria | Failed criterion or invalid evidence | Pending decision or missing prerequisites | Stopped by the unsupported rule |

Exit 3 is a stop condition. Do not retry the same decision. The strict candidate
check returns `RULE_UNSUPPORTED` before opening the executable or reports,
even if the ledger contains older candidate reviews. No candidate result is
inferred. Standalone diagnostics still check unrelated criteria.

Argument errors also exit 2. With no report directory the candidate check
can only diagnose a blocker. `MISSING_EVIDENCE` calls for the frozen reports,
`MISSING_REVIEW` calls for their approved review, and `REVIEW_PENDING` means a
reviewed record still defers the decision. The tool covers only part of R3.
`whole_R3` stays `NOT_CLOSED`. Neither command authorizes publication.

### Trust and record format

The authoritative [review ledger](v3-1-reviews.json) belongs to the auditor.
Keep the executable and evidence frozen. Update the audit checkout separately,
so recording an approval never requires rebuilding the reviewed candidate.
Use SHA-256 over the exact file bytes, in lowercase hexadecimal. Only the
historical reference permits CRLF to LF normalization.

1. After review, archive `v3-1-rule.json` beside the ledger and pin its digest
   in `rule_sha256`. Preserve the exact bytes with LF line endings.
   Its fields are `id` (`V3-1`), `prior_basis_sha256` from the audit,
   `minimum_bits` (4), `decision` (`SUPPORTED` or `UNSUPPORTED`) and `rationale`.
   Explain how the evidence bears on the conflicting reference results.
   Leave the pin empty while the conflict is unresolved. Proceed to candidate
   review only for `SUPPORTED`. A changed rule record invalidates prior TESTs.
2. The independent tester's `TEST.json` in the report directory records
   `id` (`V3-1`), `developer`, `tester`, `role` (`subject`), `status`,
   `candidate_sha256`, `rule_sha256` and the exact `inputs_sha256` map from
   the diagnostic report. Use the tested program bytes for the candidate digest.
3. A different reviewer records `id`, `reviewer`, `test_sha256` and `status`
   in `REVIEW.json` beside the test. Both records use `PASS`, `FAIL` or
   `DEFERRED`. After independently verifying authorship and evidence, the
   maintainer records the review digest under `reviews[candidate_sha256]`
   in the trusted ledger. A rejected or deferred verdict cannot become a pass.

The ledger is the trust boundary. Use stable account IDs for all three roles.
The check normalizes Unicode and case, and accepts letters, numbers and
`._/:@+-` only. Names alone cannot authenticate people.
The candidate cannot supply its own ledger. Reviewers must verify the original
records and identities before pinning any digest. Never commit private input data.
Run `python3 -BO tools/traffic-evidence/test_r3_metrics.py` for the offline tests.
