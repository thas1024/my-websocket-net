# Independent TLS/H2 candidate

This isolated workspace tests wreq 0.15.3 without wreq-util. The profile was
authored from stored Edge157 wire observations and wreq's public configuration
API; it does not copy a wreq-util preset. The product workspace does not depend
on this experiment. It does not change the product lockfile or deployment.

`profile.rs` sets fresh/resumed TLS behavior and H2 settings. HTTP and WSS use
separate ALPN profiles. The WSS probe verifies the HTTP/1 upgrade before passing
the upgraded byte stream into the existing tungstenite 0.24 API. It checks
certificate/hostname/accept-proof rejection, ordered binary bytes, Ping/Pong,
peer Close, and a second TLS connection using the same client. This is a socket
adapter experiment, not product authentication/accounting acceptance.

`run.py` creates task-only certificates, captures original handshakes/frames,
runs actual Edge157 in throwaway contexts, runs local fixture and public-Hub
checks, then stops its capture helper. HTTP and first WSS references use
independent NetworkContexts; second WSS connections may resume naturally.
Neither system trust nor hosts/config is modified. It uses the prepared Node,
Playwright and Python dependencies documented by `../tls-lab/README.md`.

Run `analyze.py OUTPUT` to independently decode HPACK, then `verify.py OUTPUT`
for structural/behavior guards. Missing samples and differences fail the strict
verifier. Output length distributions are observations, not revised R4
thresholds. It never returns full camouflage/product acceptance. Request
headers/HPACK policy, browser version/platform identity, production owner-backed
body submission, recovery and fallback still need product integration gates.

Windows Rust1.88 build/lint results and raw evidence are under ignored
`tmp/camo-completion-20261111/`. The `persona-capture` first output mistakenly
retained the old probe's text label mentioning wreq-util, although its manifest,
lock and metadata excluded that crate; the label is corrected in the later WS
and resumption outputs. The early WSS browser reference followed an HTTPS page
and resumed its ticket; do not compare it with a fresh WSS handshake. Later
`persona-resume-capture` separates fresh/resumed contexts explicitly. Preserve
both earlier outputs.

The first offline WS metadata attempt selected an unavailable zerocopy-derive
0.8.63. The experimental lock was pinned to cached zerocopy/derive0.8.57,
matching the product version. No product lock or MSRV change was made.
