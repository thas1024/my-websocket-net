# Connection / direction evidence annotation

- Original verdict and thresholds are unchanged. Captures are evaluated separately.
- Roles follow HTTP requests on the same connection id, not encrypted payload guesses.
- No leading/trailing censored silence is counted as an observed gap.
- Direction-specific gaps cannot replace the original bidirectional TLS median.
- A connection with several HTTP roles is explicitly mixed.
- Historical source identities are not promoted to current product evidence.

## C:\Users\Administrator\Desktop\workspace\my-websocket-net\tmp\mitm\out-loop-r3\idle-r4-a

Original bidirectional median: 33002 ms.

| Connection | HTTP roles | Both max gap (ms) | C>S max gap (ms) | S>C max gap (ms) |
|---|---|---:|---:|---:|
| c1 | site shell/assets | 6 | 8 | 7 |
| c2 | uplink POST + downlink SSE | 33002 | 4 | 33002 |
| c3 | uplink POST | 51499 | 51501 | 51501 |

## C:\Users\Administrator\Desktop\workspace\my-websocket-net\tmp\mitm\out-loop-r3\idle-r4-b

Original bidirectional median: 35003 ms.

| Connection | HTTP roles | Both max gap (ms) | C>S max gap (ms) | S>C max gap (ms) |
|---|---|---:|---:|---:|
| c1 | site shell/assets | 6 | 8 | 5 |
| c2 | uplink POST + downlink SSE | 35003 | 3 | 35003 |
| c3 | uplink POST | 49977 | 49980 | 49978 |

## C:\Users\Administrator\Desktop\workspace\my-websocket-net\tmp\mitm\out-loop-r3\deployed-idle-f9e318a

Original bidirectional median: 31002 ms.

| Connection | HTTP roles | Both max gap (ms) | C>S max gap (ms) | S>C max gap (ms) |
|---|---|---:|---:|---:|
| c1 | site shell/assets | 12 | 15 | 6 |
| c2 | uplink POST + downlink SSE | 31002 | 4 | 31002 |
| c3 | uplink POST | 55565 | 55567 | 55566 |

## C:\Users\Administrator\Desktop\workspace\my-websocket-net\tmp\mitm\a1-20261108\pong-camo-export

Original bidirectional median: 35003 ms.

| Connection | HTTP roles | Both max gap (ms) | C>S max gap (ms) | S>C max gap (ms) |
|---|---|---:|---:|---:|
| c1 | site shell/assets | 35 | 40 | 11 |
| c2 | uplink POST + downlink SSE | 35003 | 8 | 35003 |
| c3 | uplink POST | 56748 | 56750 | 56750 |

