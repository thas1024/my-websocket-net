# Connection / direction evidence annotation

- Original verdict and thresholds are unchanged. Captures are evaluated separately.
- Roles follow HTTP requests on the same connection id, not encrypted payload guesses.
- No leading/trailing censored silence is counted as an observed gap.
- Direction-specific gaps cannot replace the original bidirectional TLS median.
- A connection with several HTTP roles is explicitly mixed.
- Historical source identities are not promoted to current product evidence.

## C:\Users\Administrator\Desktop\workspace\my-websocket-net\tmp\mitm\a1-20261108\pong-camo-export

Original bidirectional median: 35003 ms.

| Connection | HTTP roles | Both max gap (ms) | C>S max gap (ms) | S>C max gap (ms) |
|---|---|---:|---:|---:|
| c1 | site shell/assets | 35 | 40 | 11 |
| c2 | uplink POST + downlink SSE | 35003 | 8 | 35003 |
| c3 | uplink POST | 56748 | 56750 | 56750 |

## C:\Users\Administrator\Desktop\workspace\my-websocket-net\tmp\mitm\a3-current-second-20261108\raw

Original bidirectional median: 34001 ms.

| Connection | HTTP roles | Both max gap (ms) | C>S max gap (ms) | S>C max gap (ms) |
|---|---|---:|---:|---:|
| c1 | site shell/assets | 6 | 9 | 5 |
| c2 | uplink POST + downlink SSE | 34001 | 8 | 34001 |
| c3 | uplink POST | 52247 | 52250 | 52251 |

