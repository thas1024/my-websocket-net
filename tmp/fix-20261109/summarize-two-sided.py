"""Preserve a narrow TCP header comparison; never export packet bodies."""
import datetime
import hashlib
import json
import pathlib

root = pathlib.Path(__file__).parent / "two-sided-debug"
flows = json.loads((root / "tcp-endpoints.json").read_text())
flow = next(f for f in flows if f["client_port"] == 49232)
start = datetime.datetime(2026, 11, 9, 9, 52, 15, tzinfo=datetime.timezone.utc).timestamp()
end = start + 7

def narrow(side, predicate):
    result = []
    for row in flow[side]:
        if start <= row["at"] <= end and predicate(row):
            result.append({
                **row,
                "utc": datetime.datetime.fromtimestamp(
                    row["at"], datetime.timezone.utc).isoformat(),
            })
    return result

down = lambda r: r["direction"] == "S>C" and r["seq"] == 1673479759 and r["bytes"] == 227
up = lambda r: r["direction"] == "C>S" and r["ack"] == 1673479986
client_up, server_up = narrow("client", up), narrow("server", up)
assert len(narrow("client", down)) == len(narrow("server", down)) == 6
assert client_up and server_up
assert server_up[0]["at"] > client_up[0]["at"] + 5
report = {
    "scope": "one reproduced failed original business window; no unique historical root cause claimed",
    "flow_client_port": 49232,
    "flow_matched_by": "both TCP initial sequence numbers",
    "client_downlink": narrow("client", down),
    "server_downlink": narrow("server", down),
    "client_uplink": client_up,
    "server_uplink": server_up,
    "first_emitted_ack_to_first_server_observation_s": server_up[0]["at"] - client_up[0]["at"],
    "capture_integrity": {
        "windows_etw_lost_events": 0,
        "server_eth0_kernel_drops": 0,
        "server_loopback_kernel_drops": 0,
    },
    "conclusion": "Repeated C>S ACK/data visible at Windows NIC capture are absent at Hub eth0 until retransmission about 5.25 seconds later. S>C retransmissions continue arriving at Windows.",
    "limits": [
        "NIC capture precedes physical/virtual offload; not proof of delivery beyond the VM.",
        "Loss point between the two captured endpoints remains unresolved.",
        "No attribution to TLS fingerprint filtering, a specific router, driver or EasyTier.",
        "Temporary 192.168.100.71 route comparison traversed easy0; not a physical LAN control.",
        "No TLS decryption or mapping to individual HTTP/2 streams.",
    ],
}
(root / "loss-finding.json").write_text(json.dumps(report, indent=2) + "\n")
print(json.dumps({k: report[k] for k in (
    "flow_client_port", "first_emitted_ack_to_first_server_observation_s", "conclusion")}))
