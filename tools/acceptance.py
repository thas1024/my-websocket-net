"""Run the focused wsnet engineering checks. No release or traffic verdict."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SATURATION = "r08_residency_fairness"
SAMPLE_COUNT = 3
DEADLINE_NS = 100_000_000

# Each group is one test target. Pass filters to libtest, never to a shell.
# Checking the exact result set also catches renamed and conditionally absent tests.
SUITES = {
    ("wsnet-transport", "acceptance"): {
        "protocol": [
            "t01_t18_record_round_trips_through_every_carrier",
            "t18_sse_parses_at_arbitrary_chunk_boundaries",
        ],
        "security": [
            "t02_t03_replays_are_refused_without_advancing_state",
            "t05_open_is_executed_at_most_once",
        ],
        "recovery": ["t08_out_of_order_stream_reassembles_byte_for_byte"],
    },
    ("wsnet-node", "lib"): {
        "protocol": [
            "http::tests::the_http_client_does_not_follow_a_redirect",
            "http::tests::a_streamed_response_past_the_bound_is_refused_mid_stream",
            "ws::tests::upgrade_rejects_bad_accept_protocol_extensions_and_duplicate_proofs",
        ],
    },
    ("wsnet-crypto", "lib"): {
        "security": ["envelope::tests::tampering_is_detected", "envelope::tests::wrong_key_fails"],
        "privacy": ["keys::tests::debug_output_never_leaks_key_material"],
    },
    ("wsnet-auth-store", "lib"): {
        "security": ["durable::tests::a_record_survives_a_restart_and_is_still_a_replay"],
    },
    ("wsnet-hub", "lib"): {
        "protocol": [
            "business::tests::the_sse_route_starts_and_frames_one_owned_item",
            "business::tests::a_real_websocket_sink_receives_the_exact_cached_envelope",
        ],
        "security": [
            "admin::tests::a_missing_credential_is_refused",
            "admin::tests::the_administrator_key_is_not_the_gate_cookie",
        ],
        "privacy": [
            "admin::tests::the_state_view_carries_no_keys",
            "enroll::tests::approval_hands_the_key_over_exactly_once",
        ],
    },
    ("wsnet", "bin"): {
        "privacy": [
            "init::tests::a_gate_key_is_written_beside_the_configuration_not_inside_it",
            "hub::tests::adding_admin_rejects_management_overlay_and_registered_keys",
            "hub::tests::adding_a_node_never_populates_a_missing_registered_key_through_an_alias",
            "enroll::tests::enrollment_preserves_existing_and_already_approved_keys",
        ],
    },
    ("wsnet-node", "recovery"): {
        "recovery": [
            "a_lost_uplink_record_is_resent_by_the_node_when_the_hub_asks",
            "a_lost_tail_block_is_recovered_after_the_fin_names_it",
        ],
    },
    ("wsnet-node", "supervisor"): {
        "recovery": ["a_dead_hub_is_reconnected_by_the_supervisor"],
    },
    ("wsnet-node", SATURATION): {
        "performance": ["r08_tcp_saturation_keeps_control_under_100ms_and_releases_to_baseline"],
    },
}
AREAS = ("protocol", "security", "privacy", "recovery", "performance", "statistics")


def command(package, target, names, offline):
    args = ["cargo", "test", "--locked", "--color", "never", "-p", package]
    if offline:
        args.append("--offline")
    if target == SATURATION:
        args.append("--release")
    args += {"lib": ["--lib"], "bin": ["--bin", package]}.get(target, ["--test", target])
    args += ["--", "--exact", "--test-threads=1", "--format=pretty", "--color=never"]
    if target == SATURATION:
        args.append("--show-output")
    return args + names


def status(results):
    if "FAIL" in results:
        return "FAIL"
    return "PASS" if results and all(s == "PASS" for s in results) else "INCOMPLETE"


def check_tests(names, code, log):
    """Return an exact list of failures only if the entire group is accounted for."""
    rows = re.findall(r"^test (\S+) \.\.\. (.*)$", log, re.M)
    summaries = re.findall(r"^test result: .*$", log, re.M)
    failed = [name for name, outcome in rows if outcome == "FAILED"]
    label = "FAILED" if failed else "ok"
    expected = (f"test result: {label}. {len(names) - len(failed)} passed; "
                f"{len(failed)} failed; 0 ignored; 0 measured;")
    if (not names or len(names) != len(set(names))
            or sorted(name for name, _ in rows) != sorted(names)
            or any(outcome not in ("ok", "FAILED") for _, outcome in rows)
            or len(summaries) != 1 or not summaries[0].startswith(expected)
            or bool(code) != bool(failed)):
        failure = code or failed or any("FAILED" in line for line in summaries)
        return ("FAIL" if failure else "INCOMPLETE"), None
    return ("FAIL" if failed else "PASS"), failed


def unique_fields(items):
    fields = dict(items)
    if len(fields) != len(items):
        raise ValueError("duplicate measurement")
    return fields


def check_samples(log):
    """Admit a single complete sample set. Never average away a missed deadline."""
    # Count malformed markers too, so a second, truncated record cannot hide.
    rows = [line for line in log.splitlines() if line.lstrip().startswith("WSNET_R08")]
    if len(rows) != 1 or not rows[0].startswith("WSNET_R08 "):
        raise ValueError("expected exactly one R08 record")
    raw = json.loads(rows[0].removeprefix("WSNET_R08 "), object_pairs_hook=unique_fields)
    if not isinstance(raw, dict):
        raise ValueError("invalid R08 record")

    def count(value):
        return type(value) is int and 0 <= value < 2**64

    def vector(key, length):
        values = raw.get(key)
        if not isinstance(values, list) or len(values) != length or not all(map(count, values)):
            raise ValueError(f"invalid {key}")
        return values

    samples = vector("enqueue_to_peer_ns", SAMPLE_COUNT)
    interval = raw.get("transfer_ns")
    if not count(interval) or interval == 0:
        raise ValueError("invalid transfer_ns")
    written = vector("written_bytes", 2)
    received = vector("target_bytes", 2)
    echoed = vector("echoed_bytes", 2)
    counters = ("remaining_streams", "remaining_sealed_bytes")
    if not all(count(raw.get(key)) for key in counters):
        raise ValueError("invalid resource counters")
    checks = {
        "deadline": max(samples) <= DEADLINE_NS,
        "delivered": written == received == echoed and min(echoed) > 0,
        "fairness": max(received) <= 8 * min(received),
        "released": all(raw[key] == 0 for key in counters),
    }
    # Bytes per second are descriptive. No new throughput requirement.
    return {
        "enqueue_to_peer_ns": samples, "max_ns": max(samples), "limit_ns": DEADLINE_NS,
        "transfer_ns": interval, "written_bytes": written, "target_bytes": received,
        "echoed_bytes": echoed, "echo_bytes_per_second": sum(echoed) * 10**9 // interval,
        **{key: raw[key] for key in counters}, "checks": checks,
    }


def assess(runs):
    by_area = {area: [] for area in AREAS}
    report = {"scope": "focused_engineering", "runs": [],
              "observations": {"V3-1": {"blocking": False, "status": "NOT_MEASURED"}},
              "anti_censorship": "UNVERIFIED", "release": "NOT_EVALUATED"}
    for key, areas in SUITES.items():
        if key not in runs:
            by_area["statistics"].append("INCOMPLETE")
            for area in areas:
                by_area[area].append("INCOMPLETE")
            continue
        receipt, log = runs[key]
        names = [name for cases in areas.values() for name in cases]
        verdict, failures = check_tests(names, receipt["exit"], log)
        if failures is None:
            by_area["statistics"].append("INCOMPLETE")
        report["runs"].append(dict(receipt, status=verdict, tests=areas, failed_tests=failures))
        for area, cases in areas.items():
            outcome = verdict
            if failures is not None:
                outcome = "FAIL" if any(name in failures for name in cases) else "PASS"
            by_area[area].append(outcome)
        if key[1] == SATURATION and verdict == "PASS":
            try:
                report["measurements"] = check_samples(log)
            except ValueError as error:
                report["measurement_error"] = str(error)
                by_area["performance"].append("INCOMPLETE")
            else:
                by_area["statistics"].append("PASS")
                if not all(report["measurements"]["checks"].values()):
                    by_area["performance"].append("FAIL")
    report["planned_tests"] = sum(len(cases) for areas in SUITES.values() for cases in areas.values())
    report["areas"] = {area: status(items) for area, items in by_area.items()}
    report["engineering"] = status(list(report["areas"].values()))
    return report


def revision():
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()

    paths = ["Cargo.toml", "Cargo.lock", "bins", "crates", "web", "tools/acceptance.py"]
    names = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *paths],
        cwd=ROOT,
    )
    sources = hashlib.sha256()
    for name in sorted(set(names.rstrip(b"\0").split(b"\0"))):
        path = ROOT / os.fsdecode(name)
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"expected a regular source file: {path}")
        sources.update(name + b"\0" + hashlib.sha256(path.read_bytes()).digest())
    return {"commit": git("rev-parse", "HEAD"),
            "dirty": bool(git("status", "--porcelain", "--", *paths)),
            "inputs_sha256": sources.hexdigest()}


def run(folder, offline):
    before = revision()
    runs = {}
    env = dict(os.environ, WSNET_ACCEPTANCE_DIR=str(folder))
    for key, areas in SUITES.items():
        package, target = key
        names = [name for cases in areas.values() for name in cases]
        args = command(package, target, names, offline)
        path = folder / f"{package}-{target}.log"
        print(f"Checking {package} {target} ({len(names)})", file=sys.stderr, flush=True)
        with path.open("xb") as stream:
            code = subprocess.call(args, cwd=ROOT, env=env, stdout=stream, stderr=subprocess.STDOUT)
        if before != revision():
            raise ValueError("source identity changed during the run")
        raw = path.read_bytes()
        receipt = {"argv": args, "exit": code, "log": path.name,
                   "log_sha256": hashlib.sha256(raw).hexdigest()}
        runs[key] = receipt, raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
    result = assess(runs)
    result["source"] = before
    result["platform"] = platform.system() + "-" + platform.machine()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="new private directory for logs and report")
    parser.add_argument("--offline", action="store_true", help="only use cached Cargo dependencies")
    args = parser.parse_args()
    if args.output:
        folder = args.output.resolve()
        folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    else:
        base = ROOT / "target/acceptance"
        base.mkdir(parents=True, exist_ok=True)
        folder = Path(tempfile.mkdtemp(dir=base))
    print(f"Evidence: {folder}", file=sys.stderr)
    started = datetime.now(timezone.utc)
    versions = {tool: subprocess.check_output([tool, "--version"], cwd=ROOT, text=True).strip()
                for tool in ("cargo", "rustc")}
    report = run(folder, args.offline)
    report.update(toolchain=versions, started=started.isoformat(),
                  finished=datetime.now(timezone.utc).isoformat())
    with (folder / "report.json").open("x", encoding="utf-8") as out:
        json.dump(report, out, indent=2)
        out.write("\n")
    for name, verdict in report["areas"].items():
        print(f"{name:14} {verdict}")
    print(f"Engineering: {report['engineering']} | anti-censorship: UNVERIFIED | release: NOT_EVALUATED")
    return {"PASS": 0, "FAIL": 1, "INCOMPLETE": 2}[report["engineering"]]


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Acceptance error: {exc}")
