#!/usr/bin/env python3
"""Create verdict-r6.py from frozen R5 for the V2-9 product fix.

R6 only adds split ClientHello evidence and refreshes the expected exe SHA.
No threshold, assertion, timeout or profile gate changes.
"""
from pathlib import Path

ROOT = Path("C:/Users/Administrator/Desktop/workspace/my-websocket-net")
SRC = ROOT / "tmp/mitm/verdict-r5.py"
DST = ROOT / "tmp/mitm/verdict-r6.py"
SHA_FILE = ROOT / "tmp/v29-fix-20261121/final-binary-sha256.txt"
new_sha = SHA_FILE.read_text(encoding="ascii").split()[0].strip()
assert len(new_sha) == 64, new_sha

with SRC.open("r", encoding="utf-8", newline="") as fh:
    src = fh.read()


def replace(old, new, label):
    global src
    count = src.count(old)
    assert count == 1, (label, count)
    src = src.replace(old, new, 1)


replace(
    "纪律：阈值只随基线证据收紧，禁止为了让某一轮变绿临时下调；N=0 一律",
    "R6（2026-11-21，V2-9 产品修复后的分源证据，不改任何阈值）：\n"
    "  * 新增 --sni-evidence：主表取 localhost DNS camo 抓包以同时保留 SNI 与 H1\n"
    "    首行 host 画像；\n"
    "    V1-1..V1-4 / V1-6 的 ClientHello 指标改取真实域名 SNI 抓包，避免\n"
    "    BoringSSL 对 IP 不发 SNI 的台架假象。V1-5 / V1-5b 仍取主表。\n"
    "  * V2-9 的期望 exe SHA 更新为 V2-9 修复后的最终二进制；判据不变。\n"
    "纪律：阈值只随基线证据收紧，禁止为了让某一轮变绿临时下调；N=0 一律",
    "docstring",
)

replace(
    'H2_EXE_SHA256 = "ace259df81916f2ac24a54a4e4cfd40451b5ed0f7349c1126b9ad5143aceddc9"',
    f'H2_EXE_SHA256 = "{new_sha}"',
    "exe sha",
)

replace(
    "H2_HEADERS = None\n",
    "H2_HEADERS = None\n"
    "# R6: separate real-domain capture used only for ClientHello-derived V1 items.\n"
    "SNI_EVIDENCE = None\n",
    "globals",
)

replace(
    '    ap.add_argument("--h2-headers", default=None,\n'
    '                    help="R5: decrypted HEADERS evidence JSON from the final binary "\n'
    '                         "over h2 (V2-9 only). Omit to keep R4 DEFERRED behaviour.")\n',
    '    ap.add_argument("--h2-headers", default=None,\n'
    '                    help="R5: decrypted HEADERS evidence JSON from the final binary "\n'
    '                         "over h2 (V2-9 only). Omit to keep R4 DEFERRED behaviour.")\n'
    '    ap.add_argument("--sni-evidence", default=None,\n'
    '                    help="R6: real-domain capture directory for ClientHello-derived "\n'
    '                         "V1-1..V1-4 and V1-6 only; main out-dir remains the source "\n'
    '                         "for all other items.")\n',
    "argparse",
)

replace(
    "    global ROLE, PEER, PEER_NOTE, CAPTURE_PROFILE, H2_INFLIGHT, H2_HEADERS\n",
    "    global ROLE, PEER, PEER_NOTE, CAPTURE_PROFILE, H2_INFLIGHT, H2_HEADERS, SNI_EVIDENCE\n",
    "global declaration",
)

replace(
    "    H2_HEADERS = os.path.abspath(args.h2_headers) if args.h2_headers else None\n"
    "    base = os.path.abspath(args.out_dir)\n"
    "    items = evaluate(base)\n",
    "    H2_HEADERS = os.path.abspath(args.h2_headers) if args.h2_headers else None\n"
    "    SNI_EVIDENCE = os.path.abspath(args.sni_evidence) if args.sni_evidence else None\n"
    "    base = os.path.abspath(args.out_dir)\n"
    "    items = evaluate(base)\n"
    "    if SNI_EVIDENCE is not None:\n"
    "        sni_items = evaluate(SNI_EVIDENCE)\n"
    "        sni_ids = {\"V1-1\", \"V1-2\", \"V1-3\", \"V1-4\", \"V1-6\"}\n"
    "        for item in items:\n"
    "            if item[\"id\"] not in sni_ids:\n"
    "                continue\n"
    "            source = next((x for x in sni_items if x[\"id\"] == item[\"id\"]), None)\n"
    "            if source is None:\n"
    "                continue\n"
    "            for key in (\"status\", \"value\", \"threshold\", \"n\"):\n"
    "                item[key] = source[key]\n"
    "            item[\"note\"] = \"[sni-evidence] \" + str(source[\"note\"])\n",
    "sni override",
)

replace(
    '        "ruler": "r5-20261121",\n'
    '        "h2_inflight": H2_INFLIGHT,\n'
    '        "h2_headers": H2_HEADERS}',
    '        "ruler": "r6-20261121",\n'
    '        "h2_inflight": H2_INFLIGHT,\n'
    '        "h2_headers": H2_HEADERS,\n'
    '        "sni_evidence": SNI_EVIDENCE}',
    "metadata",
)

replace(
    '        f"capture_profile=`{meta[\'capture_profile\']}`",',
    '        f"capture_profile=`{meta[\'capture_profile\']}` "\n'
    '        f"sni_evidence=`{meta.get(\'sni_evidence\') or \'—\'}`",',
    "render metadata",
)

with DST.open("w", encoding="utf-8", newline="") as fh:
    fh.write(src)
print(DST)
print("expected_exe_sha256=" + new_sha)
