#!/usr/bin/env python3
"""Create verdict-r7.py from frozen R6 for user decision B (static-RSA cipher restore).

R7 changes ONLY the expected V2-9 exe SHA (the binary was rebuilt after the
cipher-list edit). No threshold, assertion, timeout, profile gate or verdict
logic is touched. V1-1 lower bound stays 1718 (NOT changed to force green);
it now passes on genuine new evidence because the restored cipher suites lift
the ClientHello size back into the unchanged real-browser interval.
"""
from pathlib import Path

ROOT = Path("C:/Users/Administrator/Desktop/workspace/my-websocket-net")
SRC = ROOT / "tmp/mitm/verdict-r6.py"
DST = ROOT / "tmp/mitm/verdict-r7.py"
SHA_FILE = ROOT / "tmp/decision-b-20261124/final-binary-sha256.txt"
new_sha = SHA_FILE.read_text(encoding="ascii").split()[0].strip()
assert len(new_sha) == 64, new_sha

src = SRC.read_text(encoding="utf-8", newline="")


def replace(old, new, label):
    global src
    count = src.count(old)
    assert count == 1, (label, count)
    src = src.replace(old, new, 1)


replace(
    "纪律：阈值只随基线证据收紧，禁止为了让某一轮变绿临时下调；N=0 一律",
    "R7（2026-11-24，用户裁决 B：cipher 表补回 4 个静态 RSA 套件）：\n"
    "  * 唯一改动：V2-9 的期望 exe SHA 更新为裁决 B 重建后的最终二进制；\n"
    "    判据/阈值/断言/剖面门逐字不变。V1-1 下限仍为 1718（未为变绿下调）。\n"
    "  * 补回的 4 套件使 ClientHello 尺寸自然回到真浏览器 1718–2125 区间；\n"
    "    这是产品安全属性变更：牺牲 TLS1.2 静态 RSA 握手的前向保密，推翻 T19。\n"
    "纪律：阈值只随基线证据收紧，禁止为了让某一轮变绿临时下调；N=0 一律",
    "docstring",
)

old_sha = 'H2_EXE_SHA256 = "0a4fd50f95495809369e3f50b0eca0bb78c90820e57babc12f16b9a656db61c8"'
assert old_sha in src, "R6 exe SHA not found"
src = src.replace(old_sha, f'H2_EXE_SHA256 = "{new_sha}"', 1)

src = src.replace('"r6-20261121"', '"r7-20261124"', 1)

with DST.open("w", encoding="utf-8", newline="") as fh:
    fh.write(src)
print(DST)
print("expected_exe_sha256=" + new_sha)
