#!/usr/bin/env python3
"""Derive verdict-r9.py from r8 for the final-binary re-capture.

Per R7 precedent: ONLY update the expected V2-9 exe SHA (now 405a6114...) and
the ruler version label. All thresholds/assertions/profile gates/timeouts and
V1-1 lower bound 1718 stay byte-identical. Original verdict-r8.py untouched.
"""
from pathlib import Path

ROOT = Path("C:/Users/Administrator/Desktop/workspace/my-websocket-net")
src = (ROOT / "tmp/mitm/verdict-r8.py").read_bytes()
text = src.decode("utf-8")

NEW_SHA = "405a61145200b098bad859d9abb08d2ac35bc1682c40d0bfe9b75a7237a58092"
OLD_SHA = "d82433f29ba9edfc56019f81ea041ef163c807fa59cef6b69f1eda5cb98c51ef"

pairs = [
    # 1) only the expected-exe constant (single occurrence)
    ('H2_EXE_SHA256 = "' + OLD_SHA + '"',
     'H2_EXE_SHA256 = "' + NEW_SHA + '"'),
    # 2) ruler tag in metadata
    ('"ruler": "r8-20261127"', '"ruler": "r9-20261128-finalexe"'),
]
for old, new in pairs:
    n = text.count(old)
    assert n == 1, (old[:60], n)
    text = text.replace(old, new, 1)

# 3) version header note: append an R9 block after the R8 block line.
marker = "R8（2026-11-27，用户裁定：V3-1 维持 DEFERRED 不放宽 + 按指标合并汇总）："
assert text.count(marker) == 1
# insert a short note BEFORE R8 block so R8 text stays intact
note = (
    "R9（2026-11-28，最终二进制重新取证）：\n"
    "  * 唯一改动：V2-9 期望 exe SHA 更新为 405a6114...（裁决 B + V3-6 TTL 抖动后的最终二进制）；\n"
    "    尺子标签 r8-20261127 -> r9-20261128-finalexe。所有阈值/断言/超时/剖面门、\n"
    "    V1-1 下限 1718、V3-6 判据逐字不变。\n"
)
text = text.replace(marker, note + marker, 1)

data = text.encode("utf-8")
assert data.count(b"\r\r\n") == 0
(ROOT / "tmp/mitm/verdict-r9.py").write_bytes(data)
print("WROTE tmp/mitm/verdict-r9.py bytes", len(data))
