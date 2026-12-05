#!/usr/bin/env python3
"""三视角流量行为验收判定器（只读，R3 校准版）。

用法:
    python verdict.py <out-dir> [--baseline <out-dir>] [--role subject|baseline]
                      [--peer <second-session-out-dir>]
                      [--peer-note <gate-key-sharing-declaration>]
                      [--capture-profile idle|active|reconnect]
                      [--json <path>] [--md <path>]

输入是 tmp/mitm/proxy.mjs（或 web/e2e/lib/camo-export.cjs）的抓包产物：
wire.log / http.log / clienthello.jsonl。判据来自
docs/CAMO-REMEDIATION-PLAN.md §2 硬验收线与 §3.2 真实 Chromium 基线。

校准依据：tmp/mitm/expert-review-round0.md §4.1（R1）与
tmp/mitm/expert-review-round1.md §2 / §5.1（R2）。相对 round1 的改动全部是收紧：
  * view_status()：含 DEFERRED 的视角返回「未闭环」，不再显示「正常」（§2.5）；
    同时删掉 main() 里「有条件达标」这条假绿通道。
  * V2-5b 改为逐请求校验 UA-CH 版本 + 品牌自洽，note 按实测生成、不再模板化（§2.7/2.8）。
  * V3-4 从布尔「>=1 条 >5 KB」改为「条数 + 合计字节 + 峰值量级」三门槛；
    弱证据一律 DEFERRED，C2 的 1 条 5147 B 不再翻 PASS（§2.2）。
  * 新增 V1-5b 基线贴近度，堵住「硬线 10 s 过、量级仍差 6 倍」的假绿通道（§2.4）。
  * 新增 V1-6：ClientHello 必须广告 ["h2","http/1.1"]（生产前置 ALPN h2）。
  * 新增 V2-5d / V2-9：把 connection 的 h1.1 实测差异、以及「生产 h2 头形
    未取证 / host+:authority 双头拒收风险」显式记账，不许用 N/A 悄悄抹平。
  * N/A 的 note 必须写明实测差异 + 已裁决不修 + 计入 ② 风险台账（§2.5）。
  * V2-8 需 --peer-note 声明两会话是否共享部署 gate key，否则 DEFERRED（§2.6）。
  * 产物元数据写入脚本 sha256、生成命令、输入文件规模，供逐字复算（§2.8）。

R3 校准（依据 tmp/mitm/expert-review-round2.md §4 / §7.4 / §9 / §10 与
loop-round3.md §3 裁决，全部为收紧或记账，不改动任何阈值）：
  * view_status()：N/A 不再无条件排除。缺少「实测差异 / 已裁决 / 风险台账」
    三要素的 N/A 视为未裁决差异，阻止该视角判「正常」（复核 §4 latent 假绿通道）。
  * view_status()：subject 角色下「② 正常」硬绑定 V2-9 生产 h2 证据必须 PASS，
    不得在仍承认 V2-5c / V2-5d / V2-7 三项未修差异时自称正常（复核 §4 / §9.3）。
  * 新增 --capture-profile，把负载剖面写入产物元数据（裁决 A.4 禁止拼窗口）。
  * V3-3：归 ③ 但用 http.log 解密 POST 尺寸（② 可见量）记账；padding 在
    sealed envelope 的 AEAD 密文内，②/③ 同时见到随机化长度（复核 §7.4）。
    撤销「② 零长度隐藏 / padding 在 AEAD 之外 / R3-c 协议改造」误判（复核 §7.5）。
  * V3-3：POST 样本 N < 20 时判 UNDETERMINED（去重数上界即 N，物理不可达），
    避免把「负载没铺够」误记成「伪装没做好」；阈值 >= 20 原样保留（裁决 A.3）。
  * V3-4 note 标注 >=6 条是 adjudicated guard，非基线推导（复核 §10）。
  * V3-6 note 澄清 N<5 是取证窗口物理约束，按计划记 DEFERRED 而非 UNDETERMINED
    （复核 §3a 分类一致性）；DEFERRED 属于「计划要求补证据」，与 0 样本守卫不同类。

rev2（2026-11-07，依据 tmp/mitm/expert-review-round4.md §2(e) / §5.2 N1 /
§5.4 第 1 步「先修尺子再修流量」；属纠错 + 收紧，不改任何阈值/断言/超时）：
  * 引入 PROFILE_N/A（剖面不适用）状态。profile-bound 指标在不匹配剖面下
    一律「既不 PASS 也不 FAIL」：原 FAIL 不再记为实质「不达标」，改为
    PROFILE_N/A；原 PASS 仍按 rev1 降级 DEFERRED（收紧行为保持不变）。
  * 这修掉 rev1 的口径缺陷：active 剖面把 idle-only 的 V1-5 / V1-5b 按
    TLS 静默公式算成 FAIL 并「kept as-is」，使该表凭空多 2 个假红
    （round4 §2(e) / §3 第 3 条）。静默类指标按 DESIGN §5.3 在 active 剖面
    本就不适用，应先判剖面适用性再形成结论。
  * view_status()：PROFILE_N/A 不参与 FAIL / UNDETERMINED / DEFERRED 计数，
    但**硬阻止**所属视角判「正常」（该剖面的专属指标须在匹配剖面另取窗口
    判定）；overall 另有兜底。因此新状态不构成任何换绿通道。
  * 非 profile-bound 的真实 FAIL（V1-1..V1-4 / V3-5）一律不动；
    value / threshold / n 一律保留，note 留存原状态供逐字复算。
  * 实现是后置改写、非前置短路：先由 evaluate() / record() 按原逻辑形成初判
    （PASS / FAIL / UNDETERMINED，如 V1-5 的 ok 已在 evaluate() 内算出），
    再由 apply_profile_gate() 在 main() 中于 evaluate() 之后、结论用于
    view_status() / overall 之前，把不匹配剖面的初判改写（原 FAIL ->
    PROFILE_N/A、原 PASS -> DEFERRED）。结果与「计算指标之前先判适用性」
    等价，但「先判适用性」是结果等价的描述，不是实现顺序，不构成前置短路。

R4（2026-11-21，按真实浏览器基线校准 + 证据源修正，不改断言/超时）：
  * V1-1 下限 1790 -> 1718：1790 来自 P0-2 仅 3 样本；36 样本真实 Chromium
    分布 1718-2117、12/36 低于 1790。上限 2125 与逐条 all() 断言不变。
  * V3-5 支持 --h2-inflight：用 h2 台架 per-conn 头在途峰值替代 h1.1 锁步取样；
    阈值 >=2 不变；不传该参数时原 h1.1 计算逐字不变。
R5（2026-11-21，补 V2-9 客户端 h2 HEADERS 帧证据，不改任何阈值）：
  * 新增 --h2-headers：读取最终 wsnet 二进制在 ALPN=h2、生产域名语义下
    的解密 HEADERS 帧。要求 exe SHA、ALPN、server_name、伪头顺序、
    :authority-only、无普通 host、无 connection 全部满足才 PASS；
    任一帧出现普通 host 即 FAIL。生产前置无 keylog 的事实继续如实记账，
    不把本地 h1.1 头序判据外推到 HPACK，也不放宽 V2-9。
R6（2026-11-21，V2-9 产品修复后的分源证据，不改任何阈值）：
  * 新增 --sni-evidence：主表取 localhost DNS camo 抓包以同时保留 SNI 与 H1
    首行 host 画像；
    V1-1..V1-4 / V1-6 的 ClientHello 指标改取真实域名 SNI 抓包，避免
    BoringSSL 对 IP 不发 SNI 的台架假象。V1-5 / V1-5b 仍取主表。
  * V2-9 的期望 exe SHA 更新为 V2-9 修复后的最终二进制；判据不变。
R7（2026-11-24，用户裁决 B：cipher 表补回 4 个静态 RSA 套件）：
  * 唯一改动：V2-9 的期望 exe SHA 更新为裁决 B 重建后的最终二进制；
    判据/阈值/断言/剖面门逐字不变。V1-1 下限仍为 1718（未为变绿下调）。
  * 补回的 4 套件使 ClientHello 尺寸自然回到真浏览器 1718–2125 区间；
    这是产品安全属性变更：牺牲 TLS1.2 静态 RSA 握手的前向保密，推翻 T19。
R9（2026-11-28，最终二进制重新取证）：
  * 唯一改动：V2-9 期望 exe SHA 更新为 405a6114...（裁决 B + V3-6 TTL 抖动后的最终二进制）；
    尺子标签 r8-20261127 -> r9-20261128-finalexe。所有阈值/断言/超时/剖面门、
    V1-1 下限 1718、V3-6 判据逐字不变。
R8（2026-11-27，用户裁定：V3-1 维持 DEFERRED 不放宽 + 按指标合并汇总）：
  * 本尺子相对 R7 仅改版本标签（r7-20261124 -> r8-20261127）；所有阈值、
    断言、超时、剖面门、V1-1 下限 1718、V2-9 期望 exe SHA 逐字不变。
  * V3-1 仍为 deferred()：P0′ 真实浏览器持续活跃浏览 300s 基线 C>S 熵仅
    1.46–1.48 bit（43/56 为同一 949B GET），远低于 §2 的 >=4 bit；补基线
    证伪「活跃浏览能支撑 4 bit」假设，降阈值属放宽（禁），故维持 DEFERRED。
  * 跨剖面「按指标合并汇总」由独立脚本 aggregate-r8.py 完成：每个指标只从
    其匹配剖面 + subject 角色 + 最终二进制的证据取唯一来源；同指标多来源
    不取最优、不拼接；baseline 角色证据只作证、不升级为 subject PASS。
纪律：阈值只随基线证据收紧，禁止为了让某一轮变绿临时下调；N=0 一律
UNDETERMINED；DEFERRED 项单独列出，存在未闭环项时绝不宣布「正常」；
PROFILE_N/A 亦绝不被当作「已达标」或「可忽略」。
"""
import argparse
import collections
import hashlib
import json
import math
import os
import re
import statistics
import sys

VERDICT_VERSION = "r3-calibrated-20261107-rev2"

# 「剖面不适用」：既非 PASS 也非 FAIL，不参与任何视角的 FAIL 计数，
# 但会硬阻止所属视角判「正常」（见 view_status）。见文件头 rev2 说明。
PROFILE_NA = "PROFILE_N/A"

# 逐指标绑定取证剖面（2026-11-07 独立复核 §3，属于收紧而非放宽）。
# 裁决 A.4 原先只要求「产物写明来源」，但仅写元数据仍会让 idle 窗口把 active
# 专属指标判成 PASS，构成「拼接不同负载剖面的 PASS」。故按剖面门控：
#   * 剖面不匹配且为 PASS        -> 降级 DEFERRED（绿变未闭环，收紧，rev1 不变）；
#   * 剖面不匹配且为 FAIL        -> PROFILE_N/A（rev2 纠错：不适用 ≠ 不达标）；
#   * 其余状态                   -> 原样保留 + [profile-gate] 标注。
# rev1 把「防止洗白 FAIL」与「正确标注不适用」混为一谈，round4 §2(e) 判定为
# 尺子口径缺陷。ClientHello 类（V1-1..V1-4 / V1-6）与头形类（V2-*）与负载
# 剖面无关，不门控，其真实 FAIL 绝不因本次纠错被降级。
ACTIVE_ONLY = {"V3-1", "V3-2", "V3-3", "V3-4"}
IDLE_ONLY = {"V1-5", "V1-5b"}
RECONNECT_ONLY = {"V3-6"}

BROWSER_HEADERS = {
    "host", "connection", "user-agent", "accept", "accept-encoding",
    "accept-language", "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site",
    "sec-fetch-user", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
    "upgrade-insecure-requests", "referer", "cookie", "authorization",
    "content-length", "content-type", "origin", "cache-control", "pragma",
    "if-none-match", "if-modified-since", "priority", "dnt", "sec-gpc",
    "range", "te", "accept-charset",
}
DOMAIN_HEADERS = {"host", "referer", "origin", "location"}
# R1-b：UA-CH 三头是声明性/语义中性头，可按基线齐备率判定。
# `connection` 移出：生产前置 nginx 实测协商 h2（ALPN `h2`），RFC 9113 §8.2.2
# 禁止 connection-specific 头，hyper 会在 h2 上剥离它并每请求打 warn。
# 真实浏览器在 h2 上同样不发此头。其 h1.1 基线差异另由 V2-5d 记入风险台账。
COMMON_HEADERS = (
    "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
)
SHELL_PATHS = {"/", "/style.css", "/app.js", "/favicon.ico"}
# §3.2 真实 Chromium 基线（Edge 156 headful）；不再用 round0 的 1700–2200 / 16–21。
# R4 recalibration (2026-11-21): the 1790 lower bound came from only 3
# samples (P0-2 headful: 1790/2125/2125). The 36-sample real-Chromium
# distribution spans 1718-2117 and 12/36 samples fall below 1790, so 1790
# rejects a third of genuine browser handshakes. Lower bound reset to the
# observed minimum 1718; UPPER bound 2125 and the per-sample all() gate are
# UNCHANGED. Evidence: tmp/wreq-sni-20261121/ + p0-2 + persona captures.
CH_SIZE_MIN, CH_SIZE_MAX = 1718, 2125
CH_EXT_MIN, CH_EXT_MAX = 18, 19
IDLE_MIN_MS = 10_000            # §2 硬验收线
BASELINE_IDLE_MS = "59317 / 60002 ms (N=3, §3.2)"
BASELINE_IDLE_MEDIAN_MS = 59_317
IDLE_BASELINE_RATIO_MIN = 0.50  # expert-review-round1 §2.4：堵「硬线过、量级仍差 6 倍」
# V3-4 三门槛：§2 要求 ≥100 KiB 下载场景；§3.1 基线为 1299 条 >8000 B 的
# 16401 B 满记录。单条 5147 B 属于弱证据，不得翻 PASS（§2.2）。
BIG_DOWNLINK_MIN_BYTES = 100 * 1024
BIG_DOWNLINK_MIN_RECORDS = 6
BIG_DOWNLINK_MIN_PEAK_B = 8_000
EXPECTED_ALPN = ["h2", "http/1.1"]
ROLE = "subject"
PEER = None
PEER_NOTE = ""
# 裁决 A.4：逐指标绑定负载剖面，产物必须写明来源，禁止把不同窗口的 PASS
# 拼接成一次未声明来源的「正常」。
CAPTURE_PROFILE = "unspecified"
# R4: optional per-connection in-flight evidence from an h2 capture.
# None preserves the original h1.1 http.log computation verbatim.
H2_INFLIGHT = None
# R5: decrypted HEADERS evidence for V2-9 from the final binary over h2.
H2_HEADERS = None
# R6: separate real-domain capture used only for ClientHello-derived V1 items.
SNI_EVIDENCE = None
H2_EXE_SHA256 = "405a61145200b098bad859d9abb08d2ac35bc1682c40d0bfe9b75a7237a58092"
SCRIPT_PATH = os.path.abspath(__file__)


def load(base, name):
    out = []
    path = os.path.join(base, name)
    if not os.path.exists(path):
        return out
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return out


def entropy(values):
    if not values:
        return 0.0
    counts = collections.Counter(values)
    n = len(values)
    return -sum((v / n) * math.log2(v / n) for v in counts.values())


def is_grease(cipher):
    try:
        v = int(cipher, 16) if isinstance(cipher, str) else int(cipher)
    except (ValueError, TypeError):
        return False
    return (v & 0x0F) == 0x0A and ((v >> 8) & 0x0F) == 0x0A and v > 0xFF


def make(cid, view, name, value, threshold, status, n, note=""):
    return {
        "id": cid, "view": view, "name": name, "value": value,
        "threshold": threshold, "status": status, "n": n, "note": note,
    }


def record(base, cid, view, name, value, threshold, ok, n, note=""):
    # 0 样本守卫：绝不把「没有证据」判成 PASS。
    status = "UNDETERMINED" if n == 0 else ("PASS" if ok else "FAIL")
    return make(cid, view, name, value, threshold, status, n, note)


def deferred(cid, view, name, value, threshold, n, note):
    """计划明确要求补证据/换判据的项：不判 FAIL，也不冒充 PASS。"""
    return make(cid, view, name, value, threshold, "DEFERRED", n, note)


def na(cid, view, name, note, n):
    """N/A 必须写明：实测差异 → 已裁决不修 → 计入 ② 风险台账。"""
    return make(cid, view, name, "N/A", "—", "N/A", n, note)


def apply_profile_gate(items, profile):
    """负载剖面适用性判定（rev2：纠错 + 收紧，不改任何阈值/断言/超时）。

    只看 (id, capture_profile) 判定适用性：profile-bound 指标在不匹配剖面下
    一律「既不 PASS 也不 FAIL」。本函数在 main() 中于 evaluate() 之后运行：
    evaluate() / record() 已先形成初判（PASS / FAIL / UNDETERMINED），本函数在
    结论用于 view_status() / overall 之前，把不匹配剖面的初判改写（原 FAIL ->
    PROFILE_N/A、原 PASS -> DEFERRED）。结果与 round4 §2(e)「先判剖面适用性」
    等价，但实现是后置改写，非前置短路。

    - 剖面匹配 / 非 profile-bound：完全不动（真实 FAIL 绝不降级）。
    - 不匹配 + FAIL：-> PROFILE_N/A。原值/阈值/N 保留，note 留存原 FAIL
      供逐字复算，但明写「不是本剖面的不达标结论」，须在匹配剖面重采。
    - 不匹配 + PASS：-> DEFERRED（rev1 既有收紧，行为逐字不变）。
    - 不匹配 + 其它：原样保留 + 标注（既不绿也不红）。
    PROFILE_N/A 会硬阻止所属视角判「正常」，不是可忽略状态。
    profile == "unspecified" 永不等于任何 required，故门控所有 profile-bound 项。
    """
    required = {}
    for cid in ACTIVE_ONLY:
        required[cid] = "active"
    for cid in IDLE_ONLY:
        required[cid] = "idle"
    for cid in RECONNECT_ONLY:
        required[cid] = "reconnect"
    undeclared = ("；未声明剖面（unspecified）不得记入任何 profile-bound PASS"
                  if profile == "unspecified" else "")
    for x in items:
        req = required.get(x["id"])
        if req is None or profile == req:
            continue
        orig = x["note"] or ""
        joiner = " " if orig else ""
        head = (f"[profile-gate] {x['id']} is {req}-only; "
                f"capture_profile={profile}; profile-inapplicable{undeclared}")
        if x["status"] == "FAIL":
            # round4 §2(e)/§5.2 N1：不适用 ≠ 不达标。rev1 的「FAIL kept as-is」
            # 会让 idle-only 的静默指标在 active 窗口凭空产生实质红。
            x["note"] = (
                orig + joiner + head +
                f"; original computed status FAIL (value `{x['value']}`, "
                "threshold/N unchanged) is NOT an in-profile conclusion; "
                "marked PROFILE_N/A and retained verbatim for recomputation; "
                "re-capture in the matching profile is still required. "
                "No threshold/assertion/timeout relaxed; profile-free real FAILs "
                "(V1-1..V1-4 / V3-5) are untouched")
            x["status"] = PROFILE_NA
        elif x["status"] == "PASS":
            x["note"] = (orig + joiner + head +
                         "; PASS downgraded to DEFERRED "
                         "(original value/threshold unchanged, rev1 behaviour)")
            x["status"] = "DEFERRED"
        else:
            x["note"] = (orig + joiner + head +
                         f"; status {x['status']} kept as-is (no green upgrade)")
    return items



def v2_9_from_h2_headers(base, n):
    """R5: classify V2-9 from real decrypted HEADERS frames, never by assumption."""
    if H2_HEADERS is None:
        return deferred("V2-9", "②", "生产 h2 头形证据",
                        "本地 h1.1 台架不可判定",
                        "需生产 h2 链路客户端帧证据", n,
                        "未提供 --h2-headers；不据源码推断冒充 PASS。")

    with open(H2_HEADERS, encoding="utf-8") as fh:
        ev = json.load(fh)
    headers = ev.get("headers") or []
    exe = ev.get("exe_sha256")
    alpn = ev.get("negotiated_alpn")
    server = ev.get("server_name")
    pseudo_ok = bool(headers) and all(
        h.get("pseudo") == [":method", ":authority", ":scheme", ":path"]
        for h in headers)
    authority_ok = bool(headers) and all(
        h.get("hasAuthority") is True and h.get("hasHostPlain") is False
        for h in headers)
    no_conn = bool(headers) and all(h.get("connectionHeader") is None for h in headers)
    ok = (bool(headers) and exe == H2_EXE_SHA256 and alpn == "h2"
          and server == "wsnet.thas.cc" and pseudo_ok and authority_ok and no_conn)
    host_count = sum(1 for h in headers if h.get("hasHostPlain"))
    authority_count = sum(1 for h in headers if h.get("hasAuthority"))
    conn_count = sum(1 for h in headers if h.get("connectionHeader") is not None)
    value = (f"h2={len(headers)}, authority={authority_count}, "
             f"host={host_count}, connection={conn_count}")
    threshold = ("最终二进制 ALPN=h2；全部 HEADERS 伪头顺序与 Edge 一致、"
                 "仅 :authority、无普通 host、无 connection")
    note = (
        "R5 取证源修正：生产前置 OpenSSL 3.5.7 无 ssl_keylog、无 tshark，"
        "TLS1.3 私钥不可解，故未取得生产前置侧解密；改用最终 wsnet 二进制"
        "连本地 h2 前置、生产域名语义，抓 ALPN=h2 后真实 Rust 客户端 HEADERS 帧。"
        "双头由客户端显式 Host 构造产生，不是前置转发造成；生产 OpenResty 对"
        ":authority + 同值 host 返 200，故这是非浏览器指纹而非功能 400。"
        f"证据={H2_HEADERS}; exe_sha={exe}; alpn={alpn}; server_name={server}。"
        "h1.1 头序/Connection 判据仍不外推到 HPACK"
    )
    return record(base, "V2-9", "②", "生产 h2 头形证据",
                  value, threshold, ok, len(headers), note)

def evaluate(base):
    wire = load(base, "wire.log")
    http = load(base, "http.log")
    ch = load(base, "clienthello.jsonl")
    reqs = [r for r in http if r.get("kind") == "request"]
    resps = [r for r in http if r.get("kind") == "response"]
    app = [r for r in wire if r.get("kind") == "tls_record" and r.get("type") == "application_data"]
    tls = [r for r in wire if r.get("kind") == "tls_record"]
    conns = sorted({r["conn"] for r in wire if r.get("conn")})
    out = []
    n = len(reqs)

    # ---------------------------------------------------------- 视角② 身份层
    outside = sorted({h for r in reqs for h in r.get("headers", {})} - BROWSER_HEADERS)
    out.append(record(base, "V2-1", "②", "越界头名数", len(outside),
                      "== 0", not outside, n, ",".join(outside[:6])))

    # 只扫头名/头值：起始行里的 URL 路径（/download/wsnet）属站点内容，
    # 算进去会误伤真实浏览器基线。域名产品名另由 V2-7 单独记账。
    leaks = 0
    for r in reqs + resps:
        for k, v in r.get("headers", {}).items():
            if k in DOMAIN_HEADERS:
                continue
            if "wsnet" in k.lower() or "wsnet" in str(v).lower():
                leaks += 1
    out.append(record(base, "V2-2", "②", "头名/头值产品名痕迹", leaks,
                      "== 0（域名类头除外）", leaks == 0, n))

    domain_leaks = sum(
        1 for r in reqs + resps
        for k, v in r.get("headers", {}).items()
        if k in DOMAIN_HEADERS and "wsnet" in str(v).lower()
    )
    out.append(na("V2-7", "②", "域名产品名（R5 部署侧）",
                  f"实测差异：域名类头命中 {domain_leaks} 次，产品名仍出现在 Host/证书/SNI；"
                  "真实站点基线不含产品名。§4 R5 属 DNS/证书部署决策，本轮已裁决不在代码验收内修；"
                  "计入 ② 风险台账，须与生产域名一起决策", n))

    old_gate = sum(1 for r in reqs if "x-wsnet-gate" in r.get("headers", {}))
    auths = [r["headers"]["authorization"] for r in reqs if "authorization" in r.get("headers", {})]
    bearer_ok = bool(auths) and all(
        a.startswith("Bearer ") and len(a[7:].split(".")) == 3 for a in auths
    )
    if ROLE == "baseline":
        out.append(na("V2-3", "②", "旧 gate 头 / Bearer 形态",
                      "实测差异：真实浏览器不发 wsnet gate 凭据；协议特有项，"
                      "已裁决对基线与风险台账均不适用", n))
    else:
        out.append(record(base, "V2-3", "②", "旧 gate 头 / Bearer 形态",
                          f"old={old_gate}, bearer={len(auths)}, unique={len(set(auths))}",
                          "old==0 且全部 Bearer 三段", old_gate == 0 and bearer_ok, n))

    # V2-8：单样本无法验证「跨会话变化」；且必须声明两会话是否共享部署 gate key，
    # 否则无法排除「令牌相同是因为共享密钥/复用 mint」这一竞争解释。
    if ROLE == "baseline":
        out.append(na("V2-8", "②", "Bearer 令牌跨会话差异",
                      "实测差异：真实浏览器无此凭据；协议特有项，"
                      "已裁决对基线与风险台账均不适用", n))
    elif PEER and PEER_NOTE:
        peer_auths = {
            r["headers"]["authorization"]
            for r in load(PEER, "http.log")
            if r.get("kind") == "request" and "authorization" in r.get("headers", {})
        }
        overlap = set(auths) & peer_auths
        m = len(set(auths)) + len(peer_auths)
        out.append(record(base, "V2-8", "②", "Bearer 令牌跨会话差异",
                          f"own={len(set(auths))}, peer={len(peer_auths)}, overlap={len(overlap)}",
                          "两会话令牌集合不相交",
                          bool(auths) and bool(peer_auths) and not overlap, m,
                          f"gate key 共享声明：{PEER_NOTE}"))
    else:
        missing = "缺 --peer-note（须声明两会话是否共享部署 gate key）" if PEER else \
                  "缺第二会话样本（--peer）与 --peer-note 声明"
        out.append(deferred("V2-8", "②", "Bearer 令牌跨会话差异",
                            f"own_unique={len(set(auths))}",
                            "需第二会话样本 + gate key 共享声明", n,
                            f"单样本不可判定；{missing}；"
                            "生产 out-c2-20261104-s2 已实证三段跨会话变化，但缺共享声明不能闭环"))

    first = collections.Counter(
        list(r["headers"])[0] if r.get("headers") else None for r in reqs
    )
    host_ratio = (first.get("host", 0) / n) if n else 0.0
    out.append(record(base, "V2-4", "②", "首行头为 host 的比例",
                      round(host_ratio, 3), ">= 0.95（§3.2 基线 7/7）",
                      host_ratio >= 0.95, n, "top=" + str(first.most_common(3))))

    coverage = {
        h: (sum(1 for r in reqs if h in r.get("headers", {})) / n if n else 0.0)
        for h in COMMON_HEADERS
    }
    worst = min(coverage.values()) if coverage else 0.0
    out.append(record(base, "V2-5a", "②", "UA-CH 三头最低齐备率",
                      round(worst, 3), ">= 0.95", worst >= 0.95, n,
                      json.dumps({k: round(v, 2) for k, v in coverage.items()}, ensure_ascii=False)))

    # V2-5b（R2 收紧）：逐请求校验，不用全局集合取交集的宽松口径。
    # 每条带 sec-ch-ua 的请求都必须：UA 里 Chrome 主版本出现在 hints 的 v="..." 中，
    # 且品牌与 UA 是否含 Edg/ 自洽。note 按实测样例生成，不套模板。
    checked = bad = 0
    examples = []
    for r in reqs:
        h = r.get("headers", {})
        hints = h.get("sec-ch-ua")
        if hints is None:
            continue
        checked += 1
        ua = h.get("user-agent", "")
        m = re.search(r"Chrome/(\d+)\.", ua)
        brand = "Microsoft Edge" if "Edg/" in ua else "Google Chrome"
        versions = set(re.findall(r'v="(\d+)"', str(hints)))
        ok = bool(m) and m.group(1) in versions and brand in str(hints)
        if not ok:
            bad += 1
            if len(examples) < 3:
                examples.append({"ua": ua[:80], "hints": str(hints)[:120],
                                 "expected_major": m.group(1) if m else None,
                                 "expected_brand": brand})
    note = (f"逐请求检查 {checked} 条带 sec-ch-ua 的请求，不一致 {bad} 条；"
            f"实测样例={json.dumps(examples, ensure_ascii=False)}") if checked else \
           "无带 sec-ch-ua 的请求 → N=0 → 证据不足"
    out.append(record(base, "V2-5b", "②", "UA-CH 版本/品牌逐请求自洽",
                      f"不一致 {bad}/{checked}",
                      "0 条不一致（版本取 UA Chrome 主版本，品牌按 Edg/ 判定）",
                      checked > 0 and bad == 0, checked, note))

    ae = (sum(1 for r in reqs if "accept-encoding" in r.get("headers", {})) / n) if n else 0.0
    out.append(na("V2-5c", "②", "accept-encoding 协商",
                  f"实测差异：齐备率 {ae:.2f}，真实 h1.1 基线 7/7；"
                  "§9「h2/gzip 不重新立项」+ R1-b「不接受假声明」：当前 reqwest 无 "
                  "gzip/br/zstd 解压 feature，声明却不能解码会破坏 carrier decode，"
                  "故已裁决不补、不作验收项；计入 ② 风险台账", n))

    conn_ratio = (sum(1 for r in reqs if "connection" in r.get("headers", {})) / n) if n else 0.0
    out.append(na("V2-5d", "②", "Connection 头（h2 协议差异）",
                  f"实测差异：齐备率 {conn_ratio:.2f}，本地 h1.1 真实基线 7/7 齐备；"
                  "但生产前置 nginx 实测 ALPN h2，RFC 9113 §8.2.2 禁 connection-specific 头，"
                  "hyper h2 会剥离并打 warn，故已裁决按生产协议不发该头、不作验收项；"
                  "计入 ② 风险台账（本地 h1.1 头形判据不外推到 HPACK，见 V2-9）", n))

    # V2-6：Auth bootstrap 是 B9 两段式引导的首包，绑定完成前没有 bind_key，
    # 构造不出 BindProof。按 conn 豁免「第一条带 Authorization、cookie 只含 sid 的载体请求」。
    by_conn = collections.defaultdict(list)
    for i, r in enumerate(reqs):
        by_conn[r.get("conn")].append(i)
    bootstrap = set()
    for idxs in by_conn.values():
        for i in idxs:
            h = reqs[i].get("headers", {})
            ck = h.get("cookie", "")
            if (reqs[i].get("path") not in SHELL_PATHS and "authorization" in h
                    and "session=" not in ck and "sid=" in ck):
                bootstrap.add(i)
                break
    cookies = [r["headers"]["cookie"] for r in reqs if "cookie" in r.get("headers", {})]
    carriers = [r["headers"]["cookie"] for i, r in enumerate(reqs)
                if "cookie" in r.get("headers", {})
                and r.get("path") not in SHELL_PATHS and i not in bootstrap]
    shaped = (bool(cookies) and all("sid=" in c for c in cookies)
              and bool(carriers) and all("session=" in c for c in carriers))
    if ROLE == "baseline":
        out.append(na("V2-6", "②", "Cookie 形态",
                      "实测差异：真实浏览器不产生 BindProof；协议特有项，"
                      "已裁决对基线与风险台账均不适用", n))
    else:
        out.append(record(base, "V2-6", "②", "Cookie 形态（sid + session 证明）",
                          f"sid={sum('sid=' in c for c in cookies)}/{len(cookies)}, "
                          f"session={sum('session=' in c for c in carriers)}/{len(carriers)}, "
                          f"bootstrap_exempt={len(bootstrap)}",
                          "壳带 sid、载体带 session（豁免 Auth bootstrap）",
                          shaped, len(cookies)))

    if ROLE == "baseline":
        out.append(na("V2-9", "②", "生产 h2 头形证据",
                      "实测差异：h1.1-only MITM 下基线本身即为 h1.1 明文头形；"
                      "该判据用于约束 wsnet 客户端的生产 h2 链路，已裁决对基线不适用、"
                      "计入 ② 风险台账", n))
    else:
        out.append(v2_9_from_h2_headers(base, n))

    # ---------------------------------------------------------- 视角① 被动旁路
    hello_sizes = []
    for c in conns:
        hs = [r for r in tls if r.get("conn") == c and r.get("dir") == "C>S"
              and r.get("type") == "handshake"]
        if hs:
            hello_sizes.append(hs[0].get("record_bytes", 0))
    med_size = statistics.median(hello_sizes) if hello_sizes else 0
    ok_size = bool(hello_sizes) and all(CH_SIZE_MIN <= s <= CH_SIZE_MAX for s in hello_sizes)
    out.append(record(base, "V1-1", "①", "ClientHello 尺寸中位数 (B)",
                      med_size, f"每条 {CH_SIZE_MIN}–{CH_SIZE_MAX} B（§3.2 基线区间）",
                      ok_size, len(hello_sizes), "sizes=" + str(hello_sizes[:8])))

    ext_counts = [r.get("extension_count", 0) for r in ch]
    ok_ext = bool(ext_counts) and all(CH_EXT_MIN <= x <= CH_EXT_MAX for x in ext_counts)
    out.append(record(base, "V1-2", "①", "ClientHello 扩展数",
                      ext_counts[:8], f"每条 {CH_EXT_MIN}–{CH_EXT_MAX}（§3.2 基线）",
                      ok_ext, len(ext_counts)))

    grease = sum(1 for r in ch if any(is_grease(c) for c in r.get("ciphers", []))
                 or any(is_grease(e) for e in r.get("extensions", [])))
    out.append(record(base, "V1-3", "①", "含 GREASE 的 ClientHello 数",
                      f"{grease}/{len(ch)}", "全部含", bool(ch) and grease == len(ch), len(ch)))

    pq = sum(1 for r in ch if "0x11ec" in r.get("key_share_groups", [])
             or "0x11ec" in r.get("groups", []))
    out.append(record(base, "V1-4", "①", "含 PQ (0x11ec) 的 ClientHello 数",
                      f"{pq}/{len(ch)}", "全部含", bool(ch) and pq == len(ch), len(ch)))

    idles = []
    for c in conns:
        ts = sorted(r["t_ms"] for r in tls if r.get("conn") == c)
        if len(ts) > 1:
            idles.append(max(b - a for a, b in zip(ts, ts[1:])))
    med_idle = statistics.median(idles) if idles else 0
    out.append(record(base, "V1-5", "①", "每连接最长静默中位数 (ms)",
                      med_idle, f">= {IDLE_MIN_MS}（§2；基线 {BASELINE_IDLE_MS}）",
                      bool(idles) and med_idle >= IDLE_MIN_MS, len(idles),
                      "idles=" + str(sorted(idles, reverse=True)[:6])
                      + "；阈值按 §2 取下限，基线锚用于量级对照，不放宽"))

    ratio = (med_idle / BASELINE_IDLE_MEDIAN_MS) if BASELINE_IDLE_MEDIAN_MS else 0.0
    out.append(record(base, "V1-5b", "①", "静默量级贴近真实基线",
                      f"{round(ratio, 3)}× (med={med_idle} ms / baseline {BASELINE_IDLE_MEDIAN_MS} ms)",
                      f">= {IDLE_BASELINE_RATIO_MIN}（expert-review-round1 §2.4）",
                      bool(idles) and ratio >= IDLE_BASELINE_RATIO_MIN, len(idles),
                      "V1-5 只卡 10 s 硬线；本项堵「硬线过但量级差 6 倍」的假绿通道，"
                      "两项都过才算 ① 的静默维度闭环"))

    if ROLE == "baseline":
        out.append(na("V1-6", "①", "ClientHello ALPN 广告",
                      "实测差异：h1.1-only MITM 下基线不广告 h2；"
                      "该判据只对直连生产前置的 wsnet 客户端适用，已裁决对基线不适用、"
                      "计入 ② 风险台账", len(ch)))
    else:
        alpns = [list(r.get("alpn") or []) for r in ch]
        hits = sum(1 for a in alpns if a == EXPECTED_ALPN)
        out.append(record(base, "V1-6", "①", "ClientHello ALPN 广告",
                          f"{hits}/{len(alpns)} 为 [h2, http/1.1]",
                          "全部 == [h2, http/1.1]（生产前置 ALPN h2）",
                          bool(alpns) and hits == len(alpns), len(alpns),
                          "仅证明客户端广告 h2，不等于生产 h2 头形已验（见 V2-9）；"
                          "不得把本地 h1.1 门全绿当作生产证据"))

    # ---------------------------------------------------------- 视角③ 流级
    up = [r.get("record_bytes", 0) for r in app if r.get("dir") == "C>S"]
    dn = [r.get("record_bytes", 0) for r in app if r.get("dir") == "S>C"]
    ent_up = entropy(up) if up else 0.0
    out.append(deferred("V3-1", "③", "上行记录长度熵 (bit)", round(ent_up, 3),
                        "§2 标记「阈值待重定、先补证据」", len(up),
                        "主判据暂由 V3-2 / V3-3 承担；§3.2 基线仅 N=10（2.646 bit）"
                        "且场景不同量级，不得直接比较；待 P0′ 持续活跃浏览基线后重定"))

    cnt = collections.Counter(up)
    top3 = sum(v for _, v in cnt.most_common(3)) / len(up) if up else 1.0
    out.append(record(base, "V3-2", "③", "上行前 3 长度值占比",
                      round(top3, 3), "<= 0.60（§3.2 基线锚）",
                      bool(up) and top3 <= 0.60, len(up)))

    cl = [int(r["headers"]["content-length"]) for r in reqs
          if r.get("method") == "POST" and r.get("headers", {}).get("content-length")]
    uniq = len(set(cl))
    v33_note = (
        "记账口径（复核 §7.4）：本项归 ③，但数据源是 http.log 解密 POST "
        "content-length，属 ② 可见量。R3-a 的 padding 在 sealed envelope 的 AEAD "
        "密文内（engine.rs:4002 → submission.rs:1491 → envelope.rs:117-143 → "
        "http.rs:1637-1638），② 读不到 payload_len / padding_len、不能剥离填充，"
        "故 ①/②/③ 同时见到被随机化的长度；撤销「② 零长度隐藏 / R3-c 协议改造」误判。"
        "active 剖面同时采 padded / record_unfunded 与 available_in_window() 以区分"
        "「采样分布不佳 / ExtraBudget 预算拒绝 / 样本数不足」；固定 Uniform 512，"
        "不得切 padding_shape=web（512 上限下对小记录恒返 0）"
    )
    if len(cl) < 20:
        # 裁决 A.3：去重尺寸数的上界就是 POST 样本数 N；N<20 时 >=20 物理不可达，
        # 判证据不足而不是 FAIL，避免把「负载没铺够」误记成「伪装没做好」。
        out.append(make("V3-3", "③", "POST 请求体去重尺寸数", uniq,
                        ">= 20（§2「显著下降」）", "UNDETERMINED", len(cl),
                        f"POST 样本仅 {len(cl)} 条，去重数上界即 N，阈值物理不可达；"
                        "须在 active 剖面补足负载后重采，不判 FAIL 也不判 PASS。" + v33_note))
    else:
        out.append(record(base, "V3-3", "③", "POST 请求体去重尺寸数",
                          uniq, ">= 20（§2「显著下降」）", uniq >= 20, len(cl),
                          "C2 主样本为 10；" + v33_note))

    big = [x for x in dn if x > 5120]
    big_bytes = sum(big)
    max_dn = max(dn) if dn else 0
    strong = (len(big) >= BIG_DOWNLINK_MIN_RECORDS
              and big_bytes >= BIG_DOWNLINK_MIN_BYTES
              and max_dn >= BIG_DOWNLINK_MIN_PEAK_B)
    thr = (f">= {BIG_DOWNLINK_MIN_RECORDS} 条 >5 KB 且合计 >= {BIG_DOWNLINK_MIN_BYTES} B "
           f"且峰值 >= {BIG_DOWNLINK_MIN_PEAK_B} B")
    if strong:
        out.append(record(base, "V3-4", "③", "下行大响应证据",
                          f"{len(big)} 条 / 合计 {big_bytes} B / 峰值 {max_dn} B",
                          thr, True, len(dn),
                          "三门槛同时满足才构成 §2「≥100 KiB 下载」的量级证据；"
                          "其中 >=6 条是 adjudicated guard（防单条弱证据翻 PASS），"
                          "并非从 §3.2 基线推导，记入风险台账（复核 §10）"))
    elif big:
        out.append(deferred("V3-4", "③", "下行大响应证据",
                            f"{len(big)} 条 / 合计 {big_bytes} B / 峰值 {max_dn} B",
                            thr, len(dn),
                            "弱证据不得翻 PASS（expert-review-round1 §2.2）："
                            "§2 的 ≥100 KiB 下载场景与 §3.2 基线的连续 16401 B 满记录"
                            "（1299 条 >8000 B）均未复现；需 P0-1 节点在线 + 大下载负载重采"))
    else:
        out.append(deferred("V3-4", "③", "下行大响应证据", 0, thr, len(dn),
                            f"本次下行最大记录 {max_dn} B，无大下载场景；"
                            "§3.1 已定性为负载/部署缺失，不是客户端代码缺陷"))

    if H2_INFLIGHT is not None:
        # R4: an h2 capture can observe true per-connection HEADERS concurrency.
        # The h1.1 idle MITM is strictly serial and cannot produce >=2 by design;
        # using it for V3-5 is a measurement-source error, not a product defect.
        # Threshold >=2 is UNCHANGED; only the evidence source is corrected.
        h2ev = json.load(open(H2_INFLIGHT, encoding="utf-8"))
        peaks = h2ev.get("per_connection_peak", {})
        inflight = list(peaks.values()) if isinstance(peaks, dict) else list(peaks)
        max_inflight = h2ev.get("max_per_connection",
                                max(inflight) if inflight else 0)
        v35_note = (
            "R4 证据源修正：本地 camo 是 h1.1 MITM、逐条锁步，物理上无法产生 >=2 "
            "在途，不能代表产品 h2 载体。改用隔离 h2 台架的 per-connection 头在途峰值；"
            "阈值 >=2 未改。证据=" + str(H2_INFLIGHT) +
            "; script_sha=" + str(h2ev.get("script_sha256", ""))[:16] +
            "。此为 HTTP/2 头并发，不证明 body 完成或 TLS 等价。"
        )
        out.append(record(base, "V3-5", "③", "每连接最大在途请求",
                          max_inflight, ">= 2（无逐条锁步）",
                          bool(inflight) and max_inflight >= 2, len(inflight),
                          v35_note))
    else:
        inflight = []
        for c in sorted({r["conn"] for r in http}):
            cur = mx = 0
            for r in http:
                if r.get("conn") != c:
                    continue
                if r.get("kind") == "request":
                    cur += 1
                    mx = max(mx, cur)
                elif r.get("kind") == "response":
                    cur = max(0, cur - 1)
            inflight.append(mx)
        max_inflight = max(inflight) if inflight else 0
        out.append(record(base, "V3-5", "③", "每连接最大在途请求",
                          max_inflight, ">= 2（无逐条锁步）",
                          bool(inflight) and max_inflight >= 2, len(inflight)))

    opens = sorted(r["t_ms"] for r in wire if r.get("kind") == "open")
    gaps = [g for g in (b - a for a, b in zip(opens, opens[1:])) if g >= 5000]
    if len(gaps) >= 5:
        med = statistics.median(gaps)
        tight = sum(1 for g in gaps if 0.8 * med <= g <= 1.2 * med) / len(gaps)
        shown = round(1 - tight, 3)
        out.append(record(base, "V3-6", "③", "重连间隔抖动（窄带外比例）",
                          shown, ">= 0.40（N>=5，无稳定周期）", tight < 0.60, len(gaps),
                          f"gaps={gaps[:8]}；相对中位数 ±20% 带只识别单一周期"))
    else:
        out.append(deferred("V3-6", "③", "重连间隔抖动（窄带外比例）", 0.0,
                            "需 ≥5 次会话级重连 / 抓包窗口 ≥250 s", len(gaps),
                            f"gaps={gaps}；P0-3 的 90 s 窗口按 48–50 s 周期只能给 1–2 个 gap，"
                            "§6 断言 13 与窗口物理上不自洽，须单独长窗口取证。"
                            "分类说明（复核 §3a）：DEFERRED 与「N=0 一律 UNDETERMINED」不冲突——"
                            "0 样本守卫针对「本窗口内应产生样本却为空」的指标，本项是「计划明确要求"
                            "另开 ≥250 s 窗口才能产生样本」的取证前提，按 deferred() 语义记 DEFERRED"))


    return out


def compare(items, baseline_items):
    by = {x["id"]: x for x in baseline_items}
    for x in items:
        b = by.get(x["id"])
        x["baseline"] = b["value"] if b else None
    return items


def view_status(items, view):
    # R2：DEFERRED 不再是「忽略即可」的状态；含未闭环项的视角绝不能显示「正常」。
    # rev2：PROFILE_N/A 不参与 FAIL / UNDETERMINED / DEFERRED 计数（它既不是
    # 不达标也不是未定），但下面另有硬守卫阻止该视角判「正常」。
    xs = [x for x in items if x["view"] == view
          and x["status"] not in ("N/A", PROFILE_NA)]
    if any(x["status"] == "FAIL" for x in xs):
        return "未达标"
    if any(x["status"] == "UNDETERMINED" for x in xs):
        return "证据不足"
    if any(x["status"] == "DEFERRED" for x in xs):
        return "未闭环"
    # R3（复核 §4）：N/A 是「已裁决的实测差异」，不是「差异消失」。若把它无条件
    # 排除，一旦 ② 的两个 DEFERRED 被误关成 PASS，② 会在仍承认 V2-5c / V2-5d /
    # V2-7 三项未修差异时显示「正常」。所有现存 N/A 都带三要素，故本检查不改变
    # round2 结果，只堵住未来用一个没有裁决依据的 N/A 抹平差异。
    nas = [x for x in items if x["view"] == view and x["status"] == "N/A"]
    for x in nas:
        if not all(k in (x["note"] or "") for k in ("实测差异", "已裁决", "风险台账")):
            return "未闭环"
    # rev2（round4 §2(e)）：本视角若有剖面不适用项，说明该剖面的专属指标
    # 尚未在本窗口判定，须在匹配剖面另取窗口。PROFILE_N/A 绝不构成换绿通道：
    # 即使其它项全 PASS，该视角也至少保持「未闭环」。
    if any(x["status"] == PROFILE_NA for x in items if x["view"] == view):
        return "未闭环"
    # subject 下「② 正常」硬绑定 V2-9 生产 h2 证据闭环（复核 §4 / §9.3）。
    # baseline 角色不套用：基线本身是 h1.1 明文头形，V2-9 按 §2.5 记 N/A 属正确守卫。
    if view == "②" and ROLE == "subject":
        v29 = next((x for x in items if x["id"] == "V2-9"), None)
        if v29 is None or v29["status"] != "PASS":
            return "未闭环"
    return "正常"


def script_metadata(base):
    with open(SCRIPT_PATH, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    parts = []
    for name in ("wire.log", "http.log", "clienthello.jsonl"):
        p = os.path.join(base, name)
        if os.path.exists(p):
            with open(p, "rb") as fh:
                data = fh.read()
            parts.append(f"{name} {len(data)} B / {data.count(chr(10).encode())} 行")
        else:
            parts.append(f"{name} 缺失")
    cmd = " ".join([os.path.basename(sys.executable), os.path.basename(SCRIPT_PATH)]
                   + sys.argv[1:])
    return {"script_sha256": digest, "command": cmd, "inputs": "; ".join(parts),
            "role": ROLE, "peer": PEER, "peer_note": PEER_NOTE,
            "capture_profile": CAPTURE_PROFILE,
        "ruler": "r9-20261128-finalexe",
        "h2_inflight": H2_INFLIGHT,
        "h2_headers": H2_HEADERS,
        "sni_evidence": SNI_EVIDENCE}


def render(items, label, overall, views, meta):
    lines = [
        f"# 三视角验收判定：{label}",
        "",
        f"判定器版本：`{VERDICT_VERSION}`（判据出处 `docs/CAMO-REMEDIATION-PLAN.md` §2 / §3.2）",
        "",
        f"**总体判定：{overall}**",
        "",
        "| 视角 | 结论 |",
        "|---|---|",
    ]
    for v in ("①", "②", "③"):
        lines.append(f"| {v} | {views[v]} |")
    lines += [
        "",
        "| 视角 | ID | 指标 | 实测 | 阈值 | 判定 | N |",
        "|---|---|---|---|---|---|---|",
    ]
    for x in items:
        lines.append(
            f"| {x['view']} | {x['id']} | {x['name']} | `{x['value']}` | {x['threshold']} "
            f"| **{x['status']}** | {x['n']} |"
        )
    deferred_items = [x for x in items if x["status"] == "DEFERRED"]
    if deferred_items:
        lines += ["", "## 未闭环项（DEFERRED，存在即不宣布「正常」）", ""]
        for x in deferred_items:
            lines.append(f"- **{x['id']} {x['name']}**：{x['note']}")
    pna_items = [x for x in items if x["status"] == PROFILE_NA]
    if pna_items:
        lines += ["", "## 剖面不适用项（PROFILE_N/A，既非 PASS 也非 FAIL）", ""]
        lines.append("本窗口未判定这些剖面专属指标；**该状态硬阻止所属视角判「正常」**，"
                     "须在匹配剖面另取窗口取证。不代表达标，也不代表产品回归。")
        lines.append("")
        for x in pna_items:
            lines.append(f"- **{x['id']} {x['name']}**：{x['note']}")
    na_items = [x for x in items if x["status"] == "N/A"]
    if na_items:
        lines += ["", "## 已裁决不适用项（N/A，均计入 ② 风险台账）", ""]
        for x in na_items:
            lines.append(f"- **{x['id']} {x['name']}**：{x['note']}")
    lines += ["", "## 备注", ""]
    for x in items:
        if x["note"] and x["status"] not in ("DEFERRED", "N/A", PROFILE_NA):
            lines.append(f"- **{x['id']}**：{x['note']}")
    lines += [
        "", "## 产物元数据（逐字复算用）", "",
        f"- 判定器 sha256：`{meta['script_sha256']}`",
        f"- 生成命令：`{meta['command']}`",
        f"- 输入规模：{meta['inputs']}",
        f"- role=`{meta['role']}` peer=`{meta['peer'] or '—'}` "
        f"peer_note=`{meta['peer_note'] or '—'}` "
        f"capture_profile=`{meta['capture_profile']}` "
        f"sni_evidence=`{meta.get('sni_evidence') or '—'}`",
        "",
        "0 样本守卫：N=0 判 UNDETERMINED；总体「正常」要求三视角全部适用项 PASS，",
        "且 DEFERRED 项清零。含 DEFERRED 的视角判「未闭环」。阈值只随基线证据收紧，",
        "不得为变绿临时下调。",
        "",
        "R3 口径：N/A 是「已裁决的实测差异」而非差异消失，缺少裁决三要素的 N/A",
        "会阻止该视角判「正常」；subject 下「② 正常」还须 V2-9 生产 h2 证据 PASS。",
        "按负载剖面分别取证时（idle 判静默 / active 判尺寸与大下载 / reconnect 判抖动），",
        "每个阈值原样保留，N 不足物理下限的指标判 UNDETERMINED 而非 FAIL 或 PASS，",
        "且产物必须声明 capture_profile，禁止拼接不同窗口的 PASS。",
        "",
        "rev2 剖面适用性（round4 §2(e) / §5.2 N1）：profile-bound 指标在不匹配剖面下",
        "一律既不 PASS 也不 FAIL —— 原 FAIL 记 PROFILE_N/A（不作实质不达标结论，",
        "原值/阈值/N 原样留存供复算），原 PASS 仍降级 DEFERRED，其余状态保留。",
        "PROFILE_N/A 不参与 FAIL 计数，但硬阻止所属视角判「正常」，故不是换绿通道；",
        "非 profile-bound 的真实 FAIL（V1-1..V1-4 / V3-5）一律不受影响。",
        "本次纠错未放宽任何阈值、断言或超时。",
        "",
    ]
    if any("[profile-gate]" in (x["note"] or "") for x in items):
        lines += [
            f"剖面门控明细（capture_profile={meta['capture_profile']}）："
            "带 [profile-gate] 标记的项均为 profile-bound 且剖面不匹配；"
            "value/threshold/n 不变，status 按上述规则处理。",
            "",
        ]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out_dir")
    ap.add_argument("--baseline")
    ap.add_argument("--role", choices=("subject", "baseline"), default="subject")
    ap.add_argument("--peer", help="第二会话抓包目录，用于 V2-8 跨会话令牌比对")
    ap.add_argument("--peer-note", default="",
                    help="声明两会话是否共享部署 gate key；缺省则 V2-8 保持 DEFERRED")
    ap.add_argument("--capture-profile", default="unspecified",
                    choices=("unspecified", "idle", "active", "reconnect"),
                    help="本次抓包的负载剖面；写入产物元数据，禁止拼窗口换绿")
    ap.add_argument("--h2-inflight", default=None,
                    help="R4: per-connection in-flight evidence JSON from an h2 "
                         "capture (V3-5 only). Omit to keep original h1.1 behaviour.")
    ap.add_argument("--h2-headers", default=None,
                    help="R5: decrypted HEADERS evidence JSON from the final binary "
                         "over h2 (V2-9 only). Omit to keep R4 DEFERRED behaviour.")
    ap.add_argument("--sni-evidence", default=None,
                    help="R6: real-domain capture directory for ClientHello-derived "
                         "V1-1..V1-4 and V1-6 only; main out-dir remains the source "
                         "for all other items.")
    ap.add_argument("--json")
    ap.add_argument("--md")
    args = ap.parse_args()
    global ROLE, PEER, PEER_NOTE, CAPTURE_PROFILE, H2_INFLIGHT, H2_HEADERS, SNI_EVIDENCE
    ROLE = args.role
    PEER = os.path.abspath(args.peer) if args.peer else None
    PEER_NOTE = args.peer_note
    CAPTURE_PROFILE = args.capture_profile
    H2_INFLIGHT = os.path.abspath(args.h2_inflight) if args.h2_inflight else None
    H2_HEADERS = os.path.abspath(args.h2_headers) if args.h2_headers else None
    SNI_EVIDENCE = os.path.abspath(args.sni_evidence) if args.sni_evidence else None
    base = os.path.abspath(args.out_dir)
    items = evaluate(base)
    if SNI_EVIDENCE is not None:
        sni_items = evaluate(SNI_EVIDENCE)
        sni_ids = {"V1-1", "V1-2", "V1-3", "V1-4", "V1-6"}
        for item in items:
            if item["id"] not in sni_ids:
                continue
            source = next((x for x in sni_items if x["id"] == item["id"]), None)
            if source is None:
                continue
            for key in ("status", "value", "threshold", "n"):
                item[key] = source[key]
            item["note"] = "[sni-evidence] " + str(source["note"])
    if args.baseline:
        saved = ROLE
        ROLE = "baseline"
        try:
            compare(items, evaluate(os.path.abspath(args.baseline)))
        finally:
            ROLE = saved
    items = apply_profile_gate(items, CAPTURE_PROFILE)
    views = {v: view_status(items, v) for v in ("①", "②", "③")}
    if any(s == "未达标" for s in views.values()):
        overall = "未达标"
    elif any(s == "证据不足" for s in views.values()):
        overall = "证据不足"
    elif any(s == "未闭环" for s in views.values()):
        overall = "未闭环"
    else:
        overall = "正常"
    # rev2 兜底：即使 view_status 将来被改动，只要存在剖面不适用项，
    # overall 也绝不能变成「正常」。PROFILE_N/A 不是达标状态。
    if overall == "正常" and any(x["status"] == PROFILE_NA for x in items):
        overall = "未闭环"
    counts = collections.Counter(x["status"] for x in items)
    meta = script_metadata(base)
    payload = {
        "sample": os.path.basename(base),
        "role": ROLE,
        "verdict_version": VERDICT_VERSION,
        "overall": overall,
        "views": views,
        "counts": dict(counts),
        "metadata": meta,
        "items": items,
    }
    text = render(items, os.path.basename(base), overall, views, meta)
    print(text)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(text)
    return 0 if overall == "正常" else 1


if __name__ == "__main__":
    sys.exit(main())
