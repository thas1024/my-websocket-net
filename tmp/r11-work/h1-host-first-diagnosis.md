# 真实域名 h1.1 回退 Host 首行 0/20 诊断（2026-11-28，只读）

## 现象
- 真实域名 SNI 门（`web/e2e/test-camo-realdomain-evidence.cjs`，hosts→loopback，最终二进制
  `405a6114…`）每轮稳定 FAIL 断言 11：`Host is the first header on >=95% of requests — 0/19
  host-first; first={"sec-ch-ua":19}`。19 条请求首行头全是 `sec-ch-ua`，Host 在末位。
- 该 FAIL 在新旧两批 realdomain 门日志逐字一致（`tmp/r11-work/realdomain-final/gate.log:353`
  与 `tmp/decision-b-20261124/realdomain-final/gate.log:353`），长期挂账、非 R11 回归。
- 对照：本地 camo 门（连 IP/localhost）`V2-4` = `1.0 top=[('host',20)]` PASS，即产品在 h1.1
  下**能**产生首行 Host。

## 根因（代码层已确认，非 bug 而是设计权衡）
- `crates/wsnet-node/src/http.rs:594-602` `needs_explicit_h1_host()` 只对 `localhost`、`.localhost`
  与字面 IP 注入首行 Host，DNS 域名（如 `wsnet.thas.cc`）返回 false。
- `http.rs:610-620` `browser_lead()` 仅当 `needs_explicit_h1_host(url)` 为真才 `headers.insert(HOST,…)`；
  DNS 域名走库默认 Host 位置（末位）。
- 代码注释 `http.rs:590-593` 明示这是刻意取舍：V2-9 h2 下 URL `:authority` 已携权威，平行普通
  `host` 会成为非浏览器 HPACK 字段；为修 h2 双头，放弃" DNS 域名 h1.1 回退时的库默认 Host 位置"。
  原文：*"We deliberately do not force the HTTP version here: an h1 fallback to a DNS name still
  works, only with the library's default `Host` position."*
- 真实域名门协商 **HTTP/1.1**（`http.log` start_line=`GET / HTTP/1.1`；TLS 前置 `tls.createServer`
  未设 ALPN，客户端 CH 广告 `[h2,http/1.1]` 后落回 h1.1）。生产前置 OpenResty `http2 on` 时走 h2
  → 走 `:authority`，V2-9 PASS（`h2-front/h2-headers.json` 18 条仅 authority 无 host）。

## 判定
- **不是功能缺陷**：请求成功、200/304/Cookie/ETag 全部正常，仅头顺序与真浏览器 h1.1 画像不符。
- **是伪装画像缺口**：真实 h1.1 回退时 Host 末位，与 Chrome h1.1 首行 Host 不一致；属 ①/② 视角
  的"头序画像"差异，但**不进尺子 25 项判定**——尺子 V2-4 取本地 camo 门（首行 PASS），② 已判正常。
- **修复与 V2-9 强耦合**：要让 DNS 域名 h1.1 回退也首行 Host，须让客户端在构造头时知道最终会否
  落回 h1.1；当前代码刻意不强制 HTTP 版本，无法预知。可选路径：按协商 ALPN/协议决定注入（需探测
  或改请求栈），风险是重新引入 h2 双头（V2-9 已修的真 bug）。记忆铁律："别改回 h1.1 反代"。

## 结论 / 待裁决
维持现状（接受为已知画像差异、记入风险台账）在证据上成立：功能正常、尺子判定不受影响、
修复有回归 V2-9 的真实风险。是否立项修复需用户裁定；若立项，须先出"协议感知的 Host 注入"
设计并验证 h2 不回退双头，不得直接删 `needs_explicit_h1_host` 守卫。
