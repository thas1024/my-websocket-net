# 第 6 轮独立复核接续交接

日期：2026-11-08，Asia/Shanghai。性质：实施方的复核任务说明，不是独立复核报告，不产生验收或关闭结论。

## 本轮目标与范围

用户要求继续完成项目剩余任务。先补第 6 轮独立只读复核，随后按裁定定义下一实现批次。现有循环账要求裁定前不改产品、判定器或窗口定义；本交接不解除该限制。

本机实查 HEAD 为 `f9e318a`；已跟踪改动只有 `AGENTS.md`（导航修正）。Git status/log 原生退出码均为 0。`tmp/mitm/expert-review-round6.md` 不存在。线上状态未在本轮探测，不把旧收据的 active 描述为当前实况。

## 交给独立复核员的出口

沿 `INDEX-20261108.md` 阅读原件，复核：

1. 源码、导出树、三件产物和部署收据的证据链，区分验证性部署与正式放行。
2. A-5 before/after 是否同台架同参数，25→1 是否仅消除了周期轮询；S6/S7 字面零上行仍须按既定阈值判断。
3. “无会话静默”与“活动会话进入 Idle 后门控”的覆盖差别；三端反例测试缺口及真实墙钟方案是否足够。
4. rev2 两份部署窗口判定及对照是否保持状态/阈值不变；不得把 e2e exit 0 等同于三视角通过。
5. 下一批次次序、加载期刷新应改产品还是允许校正测量定义、各项必需证据及可延期项；逐项给依据，不能为换绿放宽判据。

输出只写新的 `tmp/mitm/expert-review-round6.md`；实施方不代写结论。先核现有文件是否已出现，避免覆盖另一执行者的产物。禁止产品编辑、Cargo、抓包、部署、证据覆盖和自行触发 R4-p。

## 原件入口

- 契约：`docs/CAMO-REMEDIATION-PLAN.md`。
- 前序裁定：`tmp/mitm/expert-review-round5.md`。
- 循环账：`tmp/mitm/loop-round3.md` §10.10–§10.13。
- 当前收据：`_net/wsnet-release-f9e318a.md`。
- 证据定义：`tmp/mitm/uplink-source-audit.md`。
- 三端测试可行性：`tmp/mitm/idle-uplink-test-feasibility-20261107.md`。
- A-5 对照：`tmp/mitm/out-loop-r3/a5-after/comparison.json`。
- 三视角：`tmp/mitm/out-loop-r3/rev2-deployed-f9e318a/verdict.json`，与前序部署窗口对照。
- 本次只读身份清单：`tmp/mitm/round6-review-inputs-20261108.json`。

身份清单只覆盖接续入口；复核员仍应沿原件核对其引用的原始证据，不把清单视为全部日志已复核。

## 执行者前置

当前可调用的协作工具不提供 `provider=codex-oneapi` 的精确路由，不能用其他供应商的同名模型冒充。AGENTS §1.1 的默认执行者例外仅明确覆盖 D/E/F，不能自动外推本专项。等待用户明确本专项及后续独立 TEST/REVIEW 的可用执行者授权；授权前只做本交接和只读身份核对，不启动依赖该复核的产品批次。

R4-p 尚有独立用户裁决要求；本交接不批准 provider/依赖更换、工具链安装或全量 ClientHello 方案。
