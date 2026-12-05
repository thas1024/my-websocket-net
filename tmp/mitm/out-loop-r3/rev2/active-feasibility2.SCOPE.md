# active-feasibility2 产物边界声明（第 6 轮 M3 追加）

本文件为 `tmp/mitm/out-loop-r3/rev2/` 中以下三个 rev2 同尺子重判产物的**边界声明**，
按第 5 轮独立复核 `tmp/mitm/expert-review-round5.md §6.2 M3` 要求新增（与样本 basename
同名，一组一份，逐一列明对应产物）：

- `active-feasibility2.json`
- `active-feasibility2.md`
- `active-feasibility2.log`

## 边界（round4 §5.2 N5 / rev2/comparison.md §汇总 与 §feasibility 目录的边界）

- 这三个产物对应 `active-feasibility2/` 的 **40 s 台架可行性验证**，由 `rev2/recompute.py`
  按 N5 用同一把修好的尺子（`tmp/mitm/verdict.py` `r3-calibrated-20261107-rev2`）补重判得到。
- **不参与三视角验收判定**，**不计入六份正式判定表**，**不与 `active-r4` 的 150 s
  正式窗口拼接**。脱离 `rev2/comparison.md` 单独打开这些产物时，不得把它们当作
  正式三视角验收判定表。
- 产物内 `overall=未达标`、counts `10P/5F/5D/3NA/0U/2PNA`、三视角
  ①未达标 / ②未闭环 / ③未达标 均为该可行性窗口的原始判定结果，原样留存。

## 第 6 轮 M3 的处理方式（原始证据不可覆盖）

- `.json`：仅**新增**一个顶层元数据键 `scope_note`。已核查 `tmp/mitm/verdict.py` 与
  `rev2/recompute.py` 均不严格校验判定 json 的顶层键集合（前者只写 payload、不读回判定
  json；后者只按键索引访问 `verdict_version / metadata / items / views / overall / counts`，
  无 `set(keys())` 或 jsonschema 校验），故该键不破坏任何校验。原有 `sample / role /
  verdict_version / overall / views / counts / metadata / items` 全部一字未动。
- `.md`：标题补「仅台架可行性验证，不参与三视角验收判定」，抬头**新增**一行边界声明；
  原有判定表格 / 备注 / 元数据一字未动。
- `.log`：是判定器原始 stdout（`COMMAND` / `EXIT` / 渲染文本），按「原始证据不可覆盖」
  **既有行零改动**；其边界由本文件承载（故以新增同名 `.SCOPE.md` 方式登记，不改动日志）。
- 以上 3 个原始产物已**逐字节备份**至 `rev2/active-feasibility2.pre-M3/`，可用 `cmp` 比对。
  本轮对产物只做新增行 / 新增键，不改写任何判定数值、状态、counts、三视角、overall。

## 账目

`tmp/mitm/loop-round3.md §10.10` 登记：「M3 仅追加 scope 声明，原始产物已备份」。

不改变 NO-GO；不宣布任何视角「正常」。
