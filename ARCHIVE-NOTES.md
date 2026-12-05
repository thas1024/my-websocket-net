# 本机清除前的归档说明（2026-12-05）

本机即将清除，故将可入库的内容尽量提交到 GitHub。本文件记录归档范围与未能入库的重要文件，供后续查阅。

## 已入库

- 全部源码、测试、文档、wasm 包与台架工具（上一个提交 `50fcaa4`）。
- `_net/`：全部决策收据、验收纪要、诊断文档与测试原始日志。
- `.workbuddy-ai/memory/`：全部项目记忆、历史日志与归档笔记。
- `release/`：0.1.0 / 0.2.0 Windows 构建包与伪装扩展 zip（发布产物，仅此一次归档）。
- `build/`：伪装扩展完整构建输出。
- `.playwright-cli/`、根目录 `r03-*.log` / `r04-*.log`：早期浏览器自动化与验收日志。
- `tmp/` 中筛选后的约 4900 个证据文件：尺子与汇总脚本、判定 JSON/MD、抓包文本、`pcapng`、`zip` 等。排除了 `node_modules`、工具链、源码快照与全部构建中间产物。

## 重要但未能入库的文件

### 1. 超过 GitHub 单文件 100 MB 硬限制（3 个）

| 路径 | 大小 | 说明 |
|---|---|---|
| `tmp/network-resilience-20261110/live/wsnet.exe` | 320,826,195 B | 网络韧性测试的旧版调试 exe（含符号） |
| `tmp/network-resilience-20261110/continuous/wsnet.exe` | 320,826,195 B | 同上 |
| `tmp/local-loopback-20261109-2055/long-run/wsnet-loopback-h2-probe.exe` | 245,105,909 B | h2 长稳探针 exe |

这些均是可重建的调试构建，正式发布包已在 `release/` 入库。

### 2. 私钥与证书（安全原因，绝不入库）

- `runtime-ca/` 目录（本地 CA 私钥与证书）。
- `web/e2e/camo-wsnet-thas-cc.key` / `.pem`、`camo-ca.srl`（真实域名 E2E 证书）。
- `tmp/` 下约 1021 个 `.key` / `.pem`（各批次 MITM 台架生成的临时证书）。
- 注意：仓库历史中已跟踪的 8 个测试 CA 私钥/证书（`web/e2e/b-2.key` 等）属于既有历史，本次未清理；如需彻底移除需重写历史，请单独评估。

**上述前两类必要凭据已离线保管**：2026-12-05 通过 SSH 管道传输到内网主机 `192.168.100.71`（`pve-ubuntu`）的 `/root/wsnet-credentials-20261205/`，保持原相对路径，目录权限 700、文件权限 600、属主 root:root，6 个文件的 SHA-256 已与源逐字节核对一致，并附 `README.txt` 索引。恢复时按相同相对路径拷回项目根即可。`tmp/` 下的 1021 个临时证书是一次性台架产物，未做保管。

### 3. 可重建、价值低，未入库

- `tmp/` 下 cargo 构建中间产物（`.o`、`.a`、`.rlib`、`.rmeta`、`.exe`、`.dll` 等约 4.5 GB）。
- `tmp/e2e-deps/node_modules`、`tmp/.tools/node-tools/node_modules`（第三方依赖）。
- `tmp/tls-lab-20261109/linux-input.tar.gz` 等工具链输入包（最大 97 MB，可重建）。

## 说明

- `release/` 与 `.workbuddy-ai/` 原在 `.gitignore` 中，本次为保存资产显式强制入库；后续新文件仍受忽略规则约束，不会自动入库。
- 所有原始验收证据在 `tmp/` 中保持只读，未被覆盖或改写。
