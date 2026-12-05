# wsnet 发布验收收据（2026-10-30）

## 1. 源码身份

- 提交：`b344f13`（parent `25ace18`），提交时工作树干净（仅 `portal.yaml` Playwright 快照残留未跟踪，未提交）。
- `Cargo.lock` 73,300 B，与 A/B/C/C2 各批次冻结清单一致，无漂移。
- wasm 资产新鲜度：`web/portal/pkg-web/wsnet_web_bg.wasm` 与 `web/portal/pkg/` mtime（10-28 23:13:48）晚于全部相关源码（23:13:45）；release.sh 再次无条件重编 wasm 后出件。

## 2. 同版本回归（不借用旧版全绿）

| 轮次 | 命令 | 原生退出码 | 结果 |
|---|---|---|---|
| 1 | `cargo test --workspace --offline` | 101 | 编译后首红 `carrier_fault`（14/1），fail-fast 停止；日志 `tmp/release-regression.log` |
| 2 | `cargo test --workspace --offline --no-fail-fast` | 101 | 全套跑完：**1383 passed / 11 failed**；失败=r12_release_cli 9（stale release binary 门，预期行为）+ carrier_fault 2；日志 `tmp/release-regression2.log` |
| 3 | release.sh 重编后 `cargo test -p wsnet-node --test r12_release_cli` | 0 | **9/0**（确认环境性失败）；`tmp/release-regression3.log` |
| 4 | `cargo test -p wsnet-node --test carrier_fault`（并行） | 101 | 13/2，失败集合与轮2不同 |
| 5 | 同上 `-- --test-threads=1` | 0 | **15/0**（112s）；`tmp/carrier_fault-serial.log` |

**carrier_fault 并行红分类**：三轮并行失败集合漂移（{grace-discriminator}→{black-hole,h2n}→{black-hole,bodyless}），全部签名落在夹具建立阶段（`start the production Node: Transport error`、`healthy baseline never established its SSE owner`），无产品断言红；串行 15/0。归类：**并行负载下故障注入台架的夹具时序抖动**（与账内既有"负载抖动 flake"登记同类，单跑即过），owner=测试台架维护者；后续门=如再现，给台架建立阶段加有界重试并加噪声复现负控。不是产品数据/安全缺陷，不阻断发布。

## 3. 产物身份

| 产物 | 字节 | SHA-256 / MD5 |
|---|---:|---|
| Windows release `release/wsnet-0.1.0-x86_64-pc-windows-gnu.exe` | 18,947,944 | sha256 `cdb11f2816f0fdc3caa8fe723abf1ed4e975bc615607b4e1b5a2e9327b740326` / md5 `bb2e328b7d1f493c870060cf48e259b6` |
| 远程 Hub `/usr/local/bin/wsnet`（自同一源码 tar 远程构建） | 18,914,208 | sha256 `703bd77b9594ef161655597486462b756403c5335a25ea1c7de908d13fc1d7f2` / md5 `706182a62fea1b1d2bddb499d6cd9de7` |
| 远程下载件 `/opt/wsnet/downloads/wsnet-x86_64-pc-windows-gnu.exe` | 18,947,944 | md5 `bb2e328b…`（与 Windows release 逐字节同 md5） |
| 源码包 `tmp/wsnet-src-20261030.tgz` | 3,697,227 | md5 `0c5e6b83d06cf0922f4c39f339c9ce22`（传输两端一致） |

## 4. 部署（root@192.168.100.71）

- 2026-10-30 12:19 (+08)：`systemctl stop wsnet` → 新二进制 `hub check` **configuration is valid**（hub-a、3 节点、5 ACL、4 profile 路径、ai-relay 站点、gate on、enroll/admin/downloads 全开）→ 换件（mv 替换，因旧客户端进程占用的 Text file busy 用目录项替换法）→ `systemctl start` → active。
- 回滚件：`/usr/local/bin/wsnet.bak-20261030-1148`（旧件 md5 `6b57475d…`）；下载件旧版 `/opt/wsnet/downloads/wsnet-x86_64-pc-windows-gnu.exe.bak-20261030`（18,821,114 B）。
- 下载件热替换后即时生效（`download_published` 每请求流式读盘），无需重启。
- 遗留远程测试客户端（`/tmp/json-prof.toml`，10-26 起）已停；如需可手动重启。

## 5. nginx 访问日志脱敏（C2 可延期项③关闭）

- openresty（1panel 容器，host 网络）：http 块新增 `log_format wsnet_nq`（`$request_method $uri $server_protocol` 替代含 query 的 `$request`）；`conf.d/wsnet.thas.cc.conf` 的 access_log 切到 `wsnet_nq`。
- 验证：`GET /?gate=FAKE-SECRET-abc123xyz` → 200，access.log 新行为 `"GET / HTTP/2.0" 200 3821`，全日志 grep `FAKE-SECRET` **0 命中**。
- 备份：`nginx.conf.bak-20261030`、`wsnet.thas.cc.conf.bak-20261030`。坑：单文件 bind mount 下 `sed -i`/`cp` 换 inode 后容器看不见新内容，需 `docker restart openresty`（已执行，数秒中断）。
- 1panel 若在 UI 重建该站点配置，需重放此改动（log_format 定义在 `nginx.conf`，access_log 在站点 conf）。

## 6. 部署验收

| 探针 | 结果 |
|---|---|
| `GET /`（公网，经 openresty） | 200（ai-relay 门面站） |
| `GET /enter` | 401（唯一 401 入口） |
| `GET /portal/`（无密钥） | 404（protect_portal，站点 404 页同形） |
| `GET /download/wsnet-x86_64-pc-windows-gnu.exe`（无密钥） | 404 |
| 同上 + `X-Wsnet-Gate` | 200，18,947,944 B（新件） |
| 客户端升级演练（本机 local-1，新 release exe） | 认证 hub-a ready；`status --json`：`wsnet.status/v1`，hub-a ready，control_requests=1 |
| SOCKS 业务链路（127.0.0.1:11080） | example.com 200/577B/0.74s；wsnet.thas.cc 200/3909B |
| C2 浏览器 gate e2e | 部署前已在本地真 Edge + 真 `[server.gate]` Hub 验证（`raw/c2r-gate-e2e.log` GATE e2e PASS），部署未改协议 |

## 7. 仍未覆盖（如实声明，不冒充已验证）

- macOS 产物：无 macOS 构建环境，未验证。
- Chrome 扩展真机：现有 e2e 均在 Edge 上；Chrome 未实测。
- 浏览器扩展对**本次部署**的远程端到端（10-25 版本验证过公网出口链路，本次未重跑浏览器远程 e2e；协议未变，C2 gate e2e 本地已验）。
- 本工作站直连 443 超时（客户端经 `:8443` 正常），来源未查，不影响部署验收。

## 8. 结论

**发布闭环完成**：同版本回归（含环境性失败澄清）+ 资产新鲜度 + 产物身份 + 提交 `b344f13` + 远程部署 + 日志脱敏 + 部署验收 + 在线客户端升级演练，全部绑定本次源码身份与原始退出码。原 §0.4「当前扩展的同版本回归、资产新鲜度、发布归档」项关闭。
