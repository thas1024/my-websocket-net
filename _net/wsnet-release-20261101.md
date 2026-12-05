# wsnet 发布验收收据（2026-11-01）

## 1. 源码身份

- 提交：`f716beb`（`docs: record the config-management batch…`），部署时工作树干净（`git status` 空）。
- 源码包：`git archive --format=tar.gz HEAD` → `tmp/wsnet-f716beb.tgz`，4,792,829 B，md5 `550d9b7aab2704036816a728da91975e`；传输两端 md5 一致。**未 tar 工作区**。
- 导出树自检：无 `.git`；`web/portal/index.html`（7,991 B）与 `web/portal/pkg-web/wsnet_web_bg.wasm`（601,660 B）均在包内。
- wasm 新鲜度：`release.sh` 在导出树内无条件重编 wasm（wasm32 target + wasm-bindgen 均可用），嵌入件 md5 `5f38bc2b1971efb555dc5bea37e8f012`、601,660 B；导出树内全部 wasm 依赖源码均早于该产物。

## 2. 同版本回归（绑定 `f716beb`）

| 门 | 命令 | 结果 |
|---|---|---|
| 全量 | `cargo test --workspace --no-fail-fast --offline` | **1463 passed / 1 failed**，exit 101；日志 `tmp/test-workspace-20261101-1636.log` |
| 失败复跑 | `cargo test -p wsnet-node --test r06_snapshot_carrier -- --test-threads=1` | **4/4 passed**，exit 0 |
| config | `cargo test -p wsnet-config` | 58/0（含 6 个 overlay 测试） |
| hub | `cargo test -p wsnet-hub` | 165 + 61 + 3 + 5 + 14 + 2 / 0 |
| bin | `cargo test -p wsnet` | 10 + 8 + 4 / 0 |
| clippy | `cargo clippy -p wsnet-config -p wsnet-hub -p wsnet --all-targets -- -D warnings` | 0 warning |

**唯一失败的分类**：`r06_snapshot_carrier::multi_carrier_shared_inbound_bytes_stay_bounded_and_lose_nothing`，签名 `the SSE carrier never charged a byte to the shared ledger`（`in_flight_bytes: 271902` 聚合非零、单载体未记账）。该门已在 CI 提交 `9a801e0` 降为 `continue-on-error` advisory（历史三次 Windows 运行症状各不相同：199 ms / 账本不 charge / Ping 无应答），本次签名与历史「账本不 charge」一致；串行复跑 4/4 绿。**断言、超时、deadline 一行未改**；归类为共享 runner 的 CPU 余量问题，owner=测试台架，不阻断本次部署。

## 3. 产物身份

| 产物 | 字节 | SHA-256 / MD5 |
|---|---:|---|
| Windows release `release/wsnet-0.1.0-x86_64-pc-windows-gnu.exe` | 21,269,226 | sha256 `c8119fe632905bbab1d3fb1134d7e482572b37c89729871fb5f052fd7322daf1` / md5 `d586ba61ce3d9fc56017add5124c0456` |
| 远程 Hub `/usr/local/bin/wsnet`（同一源码包在主机上构建，rustc 1.98.1，`-j 2 --offline`） | 21,236,272 | sha256 `c63dea51bebc0d69c9e7fc8b5ebf0f9217f713f01c0545501c37d8bde57fc506` / md5 `0447c8169f023caa52856b8c7d44f8b1` |
| 伪装扩展 `release/extension-disguise.zip` → `/opt/wsnet/downloads/tab-helper.zip` | 761,645 | md5 `9cc721ba50eec1e8067922bb96bd3df6` |
| 远程下载件 `/opt/wsnet/downloads/wsnet-x86_64-pc-windows-gnu.exe` | 21,269,226 | md5 `d586ba61…`（与 Windows release 逐字节同 md5） |

## 4. 部署（root@192.168.100.71）

- 16:30 `systemctl stop wsnet` → `cp -a` 备份 `/usr/local/bin/wsnet.bak-20261101-1630`（旧件 18,936,152 B / md5 `af0f2583…` / sha256 `1cae6804…`）→ `install -m 755` 换件 → **停机状态** `wsnet hub check --config /etc/wsnet/server.toml` = `configuration is valid`，exit 0（hub-a / 3 节点 / 8 ACL / ai-relay 站点 / gate on / enroll+admin / 两条 download 路径均列出）。
- 下载件先备份（`.bak-20261101`）再以 `.new` + md5 核对 + `mv -f` 原子替换；`download_published` 每请求读盘，热替换即生效。
- 16:31 `systemctl start wsnet` → active，PID 12561；启动日志无警告，两条 download 以新字节数发布（21,269,226 / 761,645）。
- 回滚路径：`/usr/local/bin/wsnet.bak-20261101-1630`；下载件 `*.bak-20261101`；源码树 `/root/wsnet-f716beb`（构建日志 `/root/wsnet-build-20261101.log`，exit 0）。

## 5. 部署验收（31 项，全部符合）

| # | 检查 | 结果 |
|---|---|---|
| 1 | `GET /enter` 无凭据 | **401** |
| 2 | `GET /enter` 带 Basic 闸门密钥 | **303** → `…/portal/#gate=<key>`（Location 不含 userinfo） |
| 3 | `GET /portal/` 无凭据 | **404** |
| 4 | `GET /portal/` 带 `x-wsnet-gate` | **200** |
| 5 | 门户含服务表（G 批次 UI） | `svc-table` 命中 **1** |
| 6 | `/portal/services.js` | **200**（映射分派模块已内嵌） |
| 7 | `/download/` 列表 | extension.zip / tab-helper.zip / wsnet / wsnet-x86… |
| 8 | `/download/tab-helper.zip` 内容 md5 | `9cc721ba…` = 本地产物 |
| 9 | `/download/wsnet-x86_64-pc-windows-gnu.exe` 内容 md5 | `d586ba61…` = 本地产物 |
| 10 | `/admin`（Hub 管理页）无凭据 | **401** |
| 11 | `/api/state` 带 admin 密钥 | **200** |
| 12 | `/api/state` 内容 | ACL 3 条（`node-ctyun`/`local-1`）+ `enrollment:true` + 节点列表 |
| 13 | `/api/config` 键 | `bootstrap` / `effective` / `overlay` / `overlay_path` 齐全 |
| 14 | `overlay_path` | `/etc/wsnet/server.overlay.json` |
| 15 | 非法 overlay（`decoy_site=no-such-template`） | **400** |
| 16 | 非法 overlay 错误文本 | `server.decoy_site: … is not a site this build carries (known: builtin, forum, ai-relay, netdisk, cdn)` |
| 17 | 非法 overlay 是否落盘 | **未落盘**（`server.overlay.json` 不存在） |
| 18 | 管理页根路径带密钥 | **200** |
| 19 | 管理页含 overlay 编辑器与 ACL 表单 | 命中 4 / 4 |
| 20 | 临时客户端 `wsnet check` | valid（gate 已设置） |
| 21 | 客户端 `status --json` | `daemon:running`、`hubs:[{hub-a, ready}]`、`schema:wsnet.status/v1`、字节计数按 `unavailable` 如实声明 |
| 22 | 客户端管理页无凭据 | **401** |
| 23 | 客户端管理页带密钥（`/`） | **200** |
| 24 | 客户端 `/api/config` | 四个键齐全 |
| 25 | 客户端非法 overlay（`node_id`） | **400**（不可覆盖字段被 `deny_unknown_fields` 拒） |
| 26 | 客户端合法 overlay 保存 | `{"saved":true}`，写入 `<config>.overlay.json` |
| 27 | 落盘内容 | `{"transport_user_agent":"wsnet-verify/1"}` |
| 28 | `effective.transport.user_agent` 读回 | `wsnet-verify/1`（覆盖已生效） |
| 29 | SOCKS5 经 Hub 明文 | **200** / 577 B / 0.27 s |
| 30 | SOCKS5 经 Hub HTTPS | **200** / 577 B / 0.92 s |
| 31 | 客户端日志 | 0 error / 0 panic |

验证用临时配置 `tmp/client-verify.toml`（SOCKS 11081、无出口规则、`[client_admin]` 18445）与用户配置 `C:/Users/Administrator/wsnet/client.toml` **完全隔离**；验证后已停进程、删除生成的 overlay 文件，用户配置未被修改、未启动。

## 6. 仍未覆盖（如实声明）

- **Linux 侧 CI 覆盖依旧缺失**：`test`/`e2e` 作业在 Windows 上跑，`r06`/`r08` 两道 CPU 余量门为 advisory；本次失败即是该门在负载下的又一次表现，串行绿。
- **浏览器真机门户未做本次全流程**：仅验证资产可达、闸门链路、门户内含服务表；真实 Edge 配对/出口/映射由 `web/e2e/` 本地套件覆盖（本日 15 个 `.cjs`：9 绿 / 1 真红已修 / 5 环境阻塞）。
- **本机用户配置已切换（17:07，见 §8）**：`client.toml` 加了 `[client_admin]`，客户端已用新二进制运行；D/E/F 的 `http_inbound`/`browser_exit` 随之生效。overlay 保存最初的失败是「可执行文件在工作区内」导致（§8.3），改用工作区外副本后**已全部通过**。
- **macOS 产物**未在本次范围内验证（CI release 产物存在，未下载实测）。
- 管理页 `overlay` 只做了「非法拒 + 合法落盘 + 读回」验证，**未**在真实浏览器里点完整表单；页面结构由 `portal_assets`/`web/admin` 静态检查与本地 Edge 验证覆盖。

## 7. 结论

`f716beb` 已部署到生产 Hub 并完成 31 项验收，全部符合预期；唯一测试红点是项目已登记的 CPU 余量 advisory 门（串行绿、断言未动）。回滚件与旧下载件均在同目录，一条 `cp` + `systemctl restart` 即可回退。

## 8. 本机客户端切换与端到端（2026-11-01 17:07–17:15）

### 8.1 配置改动（可回滚）

- 备份：`C:/Users/Administrator/wsnet/client.toml.bak-20261101-1707`（1,452 B）。
- 新增一段（TOML 其余未动）：

  ```toml
  [client_admin]
  listen = "127.0.0.1:18446"
  key_file = "C:/Users/Administrator/wsnet/client-admin.key"
  ```

- 新密钥 `client-admin.key`（`openssl rand -hex 32`，65 B）。`wsnet check` exit 0。
- 运行二进制：`target/release/wsnet.exe`（21,269,226 B，由 `git archive HEAD` 构建，与下载件同 md5 `d586ba61…`）。
- 启动后：`hub-a` ready、`http_inbound` 80/443 起、`browser exit route enabled … mitm=true`、管理页 18446 监听、控制端点 `wsnet-control-Administrator`。

### 8.2 端到端结果

| # | 路径 | 结果 |
|---|---|---|
| 1 | `status --json`（默认端点） | `daemon:running`、`hub-a:ready`、`schema:wsnet.status/v1` |
| 2 | 管理页 `/` 无凭据 → 带密钥 | **401 → 200** |
| 3 | `/api/config` 的 `overlay_path` | `C:/Users/Administrator/wsnet/client.overlay.json` |
| 4 | SOCKS5 → 出口（http） | **200 / 2.24 s**，目标端 UA = `Macintosh … Edg/156` |
| 5 | SOCKS5 → 出口（https，`--ssl-no-revoke`） | **200 / 1.20 s**，同一 Mac UA |
| 6 | `http_inbound` 80 透明（Host 路由） | **200 / 0.50 s**，同一 Mac UA |
| 7 | `http_inbound` 443 MITM | **200 / 0.56 s**，同一 Mac UA |
| 8 | 443 证书链 | `subject=CN=httpbin.org`、`issuer=CN=wsnet HTTP inbound CA`、`Verify return code: 0 (ok)` |

UA 判别是关键：目标端看到的是 Mac 上的 Edge，说明流量确实经 `netease-mac/service-netease-mac` 出口，而不是本机直出。

### 8.3 overlay 保存一度失败：真因是「可执行文件在工作区内」，已修复并验证

- 现象：`POST /api/config/update` → `{"error":"saving overlay: cannot read …client.overlay.json: 拒绝访问。 (os error 5)"}`（文案里的 "cannot read" 是 `ConfigError::Io` 的通用措辞，实际是 `fs::write` 失败）。
- **结论（最终，已被控制变量实验证实）**：限制取决于**可执行文件自身所在的目录**——`wsnet.exe` 位于工作区内时，进程只能写工作区，工作区外的新建文件一律 `os error 5`；把**同一个文件**复制到工作区外再执行，写同一个路径就成功。与签名、火绒、ACL、父进程、令牌完整性**均无关**。
- 决定性实验（`rustc -O` 编的探针，唯一动作是 `std::fs::write("C:/Users/Administrator/wsnet/probe-rust.json", b"{}")`）：
  ```
  --- run from workspace (tmp/probe-ws.exe) ---  FAILED: 拒绝访问。 (os error 5)
  --- run from user dir (wsnet/probe-ws.exe) --- OK
  ```
- 已排除的错误归因（记录在此以免重犯）：
  - ~~火绒 HipsDaemon 进程级规则~~ —— 用户彻底退出火绒、重启后 `HipsDaemon`/`HipsTray`/`sysdiag` 全部消失，**仍然失败**。
  - ~~ACL / 令牌~~ —— 同一目录显式授予 `Everyone:(OI)(CI)F` 后**仍然失败**。
  - ~~宿主进程（bash vs cmd.exe）~~ —— 用户用 cmd.exe 双击批处理启动**仍然失败**。
  - 上述实验的共同缺陷是「二进制一直在工作区内」，没有把二进制位置当作变量。
- 修法（已实施）：把 `target/release/wsnet.exe` 复制到 `C:/Users/Administrator/wsnet/wsnet.exe`（md5 `5c2d4445a29e0fcefd98db82d3977ae7`，与工作区产物一致），从副本启动；`start-client.bat` 已改为 `"%~dp0wsnet.exe" run --config "%~dp0client.toml"`，并在脚本内注明原因。
- 修复后验证（同一份真实配置 `C:/Users/Administrator/wsnet/client.toml`）：

  | # | 用例 | 结果 |
  |---|---|---|
  | 1 | 合法 overlay `{"transport_user_agent":"wsnet-local/1"}` | **200** `{"saved":true,…}`，`client.overlay.json` 落盘 |
  | 2 | 未知字段 `nope_field` | **400**，错误里列出 28 个可覆盖字段 |
  | 3 | 非法值 `socks_listen="not-an-addr"` | **400** `client.socks_listen: … is not a host:port address` |
  | 4 | 无凭据 POST | **401** |
  | 5 | 三次失败后 overlay 文件 md5 | **未变**（校验失败不落盘） |
  | 6 | `GET /api/config` | `bootstrap` / `effective` / `overlay` / `overlay_path` 四键齐全；`bootstrap.transport.user_agent=null` → `effective=wsnet-local/1` |
  | 7 | 重启后运行时生效 | 日志 `socks5 listener started listen=127.0.0.1:11081`（原 11080）→ overlay 真被采用 |
  | 8 | 清空 overlay `{}` | **200**，文件变 `{}`，`effective` 回落 `11080` / `user_agent=null` |

- 代码侧无需改动才让保存能跑；但文案缺陷已修（见下）。
- **文案缺陷已修复**：`ConfigError::Io` 的 Display 是 "cannot read {path}"，而 `save_to_path` 用的是 `fs::write`，失败时把写错误报成读错误——这次排查就是被它带偏的。现拆出 `ConfigError::IoWrite`（`cannot write `{path}`: {message}`），两个 `save_to_path` 都改用它；`Io` 保留给读。同一轮把 `save_to_path` 改成**原子写**：先写同目录 scratch 文件再 rename 覆盖，失败时删掉 scratch，因此失败的保存不会把已有 overlay 截断成下次启动无法解析的残文件。实测：把目标路径换成目录后，真实 HTTP 返回 `{"error":"saving overlay: cannot write `tmp/msgtest/client.overlay.json`: 拒绝访问。 (os error 5)"}`，且目录里无 scratch 残留。
- **顺带发现并已修**：overlay 文件损坏时，两个角色原先都在绑定管理页**之前**退出（`main.rs::run`、`hub.rs::serve`），而管理页正是唯一能在带内修它的手段——等于把唯一的修复入口一起关掉。现改为「解析失败即隔离」：文件改名 `<path>.broken-<unix>`（保留原字节）、打 `ERROR` 点名两个路径、按 TOML 值启动；读失败仍致命；`check` 保持严格。为让「可恢复」在类型上成立，`load_from_path` 的 JSON 错误改用专用变体 `ConfigError::OverlayJson`。真实启动验证通过（见 `docs/DEVELOPMENT-PLAN.md` 同日记录）。

### 8.4 残留状态

- 客户端**仍在运行**，从 `C:/Users/Administrator/wsnet/wsnet.exe`（工作区外副本）启动，配置为切换后的新形态。
- 验证用临时配置、探针程序、`probe-*.json`、空的 `client.overlay.json` 均已删除；用户目录只剩 `client.toml` + 密钥 + `wsnet.exe` + `start-client.bat` + `client.log`。
- 出口路径（§8.2 第 4–7 项）在收尾复查时 **502**：debug 日志给出 `the target is offline: no ready hub advertises service 'service-netease-mac' of node 'netease-mac'`，同时 `hub peer list received … services=0`。即**出口节点 `netease-mac` 当时不在线**，属环境状态，与本次切换无关；节点恢复后需重跑这 4 项。
