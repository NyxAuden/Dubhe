# 失败关闭证据矩阵（2026-11-14）

本矩阵把现有测试映射到“畸形输入、认证失败、重放、资源上限、取消/停机”五类失败路径。
它只列已有证据和缺口，不等于独立安全审计，也不把单个回环测试扩称为官方客户端矩阵。

## 进程级可用性：`accept()` 遇到可恢复错误不得退出

2026-11-24 实测发现并修复：`accept()` 返回 `EMFILE`（FD 耗尽）时，原实现
直接跳出 accept 循环，监听任务返回错误，主循环把整个 Server 停掉。

复现（`ulimit -n 128`，两个入站）：

| 版本 | 结果 |
|---|---|
| 修复前 | 118 条半开连接后，第二个入站 `ConnectionRefused`，进程 `EXIT=1` |
| 修复后 | 200 条半开连接进程仍存活；释放连接后第二个入站立即恢复响应 |
| Xray 26.10.31 对照 | 200 条后进程存活，第二个入站返回 503 |

含义：修复前**单个 IP 用一百多条半开连接就能让整台服务器上所有协议同时掉线**，
这是可被普通扫描器触发的拒绝服务。

现在的规则（`src/runtime/accept.rs` 的 `recoverable_accept_error`）：

| 错误 | 处理 |
|---|---|
| `EMFILE`(24) / `ENFILE`(23) | 计一次 `rejected`，退避 20ms 后重试 |
| `WouldBlock` / `Interrupted` / `ConnectionAborted` | 退避 20ms 后重试 |
| 其它（`PermissionDenied` / `AddrNotAvailable` 等） | 上报并停止 |

同时修正停机日志：两处 drain 循环原本都用 `"停止监听任务失败"` **覆盖**首个
错误，导致真正的根因（例如 `EMFILE`）从日志里消失；改为 `get_or_insert`，
保留首个错误。

仍未做：**按源 IP 的限速/失败退避**。现在只能靠全局 `max_connections` 与
每入口 `max_handshakes` 限制，单 IP 仍可占满这些名额（但不再能杀死进程）。

## 证据矩阵

| 入口/组件 | 畸形长度/截断 | 认证/重放 | 资源上限 | 取消/停机 | 主要证据 |
|---|---|---|---|---|---|
| SOCKS5 / HTTP / Mixed | 有 | 有 | 有 | 有 | `tests/integration.rs`、`tests/http_proxy.rs`、`tests/resources.rs` |
| VLESS / Vision / XUDP | 有 | 有 | 有 | 有 | `tests/vless.rs`、`tests/vision.rs`、`tests/xudp.rs`、`src/mux/tests.rs` |
| VMess AEAD / UDP | 有 | 有 | 有 | 有 | `tests/vmess.rs`、`tests/xudp.rs` |
| Trojan / TLS / WS / fallback | 有 | 有 | 有 | 有 | `tests/integration.rs`、`tests/httpupgrade.rs`、`tests/websocket_trojan.rs`、`tests/fallback.rs` |
| Shadowsocks AEAD/2022 | 有 | 有 | 有 | 有 | `tests/shadowsocks_udp_wire.rs`、`tests/shadowsocks_resources.rs`、`tests/shadowsocks_listener.rs` |
| REALITY / REALITY fallback | 有 | 有 | 有 | 有 | `tests/reality_inbound.rs`、`tests/reality_lifecycle.rs`、`tests/reality_boundaries.rs`、`tests/reality_fallback.rs` |
| WebSocket/WSS | 有 | 有 | 有 | 部分半关闭限制 | `tests/websocket_early.rs`、`tests/websocket_eof.rs`、`tests/websocket_alpn.rs` |
| gRPC / HTTP2 | 有 | 有 | 有 | 有 | `tests/grpc_inbound.rs`、`tests/grpc_library.rs` |
| XHTTP / HTTPUpgrade | 有 | 有 | 有 | 有 | `tests/xhttp.rs`、`tests/httpupgrade.rs`、`tests/xhttp_outbound_client.rs` |
| mKCP | 有 | 有 | 有 | 有 | `tests/kcp.rs`、`tests/kcp_outbound_client.rs` |
| Snell v4/v5/v6 | 有 | 有 | 有 | 有 | `tests/snell.rs`、`tests/snell_obfs.rs`、`tests/snell_reuse.rs` |
| Hysteria2 | 有 | 有 | 有 | 有 | `tests/hysteria2.rs` |
| TUIC v5 UDP/TCP | 有 | 有 | 有 | 有 | `tests/tuic.rs`、`tests/tuic_outbound_modern.rs` |
| ShadowTLS v3 | 有 | 有 | 有 | 有 | `tests/shadowtls.rs`、`tests/shadowtls_outbound.rs` |
| AnyTLS / UoT | 有 | 有 | 有 | 有 | `tests/anytls.rs`、`tests/anytls_pool.rs`、`tests/uot.rs` |
| Naive H1/H2/H3 | 有 | 有限 | 有 | 有 | `tests/naive.rs`、`tests/naive_h3.rs`、`tests/naive_outbound.rs` |
| WireGuard server | 有 | 有 | 有 | 有 | `tests/wireguard_server.rs` |
| NW3 Portal/Egress | 有 | 有 | 有 | 有限 | `tests/nw3.rs`、`tests/reverse_bridge.rs` |
| DNS / 路由 / 嗅探 | 有 | 不适用 | 有 | 有 | `tests/dns.rs`、`tests/sniffing.rs` |
| 管理 API | 有（400/401/405/404） | 有 | 有 | 有 | `tests/admin_api.rs` |
| TLS 证书/私钥加载 | 有 | 有（不匹配拒绝） | 不适用 | 有（重载） | `src/tls.rs` 单元测试、`tests/cert_reload.rs` |

“有”表示存在覆盖对应类别的回环测试；不代表已做独立审计、全平台或官方客户端矩阵。

## 明确缺口

1. **私钥/证书/配置文件权限**：`api.token_file` 与 TLS 私钥均已 fail-closed
   （0600，组/其他用户可读时拒绝启动）。**配置文件本身不在此列**：程序无法
   判断任意配置文件是否敏感（可能只含非机密字段），强制 0600 会破坏正常部署；
   该权限由部署层负责，属设计边界而非缺陷。若配置内含 `api.token` 明文或
   内联私钥，应改用 `token_file`/文件路径并确保 0600。
2. **完整握手 fuzz**：当前 fuzz 覆盖配置、Vision、SOCKS5/HTTP 数据报、XUDP、VLESS/
   Trojan/Snell/TUIC 解析、XHTTP/gRPC/VMess header；未覆盖 Shadowsocks AEAD/2022 EIH、
   REALITY、XHTTP 会话、gRPC stream、mKCP、TUIC 状态机、WireGuard、ShadowTLS 的完整
   握手/状态机。
3. **长时间/并发故障注入**：没有 72 小时 soak、网络黑洞、证书过期、磁盘满、管理 API
   不可用等生产故障演练。
4. **平台**：Linux x86_64 原生功能回归已完成（分批，test profile，静态 musl）；
   Windows、macOS x86_64 仍未完成。详见下方平台状态。
5. **独立审计**：没有第三方审计、渗透测试或正式的威胁模型评审结论。

## 平台状态

**Linux x86_64 原生功能回归已完成（分批，test profile，静态 musl）。**
测试产物在 macOS 交叉编译，在 Debian 11 x86_64、内核 `5.10.0-35-cloud-amd64`
的 1 vCPU VPS 上以非 root 身份原生执行。本轮主包 lib 与全部 82 个顶层集成
测试目标都有结果；按套件最终复验去重，**1709 通过、0 失败、91 忽略**。

- 分批执行：同套件以最后一次完整复验结果计入，首轮失败与复验映射保留在
  证据目录。因此「0 失败」指最终逐套件结果，**不是**「一次全量运行零失败」。
- 91 项忽略中有 81 项来自三个需官方对端的套件（`reference_clients` 79、
  `reality_official_outbound` 1、`reverse_official_bridge` 1）；其余 10 项是
  REALITY 系列的 Python cryptography/MLDSA 门禁、`resources` 与 lib 各 1 项。
  这些测试检测到依赖缺失后跳过，**不等于通过，也不算失败**。
- 本轮证据支持**默认功能回归**；官方对端互通与指定 release 工件冒烟另列下方两节。
- Windows、macOS x86_64 状态不变。

### release 工件冒烟（x86_64，单独一节）

> **验收绑定到具体 ELF，不是绑定到资产名。** Debian 11 x86_64 非 root 回环冒烟 7/7，
> 通过对象为静态 musl ELF，SHA-256
> `4641055bb4f9e2c6ddd8ef95cbb2b0fee0968935bac5d3d119492d29558a7e80`。
> 该记录**不覆盖**其他构建目标产生的包。后续发布资产按**包内二进制 SHA** 单独列示
> 验收结果；包内 SHA 不同即需对该 ELF 另行冒烟，不能沿用本条。

对 release profile 构建的静态 musl 工件做非 root 原生冒烟：

| 项 | 值 |
|---|---|
| 构建 | `cargo build --locked --release --target x86_64-unknown-linux-musl` |
| 大小 | 39,367,272 字节，ELF64 x86_64，静态 |
| SHA-256 | `4641055bb4f9e2c6ddd8ef95cbb2b0fee0968935bac5d3d119492d29558a7e80` |
| 执行身份 | `setpriv --reuid=65534`，`id -u` = 65534 |
| 结果 | **7 项全过，退出码 0** |

静态性以 ELF 属性确认，不只看 `file` 输出：`readelf -lW` 无 `PT_INTERP`、
`readelf -dW` 无 `DT_NEEDED`。该判据已用动态链接的 `/bin/ls` 做对照
（`INTERP` 1、`NEEDED` 2），确认具备区分能力，不是恒真判断。

**`static-pie` 会被 `file` 误报为 `dynamically linked`。** CI 的
`x86_64-unknown-linux-musl` 工件类型是 `ET_DYN`（PIE，支持 ASLR），
带 `.dynamic` 段但**不含任何 `DT_NEEDED` 条目**，所以仍是自包含的。
`file` 按 `ET_DYN` + 有 `.dynamic` 判为动态，属启发式误判。判据以
`INTERP`/`NEEDED` 均为 0 或 `ldd` 报 `statically linked` 为准，
`env -i ./dubhe version` 可再确认不依赖环境。

覆盖：`version`、`config check`、启动监听、允许路径转发、出口拒绝生效（SOCKS
应答非 0）、拒绝目标未收到连接、SIGTERM 停机 `exit=0`。

两项断言的强度说明：

- **允许路径**要求目标先实际读到 `ping` 再回 `pong`，否则返回 `bad:<hex>`。
  故该断言同时证明「请求到达目标」与「响应返回客户端」两个方向。
- **拒绝目标**由监听器把结果写入文件，按 `no-connection` / `connection-received`
  / 空（未完成观察）三态判定；只有「观察窗口内 `accept` 超时」算通过。
  空文件与 `listen-failed`、`listener-error` 均判失败。另**单独做过一次放行对照**，
  确认监听器在规则放行时能报出 `connection-received`，以排除恒真断言。

> 早前版本的拒绝目标断言在收到连接与超时两种情况下退出码均为 0，属假通过；
> 已修正。放行对照为一次性验证，不随每次冒烟运行，也未纳入版本库。
>
> 长期作为 CI 门禁仍需加固：监听器目前靠 `sleep 1` 同步、8 秒观察窗独立计时，
> 请求发得过早或过晚都可能得到「SOCKS 非零应答 + 目标超时」。最小加固是让
> 监听器报告 `ready` 后再发请求，并确认拒绝应答在观察窗口结束前收到。

端口释放为单独探测：本次正常停机后**探测到端口可重新绑定**。该脚本为可选诊断，
其耗时数字**不作为验收值**；逐次原始输出见证据目录 `port-release-samples.log`。
早前版本「先发 SIGTERM 再取时、且未确认服务端已监听」，其 34 ms 属无效结果，
已作废。已改为：同一进程在发信号前取单调时间、写配置失败即退出、
并先确认被测进程已监听。本项不升级为发布门槛。

### 发布工作流的构建目标（已 CI 验证）

发布工作流此前用 `cargo build --locked --release`（无 `--target`），在
`ubuntu-24.04` 上产出的是 **glibc 动态链接**二进制，与上节冒烟的静态 musl ELF
**不是同一个工件**；资产名 `linux-x86_64` 会把 7/7 证据错误地转移过去。

已改为按 target 构建，并让打包路径随之变化：

| 资产 | target | 链接方式 |
|---|---|---|
| `linux-x86_64-musl` | `x86_64-unknown-linux-musl` | 自包含（`static-pie`） |
| `linux-aarch64-gnu` | 宿主默认 | GNU 动态；运行基线与验证状态单列 |
| `darwin-arm64` | 宿主默认 | 平台惯用 |

同时新增两项门禁：打包前用 `readelf` 确认 x86_64 工件无 `PT_INTERP` / `DT_NEEDED`；
包内写入 `dubhe.sha256`，使验收结果可绑定到具体 ELF。

**演练结果（`workflow_dispatch`，run `46253285668`，head `21c279d`）：**

| job | 结果 |
|---|---|
| `build (linux-x86_64-musl)` | success |
| `build (linux-aarch64-gnu)` | success |
| `build (darwin-arm64)` | success |
| `publish` | **skipped**（演练不发布） |

**`musl-tools` 能编过 `aws-lc-rs`、`ring`、`blake3` 等原生依赖**，此前的
不确定性已消除。产物核对：

- 压缩包哈希与包内 `dubhe.sha256` 双层校验通过；包内 `._` 幽灵文件 0 个。
- 包内 ELF SHA-256 `1e0b0d722ec026478c396bfaa96b24c2d6aa9c8712ce2223b0548402cd034368`，
  40,144,744 字节，比本机 Zig 交叉编译的 `a716c89b…`（39,369,336 字节）大 775 KB。
- `ldd` 报 `statically linked`；`PT_INTERP` 与 `DT_NEEDED` 均为 0；
  `env -i ./dubhe version` 成功。
- 包内还带 `docs/fail-closed-matrix.md`、`docs/trial-boundary.md`、
  `examples/trojan.json`，比本机手工打包完整。

> **两个 ELF 不同，验收不能互相顶替。** CI 产物是 `static-pie`（`ET_DYN`，
> 支持 ASLR），本机产物是普通 `static`。上节 7/7 归属 `a716c89b…`；
> CI 产物需按自身 SHA 另行记录。
>
> `workflow_dispatch` 与 `v*` tag 是两次独立构建，演练包通过不代表 tag 包相同，
> 正式包仍需比对包内 ELF 的 SHA，不同则补验。

### 官方对端互通（x86_64，单独一节）

在同一台 VPS 上用 `--ignored` 显式运行 79 项官方客户端互通测试。三个客户端均为
linux-amd64，上游校验和已核对（mihomo v1.19.33、sing-box v1.14.4、Xray v26.10.31）。
运行身份为 root——该套件需 fork 外部客户端进程，nobody 环境下不可用。

| 客户端 | 实际互通通过 | 预期不支持 | 测试失败 | 合计 |
|---|---:|---:|---:|---:|
| Xray v26.10.31 | 20 | 7 | 0 | 27 |
| sing-box v1.14.4 | 23 | 3 | 0 | 26 |
| mihomo v1.19.33 | 8 | 3 | 15 | 26 |
| **合计** | **51** | **13** | **15** | **79** |

「预期不支持」指测试名含 `is_explicitly_skipped`、或 `result.json` 的
`status` 为 `unsupported` 的用例——它们验证「正确识别参考实现缺该能力」，
不等于互通通过。按唯一测试名去重后共 79 项。

sing-box 的 Naive 已改列为**预期不支持**（2026-11-30）。根因是客户端缺件：
sing-box 1.14.4 官方二进制的 naive 出站通过 cgo 调用 Cronet C API，运行时
`dlopen libcronet.so`（`strings` 可见 `Cronet_Engine_Destroy`、`libcronet.so`
等字样，`ldd` 未链接该库），而官方 release 不带它。启动即
`FATAL create service: initialize outbound[0]: cronet: library not found`，
连接从未建立；Debian 11 上 3/3 稳定复现。这与 Xray 缺少部分协议出站同一
处理方式（`unsupported_reason` + `_is_explicitly_skipped`）。

#### ConnectionReset 类的定向抓包（2026-11-30）

对 `mihomo_vless_ws_authentication` 做了带 tcpdump 的重复运行（8 次：4 通过、
4 失败，失败率 50%），并改进测试诊断使错误分类可辨。结论：

- **失败形态**：`exchange 读取错误 len=27 已读=[] kind=ConnectionReset`——
  写入成功（隧道已建立、认证通过），但回显**一个字节都没收到**就被 RST。
- **RST 是内核生成的，不是应用主动发**：抓到 8 个 RST，全部为
  `cksum correct`（非本地抓包伪校验和）、`seq 0`、`win 0`、`ack` 为较大值——
  这是内核对「连接已关闭后仍收到数据」的标准应答。
- **时序**：同一连接先双向 `[F.]`（正常 FIN 关闭），约 4 秒后出现 `[R.]`。
  同一端点先 FIN 后 RST，说明**不是服务端主动拒绝服务**。
- **RST 数与失败严格对应**：4 次失败 ↔ 8 个 RST（每次 2 个）。

**未能确定责任方（抓包层面）。** 判断「FIN 之后那 4 秒里谁还在发数据」需要
端口到进程的归属记录，本轮抓包未采集到（`ss -tnp` 快照缺失）。

已确认可排除的假设：服务端主动 RST、认证失败、隧道未建立、传输中途断开。

#### 用服务端统计区分两类失败（2026-11-30，同一用例 20 次）

后续给测试加了每阶段的服务端统计快照（`up/down/conns` 的相邻差值），
并对 `mihomo_vless_ws_authentication` 跑了 20 次。**失败分成两类，成因不同：**

| 类型 | 判据 | 观测 | 责任归属 |
|---|---|---|---|
| **FAIL-in-tcp** | 无 `end: tcp echo`；`[stats] socks conns 0->0` | Dubhe **没有任何新连接**，`up+0 down+0` | **不在 Dubhe**：连接止于测试进程与 mihomo 之间 |
| FAIL-after-tcp | 有 `end: tcp echo`；`conns 0->1` | TCP 回显成功，失败在 UDP 或后续 | 尚未定位 |

20 次分型结果：PASS 17、FAIL-in-tcp 2、FAIL-after-tcp 1（失败率 15%，
低于此前抓包轮次的 50%，说明与时序相关而非确定性缺陷）。

**关键证据**：`FAIL-in-tcp` 那两次的 `[stats] socks` 都是
`up+0 down+0 conns 0->0`——`conns` 在 SOCKS 阶段没有增长，说明
**Dubhe 从头到尾没有接受过这条连接**。既然 Dubhe 未参与，该类型的
`ConnectionReset` 不能归因于 Dubhe 的转发或关闭行为。

同轮开启 `DUBHE_TEST_LOG=debug`（新增的测试侧 tracing 开关）后，
失败与通过的运行都没有产生 `connection_closed` 记录——与「Dubhe 未参与」
一致，可作为交叉印证。

**仍需注意**：这只覆盖 `mihomo_vless_ws_authentication` 一个用例。其余
4 项 `ConnectionReset`（ShadowTLS、Trojan、TUIC、VMess）已按同一方法复测，
见下节。

#### 4 项「阶段未判明」已定性（2026-12-01）

此前 4 项只报 `tests/common/mod.rs:353` 的 `ConnectionReset` panic，无任何阶段
标记，故一直「阶段未判明」。原因是测试 helper 会吞掉观测点：

- `common::read_exact` 内部是 `timeout(…).await.unwrap().unwrap()`；
- `common::socks` 在连接、greeting、CONNECT 应答三处全是 `unwrap`。

只要参考客户端在这些阶段 reset，panic 就会跳过其后的全部观测（服务端统计、
阶段标记），把「哪一步失败」变成「什么都不知道」。

**先修测试再测**（不是先跑用例）：

- 新增 `common::try_socks`，与 `socks()` 并列，任一阶段失败返回 `io::Result`；
- `positive_traffic` 的 SOCKS 连接与 `positive_udp_targets` 的 ASSOCIATE
  改用 `try_socks`，失败时带上内核统计。

修完后复测（VPS，每项 15 次）：

| 用例 | 结果 | 失败形态 |
|---|---|---|
| Trojan | **15/15** | — |
| TUIC | **15/15** | — |
| VMess | **15/15** | — |
| ShadowTLS | 13/15 → **15/15** | 见下 |

**Trojan/TUIC/VMess 一次未复现**，此前那轮属于偶发，不能据此判为产品缺陷。

**ShadowTLS 的 2 次失败已经定位到具体场景**：`wrong-password`，`last-stage`
为 `cleanup … scenario=wrong-password`，内核**零 `connection_closed`**，
错误为「未观察到到伪装握手目标的回落连接」。即客户端在错密码时没有向上游
建立连接，回落自然无从发生——与负向场景同一竞态。该用例原无重试，
现按同一 `server_unobserved` 判据加有界重试后 **15/15**。

**边界**：TUIC 是 QUIC 承载，仍在 SOCKS TCP 入口阶段失败，说明该竞态发生在
SOCKS 入口而非某条具体承载；但这 3 项的「零复现」只是 15 次样本，
不等于缺陷不存在。

#### 负向 `rejected` 未观察到的真因（2026-11-30，服务端日志对时间线）

7 项负向失败（`wrong-uuid` 3、`wrong-password` 2、`untrusted-certificate` 1、
`wrong-identity-psk` 1）此前被读成「服务端漏记 `rejected`」。逐层验证后**否定了
这个读法**：

| 层 | 验证方式 | 结果 |
|---|---|---|
| 计数逻辑 | 独立进程 + 原始 VLESS/Trojan 错误凭据 | `rejected` 0→1 |
| 经 mihomo 转发 | 独立 Dubhe + mihomo 错误密码 | `rejected` 0→1，`reason=PermissionDenied` |
| 测试框架（本地） | `cargo test` 负向用例 | `delta=1`，通过 |
| 测试框架（VPS） | 同一二进制重复运行 | 5/10 失败 |

**关键在失败运行的服务端日志。** 给 `tcp_denied` 的三条成功路径各加标记后，
对同一用例在 VPS 跑 10 次（PASS 5 / FAIL 5），全部走 `path=OPTIMISTIC`
（mihomo 先回 SOCKS 成功、随后关闭）。把该标记与 Dubhe 的
`connection_closed` 按时间对齐：

- **通过的那次**：`[neg] begin` 之后 4 秒，Dubhe 记录
  `connection_closed reason=PermissionDenied`，`rejected` 0→1。
- **失败的那次**：`[neg] begin` 之后 24 秒内，Dubhe **零日志**——既无
  `connection_closed`，也无 `conns` 增长。`wait_rejected` 超时。

即：失败时 mihomo **已经回了 SOCKS 成功，却没有向 Dubhe 建立上游连接**。
Dubhe 侧不存在可计数的对象，`rejected` 不增长是正确行为，不是漏统计。

**这是 mihomo 侧「先应答成功、再异步建连」的竞态**，属于客户端行为；
Dubhe 侧无法观测，也无法在自己的代码里修复。测试的 `tcp_denied` 之所以
判为成功，是因为它把「SOCKS 给了结论」当作负向通过——该判据本身成立，
`wait_rejected` 是叠加在它之上的第二条断言，在 mihomo 这个时序下不成立。

**边界**：以上只对 `mihomo_vless_ws_authentication` 做了逐步对齐。
其余 6 项负向用例（anytls、hysteria2、SS2022-EIH、gRPC、httpupgrade、xhttp、
xudp）未做同样粒度的服务端日志对照，不能一概而论。其中 `untrusted-certificate`
本来就预期「客户端在握手阶段就放弃」，`rejected` 不增长是符合设计的
（参见 `tcp_untrusted_certificate_denies` 的注释与
`quic_untrusted_certificate_denies` 的 `zero business bytes` 断言）。

**这不等于 Naive 服务端实现已验证。** sing-box 是唯一支持 Naive 出站的官方
客户端，它跑不起来意味着 **Dubhe 的 Naive 入站在官方客户端侧仍未验证**。
若将来改用带 `libcronet.so` 的构建，应恢复该用例的验证。

**15 项失败不能统一归因。** mihomo 的 15 项失败中，主日志明确标出 **3 项 `valid`**
（两项 Shadowsocks 连接重置：SS2022 AES-128-GCM EIH、SS ChaCha20-Poly1305 单用户；
一项 VLESS 裸 TCP 未观察到转发计量）、**7 项负向**（`wrong-uuid` 3、`wrong-password` 2、
`untrusted-certificate` 1、`wrong-identity-psk` 1）；余 **5 项**（ShadowTLS、Trojan、
TUIC、VLESS-WS、VMess）只落在公共 `read_exact` 助手并 `ConnectionReset` panic，
阶段未判明。**明确的正向失败为 3 项**（均在 mihomo）。sing-box 的 Naive 已按
客户端缺件改列为预期不支持，不再计入失败。故**不可**把失败整体描述为「负向时序问题」。

#### 两项 Shadowsocks 正向失败：客户端出站未就绪（2026-11-30）

SS2022 AES-128-GCM EIH 与 ChaCha20-Poly1305 单用户的 `valid` 失败此前只报
裸 `Connection reset by peer`，无阶段信息。分三步查清：

**1. 失败率是真随机。** VPS 各跑 20 次：EIH 7/20 失败（35%）、ChaCha20
5/20 失败（25%）；另有 20 次样本给出 9/20 与 9/20。失败场景分布在
`valid`、`second-user`、`unknown-user-psk`、`wrong-identity-psk`——**不是某个
场景的确定缺陷，而是启动时序**。

**2. 补诊断后确认落点。** SS 用例的 `Running::start` 此前**没有调用
`init_test_logging()`**（与 `reference_clients::Running` 不一致），因此内核侧
完全静默——这正是「只有裸 `Connection reset`」的原因。补上 `DUBHE_TEST_LOG`
开关并给 `positive_traffic`/`negative_traffic` 加阶段标记后：

- 失败落在 `tcp: connect sent` 之后、回显之前；
- **该场景内核对整段请求零 `connection_closed`**，只有一条 `inbound_ready`
  与一条 `stopped`；重试 3 次全部发生在同一实例生命周期内，内核始终没收到连接；
- 参考客户端日志只有 `Initial configuration complete`，**没有任何连接记录**。

即 SOCKS 探针已经成功（`[5,0]` 应答），但 SS 出站尚未初始化完成，期间发来的
请求被客户端自己 reset，**服务端从头到尾没有参与**。

**3. A/B 对照确认因果。** 在就绪探针通过后加固定等待：

| 版本 | EIH（20 次） | ChaCha20（20 次） | 重试触发 |
|---|---|---|---|
| 无等待窗口 | 13/20 | 14/20 | 13 次，其中 7 次耗尽 |
| **+150 ms** | **20/20** | **20/20** | **0 次** |

累计（多轮合计）**130/130 通过，重试零触发**。反向验证：去掉该等待重建的
二进制与未加时的 `f469a442` **SHA 完全相同**，确认对照有效。

**修法（治本，取代此前的固定等待）**：不再按估出来的时长等待，改为**用真实
出站链路确认就绪**。新增 `Echo::accepts()` 记录目标被接受的连接数；
`ClientProcess::wait_outbound` 反复发起一次到探针目标的 SOCKS CONNECT，
只有**目标真的被连上**才继续，否则在 deadline 内每 20 ms 重试一次，用尽则
报出带客户端日志路径的明确错误。固定 150 ms 只是碰运气，机器一变就不够；
真实探测会随机器快慢自适应。

负向场景不能等「目标被连上」（凭据本就错误），因此仍由
`negative_traffic` 的「服务端全程未参与时重试」兜底。

**2026-12-01 复核结果（VPS，各 20 次）**：

| 场景 | EIH | ChaCha20 | 正向重试 | 负向重试 | 耗尽 |
|---|---|---|---|---|---|
| 真实出站探测 | **20/20** | **20/20** | **0** | 7 | **0** |

**正向重试归零**，说明这两项失败已彻底解决；仅负向场景仍有重试，那是
错凭据下客户端自身的行为，由重试兜底覆盖，且不再耗尽。

同时保留两处必要修正：就绪探针自身的 IO 错误当作「未就绪」重试（原先直接
`?` 会误报成业务失败），单次探针用 500 ms 短超时以免占满整个 deadline。

已用外部进程独立探测验证产品侧行为正确（仅覆盖所抽查的 VLESS 裸 TCP 与
HTTPUpgrade 错误凭据场景，不能替代正向失败、Naive 或其他协议的复验）：

- 错误凭据确实被拒绝并计入 `rejected`（裸 VLESS 与 httpupgrade 两种承载、
  3 秒与 10 秒两种握手超时、目标端口有监听与无监听，四组组合全部 `0 → 1`）；
- 客户端在 0.02 秒内收到 SOCKS 应答并观察到 EOF 关闭，无悬挂；
- 同一测试在 macOS 上连续通过（13.6–22.0 秒，valid/wrong-uuid/untrusted-certificate
  三阶段全部通过）。

负向场景的失败集中在测试的**进程内 `Running` 环境**且仅于 1 vCPU 上复现，
确切机制未定位；正向（`valid`）阶段的失败尚无任何归因。

本节结论：**x86_64 官方互通以 Xray 与 sing-box 为主证据（43 项实际通过、
sing-box 1 项失败待查）；mihomo 8 项通过、15 项失败，失败阶段混合，不可整体归因。**
不得宣称「mihomo 全部互通通过」；**15 项失败尚不能统一归因为产品缺陷或测试
设施问题**——既不将其算作已确认的产品缺陷，也不将其豁免为测试环境所致。

**互通矩阵状态（对外表述）：** x86_64 官方互通矩阵原轮共 79 项：51 项实际互通通过，
13 项预期不支持，15 项测试失败。失败项保留原始结果；后续已对 mihomo VLESS 裸 TCP
做定向复现，**根因未定位，本轮调查归档（暂停，非结案）**。若将相关组合设为 CI 门禁
或对外声明兼容，须在目标类环境按用例复验，并保留客户端退出原因及服务端观测。

**CI 门槛条件：** 15 项失败保留原始状态、根因未定位，部分负向场景已有外部探测
旁证。设为门禁或对外宣称兼容前，须按测试名区分 `valid`、负向与未判明阶段复验。

#### 后续定向复现（补充，不改变上表）

原轮 mihomo 的 3 项 `valid` 失败包括两项 Shadowsocks 连接重置，以及一项 VLESS 裸 TCP
未满足转发计量断言。后续仅对 VLESS 裸 TCP 重跑 18 次：据归档，3 次在 `valid` 读回显时
连接重置，另 3 次在 `valid` 通过后于负向场景超时。这 6 次失败均未报告正向统计断言失败，
不改变原轮 **3 项正向、7 项负向、5 项阶段未判明**的分类。

补充说明（不改上表）：该用例的 `valid` 读回显失败发生在 SOCKS 已返回成功、测试端已向
本地 SOCKS 流写入载荷之后，`read_exact` 收到 `ConnectionReset`；未确认目标收到载荷，
也未确认哪一端先关闭。负向场景的 3 次失败此前 `valid` 均为 `business=ok`，但仅凭
`deadline has elapsed` 无法区分是 `wait_rejected` 还是同为 20 秒的负向 SOCKS 等待，
需引用完整错误上下文才能判定。

同路径有成功对照：`tcp echo` 4–11 ms、`cleanup` 2–5 ms。`stats wait` 实测约 21 ms，
与一次 20 ms 轮询等待吻合；因成功路径未记录首读值，不能据此还原 `27/0 → 27/27`。

独立进程不复发：release 二进制 + `/stats`，20 次串行请求全部成功、`conn-reset=0`；
批末累计 `uplink=540 downlink=540`。该数为批末累计值，非逐连接快照，也不替代
进程内失败用例的复验；它支持「该 release、该配置、该批请求完成了预期转发与累计计量」，
不构成「产品整体稳定」的证明。

已撤回 5→20 秒的全局超时放宽：整次失败运行约 35 秒，分批样本未显示统一放宽超时
有收益。相同错误签名不足以补判另外 5 项未判明用例的阶段或根因。

**调查状态：暂停归档，根因未定位。** 失败项保留原始结果，既未修复也未获豁免。
若将相关组合设为 CI 门禁、对外声明兼容，或独立进程也出现同类重置，则重开调查；
届时先核对同一连接是否触发 `handshake_timeout_ms=3000`，拿到超时证据再做单变量对照。
保留的测试改动仅为：有界（2 秒）统计轮询、错误消息带首末快照、清理失败不覆盖
首个业务错误。均属测试采样与错误上下文，未改变产品行为。


## 后续测试顺序

1. TLS 私钥/配置文件权限 fail-closed，并补负向测试。
2. 为上述缺口增加内部握手 harness/fuzz；每个入口至少覆盖截断、错误凭据、重放、并发上限。
3. 在 Linux ARM64 做 1–4 小时 soak；x86_64 默认功能回归已完成，指定 release
   工件的非 root 原生冒烟已完成（7/7，见上）；仍缺 WAN、容量与长稳。
4. 把本矩阵与 `docs/fuzzing.md`、官方互通记录一起提交审计。

## 可对外使用的平台状态

> **Linux x86_64 原生默认功能回归已完成。** Debian 11 上分批执行静态 musl 的
> test-profile 工件，覆盖主包 lib 和 82 个集成测试目标；按套件最终复验去重，
> 1709 通过、0 失败、91 忽略。指定静态 musl release 工件（SHA-256
> `4641055b…`）另在目标平台完成非 root 回环冒烟，7/7 通过，含允许路径双向载荷、
> 拒绝应答及目标监听窗口内未收到连接、SIGTERM 正常退出。官方客户端矩阵已执行：
> 51 项实际互通通过、13 项预期不支持、15 项失败待查。

不得延伸至 glibc 工件、WAN、生产容量或长稳；**15 项失败尚不能统一归因为产品缺陷
或测试设施问题**——既不将其算作已确认的产品缺陷，也不将其豁免为测试环境所致。
