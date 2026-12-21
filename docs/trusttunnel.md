# TrustTunnel 协议支持

Dubhe 原生实现 **TrustTunnel**（HTTP/2 over TLS 与 HTTP/3 over QUIC 的全栈 CONNECT 代理协议，兼容官方 TrustTunnel 客户端及 Mihomo v1.19+），由 Cargo Feature `trusttunnel` 门控（默认启用，零新增外部依赖）。

## 1. 线协议与能力范围

| 能力维度 | 入站 (`type: "trusttunnel"`) | 出站 (`type: "trusttunnel"`) |
| :--- | :--- | :--- |
| **HTTP/2 over TLS** | 强制 TLS 1.2/1.3，严格协商 ALPN `h2`；支持 RFC 9849 **ECH**、Linux **kTLS** 与 `proxy_protocol` | 支持 TLS / SNI / 自定义 CA / SHA-256 证书钉扎 / TCP `via` 链式出站；内置 `TrustTunnelPool` 多路复用连接池（每池至多 8 连接 × 64 并发流） |
| **HTTP/3 over QUIC** | 同端口开启 `h3: true`（ALPN `h3`，`max_early_data_size = 0`，支持 ECH 与证书热重载） | 开启 `quic: true`（ALPN `h3`，复用连接池，不支持嵌入 TCP `via` 链） |
| **认证机制** | `Proxy-Authorization: Basic <base64(username:password)>`；预哈希 SHA-256 + 常量时间校验；支持零停机热重载增删用户与吊销 | 自动编码 Basic 认证头并标记敏感头（H2 敏感头 / H3 QPACK `0x30` `N=1` 不索引前缀） |
| **控制与数据路由** | - `_check` → `200 OK` 健康探活<br>- `_icmp` → `501 Not Implemented`<br>- `_udp2` → 多路复用 UDP 流<br>- `<host>:<port>` → TCP CONNECT（保留 0-RTT 乐观首帧）<br>- 非 `CONNECT` → `405 Method Not Allowed`；认证失败 → `407 Proxy Authentication Required` | TCP 连接走 `<host>:<port>`；UDP 流量走 `_udp2`（支持域名目标先 DNS 解析，30s 缓存） |
| **`_udp2` 多路复用 UDP** | 16B 统一 IP 编码（IPv4 零前缀，显式优先保留 `::1` 为 IPv6）；读写解耦（独立 `writer` 任务按 64 KiB / 64 包合批回写，读循环严格保持 cancel-safe 无帧错位）；按四元组 `(src, dst)` 维护每流有界 256 条 NAT 映射（默认 120s 空闲自退）并严格受 `limits.udp_queue_bytes` 字节预算保护，同时兼容 Mihomo（`0.0.0.0:0` 多目标）与官方客户端（虚拟 TUN 四元组） | 原生封装 Client→Server `_udp2` 帧并解析 Server→Client 回包 |

## 2. 配置示例（Schema v2）

### 服务端入站（H2 + 同端口 H3）

```json
{
  "type": "trusttunnel",
  "tag": "tt-in",
  "listen": "[::]:443",
  "h3": true,
  "udp_idle_timeout_secs": 120,
  "users": [
    { "name": "alice", "password": "replace-with-strong-password" }
  ],
  "security": {
    "type": "tls",
    "certificate": "/etc/dubhe/certs/fullchain.pem",
    "private_key": "/etc/dubhe/certs/privkey.pem",
    "kernel_tx": true,
    "kernel_rx": true
  }
}
```

校验约束（Fail-Closed）：
- 必须配置 `security.type = "tls"`，不支持明文或 REALITY；
- 不允许叠加额外 `transport`；
- `users` 必须非空，用户名唯一且不得包含 `:`（RFC 7617），密码非空；
- `udp_idle_timeout_secs` 不得为 `0`。

### 出站（TCP + UDP）

```json
{
  "type": "trusttunnel",
  "tag": "tt-out",
  "endpoint": "tt.example.com:443",
  "username": "alice",
  "password": "replace-with-strong-password",
  "quic": true,
  "health_check": true,
  "security": {
    "type": "tls",
    "server_name": "tt.example.com"
  }
}
```

## 3. 客户端导出与官方 Deep Link

- `dubhe export --target mihomo` 直接输出原生 Mihomo `type: trusttunnel` 节点（含 `username`、`password`、`sni`、`udp: true`、`health-check: true`、`quic`、`alpn` 及可选 `ech-opts`）。
- `dubhe-tools` 提供官方 RFC 9000 VarInt TLV 编码函数 `encode_trusttunnel_deeplink`，生成 `tt://?<base64url>` Deep Link（兼容官方 TrustTunnel 客户端导入）。

## 4. 互通验收证据

由 [`tests/trusttunnel_suite.rs`](../tests/trusttunnel_suite.rs) 覆盖：
- 配置校验与密钥脱敏；
- H2 协议语义（`_check` / `_icmp` / `405` / `407` / 0-RTT 乐观首帧保留）；
- Dubhe Client ↔ Dubhe Server（H2 & H3 TCP + 多目标 `_udp2` UDP + 零停机热重载吊销用户）；
- 真实 **Mihomo Meta v1.19.35** 二进制互通（H2 与 H3 TCP 回显、多目标 `_udp2` UDP 回显、流量统计与错误密码 407 拒认证）。
