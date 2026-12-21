# Sudoku 协议支持

Dubhe 原生实现 **Sudoku** 隐写代理协议（4×4 数独表低熵 / ASCII 字节映射 + KIP 密钥交换 + AEAD 记录层 + PackedDownlink + UoT UDP + Multiplex + 全模式 HTTPMask），与 **Mihomo Meta v1.19.35** 字节级互通，由 Cargo Feature `sudoku` 门控（默认启用，零新增外部依赖）。

## 1. 协议栈与核心能力

| 层级 | 实现要点 |
| :--- | :--- |
| **密钥与身份 (`ed25519.rs`)** | 零依赖纯 Rust RFC 8032 Edwards25519；支持任意 PSK/UUID、32B 公钥与 64B 分裂私钥（`SplitPrivateKey`），按 `UserHash` 实现多用户白名单归因、软配额与热重载吊销 |
| **4×4 数独混淆 (`grid_rng.rs` / `table.rs` / `codec.rs`)** | 288 组标准 4×4 数独网格 + Go `math/rand` v1 `rngSource`（607 项 `RNG_COOKED` + Lemire `int31n`）确定性洗牌；支持 `prefer_entropy`、`prefer_ascii`、`up_ascii_down_entropy`、`up_entropy_down_ascii` 及自定义 8 字符 `x/p/v` 布局（如 `xpxvvpvv`）；支持纯 Sudoku 下行与高吞吐 **PackedDownlink**（`enable_pure_downlink: false`，零分支 3B→4B 查表快路径 + 32 KiB 读缓冲 + 65,507B 记录帧对齐） |
| **加密记录层 (`record.rs`)** | 基于 `aws-lc-rs` 的 `chacha20-poly1305`、`aes-128-gcm` 与 `none`；12B `epoch(u32) \|\| seq(u64)` 同时作 Nonce 与 AAD；每 32 MiB 自动轮换 `epoch`；严格单调序号与抗重放校验 |
| **KIP 握手与防重放 (`kip.rs`)** | 临时 X25519 ECDH + HKDF-SHA256 双向会话密钥派生；Per-`UserHash` 重放缓存（±60s 时间窗、60s TTL、4096 上限）；64 KiB 有界多表探测与 ASCII `TableHint` 下行切换；支持 HTTPMask 内存 Early Handshake（`?ed=` / `X-Sudoku-Early`） |
| **HTTPMask 伪装与隧道 (`httpmask/`)** | 完整支持 `disable`、`legacy`、`stream`（分流 `/session`+`/stream`+`/api/v1/upload?seq=` 与单 POST chunked）、`poll`（Base64 行流与空闲心跳）、`auto`、`ws`（HMAC-SHA256 反探测认证 + `X-Sudoku-Early`）；鉴权通过后即释放 `HandshakePermits` 避免长连接 `/stream` 占满单 IP 握手额度；支持可选 TLS 入站直接承接 HTTPS/WSS 隧道，非法探测支持 `fallbacks` 原始字节回放 |
| **会话承载 (`session/`)** | 原生 TCP（`OpenTCP`）、UoT UDP（`StartUoT`，每连接有界 256 会话表、120s 空闲清理、无定时器中断读帧、经 `RoutedUdp` 走完整路由）与 Multiplex（`StartMux`，单流 4 MiB 接收队列、16 帧有界写队列与 65,507B 合批、`RESET` 即时唤醒写入端） |

> [!NOTE]
> **Multiplex 半关闭边界**：上游 Mihomo 客户端关闭子流时发送 `MUX_FRAME_CLOSE (0x03)` 并立即本地移除子流（不发送 `RESET`）。为兼容正常 TCP 半关闭（`SHUT_WR` 后等待响应）同时防止已取消的大流演变为永久占满带宽/CPU 的僵尸连接，Dubhe 在收到对端 `MUX_FRAME_CLOSE` 后提供 **`8 MiB` 有界回写预算**，超出后以 `ConnectionReset` 终止上游中继。常规 HTTP/1.1 Keep-Alive、HTTP/2 与 TLS 流量不受影响；仅在客户端主动半关闭且随后需单向拉取超过 8 MiB 响应体时触发该上限。

## 2. 密钥生成 (`dubhe sudoku-keygen`)

```bash
# 生成新的 Ed25519 主密钥、服务端公钥与一个客户端分裂私钥
dubhe sudoku-keygen

# 基于已有 master_key 为额外用户派生独立分裂私钥（产生不同 user_hash 便于配额归因）
dubhe sudoku-keygen --split-from <64-hex-master-key>
```

> 服务端 `inbounds[].key` 填写 `public_key`（或共享 UUID/PSK）；客户端填写对应 `split_key`（或同一 PSK）。若在服务端同时配置 `users` 白名单，则仅放行匹配 `user_hash` 的客户端并记录逐用户流量。

## 3. 配置示例（Schema v2）

### 服务端入站

```json
{
  "type": "sudoku",
  "tag": "sudoku-in",
  "listen": "[::]:8443",
  "key": "<public_key-or-uuid-psk>",
  "aead_method": "chacha20-poly1305",
  "padding_min": 10,
  "padding_max": 30,
  "table_type": "prefer_entropy",
  "custom_table": "xpxvvpvv",
  "enable_pure_downlink": true,
  "httpmask": {
    "disable": false,
    "mode": "stream",
    "path_root": "cdn1"
  },
  "security": {
    "type": "tls",
    "certificate": "/etc/dubhe/certs/fullchain.pem",
    "private_key": "/etc/dubhe/certs/privkey.pem"
  }
}
```

### 出站

```json
{
  "type": "sudoku",
  "tag": "sudoku-out",
  "endpoint": "sudoku.example.com:8443",
  "key": "<split_key-or-uuid-psk>",
  "aead_method": "chacha20-poly1305",
  "table_type": "prefer_entropy",
  "enable_pure_downlink": true,
  "multiplex": "on",
  "httpmask": {
    "disable": false,
    "mode": "stream",
    "tls": true,
    "host": "sudoku.example.com",
    "path_root": "cdn1"
  }
}
```

## 4. 互通验收证据

由 [`tests/sudoku_suite.rs`](../tests/sudoku_suite.rs) 与模块内单元测试覆盖：
- RFC 8032 Edwards25519 黄金向量、288 网格与 Go `math/rand` 洗牌确定性、`0x7F -> '\n'` 与投毒拦截、AEAD 篡改/重放/Rekey、WS HMAC 反探测认证；
- Dubhe Client ↔ Dubhe Server（TCP / UoT UDP / Multiplex / 热重载用户吊销 / 主动探测失败回放至诱饵站）；
- 真实 **Mihomo Meta v1.19.35** 全矩阵互通：
  1. Ed25519 分裂私钥 + `prefer_entropy` + `chacha20-poly1305` + `legacy`（TCP + 多目标 UoT UDP + 错误密钥拒绝）；
  2. `prefer_ascii` + `aes-128-gcm` + `enable_pure_downlink: false`（PackedDownlink）+ `httpmask.disable: true` + `multiplex: on`；
  3. `custom_table: "xpxvvpvv"` + `httpmask: { mode: "stream", path-root: "cdn1", tls: true }`（HTTPS + `?ed=` early handshake）；
  4. `httpmask: { mode: "poll", path-root: "cdn2" }`；
  5. `httpmask: { mode: "ws", path-root: "cdn3" }`（HMAC 反探测 + `X-Sudoku-Early`）及 Dubhe-to-Dubhe WSS TLS。
