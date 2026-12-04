# 从 Xray / sing-box 迁移

本项目不兼容上游配置 schema，但提供一次性转换命令，其余字段按本文手工补。

```sh
dubhe convert --from xray --input xray.json --output dubhe.json --report report.txt
dubhe check -c dubhe.json
```

转换器只覆盖「入口/出站基本字段 + 静态路由」；报告里会列出被跳过或无法转换的项。
**转换结果不会被直接信任**：它只是起点，必须手工核对后再上线。

## 先理解三个差异

1. **出站 TLS 必须显式信任锚**。本项目不隐式信任系统根证书，出站的 `tls` 需要
   `ca_file`。转换器要求 `--ca-file`，否则报错。
2. **未知字段直接拒绝**。上游配置里常见的 `sniffing`、`allocate`、`mux` 等字段
   本项目的对应位置不同，写错不会被静默忽略。
3. **规则集按引用保留，但要配数据文件**。`geosite:` / `geoip:` 会原样写进
   `domains` / `ip_cidrs`，运行前必须在 `geo` 段指向 `geosite.dat` / `geoip.dat`；
   `ext:`（第三方 dat）没有等价字段，转换直接失败。

## Xray 字段对照

### 入站

| Xray | 本项目 | 说明 |
|---|---|---|
| `protocol: "vless"` + `security: "none"` | `type: "vless"` | 无证书为明文 VLESS |
| `protocol: "vless"` + `security: "tls"` | `type: "vless"` + `security: {"type": "tls", ...}` | |
| `protocol: "vless"` + `security: "reality"` | `type: "vless"` + `security: {"type": "reality", ...}` | |
| `network: "ws"` | `transport: {"type": "ws", ...}` | 与出站、上游一致的正交结构 |
| `network: "grpc"` | `transport: {"type": "grpc", "path": ...}` | `path` 必填完整 RPC 路径 |
| `network: "xhttp"` | `transport: {"type": "xhttp", ...}` | 四种模式；入站 `extra.downloadSettings` 拒绝，出站 `downloadSettings` 自动映射为 `transport.download_settings` |
| 入站 `extra.downloadSettings` | **拒绝转换** | 属于客户端分离下行语义，仅出站侧支持 |
| `network: "httpupgrade"` | `transport: {"type": "httpupgrade", ...}` | |
| `network: "kcp"` | `transport: {"type": "kcp", ...}` | mKCP 自带认证层，不需 `allow_insecure_transport` |
| `listen` + `port` | `listen: "HOST:PORT"` | 本项目是一个 SocketAddr 字符串 |
| `settings.clients[].id` | `users[].uuid` | 标准 36 字符 UUID |
| `settings.clients[].email` | `users[].name` | 同时是统计归因的键 |
| — | — | Schema v2 下入站与出站完全对称：均为 `type`（纯协议）+ `transport`（承载）+ `security`（`tls`/`reality`）三层正交结构 |
| `settings.clients[].flow` | `users[].flow` | 仅支持 `xtls-rprx-vision` |
| `settings.decryption` | `decryption` | `none` 省略；VLESS Encryption 原样保留 |
| `streamSettings.tlsSettings.certificates[]` | `certificate` / `private_key` | 只取第一组 |
| `realitySettings.dest` | `reality.target.host` + `.port` | |
| `realitySettings.privateKey` | `reality.private_key` | |
| `realitySettings.shortIds` | `reality.short_ids` | |
| `realitySettings.serverNames` | `reality.server_names` | 必须包含客户端 SNI |

### 出站

| Xray | 本项目 |
|---|---|
| `protocol: "freedom"` | `type: "direct"` |
| `protocol: "blackhole"` | `type: "reject"` |
| `protocol: "vless"` + `vnext[]` | `type: "vless"` + `endpoint`/`uuid`/`flow` |
| `protocol: "vmess"` + `vnext[]` | `type: "vmess"` + `endpoint`/`uuid`/`cipher`/`packet_encoding` |
| `protocol: "trojan"` + `servers[]` | `type: "trojan"` + `endpoint`/`password` |
| `protocol: "shadowsocks"` | `type: "shadowsocks"` + `method`/`password` |
| `protocol: "socks"` | `type: "socks5"` + `endpoint`/`username`/`password` |
| `protocol: "http"` | `type: "http"` + `endpoint`/`username`/`password` |
| `streamSettings.network: "ws"` | `transport: {"type":"ws","path":...,"host":...}` |
| `streamSettings.network: "grpc"` | `transport: {"type":"grpc","path":"/Service"}`（`multiMode` → `multi: true`） |
| `streamSettings.network: "xhttp"` | `transport: {"type":"xhttp",...}` |
| `streamSettings.network: "httpupgrade"` | `transport: {"type":"httpupgrade",...}` |
| `streamSettings.network: "kcp"` | `transport: {"type":"kcp"}` |
| `streamSettings.security: "tls"` | `security: {"type": "tls", "ca_file": "...", "server_name": "..."}` |
| `streamSettings.security: "reality"` | `security: {"type": "reality", "public_key":...,"short_id":...,"server_name":...}` |
| `proxySettings.tag` 链式 | `via: "<上一跳 tag>"` |

### 路由与 DNS

| Xray | 本项目 |
|---|---|
| `routing.domainStrategy: "IPIfNonMatch"` | `route.domain_strategy: "ip-if-non-match"` |
| `routing.rules[].domain: ["example.com"]` | `route.rules[].domain_keyword` |
| `domain:example.com` | `domain_suffix` |
| `full:example.com` | `domains`（精确） |
| `keyword:ads` | `domain_keyword` |
| `regexp:^ads\.` | `domain_regex` |
| `dotless:` | `domain_regex: "^[^.]*$"`（同一条正则） |
| `geosite:google` | `domains: ["geosite:google"]`，需配 `geo.geosite` |
| `geoip:cn` | `ip_cidrs: ["geoip:cn"]`，需配 `geo.geoip` |
| `geoip:private` | `ip_is_private: true`（近似映射，需复核） |
| `ext:xxx.dat:tag` | **拒绝转换**（无等价字段） |
| `routing.rules[].ip` | `ip_cidrs` |
| `routing.rules[].port: "80,443-445"` | `ports: [{"start":80,"end":80},{"start":443,"end":445}]` |
| `routing.rules[].inboundTag` | `inbounds` |
| `routing.rules[].network: "tcp,udp"` | `networks: ["tcp","udp"]` |
| `routing.balancers` | **不支持**；改用 `selector` / `urltest` 出站组 |
| `dns.servers`（字符串或对象数组） | `dns.servers`（字符串数组，见 [usage](usage.md)） |
| `dns.hosts` | `dns.hosts` |

### 转换器会直接拒绝的项

这些项继续输出会改变流量路径或安全条件，因此 `convert` 失败而不是静默跳过：

- `routing.rules[].ip` 里的 `!cidr`、`ext:`；任一条件被丢弃都会让规则范围变化。
- `routing.balancers`、`balancerTag`。
- TCP header 伪装（`tcpSettings.header.type != "none"`）、`sockopt.dialerProxy` 链式代理。
- TLS 的 `pinnedPeerCertSha256`、`verifyPeerCertByName`、客户端证书（`usage` 非
  `verify`）、`minVersion: "1.3"`（本项目允许 TLS 1.2）。
- SOCKS/HTTP 出站的自定义承载、REALITY；Shadowsocks 出站的 TLS。
- gRPC 同一路径同时注册单流与多流（Xray 允许，本项目无法区分）。

`network: "raw"` 与 `"tcp"` 等价，可以正常转换。

## sing-box 字段对照

| sing-box | 本项目 |
|---|---|
| `inbounds[].type: "vless"` | `type: "vless"`（无 TLS）或加 `certificate` |
| `inbounds[].listen` + `listen_port` | `listen: "HOST:PORT"` |
| `inbounds[].users[]` | 同名 `users[]`；VLESS 用 `uuid`，Trojan/AnyTLS 用 `password` |
| `inbounds[].tls.enabled` | `security: {"type": "tls", "certificate": "...", "private_key": "..."}` |
| `inbounds[].tls.reality` | `security: {"type": "reality", ...}` |
| `inbounds[].transport.type: "ws"` | `transport: {"type": "ws", ...}` |
| `inbounds[].transport.type: "grpc"` | `transport: {"type": "grpc", "path": ...}` |
| `outbounds[].type: "direct"` | `type: "direct"` |
| `outbounds[].type: "block"` | `type: "reject"` |
| `outbounds[].server` + `server_port` | `endpoint: "HOST:PORT"` |
| `outbounds[].tls.enabled` | `security: {"type": "tls", "ca_file": "..."}` |
| `outbounds[].tls.reality` | `security: {"type": "reality", ...}` |
| `outbounds[].transport.type: "ws"` | `transport: {"type": "ws", ...}` |
| `route.rules[].domain_suffix` | `route.rules[].domain_suffix` |
| `route.rules[].rule_set` | **不支持**，需要展开成具体域名/IP |
| `route.final` | `route.default` |
| `dns.servers[].type: "local"/"udp"/"tls"/"https"` | `dns.servers` 字符串写法 |

## 常见配置示例

VLESS + REALITY 入站：

```json
{
  "type": "vless",
  "tag": "reality",
  "listen": "0.0.0.0:443",
  "users": [{"name": "alice", "uuid": "<uuid>", "flow": "xtls-rprx-vision"}],
  "security": {
    "type": "reality",
    "target": {"host": "www.example.com", "port": 443},
    "private_key": "<private-key>",
    "server_names": ["www.example.com"],
    "short_ids": ["ab"]
  }
}
```

Trojan over TLS 入站：

```json
{
  "type": "trojan",
  "tag": "trojan",
  "listen": "0.0.0.0:8443",
  "users": [{"name": "alice", "password": "<strong-password>"}],
  "security": {
    "type": "tls",
    "certificate": "/etc/dubhe/cert.pem",
    "private_key": "/etc/dubhe/key.pem"
  }
}
```

到上游 VLESS + TLS 的出站（注意 `ca_file`）：

```json
{
  "tag": "proxy",
  "type": "vless",
  "endpoint": "upstream.example.com:443",
  "uuid": "<uuid>",
  "tls": {"ca_file": "/etc/dubhe/upstream-ca.pem", "server_name": "upstream.example.com"}
}
```

## 迁移检查清单

- [ ] `dubhe check` 通过
- [ ] 报告里每条「已跳过」都确认过影响
- [ ] 出站 TLS 的 `ca_file` 是真实信任锚，不是系统根证书的复制品
- [ ] 客户端使用的 UUID / 密码 / shortId 与服务端一致
- [ ] `domain` 规则没有把需要直连的流量误路由
- [ ] 先用一个入口灰度，确认无误后再切其余入口
