use std::{
    fmt, io,
    net::{Ipv4Addr, Ipv6Addr},
};

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    config::{VlessFlow, VlessUser, parse_uuid},
    session::{Command, Host, Request, Target},
};

#[derive(Debug)]
pub enum Accepted {
    Single(Request),
    /// 命令 3：完整 Mux；TCP/UDP 由 Mux 帧的 network 字段决定。
    Mux {
        user: String,
    },
    /// 命令 4：反向 Mux portal 隧道。
    ///
    /// `tag` 来自 `users[].reverse.tag`（Xray 写法）；未配置时为 `None`，
    /// 此时沿用旧行为——由路由规则把 `v1.rvs.cool` 匹配到某个 `reverse` 出站。
    Reverse {
        user: String,
        tag: Option<String>,
    },
}

/// UUID 只交给 Vision codec，不进入公共会话或 Debug 输出。
pub struct FlowAccepted {
    pub accepted: Accepted,
    pub vision: Option<[u8; 16]>,
}

impl fmt::Debug for FlowAccepted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FlowAccepted")
            .field("accepted", &self.accepted)
            .field("vision", &self.vision.map(|_| "[REDACTED]"))
            .finish()
    }
}

/// 启动时预解析的 VLESS 用户表，避免每次握手重复 `parse_uuid` 与扫描 Vision 标志。
pub(crate) struct PreparedUsers {
    entries: Vec<PreparedUser>,
    has_vision: bool,
}

struct PreparedUser {
    name: String,
    uuid: Option<[u8; 16]>,
    flow: VlessFlow,
    reverse_tag: Option<String>,
}

impl fmt::Debug for PreparedUsers {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VlessPreparedUsers")
            .field("users", &self.entries.len())
            .field("has_vision", &self.has_vision)
            .field("credentials", &"[REDACTED]")
            .finish()
    }
}

impl PreparedUsers {
    pub(crate) fn new(users: &[VlessUser]) -> Self {
        let mut has_vision = false;
        let entries = users
            .iter()
            .map(|user| {
                if user.flow == VlessFlow::Vision {
                    has_vision = true;
                }
                PreparedUser {
                    name: user.name.clone(),
                    uuid: parse_uuid(&user.uuid),
                    flow: user.flow,
                    reverse_tag: user.reverse_tag().map(str::to_owned),
                }
            })
            .collect();
        Self {
            entries,
            has_vision,
        }
    }

    pub(crate) fn has_vision(&self) -> bool {
        self.has_vision
    }
}

pub(crate) async fn handshake_with_xudp_prepared<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    users: &PreparedUsers,
    xudp: bool,
) -> io::Result<Accepted> {
    Ok(accept_request_prepared(io, users, xudp, None)
        .await?
        .accepted)
}

pub(crate) async fn read_plain_request_prepared<R: AsyncRead + Unpin>(
    io: &mut R,
    users: &PreparedUsers,
    xudp: bool,
) -> io::Result<Accepted> {
    Ok(read_request_prepared(io, users, xudp, None).await?.accepted)
}

pub(crate) async fn handshake_with_flow_prepared<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    users: &PreparedUsers,
    xudp: bool,
    tls13: bool,
) -> io::Result<FlowAccepted> {
    accept_request_prepared(io, users, xudp, Some(tls13)).await
}

async fn accept_request_prepared<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    users: &PreparedUsers,
    xudp: bool,
    flow_tls13: Option<bool>,
) -> io::Result<FlowAccepted> {
    let result = read_request_prepared(io, users, xudp, flow_tls13).await;
    if result.is_err() {
        let _ = io.shutdown().await;
    }
    result
}

async fn read_request_prepared<R: AsyncRead + Unpin>(
    io: &mut R,
    users: &PreparedUsers,
    _xudp: bool,
    flow_tls13: Option<bool>,
) -> io::Result<FlowAccepted> {
    if io.read_u8().await? != 0 {
        return Err(invalid("不支持的 VLESS 版本"));
    }
    let mut supplied = [0; 16];
    io.read_exact(&mut supplied).await?;
    let mut accepted = Choice::from(0);
    let mut selected = 0u64;
    for (index, user) in users.entries.iter().enumerate() {
        let matches = supplied.ct_eq(&user.uuid.unwrap_or([0; 16]))
            & Choice::from(u8::from(user.uuid.is_some()));
        selected = u64::conditional_select(&selected, &(index as u64), matches & !accepted);
        accepted |= matches;
    }
    if !bool::from(accepted) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "VLESS 认证失败",
        ));
    }
    let user = &users.entries[selected as usize];
    let length = usize::from(io.read_u8().await?);
    if length != 0 && (user.flow == VlessFlow::None || flow_tls13.is_none()) {
        return Err(invalid("不支持非空 VLESS addons"));
    }
    let mut addons = [0; 255];
    io.read_exact(&mut addons[..length]).await?;
    let flow = parse_addons(&addons[..length])?;
    let command = io.read_u8().await?;
    if !matches!(command, 1..=4) {
        return Err(invalid("不支持的 VLESS 命令"));
    }
    let vision = match (user.flow, flow, command) {
        (VlessFlow::None, VlessFlow::None, _) | (VlessFlow::Vision, VlessFlow::None, 2..=4) => None,
        (VlessFlow::Vision, VlessFlow::Vision, 1 | 3..=4) if flow_tls13 == Some(true) => {
            Some(supplied)
        }
        _ => return Err(invalid("VLESS flow、命令或 TLS 版本不匹配")),
    };
    let accepted = if command == 4 {
        Accepted::Reverse {
            user: user.name.clone(),
            tag: user.reverse_tag.clone(),
        }
    } else if command == 3 {
        Accepted::Mux {
            user: user.name.clone(),
        }
    } else {
        let target = read_target(io).await?;
        Accepted::Single(Request {
            command: if command == 1 {
                Command::Connect
            } else {
                Command::UdpAssociate
            },
            target,
            user: Some(user.name.clone()),
        })
    };
    Ok(FlowAccepted { accepted, vision })
}

/// 基础入口只返回单一请求，无法表示 Mux；运行层应改用带 Mux 的入口。
pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    users: &[VlessUser],
) -> io::Result<Request> {
    match handshake_with_xudp(io, users, false).await? {
        Accepted::Single(request) => Ok(request),
        Accepted::Mux { .. } | Accepted::Reverse { .. } => {
            // 保持旧入口失败即关闭的既有语义。
            let _ = io.shutdown().await;
            Err(invalid("基础入口不支持 Mux/反向 Mux"))
        }
    }
}

/// 普通入口仅接受空 addons，不会因用户配置而隐式开启 Vision。
///
/// `xudp` 参数保留用于既有调用方签名；命令 3 一律解析为 Mux，UDP 会话的
/// 准入由运行层传入 `mux::serve*` 的 `allow_udp` 决定。
pub async fn handshake_with_xudp<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    users: &[VlessUser],
    xudp: bool,
) -> io::Result<Accepted> {
    Ok(accept_request(io, users, xudp, None).await?.accepted)
}

/// tls13 必须来自已经完成的外层 TLS 握手，而非客户端声明或用户配置。
pub async fn handshake_with_flow<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    users: &[VlessUser],
    xudp: bool,
    tls13: bool,
) -> io::Result<FlowAccepted> {
    accept_request(io, users, xudp, Some(tls13)).await
}

async fn accept_request<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    users: &[VlessUser],
    xudp: bool,
    flow_tls13: Option<bool>,
) -> io::Result<FlowAccepted> {
    let result = read_request(io, users, xudp, flow_tls13).await;
    if result.is_err() {
        let _ = io.shutdown().await;
    }
    result
}

async fn read_request<R: AsyncRead + Unpin>(
    io: &mut R,
    users: &[VlessUser],
    _xudp: bool,
    flow_tls13: Option<bool>,
) -> io::Result<FlowAccepted> {
    if io.read_u8().await? != 0 {
        return Err(invalid("不支持的 VLESS 版本"));
    }
    let mut supplied = [0; 16];
    io.read_exact(&mut supplied).await?;
    let mut accepted = Choice::from(0);
    let mut selected = 0u64;
    // 遍历全部用户比较完整身份，匹配位置不改变比较和选择的执行路径。
    for (index, user) in users.iter().enumerate() {
        let expected = parse_uuid(&user.uuid);
        let matches = supplied.ct_eq(&expected.unwrap_or([0; 16]))
            & Choice::from(u8::from(expected.is_some()));
        selected = u64::conditional_select(&selected, &(index as u64), matches & !accepted);
        accepted |= matches;
    }
    if !bool::from(accepted) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "VLESS 认证失败",
        ));
    }
    let user = &users[selected as usize];
    let length = usize::from(io.read_u8().await?);
    // 普通账户及旧入口不解释非空 addons，更不能删除它后当作空 flow。
    if length != 0 && (user.flow == VlessFlow::None || flow_tls13.is_none()) {
        return Err(invalid("不支持非空 VLESS addons"));
    }
    let mut addons = [0; 255];
    io.read_exact(&mut addons[..length]).await?;
    let flow = parse_addons(&addons[..length])?;
    let command = io.read_u8().await?;
    // 命令 3 的结构固定为 Mux（无目标字段），不再由 xudp 开关决定是否接受；
    // xudp 仅在运行层门控 Mux 内的 UDP 会话。
    if !matches!(command, 1..=4) {
        return Err(invalid("不支持的 VLESS 命令"));
    }
    let vision = match (user.flow, flow, command) {
        (VlessFlow::None, VlessFlow::None, _) | (VlessFlow::Vision, VlessFlow::None, 2..=4) => None,
        (VlessFlow::Vision, VlessFlow::Vision, 1 | 3..=4) if flow_tls13 == Some(true) => {
            Some(supplied)
        }
        _ => return Err(invalid("VLESS flow、命令或 TLS 版本不匹配")),
    };
    let accepted = if command == 4 {
        // Xray 语义：只有声明了 `reverse.tag` 的用户才能建立反向隧道。
        // 未声明时保留旧行为（由路由匹配决定归属），不在这里直接拒绝，
        // 以免破坏既有 `reverse_bridges` 配置。
        Accepted::Reverse {
            user: user.name.clone(),
            tag: user.reverse_tag().map(str::to_owned),
        }
    } else if command == 3 {
        // 命令 3 没有基础目标字段；由 Mux 层逐帧解析 network 与目标。
        Accepted::Mux {
            user: user.name.clone(),
        }
    } else {
        let target = read_target(io).await?;
        Accepted::Single(Request {
            command: if command == 1 {
                Command::Connect
            } else {
                Command::UdpAssociate
            },
            target,
            user: Some(user.name.clone()),
        })
    };
    Ok(FlowAccepted { accepted, vision })
}

/// 有限 protobuf 子集：仅规范的字段 1 / wire type 2，且只允许出现一次。
fn parse_addons(addons: &[u8]) -> io::Result<VlessFlow> {
    if addons.is_empty() {
        return Ok(VlessFlow::None);
    }
    if addons.len() > 255 || addons[0] != 0x0a {
        return Err(invalid("无效 VLESS addons"));
    }
    // 本子集只有空 flow 或 16 字节 Vision，合法 key 和 length 均为单字节。
    // 续位编码要么不规范，要么指向不支持的 flow/越界长度，均拒绝。
    let length = *addons.get(1).ok_or_else(|| invalid("无效 VLESS addons"))?;
    if length & 0x80 != 0 || addons.len() != usize::from(length) + 2 {
        return Err(invalid("无效 VLESS addons"));
    }
    match &addons[2..] {
        b"" => Ok(VlessFlow::None),
        b"xtls-rprx-vision" => Ok(VlessFlow::Vision),
        _ => Err(invalid("不支持的 VLESS flow")),
    }
}

pub(crate) async fn read_target<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Target> {
    // VLESS 是端口在前、地址在后；地址类型与 SOCKS5 不同，不能复用其 codec。
    let port = r.read_u16().await?;
    let host = match r.read_u8().await? {
        1 => {
            let mut octets = [0; 4];
            r.read_exact(&mut octets).await?;
            Host::Ip(Ipv4Addr::from(octets).into())
        }
        2 => {
            let length = usize::from(r.read_u8().await?);
            if length == 0 {
                return Err(invalid("无效 VLESS 目标域名"));
            }
            let mut bytes = [0; 255];
            let domain = &mut bytes[..length];
            r.read_exact(domain).await?;
            // 与现有目标地址规则一致，国际化域名使用 ASCII A-label。
            if !domain.iter().all(u8::is_ascii_graphic) {
                return Err(invalid("无效 VLESS 目标域名"));
            }
            let domain = std::str::from_utf8(domain).map_err(|_| invalid("无效 VLESS 目标域名"))?;
            Host::Domain(domain.to_owned())
        }
        3 => {
            let mut octets = [0; 16];
            r.read_exact(&mut octets).await?;
            Host::Ip(Ipv6Addr::from(octets).into())
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "不支持的 VLESS 地址类型",
            ));
        }
    };
    Ok(Target { host, port })
}

/// 运行层在目标连接或 UDP 关联准备成功后调用一次；版本 0、空 addons。
pub async fn reply<W: AsyncWrite + Unpin>(w: &mut W) -> io::Result<()> {
    w.write_all(&[0, 0]).await?;
    w.flush().await
}

/// 固定目标 UDP 仅有长度和载荷；先检查限额，再分配并完整读取单帧。
/// 空帧返回空 Vec，由运行层消费、丢弃并计数。
pub async fn read_datagram<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> io::Result<Vec<u8>> {
    let length = usize::from(r.read_u16().await?);
    if length > max {
        return Err(invalid("VLESS 数据报超过长度上限"));
    }
    let mut payload = vec![0; length];
    r.read_exact(&mut payload).await?;
    Ok(payload)
}

pub fn encode_datagram(payload: &[u8]) -> io::Result<Vec<u8>> {
    let length = u16::try_from(payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "VLESS 数据报超过线协议长度上限",
        )
    })?;
    let mut bytes = Vec::with_capacity(2 + payload.len());
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
#[path = "vless_tests.rs"]
mod tests;
