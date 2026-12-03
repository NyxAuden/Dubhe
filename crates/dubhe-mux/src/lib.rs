//! Xray Mux.Cool 线协议编解码（无状态帧层）。
//!
//! 帧格式按 Xray `common/mux` 线协议独立实现：
//! ```text
//! 2 字节 metaLen
//! metaLen 字节元数据：
//!   2 字节 session id
//!   1 字节 status（1 New / 2 Keep / 3 End / 4 KeepAlive）
//!   1 字节 option（0x01 Data / 0x02 Error）
//!   New 时追加：1 字节 network、2 字节端口、类型化地址
//!   Keep+Data 且 network 为 UDP 时同样追加 UDP 目标
//!   可选 8 字节 GlobalID（仅 New+UDP+Data）
//! 若 option 含 Data：2 字节数据长度 + 数据
//! ```
//!
//! 本 crate 仅依赖 `dubhe-core` 与 `tokio`，不耦合任何路由、协议或运行时状态。

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
};

use dubhe_core::session::{Host, Network, Target};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::{OwnedSemaphorePermit, Semaphore},
};

/// 上游约定的 Mux 哨兵域名。
pub const MUX_TARGET: &str = "v1.mux.cool";
/// 元数据上限，含 session id/status/option 与地址；超出即拒绝整条连接。
pub const MAX_META: usize = 512;

pub const STATUS_NEW: u8 = 0x01;
pub const STATUS_KEEP: u8 = 0x02;
pub const STATUS_END: u8 = 0x03;
pub const STATUS_KEEP_ALIVE: u8 = 0x04;

pub const OPTION_DATA: u8 = 0x01;
pub const OPTION_ERROR: u8 = 0x02;

pub const NETWORK_TCP: u8 = 0x01;
pub const NETWORK_UDP: u8 = 0x02;

/// 判断 VLESS/VMess 请求的目标是否为 Mux 哨兵域名。
pub fn is_mux_target(target: &Target) -> bool {
    matches!(&target.host, Host::Domain(name) if name == MUX_TARGET)
}

/// 帧状态；数值与 Xray `SessionStatus` 一致。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    New,
    Keep,
    End,
    KeepAlive,
}

/// 已完成边界读取的负载，持有入站字节预算直到被消费。
pub struct Chunk {
    pub payload: Vec<u8>,
    _budget: OwnedSemaphorePermit,
}

impl Chunk {
    pub fn new(payload: Vec<u8>, budget: OwnedSemaphorePermit) -> Self {
        Self {
            payload,
            _budget: budget,
        }
    }
}

/// 一帧已完成解析的 Mux 元数据与可选负载。
pub struct Frame {
    pub id: u16,
    pub status: Status,
    pub option: u8,
    pub network: Option<Network>,
    pub target: Option<Target>,
    pub global_id: Option<[u8; 8]>,
    pub payload: Option<Chunk>,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

async fn read_length<R: AsyncRead + Unpin>(read: &mut R) -> io::Result<Option<u16>> {
    let mut first = [0u8; 1];
    if read.read(&mut first).await? == 0 {
        return Ok(None);
    }
    let mut second = [0u8; 1];
    read.read_exact(&mut second).await?;
    Ok(Some(u16::from_be_bytes([first[0], second[0]])))
}

/// 读取一帧；仅在帧边界的干净 EOF 返回 `None`。
pub async fn read_frame<R: AsyncRead + Unpin>(
    read: &mut R,
    budget: &Arc<Semaphore>,
) -> io::Result<Option<Frame>> {
    let length = match read_length(read).await? {
        Some(length) => usize::from(length),
        None => return Ok(None),
    };
    if !(4..=MAX_META).contains(&length) {
        return Err(invalid("Mux 元数据长度错误"));
    }
    let mut buffer = [0u8; MAX_META];
    read.read_exact(&mut buffer[..length]).await?;
    let meta = &buffer[..length];

    let id = u16::from_be_bytes([meta[0], meta[1]]);
    let status = match meta[2] {
        STATUS_NEW => Status::New,
        STATUS_KEEP => Status::Keep,
        STATUS_END => Status::End,
        STATUS_KEEP_ALIVE => Status::KeepAlive,
        _ => return Err(invalid("Mux 状态错误")),
    };
    let option = meta[3];
    if option & !(OPTION_DATA | OPTION_ERROR) != 0 {
        return Err(invalid("Mux 选项错误"));
    }

    let mut network = None;
    let mut target = None;
    let mut global_id = None;
    match status {
        Status::New => {
            let (parsed_network, parsed_target, used) = parse_network_target(meta, 4)?;
            network = Some(parsed_network);
            target = Some(parsed_target);
            // GlobalID 只在 New+UDP+Data 时存在；全零值由上层忽略。
            if parsed_network == Network::Udp && option & OPTION_DATA != 0 {
                let rest = &meta[4 + used..];
                if rest.len() >= 8 {
                    let mut value = [0u8; 8];
                    value.copy_from_slice(&rest[..8]);
                    global_id = Some(value);
                }
            }
        }
        Status::Keep if option & OPTION_DATA != 0 && meta.len() > 4 && meta[4] == NETWORK_UDP => {
            let (parsed_network, parsed_target, _) = parse_network_target(meta, 4)?;
            if parsed_network != Network::Udp {
                return Err(invalid("Mux Keep 网络错误"));
            }
            network = Some(Network::Udp);
            target = Some(parsed_target);
        }
        _ => {}
    }

    let payload = if option & OPTION_DATA != 0 {
        let size = usize::from(read.read_u16().await?);
        let permit = budget
            .clone()
            .acquire_many_owned(size.max(1) as u32)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Mux 入站预算关闭"))?;
        let mut payload = vec![0u8; size];
        read.read_exact(&mut payload).await?;
        Some(Chunk {
            payload,
            _budget: permit,
        })
    } else {
        None
    };

    Ok(Some(Frame {
        id,
        status,
        option,
        network,
        target,
        global_id,
        payload,
    }))
}

/// 解析 network（1 TCP / 2 UDP）、端口、地址；返回消费的元数据字节数。
fn parse_network_target(meta: &[u8], offset: usize) -> io::Result<(Network, Target, usize)> {
    let network = match *meta
        .get(offset)
        .ok_or_else(|| invalid("Mux 缺少网络字段"))?
    {
        NETWORK_TCP => Network::Tcp,
        NETWORK_UDP => Network::Udp,
        _ => return Err(invalid("Mux 网络类型错误")),
    };
    let port_high = *meta
        .get(offset + 1)
        .ok_or_else(|| invalid("Mux 缺少端口"))?;
    let port_low = *meta
        .get(offset + 2)
        .ok_or_else(|| invalid("Mux 缺少端口"))?;
    let port = u16::from_be_bytes([port_high, port_low]);
    let address_type = *meta
        .get(offset + 3)
        .ok_or_else(|| invalid("Mux 缺少地址类型"))?;

    let mut cursor = offset + 4;
    let host = match address_type {
        1 => {
            let octets = meta
                .get(cursor..cursor + 4)
                .ok_or_else(|| invalid("Mux IPv4 地址被截断"))?;
            cursor += 4;
            Host::Ip(
                Ipv4Addr::from(
                    <[u8; 4]>::try_from(octets).map_err(|_| invalid("Mux IPv4 地址错误"))?,
                )
                .into(),
            )
        }
        2 => {
            let length = usize::from(
                *meta
                    .get(cursor)
                    .ok_or_else(|| invalid("Mux 缺少域名长度"))?,
            );
            cursor += 1;
            if length == 0 {
                return Err(invalid("Mux 域名长度无效"));
            }
            let domain = meta
                .get(cursor..cursor + length)
                .ok_or_else(|| invalid("Mux 域名被截断"))?;
            cursor += length;
            if !domain.iter().all(u8::is_ascii_graphic) {
                return Err(invalid("Mux 域名无效"));
            }
            let domain = std::str::from_utf8(domain).map_err(|_| invalid("Mux 域名无效"))?;
            Host::Domain(domain.to_owned())
        }
        3 => {
            let octets = meta
                .get(cursor..cursor + 16)
                .ok_or_else(|| invalid("Mux IPv6 地址被截断"))?;
            cursor += 16;
            Host::Ip(
                Ipv6Addr::from(
                    <[u8; 16]>::try_from(octets).map_err(|_| invalid("Mux IPv6 地址错误"))?,
                )
                .into(),
            )
        }
        _ => return Err(invalid("Mux 地址类型错误")),
    };

    Ok((network, Target { host, port }, cursor - offset))
}

fn encode_target(meta: &mut Vec<u8>, target: &Target) -> io::Result<()> {
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => {
            meta.push(1);
            meta.extend_from_slice(&ip.octets());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            meta.push(3);
            meta.extend_from_slice(&ip.octets());
        }
        Host::Domain(domain) => {
            if domain.is_empty()
                || domain.len() > 255
                || !domain.bytes().all(|byte| byte.is_ascii_graphic())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Mux 目标域名无效",
                ));
            }
            meta.push(2);
            meta.push(domain.len() as u8);
            meta.extend_from_slice(domain.as_bytes());
        }
    }
    Ok(())
}

/// 编码服务端下行数据帧。上游响应始终使用 Keep（`NewResponseWriter` 的
/// `followup` 从 true 开始）；UDP 响应携带实际来源地址。
pub fn encode_data(id: u16, target: Option<&Target>, payload: &[u8]) -> io::Result<Vec<u8>> {
    if payload.len() > u16::MAX as usize {
        return Err(invalid("Mux 下行载荷过长"));
    }
    let mut meta = Vec::with_capacity(4 + 1 + 2 + 1 + 255);
    meta.extend_from_slice(&id.to_be_bytes());
    meta.push(STATUS_KEEP);
    meta.push(OPTION_DATA);
    if let Some(target) = target {
        meta.push(NETWORK_UDP);
        meta.extend_from_slice(&target.port.to_be_bytes());
        encode_target(&mut meta, target)?;
    }
    if meta.len() > MAX_META {
        return Err(invalid("Mux 下行元数据过长"));
    }
    let mut bytes = Vec::with_capacity(2 + meta.len() + 2 + payload.len());
    bytes.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&meta);
    bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

/// 编码客户端 New 帧（反向 Mux 的 portal 侧使用）。
pub fn encode_new(
    id: u16,
    network: Network,
    target: &Target,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    if payload.len() > u16::MAX as usize {
        return Err(invalid("Mux 上行载荷过长"));
    }
    let mut meta = Vec::with_capacity(4 + 1 + 2 + 1 + 255);
    meta.extend_from_slice(&id.to_be_bytes());
    meta.push(STATUS_NEW);
    meta.push(if payload.is_empty() { 0 } else { OPTION_DATA });
    meta.push(match network {
        Network::Tcp => NETWORK_TCP,
        Network::Udp => NETWORK_UDP,
    });
    meta.extend_from_slice(&target.port.to_be_bytes());
    encode_target(&mut meta, target)?;
    if meta.len() > MAX_META {
        return Err(invalid("Mux 上行元数据过长"));
    }
    let mut bytes = Vec::with_capacity(2 + meta.len() + 2 + payload.len());
    bytes.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&meta);
    if !payload.is_empty() {
        bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        bytes.extend_from_slice(payload);
    }
    Ok(bytes)
}

/// 编码 End 帧；`error` 对应 OptionError。
pub fn encode_end(id: u16, error: bool) -> Vec<u8> {
    let [high, low] = id.to_be_bytes();
    vec![
        0,
        4,
        high,
        low,
        STATUS_END,
        if error { OPTION_ERROR } else { 0 },
    ]
}
