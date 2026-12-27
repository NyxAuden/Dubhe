//! 经典代理与 V2Ray 协议出站驱动（SOCKS5 / HTTP / VLESS / VMess / Trojan / Shadowsocks）。

use std::{any::Any, fmt, io, sync::Arc};

#[cfg(feature = "shadowsocks")]
use crate::config::ShadowsocksMethod;
#[cfg(feature = "vless")]
use crate::config::VlessFlow;
#[cfg(feature = "vmess")]
use crate::protocol::vmess::{body as vmess_body, client as vmess_client};
use crate::{
    forward::Upstream,
    outbound::ProxyOutbound,
    plugin::{BoxFuture, OutboundDriver},
    session::Target,
};

#[cfg(feature = "shadowsocks")]
use super::super::shadowsocks_connect;
#[cfg(feature = "trojan")]
use super::super::trojan_connect;
use super::super::{PrependStream, http_connect, socks5_connect};
#[cfg(feature = "vmess")]
use super::super::{SkipPrefix, protocol_error};
#[cfg(feature = "vless")]
use super::super::{vless_connect, vless_vision_connect, wrap_vless_encryption};

pub(crate) struct Socks5Driver {
    pub(crate) credentials: Option<(Arc<str>, Arc<str>)>,
}

impl fmt::Debug for Socks5Driver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socks5Driver")
            .field("authenticated", &self.credentials.is_some())
            .finish()
    }
}

impl OutboundDriver for Socks5Driver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn handshake_prepared<'a>(
        &'a self,
        mut stream: Upstream,
        proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            socks5_connect(&mut stream, proxy, target).await?;
            Ok(stream)
        })
    }
}

pub(crate) struct HttpDriver {
    pub(crate) credentials: Option<(Arc<str>, Arc<str>)>,
}

impl fmt::Debug for HttpDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpDriver")
            .field("authenticated", &self.credentials.is_some())
            .finish()
    }
}

impl OutboundDriver for HttpDriver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn handshake_prepared<'a>(
        &'a self,
        mut stream: Upstream,
        proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            let leftover = http_connect(&mut stream, proxy, target).await?;
            if leftover.is_empty() {
                Ok(stream)
            } else {
                let (inner, local_addr, session) = stream.into_parts();
                Ok(Upstream::from_parts(
                    Box::new(PrependStream {
                        prefix: leftover,
                        offset: 0,
                        inner,
                    }),
                    local_addr,
                    session,
                ))
            }
        })
    }
}

#[cfg(feature = "vless")]
pub(crate) struct VlessDriver {
    pub(crate) uuid: Option<[u8; 16]>,
    pub(crate) flow: VlessFlow,
    pub(crate) encryption: Option<Arc<crate::transport::vless_encryption::ClientPrepared>>,
}

#[cfg(feature = "vless")]
impl fmt::Debug for VlessDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VlessDriver")
            .field("flow", &self.flow)
            .field("encrypted", &self.encryption.is_some())
            .finish()
    }
}

#[cfg(feature = "vless")]
impl OutboundDriver for VlessDriver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn uses_controlled_tls(&self) -> bool {
        self.flow == VlessFlow::Vision
    }

    fn handshake_prepared<'a>(
        &'a self,
        stream: Upstream,
        proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            if self.flow == VlessFlow::Vision {
                return vless_vision_connect(stream, proxy, target).await;
            }
            let stream = wrap_vless_encryption(stream, proxy).await?;
            match vless_connect(stream, proxy, target).await {
                Ok(stream) => Ok(stream),
                Err(error) => {
                    if let Some(encryption) = &self.encryption {
                        encryption.invalidate();
                    }
                    Err(error)
                }
            }
        })
    }
}

#[cfg(feature = "vmess")]
pub(crate) struct VmessDriver {
    pub(crate) uuid: Option<[u8; 16]>,
    pub(crate) cipher: Option<u8>,
    pub(crate) packet_encoding: Option<crate::config::VmessPacketEncoding>,
}

#[cfg(feature = "vmess")]
impl fmt::Debug for VmessDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmessDriver")
            .field("cipher", &self.cipher)
            .field("packet_encoding", &self.packet_encoding)
            .finish()
    }
}

#[cfg(feature = "vmess")]
impl OutboundDriver for VmessDriver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn handshake_prepared<'a>(
        &'a self,
        mut stream: Upstream,
        _proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            let uuid = self
                .uuid
                .ok_or_else(|| protocol_error("VMess 出站缺少 uuid"))?;
            let state = vmess_client::handshake_request(
                &mut stream,
                &uuid,
                target,
                self.cipher.unwrap_or(3),
                1,
            )
            .await?;
            let (inner, local_addr, session) = stream.into_parts();
            let wrapped = vmess_body::Stream::new_client(
                SkipPrefix::new(inner, 38),
                state.security,
                state.options,
                state.key,
                state.iv,
            )?;
            Ok(Upstream::from_parts(Box::new(wrapped), local_addr, session))
        })
    }
}

#[cfg(feature = "trojan")]
pub(crate) struct TrojanDriver {
    pub(crate) digest: [u8; 56],
}

#[cfg(feature = "trojan")]
impl fmt::Debug for TrojanDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrojanDriver")
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[cfg(feature = "trojan")]
impl OutboundDriver for TrojanDriver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn handshake_prepared<'a>(
        &'a self,
        mut stream: Upstream,
        proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            trojan_connect(&mut stream, proxy, target).await?;
            Ok(stream)
        })
    }
}

#[cfg(feature = "shadowsocks")]
pub(crate) struct ShadowsocksDriver {
    pub(crate) method: ShadowsocksMethod,
    pub(crate) password: Arc<str>,
    pub(crate) udp_over_tcp: bool,
}

#[cfg(feature = "shadowsocks")]
impl fmt::Debug for ShadowsocksDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShadowsocksDriver")
            .field("method", &self.method)
            .field("password", &"[REDACTED]")
            .field("udp_over_tcp", &self.udp_over_tcp)
            .finish()
    }
}

#[cfg(feature = "shadowsocks")]
impl OutboundDriver for ShadowsocksDriver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn handshake_prepared<'a>(
        &'a self,
        stream: Upstream,
        proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move { shadowsocks_connect(stream, proxy, target) })
    }
}
