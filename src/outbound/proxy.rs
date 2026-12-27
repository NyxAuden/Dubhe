//! 已解析的上游代理出站定义与 XHTTP 独立下行准备态。

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use crate::config::{OutboundHttpVersion, OutboundKind, OutboundTransport, XhttpPadding};
use crate::session::Target;

/// 已准备好的 XHTTP `download_settings` 独立下行目标与安全层。
#[derive(Clone)]
#[cfg_attr(not(feature = "transport-http"), allow(dead_code))]
pub(crate) struct XhttpDownloadPrepared {
    pub endpoint: Target,
    pub http_version: OutboundHttpVersion,
    pub path: String,
    pub host: String,
    pub headers: BTreeMap<String, String>,
    pub x_padding: Option<XhttpPadding>,
    pub tls: Option<Arc<crate::tls::ClientTls>>,
    pub(crate) tls_connector: Option<tokio_rustls::TlsConnector>,
    pub reality: Option<Arc<crate::tls::reality_client::RealityClient>>,
    #[cfg(feature = "quic")]
    pub quic: Option<Arc<crate::transport::v2ray_quic_client::ClientPrepared>>,
}

/// 已解析的上游代理出站。认证信息与协议专属状态由 `driver` 自持并脱敏。
#[derive(Clone)]
pub struct ProxyOutbound {
    pub kind: OutboundKind,
    pub endpoint: Target,
    /// 已校验的传输参数；HTTP 包装与 UDP 底层承载分别接线。
    pub transport: Option<OutboundTransport>,
    /// XHTTP `download_settings` 独立下行配置（可选）。
    pub(crate) xhttp_download: Option<Arc<XhttpDownloadPrepared>>,
    #[cfg(feature = "transport-kcp")]
    pub(crate) kcp: Option<Arc<crate::transport::kcp_client::Client>>,
    #[cfg(feature = "quic")]
    pub(crate) quic: Option<Arc<crate::transport::v2ray_quic_client::ClientPrepared>>,
    /// 到上游的 TLS；配置在启动时构建，连接只克隆 `Arc`。
    pub tls: Option<Arc<crate::tls::ClientTls>>,
    /// 预烘焙 ALPN 的上游 TLS 连接器；避免每次拨号克隆 `ClientConfig` 与根证书池。
    pub(crate) tls_connector: Option<tokio_rustls::TlsConnector>,
    /// REALITY 客户端；与 `tls` 互斥。
    pub(crate) reality: Option<Arc<crate::tls::reality_client::RealityClient>>,
    /// 链式出站的上一跳；先经它建立到本跳的连接。
    pub via: Option<Arc<ProxyOutbound>>,
    /// 协议专属出站驱动（自持凭据、连接池与客户端状态）。
    pub(crate) driver: Arc<dyn crate::plugin::OutboundDriver>,
}

impl ProxyOutbound {
    pub(crate) fn driver<T: 'static>(&self) -> Option<&T> {
        self.driver.as_any().downcast_ref::<T>()
    }
}

fn opt_arc_ptr_eq<T>(left: &Option<Arc<T>>, right: &Option<Arc<T>>) -> bool {
    match (left, right) {
        (None, None) => true,
        // 同一出站共享同一个 Arc；不同出站即使参数相同也不混用。
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        _ => false,
    }
}

impl PartialEq for ProxyOutbound {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.endpoint == other.endpoint
            && self.transport == other.transport
            && opt_arc_ptr_eq(&self.xhttp_download, &other.xhttp_download)
            && {
                #[cfg(feature = "transport-kcp")]
                {
                    opt_arc_ptr_eq(&self.kcp, &other.kcp)
                }
                #[cfg(not(feature = "transport-kcp"))]
                {
                    true
                }
            }
            && {
                #[cfg(feature = "quic")]
                {
                    opt_arc_ptr_eq(&self.quic, &other.quic)
                }
                #[cfg(not(feature = "quic"))]
                {
                    true
                }
            }
            && opt_arc_ptr_eq(&self.tls, &other.tls)
            && opt_arc_ptr_eq(&self.reality, &other.reality)
            && opt_arc_ptr_eq(&self.via, &other.via)
            && Arc::ptr_eq(&self.driver, &other.driver)
    }
}

impl Eq for ProxyOutbound {}

impl fmt::Debug for ProxyOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProxyOutbound")
            .field("kind", &self.kind)
            .field("endpoint", &self.endpoint)
            .field("xhttp_download", &self.xhttp_download.is_some())
            .field("tls", &self.tls.is_some())
            .field("reality", &self.reality.is_some())
            .field("kcp", &{
                #[cfg(feature = "transport-kcp")]
                {
                    self.kcp.is_some()
                }
                #[cfg(not(feature = "transport-kcp"))]
                {
                    false
                }
            })
            .field("quic", &{
                #[cfg(feature = "quic")]
                {
                    self.quic.is_some()
                }
                #[cfg(not(feature = "quic"))]
                {
                    false
                }
            })
            .field("chained", &self.via.is_some())
            .field("driver", &self.driver)
            .finish()
    }
}
