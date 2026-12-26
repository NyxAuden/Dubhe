//! NW3（Nowhere Protocol v3）Portal 适配。
//!
//! 协议线格式、TLS/QUIC 承载与转发逻辑直接复用 Nowhere 3.6.2 (upstream main 557b8e9, GPL-3.0-only)；
//! 本模块只负责把本内核的 [`Inbound::Nw3`] 配置翻译成 Portal URL 并构造驱动。

use std::{io, net::SocketAddr, path::Path};

use url::Url;

use crate::config::{Inbound, Nw3EgressService, Nw3MorphCipher, Nw3MorphGrade, Nw3Out};

/// 构造 Portal URL：`portal://KEY@ENDPOINT?tls=..&morph=..&out=..`。
///
/// `ENDPOINT` 的同一个端口同时承载 TCP（TLS 1.3）与 QUIC。配置了真实证书时使用
/// `tls=2&crt=..&key=..`；否则使用 Nowhere 的 `tls=1`，由 Portal 在启动时生成
/// 一次性自签名证书（客户端以共享密钥与 Morph 认证，不做 CA 校验）。
// URL 参数直接对应 Nowhere 的查询项；合并成结构体会在调用点重复拼装。
#[allow(clippy::too_many_arguments)]
pub(crate) fn portal_url(
    listen: SocketAddr,
    key: &str,
    morph: bool,
    grade: Option<Nw3MorphGrade>,
    cipher: Option<Nw3MorphCipher>,
    out: &Nw3Out,
    dial: Option<&str>,
    dial4: Option<&str>,
    dial6: Option<&str>,
    rate: Option<u32>,
    etar: Option<u32>,
    certificate: Option<&Path>,
    private_key: Option<&Path>,
) -> io::Result<Url> {
    let mut query = String::new();
    match (certificate, private_key) {
        (Some(certificate), Some(private_key)) => {
            push_query(&mut query, "tls", "2");
            // 证书与私钥是**原始文件路径**：文件名里的字面 `%20` 必须变成
            // `%2520`，否则会被 Nowhere 解码成空格，打开一个不存在的文件。
            push_raw_query(&mut query, "crt", &certificate.to_string_lossy());
            push_raw_query(&mut query, "key", &private_key.to_string_lossy());
        }
        _ => push_query(&mut query, "tls", "1"),
    }
    push_query(&mut query, "morph", if morph { "1" } else { "0" });
    if let Some(grade) = grade {
        push_query(&mut query, "grade", grade.as_str());
    }
    if let Some(cipher) = cipher {
        push_query(&mut query, "cipher", cipher.as_str());
    }
    push_query(&mut query, "out", out.as_str());
    for (name, value) in [("dial", dial), ("dial4", dial4), ("dial6", dial6)] {
        if let Some(value) = value {
            push_query(&mut query, name, value);
        }
    }
    for (name, value) in [("rate", rate), ("etar", etar)] {
        if let Some(value) = value {
            push_query(&mut query, name, &value.to_string());
        }
    }
    // Nowhere 对 IPv6 监听地址一律设置 IPV6_V6ONLY=1；
    // 本内核其他入站将 `[::]:PORT` 视为双栈通配监听，因此这里映射为
    // Nowhere 的双栈通配语法 `*:PORT`（同时绑定 0.0.0.0 与 [::]，纯 IPv4 宿主自动降级）。
    let authority = match listen {
        SocketAddr::V6(addr) if addr.ip().is_unspecified() => format!("*:{}", addr.port()),
        other => other.to_string(),
    };
    Url::parse(&format!("portal://{key}@{authority}?{query}"))
        .map_err(|error| io::Error::other(format!("NW3 Portal URL 无效: {error}")))
}

/// 追加一个查询参数。
///
/// 不使用 `form_urlencoded`：它把空格编码成 `+`，而 Nowhere 的解码器只处理
/// `%XX`，会把 `+` 当成字面量。这里统一编码成 `%20`，并保留 SOCKS 端点需要的
/// `:`、`@`、`[`、`]` 与既有 `%XX` 转义。
fn push_query(query: &mut String, name: &str, value: &str) {
    if !query.is_empty() {
        query.push('&');
    }
    query.push_str(name);
    query.push('=');
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        // 保留调用方已经写好的 %XX 转义；单独的 % 编码成 %25。
        if byte == b'%'
            && index + 2 < bytes.len()
            && bytes[index + 1].is_ascii_hexdigit()
            && bytes[index + 2].is_ascii_hexdigit()
        {
            query.push('%');
        } else if byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'.' | b'_' | b'~' | b':' | b'@' | b'[' | b']')
        {
            query.push(char::from(byte));
        } else {
            query.push_str(&format!("%{byte:02X}"));
        }
        index += 1;
    }
}

/// 追加一个「原始文本」查询参数：`%` 一律编码成 `%25`。
///
/// 用于文件路径等本来就是字面值的参数；SOCKS 端点的既有 `%XX` 转义仍走
/// [`push_query`]。
fn push_raw_query(query: &mut String, name: &str, value: &str) {
    if !query.is_empty() {
        query.push('&');
    }
    query.push_str(name);
    query.push('=');
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/' | b':') {
            query.push(char::from(*byte));
        } else {
            query.push_str(&format!("%{byte:02X}"));
        }
    }
}

/// 由入站配置构造 Portal；失败说明密钥、证书或端点不满足 Nowhere 的要求。
///
/// `out_override` 用于「`out` 为 `direct` 时改为指向本进程的 loopback SOCKS5
/// 入口」：
/// Nowhere 的 `out=` 是它的公开契约，指向任意 SOCKS5 端点即可让 NW3 流量
/// 进入本内核的 route/limits/stats，而不必改 vendored 的 GPL 代码。
pub(crate) fn prepare_with_out(
    inbound: &Inbound,
    out_override: Option<&str>,
) -> io::Result<nowhere::Portal> {
    let crate::config::InboundSpec::Nw3(nw3) = &inbound.spec else {
        return Err(io::Error::other("非 NW3 入站不能构造 Portal"));
    };
    let tag = &inbound.tag;
    let (certificate, private_key) = match inbound.tls_paths() {
        Some((cert, key)) => (Some(cert), Some(key)),
        None => (None, None),
    };
    // 覆盖时用一个局部的 `Nw3Out` 承接，避免再往配置结构里塞可变状态。
    let overridden;
    let effective_out = match out_override {
        Some(value) => {
            overridden = crate::config::Nw3Out::Socks(value.to_owned());
            &overridden
        }
        None if matches!(nw3.out, Nw3Out::Direct) => {
            return Err(io::Error::other("NW3 direct 缺少内部 relay，拒绝自行直连"));
        }
        None => &nw3.out,
    };
    let url = portal_url(
        inbound.listen,
        &nw3.key,
        nw3.morph,
        nw3.grade,
        nw3.cipher,
        effective_out,
        nw3.dial.as_deref(),
        nw3.dial4.as_deref(),
        nw3.dial6.as_deref(),
        nw3.rate,
        nw3.etar,
        certificate,
        private_key,
    )?;
    nowhere::Portal::new(url, nowhere::Logger)
        .map_err(|error| io::Error::other(format!("入口 {tag} NW3 配置无效: {error:#}")))
}

/// 构造 Egress URL：`egress://KEY@ENDPOINT?morph=..&...`。
///
/// 端点沿用 Nowhere 语法：`host:port` 走 QUIC，`host/tcp:port` 走 TLS，
/// `host/udp:port` 走 QUIC。所有选项都由 Nowhere 的客户端配置解析器校验。
pub(crate) fn egress_url(egress: &Nw3EgressService) -> io::Result<Url> {
    let mut query = String::new();
    push_query(&mut query, "morph", if egress.morph { "1" } else { "0" });
    if let Some(grade) = egress.grade {
        push_query(&mut query, "grade", grade.as_str());
    }
    if let Some(cipher) = egress.cipher {
        push_query(&mut query, "cipher", cipher.as_str());
    }
    for (name, value) in [
        ("sni", egress.sni.as_deref()),
        ("pin", egress.pin.as_deref()),
        ("dial", egress.dial.as_deref()),
        ("dial4", egress.dial4.as_deref()),
        ("dial6", egress.dial6.as_deref()),
    ] {
        if let Some(value) = value {
            push_query(&mut query, name, value);
        }
    }
    for (name, value) in [("rate", egress.rate), ("etar", egress.etar)] {
        push_query(&mut query, name, &value.unwrap_or(0).to_string());
    }
    Url::parse(&format!(
        "egress://{}@{}?{query}",
        egress.key, egress.endpoint
    ))
    .map_err(|error| io::Error::other(format!("NW3 Egress URL 无效: {error}")))
}

/// 由 `services` 中的 `nw3_egress` 构造 Egress；失败说明端点、密钥或 TLS 选项无效。
pub(crate) fn prepare_egress(
    tag: &str,
    egress: &Nw3EgressService,
) -> io::Result<(String, nowhere::Egress)> {
    let url = egress_url(egress)?;
    let prepared = nowhere::Egress::new(url, nowhere::Logger)
        .map_err(|error| io::Error::other(format!("{tag} NW3 Egress 配置无效: {error:#}")))?;
    Ok((tag.to_owned(), prepared))
}

/// 运行 Egress 直到外部停止令牌取消；由服务自行维护与 Portal 的连接。
pub(crate) async fn serve_egress(
    egress: nowhere::Egress,
    stop: tokio_util::sync::CancellationToken,
) -> io::Result<()> {
    egress
        .run_with_stop(stop)
        .await
        .map_err(|error| io::Error::other(format!("NW3 Egress 退出: {error:#}")))
}

/// 运行 Portal 直到外部停止令牌取消；Portal 自行绑定同端口的 TCP 与 UDP。
pub(crate) async fn serve(
    portal: nowhere::Portal,
    stop: tokio_util::sync::CancellationToken,
) -> io::Result<()> {
    portal
        .run_with_stop(stop)
        .await
        .map_err(|error| io::Error::other(format!("NW3 Portal 退出: {error:#}")))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    const KEY: &str = "0123456789abcdef0123456789abcdef";

    fn query(url: &Url) -> HashMap<String, String> {
        url.query_pairs().into_owned().collect()
    }

    #[test]
    fn direct_requires_internal_relay() {
        let inbound: Inbound = serde_json::from_value(serde_json::json!({
            "type":"nw3", "tag":"p", "listen":"127.0.0.1:8080", "key":KEY
        }))
        .unwrap();
        let err = prepare_with_out(&inbound, None)
            .err()
            .expect("missing relay");
        assert!(err.to_string().contains("缺少内部 relay"));
    }

    #[test]
    fn egress_url_keeps_carrier_path_and_options() {
        let egress = Nw3EgressService {
            endpoint: "example.com/tcp:443".into(),
            key: KEY.into(),
            sni: Some("example.com".into()),
            pin: None,
            morph: false,
            grade: Some(Nw3MorphGrade::Full),
            cipher: Some(Nw3MorphCipher::ChaCha),
            dial: Some("auto".into()),
            dial4: None,
            dial6: None,
            rate: Some(10),
            etar: None,
        };
        let url = egress_url(&egress).unwrap();
        assert_eq!(url.scheme(), "egress");
        assert_eq!(url.username(), KEY);
        assert_eq!(url.host_str(), Some("example.com"));
        assert_eq!(url.path(), "/tcp:443");
        let query = query(&url);
        assert_eq!(query.get("morph").map(String::as_str), Some("0"));
        assert_eq!(query.get("grade").map(String::as_str), Some("full"));
        assert_eq!(query.get("cipher").map(String::as_str), Some("chacha"));
        assert_eq!(query.get("sni").map(String::as_str), Some("example.com"));
        assert_eq!(query.get("dial").map(String::as_str), Some("auto"));
        assert_eq!(query.get("rate").map(String::as_str), Some("10"));
        assert_eq!(query.get("etar").map(String::as_str), Some("0"));
        assert!(!query.contains_key("pin"));
        assert!(!query.contains_key("dial4"));
    }

    fn direct_portal_url(morph: bool, certificate: Option<&Path>, key: Option<&Path>) -> Url {
        portal_url(
            "127.0.0.1:2000".parse().unwrap(),
            KEY,
            morph,
            None,
            None,
            &Nw3Out::Direct,
            None,
            None,
            None,
            None,
            None,
            certificate,
            key,
        )
        .unwrap()
    }

    #[test]
    fn ipv6_unspecified_maps_to_nowhere_dual_stack_wildcard() {
        let url = portal_url(
            "[::]:8446".parse().unwrap(),
            KEY,
            true,
            Some(Nw3MorphGrade::Full),
            Some(Nw3MorphCipher::ChaCha),
            &Nw3Out::Direct,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(url.host_str(), Some("*"));
        assert_eq!(url.port(), Some(8446));
        let portal = nowhere::Portal::new(url, nowhere::Logger);
        assert!(portal.is_ok(), "Nowhere Portal 应接受 *:PORT 双栈通配地址");
    }

    #[test]
    fn self_signed_mode_is_used_without_certificate() {
        let url = direct_portal_url(true, None, None);
        assert_eq!(url.scheme(), "portal");
        assert_eq!(url.username(), KEY);
        assert_eq!(url.host_str(), Some("127.0.0.1"));
        assert_eq!(url.port(), Some(2000));
        let query = query(&url);
        assert_eq!(query.get("tls").map(String::as_str), Some("1"));
        assert_eq!(query.get("morph").map(String::as_str), Some("1"));
        assert_eq!(query.get("out").map(String::as_str), Some("direct"));
        assert!(!query.contains_key("crt"));
        assert!(!query.contains_key("key"));
    }

    #[test]
    fn egress_out_is_selected_explicitly() {
        let url = portal_url(
            "127.0.0.1:2000".parse().unwrap(),
            KEY,
            true,
            Some(Nw3MorphGrade::Core),
            Some(Nw3MorphCipher::Aes),
            &Nw3Out::Egress,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let params = query(&url);
        assert_eq!(params.get("out").map(String::as_str), Some("egress"));
        assert_eq!(params.get("grade").map(String::as_str), Some("core"));
        assert_eq!(params.get("cipher").map(String::as_str), Some("aes"));
    }

    #[test]
    fn socks_out_and_dial_options_are_passed_through() {
        let out = Nw3Out::Socks("alice:s3cret@[::1]:1080".into());
        let url = portal_url(
            "127.0.0.1:2000".parse().unwrap(),
            KEY,
            true,
            None,
            None,
            &out,
            None,
            Some("192.0.2.1"),
            None,
            Some(5),
            Some(7),
            None,
            None,
        )
        .unwrap();
        let query = query(&url);
        assert_eq!(
            query.get("out").map(String::as_str),
            Some("alice:s3cret@[::1]:1080")
        );
        assert_eq!(query.get("dial4").map(String::as_str), Some("192.0.2.1"));
        assert_eq!(query.get("rate").map(String::as_str), Some("5"));
        assert_eq!(query.get("etar").map(String::as_str), Some("7"));
        assert!(!query.contains_key("dial"));
    }

    #[test]
    fn socks_out_debug_output_never_leaks_credentials() {
        let out = Nw3Out::Socks("alice:s3cret@127.0.0.1:1080".into());
        let debug = format!("{out:?}");
        assert_eq!(debug, "socks");
        assert!(!debug.contains("alice") && !debug.contains("s3cret"));
    }

    /// 文件名里的字面 `%20` 必须编码成 `%2520`：Nowhere 只解码一次，
    /// 此前会把它当成空格，`run` 时打开一个不存在的路径。
    #[test]
    fn literal_percent_in_certificate_paths_survives_decoding() {
        let url = direct_portal_url(
            false,
            Some(Path::new("/etc/ssl/cert%20literal.pem")),
            Some(Path::new("/etc/ssl/key+plus.pem")),
        );
        assert!(
            url.as_str().contains("crt=/etc/ssl/cert%2520literal.pem"),
            "{url}"
        );
        let query = query(&url);
        assert_eq!(
            query.get("crt").map(String::as_str),
            Some("/etc/ssl/cert%20literal.pem")
        );
        assert_eq!(
            query.get("key").map(String::as_str),
            Some("/etc/ssl/key+plus.pem")
        );
    }

    #[test]
    fn certificate_paths_are_encoded_and_decoded_intact() {
        let url = direct_portal_url(
            false,
            Some(Path::new("/etc/ssl/a b/cert.pem")),
            Some(Path::new("/etc/ssl/a b/key.pem")),
        );
        let query = query(&url);
        assert_eq!(query.get("tls").map(String::as_str), Some("2"));
        assert_eq!(query.get("morph").map(String::as_str), Some("0"));
        assert_eq!(
            query.get("crt").map(String::as_str),
            Some("/etc/ssl/a b/cert.pem")
        );
        assert_eq!(
            query.get("key").map(String::as_str),
            Some("/etc/ssl/a b/key.pem")
        );
    }
}
