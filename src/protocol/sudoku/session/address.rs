//! SOCKS5 地址编解码（IPv4-mapped IPv6 自动规范化为 IPv4）。

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use crate::session::{Host, Target};

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
pub(super) const MAX_SOCKS5_ADDR_LEN: usize = 1 + 1 + 255 + 2;

fn push_ip(out: &mut Vec<u8>, ip: IpAddr) {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&v6.octets());
        }
    }
}

/// 将 `Target` 编码为 SOCKS5 地址字节（IPv4-mapped IPv6 自动规范化为 IPv4）。
pub(crate) fn encode_address(target: &Target) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(32);
    match &target.host {
        Host::Ip(ip) => push_ip(&mut out, *ip),
        Host::Domain(domain) => {
            if let Ok(ip) = domain.parse::<IpAddr>() {
                push_ip(&mut out, ip);
            } else {
                let bytes = domain.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "domain length invalid",
                    ));
                }
                out.push(ATYP_DOMAIN);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
            }
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    Ok(out)
}

/// 从字节流前缀解析 SOCKS5 地址为 `Target`（忽略后续多余字节）。
pub(crate) fn decode_address(buf: &[u8]) -> io::Result<Target> {
    if buf.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty address",
        ));
    }
    match buf[0] {
        ATYP_IPV4 => {
            if buf.len() < 7 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short ipv4 address",
                ));
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok(Target {
                host: Host::Ip(IpAddr::V4(ip)),
                port,
            })
        }
        ATYP_IPV6 => {
            if buf.len() < 19 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short ipv6 address",
                ));
            }
            let octets: [u8; 16] = buf[1..17]
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad ipv6"))?;
            let ip = IpAddr::V6(Ipv6Addr::from(octets)).to_canonical();
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok(Target {
                host: Host::Ip(ip),
                port,
            })
        }
        ATYP_DOMAIN => {
            if buf.len() < 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short domain length",
                ));
            }
            let len = buf[1] as usize;
            if buf.len() < 2 + len + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short domain address",
                ));
            }
            let host_str = std::str::from_utf8(&buf[2..2 + len])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 domain"))?;
            let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
            let host = match host_str.parse::<IpAddr>() {
                Ok(ip) => Host::Ip(ip.to_canonical()),
                Err(_) => Host::Domain(host_str.to_owned()),
            };
            Ok(Target { host, port })
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid address type: {other}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_roundtrip_and_canonicalization() {
        let v4 = Target {
            host: Host::Ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            port: 53,
        };
        let enc_v4 = encode_address(&v4).unwrap();
        assert_eq!(decode_address(&enc_v4).unwrap(), v4);

        let mapped = Target {
            host: Host::Ip(IpAddr::V6("::ffff:192.0.2.1".parse().unwrap())),
            port: 443,
        };
        let enc_mapped = encode_address(&mapped).unwrap();
        assert_eq!(enc_mapped[0], ATYP_IPV4);
        assert_eq!(
            decode_address(&enc_mapped).unwrap(),
            Target {
                host: Host::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                port: 443,
            }
        );

        let domain = Target {
            host: Host::Domain("example.com".to_owned()),
            port: 80,
        };
        let enc_dom = encode_address(&domain).unwrap();
        assert_eq!(decode_address(&enc_dom).unwrap(), domain);

        assert!(decode_address(&[]).is_err());
        assert!(decode_address(&[ATYP_IPV4, 1, 2]).is_err());
        assert!(decode_address(&[ATYP_IPV6, 1, 2]).is_err());
        assert!(decode_address(&[ATYP_DOMAIN, 5, b'a']).is_err());
    }
}
