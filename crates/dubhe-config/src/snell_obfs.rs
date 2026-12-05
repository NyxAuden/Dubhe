//! Snell HTTP/TLS obfs 模式与静态参数校验（协议无关）。

use std::io;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    None,
    Http,
    Tls,
}

impl Mode {
    pub fn parse(name: Option<&str>) -> io::Result<Self> {
        match name.unwrap_or("none").to_ascii_lowercase().as_str() {
            "" | "none" => Ok(Self::None),
            "http" => Ok(Self::Http),
            "tls" => Ok(Self::Tls),
            _ => Err(invalid_input("Snell obfs_mode仅支持none/http/tls")),
        }
    }
}

pub fn validate(
    version: u8,
    name: Option<&str>,
    host: Option<&str>,
    uri: Option<&str>,
) -> io::Result<Mode> {
    let mode = Mode::parse(name)?;
    if version == 6 && mode != Mode::None {
        return Err(invalid_input("Snell v6不提供HTTP/TLS obfs"));
    }
    if mode == Mode::None && (host.is_some() || uri.is_some()) {
        return Err(invalid_input("未启用Snell obfs不得配置host/uri"));
    }
    if mode != Mode::Http && uri.is_some() {
        return Err(invalid_input("obfs_uri仅适用于HTTP obfs"));
    }
    if host.is_some_and(|value| {
        value.is_empty()
            || value.len() > 253
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'/' | b'\\'))
    }) {
        return Err(invalid_input(
            "Snell obfs_host必须是有界可见ASCII，不能注入头部",
        ));
    }
    if uri.is_some_and(|value| {
        !value.starts_with('/')
            || value.len() > 1024
            || !value.bytes().all(|byte| byte.is_ascii_graphic())
    }) {
        return Err(invalid_input("Snell HTTP obfs_uri无效"));
    }
    Ok(mode)
}

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
