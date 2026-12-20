//! Sudoku SOCKS5 地址编解码、UoT UDP 帧与 Multiplex 多路复用会话。

mod address;
mod mux;
mod uot;

pub(crate) use address::{decode_address, encode_address};
pub(crate) use mux::{MuxSession, serve_mux};
pub(crate) use uot::{encode_uot_datagram, read_uot_datagram, serve_uot};

pub(super) const COALESCE_MAX_BYTES: usize = 64 * 1024;
