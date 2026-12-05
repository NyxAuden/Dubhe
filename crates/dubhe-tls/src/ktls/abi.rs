use std::io;

use rustls::{ConnectionTrafficSecrets, ProtocolVersion};

/// Linux `<linux/tls.h>` 稳定 UAPI 常量（主机字节序）。
pub const TLS_1_2_VERSION: u16 = 0x0303;
pub const TLS_1_3_VERSION: u16 = 0x0304;
pub const TLS_CIPHER_AES_GCM_128: u16 = 51;
pub const TLS_CIPHER_AES_GCM_256: u16 = 52;
pub const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsCryptoInfo {
    pub version: u16,
    pub cipher_type: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Tls12CryptoInfoAesGcm128 {
    pub info: TlsCryptoInfo,
    pub iv: [u8; 8],
    pub key: [u8; 16],
    pub salt: [u8; 4],
    pub rec_seq: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Tls12CryptoInfoAesGcm256 {
    pub info: TlsCryptoInfo,
    pub iv: [u8; 8],
    pub key: [u8; 32],
    pub salt: [u8; 4],
    pub rec_seq: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Tls12CryptoInfoChacha20Poly1305 {
    pub info: TlsCryptoInfo,
    pub iv: [u8; 12],
    pub key: [u8; 32],
    pub salt: [u8; 0],
    pub rec_seq: [u8; 8],
}

/// 对应 Linux `setsockopt(SOL_TLS, TLS_TX/TLS_RX, ...)` 的密钥结构。
pub enum KtlsCryptoInfo {
    AesGcm128(Tls12CryptoInfoAesGcm128),
    AesGcm256(Tls12CryptoInfoAesGcm256),
    Chacha20Poly1305(Tls12CryptoInfoChacha20Poly1305),
}

impl Drop for KtlsCryptoInfo {
    fn drop(&mut self) {
        // 离开作用域立即擦除栈上密钥材料，避免残留在用户态栈帧中。
        match self {
            Self::AesGcm128(info) => {
                zeroize_bytes(&mut info.key);
                zeroize_bytes(&mut info.iv);
                zeroize_bytes(&mut info.salt);
            }
            Self::AesGcm256(info) => {
                zeroize_bytes(&mut info.key);
                zeroize_bytes(&mut info.iv);
                zeroize_bytes(&mut info.salt);
            }
            Self::Chacha20Poly1305(info) => {
                zeroize_bytes(&mut info.key);
                zeroize_bytes(&mut info.iv);
            }
        }
    }
}

fn zeroize_bytes(bytes: &mut [u8]) {
    for slot in bytes {
        // SAFETY: `slot` 是有效可写的可变引用。
        unsafe { std::ptr::write_volatile(slot, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

impl KtlsCryptoInfo {
    /// 将 rustls 导出的流量密钥转换为 Linux kTLS UAPI 结构。
    pub fn from_rustls(
        version: ProtocolVersion,
        seq: u64,
        secrets: ConnectionTrafficSecrets,
    ) -> io::Result<Self> {
        let tls_version = match version {
            ProtocolVersion::TLSv1_3 => TLS_1_3_VERSION,
            ProtocolVersion::TLSv1_2 => TLS_1_2_VERSION,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "kTLS 仅支持 TLS 1.2 与 TLS 1.3",
                ));
            }
        };
        let rec_seq = seq.to_be_bytes();
        match secrets {
            ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
                let key_slice = key.as_ref();
                let iv_slice = iv.as_ref();
                if key_slice.len() != 16 || iv_slice.len() != 12 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "kTLS AES-128-GCM 密钥或 IV 长度异常",
                    ));
                }
                let mut key_arr = [0u8; 16];
                let mut salt_arr = [0u8; 4];
                let mut iv_arr = [0u8; 8];
                key_arr.copy_from_slice(key_slice);
                salt_arr.copy_from_slice(&iv_slice[..4]);
                iv_arr.copy_from_slice(&iv_slice[4..12]);
                Ok(Self::AesGcm128(Tls12CryptoInfoAesGcm128 {
                    info: TlsCryptoInfo {
                        version: tls_version,
                        cipher_type: TLS_CIPHER_AES_GCM_128,
                    },
                    iv: iv_arr,
                    key: key_arr,
                    salt: salt_arr,
                    rec_seq,
                }))
            }
            ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
                let key_slice = key.as_ref();
                let iv_slice = iv.as_ref();
                if key_slice.len() != 32 || iv_slice.len() != 12 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "kTLS AES-256-GCM 密钥或 IV 长度异常",
                    ));
                }
                let mut key_arr = [0u8; 32];
                let mut salt_arr = [0u8; 4];
                let mut iv_arr = [0u8; 8];
                key_arr.copy_from_slice(key_slice);
                salt_arr.copy_from_slice(&iv_slice[..4]);
                iv_arr.copy_from_slice(&iv_slice[4..12]);
                Ok(Self::AesGcm256(Tls12CryptoInfoAesGcm256 {
                    info: TlsCryptoInfo {
                        version: tls_version,
                        cipher_type: TLS_CIPHER_AES_GCM_256,
                    },
                    iv: iv_arr,
                    key: key_arr,
                    salt: salt_arr,
                    rec_seq,
                }))
            }
            ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
                let key_slice = key.as_ref();
                let iv_slice = iv.as_ref();
                if key_slice.len() != 32 || iv_slice.len() != 12 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "kTLS ChaCha20-Poly1305 密钥或 IV 长度异常",
                    ));
                }
                let mut key_arr = [0u8; 32];
                let mut iv_arr = [0u8; 12];
                key_arr.copy_from_slice(key_slice);
                iv_arr.copy_from_slice(iv_slice);
                Ok(Self::Chacha20Poly1305(Tls12CryptoInfoChacha20Poly1305 {
                    info: TlsCryptoInfo {
                        version: tls_version,
                        cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
                    },
                    iv: iv_arr,
                    key: key_arr,
                    salt: [],
                    rec_seq,
                }))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "当前协商的 TLS 密码套件不支持 kTLS",
            )),
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn as_ptr_and_len(&self) -> (*const libc::c_void, libc::socklen_t) {
        match self {
            Self::AesGcm128(info) => (
                (info as *const Tls12CryptoInfoAesGcm128).cast(),
                std::mem::size_of::<Tls12CryptoInfoAesGcm128>() as libc::socklen_t,
            ),
            Self::AesGcm256(info) => (
                (info as *const Tls12CryptoInfoAesGcm256).cast(),
                std::mem::size_of::<Tls12CryptoInfoAesGcm256>() as libc::socklen_t,
            ),
            Self::Chacha20Poly1305(info) => (
                (info as *const Tls12CryptoInfoChacha20Poly1305).cast(),
                std::mem::size_of::<Tls12CryptoInfoChacha20Poly1305>() as libc::socklen_t,
            ),
        }
    }
}
