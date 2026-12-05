//! 基于 `bytes::BytesMut` 的 16 字节对齐零拷贝 UDP 接收 Slab。

use super::*;

/// 可复用的 UDP 接收 slab（基于 `bytes::BytesMut`）：
/// - `recv_buf` 直接写入未初始化的 `spare_capacity_mut`，避免 `vec![0; 65536]` 零填充；
/// - 正常节奏下上一包 `Bytes` 在下一包前已释放，`BytesMut::reserve` 原位回收整块 slab，
///   实现零堆分配 / 零拷贝；
/// - 高突发积压时，同一块 slab 连续切分多包零拷贝 `Bytes` 共享底层引用计数；
/// - 超限/超预算/畸形包调用 `discard()` 原位回卷，零分配复用同一段缓冲。
pub(crate) struct UdpRecvSlab {
    buf: bytes::BytesMut,
    min_spare: usize,
    slab_cap: usize,
}

impl UdpRecvSlab {
    pub(crate) fn new(max_datagram: usize) -> Self {
        let min_spare = max_datagram.clamp(2048, 65536);
        let slab_cap = min_spare
            .saturating_add(16 * 1024)
            .clamp(64 * 1024, 128 * 1024);
        Self {
            buf: bytes::BytesMut::with_capacity(slab_cap),
            min_spare,
            slab_cap,
        }
    }

    #[cfg(feature = "shadowsocks")]
    pub(crate) fn shared(max_datagram: usize) -> Self {
        let min_spare = max_datagram.clamp(2048, 65536);
        let slab_cap = min_spare.saturating_mul(2).clamp(128 * 1024, 128 * 1024);
        Self {
            buf: bytes::BytesMut::with_capacity(slab_cap),
            min_spare,
            slab_cap,
        }
    }

    #[inline]
    pub(crate) fn ensure_spare(&mut self) {
        self.buf.clear();
        if self.buf.capacity() < self.min_spare + 16 {
            self.buf.reserve(self.slab_cap);
        }
        // 将接收起点按 16 字节对齐，利于 AES-NI / NEON / SIMD 就地加解密。
        let misalign = (self.buf.as_ptr() as usize) & 15;
        if misalign != 0 {
            let pad = 16 - misalign;
            if self.buf.capacity() >= pad + self.min_spare {
                use bytes::BufMut;
                self.buf.put_bytes(0, pad);
                let _ = self.buf.split();
            }
        }
    }

    pub(crate) async fn recv(&mut self, socket: &UdpSocket) -> io::Result<usize> {
        self.ensure_spare();
        socket.recv_buf(&mut self.buf).await
    }

    pub(crate) async fn recv_from(
        &mut self,
        socket: &UdpSocket,
    ) -> io::Result<(usize, SocketAddr)> {
        self.ensure_spare();
        socket.recv_buf_from(&mut self.buf).await
    }

    pub(crate) fn try_recv_from(&mut self, socket: &UdpSocket) -> io::Result<(usize, SocketAddr)> {
        self.ensure_spare();
        socket.try_recv_buf_from(&mut self.buf)
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    #[inline]
    pub(crate) fn discard(&mut self) {
        self.buf.clear();
    }

    #[inline]
    pub(crate) fn take_bytes(&mut self) -> bytes::Bytes {
        self.buf.split().freeze()
    }

    #[inline]
    pub(crate) fn take_bytes_after(&mut self, prefix_len: usize) -> bytes::Bytes {
        let mut frame = self.buf.split().freeze();
        frame.split_off(prefix_len)
    }

    #[cfg(feature = "shadowsocks")]
    #[inline]
    pub(crate) fn take_mut(&mut self) -> bytes::BytesMut {
        self.buf.split()
    }

    #[cfg(feature = "shadowsocks")]
    #[inline]
    pub(crate) fn spare_capacity_mut(&mut self) -> &mut [std::mem::MaybeUninit<u8>] {
        self.buf.spare_capacity_mut()
    }

    #[cfg(feature = "shadowsocks")]
    #[inline]
    pub(crate) unsafe fn advance_mut(&mut self, count: usize) {
        use bytes::BufMut;
        unsafe { self.buf.advance_mut(count) };
    }
}
