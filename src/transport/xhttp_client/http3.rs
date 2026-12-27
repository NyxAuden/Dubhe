//! XHTTP 客户端 HTTP/3 承载适配器。

use super::*;

pub(super) type H3Sender = h3::client::SendRequest<OpenStreams, Bytes>;

#[derive(Clone)]
pub(super) struct H3Client {
    pub(super) sender: H3Sender,
}

pub(super) async fn h3_handshake(
    connection: quinn::Connection,
    label: &str,
) -> io::Result<(
    h3::client::Connection<h3_quinn::Connection, Bytes>,
    H3Client,
)> {
    let handshake = connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{label}缺少真实TLS握手信息"),
            )
        })?;
    if handshake.protocol.as_deref() != Some(b"h3".as_slice()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{label}协商ALPN不是h3"),
        ));
    }
    let mut builder = h3::client::builder();
    builder.max_field_section_size(MAX_HEAD as u64);
    let (driver, sender) = bounded(async {
        builder
            .build::<_, OpenStreams, Bytes>(h3_quinn::Connection::new(connection))
            .await
            .map_err(h3_error)
    })
    .await?;
    Ok((driver, H3Client { sender }))
}

impl HxClient for H3Client {
    const LABEL: &'static str = "XHTTP/3";
    const UPLOAD_LABEL: &'static str = "XHTTP/3上行";
    const DOWNLINK_LABEL: &'static str = "XHTTP/3下行";

    type Send = RequestStream<H3SendStream<Bytes>, Bytes>;
    type Recv = RequestStream<H3RecvStream, Bytes>;
    type RespHandle = RequestStream<H3RecvStream, Bytes>;

    fn into_keepalive(self) -> KeepAlive {
        KeepAlive::H3(self.sender)
    }

    async fn open(
        &mut self,
        method: Method,
        options: &ClientOptions,
        session: Option<&str>,
        seq: Option<u64>,
        end_stream: bool,
    ) -> io::Result<(Self::RespHandle, Self::Send)> {
        let request = http_request(method, options, session, seq, true)?;
        let stream =
            bounded(async { self.sender.send_request(request).await.map_err(h3_error) }).await?;
        let (mut send, recv) = stream.split();
        if end_stream {
            bounded(async { send.finish().await.map_err(h3_error) }).await?;
        }
        Ok((recv, send))
    }

    async fn wait_response(mut handle: Self::RespHandle) -> io::Result<(StatusCode, Self::Recv)> {
        let response = handle.recv_response().await.map_err(h3_error)?;
        Ok((response.status(), handle))
    }

    async fn send_chunk(&self, send: &mut Self::Send, data: Vec<u8>) -> io::Result<()> {
        // vendor 的 send_data 会 poll_ready 到整个帧已写入 Quinn，非仅本地排队。
        send.send_data(Bytes::from(data)).await.map_err(h3_error)
    }

    async fn end_send(&self, send: &mut Self::Send) -> io::Result<()> {
        send.finish().await.map_err(h3_error)
    }

    async fn recv_chunk(recv: &mut Self::Recv) -> io::Result<Option<Bytes>> {
        // 放行标准 HTTP/3 >64 KiB DATA 帧（下游 `hx_download` 会按 `MAX_BLOCK` 分片），
        // 仅保留 4 MiB 单块上界防恶意超大帧 OOM。
        const MAX_H3_DATA_CHUNK: usize = 4 * 1024 * 1024;
        match recv.recv_data().await.map_err(h3_error)? {
            Some(mut next) => {
                let size = next.remaining();
                if size > MAX_H3_DATA_CHUNK {
                    return Err(invalid("XHTTP/3下行块过大"));
                }
                Ok(Some(next.copy_to_bytes(size)))
            }
            None => Ok(None),
        }
    }

    async fn drain_post(stream: &mut Self::Recv) -> io::Result<()> {
        let mut total = 0usize;
        while let Some(chunk) = stream.recv_data().await.map_err(h3_error)? {
            total += chunk.remaining();
            if total > MAX_POST_RESPONSE {
                return Err(invalid("XHTTP上行响应体过大"));
            }
        }
        stream.recv_trailers().await.map_err(h3_error)?;
        Ok(())
    }
}
