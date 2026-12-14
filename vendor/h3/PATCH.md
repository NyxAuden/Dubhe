# Local patch on h3 0.0.9 (MIT)

Upstream `h3 0.0.9` already includes the `RequestResolver` `Arc<RequestEnd>` drop fix.
The only remaining local addition is a minimal read-only accessor exposing the underlying QUIC
stream handle so XHTTP HTTP/3 handlers can observe peer `STOP_SENDING` / reset cancellation
without breaking the HTTP/3 framing state machine:

1. `src/stream.rs`: `RequestStream::quic_stream(&self) -> &S`
2. `src/server/stream.rs`: `RequestStream::quic_stream(&self) -> &S`
