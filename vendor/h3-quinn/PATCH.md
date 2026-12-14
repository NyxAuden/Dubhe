# 本地补丁：h3-quinn 0.0.12

基线：`vendor/h3-quinn`，版本 0.0.12，MIT（配套 `vendor/h3 0.0.9`、`vendor/h3-datagram 0.0.3`）。

## 修改内容

- 原 `0.0.10` 中 `RecvStream::stop_sending` 对 `self.stream.as_mut().unwrap()` 的 panic 修复已由上游 `0.0.12`（`pending_stop: Option<VarInt>`）正式吸收。
- 保留最小加性取消观测钩子：`BidiStream::stopped(&self)` 与 `SendStream::stopped(&self)`（配合 `vendor/h3` 的 `RequestStream::quic_stream()`），供 XHTTP H3 在无业务写入时立即感知 Quinn 的 `STOP_SENDING` 并回收请求。
- `Cargo.toml` 中 `h3` / `h3-datagram` 指向同仓库 `../h3` 与 `../h3-datagram`。
