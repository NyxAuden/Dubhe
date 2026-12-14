# 上游同步记录：h3-datagram 0.0.3

基线：`vendor/h3-datagram`，版本 0.0.3，MIT。源码随 `vendor/h3` (0.0.9) 与 `vendor/h3-quinn` (0.0.12) 固定 vendored。

原 `0.0.2` 本地补丁修复的 RFC 9297 §2.1 Quarter Stream ID 编码缺陷（`Datagram::encode` 误写全零 varint）已在 upstream `0.0.3` 正式合入并附带 `encode_preserves_quarter_stream_id` 单测，当前 `vendor/h3-datagram` 与上游发布包完全一致、无额外本地修改。
