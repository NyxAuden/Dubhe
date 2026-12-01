#!/bin/bash
# 互通失败分型：把「TCP 未完成」「TCP 完成但后续失败」「通过」分开，
# 并保留服务端 connection_closed 的原因（需 DUBHE_TEST_LOG）。
#
# 判据：
#   1 passed                                  → PASS
#   有 `end: tcp echo`                        → FAIL-after-tcp（TCP 回显成功）
#   无 `end: tcp echo`                        → FAIL-in-tcp（TCP 回显未完成）
#
# 同时记录：
#   [stats] tcp-echo up+/down+   服务端在该阶段记账的字节（50ms 窗口后采样）
#   [relay] ...                  中继内部的搬运量与耗时
#   connection_closed reason=    服务端主动关闭连接的原因（仅 debug 级可见）
cd /var/tmp/dubhe-interop || exit 1
export REFERENCE_CLIENTS_MANIFEST=/var/tmp/dubhe-ref/reference-clients.json

BIN=${1:-./rcH}
RUNS=${2:-20}
PROTO=${3:-mihomo_vless_ws_authentication}
OUT=/var/tmp/dubhe-interop/types-$(date +%H%M%S).log
: > "$OUT"

declare -A COUNT
for i in $(seq 1 "$RUNS"); do
    R=$("$BIN" --ignored "$PROTO" --test-threads=1 --nocapture 2>&1)

    if echo "$R" | grep -q "1 passed"; then
        KIND="PASS"
    elif echo "$R" | grep -q "end: tcp echo"; then
        KIND="FAIL-after-tcp"
    else
        KIND="FAIL-in-tcp"
    fi
    COUNT[$KIND]=$(( ${COUNT[$KIND]:-0} + 1 ))

    {
        echo "=== run$i $KIND"
        echo "$R" | grep -E "\[stats\] (socks|tcp-echo|udp)" | sed 's/^/    /'
        echo "$R" | grep -E "\[relay\]" | head -2 | sed 's/^/    /'
        # 服务端关闭原因：DUBHE_TEST_LOG=debug 时才存在
        echo "$R" | grep -oE "connection_closed[^\"]*inbound=[a-z0-9-]+[^\"]*reason=[A-Za-z]+" \
            | head -4 | sed 's/^/    CLOSED /'
        ERR=$(echo "$R" | grep -oE "exchange (写入失败|读取错误|读取超时)[^\\n]*" | head -1)
        [ -n "$ERR" ] && echo "    $ERR"
    } >> "$OUT"
done

{
    echo
    echo "=== 分型统计（${RUNS} 次，${PROTO}）==="
    for k in "${!COUNT[@]}"; do echo "  $k = ${COUNT[$k]}"; done
    echo "日志: $OUT"
} | tee -a "$OUT"
