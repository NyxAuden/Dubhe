#!/bin/bash
# 完整 TCP 流 + 端口归属，判定 RST 由哪一侧触发。
#
# 判据：RST 的方向与「迟到数据」的方向相反。
#   若 Dubhe 在 FIN 后仍写回显，则 Dubhe→客户端 发数据，客户端→Dubhe 回 RST；
#   若客户端在 FIN 后仍发请求，则反向。
cd /var/tmp/dubhe-interop || exit 1
export REFERENCE_CLIENTS_MANIFEST=/var/tmp/dubhe-ref/reference-clients.json
OUT=/var/tmp/dubhe-interop/catch3.log
CAP=/var/tmp/dubhe-interop/cap3.pcap
PORTS=/var/tmp/dubhe-interop/ports3.txt
: > "$OUT"
: > "$PORTS"

log() { echo "$*" | tee -a "$OUT"; }

log "=== 基线：监听端口归属 ==="
ss -tlnp 2>/dev/null | tee -a "$PORTS" >> "$OUT"

# 完整抓包，保留数据包；限制 snaplen 足够看到 TCP 头
tcpdump -i lo -n -s 128 -w "$CAP" 2>/dev/null &
TCP_PID=$!
sleep 2

log "=== vless_ws x12 ==="
FAILS=0
for i in $(seq 1 12); do
    R=$(./rc2 --ignored mihomo_vless_ws_authentication --test-threads=1 2>&1)
    if echo "$R" | grep -q "1 passed"; then
        log "run$i PASS"
    else
        FAILS=$((FAILS+1))
        log "run$i FAIL"
        echo "$R" | grep -E "exchange (写入失败|读取错误|读取超时)" | head -1 | tee -a "$OUT"
        # 失败瞬间记录连接与归属
        {
            echo "### ss at failure $i"
            ss -tnp 2>/dev/null
            echo "### proc owners"
            for pid in $(pgrep -x dubhe; pgrep -x mihomo; pgrep -f 'rc2 --ignored' | head -2); do
                echo "pid=$pid exe=$(readlink /proc/$pid/exe 2>/dev/null)"
                ls -l /proc/$pid/fd 2>/dev/null | grep socket | head -6
            done
        } >> "$PORTS"
    fi
done

sleep 1
kill $TCP_PID 2>/dev/null
wait $TCP_PID 2>/dev/null

log "FAILS=$FAILS"
log "PCAP=$(stat -c%s "$CAP" 2>/dev/null || echo 0)"

# 提取 RST 与它们前面的数据包
log "=== 所有 RST ==="
tcpdump -r "$CAP" -n -tt 2>/dev/null | grep 'Flags \[R' | head -20 | tee -a "$OUT"

log "=== 每个 RST 前 8 行 ==="
tcpdump -r "$CAP" -n -tt 2>/dev/null | grep -B8 'Flags \[R' | head -80 >> "$OUT"

log DONE
