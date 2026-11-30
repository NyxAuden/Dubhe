#!/bin/bash
# 完整抓包 + 端口归属，定位 RST 前那笔「迟到数据」由谁发出。
cd /var/tmp/dubhe-interop || exit 1
export REFERENCE_CLIENTS_MANIFEST=/var/tmp/dubhe-ref/reference-clients.json
OUT=/var/tmp/dubhe-interop/catch2.log
CAP=/tmp/full.pcap
PORTS=/var/tmp/dubhe-interop/ports.txt
: > "$OUT"
: > "$PORTS"

# 抓完整回环 TCP（不过滤 flags，保留数据包）
tcpdump -i lo -n -s 256 -w "$CAP" 2>/dev/null &
TCPDUMP_PID=$!
sleep 2

echo "=== vless_ws x10 ===" >> "$OUT"
FAILS=0
for i in $(seq 1 10); do
    R=$(./rc2 --ignored mihomo_vless_ws_authentication --test-threads=1 2>&1)
    if echo "$R" | grep -q "1 passed"; then
        echo "run$i PASS" >> "$OUT"
    else
        FAILS=$((FAILS+1))
        echo "run$i FAIL" >> "$OUT"
        echo "$R" | grep -E "exchange (写入失败|读取错误|读取超时)" | head -2 >> "$OUT"
        # 记录当前所有 socket 与进程的对应
        echo "--- ss at failure $i ---" >> "$PORTS"
        ss -tnp 2>/dev/null >> "$PORTS"
        # 标记失败时间点（相对 pcap）
        date +"FAIL_AT %H:%M:%S.%N" >> "$PORTS"
    fi
done

sleep 1
kill $TCPDUMP_PID 2>/dev/null
wait $TCPDUMP_PID 2>/dev/null

echo "FAILS=$FAILS" >> "$OUT"
PCAP_SIZE=$(stat -c%s "$CAP" 2>/dev/null || echo 0)
echo "PCAP_SIZE=$PCAP_SIZE" >> "$OUT"

# 从 pcap 中提取三次握手、数据、FIN、RST 的时间线（带包长度）
echo "=== 关键事件时间线（前 200 行）===" >> "$OUT"
tcpdump -r "$CAP" -n -tt 2>/dev/null | grep -E "Flags \[(S|P|F|R)" | head -200 >> "$OUT"

echo DONE >> "$OUT"
