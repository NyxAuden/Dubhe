#!/bin/bash
# 抓 vless_ws 失败时的 RST/FIN，判断断开由哪一侧发起。
cd /var/tmp/dubhe-interop || exit 1
export REFERENCE_CLIENTS_MANIFEST=/var/tmp/dubhe-ref/reference-clients.json
OUT=/var/tmp/dubhe-interop/catch.log
CAP=/tmp/rst.pcap.txt
: > "$OUT"

# 只抓 RST 与 FIN（tcpdump 的 tcp-flags 语法避免 shell 转义问题）
tcpdump -i lo -n -l -v 'tcp[13] & 5 != 0' > "$CAP" 2>/dev/null &
TCPDUMP_PID=$!
sleep 2

echo "=== vless_ws x8 ===" >> "$OUT"
FAILS=0
for i in $(seq 1 8); do
    R=$(./rc2 --ignored mihomo_vless_ws_authentication --test-threads=1 2>&1)
    if echo "$R" | grep -q "1 passed"; then
        echo "run$i PASS" >> "$OUT"
    else
        FAILS=$((FAILS+1))
        echo "run$i FAIL" >> "$OUT"
        echo "$R" | grep -E "exchange (写入失败|读取错误|读取超时)" | head -2 >> "$OUT"
        cp "$CAP" "/var/tmp/dubhe-interop/rst-at-failure-$i.txt" 2>/dev/null
        echo "--- 该次失败时的 RST/FIN ---" >> "$OUT"
        tail -30 "$CAP" >> "$OUT"
    fi
done

sleep 1
kill $TCPDUMP_PID 2>/dev/null
wait $TCPDUMP_PID 2>/dev/null
echo "=== 全程 RST/FIN（尾 60 行）===" >> "$OUT"
tail -60 "$CAP" >> "$OUT"
echo "FAILS=$FAILS" >> "$OUT"
echo DONE >> "$OUT"
