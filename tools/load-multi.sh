#!/bin/bash
# 多并发 + 多协议的负载生成器。
#
# 用法：load-multi.sh <socks端口> <并发数> <持续秒数> <标签>
# 会在后台起 N 个 curl 循环下载，持续指定时间，输出统计。
set -u
PORT=$1
CONC=$2
DUR=$3
TAG=$4
URL="http://127.0.0.1:45003/big.bin"

END=$(( $(date +%s) + DUR ))
pids=()
for i in $(seq 1 "$CONC"); do
    (
        n=0
        while [ "$(date +%s)" -lt "$END" ]; do
            if curl -s -o /dev/null --max-time 60 \
                --socks5-hostname "127.0.0.1:$PORT" "$URL" 2>/dev/null; then
                n=$((n + 1))
            fi
        done
        echo "$n" > "/tmp/completed-$TAG-$i.txt"
    ) &
    pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done

total=0
for i in $(seq 1 "$CONC"); do
    v=$(cat "/tmp/completed-$TAG-$i.txt" 2>/dev/null || echo 0)
    total=$((total + v))
    rm -f "/tmp/completed-$TAG-$i.txt"
done
echo "tag=$TAG conc=$CONC dur=${DUR}s completed_100MB_files=$total"
