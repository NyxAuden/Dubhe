#!/bin/bash
# 在使用过程中采集 Dubhe 进程的资源指标。
#
# 采集：RSS、FD、线程数、CPU 时间、内核侧 stats（conns/tcp_flows/uplink/downlink）
# 同时由调用方施压（如下载大文件）。
#
# 用法：watch-res.sh <秒> <输出文件>
set -u
DUR=${1:-60}
OUT=${2:-/var/tmp/wan/res.csv}

PID=$(ss -lntp 2>/dev/null | grep 45443 | grep -oE 'pid=[0-9]+' | head -1 | cut -d= -f2)
[ -z "$PID" ] && { echo "dubhe not running" >&2; exit 1; }

TOKEN="wan-test-token-0123456789"
API="http://127.0.0.1:39299/stats"

echo "t_sec,rss_kb,fds,threads,cpu_ticks,conns,tcp_flows,uplink,downlink" > "$OUT"
START=$(date +%s)
while [ $(( $(date +%s) - START )) -lt "$DUR" ]; do
    T=$(( $(date +%s) - START ))
    RSS=$(awk '/VmRSS/{print $2}' /proc/$PID/status 2>/dev/null)
    FDS=$(ls /proc/$PID/fd 2>/dev/null | wc -l)
    THR=$(awk '/Threads/{print $2}' /proc/$PID/status 2>/dev/null)
    TICKS=$(awk '{print $14+$15}' /proc/$PID/stat 2>/dev/null)
    STATS=$(curl -s --max-time 2 -H "Authorization: Bearer $TOKEN" "$API" 2>/dev/null)
    C=$(echo "$STATS" | python3 -c "import json,sys
try:
    d=json.load(sys.stdin); print(d.get('connections',0),d.get('tcp_flows',0),d.get('uplink',0),d.get('downlink',0))
except Exception: print('0 0 0 0')" 2>/dev/null)
    echo "$T,$RSS,$FDS,$THR,$TICKS,$(echo $C | tr ' ' ',')" >> "$OUT"
    sleep 1
done
echo "samples: $(( $(wc -l < "$OUT") - 1 ))"
