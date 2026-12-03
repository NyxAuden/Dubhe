#!/bin/bash
# 对比三家服务端在同负载下的资源开销。
#
# 用法：cmp-res.sh <客户端socks端口> <标签> <轮数> <下载URL>
# 每次下载 N 轮，采样服务端进程的 RSS/FD/线程/CPU。
set -u
CPORT=$1
TAG=$2
ROUNDS=${3:-3}
URL=${4:?需要下载 URL，例如 http://<服务端>:45003/big.bin}

# 服务端进程 PID：按端口反查（各自监听的入站端口）
find_pid_by_port() {
    ss -lntp 2>/dev/null | grep ":$1 " | grep -oE 'pid=[0-9]+' | head -1 | cut -d= -f2
}

case "$TAG" in
    dubhe)    SPID=$(find_pid_by_port 45443);;
    xray)     SPID=$(find_pid_by_port 45453);;
    sing-box) SPID=$(find_pid_by_port 45463);;
    *) echo "unknown tag"; exit 1;;
esac
[ -z "$SPID" ] && { echo "no pid for $TAG"; exit 1; }

read_stat() {
    local pid=$1
    local rss fd thr ticks
    rss=$(awk '/VmRSS/{print $2}' /proc/$pid/status 2>/dev/null)
    thr=$(awk '/Threads/{print $2}' /proc/$pid/status 2>/dev/null)
    fd=$(ls /proc/$pid/fd 2>/dev/null | wc -l)
    ticks=$(awk '{print $14+$15}' /proc/$pid/stat 2>/dev/null)
    echo "$rss $fd $thr $ticks"
}

# 基线（空载）
sleep 1
BASE=$(read_stat "$SPID")
B_RSS=$(echo $BASE | cut -d' ' -f1)
B_FD=$(echo $BASE | cut -d' ' -f2)
B_THR=$(echo $BASE | cut -d' ' -f3)
B_TICKS=$(echo $BASE | cut -d' ' -f4)

TOTAL_BYTES=0
for r in $(seq 1 "$ROUNDS"); do
    SZ=$(curl -s -o /dev/null -w "%{size_download}" \
        --socks5-hostname "127.0.0.1:$CPORT" --max-time 60 "$URL")
    TOTAL_BYTES=$((TOTAL_BYTES + SZ))
done

sleep 1
AFTER=$(read_stat "$SPID")
A_RSS=$(echo $AFTER | cut -d' ' -f1)
A_FD=$(echo $AFTER | cut -d' ' -f2)
A_THR=$(echo $AFTER | cut -d' ' -f3)
A_TICKS=$(echo $AFTER | cut -d' ' -f4)

echo "tag=$TAG pid=$SPID"
echo "bytes=$TOTAL_BYTES"
echo "rss_kb=$B_RSS->$A_RSS"
echo "fd=$B_FD->$A_FD"
echo "threads=$B_THR->$A_THR"
echo "cpu_ticks=$B_TICKS->$A_TICKS (delta=$((A_TICKS - B_TICKS)))"
