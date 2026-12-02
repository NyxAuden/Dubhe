#!/bin/bash
# 真实 WAN 测试：第二台做 Dubhe 服务端，第一台做客户端与目标。
#
# 拓扑：
#   第一台(iperf/curl) --WAN 217ms--> 第二台(Dubhe) --loopback--> 目标
#
# 目的不是「跑分」，而是回答回环测不出的问题：
#   - 217ms RTT 下吞吐保留多少（BDP 效应）
#   - 代理引入的额外延迟（相对直连）
#   - 高 RTT 下握手能否成立（是否有隐藏的短超时）
set -u
SRV=185.93.70.141
CLI=151.242.11.157
SSH_S=/tmp/dubhe2-ssh-dir.txt
SSH_C=/tmp/dubhe-ssh-dir.txt

S2="$(cat $SSH_S)/c"
S1="$(cat $SSH_C)/c"
r2() { /usr/bin/ssh -F /dev/null -S "$S2" -o BatchMode=yes -o ServerAliveInterval=10 root@$SRV "$@"; }
r1() { /usr/bin/ssh -F /dev/null -S "$S1" -o BatchMode=yes -o ServerAliveInterval=10 root@$CLI "$@"; }

echo "==== 1) 直连基线（无代理）===="
r1 'setsid iperf3 -s -p 5201 -D 2>/dev/null; sleep 1' >/dev/null 2>&1
r2 'iperf3 -c 151.242.11.157 -p 5201 -t 8 -J 2>/dev/null' | python3 -c "
import json,sys
d=json.load(sys.stdin)
e=d['end']
print('  直连 c2s: %.1f Mbit/s  retr=%d' % (e['sum_sent']['bits_per_second']/1e6, e['sum_sent'].get('retransmits',0)))
"

echo
echo "==== 2) 启动 Dubhe（socks5 入站 + direct 出站）===="
r2 'pkill -f "[w]an/dubhe run" 2>/dev/null; sleep 0.5
cat > /var/tmp/wan/cfg.json <<JSON
{
  "version": 1,
  "api": {"listen": "127.0.0.1:39199", "token": "wan-token"},
  "inbounds": [{"type":"socks5","tag":"in","listen":"0.0.0.0:21080"}],
  "outbounds": [{"type":"direct","tag":"direct"}],
  "route": {"default":"direct"}
}
JSON
cd /var/tmp/wan && setsid nohup ./dubhe run -c cfg.json > srv.log 2>&1 < /dev/null &
sleep 3
ss -lntp | grep 21080 | head -1'

echo
echo "==== 3) 经 Dubhe 的首字节延迟（相对直连）===="
r2 'for i in 1 2 3; do
  curl -s -o /dev/null -w "  direct ttfb=%{time_connect}s total=%{time_total}s\n" --max-time 10 http://127.0.0.1:5201/ 2>/dev/null || true
done' >/dev/null

r1 'for i in 1 2 3; do
  curl -s -o /dev/null -w "  via-dubhe connect=%{time_connect}s total=%{time_total}s code=%{http_code}\n" --max-time 15 -x socks5h://185.93.70.141:21080 http://127.0.0.1:5201/ 2>/dev/null || echo "  via-dubhe failed"
done'

echo
echo "==== 4) 经 Dubhe 的吞吐（目标在第一台）===="
r1 'pkill -f "[i]perf3 -s" 2>/dev/null; sleep 0.5; setsid iperf3 -s -p 5301 -D 2>/dev/null; sleep 1'
r2 'iperf3 -c 127.0.0.1 -p 5301 --socks5 127.0.0.1:21080 -t 8 -J 2>/dev/null' | python3 -c "
import json,sys
try:
    d=json.load(sys.stdin); e=d['end']
    print('  经Dubhe c2s: %.1f Mbit/s retr=%d' % (e['sum_sent']['bits_per_second']/1e6, e['sum_sent'].get('retransmits',0)))
except Exception as ex:
    print('  经Dubhe 测试失败:', ex)
" 2>/dev/null || echo "  (本机 iperf3 不支持 --socks5，改用 Python)"

echo
echo "==== 5) Dubhe 侧统计 ===="
r2 'curl -s -H "Authorization: Bearer wan-token" http://127.0.0.1:39199/stats 2>/dev/null | head -c 300'
echo
