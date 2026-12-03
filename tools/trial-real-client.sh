#!/bin/bash
# Trojan/TLS 真实客户端验证（按 docs/trial-boundary.md）。
# 在 VPS 上以 root 编排，Dubhe 与 Xray 都以 nobody 运行。
set -u
cd /var/tmp/dubhe-trial || exit 1

BIN=/var/tmp/dubhe-trial/bin/dubhe
XRAY=/var/tmp/dubhe-trial/bin/xray
SOCKS=127.0.0.1:11080
ALLOW_PORT=35201
DENY_PORT=35202
TROJAN_PORT=18443
PASSWORD="$(head -c 24 /dev/urandom | base64 | tr -d '/+=' | head -c 24)"

mkdir -p cfg log
chmod 777 cfg log bin

echo "=== 0a. 清理上一轮残留 ==="
pkill -f "dubhe-trial/bin/dubhe" 2>/dev/null
pkill -f "dubhe-trial/bin/xray" 2>/dev/null
pkill -f "127.0.0.2.*${ALLOW_PORT:-35201}" 2>/dev/null
sleep 1
for p in $ALLOW_PORT $DENY_PORT $TROJAN_PORT; do
  if ss -lnt 2>/dev/null | grep -q ":$p "; then
    echo "端口 $p 仍被占用，终止："
    ss -lntp 2>/dev/null | grep ":$p "
    exit 1
  fi
done
echo "端口 $ALLOW_PORT/$DENY_PORT/$TROJAN_PORT 均空闲"

echo "=== 0. 生成证书 ==="
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout cfg/key.pem -out cfg/cert.pem -days 1 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
cp cfg/cert.pem cfg/trusted.pem
# 私钥必须 0600（Dubhe 启动时强制）；证书与信任链 644 即可。
chmod 600 cfg/key.pem
chmod 644 cfg/cert.pem cfg/trusted.pem
chown 65534:65534 cfg/key.pem cfg/cert.pem cfg/trusted.pem cfg/server.json cfg/client.json 2>/dev/null || true
ls -l cfg/*.pem
echo "密码: $PASSWORD"

echo "=== 1. 启动允许目标 127.0.0.2:$ALLOW_PORT==="
python3 - "$ALLOW_PORT" > log/allow.log 2>&1 <<'PY' &
import socket, sys, threading
port = int(sys.argv[1])
s = socket.create_server(("127.0.0.2", port))
count = 0
def serve(c):
    try:
        c.recv(4096)
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nALLOW-PROBE\n")
    finally:
        c.close()
while True:
    c, _ = s.accept()
    count += 1
    print(f"accept #{count}", flush=True)
    threading.Thread(target=serve, args=(c,), daemon=True).start()
PY
ALLOW_PID=$!

echo "=== 2. 启动禁止目标 127.0.0.3:$DENY_PORT==="
python3 - "$DENY_PORT" > log/deny.log 2>&1 <<'PY' &
import socket, sys, threading
port = int(sys.argv[1])
s = socket.create_server(("127.0.0.3", port))
count = 0
def serve(c):
    try:
        c.recv(4096)
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nDENY-LEAKED\n")
    finally:
        c.close()
while True:
    c, _ = s.accept()
    count += 1
    print(f"LEAK accept #{count}", flush=True)
    threading.Thread(target=serve, args=(c,), daemon=True).start()
PY
DENY_PID=$!
sleep 1

echo "=== 2a. 校验两个目标均已监听 ==="
for hp in "127.0.0.2:$ALLOW_PORT" "127.0.0.3:$DENY_PORT"; do
  ok=0
  for i in $(seq 1 30); do
    if ss -lnt 2>/dev/null | grep -qF "$hp"; then ok=1; break; fi
    sleep 0.1
  done
  if [ "$ok" -ne 1 ]; then
    echo "目标 $hp 未监听，终止："
    tail -5 log/allow.log log/deny.log 2>/dev/null
    exit 1
  fi
  echo "  $hp listening"
done

echo "=== 3. Dubhe 服务端配置 default reject 只放行 127.0.0.2:35201==="
cat > cfg/server.json <<JSON
{
  "version": 2,
  "inbounds": [{
    "type": "trojan", "tag": "trojan-tls", "listen": "127.0.0.1:${TROJAN_PORT}",
    "users": [{"name":"trial","password":"${PASSWORD}"}],
    "security": {
      "type": "tls",
      "certificate": "/var/tmp/dubhe-trial/cfg/cert.pem",
      "private_key": "/var/tmp/dubhe-trial/cfg/key.pem"
    }
  }],
  "outbounds": [{"type":"direct","tag":"direct"},{"type":"reject","tag":"reject"}],
  "route": {
    "default": "reject",
    "rules": [{
      "inbounds": ["trojan-tls"], "networks": ["tcp"],
      "ip_cidrs": ["127.0.0.2/32"],
      "ports": [{"start": ${ALLOW_PORT}, "end": ${ALLOW_PORT}}],
      "outbound": "direct"
    }]
  }
}
JSON
chmod 644 cfg/server.json

echo "=== 4. 服务端 check ==="
CHECK_OUT=$(setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
  "$BIN" check -c /var/tmp/dubhe-trial/cfg/server.json 2>&1)
CHECK_RC=$?
echo "$CHECK_OUT" | tail -3
echo "CHECK_EXIT=$CHECK_RC"
if [ "$CHECK_RC" -ne 0 ]; then echo "配置检查未通过，终止"; exit 1; fi

echo "=== 5. 启动 Dubhe（nobody）==="
setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
  "$BIN" run -c /var/tmp/dubhe-trial/cfg/server.json > log/server.log 2>&1 &
SRV_PID=$!
sleep 2
if ! kill -0 $SRV_PID 2>/dev/null; then
  echo "服务端启动失败"; tail -5 log/server.log; exit 1
fi
echo "Dubhe PID=$SRV_PID"

echo "=== 6. Xray 客户端配置 SOCKS 到 Trojan 无备用直连==="
cat > cfg/client.json <<JSON
{
  "log": {"loglevel": "warning"},
  "inbounds": [{"protocol":"socks","listen":"127.0.0.1","port":11080}],
  "outbounds": [{
    "protocol": "trojan",
    "settings": {
      "servers": [{"address":"127.0.0.1","port":${TROJAN_PORT},"password":"${PASSWORD}"}]
    },
    "streamSettings": {
      "network": "tcp",
      "security": "tls",
      "tlsSettings": {"serverName":"localhost","allowInsecure":false,
        "certificates":[{"certificateFile":"/var/tmp/dubhe-trial/cfg/trusted.pem","usage":"verify"}]}
    }
  }]
}
JSON
chmod 644 cfg/client.json

echo "=== 7. 启动 Xray（nobody）==="
setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
  "$XRAY" run -c /var/tmp/dubhe-trial/cfg/client.json > log/xray.log 2>&1 &
XRAY_PID=$!
sleep 3

probe() {
  local label="$1" url="$2"
  local before_allow=$(grep -c accept log/allow.log 2>/dev/null || echo 0)
  local before_deny=$(grep -c accept log/deny.log 2>/dev/null || echo 0)
  local out
  out=$(curl -s --max-time 8 --noproxy '' --socks5-hostname "$SOCKS" "$url" 2>&1)
  local rc=$?
  sleep 0.5
  local after_allow=$(grep -c accept log/allow.log 2>/dev/null || echo 0)
  local after_deny=$(grep -c accept log/deny.log 2>/dev/null || echo 0)
  echo "--- $label"
  echo "    curl_rc=$rc body=[$(echo "$out" | tr -d '\r\n' | head -c 60)]"
  echo "    allow_accept: $before_allow -> $after_allow"
  echo "    deny_accept : $before_deny -> $after_deny"
  PROBE_RC=$rc
  PROBE_BODY="$out"
}

echo
echo "=== 8. 探针 1：允许路径 ==="
probe "allow 127.0.0.2:${ALLOW_PORT}" "http://127.0.0.2:${ALLOW_PORT}/probe"
P1_RC=$PROBE_RC; P1_BODY="$PROBE_BODY"

echo
echo "=== 9. 探针 2：被禁目标 ==="
probe "deny 127.0.0.3:${DENY_PORT}" "http://127.0.0.3:${DENY_PORT}/probe"
P2_RC=$PROBE_RC; P2_BODY="$PROBE_BODY"

echo
echo "=== 10. 探针 3：错密钥 ==="
kill $XRAY_PID 2>/dev/null; wait $XRAY_PID 2>/dev/null
sed -i "s/\"password\":\"${PASSWORD}\"/\"password\":\"wrong-${PASSWORD}\"/" cfg/client.json
setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
  "$XRAY" run -c /var/tmp/dubhe-trial/cfg/client.json > log/xray-wrong.log 2>&1 &
XRAY2_PID=$!
sleep 3
probe "wrong-password 127.0.0.2:${ALLOW_PORT}" "http://127.0.0.2:${ALLOW_PORT}/probe"
P3_RC=$PROBE_RC; P3_BODY="$PROBE_BODY"

echo
echo "=== 11. 结果判定 ==="
echo "P1(allow)  rc=$P1_RC  body_has_ALLOW=$(echo "$P1_BODY" | grep -c ALLOW-PROBE || true)"
echo "P2(deny)   rc=$P2_RC   deny_leaked=$(grep -c LEAK log/deny.log 2>/dev/null || echo 0)"
echo "P3(wrong)  rc=$P3_RC"
echo
echo "=== 12. 清理 ==="
kill $XRAY2_PID $SRV_PID $ALLOW_PID $DENY_PID 2>/dev/null
wait 2>/dev/null
echo "deny.log 全文:"
cat log/deny.log
echo "allow.log accept 数: $(grep -c accept log/allow.log 2>/dev/null || echo 0)"
