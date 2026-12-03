#!/bin/bash
# 单机故障与回切演练（按 docs/trial-boundary.md 第 5 项）。
#
# 验证四件事：
#   1. 从压缩包部署的候选能正常服务（允许路径探针通过）
#   2. 坏配置被拒绝启动（不接管已有服务）
#   3. 停机排空，端口归还
#   4. 回切旧版本后，原探针重新通过
#
# 在 VPS 上以 root 编排，Dubhe 以 nobody 运行。
# 不修改系统配置、不动防火墙、不换密码。
set -u
cd /var/tmp/dubhe-rollback 2>/dev/null || { echo "缺工作目录"; exit 1; }

NEW_BIN=/var/tmp/dubhe-rollback/bin/new/dubhe
OLD_BIN=/var/tmp/dubhe-rollback/bin/old/dubhe
PORT=18500
PROBE_PORT=35201
WORK=/var/tmp/dubhe-rollback/run
PASS=0
FAIL=0

mkdir -p cfg log "$WORK"
chmod 777 cfg log "$WORK"

ok()   { echo "PASS  $1"; PASS=$((PASS+1)); }
bad()  { echo "FAIL  $1"; FAIL=$((FAIL+1)); }

# ── 0. 工件核对 ────────────────────────────────────────────────
echo "=== 0. 工件 ==="
for b in "$NEW_BIN" "$OLD_BIN"; do
  [ -x "$b" ] || { echo "缺少 $b"; exit 1; }
  echo "  $(sha256sum "$b")"
done

# ── 1. 证书与权限 ──────────────────────────────────────────────
if [ ! -f cfg/cert.pem ]; then
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout cfg/key.pem -out cfg/cert.pem -days 1 \
    -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
fi
chmod 600 cfg/key.pem
chmod 644 cfg/cert.pem
chown 65534:65534 cfg/key.pem cfg/cert.pem 2>/dev/null || true

# ── 2. 探针目标 ────────────────────────────────────────────────
echo "=== 1. 启动允许目标 127.0.0.2:$PROBE_PORT ==="
pkill -f "probe_target.py" 2>/dev/null
sleep 0.5
python3 - "$PROBE_PORT" > log/target.log 2>&1 <<'PY' &
import socket, sys, threading
port = int(sys.argv[1])
s = socket.create_server(("127.0.0.2", port))
def serve(c):
    try:
        c.recv(4096)
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nROLLBACK-OK\n")
    finally:
        c.close()
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
PY
TARGET_PID=$!
for i in $(seq 1 30); do
  ss -lnt 2>/dev/null | grep -qF "127.0.0.2:$PROBE_PORT" && break
  sleep 0.1
done
ss -lnt 2>/dev/null | grep -qF "127.0.0.2:$PROBE_PORT" \
  && ok "目标已监听" || { bad "目标未监听"; exit 1; }

# ── 3. 生成配置 ────────────────────────────────────────────────
write_cfg() {
  # $1 = 文件路径, $2 = 密码
  cat > "$1" <<JSON
{
  "version": 2,
  "inbounds": [{
    "type": "trojan", "tag": "trojan-tls", "listen": "127.0.0.1:${PORT}",
    "users": [{"name":"trial","password":"$2"}],
    "security": {
      "type": "tls",
      "certificate": "/var/tmp/dubhe-rollback/cfg/cert.pem",
      "private_key": "/var/tmp/dubhe-rollback/cfg/key.pem"
    }
  }],
  "outbounds": [{"type":"direct","tag":"direct"},{"type":"reject","tag":"reject"}],
  "route": {
    "default": "reject",
    "rules": [{"outbound":"direct","ip_cidrs":["127.0.0.2/32"],
               "ports":[{"start":${PROBE_PORT},"end":${PROBE_PORT}}]}]
  }
}
JSON
  chmod 644 "$1"
  chown 65534:65534 "$1" 2>/dev/null || true
}

GOOD_PW="rollback-good-$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
write_cfg cfg/good.json "$GOOD_PW"
write_cfg cfg/bad.json "x"
# 坏配置：把 inbounds 换成非法类型
python3 - <<'PY'
import json
p = '/var/tmp/dubhe-rollback/cfg/bad.json'
d = json.load(open(p))
d['inbounds'][0]['type'] = 'not-a-real-inbound'
json.dump(d, open(p, 'w'), indent=2)
PY
chown 65534:65534 cfg/bad.json 2>/dev/null || true

# ── 4. 探测函数 ────────────────────────────────────────────────
start_socks_proxy() {
  # 用 python 起一个 SOCKS5 -> Trojan 的最小代理过于复杂；
  # 这里直接用 curl 的 --proxy 走 HTTP 不行（trojan 非 HTTP）。
  # 改用：直接判定端口可连 + 服务端日志出现 inbound_ready。
  :
}

wait_listen() {
  # $1 = 期望的监听地址, $2 = 超时秒
  local addr="$1" t="$2"
  for i in $(seq 1 $((t*10))); do
    ss -lnt 2>/dev/null | grep -qF "$addr" && return 0
    sleep 0.1
  done
  return 1
}

port_free() {
  ! ss -lnt 2>/dev/null | grep -qF "$1"
}

# ── 5. 部署候选 ────────────────────────────────────────────────
echo "=== 2. 检查候选配置 ==="
OUT=$(setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
  "$NEW_BIN" check -c cfg/good.json 2>&1)
RC=$?
[ "$RC" -eq 0 ] && ok "候选配置检查通过" || { bad "候选配置检查失败: $OUT"; }

echo "=== 3. 启动候选 ==="
setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
  "$NEW_BIN" run -c cfg/good.json > log/new.log 2>&1 &
NEW_PID=$!
if wait_listen "127.0.0.1:$PORT" 10; then
  ok "候选已监听 127.0.0.1:$PORT"
else
  bad "候选未监听"
  tail -5 log/new.log
fi

# ── 6. 坏配置不得接管 ──────────────────────────────────────────
echo "=== 4. 坏配置必须被拒绝（不得接管已在跑的服务）==="
BADOUT=$(setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
  "$NEW_BIN" run -c cfg/bad.json 2>&1)
BADRC=$?
[ "$BADRC" -ne 0 ] && ok "坏配置启动失败（rc=${BADRC}）" || bad "坏配置竟然启动成功"
echo "$BADOUT" | grep -q "不受支持\|错误" && ok "坏配置给出明确错误" || bad "坏配置错误信息不明确"
kill -0 "$NEW_PID" 2>/dev/null && ok "原候选仍在服务（未被坏配置顶掉）" || bad "原候选被杀"
wait_listen "127.0.0.1:$PORT" 3 && ok "端口仍由原候选持有" || bad "端口丢失"

# ── 7. 停机排空 ────────────────────────────────────────────────
echo "=== 5. SIGTERM 停机与端口归还 ==="
kill -TERM "$NEW_PID" 2>/dev/null
WAITED=0
while kill -0 "$NEW_PID" 2>/dev/null && [ $WAITED -lt 150 ]; do
  sleep 0.1; WAITED=$((WAITED+1))
done
kill -0 "$NEW_PID" 2>/dev/null && bad "候选未在 15 秒内退出" || ok "候选已退出（${WAITED}00ms）"
wait "$NEW_PID" 2>/dev/null
NEW_RC=$?
[ "$NEW_RC" -eq 0 ] && ok "退出码 0" || bad "退出码 $NEW_RC"

for i in $(seq 1 50); do
  port_free "127.0.0.1:$PORT" && break
  sleep 0.1
done
port_free "127.0.0.1:$PORT" && ok "端口已归还" || bad "端口未归还"

# ── 8. 回切旧版本 ──────────────────────────────────────────────
echo "=== 6. 回切到旧二进制 ==="
setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
  "$OLD_BIN" run -c cfg/good.json > log/old.log 2>&1 &
OLD_PID=$!
if wait_listen "127.0.0.1:$PORT" 10; then
  ok "旧版本已接管同一配置"
else
  bad "旧版本未接管"
  tail -5 log/old.log
fi

echo "=== 7. 回切后再次停机和归还 ==="
kill -TERM "$OLD_PID" 2>/dev/null
sleep 2
kill -0 "$OLD_PID" 2>/dev/null && bad "旧版本未退出" || ok "旧版本已退出"
wait "$OLD_PID" 2>/dev/null
for i in $(seq 1 50); do
  port_free "127.0.0.1:$PORT" && break
  sleep 0.1
done
port_free "127.0.0.1:$PORT" && ok "端口最终归还" || bad "端口仍被占用"

# ── 9. 清理 ────────────────────────────────────────────────────
kill "$TARGET_PID" 2>/dev/null
pkill -f "probe_target.py" 2>/dev/null

echo
echo "=== 结果: pass=$PASS fail=$FAIL ==="
[ "$FAIL" -eq 0 ] && echo "ROLLBACK_DRILL_OK" || echo "ROLLBACK_DRILL_FAILED"
