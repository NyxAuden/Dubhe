#!/usr/bin/env python3
"""Dubhe 两小时低负载 soak 驱动。

只用标准库。按 docs 里的方案：固定低负载下验证资源回收与服务连续性。

时间表（同一服务进程 ready 为 00:00，区间左闭右开）：
  00-05 预热业务 / 05-10 预热排空（末 2 分钟作基线）
  10-30 业务1 / 30-35 排空1
  35-55 业务2 / 55-60 排空2
  60-80 业务3 / 80-85 排空3
  85-105 业务4 / 105-110 排空4
  110-120 允许回显 + 拒绝探针，120 分钟发 SIGTERM

用法：
  soak.py --bin PATH --minutes 4 --out DIR      # 校准短跑
  soak.py --bin PATH --minutes 120 --out DIR    # 正式
"""

import argparse
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import time

SOCKS_PORT = 31081
# 目标地址可用环境变量覆盖：macOS 默认只绑定 127.0.0.1，
# Linux 上 127.0.0.0/8 整段可用，所以正式运行用 127.0.0.2/127.0.0.3。
ALLOW_HOST = os.environ.get("SOAK_ALLOW_HOST", "127.0.0.2")
ALLOW_PORT = int(os.environ.get("SOAK_ALLOW_PORT", "35201"))
DENY_HOST = os.environ.get("SOAK_DENY_HOST", "127.0.0.3")
DENY_PORT = int(os.environ.get("SOAK_DENY_PORT", "35201"))
API_PORT = 31082
API_TOKEN = "0123456789abcdef"

SHORT_PER_SEC = 1
SHORT_PAYLOAD = 256
LONG_INTERVAL = 5.0
LONG_PAYLOAD = 1024
OP_TIMEOUT = 5.0
SAMPLE_INTERVAL = 30.0


def now():
    return time.monotonic()


def log(events, msg):
    line = "%s %s" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), msg)
    events.write(line + "\n")
    events.flush()


def socks_connect(host, port):
    s = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=OP_TIMEOUT)
    s.settimeout(OP_TIMEOUT)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise OSError("SOCKS greeting failed")
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack("!H", port))
    r = s.recv(4)
    if len(r) < 2 or r[1] != 0:
        s.close()
        raise OSError("SOCKS reply code=%s" % (r[1] if len(r) > 1 else "?"))
    size = {1: 4, 4: 16}.get(r[3])
    if size is None:
        s.close()
        raise OSError("bad ATYP")
    s.recv(size + 2)
    return s


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        d = s.recv(n - len(buf))
        if not d:
            raise OSError("eof after %d/%d" % (len(buf), n))
        buf += d
    return buf


def short_round(seq, stats):
    payload = ("s%06d" % seq).encode().ljust(SHORT_PAYLOAD, b".")
    stats["attempted"] += 1
    try:
        s = socks_connect(ALLOW_HOST, ALLOW_PORT)
        s.sendall(payload)
        got = recv_exact(s, len(payload))
        s.close()
        if got != payload:
            stats["mismatch"] += 1
        else:
            stats["ok"] += 1
    except ConnectionResetError:
        stats["reset"] += 1
    except socket.timeout:
        stats["timeout"] += 1
    except OSError:
        stats["timeout"] += 1


def long_open():
    return socks_connect(ALLOW_HOST, ALLOW_PORT)


def long_exchange(s, seq, stats):
    payload = ("l%06d" % seq).encode().ljust(LONG_PAYLOAD, b"-")
    stats["attempted"] += 1
    try:
        s.sendall(payload)
        got = recv_exact(s, len(payload))
        if got != payload:
            stats["mismatch"] += 1
        else:
            stats["ok"] += 1
    except ConnectionResetError:
        stats["reset"] += 1
        raise
    except (socket.timeout, OSError):
        stats["timeout"] += 1
        raise


def api_stats():
    try:
        out = subprocess.run(
            ["curl", "-s", "--max-time", "3", "-H", "Authorization: Bearer " + API_TOKEN,
             "http://127.0.0.1:%d/stats" % API_PORT],
            capture_output=True, text=True, timeout=5,
        )
        return json.loads(out.stdout)
    except Exception:
        return {}


def proc_stats(pid):
    out = {}
    try:
        with open("/proc/%d/status" % pid) as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    out["rss_kb"] = int(line.split()[1])
                    break
        out["fd"] = len(os.listdir("/proc/%d/fd" % pid))
        with open("/proc/%d/stat" % pid) as f:
            parts = f.read().split()
        out["cpu_ticks"] = int(parts[13]) + int(parts[14])
    except Exception:
        pass
    return out


def host_stats():
    out = {}
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    out["mem_available_kb"] = int(line.split()[1])
                    break
    except Exception:
        pass
    try:
        st = os.statvfs("/")
        out["disk_free_mb"] = st.f_bavail * st.f_frsize // (1024 * 1024)
    except Exception:
        pass
    return out


def sample(csvw, pid, tag, short_stats, long_stats):
    p = proc_stats(pid)
    a = api_stats()
    h = host_stats()
    row = [
        "%.1f" % (now() - T0), tag, pid,
        p.get("rss_kb", ""), p.get("fd", ""), p.get("cpu_ticks", ""),
        a.get("connections", ""), a.get("tcp_flows", ""), a.get("udp_associations", ""),
        a.get("uplink", ""), a.get("downlink", ""), a.get("rejected", ""),
        h.get("mem_available_kb", ""), h.get("disk_free_mb", ""),
        short_stats["ok"], short_stats["attempted"], short_stats["timeout"],
        short_stats["reset"], short_stats["mismatch"],
        long_stats["ok"], long_stats["attempted"],
    ]
    csvw.write(",".join(str(x) for x in row) + "\n")
    csvw.flush()


def biz_window(events, pid, csvw, minutes, label, short_stats, long_stats):
    """持续长连接 + 每秒一条短连接。"""
    log(events, "begin %s (%.1f min)" % (label, minutes))
    end = now() + minutes * 60
    long_sock = None
    next_long = now()
    next_short = now()
    next_sample = now()
    seq = 0
    try:
        while now() < end:
            t = now()
            if long_sock is None and t >= next_long:
                try:
                    long_sock = long_open()
                    next_long = t + LONG_INTERVAL
                except OSError:
                    long_stats["timeout"] += 1
                    next_long = t + LONG_INTERVAL
            elif long_sock is not None and t >= next_long:
                try:
                    long_exchange(long_sock, seq, long_stats)
                except OSError:
                    try:
                        long_sock.close()
                    except Exception:
                        pass
                    long_sock = None
                next_long = t + LONG_INTERVAL
            if t >= next_short:
                short_round(seq, short_stats)
                seq += 1
                next_short += 1.0 / SHORT_PER_SEC
            if t >= next_sample:
                sample(csvw, pid, label, short_stats, long_stats)
                next_sample = t + SAMPLE_INTERVAL
            time.sleep(0.02)
    finally:
        if long_sock is not None:
            try:
                long_sock.close()
            except Exception:
                pass
        log(events, "end %s short=%s long=%s" % (
            label,
            dict(short_stats), dict(long_stats)))


def drain_window(events, pid, csvw, minutes, label, short_stats, long_stats):
    """停发，观察连接与 FD 回落。"""
    log(events, "begin %s (%.1f min)" % (label, minutes))
    end = now() + minutes * 60
    next_sample = now()
    while now() < end:
        if now() >= next_sample:
            sample(csvw, pid, label, short_stats, long_stats)
            next_sample = now() + SAMPLE_INTERVAL
        time.sleep(1.0)
    log(events, "end %s" % label)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--minutes", type=int, default=120)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    cfg_path = os.path.join(args.out, "server.json")
    with open(cfg_path, "w") as f:
        json.dump({
            "version": 2,
            "services": [{"type": "admin_api", "listen": "127.0.0.1:%d" % API_PORT, "token": API_TOKEN}],
            "inbounds": [{"type": "socks5", "tag": "in", "listen": "127.0.0.1:%d" % SOCKS_PORT}],
            "outbounds": [{"type": "direct", "tag": "direct"}, {"type": "reject", "tag": "reject"}],
            # 规则按「地址 + 端口」精确匹配。只用 ip_cidrs 时，
            # ALLOW 与 DENY 落在同一地址（macOS 校准场景）会让第一条规则
            # 吞掉全部流量，拒绝规则永远不生效。
            "route": {"default": "reject", "rules": [
                {"outbound": "direct", "ip_cidrs": ["%s/32" % ALLOW_HOST],
                 "ports": [{"start": ALLOW_PORT, "end": ALLOW_PORT}]},
                {"outbound": "reject", "ip_cidrs": ["%s/32" % DENY_HOST],
                 "ports": [{"start": DENY_PORT, "end": DENY_PORT}]},
            ]},
        }, f, indent=2)

    # 允许与拒绝目标都由本驱动托管，确保 ready 后再开始计时。
    allow = socket.create_server((ALLOW_HOST, ALLOW_PORT))
    allow.settimeout(0.2)
    deny = socket.create_server((DENY_HOST, DENY_PORT))
    deny.settimeout(0.2)
    deny_hits = {"n": 0}

    import threading

    def echo_server(sock):
        while True:
            try:
                c, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=echo_conn, args=(c,), daemon=True).start()

    def echo_conn(c):
        try:
            while True:
                d = c.recv(65536)
                if not d:
                    break
                c.sendall(d)
        except OSError:
            pass
        finally:
            c.close()

    def deny_server():
        while True:
            try:
                c, _ = deny.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            deny_hits["n"] += 1
            c.close()

    threading.Thread(target=echo_server, args=(allow,), daemon=True).start()
    threading.Thread(target=deny_server, daemon=True).start()

    log_path = os.path.join(args.out, "events.log")
    csv_path = os.path.join(args.out, "samples.csv")
    events = open(log_path, "w")
    csvw = open(csv_path, "w")
    csvw.write("t_sec,tag,pid,rss_kb,fd,cpu_ticks,conns,tcp_flows,udp_assoc,"
               "uplink,downlink,rejected,mem_avail_kb,disk_free_mb,"
               "s_ok,s_att,s_timeout,s_reset,s_mismatch,l_ok,l_att\n")
    csvw.flush()

    srv_log = open(os.path.join(args.out, "server.log"), "w")
    proc = subprocess.Popen([args.bin, "run", "-c", cfg_path], stdout=srv_log, stderr=subprocess.STDOUT)
    pid = proc.pid
    global T0
    T0 = now()

    # 等就绪
    ready = False
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=0.5).close()
            ready = True
            break
        except OSError:
            if proc.poll() is not None:
                log(events, "fatal: server exited before ready")
                break
            time.sleep(0.1)
    if not ready:
        log(events, "fatal: server never listened")
        proc.kill()
        return 2
    log(events, "server ready pid=%d allow=%s:%d deny=%s:%d"
        % (pid, ALLOW_HOST, ALLOW_PORT, DENY_HOST, DENY_PORT))

    short_stats = dict(ok=0, attempted=0, timeout=0, reset=0, mismatch=0)
    long_stats = dict(ok=0, attempted=0, timeout=0, reset=0, mismatch=0)

    scale = args.minutes / 120.0
    plan = [
        ("warmup-biz", 5), ("warmup-drain", 5),
        ("biz1", 20), ("drain1", 5),
        ("biz2", 20), ("drain2", 5),
        ("biz3", 20), ("drain3", 5),
        ("biz4", 20), ("drain4", 5),
    ]
    for name, minutes in plan:
        m = max(0.2, minutes * scale)
        if "biz" in name:
            biz_window(events, pid, csvw, m, name, short_stats, long_stats)
        else:
            drain_window(events, pid, csvw, m, name, short_stats, long_stats)

    # 收尾：允许回显 + 拒绝探针
    log(events, "begin final probes")
    final_ok = 0
    try:
        s = socks_connect(ALLOW_HOST, ALLOW_PORT)
        s.sendall(b"final-probe")
        final_ok = 1 if recv_exact(s, 11) == b"final-probe" else 0
        s.close()
    except OSError as e:
        log(events, "allow probe failed: %s" % e)
    deny_before = deny_hits["n"]
    try:
        s = socks_connect(DENY_HOST, DENY_PORT)
        s.close()
    except OSError:
        pass
    time.sleep(0.5)
    deny_delta = deny_hits["n"] - deny_before
    log(events, "final allow_ok=%d deny_conns_before=%d after=%d delta=%d"
        % (final_ok, deny_before, deny_hits["n"], deny_delta))

    # 停机
    log(events, "SIGTERM")
    proc.send_signal(signal.SIGTERM)
    try:
        rc = proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        rc = -1
    log(events, "exit=%s" % rc)
    sample(csvw, pid, "post-stop", short_stats, long_stats)
    events.close()
    csvw.close()
    srv_log.close()
    allow.close()
    deny.close()
    print("done: %s" % args.out)
    return 0


T0 = 0.0

if __name__ == "__main__":
    sys.exit(main())
