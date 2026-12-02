#!/usr/bin/env python3
"""经 SOCKS5 的 WAN 吞吐与延迟测量。

为什么不用 iperf3：它不支持 SOCKS。这里直接建 SOCKS5 隧道后
在裸 TCP 上跑「定长预填 + 计时」，得到的是同一条连接上的真实速率。

用法：
  wan-probe.py --proxy 185.93.70.141:21080 --target 127.0.0.1:5301 --seconds 8
"""
import argparse
import socket
import struct
import time


def socks5_connect(proxy, target, timeout=20.0):
    host, port = proxy.rsplit(":", 1)
    thost, tport = target.rsplit(":", 1)
    s = socket.create_connection((host, int(port)), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise RuntimeError("SOCKS greeting 被拒绝")
    try:
        addr = socket.inet_aton(thost)
        req = b"\x05\x01\x00\x01" + addr
    except OSError:
        req = b"\x05\x01\x00\x03" + bytes([len(thost)]) + thost.encode()
    s.sendall(req + struct.pack("!H", int(tport)))
    head = s.recv(4)
    if len(head) < 4 or head[1] != 0:
        raise RuntimeError("SOCKS CONNECT 被拒绝: %r" % (head,))
    atyp = head[3]
    if atyp == 1:
        s.recv(4 + 2)
    elif atyp == 4:
        s.recv(16 + 2)
    else:
        n = s.recv(1)[0]
        s.recv(n + 2)
    return s


def measure_connect(proxy, target, rounds=5):
    """测量 SOCKS 建连耗时（含代理到目标的建连）。"""
    out = []
    for _ in range(rounds):
        t0 = time.monotonic()
        s = socks5_connect(proxy, target)
        out.append((time.monotonic() - t0) * 1000)
        s.close()
    return out


def measure_throughput(proxy, target, seconds=8, chunk=65536):
    """在一条 SOCKS 连接上持续发送并读回声，统计双向速率。"""
    s = socks5_connect(proxy, target)
    s.settimeout(30)
    payload = b"x" * chunk
    sent = 0
    recv = 0
    t0 = time.monotonic()
    deadline = t0 + seconds
    s.setblocking(False)
    while time.monotonic() < deadline:
        try:
            sent += s.send(payload)
        except (BlockingIOError, InterruptedError):
            pass
        try:
            d = s.recv(chunk)
            if not d:
                break
            recv += len(d)
        except (BlockingIOError, InterruptedError):
            pass
    elapsed = time.monotonic() - t0
    s.close()
    return sent, recv, elapsed


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--seconds", type=float, default=8.0)
    args = ap.parse_args()

    lat = measure_connect(args.proxy, args.target, rounds=5)
    lat.sort()
    print("  connect_ms: min=%.1f med=%.1f max=%.1f (n=%d)"
          % (lat[0], lat[len(lat) // 2], lat[-1], len(lat)))

    sent, recv, elapsed = measure_throughput(
        args.proxy, args.target, seconds=args.seconds)
    print("  up=%.2f Mbit/s down=%.2f Mbit/s elapsed=%.1fs bytes %d/%d"
          % (sent * 8 / elapsed / 1e6, recv * 8 / elapsed / 1e6,
             elapsed, sent, recv))


if __name__ == "__main__":
    main()
