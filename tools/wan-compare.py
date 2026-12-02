#!/usr/bin/env python3
"""同一段客户端代码下，直连 vs 经 SOCKS 的吞吐对照。

为什么必须同一段代码：iperf3 有零拷贝/大缓冲优化，自写的 send/recv 循环没有。
拿 iperf3 直连去比自写循环经代理，会把「实现差异」误读成「代理开销」。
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
        raise RuntimeError("greeting rejected")
    try:
        req = b"\x05\x01\x00\x01" + socket.inet_aton(thost)
    except OSError:
        req = b"\x05\x01\x00\x03" + bytes([len(thost)]) + thost.encode()
    s.sendall(req + struct.pack("!H", int(tport)))
    head = s.recv(4)
    if len(head) < 4 or head[1] != 0:
        raise RuntimeError("connect rejected: %r" % (head,))
    if head[3] == 1:
        s.recv(6)
    elif head[3] == 4:
        s.recv(18)
    else:
        n = s.recv(1)[0]
        s.recv(n + 2)
    return s


def pump(s, seconds, chunk=262144):
    """全双工：边发边收，统计双向字节。阻塞式，避免非阻塞轮询的 CPU 空转。"""
    payload = b"z" * chunk
    sent = recv = 0
    t0 = time.monotonic()
    deadline = t0 + seconds
    s.settimeout(5)
    while time.monotonic() < deadline:
        try:
            sent += s.send(payload)
        except socket.timeout:
            break
        try:
            d = s.recv(chunk)
            if not d:
                break
            recv += len(d)
        except socket.timeout:
            break
    return sent, recv, time.monotonic() - t0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["direct", "socks"], required=True)
    ap.add_argument("--proxy")
    ap.add_argument("--target", required=True)
    ap.add_argument("--seconds", type=float, default=10.0)
    ap.add_argument("--rounds", type=int, default=3)
    args = ap.parse_args()

    for i in range(args.rounds):
        if args.mode == "socks":
            s = socks5_connect(args.proxy, args.target)
        else:
            h, p = args.target.rsplit(":", 1)
            s = socket.create_connection((h, int(p)), timeout=20)
        sent, recv, el = pump(s, args.seconds)
        s.close()
        print("  %-6s r%d up=%6.2f Mbit/s down=%6.2f Mbit/s"
              % (args.mode, i + 1, sent * 8 / el / 1e6, recv * 8 / el / 1e6))


if __name__ == "__main__":
    main()
