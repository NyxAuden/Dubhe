#!/usr/bin/env python3
"""对 mihomo 的 SOCKS 端口做独立的 TCP 回显探测，用于区分
「Dubhe/mihomo 链路问题」与「测试框架问题」。

不依赖 Rust 测试：直接建 SOCKS 连接、写固定载荷、读回显、计时。

用法：probe.py [次数] [连接间隔秒]
输出每轮的：SOCKS 握手耗时、CONNECT 耗时、首字节耗时、总耗时、结果。
"""

import json
import socket
import struct
import sys
import time

SOCKS = ("127.0.0.1", int(sys.argv[3]) if len(sys.argv) > 3 else 1080)
TARGET = ("127.0.0.2", 35201)
PAYLOAD = b"official-client-probe-tcp\x00\xff"
TIMEOUT = 15.0


def now():
    return time.monotonic()


def probe(idx):
    t0 = now()
    out = {"run": idx}
    try:
        s = socket.create_connection(SOCKS, timeout=TIMEOUT)
    except OSError as e:
        out["result"] = "connect-fail"
        out["err"] = type(e).__name__
        return out

    try:
        # SOCKS5 greeting
        s.sendall(b"\x05\x01\x00")
        r = s.recv(2)
        out["greet_ms"] = round((now() - t0) * 1000, 1)
        if r != b"\x05\x00":
            out["result"] = "greet-fail"
            return out

        # CONNECT
        t1 = now()
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(TARGET[0]) + struct.pack("!H", TARGET[1]))
        hdr = s.recv(4)
        out["connect_ms"] = round((now() - t1) * 1000, 1)
        if len(hdr) < 2 or hdr[1] != 0:
            out["result"] = "connect-reject"
            out["code"] = hdr[1] if len(hdr) > 1 else None
            return out
        # 读完 BND
        size = {1: 4, 4: 16}.get(hdr[3], 0)
        if size:
            s.recv(size + 2)

        # 回显
        t2 = now()
        s.sendall(PAYLOAD)
        got = b""
        while len(got) < len(PAYLOAD):
            d = s.recv(len(PAYLOAD) - len(got))
            if not d:
                break
            got += d
            if "first_byte_ms" not in out:
                out["first_byte_ms"] = round((now() - t2) * 1000, 1)
        out["echo_ms"] = round((now() - t2) * 1000, 1)
        out["result"] = "ok" if got == PAYLOAD else "mismatch-len%d" % len(got)
    except socket.timeout:
        out["result"] = "timeout"
    except ConnectionResetError:
        out["result"] = "reset"
    except OSError as e:
        out["result"] = "err-" + type(e).__name__
    finally:
        out["total_ms"] = round((now() - t0) * 1000, 1)
        s.close()
    return out


def main():
    runs = int(sys.argv[1]) if len(sys.argv) > 1 else 20
    gap = float(sys.argv[2]) if len(sys.argv) > 2 else 0.5
    results = []
    for i in range(1, runs + 1):
        r = probe(i)
        results.append(r)
        print(json.dumps(r, ensure_ascii=False), flush=True)
        time.sleep(gap)

    from collections import Counter

    c = Counter(r["result"] for r in results)
    print("\n=== 汇总 (%d 次) ===" % runs, file=sys.stderr)
    for k, v in c.most_common():
        print("  %s = %d" % (k, v), file=sys.stderr)
    ok = [r for r in results if r["result"] == "ok"]
    if ok:
        for key in ("greet_ms", "connect_ms", "first_byte_ms", "echo_ms", "total_ms"):
            vals = [r[key] for r in ok if key in r]
            if vals:
                print("  %s: min=%.1f max=%.1f avg=%.1f" % (key, min(vals), max(vals), sum(vals) / len(vals)),
                      file=sys.stderr)


if __name__ == "__main__":
    main()
