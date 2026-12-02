#!/usr/bin/env python3
"""生成多协议入站配置：每个协议一个端口，共用同一出口与证书。

端口规划（全部高位）：
  vless       45443
  trojan      45444
  shadowsocks 45445
  snell       45446
  hysteria2   45447  (UDP)
  tuic        45448  (UDP)
"""
import json
import sys

CERT = "/var/tmp/wan/cert.pem"
KEY = "/var/tmp/wan/key.pem"
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
PW = "wan-test-password-123"


def inbounds():
    return [
        {
            "type": "vless", "tag": "vless", "listen": "0.0.0.0:45443",
            "users": [{"name": "u", "uuid": UUID}],
            "certificate": CERT, "private_key": KEY,
        },
        {
            "type": "trojan", "tag": "trojan", "listen": "0.0.0.0:45444",
            "users": [{"name": "u", "password": PW}],
            "certificate": CERT, "private_key": KEY,
        },
        {
            "type": "shadowsocks", "tag": "ss", "listen": "0.0.0.0:45445",
            "method": "2022-blake3-aes-128-gcm",
            "password": "MTExMTExMTExMTExMTExMQ==",
            "users": [
                {"name": "alice", "password": "QkJCQkJCQkJCQkJCQkJCQg=="},
            ],
        },
        {
            "type": "snell", "tag": "snell", "listen": "0.0.0.0:45446",
            "psk": PW, "version": 4,
        },
    ]


def main():
    cfg = {
        "version": 1,
        "api": {"listen": "127.0.0.1:39299",
                "token": "wan-test-token-0123456789"},
        "inbounds": inbounds(),
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"default": "direct"},
    }
    json.dump(cfg, sys.stdout, indent=2)


if __name__ == "__main__":
    main()
