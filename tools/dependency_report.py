#!/usr/bin/env python3
"""从 Cargo 锁定元数据生成依赖许可清单，不对许可兼容性作法律结论。"""
import argparse
import json
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument("--output", type=Path, required=True)
args = parser.parse_args()
data = json.loads(subprocess.check_output(["cargo", "metadata", "--locked", "--format-version", "1"], text=True))
root = next(p for p in data["packages"] if p["id"] == data["resolve"]["root"])
direct = {d["name"] for d in root["dependencies"]}
lines = ["# 锁定依赖许可清单", "", "由 `python3 -I tools/dependency_report.py --output docs/dependency-baseline.md` 从 Cargo.lock 对应元数据生成。", "", "包含全部目标平台和开发依赖，不代表它们都链接到每个发布产物。SPDX 来自包元数据，非完整法律审计；分发时需保留选用许可及相关声明。项目自身 `publish=false`、许可证为 GPL-3.0-only（因内嵌 GPL-3.0-only 的 `vendor/nowhere`）；各 vendored 组件来源与本地补丁见 `THIRD-PARTY.md` 及各目录 `PATCH.md`/`REALITY-SOURCE.txt`。", "", "工具链：`rust-toolchain.toml` 固定 Rust 1.91.0；声明 MSRV " + root["rust_version"] + "，依赖解析按该版本约束。", "", "直接库选择：Tokio、Serde、rustls/aws-lc-rs、Quinn/h3、Hickory 0.26、smoltcp、Nowhere（vendored）及 Shadowsocks 协议层。依赖公告与许可门禁见 `deny.toml` 与 `tools/supply-chain.sh`。", "", "| 包 | 版本 | 类别 | 声明许可 | 声明 Rust 版本 |", "|---|---|---|---|---|"]
for package in sorted(data["packages"], key=lambda p: (p["name"], p["version"])):
    kind = "项目" if package["id"] == root["id"] else "直接（含开发）" if package["name"] in direct else "传递"
    lines.append(f'| {package["name"]} | {package["version"]} | {kind} | {package.get("license") or "未指定"} | {package.get("rust_version") or "未声明"} |')
lines += ["", "首批协议依据：[SOCKS5 RFC 1928](https://www.rfc-editor.org/rfc/rfc1928)、[用户名密码 RFC 1929](https://www.rfc-editor.org/rfc/rfc1929)、[Trojan 协议说明](https://trojan-gfw.github.io/trojan/protocol)。上游固定提交另见 `reference-clients.md`。", ""]
args.output.write_text("\n".join(lines))
print(f"Recorded {len(data['packages'])} packages to {args.output}")
