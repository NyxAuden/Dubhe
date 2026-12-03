#!/usr/bin/env python3
"""从 `cargo test --message-format=json` 的输出里提取测试可执行文件，
并输出路径 + SHA-256 的 manifest。

Astra 验收指出旧流程没有逐批记录工件 SHA-256，无法证明「这些执行文件来自
同一棵树」。本脚本补上该证据。

用法：
    manifest-artifacts.py <cargo-jsonl> [--out manifest.tsv]
输出（stdout 或文件）：
    # build manifest
    git_head=<sha>
    git_dirty=<n>
    cargo_exit=<n>
    path	sha256
    /abs/path/to/test-elf	<sha256>
"""
import argparse
import hashlib
import json
import subprocess
import sys


def git(*args):
    try:
        return subprocess.run(
            ["git", *args], capture_output=True, text=True, check=False
        ).stdout.strip()
    except OSError:
        return ""


def rustc_version():
    try:
        return subprocess.run(
            ["rustc", "--version"], capture_output=True, text=True, check=False
        ).stdout.strip()
    except OSError:
        return ""


def sha256(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


def executables(jsonl_path):
    seen = []
    with open(jsonl_path, errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            exe = msg.get("executable")
            if exe and exe not in seen:
                seen.append(exe)
    return seen


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("jsonl")
    ap.add_argument("--out")
    ap.add_argument("--cargo-exit", default="")
    args = ap.parse_args()

    lines = [
        "# build manifest",
        "git_head=%s" % git("rev-parse", "HEAD"),
        "git_dirty=%s" % len(
            [x for x in git("status", "--porcelain").splitlines() if x]
        ),
        "rustc=%s" % rustc_version(),
        "cargo_exit=%s" % args.cargo_exit,
        "path\tsha256",
    ]
    n = 0
    for exe in executables(args.jsonl):
        digest = sha256(exe)
        if not digest:
            continue
        lines.append("%s\t%s" % (exe, digest))
        n += 1

    body = "\n".join(lines) + "\n"
    if args.out:
        with open(args.out, "w") as f:
            f.write(body)
        print("manifest=%s artifacts_hashed=%d" % (args.out, n))
    else:
        sys.stdout.write(body)


if __name__ == "__main__":
    main()
