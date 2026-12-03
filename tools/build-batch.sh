#!/bin/bash
# 编译一批测试目标并导出可执行文件。
# 用法: build-batch.sh <batchfile>
set -u
cd /Users/ice/WorkSpace/dubhe || exit 1
export CARGO_TARGET_DIR=/tmp/dubhe-xbuild
export CC_x86_64_unknown_linux_musl=/tmp/x86_64-linux-musl-gcc
export CXX_x86_64_unknown_linux_musl=/tmp/x86_64-linux-musl-gcc
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$PWD/tools/rust-lld-cc.py"

batch="$1"
tag="$(basename "$batch" | sed 's/suite-batch-//')"
mkdir -p /tmp/out-$tag

# 用数组传参，避免空格被当成一个整体
args=()
while IFS= read -r name; do
    [ -n "$name" ] && args+=(--test "$name")
done < "$batch"

echo "batch $tag: $(( ${#args[@]} / 2 )) targets"
CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_STRIP=symbols \
cargo test --locked --no-run --target x86_64-unknown-linux-musl -j 1 \
    "${args[@]}" --message-format=json > "/tmp/art-$tag.jsonl" 2>"/tmp/art-$tag.err"
cargo_exit=$?
echo "cargo_exit=$cargo_exit"

# 构建侧留证：把本批每个测试 ELF 的路径与 SHA-256 记下来。
# Astra 验收指出「没有逐批记录工件 SHA-256，无法证明 78 个套件的执行文件
# 来自同一棵树」；这一步补上该证据，同时记录源码 HEAD 与工作区是否干净。
python3 tools/manifest-artifacts.py "/tmp/art-$tag.jsonl" \
    --out "/tmp/manifest-$tag.tsv" --cargo-exit "$cargo_exit" 2>/dev/null \
    || echo "manifest 生成失败（不阻塞构建）"
