#!/bin/bash
# 在目标机（VPS）上运行一批测试并**逐测试二进制留证**。
#
# 用法：run-batch.sh <tag> [host] [ssh-socket]
#
# 为什么这样写：Astra 验收指出旧版只提取 `test result:` 行，未记录工件
# SHA-256、有效 UID 与每批退出码，因此无法证明「这些执行文件来自同一棵树」。
# 本版对每个测试二进制记录：
#   - SHA-256（证明身份）
#   - 有效 UID（证明执行身份，权限类断言依赖它）
#   - 进程退出码（证明结果不是从 stdout 猜的）
# 并同时打印 `dubhe` 主程序的 SHA，便于核对被测服务端身份。
#
# 前置：目标机 /var/tmp/dubhe-tests 已解压该批。
set -u

tag=${1:?用法: run-batch.sh <tag> [host] [ssh-socket]}
host=${2:-151.242.11.157}
sock=${3:-${DUBHE_SSH_SOCK:-}}

if [ -n "$sock" ]; then
    ssh=(/usr/bin/ssh -F /dev/null -S "$sock" -o BatchMode=yes)
else
    ssh=(/usr/bin/ssh -F /dev/null -o BatchMode=yes -o ServerAliveInterval=15)
fi

# 远程脚本通过环境变量拿 tag，避免把值拼进单引号字符串。
"${ssh[@]}" "root@$host" "TAG='$tag' bash -s" <<'REMOTE'
set -u
cd /var/tmp/dubhe-tests || exit 1
export DUBHE_TEST_BINARY=/var/tmp/dubhe-tests/dubhe

# 执行环境：缺一项就不能称严格同源。
echo "== env =="
echo "host=$(hostname)"
echo "kernel=$(uname -r)"
echo "uid=$(id -u)"
[ -f dubhe ] && echo "dubhe_sha256=$(sha256sum dubhe | cut -d' ' -f1)"

echo
echo "== tests =="
printf 'suite\tsha256\tuid\texit\tresult\n'

overall=0
for t in *-"$TAG"-*; do
    [ -x "$t" ] || continue
    n=${t%-"$TAG"-*}
    sha=$(sha256sum "$t" | cut -d' ' -f1)
    uid=$(id -u)
    ./"$t" --test-threads=1 >"/tmp/out-$n.log" 2>&1
    rc=$?
    # 结果仍从 stdout 提取，但退出码独立记录；两者不一致即为异常。
    res=$(grep -E '^test result:' "/tmp/out-$n.log" | tail -1)
    [ -z "$res" ] && res='(no test result line)'
    printf '%s\t%s\t%s\t%s\t%s\n' "$n" "$sha" "$uid" "$rc" "$res"
    [ "$rc" -ne 0 ] && overall=1
done

echo
echo "== exit =="
echo "batch_exit=$overall"
exit "$overall"
REMOTE
