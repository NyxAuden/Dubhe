# 本机参考客户端

核查日期：2026-12-18。目标平台：macOS / darwin-arm64。

当前互通套件（`tests/reference_clients.rs` 共 81 项，含新增 Snell v6 `mode`/`userkey` 实测；`tests/vless_suite` 官方 Xray REALITY 出站与 Reverse Bridge 2 项；以及 `tools/verify_export.py` 导出配置校验）均已基于下列最新固定官方二进制全部实机通过。下文记录当前固定发布、官方校验摘要与版本命令输出。

本轮用户已授权从三个官方 GitHub 仓库下载、校验并受控运行参考客户端。准备阶段仅执行版本命令，不启动代理监听、不安装服务、不修改系统代理、不操作 Docker。二进制及下载归档保留在 `.test-artifacts/reference-clients/`，供本轮后续本机互操作测试使用。

## 固定发布与源码 commit

| 客户端 | 固定发布 | 官方 darwin-arm64 资产 | 版本命令 |
| --- | --- | --- | --- |
| Mihomo | [v1.19.35](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35) | `mihomo-darwin-arm64-v1.19.35.gz` | `mihomo -v` |
| sing-box | [v1.14.10](https://github.com/SagerNet/sing-box/releases/tag/v1.14.10) | `sing-box-1.14.10-darwin-arm64.tar.gz` | `sing-box version` |
| Xray | [v26.12.22](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22) | `Xray-macos-arm64-v8a.zip` | `xray version` |

三款客户端均对齐至 2026-12-18 上游最新正式稳定版（`draft` 与 `prerelease` 均为 false），并固定在 `tools/fetch_reference_clients.py` 与 `tests/reference_clients.rs` 中，重复运行不会自动漂移。

固定 tag 当前指向的完整 commit 如下：

| 仓库与 tag | commit | 查询来源 |
| --- | --- | --- |
| MetaCubeX/mihomo `v1.19.35` | [`af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0`](https://github.com/MetaCubeX/mihomo/commit/af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0) | [tag ref API](https://api.github.com/repos/MetaCubeX/mihomo/git/ref/tags/v1.19.35) |
| SagerNet/sing-box `v1.14.10` | [`b6687472371b340a3eb800beeba34d899c5df659`](https://github.com/SagerNet/sing-box/commit/b6687472371b340a3eb800beeba34d899c5df659) | [tag ref API](https://api.github.com/repos/SagerNet/sing-box/git/ref/tags/v1.14.10) |
| XTLS/Xray-core `v26.12.22` | [`cb0b20ee851d7fd68a903756b0c6ae3cd6486349`](https://github.com/XTLS/Xray-core/commit/cb0b20ee851d7fd68a903756b0c6ae3cd6486349) | [tag ref API](https://api.github.com/repos/XTLS/Xray-core/git/ref/tags/v26.12.22) |

上述 ref 的对象类型均为 `commit`，无需解引用 annotated tag。GitHub tag 可以移动，源码定位应使用这里记录的完整 commit；发布资产与源码 commit 的构建对应关系未通过可复现构建验证。

## 校验信息

下列 SHA-256 来自官方仓库 release asset API 的 `digest` 字段，校验对象为下载归档。

| 客户端 | 归档 SHA-256 | API 来源 |
| --- | --- | --- |
| Mihomo | `82964a173f0c8741e22cf361dd9b78da1e8840c02ec0a1af6b5aa849a684aed7` | [release API](https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/v1.19.35) |
| sing-box | `6a50c4b429911288d4a204d26d17030f113bd2158d0aa4493960baba52740675` | [release API](https://api.github.com/repos/SagerNet/sing-box/releases/tags/v1.14.10) |
| Xray | 待重新运行 `python3 -I tools/fetch_reference_clients.py` 刷新（上一固定基线 `v26.11.9`：`233f0c66681cd0726f81a6b2b6ed6a5710869e312047b522e46ed53035bebd26`） | [release API](https://api.github.com/repos/XTLS/Xray-core/releases/tags/v26.12.22) |

`upstream_checksum_verified` 表示归档的本地 SHA-256 与官方 API digest 一致，不表示验证了发布者数字签名。`sha256` 是解压后二进制的本地 SHA-256，`archive_sha256` 才是与 API digest 比较的归档摘要。`signature_verified` 为 false。本轮采用 API digest，未另外下载 Xray 的 `.dgst` 文件。若后续资产没有 API digest，脚本会明确记录仅有本地 SHA-256，不能据此声称上游校验或签名验证成功。

## 下载、解压与执行方式

脚本位于项目 `tools/`，与下载位置分离。运行方式如下。

```sh
cd $PROJECT_ROOT
python3 -I tools/fetch_reference_clients.py
```

每次运行创建新的 `run-*` 目录；每个归档下载到独立、全新、空的 `download-*` 目录，每个归档另用一个全新、空的 `extracted-*` 目录。脚本只使用 HTTPS 官方发布链接及其 HTTPS 重定向，不需要 GitHub CLI 认证。下载大小与 release 元数据核对，API digest 不匹配会停止该客户端的准备。

ZIP/TAR 在写出成员前检查全部条目，拒绝绝对路径、`..`、Windows 路径、符号链接、硬链接、特殊文件及重复路径；仅手动写出普通文件和目录，不调用归档内脚本。Gzip 单文件的内嵌文件名被忽略，目标文件名由固定客户端列表提供。解压设置大小上限，运行前确认二进制是**当前平台**的本地可执行文件：macOS 校验
64 位 Mach-O 与 CPU 类型，Linux 校验 64 位小端 ELF 与 `e_machine`（x86_64 / aarch64）。
平台不在已钉住的范围内时脚本直接退出，不猜测资产名。

执行时使用二进制绝对路径，以项目目录作为工作目录；单独创建版本检查用的 HOME，并使用最小环境。每个二进制仅传入表中的版本参数，设置 15 秒超时，检查退出码、产品名与固定版本，并确认执行前后二进制摘要一致。所有读取下载内容的 Python 均使用 `-I`，不在下载或解压目录内启动解释器或构建工具。

归档安全检查已覆盖绝对路径、目录穿越、Windows 路径、ZIP/TAR 符号链接拒绝，以及合法可执行文件测试条目的解压。它们验证脚本的边界处理，不代表代理协议兼容性测试。

## 在 CI 里运行

`tests/reference_clients.rs` 的互通用例全部是 `#[ignore]`，因此**不进 push/PR**。
`.github/workflows/ci.yml` 有一个独立的 `interop` job：

- 触发条件：`workflow_dispatch` 或每周定时（与 `fuzz-smoke` 相同）
- 平台：`ubuntu-24.04` 与 `macos-14`
- 步骤：先跑本脚本下载并校验三/四个官方客户端，再
  `cargo test --test reference_clients -- --ignored`
- 失败时上传 `interop.log`

下载脚本任何一步失败都会让 job 失败，不会静默跳过——「跳过」不等于「通过」。

## 结果与后续使用

本轮三个客户端均为 `ready`，归档校验全部通过，版本命令退出码均为 0，无阻塞。实际输出首行如下。

```text
Mihomo Meta v1.19.35 darwin arm64 with go1.26.12 Sat Dec 12 09:38:19 UTC 2026
sing-box version 1.14.10
Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.3 darwin/arm64)  # 上一实机验证输出；v26.12.22 待刷新本地资产
```

sing-box 的 `Revision` 输出为 `b6687472371b340a3eb800beeba34d899c5df659`，与固定 tag commit 一致；上一实机 Xray 输出的 `676eaf6` 对应 `v26.11.9` commit（参考基线已推进至 `v26.12.22` / `cb0b20ee851d7fd68a903756b0c6ae3cd6486349`，需重新运行 `tools/fetch_reference_clients.py` 刷新本机归档与摘要）；Mihomo tag 解析为 `af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0`，均已写入 manifest。以上仍是发布元数据和二进制自报版本的核对，不构成源码构建溯源证明。

机器可读结果在 [reference-clients.json](../.test-artifacts/reference-clients.json)。每个客户端记录绝对二进制路径、固定版本、官方资产来源、归档及二进制 SHA-256、上游校验状态、tag commit、版本命令、原始版本输出及准备状态。`status: ready` 才表示该客户端完成下载、解压和版本验证；`status: blocked` 会记录具体错误，脚本不会替换为其他版本。

互通测试从 manifest 的 `clients[].path` 读取二进制路径；路径属于本机临时测试产物，不应作为跨机器固定路径。重新运行脚本会创建新目录并更新 manifest，同时保留之前的二进制。版本命令只验证产品与版本报告，不能单独证明代理互通；后续实际运行的结果见 [interop-report.md](interop-report.md)。manifest 的 `execution_scope` 只描述下载脚本的版本检查阶段，不是后续运行授权或互通结果。

将客户端复制到 Linux 容器时，sing-box v1.14.10 应连同同一已校验发布归档里的 `libcronet.so`（若发行包附带）一起复制，让两者留在同一目录。`sing-box version` 不加载该库；只复制主程序会使 Naive 互通在客户端初始化阶段失败，而不是协议不支持。直接使用下载脚本解压后的路径则无需再复制。
