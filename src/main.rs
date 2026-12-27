use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use dubhe::apply::{ApplyErrorCode, ApplyMode, ApplyResult, ApplyState};
use dubhe::{AdminBinding, Config, PersistentAdmin, Server};
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(version, about = "独立服务端代理内核")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Check {
        #[arg(short, long)]
        config: PathBuf,
    },
    Run {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// 从 dubhe 服务端配置生成客户端配置（xray / sing-box / mihomo / anywhere）。
    #[cfg(feature = "tools")]
    Export {
        /// 目标格式；可用 `xray`、`sing-box`、`mihomo`、`anywhere`，或用 `all` 一次输出四份。
        #[arg(long, default_value = "all")]
        to: String,
        /// dubhe 服务端配置。
        #[arg(short, long)]
        config: PathBuf,
        /// 客户端要连接的服务器地址（配置里通常是 0.0.0.0，不能直接用）。
        #[arg(long)]
        host: String,
        /// 输出目录；每个目标格式写一个文件。
        #[arg(short, long, default_value = "export")]
        output: PathBuf,
    },
    /// 把上游内核的配置一次性转换成 dubhe 配置。
    #[cfg(feature = "tools")]
    Convert {
        /// 来源格式；当前只支持 xray。
        #[arg(long, default_value = "xray")]
        from: String,
        #[arg(short, long)]
        input: PathBuf,
        /// 输出路径；省略时写到 stdout。
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// 带 TLS 的出站必须显式给出信任锚 PEM。
        #[arg(long)]
        ca_file: Option<PathBuf>,
        /// 把跳过的字段与警告写到该文件；省略时写到 stderr。
        #[arg(long)]
        report: Option<PathBuf>,
    },
    /// 生成一套 RFC 9849 TLS ECH 密钥对（Base64/PEM ECHConfigList + HPKE 私钥）。
    EchKeygen {
        /// ECH 外层公开域名（public_name，如 cloudflare-ech.com 或自有公网域名）。
        #[arg(long, default_value = "cloudflare-ech.com")]
        public_name: String,
        /// 可选 ECH config_id（1-255；省略时随机生成）。
        #[arg(long)]
        config_id: Option<u8>,
        /// ECH maximum_name_length（默认 64）。
        #[arg(long, default_value_t = 64)]
        max_name_len: u8,
    },
    /// 生成一对 REALITY ML-DSA-65 后量子签名种子与客户端校验公钥（base64url 无填充）。
    Mldsa65Keygen,
    /// 生成 Sudoku Ed25519 master / public / split 密钥对。
    #[cfg(feature = "sudoku")]
    SudokuKeygen {
        /// 可选：从已有 64 位 hex master scalar 派生新的 split key 与 user_hash。
        #[arg(long)]
        split_from: Option<String>,
    },
    Version,
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let (writer, _guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
        .buffered_lines_limit(1024)
        .lossy(true)
        .finish(std::io::stderr());
    use tracing_subscriber::{Layer, prelude::*};
    // 日志级别由 `DUBHE_LOG` 控制（语法同 `RUST_LOG`，例如
    // `DUBHE_LOG=debug` 或 `DUBHE_LOG=dubhe=trace,quinn=warn`）。
    //
    // 为什么不用 `RUST_LOG`：那是 reqwest/rustls 等第三方库的约定，多个
    // 依赖都会读它，容易互相干扰；用一个项目自己的变量更可控。
    //
    // 未设置时保持 INFO，与历史行为一致。shadowsocks 一律关闭：协议库的
    // 原生日志可能包含 EIH/身份哈希。
    let filter = match std::env::var("DUBHE_LOG") {
        Ok(value) if !value.trim().is_empty() => {
            tracing_subscriber::filter::EnvFilter::try_new(&value)
                .unwrap_or_else(|error| {
                    eprintln!("DUBHE_LOG 无效（{error}），回退到 info");
                    tracing_subscriber::filter::EnvFilter::new("info")
                })
                .add_directive("shadowsocks=off".parse().expect("静态指令"))
        }
        _ => tracing_subscriber::filter::EnvFilter::new("info")
            .add_directive("shadowsocks=off".parse().expect("静态指令")),
    };
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_writer(writer)
                .with_filter(filter),
        )
        .init();
    if let Err(error) = execute(Cli::parse()).await {
        // 下层错误只提供脱敏分类，不打印配置原文或协议载荷。
        tracing::error!(event="fatal", reason=%error);
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}
async fn execute(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Version => println!("dubhe {}", env!("CARGO_PKG_VERSION")),
        Command::EchKeygen {
            public_name,
            config_id,
            max_name_len,
        } => {
            let kp =
                dubhe::tls::ech::generate_keypair(&public_name, config_id, Some(max_name_len))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "config_id": kp.config_id,
                    "public_name": kp.public_name,
                    "maximum_name_length": kp.maximum_name_length,
                    "config": kp.config_base64,
                    "config_pem": kp.config_pem,
                    "private_key": kp.private_key_base64,
                }))?
            );
        }
        Command::Mldsa65Keygen => {
            let (seed, verify) = dubhe::tls::reality_mldsa::generate_mldsa65_keypair()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "mldsa65_seed": seed,
                    "mldsa65_verify": verify,
                }))?
            );
        }
        #[cfg(feature = "sudoku")]
        Command::SudokuKeygen { split_from } => {
            let out = dubhe::protocol::sudoku::keygen(split_from.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Command::Check { config } => {
            let config = read_config(config)?;
            Server::check(&config)?;
            println!("配置检查通过");
        }
        #[cfg(feature = "tools")]
        Command::Export {
            to,
            config,
            host,
            output,
        } => {
            let config = read_config(config)?;
            Server::check(&config)?;
            if host.trim().is_empty() {
                return Err(anyhow::anyhow!("--host 不得为空"));
            }
            let targets: Vec<dubhe::export::Target> = if to == "all" {
                vec![
                    dubhe::export::Target::Xray,
                    dubhe::export::Target::SingBox,
                    dubhe::export::Target::Mihomo,
                    dubhe::export::Target::Anywhere,
                ]
            } else {
                vec![dubhe::export::Target::parse(&to)?]
            };
            let mut report = dubhe::export::ExportReport::default();
            let nodes = dubhe::export::nodes(&config, host.trim(), &mut report);
            if nodes.is_empty() {
                // 原因必须先打出来，否则用户只看到一句「没有可导出」。
                if !report.notes.is_empty() {
                    eprintln!("{}", report.notes.join("\n"));
                }
                return Err(anyhow::anyhow!("配置里没有可导出的入站"));
            }
            // 先在内存里生成全部目标，任何一个目标没有可用节点就整体失败：
            // `--to all` 不能留下半套文件，更不能把纯直连配置冒充成导出结果。
            let mut rendered = Vec::with_capacity(targets.len());
            for target in targets {
                // 失败时也要把跳过原因打出来，否则用户只看到「没有可用节点」。
                let value = match dubhe::export::export(target, &nodes, &mut report) {
                    Ok(value) => value,
                    Err(error) => {
                        if !report.notes.is_empty() {
                            eprintln!("{}", report.notes.join("\n"));
                        }
                        return Err(error);
                    }
                };
                rendered.push((target, serde_json::to_string_pretty(&value)? + "\n"));
            }
            std::fs::create_dir_all(&output)?;
            for (target, text) in rendered {
                let path = output.join(format!("{}.json", target.file_name()));
                write_private(&path, &text)?;
                println!("{}", path.display());
            }
            if !report.notes.is_empty() {
                eprintln!("{}", report.notes.join("\n"));
            }
        }
        #[cfg(feature = "tools")]
        Command::Convert {
            from,
            input,
            output,
            ca_file,
            report: report_path,
        } => {
            let text =
                std::fs::read_to_string(&input).map_err(|_| anyhow::anyhow!("转换输入不可读取"))?;
            let ca_file = ca_file
                .map(|path| {
                    path.to_str()
                        .map(str::to_owned)
                        .ok_or_else(|| anyhow::anyhow!("--ca-file 必须是有效 UTF-8 路径"))
                })
                .transpose()?;
            let converted = match from.as_str() {
                "xray" => dubhe::convert::from_xray(&text, ca_file.as_deref())?,
                other => {
                    return Err(anyhow::anyhow!(
                        "暂不支持的来源格式 {other}（当前仅支持 xray）"
                    ));
                }
            };
            let rendered = serde_json::to_string_pretty(&converted.json)?;
            let report = converted.report;
            match output {
                Some(path) => write_private(&path, &(rendered + "\n"))
                    .map_err(|_| anyhow::anyhow!("转换输出不可写入"))?,
                None => println!("{rendered}"),
            }
            if !report.notes.is_empty() {
                let text = report.notes.join("\n") + "\n";
                match report_path {
                    Some(path) => std::fs::write(&path, text)
                        .map_err(|_| anyhow::anyhow!("转换报告不可写入"))?,
                    None => eprint!("{text}"),
                }
            }
        }
        Command::Run { config } => {
            let path = config;
            let config = read_config(path.clone())?;
            run(path, config).await?;
        }
    }
    Ok(())
}
/// 导出/转换结果里有 UUID、密码与 REALITY 私钥，必须 0600。
///
/// 先写同目录的临时文件（创建即 0600），再原子替换目标：
/// - 已有 0644 文件不会在写入期间先被截断、又以旧权限可读；
/// - 中途失败时旧文件保持完整，不会留下半份配置。
///
/// 目标是符号链接时替换链接本身，不跟随写入（避免改写链接指向的文件）。
#[cfg(feature = "tools")]
fn write_private(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let name = path.file_name().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "输出路径缺少文件名")
        })?;
        // 独占创建：固定名字 + create(true) 会跟随已有对象（包括链接），
        // 在共享可写目录里可能覆盖别人的文件。用 pid + 纳秒做候选，撞上就换。
        let mut temp = path.to_path_buf();
        let mut file = None;
        for _ in 0..16 {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|value| value.as_nanos())
                .unwrap_or_default();
            temp = path.with_file_name(format!(
                ".{}.{}.{}.tmp",
                name.to_string_lossy(),
                std::process::id(),
                stamp
            ));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp)
            {
                Ok(opened) => {
                    file = Some(opened);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        let Some(mut file) = file else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "无法创建独占临时文件",
            ));
        };
        let written = (|| -> std::io::Result<()> {
            file.write_all(text.as_bytes())?;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            file.sync_all()?;
            std::fs::rename(&temp, path)
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        written
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, text)
    }
}

/// 配置内容比较；序列化失败按“已变化”处理，走完整重启。
fn same_config(left: &Config, right: &Config) -> bool {
    match (serde_json::to_value(left), serde_json::to_value(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

/// 除 `deployment_id` 外业务配置是否完全相同。
///
/// 面板换标签但没改内容时走元数据路径：接受新标签，不做无谓的重绑定。
fn same_business_config(left: &Config, right: &Config) -> bool {
    let business = |config: &Config| {
        let mut value = serde_json::to_value(config).ok()?;
        if let Some(object) = value.as_object_mut() {
            object.remove("deployment_id");
        }
        Some(value)
    };
    matches!((business(left), business(right)), (Some(left), Some(right)) if left == right)
}

/// 读取重载候选，区分「读不到」与「配置无效」——两者要给面板不同的错误码，
/// 不能都归成一次普通失败。
enum Candidate {
    Unreadable,
    Invalid,
    // `Config` 很大，装箱避免把枚举体撑到配置大小。
    Valid(Box<Config>),
}

fn read_candidate(path: &PathBuf) -> Candidate {
    match std::fs::read_to_string(path) {
        Err(_) => Candidate::Unreadable,
        Ok(input) => match Config::from_json(&input) {
            Ok(config) => Candidate::Valid(Box::new(config)),
            Err(_) => Candidate::Invalid,
        },
    }
}

/// 是否允许在 Linux 上使用 `SO_REUSEPORT` 先绑新实例、就绪后再停旧实例（零窗口切换）。
///
/// 下列情形自动回落到安全串行「先停旧再绑新」：
/// - 非 Linux 平台（BSD/macOS 的 UDP `SO_REUSEPORT` 路由语义与 Linux 不一致）；
/// - 任一入站使用 `:0` 随机端口（新旧端口不重合，无法重叠交接）；
/// - 任一 NW3 Portal 与新/旧监听地址存在同端口冲突（vendored `nowhere` 套接字未设 `SO_REUSEPORT`）；
/// - 新/旧 `api.listen` 与对方业务入站存在同端口交叉占用。
#[cfg(unix)]
fn can_overlap_rebind(old: &Config, new: &Config) -> bool {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (old, new);
        false
    }
    #[cfg(target_os = "linux")]
    {
        if old
            .inbounds
            .iter()
            .any(|inbound| inbound.listen.port() == 0)
            || new
                .inbounds
                .iter()
                .any(|inbound| inbound.listen.port() == 0)
        {
            return false;
        }
        let nw3_clash = old.inbounds.iter().any(|old_in| {
            matches!(old_in.spec, dubhe::config::InboundSpec::Nw3(_))
                && new
                    .inbounds
                    .iter()
                    .any(|new_in| new_in.listen == old_in.listen)
        }) || new.inbounds.iter().any(|new_in| {
            matches!(new_in.spec, dubhe::config::InboundSpec::Nw3(_))
                && old
                    .inbounds
                    .iter()
                    .any(|old_in| old_in.listen == new_in.listen)
        });
        if nw3_clash {
            return false;
        }
        let old_api_clash = old.api.as_ref().is_some_and(|api| {
            new.inbounds
                .iter()
                .any(|inbound| inbound.listen == api.listen)
        });
        let new_api_clash = new.api.as_ref().is_some_and(|api| {
            old.inbounds
                .iter()
                .any(|inbound| inbound.listen == api.listen)
        });
        !old_api_clash && !new_api_clash
    }
}

#[cfg(unix)]
enum PendingApi {
    Reuse(String),
    New {
        listen: std::net::SocketAddr,
        listener: tokio::net::TcpListener,
        token: String,
    },
    Disable,
}

#[cfg(unix)]
fn prepare_api_transition(
    current: Option<&PersistentAdmin>,
    next_api: Option<&dubhe::config::ApiConfig>,
) -> Result<PendingApi> {
    match (current, next_api) {
        (Some(admin), Some(api)) if admin.listen() == api.listen => {
            let token = api
                .load_token()
                .map_err(|error| anyhow::anyhow!("API token 加载失败: {error}"))?;
            Ok(PendingApi::Reuse(token))
        }
        (_, Some(api)) => {
            let (listener, token) = PersistentAdmin::prepare(api)?;
            Ok(PendingApi::New {
                listen: api.listen,
                listener,
                token,
            })
        }
        (_, None) => Ok(PendingApi::Disable),
    }
}

#[cfg(unix)]
async fn commit_api_transition(
    admin: &mut Option<PersistentAdmin>,
    pending: PendingApi,
    binding: AdminBinding,
    apply: &std::sync::Arc<ApplyState>,
) -> Result<()> {
    match pending {
        PendingApi::Reuse(token) => {
            if let Some(existing) = admin.as_ref() {
                existing.attach(binding, Some(token));
            }
        }
        PendingApi::New {
            listen,
            listener,
            token,
        } => {
            let next_admin = PersistentAdmin::start_prepared(
                listen,
                listener,
                token,
                binding,
                Some(apply.clone()),
            )?;
            if let Some(old) = admin.replace(next_admin) {
                old.shutdown().await;
            }
        }
        PendingApi::Disable => {
            if let Some(old) = admin.take() {
                old.shutdown().await;
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
async fn run(path: PathBuf, mut config: Config) -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    // SIGHUP：
    // - 配置未变：仅原地轮换 TCP/TLS 证书；
    // - 路由/DNS/嗅探/多用户变更：零停机热替换 `Context` 并即时断开被删/轮换用户的活跃会话；
    // - 结构性入站变更：Linux 上借助 `SO_REUSEPORT` 先绑新实例、就绪后再排空旧实例（零停机窗口，
    //   候选绑定失败时旧实例完全不受影响）；非 Linux 或存在 `:0`/NW3 约束时走安全先停后绑。
    let mut hangup = signal(SignalKind::hangup())?;
    let use_reuse_port = cfg!(target_os = "linux");
    let mut stop = CancellationToken::new();
    // 状态句柄属于进程，不属于某个 Server 实例：重建与回退必须复用同一个
    // Arc，否则面板看到的 `instance_id` 会变，无法确认是自己那次提交。
    let apply = ApplyState::new(config.deployment_id.clone());
    let server = Server::bind_without_api(config.clone(), use_reuse_port)
        .await?
        .with_apply_state(apply.clone());
    let mut persistent_admin = match &config.api {
        Some(api) => Some(PersistentAdmin::start(api, &server, Some(apply.clone()))?),
        None => None,
    };
    let mut reload = server.reload_handle();
    let mut hot = server.hot_reload_handle();
    let mut current_stats = server.stats();
    let mut running = tokio::spawn(server.run(stop.clone()));
    let mut draining: Option<tokio::task::JoinHandle<Result<()>>> = None;
    loop {
        tokio::select! {
            result = &mut running => {
                if let Some(old) = draining.take() {
                    let _ = old.await;
                }
                if let Some(admin) = persistent_admin.take() {
                    admin.shutdown().await;
                }
                return result.map_err(|error| anyhow::anyhow!("服务端任务异常退出: {error}"))?;
            }
            drained = async {
                match &mut draining {
                    Some(handle) => Some(handle.await),
                    None => std::future::pending().await,
                }
            } => {
                draining = None;
                if let Some(Ok(Err(error))) = drained {
                    tracing::error!(event = "reload_drain", reason = %error);
                }
            }
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
            _ = hangup.recv() => {
                let attempt = apply.begin();
                // 磁盘读取、配置校验、路由/Geo 编译与证书轮换全部放入阻塞线程池，
                // 避免 SIGHUP 卡住 Tokio 数据面工作线程。
                let candidate_path = path.clone();
                let candidate = match tokio::task::spawn_blocking(move || read_candidate(&candidate_path)).await {
                    Ok(candidate) => candidate,
                    Err(_) => Candidate::Unreadable,
                };
                let new_config = match candidate {
                    Candidate::Valid(config) => *config,
                    Candidate::Unreadable => {
                        tracing::error!(event = "reload", reason = "配置文件不可读取");
                        apply.finish(attempt, ApplyMode::Validate, ApplyResult::Rejected,
                            Some(ApplyErrorCode::ConfigUnreadable), None);
                        continue;
                    }
                    Candidate::Invalid => {
                        tracing::error!(event = "reload", reason = "配置无效");
                        apply.finish(attempt, ApplyMode::Validate, ApplyResult::Rejected,
                            Some(ApplyErrorCode::ConfigInvalid), None);
                        continue;
                    }
                };
                apply.set_candidate(attempt, new_config.deployment_id.clone());
                // 复用当前标签却改了业务内容：拒绝，否则一个标签会指向两份配置。
                if new_config.deployment_id.is_some()
                    && new_config.deployment_id == config.deployment_id
                    && !same_business_config(&config, &new_config)
                {
                    tracing::error!(event = "reload", reason = "deployment_id 被复用");
                    apply.finish(attempt, ApplyMode::Validate, ApplyResult::Rejected,
                        Some(ApplyErrorCode::DeploymentIdReused), None);
                    continue;
                }
                if same_config(&config, &new_config) {
                    let reload_handle = reload.clone();
                    let outcome = tokio::task::spawn_blocking(move || reload_handle.reload())
                        .await
                        .unwrap_or_else(|_| Err(anyhow::anyhow!("证书轮换任务异常")));
                    match &outcome {
                        Ok(count) if *count > 0 => {
                            tracing::info!(event = "reload_tls", inbounds = count);
                            // 单纯轮换证书不推进配置代数。
                            apply.finish(attempt, ApplyMode::Tls, ApplyResult::Applied, None, None);
                        }
                        Ok(_) => {
                            tracing::info!(event = "reload_tls", inbounds = 0);
                            apply.finish(attempt, ApplyMode::Tls, ApplyResult::Noop, None, None);
                        }
                        Err(error) => {
                            tracing::error!(event = "reload_tls", reason = %error);
                            apply.finish(attempt, ApplyMode::Tls, ApplyResult::Rejected,
                                Some(ApplyErrorCode::TlsReloadFailed), None);
                        }
                    }
                    continue;
                }
                if same_business_config(&config, &new_config) {
                    // 只换了部署标签：同步尝试轮换证书，接受标签并推进一代，不做无谓的重绑定。
                    let reload_handle = reload.clone();
                    let cert_outcome = tokio::task::spawn_blocking(move || reload_handle.reload())
                        .await
                        .unwrap_or_else(|_| Err(anyhow::anyhow!("证书轮换任务异常")));
                    if let Err(error) = cert_outcome {
                        tracing::error!(event = "reload_tls", reason = %error);
                        apply.finish(attempt, ApplyMode::Metadata, ApplyResult::Rejected,
                            Some(ApplyErrorCode::TlsReloadFailed), None);
                        continue;
                    }
                    config = new_config;
                    tracing::info!(event = "reload_metadata");
                    apply.finish(attempt, ApplyMode::Metadata, ApplyResult::Applied, None,
                        config.deployment_id.clone());
                    continue;
                }
                // 先在阻塞线程池执行静态/资源校验（不重复编译 Router），若可热替换则直接编译一次。
                let check_cfg = new_config.clone();
                let checked = tokio::task::spawn_blocking(move || Server::check_without_router(&check_cfg))
                    .await
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("配置校验任务异常")));
                if let Err(error) = checked {
                    tracing::error!(event = "reload", reason = %error);
                    apply.finish(attempt, ApplyMode::Validate, ApplyResult::Rejected,
                        Some(ApplyErrorCode::ConfigInvalid), None);
                    continue;
                }
                let hot_cfg = new_config.clone();
                let hot_handle = hot.clone();
                let reload_handle = reload.clone();
                let hot_result = tokio::task::spawn_blocking(move || -> Result<bool> {
                    if hot_handle.reload(&hot_cfg)? {
                        // 热替换时顺带轮换证书，避免证书更新被路由变动吞掉。
                        if let Err(error) = reload_handle.reload() {
                            tracing::warn!(event = "reload_tls", reason = %error);
                        }
                        Ok(true)
                    } else {
                        // 需要重建前验证路由/Geo 可编译，避免停掉旧服务后才发现规则错误。
                        dubhe::route::Router::new(&hot_cfg)?;
                        Ok(false)
                    }
                })
                .await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("热重载任务异常")));
                match hot_result {
                    Ok(true) => {
                        let deployment_id = new_config.deployment_id.clone();
                        config = new_config;
                        tracing::info!(event = "reload_hot");
                        apply.finish(attempt, ApplyMode::Hot, ApplyResult::Applied, None,
                            deployment_id);
                        continue;
                    }
                    // 需要重建：不是失败，也不是成功，先标记重绑进行中。
                    Ok(false) => apply.set_mode(attempt, ApplyMode::Rebind),
                    Err(error) => {
                        tracing::error!(event = "reload_hot", reason = %error);
                        apply.finish(attempt, ApplyMode::Hot, ApplyResult::Rejected,
                            Some(ApplyErrorCode::HotApplyFailed), None);
                        continue;
                    }
                }
                // 限制最多保留 1 代排空中的旧实例，避免高频 SIGHUP 无限叠加内存。
                if let Some(mut old) = draining.take() {
                    let mut exit = false;
                    tokio::select! {
                        biased;
                        _ = interrupt.recv() => {
                            old.abort();
                            let _ = old.await;
                            exit = true;
                        }
                        _ = terminate.recv() => {
                            old.abort();
                            let _ = old.await;
                            exit = true;
                        }
                        res = &mut old => {
                            if let Ok(Err(error)) = res {
                                tracing::error!(event = "reload_drain", reason = %error);
                            }
                        }
                    }
                    if exit {
                        break;
                    }
                }

                if can_overlap_rebind(&config, &new_config) {
                    // Linux SO_REUSEPORT 重叠重绑：先绑新实例并等其 ready，再取消旧实例；
                    // 候选绑定或 API 准备失败时，旧实例 0 中断继续服务，并按状态契约报告
                    // `rolled_back + candidate_bind_failed`。
                    let pending_api = match prepare_api_transition(
                        persistent_admin.as_ref(),
                        new_config.api.as_ref(),
                    ) {
                        Ok(pending) => pending,
                        Err(error) => {
                            tracing::error!(event = "reload_bind", reason = %error);
                            apply.finish(
                                attempt,
                                ApplyMode::Rebind,
                                ApplyResult::RolledBack,
                                Some(ApplyErrorCode::CandidateBindFailed),
                                config.deployment_id.clone(),
                            );
                            continue;
                        }
                    };
                    let next = match Server::bind_without_api_with_stats(
                        new_config.clone(),
                        true,
                        Some(current_stats.clone()),
                    )
                    .await
                    {
                        Ok(server) => server,
                        Err(error) => {
                            tracing::error!(event = "reload_bind", reason = %error);
                            apply.finish(
                                attempt,
                                ApplyMode::Rebind,
                                ApplyResult::RolledBack,
                                Some(ApplyErrorCode::CandidateBindFailed),
                                config.deployment_id.clone(),
                            );
                            continue;
                        }
                    };
                    let next_reload = next.reload_handle();
                    let next_hot = next.hot_reload_handle();
                    let next_binding = PersistentAdmin::binding(&next);
                    let next_stop = CancellationToken::new();
                    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
                    let mut next_running = tokio::spawn(
                        next.with_apply_state(apply.clone())
                            .with_ready_signal(ready_tx)
                            .run(next_stop.clone()),
                    );
                    let mut exit = false;
                    let mut started_ok = false;
                    tokio::select! {
                        biased;
                        result = &mut next_running => {
                            tracing::error!(event = "reload_bind", reason = ?result);
                        }
                        _ = interrupt.recv() => exit = true,
                        _ = terminate.recv() => exit = true,
                        ready = ready_rx => {
                            started_ok = ready.is_ok();
                        }
                    }
                    if started_ok
                        && let Err(error) = commit_api_transition(
                            &mut persistent_admin,
                            pending_api,
                            next_binding,
                            &apply,
                        )
                        .await
                    {
                        tracing::error!(event = "reload_bind", reason = %error);
                        started_ok = false;
                    }
                    if started_ok {
                        current_stats.set_timeouts(
                            new_config.limits.idle_timeout_ms,
                            new_config.limits.uplink_only_ms,
                            new_config.limits.downlink_only_ms,
                        );
                        let old_stop = std::mem::replace(&mut stop, next_stop);
                        let mut old_running = std::mem::replace(&mut running, next_running);
                        old_stop.cancel();
                        // 给旧实例最多 100ms 快速退场：空闲旧实例毫秒级释放所有旧监听 FD；
                        // 若仍有存量长连接，所有旧 accept 循环已完成 `drop(socket)`，转交后台
                        // `draining` 槽继续优雅排空。
                        let finished_fast = tokio::select! {
                            biased;
                            _ = interrupt.recv() => { exit = true; false }
                            _ = terminate.recv() => { exit = true; false }
                            res = &mut old_running => {
                                if let Ok(Err(error)) = res {
                                    tracing::error!(event = "reload_drain", reason = %error);
                                }
                                true
                            }
                            _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => false,
                        };
                        if !finished_fast {
                            draining = Some(old_running);
                        }
                        config = new_config;
                        reload = next_reload;
                        hot = next_hot;
                        apply.finish(
                            attempt,
                            ApplyMode::Rebind,
                            ApplyResult::Applied,
                            None,
                            config.deployment_id.clone(),
                        );
                        tracing::info!(event = "reload_overlap_rebind");
                        if exit {
                            break;
                        }
                        continue;
                    }
                    next_stop.cancel();
                    let _ = next_running.await;
                    if exit {
                        break;
                    }
                    apply.finish(
                        attempt,
                        ApplyMode::Rebind,
                        ApplyResult::RolledBack,
                        Some(ApplyErrorCode::CandidateBindFailed),
                        config.deployment_id.clone(),
                    );
                    continue;
                }

                // 非重叠重绑路径（macOS / `:0` 端口 / NW3 冲突）：先停旧再绑新；
                // 若 `api.listen` 未变，持久管理 API 在整个停旧/绑新窗口内保持在线。
                stop.cancel();
                match (&mut running).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => tracing::error!(event = "reload_stop", reason = %error),
                    Err(error) => tracing::error!(event = "reload_stop", reason = %error),
                }
                let api_listen_changed = persistent_admin
                    .as_ref()
                    .map(PersistentAdmin::listen)
                    != new_config.api.as_ref().map(|api| api.listen);
                if api_listen_changed && let Some(old) = persistent_admin.take() {
                    old.shutdown().await;
                }
                let (next, pending_api, outcome) = match async {
                    let pending_api = prepare_api_transition(
                        persistent_admin.as_ref(),
                        new_config.api.as_ref(),
                    )?;
                    let server = Server::bind_without_api(new_config.clone(), use_reuse_port).await?;
                    Ok::<_, anyhow::Error>((server, pending_api))
                }
                .await
                {
                    Ok((server, pending_api)) => {
                        let deployment_id = new_config.deployment_id.clone();
                        config = new_config;
                        (server, pending_api, (ApplyResult::Applied, None, deployment_id))
                    }
                    Err(error) => {
                        tracing::error!(event = "reload_bind", reason = %error);
                        // 回退只恢复旧**配置**，不恢复旧会话与计数器。
                        // 旧配置也绑不上时不要伪报 rolled_back：管理口通常
                        // 已消失，用稳定码留证后退出。
                        let pending_api = match prepare_api_transition(
                            persistent_admin.as_ref(),
                            config.api.as_ref(),
                        ) {
                            Ok(pending) => pending,
                            Err(fallback) => {
                                tracing::error!(event = "rollback_failed", reason = %fallback);
                                return Err(fallback);
                            }
                        };
                        let server = match Server::bind_without_api(config.clone(), use_reuse_port).await {
                            Ok(server) => server,
                            Err(fallback) => {
                                tracing::error!(
                                    event = "rollback_failed",
                                    reason = %fallback
                                );
                                return Err(fallback);
                            }
                        };
                        (
                            server,
                            pending_api,
                            (
                                ApplyResult::RolledBack,
                                Some(ApplyErrorCode::CandidateBindFailed),
                                config.deployment_id.clone(),
                            ),
                        )
                    }
                };
                let next_stats = next.stats();
                let next_binding = PersistentAdmin::binding(&next);
                if let Err(error) = commit_api_transition(
                    &mut persistent_admin,
                    pending_api,
                    next_binding,
                    &apply,
                )
                .await
                {
                    tracing::error!(event = "rollback_failed", reason = %error);
                    return Err(error);
                }
                current_stats = next_stats;
                // 终态等新监听 ready 再提交，避免把「拿到 socket」报成「已启动」。
                let (result, error_code, deployment_id) = outcome;
                apply.stage_commit(attempt, ApplyMode::Rebind, result, error_code, deployment_id);
                reload = next.reload_handle();
                hot = next.hot_reload_handle();
                stop = CancellationToken::new();
                let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
                running = tokio::spawn(
                    next.with_apply_state(apply.clone())
                        .with_ready_signal(ready_tx)
                        .run(stop.clone()),
                );
                // 事件驱动等待新实例 ready（取代 5ms 轮询）；等待期间仍响应退出与启动失败。
                let mut exit = false;
                let mut started_ok = false;
                tokio::select! {
                    biased;
                    result = &mut running => {
                        if let Some(admin) = persistent_admin.take() {
                            admin.shutdown().await;
                        }
                        return result.map_err(|error| anyhow::anyhow!("服务端任务异常退出: {error}"))?;
                    }
                    // 退出信号必须落到下面的统一排空：之前 `{}` + `continue`
                    // 会吞掉这一次信号，进程要等第二次 TERM 才退出。
                    _ = interrupt.recv() => exit = true,
                    _ = terminate.recv() => exit = true,
                    ready = ready_rx => {
                        started_ok = ready.is_ok();
                    }
                }
                if exit {
                    break;
                }
                if !started_ok {
                    tracing::error!(
                        event = "reload_bind",
                        reason = "候选实例未发送 ready 信号即退出"
                    );
                    stop.cancel();
                    let result = (&mut running).await;
                    if let Some(admin) = persistent_admin.take() {
                        admin.shutdown().await;
                    }
                    return match result {
                        Ok(Err(error)) => Err(error),
                        Ok(Ok(())) => Err(anyhow::anyhow!("候选实例未发送 ready 信号即退出")),
                        Err(error) => Err(anyhow::anyhow!("服务端任务异常退出: {error}")),
                    };
                }
                continue;
            }
        }
        break;
    }
    stop.cancel();
    let run_result = running
        .await
        .map_err(|error| anyhow::anyhow!("服务端任务异常退出: {error}"))?;
    if let Some(mut old) = draining.take() {
        tokio::select! {
            biased;
            _ = interrupt.recv() => {
                old.abort();
                let _ = old.await;
            }
            _ = terminate.recv() => {
                old.abort();
                let _ = old.await;
            }
            res = &mut old => {
                if let Ok(Err(error)) = res {
                    tracing::error!(event = "reload_drain", reason = %error);
                }
            }
        }
    }
    if let Some(admin) = persistent_admin.take() {
        admin.shutdown().await;
    }
    run_result
}

#[cfg(not(unix))]
async fn run(_path: PathBuf, config: Config) -> Result<()> {
    let stop = CancellationToken::new();
    // 非 Unix 没有 SIGHUP，`last_apply` 恒为 `null`；但「启动的是哪一版」
    // 仍然可知，不能因为缺重载就退化成库实例的 503。
    let apply = ApplyState::new(config.deployment_id.clone());
    let server = Server::bind(config).await?.with_apply_state(apply);
    let mut running = Box::pin(server.run(stop.clone()));
    tokio::select! {
        result = &mut running => result,
        _ = tokio::signal::ctrl_c() => {
            stop.cancel();
            (&mut running).await
        }
    }
}

fn read_config(path: PathBuf) -> Result<Config> {
    let input = std::fs::read_to_string(path).map_err(|_| anyhow::anyhow!("配置文件不可读取"))?;
    Config::from_json(&input)
}
