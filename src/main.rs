mod acme;
mod aliyun_dns;
mod chmlfrp;
mod config;
mod dns_providers;
mod dns_providers_ext;
mod frpc;
mod frpc_proto;
mod logging;
mod node_monitor;
mod notifier;
mod supervisor;
mod updater;
mod web_api;
mod yamux;

use acme::CertManager;
use anyhow::Result;
use chmlfrp::{ensure_api_auth, ChmlFrpClient};
use config::ConfigStore;
use logging::LogBuffer;
use node_monitor::NodeMonitor;
use notifier::WebhookNotifier;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use supervisor::Supervisor;
use tokio::sync::Notify;
use tracing_subscriber::EnvFilter;
use updater::SelfUpdater;
use web_api::{build_router, AppState};

struct CliArgs {
    config_path: PathBuf,
    listen_override: Option<String>,
    unix_socket: Option<PathBuf>,
    fnos_mode: bool,
}

fn parse_cli_args() -> CliArgs {
    let mut config_path = std::env::var("CHMLFRP_CONFIG")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./data/config.json"));
    let mut listen_override = std::env::var("CHMLFRP_LISTEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut unix_socket = std::env::var("CHMLFRP_UNIX_SOCKET")
        .or_else(|_| std::env::var("SOCKET_PATH"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let mut fnos_mode = std::env::var("FNOS_MODE")
        .map(|v| matches!(v.trim(), "1" | "true" | "TRUE"))
        .unwrap_or(false)
        || std::env::var("TRIM_APPDEST").is_ok();

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" | "-c" => {
                if let Some(val) = args.next() {
                    config_path = PathBuf::from(val);
                }
            }
            "--listen" | "-l" => {
                if let Some(val) = args.next() {
                    listen_override = Some(val);
                }
            }
            "--unix-socket" | "--socket" => {
                if let Some(val) = args.next() {
                    unix_socket = Some(PathBuf::from(val));
                }
            }
            "--fnos" => {
                fnos_mode = true;
            }
            _ => {}
        }
    }
    CliArgs {
        config_path,
        listen_override,
        unix_socket,
        fnos_mode,
    }
}

fn main() -> Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("chmlfrp-lite")
        .enable_all()
        .build()?;

    rt.block_on(async_main())
}

async fn async_main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = parse_cli_args();
    if !cli.fnos_mode {
        updater::cleanup_stale_update_files();
    }
    let config_store = ConfigStore::load_or_init(cli.config_path).await?;
    let logs = LogBuffer::new();
    let restart_notify = Arc::new(Notify::new());
    let monitor = Arc::new(NodeMonitor::new(logs.clone()));
    let certs = Arc::new(CertManager::new(
        config_store.certs_dir().to_path_buf(),
        logs.clone(),
    ));
    let updater = Arc::new(SelfUpdater::new(logs.clone(), restart_notify.clone()));
    let notifier = Arc::new(WebhookNotifier::new(config_store.clone(), logs.clone()));
    let supervisor = Arc::new(Supervisor::new(
        config_store.clone(),
        monitor.clone(),
        certs.clone(),
        logs.clone(),
        notifier.clone(),
    ));
    supervisor.init_from_config().await;

    // Background node & latency refresh loop
    {
        let cfg_store = config_store.clone();
        let mon = monitor.clone();
        let log_buf = logs.clone();
        tokio::spawn(async move {
            loop {
                let cfg = cfg_store.get().await;
                if let Ok(client) = ChmlFrpClient::new(&cfg.chmlfrp_base_url) {
                    let api_tok = ensure_api_auth(&cfg_store, Some(&log_buf))
                        .await
                        .ok()
                        .map(|a| a.api_token);
                    let (tok_opt, is_vip) = match api_tok.as_deref() {
                        Some(tok) => {
                            let vip = client
                                .get_userinfo(tok)
                                .await
                                .map(|u| u.is_vip())
                                .unwrap_or(false);
                            (Some(tok), vip)
                        }
                        None => (None, false),
                    };
                    let need_ping = mon
                        .last_ping_age_secs()
                        .await
                        .map(|a| a >= cfg.monitor.ping_interval_secs)
                        .unwrap_or(true);
                    if let Err(e) = mon.refresh(&client, tok_opt, is_vip, need_ping).await {
                        log_buf.warn("nodes", format!("periodic refresh failed: {}", e));
                    }
                }
                let sleep_secs = cfg_store.get().await.monitor.node_refresh_secs.max(15);
                tokio::time::sleep(Duration::from_secs(sleep_secs)).await;
            }
        });
    }

    // 1-second tunnel health monitor & auto-failover loop
    {
        let sup = supervisor.clone();
        tokio::spawn(async move {
            sup.run_loop().await;
        });
    }

    // Background SSL certificate renewal loop (checks every 6 hours)
    {
        let sup = supervisor.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(60)).await;
            loop {
                sup.check_and_renew_all_certs().await;
                tokio::time::sleep(Duration::from_secs(21_600)).await;
            }
        });
    }

    // Background GitHub Releases update check & optional auto-update loop (disabled in fnOS package mode)
    if !cli.fnos_mode {
        let cfg_store = config_store.clone();
        let upd = updater.clone();
        let log_buf = logs.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(30)).await;
            loop {
                let cfg = cfg_store.get().await;
                if !cfg.update.github_repo.trim().is_empty() {
                    match upd.check_for_update(&cfg).await {
                        Ok(st) if st.has_update && cfg.update.auto_update => {
                            if let Err(e) = upd.apply_update(&cfg, false).await {
                                log_buf.warn("updater", format!("auto-update failed: {}", e));
                            }
                        }
                        Err(e) => {
                            log_buf.warn("updater", format!("periodic update check failed: {}", e));
                        }
                        _ => {}
                    }
                }
                let hours = u64::from(cfg_store.get().await.update.check_interval_hours.clamp(1, 168));
                tokio::time::sleep(Duration::from_secs(hours * 3600)).await;
            }
        });
    }

    let cfg = config_store.get().await;
    let listen_addr = cli.listen_override.unwrap_or(cfg.listen_addr);
    let state = AppState {
        config: config_store,
        monitor,
        supervisor: supervisor.clone(),
        certs,
        updater,
        notifier,
        logs: logs.clone(),
        started_at: Instant::now(),
        device_auth: Arc::new(tokio::sync::RwLock::new(None)),
        fnos_mode: cli.fnos_mode,
    };

    let router = build_router(state);

    if let Some(sock_path) = cli.unix_socket {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Some(parent) = sock_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::remove_file(&sock_path);
            let listener = tokio::net::UnixListener::bind(&sock_path)?;
            let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o666));
            logs.info(
                "daemon",
                format!(
                    "chmlfrp-lite v{} listening on unix socket {} (fnos_mode={})",
                    updater::APP_VERSION,
                    sock_path.display(),
                    cli.fnos_mode
                ),
            );
            axum::serve(listener, router)
                .with_graceful_shutdown(shutdown_signal(restart_notify))
                .await?;
            let _ = std::fs::remove_file(&sock_path);
        }
        #[cfg(not(unix))]
        {
            let _ = sock_path;
            anyhow::bail!("--unix-socket is only supported on Unix/Linux platforms");
        }
    } else {
        let listener = tokio::net::TcpListener::bind(&listen_addr).await?;
        logs.info(
            "daemon",
            format!(
                "chmlfrp-lite v{} listening on http://{}",
                updater::APP_VERSION,
                listen_addr
            ),
        );

        axum::serve(listener, router)
            .with_graceful_shutdown(shutdown_signal(restart_notify))
            .await?;
    }

    logs.info("daemon", "Shutting down child frpc processes...");
    supervisor.cleanup_all_on_shutdown().await;
    Ok(())
}

async fn shutdown_signal(restart_notify: Arc<Notify>) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut sig) = signal(SignalKind::terminate()) {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
        _ = restart_notify.notified() => {},
    }
}
