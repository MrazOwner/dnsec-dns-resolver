//! `dnsec` CLI entry point: parse args, load config, run the server plane.
//!
//! The daemon runs a multi-threaded tokio runtime with UDP/TCP/UDS
//! listeners. SIGHUP reloads the configuration hot (components are
//! rebuilt and swapped behind ArcSwap); SIGINT/SIGTERM shut listeners
//! down gracefully.

use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use tokio::signal::unix::{signal, SignalKind};
use tracing::{error, info};

use dnsec::config::{init_logging, Config};
use dnsec::server::{self, State};

/// dnsec — a DNS resolver with DNSSEC validation, caching and blocking.
#[derive(Parser, Debug)]
#[command(name = "dnsec", version, about, long_about = None)]
struct Cli {
    /// Path to the configuration file (TOML or JSON).
    ///
    /// Falls back to the `DNSEC_CONFIG` environment variable, then to
    /// `/etc/dnsec/dnsec.toml`.
    #[arg(short, long, global = true)]
    config: Option<String>,

    /// Validate the configuration and exit without starting listeners.
    #[arg(long, global = true)]
    check: bool,

    /// Override the log level (e.g. debug, info, warn).
    #[arg(long, global = true)]
    log_level: Option<String>,

    /// Administrative commands that talk to a running daemon.
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Start the resolver daemon in the foreground (the default).
    Run,
    /// Query the daemon over UDS: `dnsec query example.com A`.
    Query {
        /// Domain name to resolve.
        name: String,
        /// Query type: A, AAAA, CNAME, MX, TXT, NS, SOA, PTR, SRV, DS,
        /// DNSKEY, ANY, or a numeric code.
        #[arg(default_value = "A")]
        qtype: String,
        /// Daemon socket path.
        #[arg(short, long, default_value = client::DEFAULT_SOCKET)]
        socket: String,
    },
    /// Print daemon counters as JSON or a table.
    Stats {
        /// Emit raw JSON instead of a table.
        #[arg(short, long)]
        json: bool,
        /// Daemon socket path.
        #[arg(short, long, default_value = client::DEFAULT_SOCKET)]
        socket: String,
    },
    /// Clear the daemon's response cache.
    Flush {
        /// Daemon socket path.
        #[arg(short, long, default_value = client::DEFAULT_SOCKET)]
        socket: String,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Some(Command::Query {
            name,
            qtype,
            socket,
        }) => return dnsec::cli::query::run(&socket, &name, &qtype),
        Some(Command::Stats { json, socket }) => return dnsec::cli::stats::run(&socket, json),
        Some(Command::Flush { socket }) => return dnsec::cli::flush::run(&socket),
        Some(Command::Run) | None => {}
    }

    let config_path = cli
        .config
        .clone()
        .or_else(|| std::env::var("DNSEC_CONFIG").ok())
        .unwrap_or_else(|| "/etc/dnsec/dnsec.toml".to_string());
    let config = match Config::load(&config_path) {
        Ok(cfg) => cfg,
        Err(e) => {
            // Logging may not be up yet; write to stderr directly.
            eprintln!("dnsec: failed to load config: {e}");
            return ExitCode::from(2);
        }
    };

    // Apply CLI log-level override before initializing tracing.
    let mut config = config;
    if let Some(level) = cli.log_level {
        config.logging.level = level;
    }
    init_logging(&config.logging.level);

    info!(
        version = dnsec::VERSION,
        config = %config_path,
        "dnsec starting"
    );

    let state = match State::new(config) {
        Ok(state) => Arc::new(state),
        Err(e) => {
            error!(%e, "failed to initialize resolver state");
            return ExitCode::from(2);
        }
    };

    info!(
        udp_listeners = state.config.load().server.listen_udp.len(),
        tcp_listeners = state.config.load().server.listen_tcp.len(),
        uds = state.config.load().server.uds.is_some(),
        cache_entries = state.config.load().cache.max_entries,
        block_rules = state.config.load().block.len(),
        dnssec = state.config.load().security.dnssec.enabled,
        "configuration validated; components initialized"
    );

    if cli.check {
        info!("configuration check passed");
        return ExitCode::SUCCESS;
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            error!(%e, "failed to build tokio runtime");
            return ExitCode::from(3);
        }
    };

    rt.block_on(run_server(state, config_path))
}

/// Start listeners, then serve until SIGINT/SIGTERM, reloading on SIGHUP.
async fn run_server(state: Arc<State>, config_path: String) -> ExitCode {
    let mut server = server::Server::new(state.clone());
    if let Err(e) = server.start().await {
        error!(%e, "failed to start listeners");
        return ExitCode::from(3);
    }

    let mut hup = signal(SignalKind::hangup()).ok();
    let mut stop = signal(SignalKind::terminate()).ok();
    let mut interrupt = signal(SignalKind::interrupt()).ok();

    loop {
        tokio::select! {
            _ = wait_hup(&mut hup) => {
                match Config::load(&config_path) {
                    Ok(cfg) => {
                        if let Err(e) = state.apply_config(cfg) {
                            error!(%e, "config reload rejected; keeping current config");
                        }
                    }
                    Err(e) => {
                        error!(%e, "config reload failed; keeping current config");
                    }
                }
            }
            _ = wait_stop(&mut stop) => break,
            _ = wait_stop(&mut interrupt) => break,
        }
    }

    info!("shutdown signal received; draining workers");
    server.shutdown().await;
    info!("dnsec stopped");
    ExitCode::SUCCESS
}

/// Await one SIGHUP; never completes when the signal is unavailable.
async fn wait_hup(sig: &mut Option<tokio::signal::unix::Signal>) {
    match sig {
        Some(s) => {
            let _ = s.recv().await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// Await one stop signal; never completes when the signal is unavailable.
async fn wait_stop(sig: &mut Option<tokio::signal::unix::Signal>) {
    match sig {
        Some(s) => {
            let _ = s.recv().await;
        }
        None => std::future::pending::<()>().await,
    }
}
