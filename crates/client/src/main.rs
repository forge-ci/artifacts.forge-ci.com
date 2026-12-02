use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use forge_artifact::{
    build_daemon_router, extract_tar_atomic, pack_paths_to_tar, ArtifactClient, DaemonConfig,
    DaemonState, FetchOptions,
};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "forge-artifact",
    about = "Forge CI streaming artifact uploader daemon and CLI"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the per-runner persistent async uploader daemon.
    Daemon {
        #[arg(
            long,
            env = "FORGE_ARTIFACT_DAEMON_BIND",
            default_value = "127.0.0.1:7891"
        )]
        bind: SocketAddr,
        #[arg(
            long,
            env = "FORGE_ARTIFACT_CACHE_URL",
            default_value = "https://artifacts.forge-ci.com"
        )]
        upstream_url: String,
        #[arg(long, env = "FORGE_ARTIFACT_UPLOAD_TOKEN", default_value = "")]
        upload_token: String,
        #[arg(long, env = "FORGE_ARTIFACT_UPLOAD_TOKEN_FILE")]
        upload_token_file: Option<PathBuf>,
        #[arg(
            long,
            env = "FORGE_ARTIFACT_SPOOL_DIR",
            default_value = "/var/cache/forge-artifact-uploader"
        )]
        spool_dir: PathBuf,
        #[arg(long, env = "FORGE_ARTIFACT_MAX_CONCURRENT", default_value_t = 3)]
        max_concurrent_uploads: usize,
        #[arg(long, env = "FORGE_ARTIFACT_MAX_SPOOL_BYTES", default_value_t = 20 * 1024 * 1024 * 1024)]
        max_local_spool_bytes: u64,
        /// Allow legacy filesystem-path POST /handoff (defaults to true only on loopback binds).
        #[arg(long, env = "FORGE_ARTIFACT_ALLOW_PATH_HANDOFF")]
        allow_path_handoff: Option<bool>,
    },
    /// Hand off a file or directory bundle to the runner's async uploader daemon (instant return).
    Handoff {
        #[arg(long)]
        key: String,
        /// One or more files/directories to bundle (or a single file if `--raw-file` is set).
        #[arg(long = "path", required = true)]
        paths: Vec<PathBuf>,
        #[arg(long)]
        base_dir: Option<PathBuf>,
        /// Upload the single `--path` file as-is without tar wrapping.
        #[arg(long)]
        raw_file: bool,
        #[arg(long, env = "FORGE_ARTIFACT_UPLOADER_URL")]
        daemon_url: Option<String>,
        #[arg(
            long,
            env = "FORGE_ARTIFACT_CACHE_URL",
            default_value = "https://artifacts.forge-ci.com"
        )]
        cache_url: String,
        #[arg(long, env = "FORGE_ARTIFACT_UPLOAD_TOKEN")]
        token: Option<String>,
        #[arg(long)]
        ttl_secs: Option<u64>,
        #[arg(long, default_value_t = true)]
        fallback_direct: bool,
    },
    /// Fetch an artifact (direct R2 redirect or live cut-through stalled HTTP stream).
    Fetch {
        #[arg(long)]
        key: String,
        /// Output file path (or extraction directory when `--extract` is set).
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        extract: bool,
        #[arg(
            long,
            env = "FORGE_ARTIFACT_CACHE_URL",
            default_value = "https://artifacts.forge-ci.com"
        )]
        cache_url: String,
        #[arg(long, env = "FORGE_ARTIFACT_DOWNLOAD_TOKEN")]
        token: Option<String>,
        #[arg(long, default_value_t = 60)]
        wait_secs: u64,
        #[arg(long)]
        expected_sha256: Option<String>,
    },
    /// Trigger an admin janitor sweep on `artifacts.forge-ci.com`.
    Sweep {
        #[arg(
            long,
            env = "FORGE_ARTIFACT_CACHE_URL",
            default_value = "https://artifacts.forge-ci.com"
        )]
        cache_url: String,
        #[arg(long, env = "FORGE_ARTIFACT_ADMIN_TOKEN")]
        token: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, default_value_t = true)]
        include_r2: bool,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Command::Daemon {
            bind,
            upstream_url,
            upload_token,
            upload_token_file,
            spool_dir,
            max_concurrent_uploads,
            max_local_spool_bytes,
            allow_path_handoff,
        } => {
            let token = if let Some(path) = upload_token_file {
                std::fs::read_to_string(path)?.trim().to_string()
            } else {
                upload_token
            };
            let mut cfg = DaemonConfig::new(upstream_url, token, spool_dir);
            cfg.max_concurrent_uploads = max_concurrent_uploads;
            cfg.max_local_spool_bytes = max_local_spool_bytes;
            cfg.allow_path_handoff = allow_path_handoff.unwrap_or_else(|| bind.ip().is_loopback());
            let state = DaemonState::new(cfg).await?;
            let listener = tokio::net::TcpListener::bind(bind).await?;
            info!(
                %bind,
                allow_path_handoff = state.config.allow_path_handoff,
                "forge-artifact daemon listening"
            );
            axum::serve(listener, build_daemon_router(state)).await?;
        }
        Command::Handoff {
            key,
            paths,
            base_dir,
            raw_file,
            daemon_url,
            cache_url,
            token,
            ttl_secs,
            fallback_direct,
        } => {
            let effective_daemon_url = daemon_url.filter(|s| !s.trim().is_empty()).or_else(|| {
                std::env::var("FORGE_ARTIFACT_DAEMON_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });
            let client = ArtifactClient::new(cache_url, token)?;
            let (src_file, move_source, _tmp_guard) = if raw_file && paths.len() == 1 {
                (paths[0].clone(), false, None)
            } else {
                let tmp_path = std::env::temp_dir()
                    .join(format!("forge-artifact-{}.tar", uuid::Uuid::new_v4()));
                pack_paths_to_tar(base_dir.as_deref(), &paths, &tmp_path)?;
                (tmp_path.clone(), true, Some(tmp_path))
            };

            let outcome = client
                .handoff(
                    effective_daemon_url.as_deref(),
                    &key,
                    &src_file,
                    ttl_secs,
                    move_source,
                    fallback_direct,
                )
                .await?;
            if let Some(tmp) = _tmp_guard {
                let _ = std::fs::remove_file(tmp);
            }
            println!("{}", serde_json::to_string_pretty(&outcome)?);
        }
        Command::Fetch {
            key,
            out,
            extract,
            cache_url,
            token,
            wait_secs,
            expected_sha256,
        } => {
            let client = ArtifactClient::new(cache_url, token)?;
            let opts = FetchOptions {
                wait_for_registration: Duration::from_secs(wait_secs),
                expected_sha256,
                ..Default::default()
            };
            if extract {
                let tmp_tar = std::env::temp_dir()
                    .join(format!("forge-artifact-fetch-{}.tar", uuid::Uuid::new_v4()));
                let res = client.fetch(&key, &tmp_tar, opts).await?;
                extract_tar_atomic(&tmp_tar, &out)?;
                let _ = std::fs::remove_file(&tmp_tar);
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                let res = client.fetch(&key, &out, opts).await?;
                println!("{}", serde_json::to_string_pretty(&res)?);
            }
        }
        Command::Sweep {
            cache_url,
            token,
            dry_run,
            include_r2,
        } => {
            let client = ArtifactClient::new(cache_url, token)?;
            let report = client.sweep(dry_run, include_r2).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
    }
    Ok(())
}
