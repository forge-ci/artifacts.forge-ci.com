use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use forge_artifact::{
    build_daemon_router, build_peer_router, ArtifactClient, CompressionMode, DaemonConfig,
    DaemonState, FetchOptions, UploadPriority, DEFAULT_LOCAL_CACHE_MAX_BYTES,
    DEFAULT_LOCAL_CACHE_TTL_SECS, DEFAULT_ZSTD_LEVEL,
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
        /// Maximum bytes retained in the local completed-artifact LRU cache (0 disables caching).
        #[arg(
            long,
            env = "FORGE_ARTIFACT_LOCAL_CACHE_MAX_BYTES",
            default_value_t = DEFAULT_LOCAL_CACHE_MAX_BYTES
        )]
        local_cache_max_bytes: u64,
        /// TTL in seconds for entries in the local completed-artifact LRU cache.
        #[arg(
            long,
            env = "FORGE_ARTIFACT_LOCAL_CACHE_TTL_SECS",
            default_value_t = DEFAULT_LOCAL_CACHE_TTL_SECS
        )]
        local_cache_ttl_secs: u64,
        /// Optional read-only LAN listener serving only `GET /v1/local/{*key}` and `GET /healthz`.
        #[arg(long, env = "FORGE_ARTIFACT_PEER_BIND")]
        peer_bind: Option<SocketAddr>,
        /// Optional peer runner daemon URL (e.g. `http://192.168.1.56:7892`) for LAN fallback.
        #[arg(long, env = "FORGE_ARTIFACT_PEER_URL")]
        peer_url: Option<String>,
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
        /// Upload queue priority tier (`high`, `normal`, `low`).
        #[arg(long, value_enum, default_value_t = UploadPriority::Normal)]
        priority: UploadPriority,
        /// Streaming compression for tar bundle handoffs (`none`, `auto`, or `zstd`).
        /// Defaults to `none` for rolling-upgrade compatibility with older v0.3/v0.4.0
        /// `fetch --extract` clients; set `--compress auto` (or `FORGE_ARTIFACT_COMPRESS=auto`)
        /// once downstream readers support transparent zstd magic-byte detection.
        /// Ignored when `--raw-file` uploads a single file as-is.
        #[arg(
            long,
            value_enum,
            env = "FORGE_ARTIFACT_COMPRESS",
            default_value_t = CompressionMode::None
        )]
        compress: CompressionMode,
        /// Zstandard compression level (`1..=19`, default `3`) when `--compress` selects zstd.
        #[arg(
            long,
            env = "FORGE_ARTIFACT_COMPRESS_LEVEL",
            default_value_t = DEFAULT_ZSTD_LEVEL,
            value_parser = clap::value_parser!(i32).range(1..=19)
        )]
        compress_level: i32,
    },
    /// Fetch an artifact (local/LAN cache, direct R2 redirect, or live cut-through stalled HTTP stream).
    Fetch {
        #[arg(long)]
        key: String,
        /// Output file path (or extraction directory when `--extract` is set).
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        extract: bool,
        #[arg(long, env = "FORGE_ARTIFACT_UPLOADER_URL")]
        daemon_url: Option<String>,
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

fn resolve_daemon_url(cli_val: Option<String>) -> Option<String> {
    cli_val.filter(|s| !s.trim().is_empty()).or_else(|| {
        std::env::var("FORGE_ARTIFACT_DAEMON_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
    })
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
            local_cache_max_bytes,
            local_cache_ttl_secs,
            peer_bind,
            peer_url,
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
            cfg.local_cache_max_bytes = local_cache_max_bytes;
            cfg.local_cache_ttl = Duration::from_secs(local_cache_ttl_secs);
            cfg.peer_url = peer_url.filter(|s| !s.trim().is_empty());

            let state = DaemonState::new(cfg).await?;
            let listener = tokio::net::TcpListener::bind(bind).await?;
            info!(
                %bind,
                allow_path_handoff = state.config.allow_path_handoff,
                local_cache_max_bytes = state.config.local_cache_max_bytes,
                local_cache_ttl_secs = state.config.local_cache_ttl.as_secs(),
                peer_url = state.config.peer_url.as_deref().unwrap_or(""),
                "forge-artifact daemon listening"
            );

            if let Some(pbind) = peer_bind {
                let peer_listener = tokio::net::TcpListener::bind(pbind).await?;
                info!(%pbind, "forge-artifact read-only peer LAN listener active");
                let main_fut = axum::serve(listener, build_daemon_router(state.clone()));
                let peer_fut = axum::serve(peer_listener, build_peer_router(state));
                tokio::try_join!(main_fut, peer_fut)?;
            } else {
                axum::serve(listener, build_daemon_router(state)).await?;
            }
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
            priority,
            compress,
            compress_level,
        } => {
            let effective_daemon_url = resolve_daemon_url(daemon_url);
            let client = ArtifactClient::new(cache_url, token)?;
            let outcome = if raw_file && paths.len() == 1 {
                client
                    .handoff_with_priority(
                        effective_daemon_url.as_deref(),
                        &key,
                        &paths[0],
                        ttl_secs,
                        false,
                        fallback_direct,
                        priority,
                    )
                    .await?
            } else {
                client
                    .handoff_paths_streaming_with_compression(
                        effective_daemon_url.as_deref(),
                        &key,
                        base_dir.as_deref(),
                        &paths,
                        ttl_secs,
                        fallback_direct,
                        priority,
                        compress,
                        compress_level,
                    )
                    .await?
            };
            println!("{}", serde_json::to_string_pretty(&outcome)?);
        }
        Command::Fetch {
            key,
            out,
            extract,
            daemon_url,
            cache_url,
            token,
            wait_secs,
            expected_sha256,
        } => {
            let effective_daemon_url = resolve_daemon_url(daemon_url);
            let client = ArtifactClient::new(cache_url, token)?;
            let opts = FetchOptions {
                wait_for_registration: Duration::from_secs(wait_secs),
                expected_sha256,
                daemon_url: effective_daemon_url,
                ..Default::default()
            };
            let res = if extract {
                client.fetch_extract(&key, &out, opts).await?
            } else {
                client.fetch(&key, &out, opts).await?
            };
            println!("{}", serde_json::to_string_pretty(&res)?);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handoff_cli_compress_flags_parse_and_validate_bounds() {
        let default_cli = Cli::try_parse_from([
            "forge-artifact",
            "handoff",
            "--key",
            "soldr/1/1/app.tar",
            "--path",
            "dist",
        ])
        .unwrap();
        match default_cli.cmd {
            Command::Handoff {
                compress,
                compress_level,
                ..
            } => {
                assert_eq!(compress, CompressionMode::None);
                assert_eq!(compress_level, DEFAULT_ZSTD_LEVEL);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let auto_cli = Cli::try_parse_from([
            "forge-artifact",
            "handoff",
            "--key",
            "soldr/1/1/app.tar",
            "--path",
            "dist",
            "--compress",
            "auto",
            "--compress-level",
            "1",
        ])
        .unwrap();
        match auto_cli.cmd {
            Command::Handoff {
                compress,
                compress_level,
                ..
            } => {
                assert_eq!(compress, CompressionMode::Auto);
                assert_eq!(compress_level, 1);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let zstd_cli = Cli::try_parse_from([
            "forge-artifact",
            "handoff",
            "--key",
            "soldr/1/1/app.tar",
            "--path",
            "dist",
            "--compress",
            "zstd",
            "--compress-level",
            "19",
        ])
        .unwrap();
        match zstd_cli.cmd {
            Command::Handoff {
                compress,
                compress_level,
                ..
            } => {
                assert_eq!(compress, CompressionMode::Zstd);
                assert_eq!(compress_level, 19);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Level 0 and 20 must be rejected.
        assert!(Cli::try_parse_from([
            "forge-artifact",
            "handoff",
            "--key",
            "k",
            "--path",
            "p",
            "--compress-level",
            "0",
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "forge-artifact",
            "handoff",
            "--key",
            "k",
            "--path",
            "p",
            "--compress-level",
            "20",
        ])
        .is_err());
    }
}
