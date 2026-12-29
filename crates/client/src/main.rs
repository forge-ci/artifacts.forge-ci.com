use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use forge_artifact::{
    build_daemon_router, build_peer_router, ArtifactClient, CompressionMode, DaemonConfig,
    DaemonState, FetchOptions, HandoffOutcome, UploadPriority, DEFAULT_DIRECT_R2_MIN_BYTES,
    DEFAULT_LOCAL_CACHE_MAX_BYTES, DEFAULT_LOCAL_CACHE_TTL_SECS, DEFAULT_MAX_IN_FLIGHT_CHUNKS,
    DEFAULT_UPLOAD_CHUNK_SIZE, DEFAULT_ZSTD_LEVEL,
};
use forge_artifacts_core::EnvKey;
use tracing::info;
use tracing_subscriber::EnvFilter;

/// Default seconds `handoff` waits for a daemon upload to be durably committed.
const DEFAULT_COMMIT_TIMEOUT_SECS: u64 = 1800;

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
            env = EnvKey::ForgeArtifactDaemonBind.name(),
            default_value = "127.0.0.1:7891"
        )]
        bind: SocketAddr,
        #[arg(
            long,
            env = EnvKey::ForgeArtifactCacheUrl.name(),
            default_value = "https://artifacts.forge-ci.com"
        )]
        upstream_url: String,
        #[arg(long, env = EnvKey::ForgeArtifactUploadToken.name(), default_value = "")]
        upload_token: String,
        #[arg(long, env = EnvKey::ForgeArtifactUploadTokenFile.name())]
        upload_token_file: Option<PathBuf>,
        #[arg(
            long,
            env = EnvKey::ForgeArtifactSpoolDir.name(),
            default_value = "/var/cache/forge-artifact-uploader"
        )]
        spool_dir: PathBuf,
        #[arg(long, env = EnvKey::ForgeArtifactMaxConcurrent.name(), default_value_t = 3)]
        max_concurrent_uploads: usize,
        #[arg(long, env = EnvKey::ForgeArtifactMaxSpoolBytes.name(), default_value_t = 20 * 1024 * 1024 * 1024)]
        max_local_spool_bytes: u64,
        /// Allow legacy filesystem-path POST /handoff (defaults to true only on loopback binds).
        #[arg(long, env = EnvKey::ForgeArtifactAllowPathHandoff.name())]
        allow_path_handoff: Option<bool>,
        /// Maximum bytes retained in the local completed-artifact LRU cache (0 disables caching).
        #[arg(
            long,
            env = EnvKey::ForgeArtifactLocalCacheMaxBytes.name(),
            default_value_t = DEFAULT_LOCAL_CACHE_MAX_BYTES
        )]
        local_cache_max_bytes: u64,
        /// TTL in seconds for entries in the local completed-artifact LRU cache.
        #[arg(
            long,
            env = EnvKey::ForgeArtifactLocalCacheTtlSecs.name(),
            default_value_t = DEFAULT_LOCAL_CACHE_TTL_SECS
        )]
        local_cache_ttl_secs: u64,
        /// Optional read-only LAN listener serving only `GET /v1/local/{*key}` and `GET /healthz`.
        #[arg(long, env = EnvKey::ForgeArtifactPeerBind.name())]
        peer_bind: Option<SocketAddr>,
        /// Optional peer runner daemon URL(s) (e.g. `--peer-url http://192.168.1.56:7892`) for LAN fallback.
        /// May be repeated multiple times or passed as a comma-separated list.
        #[arg(
            long = "peer-url",
            env = EnvKey::ForgeArtifactPeerUrl.name(),
            value_delimiter = ','
        )]
        peer_urls: Vec<String>,
        /// Maximum concurrent in-flight HTTP chunks/parts per WAN upload (default 3).
        #[arg(
            long,
            env = EnvKey::ForgeArtifactMaxInFlightChunks.name(),
            default_value_t = DEFAULT_MAX_IN_FLIGHT_CHUNKS,
            value_parser = parse_nonzero_usize
        )]
        max_in_flight_chunks: usize,
        /// Steady-state WAN chunk size in bytes for chunked relay uploads (default 8388608 = 8 MiB).
        #[arg(
            long,
            env = EnvKey::ForgeArtifactChunkSizeBytes.name(),
            default_value_t = DEFAULT_UPLOAD_CHUNK_SIZE,
            value_parser = parse_nonzero_usize
        )]
        chunk_size_bytes: usize,
        /// Minimum artifact size in bytes to attempt hybrid direct-to-R2 presigned multipart
        /// upload before falling back to chunked relay (default 8388608 = 8 MiB; 0 disables).
        #[arg(
            long,
            env = EnvKey::ForgeArtifactDirectR2MinBytes.name(),
            default_value_t = DEFAULT_DIRECT_R2_MIN_BYTES
        )]
        direct_r2_min_bytes: u64,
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
        #[arg(long, env = EnvKey::ForgeArtifactUploaderUrl.name())]
        daemon_url: Option<String>,
        #[arg(
            long,
            env = EnvKey::ForgeArtifactCacheUrl.name(),
            default_value = "https://artifacts.forge-ci.com"
        )]
        cache_url: String,
        #[arg(long, env = EnvKey::ForgeArtifactUploadToken.name())]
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
            env = EnvKey::ForgeArtifactCompress.name(),
            default_value_t = CompressionMode::None
        )]
        compress: CompressionMode,
        /// Zstandard compression level (`1..=19`, default `3`) when `--compress` selects zstd.
        #[arg(
            long,
            env = EnvKey::ForgeArtifactCompressLevel.name(),
            default_value_t = DEFAULT_ZSTD_LEVEL,
            value_parser = clap::value_parser!(i32).range(1..=19)
        )]
        compress_level: i32,
        /// Return as soon as the daemon has accepted the bytes, without waiting for the upload
        /// to be committed. Unsafe for CI handoffs: a later upload failure is not reported, so
        /// the job skips its fallback and consumers find no artifact.
        #[arg(long, env = EnvKey::ForgeArtifactNoWaitCommit.name())]
        no_wait_commit: bool,
        /// Maximum seconds to wait for a daemon handoff to be durably committed before failing
        /// (non-zero exit) so the caller takes its fallback path.
        #[arg(
            long,
            env = EnvKey::ForgeArtifactCommitTimeoutSecs.name(),
            default_value_t = DEFAULT_COMMIT_TIMEOUT_SECS
        )]
        commit_timeout_secs: u64,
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
        #[arg(long, env = EnvKey::ForgeArtifactUploaderUrl.name())]
        daemon_url: Option<String>,
        #[arg(
            long,
            env = EnvKey::ForgeArtifactCacheUrl.name(),
            default_value = "https://artifacts.forge-ci.com"
        )]
        cache_url: String,
        #[arg(long, env = EnvKey::ForgeArtifactDownloadToken.name())]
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
            env = EnvKey::ForgeArtifactCacheUrl.name(),
            default_value = "https://artifacts.forge-ci.com"
        )]
        cache_url: String,
        #[arg(long, env = EnvKey::ForgeArtifactAdminToken.name())]
        token: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, default_value_t = true)]
        include_r2: bool,
    },
    /// Purge all artifacts matching a key prefix (`DELETE /v1/artifacts/prefix/{prefix}`).
    PurgePrefix {
        #[arg(
            long,
            env = EnvKey::ForgeArtifactCacheUrl.name(),
            default_value = "https://artifacts.forge-ci.com"
        )]
        cache_url: String,
        #[arg(long, env = EnvKey::ForgeArtifactUploadToken.name())]
        token: Option<String>,
        #[arg(long)]
        prefix: String,
    },
}

fn parse_nonzero_usize(s: &str) -> Result<usize, String> {
    let val: usize = s
        .trim()
        .parse()
        .map_err(|e| format!("invalid positive integer '{s}': {e}"))?;
    if val == 0 {
        return Err("value must be >= 1".to_string());
    }
    Ok(val)
}

fn resolve_daemon_url(cli_val: Option<String>) -> Option<String> {
    cli_val
        .filter(|s| !s.trim().is_empty())
        .or_else(|| EnvKey::ForgeArtifactDaemonUrl.get_non_empty())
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
            peer_urls,
            max_in_flight_chunks,
            chunk_size_bytes,
            direct_r2_min_bytes,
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
            cfg.peer_urls = peer_urls
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            cfg.max_in_flight_chunks = max_in_flight_chunks;
            cfg.upload_chunk_size = chunk_size_bytes;
            cfg.direct_r2_min_bytes = direct_r2_min_bytes;

            let state = DaemonState::new(cfg).await?;
            let listener = tokio::net::TcpListener::bind(bind).await?;
            info!(
                %bind,
                allow_path_handoff = state.config.allow_path_handoff,
                local_cache_max_bytes = state.config.local_cache_max_bytes,
                local_cache_ttl_secs = state.config.local_cache_ttl.as_secs(),
                max_in_flight_chunks = state.config.max_in_flight_chunks,
                chunk_size_bytes = state.config.upload_chunk_size,
                direct_r2_min_bytes = state.config.direct_r2_min_bytes,
                peer_urls = ?state.config.peer_urls,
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
            no_wait_commit,
            commit_timeout_secs,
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
            // The daemon accepting the bytes is not success: the job may only report a
            // handoff once the artifact is durably committed, or it skips its fallback and
            // consumers never find the artifact. A failure here exits non-zero.
            if let (HandoffOutcome::Daemon(resp), Some(durl), false) =
                (&outcome, effective_daemon_url.as_deref(), no_wait_commit)
            {
                let rec = client
                    .wait_for_daemon_commit(
                        durl,
                        &resp.job_id,
                        Duration::from_secs(commit_timeout_secs),
                    )
                    .await?;
                info!(
                    key = %rec.key,
                    job_id = %rec.job_id,
                    attempts = rec.attempts,
                    "handoff committed to the artifact cache"
                );
            }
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
        Command::PurgePrefix {
            cache_url,
            token,
            prefix,
        } => {
            let effective_token = token
                .filter(|s| !s.trim().is_empty())
                .or_else(|| EnvKey::ForgeArtifactAdminToken.get_non_empty());
            let client = ArtifactClient::new(cache_url, effective_token)?;
            let resp = client.purge_prefix(&prefix).await?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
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

    #[test]
    fn daemon_cli_wan_chunk_and_direct_r2_flags_parse_and_validate() {
        let default_daemon = Cli::try_parse_from(["forge-artifact", "daemon"]).unwrap();
        match default_daemon.cmd {
            Command::Daemon {
                max_in_flight_chunks,
                chunk_size_bytes,
                direct_r2_min_bytes,
                ..
            } => {
                assert_eq!(max_in_flight_chunks, 3);
                assert_eq!(chunk_size_bytes, 8_388_608);
                assert_eq!(direct_r2_min_bytes, 8_388_608);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let custom_daemon = Cli::try_parse_from([
            "forge-artifact",
            "daemon",
            "--max-in-flight-chunks",
            "6",
            "--chunk-size-bytes",
            "4194304",
            "--direct-r2-min-bytes",
            "0",
        ])
        .unwrap();
        match custom_daemon.cmd {
            Command::Daemon {
                max_in_flight_chunks,
                chunk_size_bytes,
                direct_r2_min_bytes,
                ..
            } => {
                assert_eq!(max_in_flight_chunks, 6);
                assert_eq!(chunk_size_bytes, 4_194_304);
                assert_eq!(direct_r2_min_bytes, 0);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Zero values for chunk concurrency or chunk size must be rejected.
        assert!(
            Cli::try_parse_from(["forge-artifact", "daemon", "--max-in-flight-chunks", "0",])
                .is_err()
        );
        assert!(
            Cli::try_parse_from(["forge-artifact", "daemon", "--chunk-size-bytes", "0",]).is_err()
        );
    }

    #[test]
    fn daemon_cli_peer_url_accepts_single_repeated_and_csv() {
        let none_cli = Cli::try_parse_from(["forge-artifact", "daemon"]).unwrap();
        match none_cli.cmd {
            Command::Daemon { peer_urls, .. } => assert!(peer_urls.is_empty()),
            other => panic!("unexpected command: {other:?}"),
        }

        let single_cli = Cli::try_parse_from([
            "forge-artifact",
            "daemon",
            "--peer-url",
            "http://192.168.1.56:7892",
        ])
        .unwrap();
        match single_cli.cmd {
            Command::Daemon { peer_urls, .. } => {
                assert_eq!(peer_urls, vec!["http://192.168.1.56:7892"]);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let multi_cli = Cli::try_parse_from([
            "forge-artifact",
            "daemon",
            "--peer-url",
            "http://192.168.1.56:7892",
            "--peer-url",
            "http://192.168.1.57:7892",
            "--peer-url",
            "http://192.168.1.58:7892",
        ])
        .unwrap();
        match multi_cli.cmd {
            Command::Daemon { peer_urls, .. } => {
                assert_eq!(
                    peer_urls,
                    vec![
                        "http://192.168.1.56:7892",
                        "http://192.168.1.57:7892",
                        "http://192.168.1.58:7892",
                    ]
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let csv_cli = Cli::try_parse_from([
            "forge-artifact",
            "daemon",
            "--peer-url",
            "http://192.168.1.56:7892,http://192.168.1.57:7892",
        ])
        .unwrap();
        match csv_cli.cmd {
            Command::Daemon { peer_urls, .. } => {
                assert_eq!(
                    peer_urls,
                    vec!["http://192.168.1.56:7892", "http://192.168.1.57:7892"]
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn purge_prefix_and_handoff_ttl_cli_parse() {
        let purge = Cli::try_parse_from([
            "forge-artifact",
            "purge-prefix",
            "--cache-url",
            "http://127.0.0.1:8080",
            "--token",
            "secret-tok",
            "--prefix",
            "soldr/12345/",
        ])
        .unwrap();
        match purge.cmd {
            Command::PurgePrefix {
                cache_url,
                token,
                prefix,
            } => {
                assert_eq!(cache_url, "http://127.0.0.1:8080");
                assert_eq!(token.as_deref(), Some("secret-tok"));
                assert_eq!(prefix, "soldr/12345/");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let handoff = Cli::try_parse_from([
            "forge-artifact",
            "handoff",
            "--key",
            "soldr/12345/1/app.tar",
            "--path",
            "dist",
            "--ttl-secs",
            "1800",
        ])
        .unwrap();
        match handoff.cmd {
            Command::Handoff { ttl_secs, .. } => {
                assert_eq!(ttl_secs, Some(1800));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }
}
