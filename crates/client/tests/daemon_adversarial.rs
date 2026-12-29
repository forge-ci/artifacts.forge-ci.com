use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::Path as AxumPath;
use axum::routing::get;
use axum::{http::StatusCode, Router};
use forge_artifact::{
    build_daemon_router, build_peer_router, extract_tar_atomic, pack_paths_to_tar,
    upload_file_chunked, upload_file_with_mode, ArtifactClient, ChunkedUploadOptions,
    ChunkedUploadRequest, ClientError, CompressionMode, DaemonConfig, DaemonState, FetchOptions,
    HandoffOutcome, JobStatus, UploadMode, UploadPriority, DEFAULT_FIRST_CHUNK_SIZE,
    DEFAULT_UPLOAD_CHUNK_SIZE, DEFAULT_ZSTD_LEVEL, ZSTD_MAGIC,
};
use forge_artifacts_core::memory_store::InMemoryObjectStore;
use forge_artifacts_core::{
    ArtifactRegistry, AuthConfig, JanitorConfig, NormalizedPath, RegistryConfig,
};
use forge_artifacts_server::{serve_on_listener, AppState};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::net::TcpListener;

async fn start_mock_r2_http(store: Arc<InMemoryObjectStore>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = Router::new().route(
        "/forge-ci-artifacts/{*key}",
        get(move |AxumPath(key): AxumPath<String>| {
            let store = store.clone();
            async move {
                match store.get_bytes(&key) {
                    Some(bytes) => (StatusCode::OK, bytes),
                    None => (StatusCode::NOT_FOUND, Vec::new()),
                }
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{addr}/forge-ci-artifacts")
}

/// 1. End-to-end spike simulation:
///    - Build job packs a cross-compiled bundle (`package/soldr` + `tests.tar.zst`) and hands off
///      to the runner daemon -> returns in < 200ms while daemon slowly streams to Render!
///    - Downstream native runner immediately calls `fetch()` -> joins live cut-through stream,
///      stalls cleanly while daemon drips bytes, verifies SHA-256, extracts bundle!
///    - Local daemon spool is deleted once background upload finishes.
#[tokio::test]
async fn daemon_01_instant_handoff_overlaps_slow_upload_and_live_fetch() {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(InMemoryObjectStore::default());
    let r2_base = start_mock_r2_http(store.clone()).await;
    let store = Arc::new(InMemoryObjectStore::new(r2_base));

    let registry = Arc::new(
        ArtifactRegistry::new(
            RegistryConfig {
                spool_dir: NormalizedPath::new(tmp.path()).join("server-spool"),
                ..Default::default()
            },
            store.clone(),
        )
        .await
        .unwrap(),
    );
    let server_state = AppState {
        registry,
        auth: Arc::new(AuthConfig::from_raw_tokens(
            vec!["up-secret".into()],
            vec!["dl-secret".into()],
            vec!["adm-secret".into()],
        )),
        janitor: JanitorConfig::default(),
    };
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let srv_url = format!("http://{srv_addr}");
    tokio::spawn(async move {
        let _ = serve_on_listener(srv_listener, server_state).await;
    });

    // Start per-runner daemon with 25ms per-chunk delay simulating a slow Dell WAN uplink!
    let mut dcfg = DaemonConfig::new(
        &srv_url,
        "up-secret",
        NormalizedPath::new(tmp.path()).join("daemon-spool"),
    );
    dcfg.upload_chunk_size = 64 * 1024;
    dcfg.test_chunk_delay = Some(Duration::from_millis(25));
    dcfg.local_cache_max_bytes = 0; // Explicitly verify immediate spool cleanup when cache disabled.
    let dstate = DaemonState::new(dcfg).await.unwrap();
    let d_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = d_listener.local_addr().unwrap();
    let daemon_url = format!("http://{d_addr}");
    let dstate_for_check = dstate.clone();
    tokio::spawn(async move {
        let _ = axum::serve(d_listener, build_daemon_router(dstate)).await;
    });

    // Stage fake soldr cross-build bundle (~320 KiB -> 5+ chunks -> >125ms upload time).
    let dist_dir = NormalizedPath::new(tmp.path()).join("dist");
    std::fs::create_dir_all(dist_dir.join("package")).unwrap();
    let bin_bytes = vec![0x7Fu8; 200 * 1024];
    let archive_bytes = vec![0x28u8; 160 * 1024];
    std::fs::write(dist_dir.join("package/soldr"), &bin_bytes).unwrap();
    std::fs::write(dist_dir.join("macos-arm64-tests.tar.zst"), &archive_bytes).unwrap();

    let bundle_tar = NormalizedPath::new(tmp.path()).join("bundle.tar");
    pack_paths_to_tar(
        Some(&dist_dir),
        &[
            dist_dir.join("package"),
            dist_dir.join("macos-arm64-tests.tar.zst"),
        ],
        &bundle_tar,
    )
    .unwrap();

    let key = "soldr/46592312841/1/macos-arm64.tar";
    let up_client = ArtifactClient::new(&srv_url, Some("up-secret".into())).unwrap();

    let t0 = Instant::now();
    let outcome = up_client
        .handoff(Some(&daemon_url), key, &bundle_tar, Some(3600), true, false)
        .await
        .unwrap();
    let handoff_elapsed = t0.elapsed();
    let (job_id, expected_sha) = match outcome {
        HandoffOutcome::Daemon(r) => {
            assert!(r.registered, "daemon should register immediately");
            (r.job_id, r.sha256)
        }
        other => panic!("expected Daemon handoff, got {other:?}"),
    };
    assert!(
        handoff_elapsed < Duration::from_millis(500),
        "handoff should return immediately before slow upload finishes; took {handoff_elapsed:?}"
    );

    // Immediately start downstream macOS runner fetch while daemon is still slowly uploading!
    let dl_client = ArtifactClient::new(&srv_url, Some("dl-secret".into())).unwrap();
    let fetched_tar = NormalizedPath::new(tmp.path()).join("fetched.tar");
    let fetch_res = dl_client
        .fetch(
            key,
            &fetched_tar,
            FetchOptions {
                expected_sha256: Some(expected_sha.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(fetch_res.mode, "stream_lease");
    assert_eq!(fetch_res.sha256, expected_sha);

    // Extract tar and verify exact binary & nextest archive contents.
    let extract_dir = NormalizedPath::new(tmp.path()).join("extracted");
    extract_tar_atomic(&fetched_tar, &extract_dir).unwrap();
    assert_eq!(
        std::fs::read(extract_dir.join("package/soldr")).unwrap(),
        bin_bytes
    );
    assert_eq!(
        std::fs::read(extract_dir.join("macos-arm64-tests.tar.zst")).unwrap(),
        archive_bytes
    );

    // Confirm daemon marked job Completed and cleaned up its local spool files.
    for _ in 0..40 {
        let status = dstate_for_check
            .jobs
            .read()
            .await
            .get(&job_id)
            .map(|j| j.status);
        if status == Some(JobStatus::Completed) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        dstate_for_check
            .jobs
            .read()
            .await
            .get(&job_id)
            .unwrap()
            .status,
        JobStatus::Completed
    );
    let leftover = std::fs::read_dir(NormalizedPath::new(tmp.path()).join("daemon-spool"))
        .unwrap()
        .count();
    assert_eq!(
        leftover, 0,
        "daemon must clean up local spool after completion"
    );
}

/// 2. Daemon offline retry & crash recovery: handoff succeeds while server is down,
///    daemon restarts from disk spool, server comes up, upload completes & R2 direct fetch works!
#[tokio::test]
async fn daemon_02_offline_retry_crash_recovery_and_r2_direct_fetch() {
    let tmp = TempDir::new().unwrap();

    // Reserve a free port for the server, then drop listener so server is initially OFFLINE!
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = probe.local_addr().unwrap();
    drop(probe);
    let srv_url = format!("http://{srv_addr}");

    let spool_dir = NormalizedPath::new(tmp.path()).join("daemon-spool");
    let mut dcfg1 = DaemonConfig::new(&srv_url, "up-secret", spool_dir.clone());
    dcfg1.initial_retry_backoff = Duration::from_millis(50);
    let dstate1 = DaemonState::new(dcfg1).await.unwrap();

    let src = NormalizedPath::new(tmp.path()).join("payload.bin");
    let data = vec![0x42u8; 48 * 1024];
    std::fs::write(&src, &data).unwrap();
    let expected_sha = hex::encode(Sha256::digest(&data));
    let key = "soldr/2002/1/recovered.bin";

    // Handoff while upstream server is OFFLINE -> must STILL succeed & persist to disk!
    let resp = dstate1
        .accept_handoff(forge_artifact::HandoffRequest {
            key: key.into(),
            src_path: src,
            ttl_secs: Some(600),
            content_type: None,
            move_source: true,
            priority: UploadPriority::Normal,
        })
        .await
        .unwrap();
    assert!(!resp.registered);
    assert_eq!(resp.sha256, expected_sha);

    // Simulate daemon crash!
    drop(dstate1);
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Now start the upstream server + mock R2 HTTP endpoint!
    let r2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r2_addr = r2_listener.local_addr().unwrap();
    let live_store = Arc::new(InMemoryObjectStore::new(format!(
        "http://{r2_addr}/forge-ci-artifacts"
    )));
    let r2_store_ref = live_store.clone();
    tokio::spawn(async move {
        let r = Router::new().route(
            "/forge-ci-artifacts/{*key}",
            get(move |AxumPath(k): AxumPath<String>| {
                let s = r2_store_ref.clone();
                async move {
                    match s.get_bytes(&k) {
                        Some(b) => (StatusCode::OK, b),
                        None => (StatusCode::NOT_FOUND, Vec::new()),
                    }
                }
            }),
        );
        let _ = axum::serve(r2_listener, r).await;
    });

    let registry = Arc::new(
        ArtifactRegistry::new(
            RegistryConfig {
                spool_dir: NormalizedPath::new(tmp.path()).join("server-spool"),
                ..Default::default()
            },
            live_store.clone(),
        )
        .await
        .unwrap(),
    );
    let srv_listener = TcpListener::bind(srv_addr).await.unwrap();
    tokio::spawn(async move {
        let _ = serve_on_listener(
            srv_listener,
            AppState {
                registry,
                auth: Arc::new(AuthConfig::from_raw_tokens(
                    vec!["up-secret".into()],
                    vec!["dl-secret".into()],
                    vec![],
                )),
                janitor: JanitorConfig::default(),
            },
        )
        .await;
    });

    // Restart daemon on the SAME spool_dir -> automatically recovers & uploads the persisted job!
    let mut dcfg2 = DaemonConfig::new(&srv_url, "up-secret", spool_dir);
    dcfg2.initial_retry_backoff = Duration::from_millis(50);
    let dstate2 = DaemonState::new(dcfg2).await.unwrap();

    for _ in 0..60 {
        let done = dstate2
            .jobs
            .read()
            .await
            .values()
            .any(|j| j.key == key && j.status == JobStatus::Completed);
        if done {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        live_store.get_bytes(key).is_some(),
        "restarted daemon failed to recover and upload persisted job!"
    );

    // Downstream client fetches directly from presigned R2 URL (`mode == "r2_direct"`).
    let dl_client = ArtifactClient::new(&srv_url, Some("dl-secret".into())).unwrap();
    let out = NormalizedPath::new(tmp.path()).join("out.bin");
    let res = dl_client
        .fetch(key, &out, FetchOptions::default())
        .await
        .unwrap();
    assert_eq!(res.mode, "r2_direct");
    assert_eq!(res.sha256, expected_sha);
    assert_eq!(std::fs::read(&out).unwrap(), data);
}

/// 3. Local daemon spool disk budget rejects overflow with 507 Insufficient Storage.
#[tokio::test]
async fn daemon_03_local_spool_cap_rejects_overflow() {
    let tmp = TempDir::new().unwrap();
    let mut dcfg = DaemonConfig::new(
        "http://127.0.0.1:1", // unreachable so job stays queued in local spool
        "tok",
        NormalizedPath::new(tmp.path()).join("spool"),
    );
    dcfg.max_local_spool_bytes = 1024;
    let dstate = DaemonState::new(dcfg).await.unwrap();

    let big = NormalizedPath::new(tmp.path()).join("big.bin");
    std::fs::write(&big, vec![0u8; 2048]).unwrap();
    let err = dstate
        .accept_handoff(forge_artifact::HandoffRequest {
            key: "soldr/3003/1/big.bin".into(),
            src_path: big,
            ttl_secs: None,
            content_type: None,
            move_source: false,
            priority: UploadPriority::Normal,
        })
        .await
        .unwrap_err();
    assert_eq!(err.0, StatusCode::INSUFFICIENT_STORAGE);
}

/// 4. Streaming HTTP handoff (`PUT /v1/handoff/{*key}`) works across container mount boundaries
///    with `allow_path_handoff = false` and overlaps seamlessly with live cut-through stream fetch.
#[tokio::test]
async fn daemon_04_streaming_http_handoff_to_live_fetch() {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(InMemoryObjectStore::default());
    let r2_base = start_mock_r2_http(store.clone()).await;
    let store = Arc::new(InMemoryObjectStore::new(r2_base));

    let registry = Arc::new(
        ArtifactRegistry::new(
            RegistryConfig {
                spool_dir: NormalizedPath::new(tmp.path()).join("server-spool"),
                ..Default::default()
            },
            store.clone(),
        )
        .await
        .unwrap(),
    );
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let srv_url = format!("http://{srv_addr}");
    tokio::spawn(async move {
        let _ = serve_on_listener(
            srv_listener,
            AppState {
                registry,
                auth: Arc::new(AuthConfig::from_raw_tokens(
                    vec!["up-secret".into()],
                    vec!["dl-secret".into()],
                    vec![],
                )),
                janitor: JanitorConfig::default(),
            },
        )
        .await;
    });

    // Daemon with `allow_path_handoff = false` (matches non-loopback `docker0` bind!).
    let mut dcfg = DaemonConfig::new(
        &srv_url,
        "up-secret",
        NormalizedPath::new(tmp.path()).join("daemon-spool"),
    );
    dcfg.allow_path_handoff = false;
    dcfg.upload_chunk_size = 64 * 1024;
    dcfg.test_chunk_delay = Some(Duration::from_millis(20));
    dcfg.local_cache_max_bytes = 0;
    let dstate = DaemonState::new(dcfg).await.unwrap();
    let d_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = d_listener.local_addr().unwrap();
    let daemon_url = format!("http://{d_addr}");
    let dstate_check = dstate.clone();
    tokio::spawn(async move {
        let _ = axum::serve(d_listener, build_daemon_router(dstate)).await;
    });

    let key = "soldr/4004/1/streamed-handoff.tar";
    let payload = vec![0x5Au8; 256 * 1024];
    let expected_sha = hex::encode(Sha256::digest(&payload));

    let http = reqwest::Client::new();
    let put_resp = http
        .put(format!("{daemon_url}/v1/handoff/{key}"))
        .header("content-type", "application/x-tar")
        .header("x-artifact-ttl-secs", "1800")
        .body(payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::ACCEPTED);
    let handoff: forge_artifact::HandoffResponse = put_resp.json().await.unwrap();
    assert_eq!(handoff.key, key);
    assert_eq!(handoff.size_bytes, payload.len() as u64);
    assert_eq!(handoff.sha256, expected_sha);
    assert_eq!(handoff.status, JobStatus::Queued);
    assert!(handoff.registered);

    // Downstream runner joins live cut-through stream and gets exact bytes!
    let dl_client = ArtifactClient::new(&srv_url, Some("dl-secret".into())).unwrap();
    let out_path = NormalizedPath::new(tmp.path()).join("fetched.tar");
    let fetched = dl_client
        .fetch(
            key,
            &out_path,
            FetchOptions {
                expected_sha256: Some(expected_sha.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(fetched.mode, "stream_lease");
    assert_eq!(fetched.sha256, expected_sha);
    assert_eq!(std::fs::read(&out_path).unwrap(), payload);

    for _ in 0..40 {
        if dstate_check
            .jobs
            .read()
            .await
            .get(&handoff.job_id)
            .map(|j| j.status)
            == Some(JobStatus::Completed)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        dstate_check
            .jobs
            .read()
            .await
            .get(&handoff.job_id)
            .unwrap()
            .status,
        JobStatus::Completed
    );
    assert_eq!(
        std::fs::read_dir(NormalizedPath::new(tmp.path()).join("daemon-spool"))
            .unwrap()
            .count(),
        0
    );
}

/// 5. Streaming handoff exceeding `max_local_spool_bytes` returns 507 and unlinks partial blob.
#[tokio::test]
async fn daemon_05_streaming_handoff_507_overflow_unlinks_partial_blob() {
    let tmp = TempDir::new().unwrap();
    let spool_dir = NormalizedPath::new(tmp.path()).join("daemon-spool");
    let mut dcfg = DaemonConfig::new("http://127.0.0.1:1", "tok", spool_dir.clone());
    dcfg.max_local_spool_bytes = 4096;
    dcfg.allow_path_handoff = false;
    let dstate = DaemonState::new(dcfg).await.unwrap();

    let d_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = d_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(d_listener, build_daemon_router(dstate)).await;
    });

    // Stream chunked body (unknown Content-Length) that exceeds 4096 bytes mid-stream.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(4);
    tx.send(Ok(bytes::Bytes::from(vec![0x11u8; 2048])))
        .await
        .unwrap();
    tx.send(Ok(bytes::Bytes::from(vec![0x22u8; 4096])))
        .await
        .unwrap();
    drop(tx);
    let stream = futures::stream::poll_fn(move |cx| rx.poll_recv(cx));

    let resp = reqwest::Client::new()
        .put(format!(
            "http://{d_addr}/v1/handoff/soldr/5005/1/overflow.bin"
        ))
        .body(reqwest::Body::wrap_stream(stream))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::INSUFFICIENT_STORAGE);

    // Partial spool blob MUST be unlinked immediately (zero leftover files!).
    let leftover = std::fs::read_dir(&spool_dir).unwrap().count();
    assert_eq!(
        leftover, 0,
        "overflow streaming handoff leaked partial spool blob"
    );
}

/// 6. Legacy `POST /handoff` (`src_path`) is rejected with 403 when `allow_path_handoff = false`.
#[tokio::test]
async fn daemon_06_path_handoff_rejected_when_disabled() {
    let tmp = TempDir::new().unwrap();
    let spool_dir = NormalizedPath::new(tmp.path()).join("daemon-spool");
    let mut dcfg = DaemonConfig::new("http://127.0.0.1:1", "tok", spool_dir.clone());
    dcfg.allow_path_handoff = false;
    let dstate = DaemonState::new(dcfg).await.unwrap();
    let dstate_check = dstate.clone();

    let d_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = d_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(d_listener, build_daemon_router(dstate)).await;
    });

    let secret_file = NormalizedPath::new(tmp.path()).join("host-token");
    std::fs::write(&secret_file, "super-secret-host-token").unwrap();

    let resp = reqwest::Client::new()
        .post(format!("http://{d_addr}/handoff"))
        .json(&forge_artifact::HandoffRequest {
            key: "soldr/6006/1/exfil.txt".into(),
            src_path: secret_file,
            ttl_secs: None,
            content_type: None,
            move_source: false,
            priority: UploadPriority::Normal,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert!(dstate_check.jobs.read().await.is_empty());
    assert_eq!(std::fs::read_dir(&spool_dir).unwrap().count(), 0);
}

/// 7. Daemon end-to-end multi-chunk upload of a >8 MiB payload using the real default 4 MiB
///    chunk size (`POST /v1/upload-chunk` x3 + `POST /v1/upload-complete`) with live cut-through fetch!
#[tokio::test]
async fn daemon_07_multi_chunk_9mib_default_4mib_chunks_with_live_cut_through_fetch() {
    let tmp = TempDir::new().unwrap();
    let r2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r2_addr = r2_listener.local_addr().unwrap();
    let live_store = Arc::new(InMemoryObjectStore::new(format!(
        "http://{r2_addr}/forge-ci-artifacts"
    )));
    let r2_store_ref = live_store.clone();
    tokio::spawn(async move {
        let r = Router::new().route(
            "/forge-ci-artifacts/{*key}",
            get(move |AxumPath(k): AxumPath<String>| {
                let s = r2_store_ref.clone();
                async move {
                    match s.get_bytes(&k) {
                        Some(b) => (StatusCode::OK, b),
                        None => (StatusCode::NOT_FOUND, Vec::new()),
                    }
                }
            }),
        );
        let _ = axum::serve(r2_listener, r).await;
    });

    let registry = Arc::new(
        ArtifactRegistry::new(
            RegistryConfig {
                spool_dir: NormalizedPath::new(tmp.path()).join("server-spool"),
                ..Default::default()
            },
            live_store.clone(),
        )
        .await
        .unwrap(),
    );
    let registry_check = registry.clone();
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let srv_url = format!("http://{srv_addr}");
    tokio::spawn(async move {
        let _ = serve_on_listener(
            srv_listener,
            AppState {
                registry,
                auth: Arc::new(AuthConfig::from_raw_tokens(
                    vec!["up-secret".into()],
                    vec!["dl-secret".into()],
                    vec![],
                )),
                janitor: JanitorConfig::default(),
            },
        )
        .await;
    });

    // Keep default adaptive 512 KiB -> 8 MiB chunk sizes (`DEFAULT_UPLOAD_CHUNK_SIZE`) with 60ms delay per chunk.
    let mut dcfg = DaemonConfig::new(
        &srv_url,
        "up-secret",
        NormalizedPath::new(tmp.path()).join("daemon-spool"),
    );
    assert_eq!(dcfg.upload_first_chunk_size, DEFAULT_FIRST_CHUNK_SIZE);
    assert_eq!(dcfg.upload_first_chunk_size, 512 * 1024);
    assert_eq!(dcfg.upload_chunk_size, DEFAULT_UPLOAD_CHUNK_SIZE);
    assert_eq!(dcfg.upload_chunk_size, 8 * 1024 * 1024);
    dcfg.test_chunk_delay = Some(Duration::from_millis(60));
    dcfg.allow_path_handoff = false;
    dcfg.local_cache_max_bytes = 0;
    // Explicitly test the chunked relay + live cut-through stream path here (mock R2 is GET-only).
    dcfg.direct_r2_min_bytes = 0;
    let dstate = DaemonState::new(dcfg).await.unwrap();
    let dstate_check = dstate.clone();
    let d_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = d_listener.local_addr().unwrap();
    let daemon_url = format!("http://{d_addr}");
    tokio::spawn(async move {
        let _ = axum::serve(d_listener, build_daemon_router(dstate)).await;
    });

    // 9 MiB + 12345 bytes -> 3 sequential chunks (4 MiB + 4 MiB + ~1 MiB).
    let payload_len = 9 * 1024 * 1024 + 12_345;
    let mut payload = Vec::with_capacity(payload_len);
    let mut state: u64 = 0xD1B5_4A32_D192_ED03;
    for _ in 0..payload_len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        payload.push((state >> 56) as u8);
    }
    let expected_sha = hex::encode(Sha256::digest(&payload));

    let src_file = NormalizedPath::new(tmp.path()).join("large-artifact.tar");
    std::fs::write(&src_file, &payload).unwrap();

    let key = "soldr/7007/1/windows-x64-gnu.tar";
    let up_client = ArtifactClient::new(&srv_url, Some("up-secret".into())).unwrap();

    let outcome = up_client
        .handoff(Some(&daemon_url), key, &src_file, Some(1800), true, false)
        .await
        .unwrap();
    let job_id = match outcome {
        HandoffOutcome::Daemon(r) => {
            assert!(r.registered);
            assert_eq!(r.size_bytes, payload_len as u64);
            assert_eq!(r.sha256, expected_sha);
            r.job_id
        }
        other => panic!("expected Daemon handoff, got {other:?}"),
    };

    // Immediately join live cut-through fetch while daemon streams the three 4 MiB chunks!
    let dl_client = ArtifactClient::new(&srv_url, Some("dl-secret".into())).unwrap();
    let out_live = NormalizedPath::new(tmp.path()).join("fetched-live.tar");
    let res_live = dl_client
        .fetch(
            key,
            &out_live,
            FetchOptions {
                expected_sha256: Some(expected_sha.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(res_live.mode, "stream_lease");
    assert_eq!(res_live.size_bytes, payload_len as u64);
    assert_eq!(res_live.sha256, expected_sha);
    assert_eq!(std::fs::read(&out_live).unwrap(), payload);

    // Wait for daemon job to reach Completed and clean up local spool.
    for _ in 0..80 {
        if dstate_check
            .jobs
            .read()
            .await
            .get(&job_id)
            .map(|j| j.status)
            == Some(JobStatus::Completed)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        dstate_check.jobs.read().await.get(&job_id).unwrap().status,
        JobStatus::Completed
    );
    assert_eq!(
        std::fs::read_dir(NormalizedPath::new(tmp.path()).join("daemon-spool"))
            .unwrap()
            .count(),
        0
    );
    let m = registry_check.metrics_snapshot();
    assert_eq!(m.uploads_started, 1);
    assert!(m.reader_stall_waits > 0);

    // Subsequent fetch hits presigned R2 redirect directly!
    let out_r2 = NormalizedPath::new(tmp.path()).join("fetched-r2.tar");
    let res_r2 = dl_client
        .fetch(key, &out_r2, FetchOptions::default())
        .await
        .unwrap();
    assert_eq!(res_r2.mode, "r2_direct");
    assert_eq!(res_r2.sha256, expected_sha);
    assert_eq!(std::fs::read(&out_r2).unwrap(), payload);
}

/// 8. Direct `ArtifactClient::upload_file_direct` uses chunked upload for both multi-chunk
///    and 0-byte files cleanly.
#[tokio::test]
async fn daemon_08_direct_chunked_upload_multi_chunk_and_zero_byte() {
    let tmp = TempDir::new().unwrap();
    let r2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r2_addr = r2_listener.local_addr().unwrap();
    let live_store = Arc::new(InMemoryObjectStore::new(format!(
        "http://{r2_addr}/forge-ci-artifacts"
    )));
    let r2_store_ref = live_store.clone();
    tokio::spawn(async move {
        let r = Router::new().route(
            "/forge-ci-artifacts/{*key}",
            get(move |AxumPath(k): AxumPath<String>| {
                let s = r2_store_ref.clone();
                async move {
                    match s.get_bytes(&k) {
                        Some(b) => (StatusCode::OK, b),
                        None => (StatusCode::NOT_FOUND, Vec::new()),
                    }
                }
            }),
        );
        let _ = axum::serve(r2_listener, r).await;
    });

    let registry = Arc::new(
        ArtifactRegistry::new(
            RegistryConfig {
                spool_dir: NormalizedPath::new(tmp.path()).join("server-spool"),
                ..Default::default()
            },
            live_store.clone(),
        )
        .await
        .unwrap(),
    );
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let srv_url = format!("http://{srv_addr}");
    tokio::spawn(async move {
        let _ = serve_on_listener(
            srv_listener,
            AppState {
                registry,
                auth: Arc::new(AuthConfig::from_raw_tokens(
                    vec!["up-secret".into()],
                    vec!["dl-secret".into()],
                    vec![],
                )),
                janitor: JanitorConfig::default(),
            },
        )
        .await;
    });

    let client = ArtifactClient::new(&srv_url, Some("up-secret".into()))
        .unwrap()
        .with_chunk_upload_options(ChunkedUploadOptions {
            chunk_size: 64 * 1024,
            initial_chunk_backoff: Duration::from_millis(25),
            ..Default::default()
        });

    // Multi-chunk direct upload (200 KiB -> 4 chunks of 64/64/64/8 KiB).
    let data = vec![0x3Cu8; 200 * 1024];
    let data_sha = hex::encode(Sha256::digest(&data));
    let data_file = NormalizedPath::new(tmp.path()).join("direct-multi.bin");
    std::fs::write(&data_file, &data).unwrap();
    let res = client
        .upload_file_direct("soldr/8008/1/direct-multi.bin", &data_file, Some(600))
        .await
        .unwrap();
    assert_eq!(res.size_bytes, data.len() as u64);
    assert_eq!(res.sha256, data_sha);
    assert_eq!(
        live_store
            .get_bytes("soldr/8008/1/direct-multi.bin")
            .unwrap(),
        data
    );

    // Zero-byte direct upload.
    let empty_file = NormalizedPath::new(tmp.path()).join("empty.bin");
    std::fs::write(&empty_file, []).unwrap();
    let empty_sha = hex::encode(Sha256::digest([]));
    let res_empty = client
        .upload_file_direct("soldr/8008/1/empty.bin", &empty_file, Some(600))
        .await
        .unwrap();
    assert_eq!(res_empty.size_bytes, 0);
    assert_eq!(res_empty.sha256, empty_sha);
    assert_eq!(
        live_store.get_bytes("soldr/8008/1/empty.bin").unwrap(),
        Vec::<u8>::new()
    );
}

/// 9. Issue #3: Zero-temp-file streaming `handoff_paths_streaming` & streaming extract-on-download
///    `fetch_extract` over `stream_lease`, `r2_direct`, and `local_lan` (plus `--fallback-direct`).
#[tokio::test]
async fn daemon_09_zero_temp_streaming_handoff_and_streaming_extract_on_download() {
    let tmp = TempDir::new().unwrap();
    let r2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r2_addr = r2_listener.local_addr().unwrap();
    let live_store = Arc::new(InMemoryObjectStore::new(format!(
        "http://{r2_addr}/forge-ci-artifacts"
    )));
    let r2_store_ref = live_store.clone();
    tokio::spawn(async move {
        let r = Router::new().route(
            "/forge-ci-artifacts/{*key}",
            get(move |AxumPath(k): AxumPath<String>| {
                let s = r2_store_ref.clone();
                async move {
                    match s.get_bytes(&k) {
                        Some(b) => (StatusCode::OK, b),
                        None => (StatusCode::NOT_FOUND, Vec::new()),
                    }
                }
            }),
        );
        let _ = axum::serve(r2_listener, r).await;
    });

    let registry = Arc::new(
        ArtifactRegistry::new(
            RegistryConfig {
                spool_dir: NormalizedPath::new(tmp.path()).join("server-spool"),
                ..Default::default()
            },
            live_store.clone(),
        )
        .await
        .unwrap(),
    );
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let srv_url = format!("http://{srv_addr}");
    tokio::spawn(async move {
        let _ = serve_on_listener(
            srv_listener,
            AppState {
                registry,
                auth: Arc::new(AuthConfig::from_raw_tokens(
                    vec!["up-secret".into()],
                    vec!["dl-secret".into()],
                    vec![],
                )),
                janitor: JanitorConfig::default(),
            },
        )
        .await;
    });

    let mut dcfg = DaemonConfig::new(
        &srv_url,
        "up-secret",
        NormalizedPath::new(tmp.path()).join("daemon-spool"),
    );
    dcfg.allow_path_handoff = false;
    dcfg.upload_chunk_size = 64 * 1024;
    dcfg.test_chunk_delay = Some(Duration::from_millis(25));
    let dstate = DaemonState::new(dcfg).await.unwrap();
    let dstate_check = dstate.clone();
    let d_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = d_listener.local_addr().unwrap();
    let daemon_url = format!("http://{d_addr}");
    tokio::spawn(async move {
        let _ = axum::serve(d_listener, build_daemon_router(dstate)).await;
    });

    // Build source directory with executable binary + nested archive (> 200 KiB total).
    let dist_dir = NormalizedPath::new(tmp.path()).join("dist");
    std::fs::create_dir_all(dist_dir.join("package")).unwrap();
    let bin_bytes = vec![0x7Fu8; 140 * 1024];
    let zst_bytes = vec![0x28u8; 120 * 1024];
    let bin_path = dist_dir.join("package/soldr");
    std::fs::write(&bin_path, &bin_bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(dist_dir.join("tests.tar.zst"), &zst_bytes).unwrap();

    let key = "soldr/9009/1/stream-bundle.tar";
    let up_client = ArtifactClient::new(&srv_url, Some("up-secret".into())).unwrap();

    // 1. Zero-temp-file streaming handoff directly from paths -> daemon!
    let outcome = up_client
        .handoff_paths_streaming(
            Some(&daemon_url),
            key,
            Some(&dist_dir),
            &[dist_dir.join("package"), dist_dir.join("tests.tar.zst")],
            Some(1800),
            false,
            UploadPriority::High,
        )
        .await
        .unwrap();
    let (job_id, expected_sha) = match outcome {
        HandoffOutcome::Daemon(r) => {
            assert!(r.registered);
            assert_eq!(r.priority, UploadPriority::High);
            (r.job_id, r.sha256)
        }
        other => panic!("expected Daemon handoff, got {other:?}"),
    };

    // 2. Streaming extract over live `stream_lease` (no daemon_url)!
    let dl_client = ArtifactClient::new(&srv_url, Some("dl-secret".into())).unwrap();
    let out_stream = NormalizedPath::new(tmp.path()).join("out-stream");
    let res_stream = dl_client
        .fetch_extract(
            key,
            &out_stream,
            FetchOptions {
                expected_sha256: Some(expected_sha.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(res_stream.mode, "stream_lease");
    assert_eq!(res_stream.sha256, expected_sha);
    assert_eq!(
        std::fs::read(out_stream.join("package/soldr")).unwrap(),
        bin_bytes
    );
    assert_eq!(
        std::fs::read(out_stream.join("tests.tar.zst")).unwrap(),
        zst_bytes
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(out_stream.join("package/soldr"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
    }

    // Wait for daemon upload to complete (blob transitions into local LRU cache).
    for _ in 0..60 {
        if dstate_check
            .jobs
            .read()
            .await
            .get(&job_id)
            .map(|j| j.status)
            == Some(JobStatus::Completed)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 3. Streaming extract over `r2_direct`!
    let out_r2 = NormalizedPath::new(tmp.path()).join("out-r2");
    let res_r2 = dl_client
        .fetch_extract(key, &out_r2, FetchOptions::default())
        .await
        .unwrap();
    assert_eq!(res_r2.mode, "r2_direct");
    assert_eq!(res_r2.sha256, expected_sha);
    assert_eq!(
        std::fs::read(out_r2.join("package/soldr")).unwrap(),
        bin_bytes
    );

    // 4. Streaming extract over `local_lan`!
    let out_local = NormalizedPath::new(tmp.path()).join("out-local");
    let res_local = dl_client
        .fetch_extract(
            key,
            &out_local,
            FetchOptions {
                daemon_url: Some(daemon_url.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(res_local.mode, "local_lan");
    assert_eq!(res_local.sha256, expected_sha);
    assert_eq!(
        std::fs::read(out_local.join("package/soldr")).unwrap(),
        bin_bytes
    );

    // 5. `--fallback-direct` on `handoff_paths_streaming` when daemon is unreachable!
    let fallback_key = "soldr/9009/1/fallback-bundle.tar";
    let fb_outcome = up_client
        .handoff_paths_streaming(
            Some("http://127.0.0.1:1"),
            fallback_key,
            Some(&dist_dir),
            &[dist_dir.join("tests.tar.zst")],
            Some(600),
            true,
            UploadPriority::Normal,
        )
        .await
        .unwrap();
    assert!(
        matches!(fb_outcome, HandoffOutcome::DirectUpload(_)),
        "expected DirectUpload fallback, got {fb_outcome:?}"
    );
    assert!(live_store.get_bytes(fallback_key).is_some());
}

/// 10. Issue #3 security & atomicity: `fetch_extract` rejects SHA-256 mismatch and `../` tar
///     traversal, deletes staging directory, and leaves `--out` completely untouched!
#[tokio::test]
async fn daemon_10_streaming_extract_rejects_sha256_mismatch_and_traversal_leaving_out_untouched() {
    let tmp = TempDir::new().unwrap();

    // Build a valid tar AND an evil traversal tar.
    let src_dir = NormalizedPath::new(tmp.path()).join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(src_dir.join("good.txt"), b"hello-world").unwrap();
    let good_tar_path = NormalizedPath::new(tmp.path()).join("good.tar");
    pack_paths_to_tar(Some(&src_dir), &[src_dir.join("good.txt")], &good_tar_path).unwrap();
    let good_tar_bytes = std::fs::read(&good_tar_path).unwrap();

    // Hand-craft a raw tar with `../escape.txt` header.
    let evil_tar_bytes = {
        let mut header = [0u8; 512];
        let name = b"../escape.txt";
        header[..name.len()].copy_from_slice(name);
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        header[124..136].copy_from_slice(b"00000000005\0");
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let cksum: u32 = header.iter().map(|&b| b as u32).sum();
        header[148..156].copy_from_slice(format!("{cksum:06o}\0 ").as_bytes());
        let mut out = Vec::new();
        out.extend_from_slice(&header);
        out.extend_from_slice(b"pwned");
        out.resize(1024 + 1024, 0);
        out
    };
    let evil_sha = hex::encode(Sha256::digest(&evil_tar_bytes));

    // Mock local daemon serving both keys.
    let good_ref = Arc::new(good_tar_bytes);
    let evil_ref = Arc::new(evil_tar_bytes);
    let evil_sha_ref = Arc::new(evil_sha);
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_url = format!("http://{mock_addr}");
    let router = Router::new()
        .route(
            "/v1/local/test/corrupt.tar",
            get({
                let data = good_ref.clone();
                move || {
                    let data = data.clone();
                    async move {
                        (
                            StatusCode::OK,
                            [(
                                axum::http::HeaderName::from_static("x-artifact-sha256"),
                                axum::http::HeaderValue::from_static(
                                    "0000000000000000000000000000000000000000000000000000000000000000",
                                ),
                            )],
                            (*data).clone(),
                        )
                    }
                }
            }),
        )
        .route(
            "/v1/local/test/evil.tar",
            get({
                let data = evil_ref.clone();
                let sha = evil_sha_ref.clone();
                move || {
                    let data = data.clone();
                    let sha = sha.clone();
                    async move {
                        (
                            StatusCode::OK,
                            [(
                                axum::http::HeaderName::from_static("x-artifact-sha256"),
                                axum::http::HeaderValue::from_str(&sha).unwrap(),
                            )],
                            (*data).clone(),
                        )
                    }
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, router).await;
    });

    // Pre-populate `--out` with a sentinel file that MUST remain untouched on both failures!
    let out_parent = NormalizedPath::new(tmp.path()).join("workspace");
    let out_dir = out_parent.join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::write(out_dir.join("sentinel.txt"), b"must-remain-untouched").unwrap();

    let client = ArtifactClient::new("http://127.0.0.1:1", None).unwrap();

    // 1. Corrupted SHA-256 rejected!
    let err1 = client
        .fetch_extract(
            "test/corrupt.tar",
            &out_dir,
            FetchOptions {
                daemon_url: Some(mock_url.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err1, ClientError::DigestMismatch { .. }),
        "got {err1:?}"
    );
    assert_eq!(
        std::fs::read(out_dir.join("sentinel.txt")).unwrap(),
        b"must-remain-untouched"
    );
    assert!(!out_dir.join("good.txt").exists());

    // 2. Tar `../escape.txt` traversal rejected!
    let err2 = client
        .fetch_extract(
            "test/evil.tar",
            &out_dir,
            FetchOptions {
                daemon_url: Some(mock_url),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err2, ClientError::InvalidPath(_)), "got {err2:?}");
    assert_eq!(
        std::fs::read(out_dir.join("sentinel.txt")).unwrap(),
        b"must-remain-untouched"
    );
    assert!(!out_parent.join("escape.txt").exists());

    // 3. Zero leftover `.forge-artifact-staging-*` directories in `out_parent`!
    let entries: Vec<String> = std::fs::read_dir(&out_parent)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["out".to_string()]);
}

/// 11. Issue #2 (client side): Adaptive `512 KiB -> 8 MiB` chunk ramp + pipelined concurrent
///     chunks (`N=3`) AND automatic `409 offset_mismatch` sequential fallback on legacy servers!
#[tokio::test]
async fn daemon_11_adaptive_chunk_ramp_pipelined_concurrency_and_409_sequential_fallback() {
    use axum::body::Bytes as AxumBytes;
    use axum::http::HeaderMap;
    use axum::routing::post;
    use axum::Json;
    use forge_artifacts_core::{
        ArtifactPhase, RegisterResponse, UploadChunkResponse, UploadCompleteResponse,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex as StdMutex;

    let tmp = TempDir::new().unwrap();
    // 2.5 MiB payload with first_chunk=512 KiB, steady_chunk=512 KiB -> 5 chunks total
    // (or 9.5 MiB with real 512 KiB -> 8 MiB -> 1 MiB — let's test BOTH!).
    // Test A: Real default 512 KiB first chunk + 1 MiB steady chunks on 4.5 MiB payload -> 5 chunks
    // (chunk 0 = 512 KiB first alone, then chunks 1..4 = 1 MiB each pipelined with N=3!).
    let payload_len = 512 * 1024 + 4 * 1024 * 1024;
    let payload: Vec<u8> = (0..payload_len)
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    let expected_sha = hex::encode(Sha256::digest(&payload));
    let payload_file = NormalizedPath::new(tmp.path()).join("pipelined.bin");
    std::fs::write(&payload_file, &payload).unwrap();

    // --- Part A: Concurrent v0.4 mock server ---
    #[derive(Default)]
    struct ConcurrentMock {
        chunks_received: StdMutex<Vec<(u64, usize)>>,
        assembled: StdMutex<Vec<u8>>,
        chunk0_done: std::sync::atomic::AtomicBool,
        chunk0_overlap_violation: std::sync::atomic::AtomicBool,
        in_flight: AtomicUsize,
        max_in_flight: AtomicUsize,
    }
    let mock = Arc::new(ConcurrentMock {
        assembled: StdMutex::new(vec![0u8; payload_len]),
        ..Default::default()
    });

    let c_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let c_addr = c_listener.local_addr().unwrap();
    let c_url = format!("http://{c_addr}");
    let c_router = Router::new()
        .route(
            "/v1/artifacts/register",
            post(|| async {
                Json(RegisterResponse {
                    key: "test/pipe.bin".into(),
                    upload_id: "uid-pipe".into(),
                    state: ArtifactPhase::Pending,
                    upload_url: "/v1/upload/test/pipe.bin".into(),
                    download_url: "/v1/artifacts/test/pipe.bin".into(),
                    lease_url: "/v1/lease/test/pipe.bin".into(),
                    expires_at: "2099-01-01T00:00:00Z".into(),
                })
            }),
        )
        .route(
            "/v1/upload-chunk/{*key}",
            post({
                let mock = mock.clone();
                move |headers: HeaderMap, body: AxumBytes| {
                    let mock = mock.clone();
                    async move {
                        let offset: u64 = headers
                            .get("x-upload-offset")
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .parse()
                            .unwrap();
                        if offset > 0 && !mock.chunk0_done.load(Ordering::Acquire) {
                            mock.chunk0_overlap_violation.store(true, Ordering::Release);
                        }
                        let cur = mock.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        mock.max_in_flight.fetch_max(cur, Ordering::SeqCst);

                        // Brief delay so concurrent tasks genuinely overlap in flight!
                        tokio::time::sleep(Duration::from_millis(40)).await;

                        {
                            let mut buf = mock.assembled.lock().unwrap();
                            let start = offset as usize;
                            buf[start..start + body.len()].copy_from_slice(&body);
                        }
                        mock.chunks_received
                            .lock()
                            .unwrap()
                            .push((offset, body.len()));
                        if offset == 0 {
                            mock.chunk0_done.store(true, Ordering::Release);
                        }
                        mock.in_flight.fetch_sub(1, Ordering::SeqCst);

                        Json(UploadChunkResponse {
                            key: "test/pipe.bin".into(),
                            upload_id: "uid-pipe".into(),
                            written_bytes: offset + body.len() as u64,
                            deduplicated: false,
                        })
                    }
                }
            }),
        )
        .route(
            "/v1/upload-complete/{*key}",
            post({
                let mock = mock.clone();
                move || {
                    let mock = mock.clone();
                    async move {
                        let buf = mock.assembled.lock().unwrap();
                        let sha = hex::encode(Sha256::digest(&*buf));
                        Json(UploadCompleteResponse {
                            key: "test/pipe.bin".into(),
                            upload_id: "uid-pipe".into(),
                            state: ArtifactPhase::Ready,
                            size_bytes: buf.len() as u64,
                            sha256: sha,
                            expires_at: "2099-01-01T00:00:00Z".into(),
                        })
                    }
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(c_listener, c_router).await;
    });

    let http = reqwest::Client::new();
    let opts = ChunkedUploadOptions {
        first_chunk_size: DEFAULT_FIRST_CHUNK_SIZE, // 512 KiB
        chunk_size: 1024 * 1024,                    // 1 MiB steady chunks for fast test
        max_in_flight_chunks: 3,
        initial_chunk_backoff: Duration::from_millis(20),
        ..Default::default()
    };
    let req = ChunkedUploadRequest {
        base_url: &c_url,
        token: None,
        key: "test/pipe.bin",
        file_path: &payload_file,
        size_bytes: payload.len() as u64,
        sha256: &expected_sha,
        content_type: "application/octet-stream",
        ttl_secs: Some(600),
        existing_upload_id: None,
    };
    let done = upload_file_chunked(&http, &req, &opts).await.unwrap();
    assert_eq!(done.sha256, expected_sha);
    assert!(
        !mock.chunk0_overlap_violation.load(Ordering::Acquire),
        "chunk 0 must finish BEFORE remaining chunks are pipelined!"
    );
    let max_seen = mock.max_in_flight.load(Ordering::SeqCst);
    assert!(
        (2..=3).contains(&max_seen),
        "expected concurrent pipelining (2..=3 in-flight chunks), observed max_in_flight={max_seen}"
    );
    let chunks = mock.chunks_received.lock().unwrap().clone();
    assert_eq!(chunks[0], (0, 512 * 1024), "chunk 0 must be 512 KiB");
    assert_eq!(chunks.len(), 5);
    assert_eq!(*mock.assembled.lock().unwrap(), payload);

    // --- Part B: Legacy v0.3 strict-sequential server returning `409 offset_mismatch` ---
    struct LegacyMock {
        written: StdMutex<Vec<u8>>,
        conflicts_sent: AtomicUsize,
    }
    let legacy = Arc::new(LegacyMock {
        written: StdMutex::new(Vec::new()),
        conflicts_sent: AtomicUsize::new(0),
    });
    let l_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l_addr = l_listener.local_addr().unwrap();
    let l_url = format!("http://{l_addr}");
    let l_router = Router::new()
        .route(
            "/v1/artifacts/register",
            post(|| async {
                Json(RegisterResponse {
                    key: "test/legacy.bin".into(),
                    upload_id: "uid-legacy".into(),
                    state: ArtifactPhase::Pending,
                    upload_url: "/v1/upload/test/legacy.bin".into(),
                    download_url: "/v1/artifacts/test/legacy.bin".into(),
                    lease_url: "/v1/lease/test/legacy.bin".into(),
                    expires_at: "2099-01-01T00:00:00Z".into(),
                })
            }),
        )
        .route(
            "/v1/upload-chunk/{*key}",
            post({
                let legacy = legacy.clone();
                move |headers: HeaderMap, body: AxumBytes| {
                    let legacy = legacy.clone();
                    async move {
                        let offset: u64 = headers
                            .get("x-upload-offset")
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .parse()
                            .unwrap();
                        // Simulate chunk 1 taking longer on the wire so chunk 2 arrives out-of-order
                        // and deterministically triggers `409 offset_mismatch` on the legacy server!
                        if offset == DEFAULT_FIRST_CHUNK_SIZE as u64 {
                            tokio::time::sleep(Duration::from_millis(60)).await;
                        }
                        let mut buf = legacy.written.lock().unwrap();
                        let cur = buf.len() as u64;
                        if offset > cur {
                            legacy.conflicts_sent.fetch_add(1, Ordering::SeqCst);
                            return (
                                StatusCode::CONFLICT,
                                Json(serde_json::json!({
                                    "error": "offset mismatch",
                                    "code": "offset_mismatch",
                                    "expected_offset": cur,
                                })),
                            );
                        }
                        if offset < cur {
                            if offset + body.len() as u64 <= cur {
                                return (
                                    StatusCode::OK,
                                    Json(serde_json::json!({
                                        "key": "test/legacy.bin",
                                        "upload_id": "uid-legacy",
                                        "written_bytes": cur,
                                        "deduplicated": true,
                                    })),
                                );
                            }
                            return (
                                StatusCode::CONFLICT,
                                Json(serde_json::json!({
                                    "error": "offset mismatch",
                                    "code": "offset_mismatch",
                                    "expected_offset": cur,
                                })),
                            );
                        }
                        buf.extend_from_slice(&body);
                        let new_len = buf.len() as u64;
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "key": "test/legacy.bin",
                                "upload_id": "uid-legacy",
                                "written_bytes": new_len,
                                "deduplicated": false,
                            })),
                        )
                    }
                }
            }),
        )
        .route(
            "/v1/upload-complete/{*key}",
            post({
                let legacy = legacy.clone();
                move || {
                    let legacy = legacy.clone();
                    async move {
                        let buf = legacy.written.lock().unwrap();
                        let sha = hex::encode(Sha256::digest(&*buf));
                        Json(UploadCompleteResponse {
                            key: "test/legacy.bin".into(),
                            upload_id: "uid-legacy".into(),
                            state: ArtifactPhase::Ready,
                            size_bytes: buf.len() as u64,
                            sha256: sha,
                            expires_at: "2099-01-01T00:00:00Z".into(),
                        })
                    }
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(l_listener, l_router).await;
    });

    let legacy_req = ChunkedUploadRequest {
        base_url: &l_url,
        token: None,
        key: "test/legacy.bin",
        file_path: &payload_file,
        size_bytes: payload.len() as u64,
        sha256: &expected_sha,
        content_type: "application/octet-stream",
        ttl_secs: Some(600),
        existing_upload_id: None,
    };
    let legacy_done = upload_file_chunked(&http, &legacy_req, &opts)
        .await
        .unwrap();
    assert_eq!(legacy_done.sha256, expected_sha);
    assert!(
        legacy.conflicts_sent.load(Ordering::SeqCst) > 0,
        "legacy server should have triggered 409 offset_mismatch degradation"
    );
    assert_eq!(*legacy.written.lock().unwrap(), payload);
}

/// 12. Issue `gh-runner#586`: Local LRU cache hits while uploading AND after completion,
///     Range support, LRU byte-cap eviction, TTL expiry, and `fetch` local-first -> WAN fallback!
#[tokio::test]
async fn daemon_12_local_lru_cache_hits_eviction_ttl_and_wan_fallback() {
    let tmp = TempDir::new().unwrap();
    let r2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r2_addr = r2_listener.local_addr().unwrap();
    let live_store = Arc::new(InMemoryObjectStore::new(format!(
        "http://{r2_addr}/forge-ci-artifacts"
    )));
    let r2_store_ref = live_store.clone();
    tokio::spawn(async move {
        let r = Router::new().route(
            "/forge-ci-artifacts/{*key}",
            get(move |AxumPath(k): AxumPath<String>| {
                let s = r2_store_ref.clone();
                async move {
                    match s.get_bytes(&k) {
                        Some(b) => (StatusCode::OK, b),
                        None => (StatusCode::NOT_FOUND, Vec::new()),
                    }
                }
            }),
        );
        let _ = axum::serve(r2_listener, r).await;
    });

    let registry = Arc::new(
        ArtifactRegistry::new(
            RegistryConfig {
                spool_dir: NormalizedPath::new(tmp.path()).join("server-spool"),
                ..Default::default()
            },
            live_store.clone(),
        )
        .await
        .unwrap(),
    );
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let srv_url = format!("http://{srv_addr}");
    tokio::spawn(async move {
        let _ = serve_on_listener(
            srv_listener,
            AppState {
                registry,
                auth: Arc::new(AuthConfig::from_raw_tokens(
                    vec!["up-secret".into()],
                    vec!["dl-secret".into()],
                    vec![],
                )),
                janitor: JanitorConfig::default(),
            },
        )
        .await;
    });

    // Configure local LRU cache to hold at most 20 KiB (fits 2 x 8 KiB artifacts, evicts 3rd!).
    let mut dcfg = DaemonConfig::new(
        &srv_url,
        "up-secret",
        NormalizedPath::new(tmp.path()).join("daemon-spool"),
    );
    dcfg.upload_chunk_size = 4 * 1024;
    dcfg.test_chunk_delay = Some(Duration::from_millis(40));
    dcfg.local_cache_max_bytes = 20 * 1024;
    dcfg.local_cache_ttl = Duration::from_secs(60);
    let dstate = DaemonState::new(dcfg).await.unwrap();
    let dstate_check = dstate.clone();
    let d_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = d_listener.local_addr().unwrap();
    let daemon_url = format!("http://{d_addr}");
    tokio::spawn(async move {
        let _ = axum::serve(d_listener, build_daemon_router(dstate)).await;
    });

    let http = reqwest::Client::new();
    let key_a = "soldr/1200/1/a.bin";
    let key_b = "soldr/1200/1/b.bin";
    let key_c = "soldr/1200/1/c.bin";
    let data_a = vec![0xAAu8; 8 * 1024];
    let data_b = vec![0xBBu8; 8 * 1024];
    let data_c = vec![0xCCu8; 8 * 1024];
    let sha_a = hex::encode(Sha256::digest(&data_a));

    // Hand off A -> immediately hit `GET /v1/local/{key_a}` WHILE still uploading!
    let put_a = http
        .put(format!("{daemon_url}/v1/handoff/{key_a}"))
        .body(data_a.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(put_a.status(), StatusCode::ACCEPTED);
    let job_a: forge_artifact::HandoffResponse = put_a.json().await.unwrap();

    // Hit while uploading (full GET + Range 206)!
    let live_local = http
        .get(format!("{daemon_url}/v1/local/{key_a}"))
        .send()
        .await
        .unwrap();
    assert_eq!(live_local.status(), StatusCode::OK);
    assert_eq!(
        live_local
            .headers()
            .get("x-artifact-mode")
            .unwrap()
            .to_str()
            .unwrap(),
        "local-cache"
    );
    assert_eq!(
        live_local
            .headers()
            .get("x-artifact-sha256")
            .unwrap()
            .to_str()
            .unwrap(),
        sha_a
    );
    assert_eq!(
        live_local.bytes().await.unwrap().as_ref(),
        data_a.as_slice()
    );

    let range_resp = http
        .get(format!("{daemon_url}/v1/local/{key_a}"))
        .header("range", "bytes=100-199")
        .send()
        .await
        .unwrap();
    assert_eq!(range_resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(range_resp.bytes().await.unwrap().len(), 100);

    // Wait for A to complete uploading and move into the completed LRU cache.
    for _ in 0..60 {
        if dstate_check
            .jobs
            .read()
            .await
            .get(&job_a.job_id)
            .map(|j| j.status)
            == Some(JobStatus::Completed)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Verify A is STILL served from completed local LRU cache via `ArtifactClient::fetch` (`mode == "local_lan"`)!
    let dl_client = ArtifactClient::new(&srv_url, Some("dl-secret".into())).unwrap();
    let out_a = NormalizedPath::new(tmp.path()).join("fetched-a.bin");
    let res_a = dl_client
        .fetch(
            key_a,
            &out_a,
            FetchOptions {
                daemon_url: Some(daemon_url.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(res_a.mode, "local_lan");
    assert_eq!(res_a.sha256, sha_a);
    assert_eq!(std::fs::read(&out_a).unwrap(), data_a);

    // Upload B and wait for completion.
    let job_b: forge_artifact::HandoffResponse = http
        .put(format!("{daemon_url}/v1/handoff/{key_b}"))
        .body(data_b.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for _ in 0..60 {
        if dstate_check
            .jobs
            .read()
            .await
            .get(&job_b.job_id)
            .map(|j| j.status)
            == Some(JobStatus::Completed)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Touch A so B becomes the least-recently-used entry!
    let touch_a = http
        .get(format!("{daemon_url}/v1/local/{key_a}"))
        .send()
        .await
        .unwrap();
    assert_eq!(touch_a.status(), StatusCode::OK);
    let _ = touch_a.bytes().await.unwrap();

    // Upload C (8 KiB) -> total would be 24 KiB > 20 KiB cap -> B MUST be evicted while A & C stay!
    let job_c: forge_artifact::HandoffResponse = http
        .put(format!("{daemon_url}/v1/handoff/{key_c}"))
        .body(data_c.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for _ in 0..60 {
        if dstate_check
            .jobs
            .read()
            .await
            .get(&job_c.job_id)
            .map(|j| j.status)
            == Some(JobStatus::Completed)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert_eq!(
        http.get(format!("{daemon_url}/v1/local/{key_a}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.get(format!("{daemon_url}/v1/local/{key_c}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.get(format!("{daemon_url}/v1/local/{key_b}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND,
        "LRU entry B must have been evicted"
    );

    // Fetch B with `daemon_url` set -> misses local cache (404) and transparently falls back to WAN `r2_direct`!
    let out_b = NormalizedPath::new(tmp.path()).join("fetched-b.bin");
    let res_b = dl_client
        .fetch(
            key_b,
            &out_b,
            FetchOptions {
                daemon_url: Some(daemon_url.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(res_b.mode, "r2_direct");
    assert_eq!(std::fs::read(&out_b).unwrap(), data_b);

    // Verify TTL expiration cleans up cached blobs automatically!
    let mut ttl_cfg = DaemonConfig::new(
        &srv_url,
        "up-secret",
        NormalizedPath::new(tmp.path()).join("ttl-spool"),
    );
    ttl_cfg.local_cache_max_bytes = 1024 * 1024;
    ttl_cfg.local_cache_ttl = Duration::from_millis(120);
    let ttl_state = DaemonState::new(ttl_cfg).await.unwrap();
    let ttl_check = ttl_state.clone();
    let ttl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ttl_addr = ttl_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ttl_listener, build_daemon_router(ttl_state)).await;
    });

    let key_ttl = "soldr/1200/1/ttl.bin";
    let job_ttl: forge_artifact::HandoffResponse = http
        .put(format!("http://{ttl_addr}/v1/handoff/{key_ttl}"))
        .body(vec![0x55u8; 4096])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for _ in 0..40 {
        if ttl_check
            .jobs
            .read()
            .await
            .get(&job_ttl.job_id)
            .map(|j| j.status)
            == Some(JobStatus::Completed)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    tokio::time::sleep(Duration::from_millis(220)).await;
    assert_eq!(
        http.get(format!("http://{ttl_addr}/v1/local/{key_ttl}"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND,
        "expired local cache entry must return 404"
    );
    assert_eq!(ttl_check.local_cache_stats().await, (0, 0));
}

/// 13. Issue `gh-runner#586`: Peer-to-peer LAN proxy (`--peer-bind` read-only + `--peer-url`)
///     with `X-Forge-Peer-Hop: 1` loop prevention!
#[tokio::test]
async fn daemon_13_peer_lan_proxy_read_only_and_loop_prevention() {
    let tmp = TempDir::new().unwrap();

    // Pre-bind listeners for Daemon A's read-only peer port and Daemon B's read-only peer port
    // so both daemons can mutually point `peer_url` at each other (testing loop prevention!).
    let peer_a_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_a_addr = peer_a_listener.local_addr().unwrap();
    let peer_b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_b_addr = peer_b_listener.local_addr().unwrap();

    let mut cfg_a = DaemonConfig::new(
        "http://127.0.0.1:1",
        "tok",
        NormalizedPath::new(tmp.path()).join("spool-a"),
    );
    cfg_a.peer_url = Some(format!("http://{peer_b_addr}"));
    let state_a = DaemonState::new(cfg_a).await.unwrap();

    let mut cfg_b = DaemonConfig::new(
        "http://127.0.0.1:1",
        "tok",
        NormalizedPath::new(tmp.path()).join("spool-b"),
    );
    cfg_b.peer_url = Some(format!("http://{peer_a_addr}"));
    let state_b = DaemonState::new(cfg_b).await.unwrap();

    let main_a_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let main_a_addr = main_a_listener.local_addr().unwrap();
    let main_b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let main_b_addr = main_b_listener.local_addr().unwrap();

    tokio::spawn({
        let s = state_a.clone();
        async move {
            let _ = axum::serve(main_a_listener, build_daemon_router(s)).await;
        }
    });
    tokio::spawn({
        let s = state_a.clone();
        async move {
            let _ = axum::serve(peer_a_listener, build_peer_router(s)).await;
        }
    });
    tokio::spawn({
        let s = state_b.clone();
        async move {
            let _ = axum::serve(main_b_listener, build_daemon_router(s)).await;
        }
    });
    tokio::spawn({
        let s = state_b.clone();
        async move {
            let _ = axum::serve(peer_b_listener, build_peer_router(s)).await;
        }
    });

    let http = reqwest::Client::new();

    // 1. Read-only `--peer-bind` listener MUST NEVER expose `PUT /v1/handoff` or `POST /handoff`!
    let put_on_peer = http
        .put(format!("http://{peer_b_addr}/v1/handoff/soldr/1/evil.bin"))
        .body(vec![1u8; 16])
        .send()
        .await
        .unwrap();
    assert_eq!(put_on_peer.status(), StatusCode::NOT_FOUND);
    let post_on_peer = http
        .post(format!("http://{peer_b_addr}/handoff"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(post_on_peer.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        http.get(format!("http://{peer_b_addr}/healthz"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 2. Stage artifact on Daemon B -> fetch via Daemon A -> proxies from B over LAN!
    let key = "soldr/1300/1/peer-artifact.bin";
    let payload = vec![0x7Au8; 32 * 1024];
    let expected_sha = hex::encode(Sha256::digest(&payload));
    let put_b = http
        .put(format!("http://{main_b_addr}/v1/handoff/{key}"))
        .body(payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(put_b.status(), StatusCode::ACCEPTED);

    let from_a = http
        .get(format!("http://{main_a_addr}/v1/local/{key}"))
        .send()
        .await
        .unwrap();
    assert_eq!(from_a.status(), StatusCode::OK);
    assert_eq!(
        from_a
            .headers()
            .get("x-artifact-mode")
            .unwrap()
            .to_str()
            .unwrap(),
        "peer-lan"
    );
    assert_eq!(
        from_a
            .headers()
            .get("x-artifact-sha256")
            .unwrap()
            .to_str()
            .unwrap(),
        expected_sha
    );
    assert_eq!(from_a.bytes().await.unwrap().as_ref(), payload.as_slice());

    // 3. Missing key on mutual peers A <-> B MUST NOT loop infinitely (returns 404 fast)!
    let t0 = Instant::now();
    let miss = http
        .get(format!(
            "http://{main_a_addr}/v1/local/soldr/1300/1/missing.bin"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(miss.status(), StatusCode::NOT_FOUND);
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "peer loop prevention failed; took {:?}",
        t0.elapsed()
    );
}

/// 14. Issue `soldr#4544`: Upload priority queue orders `high` before `normal` before `low`
///     (FIFO within each tier) while worker slots are occupied!
#[tokio::test]
async fn daemon_14_upload_priority_queue_orders_high_before_normal_before_low() {
    use axum::body::Bytes as AxumBytes;
    use axum::routing::post;
    use axum::Json;
    use forge_artifacts_core::{
        ArtifactPhase, RegisterRequest, RegisterResponse, UploadChunkResponse,
        UploadCompleteResponse,
    };
    use std::sync::Mutex as StdMutex;
    use tokio::sync::Notify;

    let tmp = TempDir::new().unwrap();
    let blocker_started = Arc::new(Notify::new());
    let release_blocker = Arc::new(Notify::new());
    let upload_order = Arc::new(StdMutex::new(Vec::<String>::new()));

    let m_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let m_addr = m_listener.local_addr().unwrap();
    let m_url = format!("http://{m_addr}");

    let router = Router::new()
        .route(
            "/v1/artifacts/register",
            post(|Json(req): Json<RegisterRequest>| async move {
                Json(RegisterResponse {
                    key: req.key.clone(),
                    upload_id: format!("uid-{}", req.key),
                    state: ArtifactPhase::Pending,
                    upload_url: format!("/v1/upload/{}", req.key),
                    download_url: format!("/v1/artifacts/{}", req.key),
                    lease_url: format!("/v1/lease/{}", req.key),
                    expires_at: "2099-01-01T00:00:00Z".into(),
                })
            }),
        )
        .route(
            "/v1/upload-chunk/{*key}",
            post({
                let blocker_started = blocker_started.clone();
                let release_blocker = release_blocker.clone();
                let upload_order = upload_order.clone();
                move |AxumPath(key): AxumPath<String>, body: AxumBytes| {
                    let blocker_started = blocker_started.clone();
                    let release_blocker = release_blocker.clone();
                    let upload_order = upload_order.clone();
                    async move {
                        let short = key.rsplit('/').next().unwrap_or(&key).to_string();
                        upload_order.lock().unwrap().push(short.clone());
                        if short == "blocker" {
                            blocker_started.notify_one();
                            release_blocker.notified().await;
                        }
                        Json(UploadChunkResponse {
                            key,
                            upload_id: "uid".into(),
                            written_bytes: body.len() as u64,
                            deduplicated: false,
                        })
                    }
                }
            }),
        )
        .route(
            "/v1/upload-complete/{*key}",
            post(|AxumPath(key): AxumPath<String>| async move {
                Json(UploadCompleteResponse {
                    key,
                    upload_id: "uid".into(),
                    state: ArtifactPhase::Ready,
                    size_bytes: 16,
                    sha256: "0".repeat(64),
                    expires_at: "2099-01-01T00:00:00Z".into(),
                })
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(m_listener, router).await;
    });

    // Single upload worker slot so queued jobs MUST wait in the priority queue!
    let mut dcfg = DaemonConfig::new(
        &m_url,
        "tok",
        NormalizedPath::new(tmp.path()).join("prio-spool"),
    );
    dcfg.max_concurrent_uploads = 1;
    let dstate = DaemonState::new(dcfg).await.unwrap();
    let dstate_check = dstate.clone();
    let d_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = d_listener.local_addr().unwrap();
    let daemon_url = format!("http://{d_addr}");
    tokio::spawn(async move {
        let _ = axum::serve(d_listener, build_daemon_router(dstate)).await;
    });

    let http = reqwest::Client::new();
    let mut job_ids = Vec::new();

    // 1. Enqueue blocker job and wait until the single worker is actively uploading it.
    let resp: forge_artifact::HandoffResponse = http
        .put(format!("{daemon_url}/v1/handoff/prio/1/blocker"))
        .header("x-artifact-priority", "normal")
        .body(vec![0u8; 16])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    job_ids.push(resp.job_id);
    blocker_started.notified().await;

    // 2. Enqueue mixed-priority jobs while the single worker slot is occupied!
    let queued_specs = [
        ("low-1", "low"),
        ("normal-1", "normal"),
        ("high-1", "high"),
        ("low-2", "low"),
        ("high-2", "high"),
        ("normal-2", "normal"),
    ];
    for (name, prio) in queued_specs {
        let r: forge_artifact::HandoffResponse = http
            .put(format!("{daemon_url}/v1/handoff/prio/1/{name}"))
            .header("x-artifact-priority", prio)
            .body(vec![1u8; 16])
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r.priority.as_str(), prio);
        job_ids.push(r.job_id);
    }

    // 3. Release blocker and wait for all 7 jobs to complete.
    release_blocker.notify_one();
    for _ in 0..80 {
        let all_done = {
            let map = dstate_check.jobs.read().await;
            job_ids
                .iter()
                .all(|id| map.get(id).map(|j| j.status) == Some(JobStatus::Completed))
        };
        if all_done {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let observed = upload_order.lock().unwrap().clone();
    assert_eq!(
        observed,
        vec!["blocker", "high-1", "high-2", "normal-1", "normal-2", "low-1", "low-2",]
    );
}

/// 15. Issue #5: Optional transparent streaming `zstd` compression on tar handoffs
///     (`none`, `zstd`, `auto`) + magic-byte auto-decompression (`28 B5 2F FD`) on
///     `fetch --extract` across `stream_lease`, `r2_direct`, `local_lan`, and direct fallback.
#[tokio::test]
async fn daemon_15_streaming_zstd_handoff_and_transparent_magic_byte_extract() {
    let tmp = TempDir::new().unwrap();
    let r2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r2_addr = r2_listener.local_addr().unwrap();
    let live_store = Arc::new(InMemoryObjectStore::new(format!(
        "http://{r2_addr}/forge-ci-artifacts"
    )));
    let r2_store_ref = live_store.clone();
    tokio::spawn(async move {
        let r = Router::new().route(
            "/forge-ci-artifacts/{*key}",
            get(move |AxumPath(k): AxumPath<String>| {
                let s = r2_store_ref.clone();
                async move {
                    match s.get_bytes(&k) {
                        Some(b) => (StatusCode::OK, b),
                        None => (StatusCode::NOT_FOUND, Vec::new()),
                    }
                }
            }),
        );
        let _ = axum::serve(r2_listener, r).await;
    });

    let registry = Arc::new(
        ArtifactRegistry::new(
            RegistryConfig {
                spool_dir: NormalizedPath::new(tmp.path()).join("server-spool"),
                ..Default::default()
            },
            live_store.clone(),
        )
        .await
        .unwrap(),
    );
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let srv_url = format!("http://{srv_addr}");
    tokio::spawn(async move {
        let _ = serve_on_listener(
            srv_listener,
            AppState {
                registry,
                auth: Arc::new(AuthConfig::from_raw_tokens(
                    vec!["up-secret".into()],
                    vec!["dl-secret".into()],
                    vec![],
                )),
                janitor: JanitorConfig::default(),
            },
        )
        .await;
    });

    let mut dcfg = DaemonConfig::new(
        &srv_url,
        "up-secret",
        NormalizedPath::new(tmp.path()).join("daemon-spool"),
    );
    dcfg.allow_path_handoff = false;
    dcfg.upload_chunk_size = 64 * 1024;
    dcfg.test_chunk_delay = Some(Duration::from_millis(20));
    let dstate = DaemonState::new(dcfg).await.unwrap();
    let dstate_check = dstate.clone();
    let d_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = d_listener.local_addr().unwrap();
    let daemon_url = format!("http://{d_addr}");
    tokio::spawn(async move {
        let _ = axum::serve(d_listener, build_daemon_router(dstate)).await;
    });

    // Stage a compressible directory tree (simulating cross-built binary + nested config).
    let dist_dir = NormalizedPath::new(tmp.path()).join("dist");
    std::fs::create_dir_all(dist_dir.join("package/sub")).unwrap();
    let bin_bytes: Vec<u8> = b"\x7fELF-forge-ci-compressible-binary-section-0123456789abcdef\n"
        .iter()
        .copied()
        .cycle()
        .take(256 * 1024)
        .collect();
    let cfg_bytes = br#"{"target":"linux-x64-musl","suite":"e2e"}"#.to_vec();
    let bin_path = dist_dir.join("package/soldr");
    std::fs::write(&bin_path, &bin_bytes).unwrap();
    std::fs::write(dist_dir.join("package/sub/config.json"), &cfg_bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("soldr", dist_dir.join("package/soldr-link")).unwrap();
    }

    let up_client = ArtifactClient::new(&srv_url, Some("up-secret".into())).unwrap();
    let dl_client = ArtifactClient::new(&srv_url, Some("dl-secret".into())).unwrap();

    // --- 1. Uncompressed `.tar` handoff (`CompressionMode::None`, backwards compat) ---
    let raw_key = "soldr/1500/1/raw-bundle.tar";
    let raw_outcome = up_client
        .handoff_paths_streaming_with_compression(
            Some(&daemon_url),
            raw_key,
            Some(&dist_dir),
            &[dist_dir.join("package")],
            Some(1800),
            false,
            UploadPriority::Normal,
            CompressionMode::None,
            DEFAULT_ZSTD_LEVEL,
        )
        .await
        .unwrap();
    let (raw_job_id, raw_wire_size, raw_sha) = match raw_outcome {
        HandoffOutcome::Daemon(r) => (r.job_id, r.size_bytes, r.sha256),
        other => panic!("expected Daemon handoff, got {other:?}"),
    };

    let out_raw = NormalizedPath::new(tmp.path()).join("out-raw");
    let res_raw = dl_client
        .fetch_extract(
            raw_key,
            &out_raw,
            FetchOptions {
                expected_sha256: Some(raw_sha.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(res_raw.size_bytes, raw_wire_size);
    assert_eq!(
        std::fs::read(out_raw.join("package/soldr")).unwrap(),
        bin_bytes
    );
    assert_eq!(
        std::fs::read(out_raw.join("package/sub/config.json")).unwrap(),
        cfg_bytes
    );

    for _ in 0..80 {
        if dstate_check
            .jobs
            .read()
            .await
            .get(&raw_job_id)
            .map(|j| j.status)
            == Some(JobStatus::Completed)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let stored_raw = live_store.get_bytes(raw_key).unwrap();
    assert!(
        !stored_raw.starts_with(&ZSTD_MAGIC),
        "CompressionMode::None must produce raw uncompressed tar bytes"
    );

    // --- 2. Streaming `--compress zstd` handoff -> transparent magic-byte `fetch_extract` ---
    let zstd_key = "soldr/1500/1/zstd-bundle.tar";
    let zstd_outcome = up_client
        .handoff_paths_streaming_with_compression(
            Some(&daemon_url),
            zstd_key,
            Some(&dist_dir),
            &[dist_dir.join("package")],
            Some(1800),
            false,
            UploadPriority::High,
            CompressionMode::Zstd,
            DEFAULT_ZSTD_LEVEL,
        )
        .await
        .unwrap();
    let (zstd_job_id, zstd_wire_size, zstd_sha) = match zstd_outcome {
        HandoffOutcome::Daemon(r) => (r.job_id, r.size_bytes, r.sha256),
        other => panic!("expected Daemon handoff, got {other:?}"),
    };
    assert!(
        zstd_wire_size * 10 < raw_wire_size,
        "expected zstd wire size ({zstd_wire_size}) to be >10x smaller than raw tar ({raw_wire_size})"
    );

    // 2a. Extract over live cut-through `stream_lease` (same key suffix `.tar`, auto-sniffs zstd magic!).
    let out_zstd_stream = NormalizedPath::new(tmp.path()).join("out-zstd-stream");
    let res_zstd_stream = dl_client
        .fetch_extract(
            zstd_key,
            &out_zstd_stream,
            FetchOptions {
                expected_sha256: Some(zstd_sha.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(res_zstd_stream.mode, "stream_lease");
    assert_eq!(res_zstd_stream.size_bytes, zstd_wire_size);
    assert_eq!(res_zstd_stream.sha256, zstd_sha);
    assert_eq!(
        std::fs::read(out_zstd_stream.join("package/soldr")).unwrap(),
        bin_bytes
    );
    assert_eq!(
        std::fs::read(out_zstd_stream.join("package/sub/config.json")).unwrap(),
        cfg_bytes
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(out_zstd_stream.join("package/soldr"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
        assert_eq!(
            NormalizedPath::read_link(out_zstd_stream.join("package/soldr-link")).unwrap(),
            NormalizedPath::from("soldr")
        );
    }

    // Wait for daemon upload to finish and commit to R2 + local LRU cache.
    for _ in 0..80 {
        if dstate_check
            .jobs
            .read()
            .await
            .get(&zstd_job_id)
            .map(|j| j.status)
            == Some(JobStatus::Completed)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let stored_zstd = live_store.get_bytes(zstd_key).unwrap();
    assert!(
        stored_zstd.starts_with(&ZSTD_MAGIC),
        "CompressionMode::Zstd wire object must start with zstd frame magic 28 B5 2F FD"
    );

    // 2b. Extract over `r2_direct`.
    let out_zstd_r2 = NormalizedPath::new(tmp.path()).join("out-zstd-r2");
    let res_zstd_r2 = dl_client
        .fetch_extract(zstd_key, &out_zstd_r2, FetchOptions::default())
        .await
        .unwrap();
    assert_eq!(res_zstd_r2.mode, "r2_direct");
    assert_eq!(res_zstd_r2.sha256, zstd_sha);
    assert_eq!(
        std::fs::read(out_zstd_r2.join("package/soldr")).unwrap(),
        bin_bytes
    );

    // 2c. Extract over `local_lan`.
    let out_zstd_local = NormalizedPath::new(tmp.path()).join("out-zstd-local");
    let res_zstd_local = dl_client
        .fetch_extract(
            zstd_key,
            &out_zstd_local,
            FetchOptions {
                daemon_url: Some(daemon_url.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(res_zstd_local.mode, "local_lan");
    assert_eq!(res_zstd_local.sha256, zstd_sha);
    assert_eq!(
        std::fs::read(out_zstd_local.join("package/soldr")).unwrap(),
        bin_bytes
    );

    // 2d. Direct fallback upload with `CompressionMode::Zstd` when daemon is unreachable.
    let fb_key = "soldr/1500/1/zstd-fallback.tar";
    let fb_outcome = up_client
        .handoff_paths_streaming_with_compression(
            Some("http://127.0.0.1:1"),
            fb_key,
            Some(&dist_dir),
            &[dist_dir.join("package")],
            Some(600),
            true,
            UploadPriority::Normal,
            CompressionMode::Zstd,
            DEFAULT_ZSTD_LEVEL,
        )
        .await
        .unwrap();
    assert!(matches!(fb_outcome, HandoffOutcome::DirectUpload(_)));
    assert!(live_store
        .get_bytes(fb_key)
        .unwrap()
        .starts_with(&ZSTD_MAGIC));
    let out_fb = NormalizedPath::new(tmp.path()).join("out-fb");
    dl_client
        .fetch_extract(fb_key, &out_fb, FetchOptions::default())
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(out_fb.join("package/soldr")).unwrap(),
        bin_bytes
    );

    // --- 3. `--compress auto`: bypasses already-compressed inputs, compresses raw directories ---
    let already_dir = NormalizedPath::new(tmp.path()).join("already-compressed");
    std::fs::create_dir_all(&already_dir).unwrap();
    let pre_zst = vec![0x28u8, 0xB5, 0x2F, 0xFD, 0x11, 0x22, 0x33, 0x44];
    let pre_gz = vec![0x1Fu8, 0x8B, 0x08, 0x00, 0xAA, 0xBB, 0xCC, 0xDD];
    std::fs::write(already_dir.join("tests.tar.zst"), &pre_zst).unwrap();
    std::fs::write(already_dir.join("extra.tar.gz"), &pre_gz).unwrap();

    // 3a. Already-compressed `.tar.zst` + `.gz` -> `auto` bypasses zstd (raw tar wire bytes).
    let auto_skip_key = "soldr/1500/1/auto-skip.tar";
    let skip_outcome = up_client
        .handoff_paths_streaming_with_compression(
            Some(&daemon_url),
            auto_skip_key,
            Some(&already_dir),
            &[
                already_dir.join("tests.tar.zst"),
                already_dir.join("extra.tar.gz"),
            ],
            Some(600),
            false,
            UploadPriority::Normal,
            CompressionMode::Auto,
            DEFAULT_ZSTD_LEVEL,
        )
        .await
        .unwrap();
    let skip_job_id = match skip_outcome {
        HandoffOutcome::Daemon(r) => r.job_id,
        other => panic!("expected Daemon handoff, got {other:?}"),
    };
    for _ in 0..80 {
        if dstate_check
            .jobs
            .read()
            .await
            .get(&skip_job_id)
            .map(|j| j.status)
            == Some(JobStatus::Completed)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let stored_auto_skip = live_store.get_bytes(auto_skip_key).unwrap();
    assert!(
        !stored_auto_skip.starts_with(&ZSTD_MAGIC),
        "CompressionMode::Auto must bypass zstd when all inputs are already .zst/.gz"
    );
    let out_auto_skip = NormalizedPath::new(tmp.path()).join("out-auto-skip");
    dl_client
        .fetch_extract(auto_skip_key, &out_auto_skip, FetchOptions::default())
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(out_auto_skip.join("tests.tar.zst")).unwrap(),
        pre_zst
    );
    assert_eq!(
        std::fs::read(out_auto_skip.join("extra.tar.gz")).unwrap(),
        pre_gz
    );

    // 3b. Raw binary/text directory -> `auto` enables streaming zstd.
    let auto_compress_key = "soldr/1500/1/auto-compress.tar";
    let auto_outcome = up_client
        .handoff_paths_streaming_with_compression(
            Some(&daemon_url),
            auto_compress_key,
            Some(&dist_dir),
            &[dist_dir.join("package")],
            Some(600),
            false,
            UploadPriority::Normal,
            CompressionMode::Auto,
            DEFAULT_ZSTD_LEVEL,
        )
        .await
        .unwrap();
    let (auto_job_id, auto_wire_size) = match auto_outcome {
        HandoffOutcome::Daemon(r) => (r.job_id, r.size_bytes),
        other => panic!("expected Daemon handoff, got {other:?}"),
    };
    assert!(auto_wire_size * 10 < raw_wire_size);
    for _ in 0..80 {
        if dstate_check
            .jobs
            .read()
            .await
            .get(&auto_job_id)
            .map(|j| j.status)
            == Some(JobStatus::Completed)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let stored_auto = live_store.get_bytes(auto_compress_key).unwrap();
    assert!(
        stored_auto.starts_with(&ZSTD_MAGIC),
        "CompressionMode::Auto must engage streaming zstd for uncompressed binary/text directories"
    );
    let out_auto = NormalizedPath::new(tmp.path()).join("out-auto");
    dl_client
        .fetch_extract(auto_compress_key, &out_auto, FetchOptions::default())
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(out_auto.join("package/soldr")).unwrap(),
        bin_bytes
    );
    assert_eq!(
        std::fs::read(out_auto.join("package/sub/config.json")).unwrap(),
        cfg_bytes
    );
}

#[derive(Default)]
struct MockR2Probe {
    put_calls: std::sync::atomic::AtomicUsize,
    auth_header_seen_on_put: std::sync::atomic::AtomicBool,
    fail_next_puts: std::sync::atomic::AtomicUsize,
    in_flight_puts: std::sync::atomic::AtomicUsize,
    max_in_flight_puts: std::sync::atomic::AtomicUsize,
    put_delay_ms: std::sync::atomic::AtomicU64,
    /// Successful part PUTs counted toward `abort_after_parts`.
    parts_ok: std::sync::atomic::AtomicUsize,
    /// When non-zero, abort the multipart upload (as an R2 lifecycle rule or an external cleanup
    /// would) right after this many successful part PUTs; later PUTs see `NoSuchUpload`. One-shot.
    abort_after_parts: std::sync::atomic::AtomicUsize,
    /// Answer every part PUT with `404 NoSuchUpload`.
    always_no_such_upload: std::sync::atomic::AtomicBool,
}

fn no_such_upload_response() -> axum::response::Response {
    axum::response::Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(axum::body::Body::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>NoSuchUpload</Code>\
             <Message>The specified multipart upload does not exist.</Message></Error>",
        ))
        .unwrap()
}

async fn start_mock_r2_store(probe: Arc<MockR2Probe>) -> Arc<InMemoryObjectStore> {
    #[derive(serde::Deserialize)]
    struct MockR2Query {
        #[serde(rename = "uploadId")]
        upload_id: Option<String>,
        #[serde(rename = "partNumber")]
        part_number: Option<u32>,
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let store = Arc::new(InMemoryObjectStore::new(format!(
        "http://{addr}/forge-ci-artifacts"
    )));
    let s_put = store.clone();
    let s_get = store.clone();
    let p_put = probe;
    let router = Router::new().route(
        "/forge-ci-artifacts/{*key}",
        axum::routing::put(
            move |AxumPath(key): AxumPath<String>,
                  axum::extract::Query(q): axum::extract::Query<MockR2Query>,
                  headers: axum::http::HeaderMap,
                  body: bytes::Bytes| {
                let st = s_put.clone();
                let probe = p_put.clone();
                async move {
                    use std::sync::atomic::Ordering;
                    probe.put_calls.fetch_add(1, Ordering::SeqCst);
                    if headers.get(axum::http::header::AUTHORIZATION).is_some() {
                        probe.auth_header_seen_on_put.store(true, Ordering::SeqCst);
                    }
                    let cur = probe.in_flight_puts.fetch_add(1, Ordering::SeqCst) + 1;
                    probe.max_in_flight_puts.fetch_max(cur, Ordering::SeqCst);
                    let delay = probe.put_delay_ms.load(Ordering::Relaxed);
                    if delay > 0 {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
                    // Optional transient 503 fault injection on presigned R2 PUT.
                    loop {
                        let rem = probe.fail_next_puts.load(Ordering::SeqCst);
                        if rem == 0 {
                            break;
                        }
                        if probe
                            .fail_next_puts
                            .compare_exchange_weak(rem, rem - 1, Ordering::SeqCst, Ordering::SeqCst)
                            .is_ok()
                        {
                            probe.in_flight_puts.fetch_sub(1, Ordering::SeqCst);
                            return axum::response::Response::builder()
                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                .body(axum::body::Body::from("simulated transient R2 503"))
                                .unwrap();
                        }
                    }

                    let uid = q.upload_id.expect("uploadId");
                    let pnum = q.part_number.expect("partNumber");
                    if probe.always_no_such_upload.load(Ordering::SeqCst) {
                        probe.in_flight_puts.fetch_sub(1, Ordering::SeqCst);
                        return no_such_upload_response();
                    }
                    let etag = match forge_artifacts_core::ObjectStore::upload_part(
                        st.as_ref(),
                        &key,
                        &uid,
                        pnum,
                        body,
                    )
                    .await
                    {
                        Ok(etag) => etag,
                        // Aborted / unknown UploadId: answer exactly like R2 does.
                        Err(_) => {
                            probe.in_flight_puts.fetch_sub(1, Ordering::SeqCst);
                            return no_such_upload_response();
                        }
                    };
                    let ok = probe.parts_ok.fetch_add(1, Ordering::SeqCst) + 1;
                    let abort_at = probe.abort_after_parts.load(Ordering::SeqCst);
                    if abort_at != 0
                        && ok >= abort_at
                        && probe
                            .abort_after_parts
                            .compare_exchange(abort_at, 0, Ordering::SeqCst, Ordering::SeqCst)
                            .is_ok()
                    {
                        forge_artifacts_core::ObjectStore::abort_multipart_upload(
                            st.as_ref(),
                            &key,
                            &uid,
                        )
                        .await
                        .unwrap();
                    }
                    probe.in_flight_puts.fetch_sub(1, Ordering::SeqCst);
                    axum::response::Response::builder()
                        .status(StatusCode::OK)
                        .header("etag", etag)
                        .body(axum::body::Body::empty())
                        .unwrap()
                }
            },
        )
        .get(move |AxumPath(key): AxumPath<String>| {
            let st = s_get.clone();
            async move {
                match st.get_bytes(&key) {
                    Some(b) => (StatusCode::OK, b),
                    None => (StatusCode::NOT_FOUND, Vec::new()),
                }
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    store
}

/// 16. Issue #8: Hybrid direct-to-R2 presigned multipart upload (daemon + direct client):
///     - Uploads parts concurrently straight to presigned R2 URLs with ZERO Authorization header,
///       retrying transient R2 503s with exponential backoff, touching ZERO server spool bytes!
///     - Records `direct_r2` telemetry mode on CLI/daemon (`JobRecord.upload_mode`, `/healthz`
///       `direct_r2_uploads`, and `HandoffOutcome::DirectUpload.mode`).
///     - Seamlessly falls back to pipelined chunked relay when server returns `mode == "relay_chunked"`
///       (waiter attached or below threshold) OR `404`/`405`/`501` (older server).
///     - Downstream `fetch()` polls cleanly through `409 Conflict` while direct-to-R2 is in progress.
#[tokio::test]
async fn daemon_16_hybrid_direct_r2_upload_zero_auth_retries_and_relay_fallback() {
    use std::sync::atomic::Ordering;

    let tmp = TempDir::new().unwrap();
    let probe = Arc::new(MockR2Probe::default());
    probe.fail_next_puts.store(1, Ordering::SeqCst); // Inject 1 transient 503 on first part!
    probe.put_delay_ms.store(60, Ordering::Relaxed);
    let store = start_mock_r2_store(probe.clone()).await;

    let server_spool = NormalizedPath::new(tmp.path()).join("server-spool");
    let registry = Arc::new(
        ArtifactRegistry::new(
            RegistryConfig {
                spool_dir: server_spool.clone(),
                r2_part_size: 64 * 1024,
                direct_r2_min_bytes: 128 * 1024,
                ..Default::default()
            },
            store.clone(),
        )
        .await
        .unwrap(),
    );
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let srv_url = format!("http://{srv_addr}");
    tokio::spawn(async move {
        let _ = serve_on_listener(
            srv_listener,
            AppState {
                registry,
                auth: Arc::new(AuthConfig::from_raw_tokens(
                    vec!["up-secret".into()],
                    vec!["dl-secret".into()],
                    vec![],
                )),
                janitor: JanitorConfig::default(),
            },
        )
        .await;
    });

    // Start daemon with direct-to-R2 threshold = 128 KiB and max_in_flight_chunks = 3.
    let mut dcfg = DaemonConfig::new(
        &srv_url,
        "up-secret",
        NormalizedPath::new(tmp.path()).join("daemon-spool"),
    );
    dcfg.direct_r2_min_bytes = 128 * 1024;
    dcfg.max_in_flight_chunks = 3;
    dcfg.initial_retry_backoff = Duration::from_millis(15);
    dcfg.local_cache_max_bytes = 0;
    let dstate = DaemonState::new(dcfg).await.unwrap();
    let dstate_check = dstate.clone();
    let d_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = d_listener.local_addr().unwrap();
    let daemon_url = format!("http://{d_addr}");
    tokio::spawn(async move {
        let _ = axum::serve(d_listener, build_daemon_router(dstate)).await;
    });

    // --- Subtest A: Daemon direct-to-R2 upload (200 KiB -> 4 parts) + concurrent fetch polling 409 ---
    let payload: Vec<u8> = (0..(200 * 1024))
        .map(|i| ((i * 29 + 13) & 0xFF) as u8)
        .collect();
    let expected_sha = hex::encode(Sha256::digest(&payload));
    let direct_key = "soldr/1600/1/direct-daemon.tar";

    let http = reqwest::Client::new();
    let handoff: forge_artifact::HandoffResponse = http
        .put(format!("{daemon_url}/v1/handoff/{direct_key}"))
        .header("content-type", "application/x-tar")
        .header("x-artifact-ttl-secs", "1800")
        .body(payload.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Wait until the daemon has entered direct-to-R2 upload (first presigned PUT in flight),
    // then launch downstream `fetch()` so it deterministically hits 409 Conflict and polls until Ready!
    for _ in 0..80 {
        if probe.put_calls.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        probe.put_calls.load(Ordering::SeqCst) > 0,
        "daemon should have initiated presigned R2 part PUTs"
    );

    let dl_client = ArtifactClient::new(&srv_url, Some("dl-secret".into())).unwrap();
    let out_direct = NormalizedPath::new(tmp.path()).join("fetched-direct.tar");
    let fetched = dl_client
        .fetch(
            direct_key,
            &out_direct,
            FetchOptions {
                wait_for_registration: Duration::from_secs(10),
                expected_sha256: Some(expected_sha.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(fetched.mode, "r2_direct");
    assert_eq!(fetched.sha256, expected_sha);
    assert_eq!(std::fs::read(&out_direct).unwrap(), payload);

    for _ in 0..80 {
        if dstate_check
            .jobs
            .read()
            .await
            .get(&handoff.job_id)
            .map(|j| j.status)
            == Some(JobStatus::Completed)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Verify JobRecord telemetry, /healthz counters, ZERO Authorization header, concurrency, and ZERO server spool!
    let job_rec = dstate_check
        .jobs
        .read()
        .await
        .get(&handoff.job_id)
        .unwrap()
        .clone();
    assert_eq!(job_rec.status, JobStatus::Completed);
    assert_eq!(job_rec.upload_mode, Some(UploadMode::DirectR2));
    assert!(
        !probe.auth_header_seen_on_put.load(Ordering::SeqCst),
        "presigned R2 PUT must NEVER include an Authorization header!"
    );
    assert!(
        probe.put_calls.load(Ordering::SeqCst) >= 5,
        "4 parts + 1 injected 503 retry should produce >= 5 PUTs, got {}",
        probe.put_calls.load(Ordering::SeqCst)
    );
    assert!(
        probe.max_in_flight_puts.load(Ordering::SeqCst) >= 2,
        "expected concurrent presigned R2 part uploads"
    );
    assert_eq!(
        std::fs::read_dir(&server_spool).unwrap().count(),
        0,
        "direct-to-R2 must leave ZERO files on server spool disk"
    );
    let healthz: serde_json::Value = http
        .get(format!("{daemon_url}/healthz"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(healthz["direct_r2_uploads"], 1);
    assert_eq!(healthz["relay_uploads"], 0);

    // --- Subtest B: Direct ArtifactClient fallback reports `"mode": "direct_r2"` telemetry ---
    let direct_file = NormalizedPath::new(tmp.path()).join("cli-direct.tar");
    std::fs::write(&direct_file, &payload).unwrap();
    let up_client = ArtifactClient::new(&srv_url, Some("up-secret".into()))
        .unwrap()
        .with_chunk_upload_options(ChunkedUploadOptions {
            direct_r2_min_bytes: 128 * 1024,
            initial_chunk_backoff: Duration::from_millis(15),
            ..Default::default()
        });
    let cli_key = "soldr/1600/1/cli-direct.tar";
    let cli_outcome = up_client
        .handoff(
            Some("http://127.0.0.1:1"),
            cli_key,
            &direct_file,
            Some(900),
            false,
            true,
        )
        .await
        .unwrap();
    match &cli_outcome {
        HandoffOutcome::DirectUpload(out) => {
            assert_eq!(out.mode, UploadMode::DirectR2);
            assert_eq!(out.response.sha256, expected_sha);
        }
        other => panic!("expected DirectUpload, got {other:?}"),
    }
    let outcome_json = serde_json::to_value(&cli_outcome).unwrap();
    assert_eq!(outcome_json["via"], "direct_upload");
    assert_eq!(outcome_json["mode"], "direct_r2");
    assert_eq!(store.get_bytes(cli_key).unwrap(), payload);

    // --- Subtest C: Waiter attached -> server returns `mode == "relay_chunked"` -> seamless relay fallback ---
    let waiter_key = "soldr/1600/1/waiter-relay.tar";
    let reg: forge_artifacts_core::RegisterResponse = http
        .post(format!("{srv_url}/v1/artifacts/register"))
        .bearer_auth("up-secret")
        .json(&forge_artifacts_core::RegisterRequest {
            key: waiter_key.into(),
            expected_size: Some(payload.len() as u64),
            expected_sha256: Some(expected_sha.clone()),
            ttl_secs: Some(600),
            content_type: Some("application/x-tar".into()),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let lease: forge_artifacts_core::LeaseResponse = http
        .post(format!("{srv_url}/v1/lease/{waiter_key}"))
        .bearer_auth("dl-secret")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(matches!(
        lease,
        forge_artifacts_core::LeaseResponse::StreamLease { .. }
    ));

    let relay_outcome = upload_file_with_mode(
        &http,
        &ChunkedUploadRequest {
            base_url: &srv_url,
            token: Some("up-secret"),
            key: waiter_key,
            file_path: &direct_file,
            size_bytes: payload.len() as u64,
            sha256: &expected_sha,
            content_type: "application/x-tar",
            ttl_secs: Some(600),
            existing_upload_id: Some(&reg.upload_id),
        },
        &ChunkedUploadOptions {
            direct_r2_min_bytes: 128 * 1024,
            chunk_size: 64 * 1024,
            initial_chunk_backoff: Duration::from_millis(15),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(relay_outcome.mode, UploadMode::RelayChunked);
    assert_eq!(relay_outcome.response.sha256, expected_sha);
    assert_eq!(store.get_bytes(waiter_key).unwrap(), payload);

    // --- Subtest D: Older servers returning 404 / 405 / 501 on `/v1/direct-r2/init` seamlessly fall back ---
    for legacy_status in [
        StatusCode::NOT_FOUND,
        StatusCode::METHOD_NOT_ALLOWED,
        StatusCode::NOT_IMPLEMENTED,
    ] {
        let assembled = Arc::new(std::sync::Mutex::new(vec![0u8; payload.len()]));
        let a_chunk = assembled.clone();
        let a_comp = assembled.clone();
        let l_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let l_addr = l_listener.local_addr().unwrap();
        let l_url = format!("http://{l_addr}");
        let l_router = Router::new()
            .route(
                "/v1/direct-r2/init/{*key}",
                axum::routing::post(move || async move { legacy_status }),
            )
            .route(
                "/v1/artifacts/register",
                axum::routing::post(|| async {
                    axum::Json(forge_artifacts_core::RegisterResponse {
                        key: "test/old.bin".into(),
                        upload_id: "uid-old".into(),
                        state: forge_artifacts_core::ArtifactPhase::Pending,
                        upload_url: "/v1/upload/test/old.bin".into(),
                        download_url: "/v1/artifacts/test/old.bin".into(),
                        lease_url: "/v1/lease/test/old.bin".into(),
                        expires_at: "2099-01-01T00:00:00Z".into(),
                    })
                }),
            )
            .route(
                "/v1/upload-chunk/{*key}",
                axum::routing::post(
                    move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                        let buf = a_chunk.clone();
                        async move {
                            let off: usize = headers
                                .get("x-upload-offset")
                                .unwrap()
                                .to_str()
                                .unwrap()
                                .parse()
                                .unwrap();
                            buf.lock().unwrap()[off..off + body.len()].copy_from_slice(&body);
                            axum::Json(forge_artifacts_core::UploadChunkResponse {
                                key: "test/old.bin".into(),
                                upload_id: "uid-old".into(),
                                written_bytes: (off + body.len()) as u64,
                                deduplicated: false,
                            })
                        }
                    },
                ),
            )
            .route(
                "/v1/upload-complete/{*key}",
                axum::routing::post(move || {
                    let buf = a_comp.clone();
                    async move {
                        let b = buf.lock().unwrap();
                        let sha = hex::encode(Sha256::digest(&*b));
                        axum::Json(forge_artifacts_core::UploadCompleteResponse {
                            key: "test/old.bin".into(),
                            upload_id: "uid-old".into(),
                            state: forge_artifacts_core::ArtifactPhase::Ready,
                            size_bytes: b.len() as u64,
                            sha256: sha,
                            expires_at: "2099-01-01T00:00:00Z".into(),
                        })
                    }
                }),
            );
        tokio::spawn(async move {
            let _ = axum::serve(l_listener, l_router).await;
        });

        let out = upload_file_with_mode(
            &http,
            &ChunkedUploadRequest {
                base_url: &l_url,
                token: None,
                key: "test/old.bin",
                file_path: &direct_file,
                size_bytes: payload.len() as u64,
                sha256: &expected_sha,
                content_type: "application/octet-stream",
                ttl_secs: Some(600),
                existing_upload_id: None,
            },
            &ChunkedUploadOptions {
                direct_r2_min_bytes: 128 * 1024,
                chunk_size: 64 * 1024,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            out.mode,
            UploadMode::RelayChunked,
            "legacy status {legacy_status} must fall back to relay_chunked"
        );
        assert_eq!(*assembled.lock().unwrap(), payload);
    }
}

/// 17. Issue #11: Persistent local LRU cache (`cache-index.json`) survives daemon restart,
///     drops expired/missing files, and reaps orphan files in `spool_dir/cache/`.
#[tokio::test]
async fn daemon_17_persistent_local_lru_cache_restart_expiry_and_orphan_reaping() {
    let tmp = TempDir::new().unwrap();
    let r2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r2_addr = r2_listener.local_addr().unwrap();
    let store = Arc::new(InMemoryObjectStore::new(format!(
        "http://{r2_addr}/forge-ci-artifacts"
    )));
    let s_get = store.clone();
    tokio::spawn(async move {
        let r = Router::new().route(
            "/forge-ci-artifacts/{*key}",
            get(move |AxumPath(k): AxumPath<String>| {
                let s = s_get.clone();
                async move {
                    match s.get_bytes(&k) {
                        Some(b) => (StatusCode::OK, b),
                        None => (StatusCode::NOT_FOUND, Vec::new()),
                    }
                }
            }),
        );
        let _ = axum::serve(r2_listener, r).await;
    });

    let registry = Arc::new(
        ArtifactRegistry::new(
            RegistryConfig {
                spool_dir: NormalizedPath::new(tmp.path()).join("server-spool"),
                ..Default::default()
            },
            store,
        )
        .await
        .unwrap(),
    );
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let srv_url = format!("http://{srv_addr}");
    tokio::spawn(async move {
        let _ = serve_on_listener(
            srv_listener,
            AppState {
                registry,
                auth: Arc::new(AuthConfig::from_raw_tokens(
                    vec!["up-secret".into()],
                    vec!["dl-secret".into()],
                    vec![],
                )),
                janitor: JanitorConfig::default(),
            },
        )
        .await;
    });

    let spool_dir = NormalizedPath::new(tmp.path()).join("daemon-spool");
    let mut cfg1 = DaemonConfig::new(&srv_url, "up-secret", spool_dir.clone());
    cfg1.local_cache_max_bytes = 64 * 1024;
    cfg1.local_cache_ttl = Duration::from_secs(300);
    let state1 = DaemonState::new(cfg1).await.unwrap();
    let state1_check = state1.clone();
    let d1_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d1_addr = d1_listener.local_addr().unwrap();
    let d1_handle = tokio::spawn(async move {
        let _ = axum::serve(d1_listener, build_daemon_router(state1)).await;
    });

    let http = reqwest::Client::new();
    let key_a = "soldr/1700/1/warm-a.bin";
    let key_b = "soldr/1700/1/warm-b.bin";
    let data_a = vec![0xA1u8; 8 * 1024];
    let data_b = vec![0xB2u8; 10 * 1024];
    let sha_a = hex::encode(Sha256::digest(&data_a));
    let sha_b = hex::encode(Sha256::digest(&data_b));

    let job_a: forge_artifact::HandoffResponse = http
        .put(format!("http://{d1_addr}/v1/handoff/{key_a}"))
        .body(data_a.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let job_b: forge_artifact::HandoffResponse = http
        .put(format!("http://{d1_addr}/v1/handoff/{key_b}"))
        .body(data_b.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    for _ in 0..60 {
        let map = state1_check.jobs.read().await;
        if map.get(&job_a.job_id).map(|j| j.status) == Some(JobStatus::Completed)
            && map.get(&job_b.job_id).map(|j| j.status) == Some(JobStatus::Completed)
        {
            break;
        }
        drop(map);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Verify `cache-index.json` was written atomically inside `spool_dir/cache/`.
    let cache_dir = spool_dir.join("cache");
    let index_path = cache_dir.join("cache-index.json");
    assert!(index_path.exists(), "cache-index.json must be persisted");

    // Shut down daemon #1.
    d1_handle.abort();
    drop(state1_check);
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Plant orphan files + expired entry + missing-file entry into `cache-index.json` before restart!
    let orphan_blob = cache_dir.join("stray-orphan.blob");
    let orphan_tmp = cache_dir.join("cache-index.leftover.tmp");
    let expired_blob = cache_dir.join("expired-entry.blob");
    std::fs::write(&orphan_blob, b"orphan-data").unwrap();
    std::fs::write(&orphan_tmp, b"partial-tmp").unwrap();
    std::fs::write(&expired_blob, vec![0xEEu8; 4096]).unwrap();

    let mut idx_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&index_path).unwrap()).unwrap();
    let entries = idx_json["entries"].as_array_mut().unwrap();
    assert_eq!(entries.len(), 2);
    entries.push(serde_json::json!({
        "key": "soldr/1700/1/expired.bin",
        "file_name": "expired-entry.blob",
        "size_bytes": 4096,
        "sha256": "0".repeat(64),
        "content_type": "application/octet-stream",
        "cached_at": "2020-01-01T00:00:00Z",
        "last_accessed": "2020-01-01T00:00:00Z",
        "access_seq": 1
    }));
    entries.push(serde_json::json!({
        "key": "soldr/1700/1/missing-blob.bin",
        "file_name": "does-not-exist.blob",
        "size_bytes": 1024,
        "sha256": "1".repeat(64),
        "content_type": "application/octet-stream",
        "cached_at": chrono::Utc::now().to_rfc3339(),
        "last_accessed": chrono::Utc::now().to_rfc3339(),
        "access_seq": 2
    }));
    std::fs::write(&index_path, serde_json::to_vec_pretty(&idx_json).unwrap()).unwrap();

    // Start daemon #2 on the SAME `spool_dir`!
    let mut cfg2 = DaemonConfig::new(&srv_url, "up-secret", spool_dir.clone());
    cfg2.local_cache_max_bytes = 64 * 1024;
    cfg2.local_cache_ttl = Duration::from_secs(300);
    let state2 = DaemonState::new(cfg2).await.unwrap();
    let state2_check = state2.clone();
    let d2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d2_addr = d2_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(d2_listener, build_daemon_router(state2)).await;
    });

    // Warm entries survive restart with exact bytes & SHA-256!
    assert_eq!(state2_check.local_cache_stats().await, (2, 18 * 1024));
    let resp_a = http
        .get(format!("http://{d2_addr}/v1/local/{key_a}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_a.status(), StatusCode::OK);
    assert_eq!(
        resp_a.headers().get("x-artifact-sha256").unwrap(),
        sha_a.as_str()
    );
    assert_eq!(resp_a.bytes().await.unwrap().as_ref(), data_a.as_slice());

    let resp_b = http
        .get(format!("http://{d2_addr}/v1/local/{key_b}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_b.status(), StatusCode::OK);
    assert_eq!(
        resp_b.headers().get("x-artifact-sha256").unwrap(),
        sha_b.as_str()
    );
    assert_eq!(resp_b.bytes().await.unwrap().as_ref(), data_b.as_slice());

    // Expired & missing entries return 404, and all orphan files were unlinked!
    assert_eq!(
        http.get(format!(
            "http://{d2_addr}/v1/local/soldr/1700/1/expired.bin"
        ))
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        http.get(format!(
            "http://{d2_addr}/v1/local/soldr/1700/1/missing-blob.bin"
        ))
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::NOT_FOUND
    );
    assert!(
        !orphan_blob.exists(),
        "orphan .blob must be unlinked on startup"
    );
    assert!(
        !orphan_tmp.exists(),
        "orphan .tmp must be unlinked on startup"
    );
    assert!(
        !expired_blob.exists(),
        "expired .blob must be unlinked on startup"
    );

    // Rewritten `cache-index.json` has only the 2 valid entries.
    let cleaned_idx: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&index_path).unwrap()).unwrap();
    assert_eq!(cleaned_idx["entries"].as_array().unwrap().len(), 2);
}

/// 18. Issue #11: Daemon `GET /healthz` exposes all 7 atomic counters while preserving every
///     existing field (`local_cache_hits`, `peer_lan_hits`, `local_cache_misses`,
///     `local_cache_bytes_served`, `peer_lan_bytes_served`, `direct_r2_uploads`, `relay_uploads`).
#[tokio::test]
async fn daemon_18_healthz_atomic_counters_local_peer_miss_direct_r2_and_relay() {
    let tmp = TempDir::new().unwrap();
    let r2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r2_addr = r2_listener.local_addr().unwrap();
    let store = Arc::new(InMemoryObjectStore::new(format!(
        "http://{r2_addr}/forge-ci-artifacts"
    )));
    #[derive(serde::Deserialize)]
    struct Q {
        #[serde(rename = "uploadId")]
        upload_id: Option<String>,
        #[serde(rename = "partNumber")]
        part_number: Option<u32>,
    }
    let s_put = store.clone();
    let s_get = store.clone();
    tokio::spawn(async move {
        let r = Router::new().route(
            "/forge-ci-artifacts/{*key}",
            axum::routing::put(
                move |AxumPath(k): AxumPath<String>,
                      axum::extract::Query(q): axum::extract::Query<Q>,
                      body: bytes::Bytes| {
                    let s = s_put.clone();
                    async move {
                        let etag = forge_artifacts_core::ObjectStore::upload_part(
                            s.as_ref(),
                            &k,
                            &q.upload_id.expect("uploadId"),
                            q.part_number.expect("partNumber"),
                            body,
                        )
                        .await
                        .unwrap();
                        axum::response::Response::builder()
                            .status(StatusCode::OK)
                            .header("etag", etag)
                            .body(axum::body::Body::empty())
                            .unwrap()
                    }
                },
            )
            .get(move |AxumPath(k): AxumPath<String>| {
                let s = s_get.clone();
                async move {
                    match s.get_bytes(&k) {
                        Some(b) => (StatusCode::OK, b),
                        None => (StatusCode::NOT_FOUND, Vec::new()),
                    }
                }
            }),
        );
        let _ = axum::serve(r2_listener, r).await;
    });

    let registry = Arc::new(
        ArtifactRegistry::new(
            RegistryConfig {
                spool_dir: NormalizedPath::new(tmp.path()).join("server-spool"),
                r2_part_size: 64 * 1024,
                direct_r2_min_bytes: 128 * 1024,
                ..Default::default()
            },
            store,
        )
        .await
        .unwrap(),
    );
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let srv_url = format!("http://{srv_addr}");
    tokio::spawn(async move {
        let _ = serve_on_listener(
            srv_listener,
            AppState {
                registry,
                auth: Arc::new(AuthConfig::from_raw_tokens(
                    vec!["up-secret".into()],
                    vec!["dl-secret".into()],
                    vec![],
                )),
                janitor: JanitorConfig::default(),
            },
        )
        .await;
    });

    // Daemon B (peer) + Daemon A (primary pointing at B).
    let peer_b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_b_addr = peer_b_listener.local_addr().unwrap();

    let mut cfg_b = DaemonConfig::new(
        &srv_url,
        "up-secret",
        NormalizedPath::new(tmp.path()).join("spool-b"),
    );
    cfg_b.direct_r2_min_bytes = 128 * 1024;
    let state_b = DaemonState::new(cfg_b).await.unwrap();
    let main_b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let main_b_addr = main_b_listener.local_addr().unwrap();
    tokio::spawn({
        let s = state_b.clone();
        async move {
            let _ = axum::serve(main_b_listener, build_daemon_router(s)).await;
        }
    });
    tokio::spawn({
        let s = state_b.clone();
        async move {
            let _ = axum::serve(peer_b_listener, build_peer_router(s)).await;
        }
    });

    let mut cfg_a = DaemonConfig::new(
        &srv_url,
        "up-secret",
        NormalizedPath::new(tmp.path()).join("spool-a"),
    );
    cfg_a.direct_r2_min_bytes = 128 * 1024;
    cfg_a.peer_url = Some(format!("http://{peer_b_addr}"));
    let state_a = DaemonState::new(cfg_a).await.unwrap();
    let state_a_check = state_a.clone();
    let main_a_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let main_a_addr = main_a_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(main_a_listener, build_daemon_router(state_a)).await;
    });

    let http = reqwest::Client::new();

    // Verify all existing + new fields are present at startup!
    let h0: serde_json::Value = http
        .get(format!("http://{main_a_addr}/healthz"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(h0["status"], "ok");
    for field in [
        "queued",
        "uploading",
        "completed",
        "failed",
        "local_spool_bytes",
        "local_cache_entries",
        "local_cache_bytes",
        "local_cache_hits",
        "peer_lan_hits",
        "local_cache_misses",
        "local_cache_bytes_served",
        "peer_lan_bytes_served",
        "direct_r2_uploads",
        "relay_uploads",
    ] {
        assert_eq!(h0[field], 0, "expected {field} == 0 at startup");
    }

    // 1. Upload 1 small artifact (relay) + 1 large artifact (direct_r2) on Daemon A.
    let small_key = "soldr/1800/1/small.bin";
    let small_data = vec![0x11u8; 16 * 1024];
    let big_key = "soldr/1800/1/big.bin";
    let big_data = vec![0x22u8; 160 * 1024];

    let j_small: forge_artifact::HandoffResponse = http
        .put(format!("http://{main_a_addr}/v1/handoff/{small_key}"))
        .body(small_data.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let j_big: forge_artifact::HandoffResponse = http
        .put(format!("http://{main_a_addr}/v1/handoff/{big_key}"))
        .body(big_data.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    for _ in 0..80 {
        let map = state_a_check.jobs.read().await;
        if map.get(&j_small.job_id).map(|j| j.status) == Some(JobStatus::Completed)
            && map.get(&j_big.job_id).map(|j| j.status) == Some(JobStatus::Completed)
        {
            break;
        }
        drop(map);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // 2. Local cache full hit + Range 206 hit (100 bytes) + miss (404) on Daemon A.
    let r_full = http
        .get(format!("http://{main_a_addr}/v1/local/{small_key}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_full.status(), StatusCode::OK);
    assert_eq!(r_full.bytes().await.unwrap().len(), small_data.len());

    let r_range = http
        .get(format!("http://{main_a_addr}/v1/local/{small_key}"))
        .header("range", "bytes=0-99")
        .send()
        .await
        .unwrap();
    assert_eq!(r_range.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(r_range.bytes().await.unwrap().len(), 100);

    let r_miss = http
        .get(format!(
            "http://{main_a_addr}/v1/local/soldr/1800/1/nope.bin"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r_miss.status(), StatusCode::NOT_FOUND);

    // 3. Stage artifact on Daemon B -> fetch via Daemon A -> peer_lan_hits + peer_lan_bytes_served!
    let peer_key = "soldr/1800/1/from-peer.bin";
    let peer_data = vec![0x33u8; 24 * 1024];
    let put_b = http
        .put(format!("http://{main_b_addr}/v1/handoff/{peer_key}"))
        .body(peer_data.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(put_b.status(), StatusCode::ACCEPTED);

    let r_peer = http
        .get(format!("http://{main_a_addr}/v1/local/{peer_key}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_peer.status(), StatusCode::OK);
    assert_eq!(r_peer.headers().get("x-artifact-mode").unwrap(), "peer-lan");
    assert_eq!(r_peer.bytes().await.unwrap().len(), peer_data.len());

    // 4. Verify exact counters on Daemon A and Daemon B!
    let ha: serde_json::Value = http
        .get(format!("http://{main_a_addr}/healthz"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ha["status"], "ok");
    assert_eq!(ha["completed"], 2);
    assert_eq!(ha["local_cache_entries"], 2);
    assert_eq!(ha["local_cache_hits"], 2);
    assert_eq!(
        ha["local_cache_bytes_served"],
        (small_data.len() + 100) as u64
    );
    assert_eq!(ha["peer_lan_hits"], 1);
    assert_eq!(ha["peer_lan_bytes_served"], peer_data.len() as u64);
    assert_eq!(ha["local_cache_misses"], 1);
    assert_eq!(ha["direct_r2_uploads"], 1);
    assert_eq!(ha["relay_uploads"], 1);

    let hb: serde_json::Value = http
        .get(format!("http://{main_b_addr}/healthz"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(hb["local_cache_hits"], 1);
    assert_eq!(hb["local_cache_bytes_served"], peer_data.len() as u64);
}

/// 19. Issue #10: TTL forwarding across `PUT /v1/handoff/{*key}`, `POST /handoff`, persisted
///     `.job.json` restart recovery, upstream `register` / `upload-chunk` / `direct-r2/init`,
///     and `ArtifactClient::handoff` direct fallback.
#[tokio::test]
async fn daemon_19_ttl_forwarding_across_handoff_restart_relay_direct_r2_and_fallback() {
    use std::collections::HashMap;
    use std::sync::Mutex as StdMutex;

    let tmp = TempDir::new().unwrap();

    #[derive(Default)]
    struct TtlRecorder {
        register_ttls: StdMutex<HashMap<String, Option<u64>>>,
        chunk_ttls: StdMutex<HashMap<String, Option<u64>>>,
        direct_r2_init_ttls: StdMutex<HashMap<String, Option<u64>>>,
    }
    let rec = Arc::new(TtlRecorder::default());

    let m_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let m_addr = m_listener.local_addr().unwrap();
    let m_url = format!("http://{m_addr}");

    let r_reg = rec.clone();
    let r_chk = rec.clone();
    let r_dr2 = rec.clone();
    let router =
        Router::new()
            .route(
                "/v1/artifacts/register",
                axum::routing::post(
                    move |axum::Json(req): axum::Json<forge_artifacts_core::RegisterRequest>| {
                        let r = r_reg.clone();
                        async move {
                            r.register_ttls
                                .lock()
                                .unwrap()
                                .insert(req.key.clone(), req.ttl_secs);
                            axum::Json(forge_artifacts_core::RegisterResponse {
                                key: req.key.clone(),
                                upload_id: format!("uid-{}", req.key),
                                state: forge_artifacts_core::ArtifactPhase::Pending,
                                upload_url: format!("/v1/upload/{}", req.key),
                                download_url: format!("/v1/artifacts/{}", req.key),
                                lease_url: format!("/v1/lease/{}", req.key),
                                expires_at: "2099-01-01T00:00:00Z".into(),
                            })
                        }
                    },
                ),
            )
            .route(
                "/v1/direct-r2/init/{*key}",
                axum::routing::post(
                    move |AxumPath(key): AxumPath<String>,
                          axum::Json(req): axum::Json<
                        forge_artifacts_core::DirectR2InitRequest,
                    >| {
                        let r = r_dr2.clone();
                        async move {
                            r.direct_r2_init_ttls
                                .lock()
                                .unwrap()
                                .insert(key.clone(), req.ttl_secs);
                            axum::Json(forge_artifacts_core::DirectR2InitResponse::RelayChunked {
                                key,
                                upload_id: None,
                                reason: "test-recording".into(),
                            })
                        }
                    },
                ),
            )
            .route(
                "/v1/upload-chunk/{*key}",
                axum::routing::post(
                    move |AxumPath(key): AxumPath<String>,
                          headers: axum::http::HeaderMap,
                          body: axum::body::Bytes| {
                        let r = r_chk.clone();
                        async move {
                            let ttl = headers
                                .get("x-artifact-ttl-secs")
                                .and_then(|v| v.to_str().ok())
                                .and_then(|s| s.parse::<u64>().ok());
                            r.chunk_ttls.lock().unwrap().insert(key.clone(), ttl);
                            axum::Json(forge_artifacts_core::UploadChunkResponse {
                                key,
                                upload_id: "uid".into(),
                                written_bytes: body.len() as u64,
                                deduplicated: false,
                            })
                        }
                    },
                ),
            )
            .route(
                "/v1/upload-complete/{*key}",
                axum::routing::post(|AxumPath(key): AxumPath<String>| async move {
                    axum::Json(forge_artifacts_core::UploadCompleteResponse {
                        key,
                        upload_id: "uid".into(),
                        state: forge_artifacts_core::ArtifactPhase::Ready,
                        size_bytes: 128,
                        sha256: "0".repeat(64),
                        expires_at: "2099-01-01T00:00:00Z".into(),
                    })
                }),
            );
    tokio::spawn(async move {
        let _ = axum::serve(m_listener, router).await;
    });

    // Daemon with direct_r2_min_bytes = 64 bytes so both direct-r2/init and relay paths see TTL!
    let mut dcfg = DaemonConfig::new(
        &m_url,
        "up-tok",
        NormalizedPath::new(tmp.path()).join("daemon-spool"),
    );
    dcfg.direct_r2_min_bytes = 64;
    let dstate = DaemonState::new(dcfg).await.unwrap();
    let dstate_check = dstate.clone();
    let d_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = d_listener.local_addr().unwrap();
    let daemon_url = format!("http://{d_addr}");
    tokio::spawn(async move {
        let _ = axum::serve(d_listener, build_daemon_router(dstate)).await;
    });

    let http = reqwest::Client::new();

    // 1. Invalid `X-Artifact-Ttl-Secs` rejected with 400.
    let bad_ttl = http
        .put(format!("{daemon_url}/v1/handoff/soldr/1900/1/bad-ttl.bin"))
        .header("x-artifact-ttl-secs", "not-a-number")
        .body(vec![1u8; 16])
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ttl.status(), StatusCode::BAD_REQUEST);

    // 2. `ArtifactClient::handoff` sends `X-Artifact-Ttl-Secs: 1234` to daemon -> forwarded to
    //    `register`, `direct-r2/init`, and `upload-chunk`!
    let f1 = NormalizedPath::new(tmp.path()).join("f1.bin");
    std::fs::write(&f1, vec![0x41u8; 128]).unwrap();
    let client = ArtifactClient::new(&m_url, Some("up-tok".into()))
        .unwrap()
        .with_chunk_upload_options(ChunkedUploadOptions {
            direct_r2_min_bytes: 64,
            ..Default::default()
        });
    let key1 = "soldr/1900/1/via-daemon.bin";
    let out1 = client
        .handoff(Some(&daemon_url), key1, &f1, Some(1234), false, false)
        .await
        .unwrap();
    let job1_id = match out1 {
        HandoffOutcome::Daemon(r) => {
            assert_eq!(r.ttl_secs, Some(1234));
            r.job_id
        }
        other => panic!("expected Daemon, got {other:?}"),
    };
    for _ in 0..60 {
        if dstate_check
            .jobs
            .read()
            .await
            .get(&job1_id)
            .map(|j| j.status)
            == Some(JobStatus::Completed)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        dstate_check
            .jobs
            .read()
            .await
            .get(&job1_id)
            .unwrap()
            .ttl_secs,
        Some(1234)
    );
    assert_eq!(
        rec.register_ttls
            .lock()
            .unwrap()
            .get(key1)
            .copied()
            .flatten(),
        Some(1234)
    );
    assert_eq!(
        rec.direct_r2_init_ttls
            .lock()
            .unwrap()
            .get(key1)
            .copied()
            .flatten(),
        Some(1234)
    );
    assert_eq!(
        rec.chunk_ttls.lock().unwrap().get(key1).copied().flatten(),
        Some(1234)
    );

    // 3. Direct fallback (`fallback_direct = true`, daemon unreachable) forwards `ttl_secs: Some(3456)`!
    let key2 = "soldr/1900/1/direct-fallback.bin";
    let out2 = client
        .handoff(
            Some("http://127.0.0.1:1"),
            key2,
            &f1,
            Some(3456),
            false,
            true,
        )
        .await
        .unwrap();
    assert!(matches!(out2, HandoffOutcome::DirectUpload(_)));
    assert_eq!(
        rec.direct_r2_init_ttls
            .lock()
            .unwrap()
            .get(key2)
            .copied()
            .flatten(),
        Some(3456)
    );
    assert_eq!(
        rec.register_ttls
            .lock()
            .unwrap()
            .get(key2)
            .copied()
            .flatten(),
        Some(3456)
    );
    assert_eq!(
        rec.chunk_ttls.lock().unwrap().get(key2).copied().flatten(),
        Some(3456)
    );

    // 4. `POST /handoff` with `ttl_secs: Some(2345)` persists into `.job.json`, survives restart,
    //    and forwards `2345` to upstream when daemon restarts!
    let offline_spool = NormalizedPath::new(tmp.path()).join("offline-ttl-spool");
    let dcfg_off = DaemonConfig::new("http://127.0.0.1:1", "up-tok", offline_spool.clone());
    let dstate_off = DaemonState::new(dcfg_off).await.unwrap();
    let f3 = NormalizedPath::new(tmp.path()).join("f3.bin");
    std::fs::write(&f3, vec![0x43u8; 128]).unwrap();
    let key3 = "soldr/1900/1/post-handoff-restart.bin";
    let r3 = dstate_off
        .accept_handoff(forge_artifact::HandoffRequest {
            key: key3.into(),
            src_path: f3,
            ttl_secs: Some(2345),
            content_type: None,
            move_source: false,
            priority: UploadPriority::Normal,
        })
        .await
        .unwrap();
    assert_eq!(r3.ttl_secs, Some(2345));
    // Verify `.job.json` on disk stores `ttl_secs: 2345`!
    let manifest_bytes =
        std::fs::read(offline_spool.join(format!("{}.job.json", r3.job_id))).unwrap();
    let persisted_job: forge_artifact::JobRecord = serde_json::from_slice(&manifest_bytes).unwrap();
    assert_eq!(persisted_job.ttl_secs, Some(2345));
    drop(dstate_off);
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Restart daemon pointed at live mock upstream -> recovered job must forward `ttl_secs = 2345`!
    let mut dcfg_rec = DaemonConfig::new(&m_url, "up-tok", offline_spool);
    dcfg_rec.direct_r2_min_bytes = 64;
    let dstate_rec = DaemonState::new(dcfg_rec).await.unwrap();
    for _ in 0..60 {
        if dstate_rec
            .jobs
            .read()
            .await
            .get(&r3.job_id)
            .map(|j| j.status)
            == Some(JobStatus::Completed)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        rec.direct_r2_init_ttls
            .lock()
            .unwrap()
            .get(key3)
            .copied()
            .flatten(),
        Some(2345)
    );
    assert_eq!(
        rec.chunk_ttls.lock().unwrap().get(key3).copied().flatten(),
        Some(2345)
    );
}

/// 20. Issue #10: `ArtifactClient::purge_prefix` and `forge-artifact purge-prefix` CLI subcommand
///     calling `DELETE /v1/artifacts/prefix/{prefix}` and printing the JSON response cleanly.
#[tokio::test]
async fn daemon_20_purge_prefix_client_and_cli_subcommand() {
    use std::sync::Mutex as StdMutex;

    let seen_prefixes = Arc::new(StdMutex::new(Vec::<String>::new()));
    let seen_clone = seen_prefixes.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let router = Router::new().route(
        "/v1/artifacts/prefix/{*prefix}",
        axum::routing::delete(
            move |AxumPath(prefix): AxumPath<String>, headers: axum::http::HeaderMap| {
                let seen = seen_clone.clone();
                async move {
                    let auth = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok());
                    if auth != Some("Bearer purge-secret") {
                        return (
                            StatusCode::FORBIDDEN,
                            axum::Json(serde_json::json!({
                                "error": "forbidden",
                                "code": "forbidden"
                            })),
                        );
                    }
                    seen.lock().unwrap().push(prefix.clone());
                    (
                        StatusCode::OK,
                        axum::Json(serde_json::json!({
                            "prefix": prefix,
                            "deleted_r2_objects": 3,
                            "deleted_entries": 3,
                            "bytes_reclaimed": 12288,
                        })),
                    )
                }
            },
        ),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    // 1. Library client: empty prefix rejected, wrong token returns 403, valid call returns JSON.
    let bad_client = ArtifactClient::new(&base_url, Some("wrong".into())).unwrap();
    let err_empty = bad_client.purge_prefix("  /  ").await.unwrap_err();
    assert!(matches!(err_empty, ClientError::InvalidPath(_)));
    let err_403 = bad_client.purge_prefix("soldr/2000/").await.unwrap_err();
    assert!(matches!(
        err_403,
        ClientError::ServerStatus { status: 403, .. }
    ));

    let ok_client = ArtifactClient::new(&base_url, Some("purge-secret".into())).unwrap();
    let resp = ok_client.purge_prefix("/soldr/2000/").await.unwrap();
    assert_eq!(resp.prefix, "soldr/2000/");
    assert_eq!(resp.deleted_r2_objects, 3);
    assert_eq!(resp.deleted_entries, 3);
    assert_eq!(resp.bytes_reclaimed, 12288);

    // 2. Real CLI binary invocation: `forge-artifact purge-prefix --cache-url ... --token ... --prefix ...`
    let bin = env!("CARGO_BIN_EXE_forge-artifact");
    let output = tokio::process::Command::new(bin)
        .args([
            "purge-prefix",
            "--cache-url",
            &base_url,
            "--token",
            "purge-secret",
            "--prefix",
            "soldr/2026/run-99/",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "forge-artifact purge-prefix failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout_resp: forge_artifacts_core::DeletePrefixResponse =
        serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(stdout_resp.prefix, "soldr/2026/run-99/");
    assert_eq!(stdout_resp.deleted_r2_objects, 3);
    assert_eq!(stdout_resp.deleted_entries, 3);
    assert_eq!(stdout_resp.bytes_reclaimed, 12288);

    let seen = seen_prefixes.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec!["soldr/2000/".to_string(), "soldr/2026/run-99/".to_string()]
    );

    // 3. End-to-end against the REAL `forge_artifacts_server` (`DELETE /v1/artifacts/prefix/{*prefix}`)!
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(InMemoryObjectStore::default());
    let registry = Arc::new(
        ArtifactRegistry::new(
            RegistryConfig {
                spool_dir: NormalizedPath::new(tmp.path()).join("server-spool"),
                ..Default::default()
            },
            store.clone(),
        )
        .await
        .unwrap(),
    );
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let srv_url = format!("http://{srv_addr}");
    tokio::spawn(async move {
        let _ = serve_on_listener(
            srv_listener,
            AppState {
                registry,
                auth: Arc::new(AuthConfig::from_raw_tokens(
                    vec!["up-secret".into()],
                    vec!["dl-secret".into()],
                    vec![],
                )),
                janitor: JanitorConfig::default(),
            },
        )
        .await;
    });

    let up_client = ArtifactClient::new(&srv_url, Some("up-secret".into())).unwrap();
    let sample = NormalizedPath::new(tmp.path()).join("sample.bin");
    std::fs::write(&sample, vec![0x77u8; 4096]).unwrap();
    for k in [
        "soldr/run-99/1/a.bin",
        "soldr/run-99/1/b.bin",
        "soldr/other-run/1/keep.bin",
    ] {
        up_client
            .upload_file_direct(k, &sample, Some(600))
            .await
            .unwrap();
    }

    let real_out = tokio::process::Command::new(bin)
        .args([
            "purge-prefix",
            "--cache-url",
            &srv_url,
            "--token",
            "up-secret",
            "--prefix",
            "soldr/run-99",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        real_out.status.success(),
        "real server purge-prefix failed: stderr={}",
        String::from_utf8_lossy(&real_out.stderr)
    );
    let real_json: serde_json::Value = serde_json::from_slice(&real_out.stdout).unwrap();
    assert_eq!(real_json["prefix"], "soldr/run-99/");
    assert_eq!(real_json["deleted_r2_objects"], 2);
    assert_eq!(real_json["deleted_entries"], 2);
    assert_eq!(real_json["bytes_reclaimed"], 8192);
    assert!(store.get_bytes("soldr/run-99/1/a.bin").is_none());
    assert!(store.get_bytes("soldr/run-99/1/b.bin").is_none());
    assert!(store.get_bytes("soldr/other-run/1/keep.bin").is_some());
}

/// 21. Issue #13: Lock-free `active_spool_bytes` atomic tracking, bounded terminal `JobRecord`
///     pruning (`max_retained_terminal_jobs`), and monotonic `/healthz` `completed`/`failed` counters.
#[tokio::test]
async fn daemon_21_bounded_terminal_jobs_pruning_monotonic_healthz_and_atomic_spool_bytes() {
    let tmp = TempDir::new().unwrap();
    let m_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let m_addr = m_listener.local_addr().unwrap();
    let m_url = format!("http://{m_addr}");

    // Mock upstream: `soldr/fail/*` returns 403 Forbidden (fatal failure); everything else succeeds.
    let router = Router::new()
        .route(
            "/v1/artifacts/register",
            axum::routing::post(
                |axum::Json(req): axum::Json<forge_artifacts_core::RegisterRequest>| async move {
                    if req.key.starts_with("soldr/fail/") {
                        return (
                            StatusCode::FORBIDDEN,
                            axum::Json(serde_json::json!({ "error": "forbidden" })),
                        );
                    }
                    (
                        StatusCode::CREATED,
                        axum::Json(serde_json::json!({
                            "key": req.key,
                            "upload_id": format!("uid-{}", req.key),
                            "state": "pending",
                            "upload_url": format!("/v1/upload/{}", req.key),
                            "download_url": format!("/v1/artifacts/{}", req.key),
                            "lease_url": format!("/v1/lease/{}", req.key),
                            "expires_at": "2099-01-01T00:00:00Z",
                        })),
                    )
                },
            ),
        )
        .route(
            "/v1/upload-chunk/{*key}",
            axum::routing::post(
                |AxumPath(key): AxumPath<String>, body: axum::body::Bytes| async move {
                    axum::Json(forge_artifacts_core::UploadChunkResponse {
                        key,
                        upload_id: "uid".into(),
                        written_bytes: body.len() as u64,
                        deduplicated: false,
                    })
                },
            ),
        )
        .route(
            "/v1/upload-complete/{*key}",
            axum::routing::post(|AxumPath(key): AxumPath<String>| async move {
                axum::Json(forge_artifacts_core::UploadCompleteResponse {
                    key,
                    upload_id: "uid".into(),
                    state: forge_artifacts_core::ArtifactPhase::Ready,
                    size_bytes: 64,
                    sha256: "0".repeat(64),
                    expires_at: "2099-01-01T00:00:00Z".into(),
                })
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(m_listener, router).await;
    });

    let mut dcfg = DaemonConfig::new(
        &m_url,
        "up-tok",
        NormalizedPath::new(tmp.path()).join("daemon-spool"),
    );
    dcfg.max_retained_terminal_jobs = 3;
    dcfg.local_cache_max_bytes = 0;
    let dstate = DaemonState::new(dcfg).await.unwrap();
    let dstate_check = dstate.clone();
    let d_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = d_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(d_listener, build_daemon_router(dstate)).await;
    });

    let http = reqwest::Client::new();
    for i in 0..8 {
        let resp = http
            .put(format!("http://{d_addr}/v1/handoff/soldr/ok/job-{i}.bin"))
            .body(vec![i as u8; 64])
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
    }
    for i in 0..2 {
        let resp = http
            .put(format!("http://{d_addr}/v1/handoff/soldr/fail/bad-{i}.bin"))
            .body(vec![0xFFu8; 64])
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
    }

    // Wait until all 10 jobs reach terminal state (8 completed + 2 failed).
    let mut healthz = serde_json::Value::Null;
    for _ in 0..100 {
        healthz = http
            .get(format!("http://{d_addr}/healthz"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if healthz["completed"] == 8 && healthz["failed"] == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    assert_eq!(
        healthz["completed"], 8,
        "completed counter must be monotonic"
    );
    assert_eq!(healthz["failed"], 2, "failed counter must be monotonic");
    assert_eq!(healthz["queued"], 0);
    assert_eq!(healthz["uploading"], 0);
    assert_eq!(
        healthz["local_spool_bytes"], 0,
        "atomic active_spool_bytes must return to 0 after all jobs complete/fail"
    );

    // In-memory `jobs` map MUST be bounded by `max_retained_terminal_jobs == 3`!
    let retained = dstate_check.jobs.read().await.len();
    assert_eq!(
        retained, 3,
        "expected terminal jobs map pruned to max_retained_terminal_jobs=3, got {retained}"
    );
}

/// 22. Issue #13: Concurrent `ArtifactClient::fetch()` calls targeting same-stem files (`foo.tar`
///     and `foo.bin`) in the same directory never clobber each other's temp files, and failed
///     fetches cleanly remove their temp `.forge-part-<uuid>` files via RAII drop.
#[tokio::test]
async fn daemon_22_concurrent_fetch_same_stem_unique_part_files_and_raii_cleanup() {
    let tmp = TempDir::new().unwrap();
    let payload_tar = Arc::new(vec![0xAAu8; 256 * 1024]);
    let payload_bin = Arc::new(vec![0xBBu8; 256 * 1024]);
    let sha_tar = Arc::new(hex::encode(Sha256::digest(payload_tar.as_slice())));
    let sha_bin = Arc::new(hex::encode(Sha256::digest(payload_bin.as_slice())));

    // Mock local daemon streaming payloads in slow 32 KiB chunks so concurrent fetches genuinely overlap!
    let make_slow_stream = |data: Arc<Vec<u8>>| {
        let chunks: Vec<Result<bytes::Bytes, std::io::Error>> = data
            .chunks(32 * 1024)
            .map(|c| Ok(bytes::Bytes::copy_from_slice(c)))
            .collect();
        futures::stream::unfold(chunks.into_iter(), |mut iter| async move {
            let next = iter.next()?;
            tokio::time::sleep(Duration::from_millis(8)).await;
            Some((next, iter))
        })
    };

    let p_tar = payload_tar.clone();
    let s_tar = sha_tar.clone();
    let p_bin = payload_bin.clone();
    let s_bin = sha_bin.clone();
    let p_bad = payload_tar.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mock_daemon_url = format!("http://{addr}");

    let router = Router::new()
        .route(
            "/v1/local/test/foo.tar",
            get(move || {
                let data = p_tar.clone();
                let sha = s_tar.clone();
                async move {
                    (
                        StatusCode::OK,
                        [(
                            axum::http::HeaderName::from_static("x-artifact-sha256"),
                            axum::http::HeaderValue::from_str(&sha).unwrap(),
                        )],
                        axum::body::Body::from_stream(make_slow_stream(data)),
                    )
                }
            }),
        )
        .route(
            "/v1/local/test/foo.bin",
            get(move || {
                let data = p_bin.clone();
                let sha = s_bin.clone();
                async move {
                    (
                        StatusCode::OK,
                        [(
                            axum::http::HeaderName::from_static("x-artifact-sha256"),
                            axum::http::HeaderValue::from_str(&sha).unwrap(),
                        )],
                        axum::body::Body::from_stream(make_slow_stream(data)),
                    )
                }
            }),
        )
        .route(
            "/v1/local/test/corrupt.tar",
            get(move || {
                let data = p_bad.clone();
                async move {
                    (
                        StatusCode::OK,
                        [(
                            axum::http::HeaderName::from_static("x-artifact-sha256"),
                            axum::http::HeaderValue::from_static(
                                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                            ),
                        )],
                        (*data).clone(),
                    )
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let out_dir = NormalizedPath::new(tmp.path()).join("shared-out");
    let foo_tar = out_dir.join("foo.tar");
    let foo_bin = out_dir.join("foo.bin");
    let bad_tar = out_dir.join("bad.tar");

    let c1 = ArtifactClient::new("http://127.0.0.1:1", None).unwrap();
    let c2 = ArtifactClient::new("http://127.0.0.1:1", None).unwrap();
    let c3 = ArtifactClient::new("http://127.0.0.1:1", None).unwrap();

    let (r_tar, r_bin, r_bad) = tokio::join!(
        c1.fetch(
            "test/foo.tar",
            &foo_tar,
            FetchOptions {
                daemon_url: Some(mock_daemon_url.clone()),
                ..Default::default()
            }
        ),
        c2.fetch(
            "test/foo.bin",
            &foo_bin,
            FetchOptions {
                daemon_url: Some(mock_daemon_url.clone()),
                ..Default::default()
            }
        ),
        c3.fetch(
            "test/corrupt.tar",
            &bad_tar,
            FetchOptions {
                daemon_url: Some(mock_daemon_url.clone()),
                ..Default::default()
            }
        ),
    );

    let r_tar = r_tar.unwrap();
    let r_bin = r_bin.unwrap();
    assert!(matches!(
        r_bad.unwrap_err(),
        ClientError::DigestMismatch { .. }
    ));

    assert_eq!(r_tar.sha256, *sha_tar);
    assert_eq!(r_bin.sha256, *sha_bin);
    assert_eq!(std::fs::read(&foo_tar).unwrap(), *payload_tar);
    assert_eq!(std::fs::read(&foo_bin).unwrap(), *payload_bin);
    assert!(!bad_tar.exists());

    // Zero leftover `.forge-part-*` files in `out_dir`!
    let mut entries: Vec<String> = std::fs::read_dir(&out_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    assert_eq!(entries, vec!["foo.bin".to_string(), "foo.tar".to_string()]);
}

/// 23. Issue #19: Transient Cloudflare R2 HTTP 500s on presigned GET downloads are retried with
///     exponential backoff across ALL 4 R2 GET call sites (`fetch` and `fetch_extract`, both
///     `RedirectR2` and `StreamLease` 302 redirect-to-R2), while non-retryable 4xx (`403`) fail fast.
#[tokio::test]
async fn daemon_23_presigned_r2_get_transient_500_retries_on_fetch_and_extract() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp = TempDir::new().unwrap();

    // Build a real tar archive containing a binary file so both `fetch` and `fetch_extract` can verify it.
    let src_dir = NormalizedPath::new(tmp.path()).join("src");
    std::fs::create_dir_all(src_dir.join("bin")).unwrap();
    let bin_bytes = vec![0x5Au8; 64 * 1024];
    std::fs::write(src_dir.join("bin/tool"), &bin_bytes).unwrap();
    let tar_path = NormalizedPath::new(tmp.path()).join("bundle.tar");
    pack_paths_to_tar(Some(&src_dir), &[src_dir.join("bin")], &tar_path).unwrap();
    let tar_bytes = Arc::new(std::fs::read(&tar_path).unwrap());
    let tar_sha = hex::encode(Sha256::digest(tar_bytes.as_slice()));

    // Mock presigned R2 endpoint that injects `fail_next_500s` consecutive HTTP 500 responses before 200 OK,
    // plus a `/forbidden` route returning 403 to prove non-retryable 4xx fails fast in 1 attempt!
    let fail_next_500s = Arc::new(AtomicUsize::new(0));
    let get_attempts = Arc::new(AtomicUsize::new(0));
    let forbidden_attempts = Arc::new(AtomicUsize::new(0));

    let r2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r2_addr = r2_listener.local_addr().unwrap();
    let r2_base = format!("http://{r2_addr}/forge-ci-artifacts");
    let store = Arc::new(InMemoryObjectStore::new(r2_base.clone()));
    store.insert_raw(
        "soldr/1900/1/bundle.tar",
        (*tar_bytes).clone(),
        tar_sha.clone(),
        chrono::Utc::now(),
        chrono::Utc::now() + chrono::Duration::hours(1),
    );

    let s_get = store.clone();
    let f500 = fail_next_500s.clone();
    let g_cnt = get_attempts.clone();
    let forb_cnt = forbidden_attempts.clone();
    let r2_router = Router::new()
        .route(
            "/forge-ci-artifacts/forbidden",
            get(move || {
                let c = forb_cnt.clone();
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::FORBIDDEN, "AccessDenied")
                }
            }),
        )
        .route(
            "/forge-ci-artifacts/{*key}",
            get(move |AxumPath(k): AxumPath<String>| {
                let st = s_get.clone();
                let fail = f500.clone();
                let cnt = g_cnt.clone();
                async move {
                    cnt.fetch_add(1, Ordering::SeqCst);
                    loop {
                        let rem = fail.load(Ordering::SeqCst);
                        if rem == 0 {
                            break;
                        }
                        if fail
                            .compare_exchange_weak(rem, rem - 1, Ordering::SeqCst, Ordering::SeqCst)
                            .is_ok()
                        {
                            return (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                b"InternalError: We encountered an internal error. Please try again."
                                    .to_vec(),
                            );
                        }
                    }
                    match st.get_bytes(&k) {
                        Some(b) => (StatusCode::OK, b),
                        None => (StatusCode::NOT_FOUND, Vec::new()),
                    }
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(r2_listener, r2_router).await;
    });

    // Real `forge_artifacts_server` for `LeaseResponse::RedirectR2` tests.
    let registry = Arc::new(
        ArtifactRegistry::new(
            RegistryConfig {
                spool_dir: NormalizedPath::new(tmp.path()).join("server-spool"),
                ..Default::default()
            },
            store.clone(),
        )
        .await
        .unwrap(),
    );
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let srv_url = format!("http://{srv_addr}");
    tokio::spawn(async move {
        let _ = serve_on_listener(
            srv_listener,
            AppState {
                registry,
                auth: Arc::new(AuthConfig::from_raw_tokens(
                    vec!["up-secret".into()],
                    vec!["dl-secret".into()],
                    vec![],
                )),
                janitor: JanitorConfig::default(),
            },
        )
        .await;
    });

    let dl_client = ArtifactClient::new(&srv_url, Some("dl-secret".into()))
        .unwrap()
        .with_r2_get_retry_backoff(Duration::from_millis(15));
    let key = "soldr/1900/1/bundle.tar";

    // 1. `fetch()` via `RedirectR2`: 2 consecutive HTTP 500s followed by 200 OK -> succeeds!
    fail_next_500s.store(2, Ordering::SeqCst);
    get_attempts.store(0, Ordering::SeqCst);
    let out_fetch = NormalizedPath::new(tmp.path()).join("fetched-redirect.tar");
    let res_fetch = dl_client
        .fetch(
            key,
            &out_fetch,
            FetchOptions {
                expected_sha256: Some(tar_sha.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(res_fetch.mode, "r2_direct");
    assert_eq!(res_fetch.sha256, tar_sha);
    assert_eq!(std::fs::read(&out_fetch).unwrap(), *tar_bytes);
    assert_eq!(
        get_attempts.load(Ordering::SeqCst),
        3,
        "expected 2 HTTP 500 retries + 1 HTTP 200 success"
    );

    // 2. `fetch_extract()` via `RedirectR2`: 2 consecutive HTTP 500s followed by 200 OK -> succeeds!
    fail_next_500s.store(2, Ordering::SeqCst);
    get_attempts.store(0, Ordering::SeqCst);
    let out_extract = NormalizedPath::new(tmp.path()).join("extracted-redirect");
    let res_extract = dl_client
        .fetch_extract(
            key,
            &out_extract,
            FetchOptions {
                expected_sha256: Some(tar_sha.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(res_extract.mode, "r2_direct");
    assert_eq!(res_extract.sha256, tar_sha);
    assert_eq!(
        std::fs::read(out_extract.join("bin/tool")).unwrap(),
        bin_bytes
    );
    assert_eq!(get_attempts.load(Ordering::SeqCst), 3);

    // 3 & 4. `StreamLease` 302 redirect-to-R2 branches for BOTH `fetch()` and `fetch_extract()`!
    let r2_presigned_target = format!("{r2_base}/{key}?presigned=1");
    let sha_for_lease = tar_sha.clone();
    let loc_for_stream = r2_presigned_target.clone();
    let redirect_srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect_srv_addr = redirect_srv_listener.local_addr().unwrap();
    let redirect_srv_url = format!("http://{redirect_srv_addr}");
    let redirect_router = Router::new()
        .route(
            "/v1/lease/{*key}",
            axum::routing::post(move |AxumPath(k): AxumPath<String>| {
                let sha = sha_for_lease.clone();
                async move {
                    axum::Json(forge_artifacts_core::LeaseResponse::StreamLease {
                        key: k.clone(),
                        lease_id: "lease-302".into(),
                        stream_url: format!("/v1/stream/{k}?lease=lease-302"),
                        state: forge_artifacts_core::ArtifactPhase::Committing,
                        written_bytes: 0,
                        expected_bytes: None,
                        sha256: Some(sha),
                        lease_ttl_secs: 60,
                    })
                }
            }),
        )
        .route(
            "/v1/stream/{*key}",
            get(move || {
                let loc = loc_for_stream.clone();
                async move {
                    axum::response::Response::builder()
                        .status(StatusCode::FOUND)
                        .header(axum::http::header::LOCATION, loc)
                        .body(axum::body::Body::empty())
                        .unwrap()
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(redirect_srv_listener, redirect_router).await;
    });

    let stream_dl_client = ArtifactClient::new(&redirect_srv_url, Some("dl-secret".into()))
        .unwrap()
        .with_r2_get_retry_backoff(Duration::from_millis(15));

    // 3. `fetch()` via `StreamLease` 302 redirect -> R2 returns 2x 500 then 200 OK!
    fail_next_500s.store(2, Ordering::SeqCst);
    get_attempts.store(0, Ordering::SeqCst);
    let out_stream_fetch = NormalizedPath::new(tmp.path()).join("fetched-stream-302.tar");
    let res_sf = stream_dl_client
        .fetch(
            key,
            &out_stream_fetch,
            FetchOptions {
                expected_sha256: Some(tar_sha.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(res_sf.sha256, tar_sha);
    assert_eq!(std::fs::read(&out_stream_fetch).unwrap(), *tar_bytes);
    assert_eq!(get_attempts.load(Ordering::SeqCst), 3);

    // 4. `fetch_extract()` via `StreamLease` 302 redirect -> R2 returns 2x 500 then 200 OK!
    fail_next_500s.store(2, Ordering::SeqCst);
    get_attempts.store(0, Ordering::SeqCst);
    let out_stream_extract = NormalizedPath::new(tmp.path()).join("extracted-stream-302");
    let res_se = stream_dl_client
        .fetch_extract(
            key,
            &out_stream_extract,
            FetchOptions {
                expected_sha256: Some(tar_sha.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(res_se.sha256, tar_sha);
    assert_eq!(
        std::fs::read(out_stream_extract.join("bin/tool")).unwrap(),
        bin_bytes
    );
    assert_eq!(get_attempts.load(Ordering::SeqCst), 3);

    // 5. Non-retryable 4xx (`403 Forbidden`) MUST fail fast on the very first attempt!
    let err = dl_client
        .r2_get_with_retry_backoff(
            &format!("{r2_base}/forbidden"),
            5,
            Duration::from_millis(15),
            Duration::from_millis(100),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, ClientError::ServerStatus { status: 403, .. }),
        "expected ServerStatus 403, got {err:?}"
    );
    assert_eq!(
        forbidden_attempts.load(Ordering::SeqCst),
        1,
        "non-retryable 403 must fail fast without retrying"
    );
}

struct DirectR2Stack {
    registry: Arc<ArtifactRegistry>,
    store: Arc<InMemoryObjectStore>,
    srv_url: String,
    daemon_url: String,
    dstate: DaemonState,
}

/// Server (64 KiB direct-to-R2 parts) + uploader daemon (one part in flight) over a mock R2.
async fn start_direct_r2_stack(
    tmp: &TempDir,
    probe: Arc<MockR2Probe>,
    tweak_registry: impl FnOnce(&mut RegistryConfig),
    tweak_daemon: impl FnOnce(&mut DaemonConfig),
) -> DirectR2Stack {
    let store = start_mock_r2_store(probe).await;
    let mut rcfg = RegistryConfig {
        spool_dir: NormalizedPath::new(tmp.path()).join("server-spool"),
        r2_part_size: 64 * 1024,
        direct_r2_min_bytes: 128 * 1024,
        ..Default::default()
    };
    tweak_registry(&mut rcfg);
    let registry = Arc::new(ArtifactRegistry::new(rcfg, store.clone()).await.unwrap());
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_url = format!("http://{}", srv_listener.local_addr().unwrap());
    let reg_for_srv = registry.clone();
    tokio::spawn(async move {
        let _ = serve_on_listener(
            srv_listener,
            AppState {
                registry: reg_for_srv,
                auth: Arc::new(AuthConfig::from_raw_tokens(
                    vec!["up-secret".into()],
                    vec!["dl-secret".into()],
                    vec![],
                )),
                janitor: JanitorConfig::default(),
            },
        )
        .await;
    });

    let mut dcfg = DaemonConfig::new(
        &srv_url,
        "up-secret",
        NormalizedPath::new(tmp.path()).join("daemon-spool"),
    );
    dcfg.direct_r2_min_bytes = 128 * 1024;
    dcfg.max_in_flight_chunks = 1;
    dcfg.initial_retry_backoff = Duration::from_millis(15);
    dcfg.local_cache_max_bytes = 0;
    tweak_daemon(&mut dcfg);
    let dstate = DaemonState::new(dcfg).await.unwrap();
    let d_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let daemon_url = format!("http://{}", d_listener.local_addr().unwrap());
    let router_state = dstate.clone();
    tokio::spawn(async move {
        let _ = axum::serve(d_listener, build_daemon_router(router_state)).await;
    });
    DirectR2Stack {
        registry,
        store,
        srv_url,
        daemon_url,
        dstate,
    }
}

fn direct_r2_payload(len: usize, salt: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31 + salt) & 0xFF) as u8).collect()
}

/// 24. Production regression (fsx, soldr run 47559565632): the server janitor reaped live
///     direct-to-R2 sessions after `upload_stall_timeout` because part bytes go straight to R2
///     and the server sees no traffic between init and complete. It aborted the multipart
///     upload mid-flight, so later part PUTs got `404 NoSuchUpload`.
///     - A direct-to-R2 upload that outlives `upload_stall_timeout` while the janitor sweeps
///       continuously completes on its first attempt with no multipart abort.
///     - An abandoned direct-to-R2 session is still reaped (and its multipart upload aborted)
///       once `direct_r2_session_timeout` elapses.
#[tokio::test]
async fn daemon_24_janitor_never_aborts_live_direct_r2_upload_but_reaps_abandoned_session() {
    use std::sync::atomic::Ordering;

    let tmp = TempDir::new().unwrap();
    let probe = Arc::new(MockR2Probe::default());
    probe.put_delay_ms.store(120, Ordering::Relaxed);
    let stack = start_direct_r2_stack(
        &tmp,
        probe.clone(),
        |r| {
            r.upload_stall_timeout = Duration::from_millis(150);
            r.direct_r2_session_timeout = Duration::from_millis(1500);
        },
        |_| {},
    )
    .await;

    // Sweep the spool every 25 ms, as the production janitor does (every 15 s) over a much
    // longer upload.
    let sweeping = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let sweeper = {
        let registry = stack.registry.clone();
        let sweeping = sweeping.clone();
        tokio::spawn(async move {
            while sweeping.load(Ordering::SeqCst) {
                let _ = forge_artifacts_core::run_janitor_sweep(
                    &registry,
                    &JanitorConfig::default(),
                    false,
                    false,
                )
                .await;
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
    };

    // 256 KiB -> 4 parts x 120 ms, sequential: ~500 ms, i.e. > 3x upload_stall_timeout.
    let payload = direct_r2_payload(256 * 1024, 7);
    let expected_sha = hex::encode(Sha256::digest(&payload));
    let key = "soldr/2400/1/slow-direct.tar";
    let src = NormalizedPath::new(tmp.path()).join("slow-direct.tar");
    std::fs::write(&src, &payload).unwrap();

    let client = ArtifactClient::new(&stack.srv_url, Some("up-secret".into())).unwrap();
    let outcome = client
        .handoff_with_priority(
            Some(&stack.daemon_url),
            key,
            &src,
            None,
            false,
            false,
            UploadPriority::High,
        )
        .await
        .unwrap();
    let HandoffOutcome::Daemon(handoff) = outcome else {
        panic!("expected daemon handoff, got {outcome:?}");
    };
    let rec = client
        .wait_for_daemon_commit(&stack.daemon_url, &handoff.job_id, Duration::from_secs(20))
        .await
        .expect("slow direct-to-R2 upload must commit despite janitor sweeps");
    sweeping.store(false, Ordering::SeqCst);
    sweeper.await.unwrap();

    assert_eq!(rec.status, JobStatus::Completed);
    assert_eq!(rec.upload_mode, Some(UploadMode::DirectR2));
    assert_eq!(rec.attempts, 1, "no retry: the session must never be lost");
    assert_eq!(
        stack.store.abort_multipart_calls.load(Ordering::SeqCst),
        0,
        "janitor must not abort a live direct-to-R2 multipart upload"
    );
    assert_eq!(
        probe.put_calls.load(Ordering::SeqCst),
        4,
        "each part sent exactly once"
    );
    assert_eq!(stack.store.get_bytes(key).unwrap(), payload);

    let dl = ArtifactClient::new(&stack.srv_url, Some("dl-secret".into())).unwrap();
    let out = NormalizedPath::new(tmp.path()).join("slow-direct.out");
    let fetched = dl
        .fetch(
            key,
            &out,
            FetchOptions {
                wait_for_registration: Duration::from_secs(5),
                expected_sha256: Some(expected_sha),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), payload);
    assert_eq!(fetched.size_bytes, payload.len() as u64);

    // An abandoned session (init, never completed) is reaped after direct_r2_session_timeout.
    let abandoned_key = "soldr/2400/1/abandoned.tar";
    let init: serde_json::Value = reqwest::Client::new()
        .post(format!(
            "{}/v1/direct-r2/init/{abandoned_key}",
            stack.srv_url
        ))
        .bearer_auth("up-secret")
        .json(&serde_json::json!({ "size_bytes": 256 * 1024 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(init["mode"], "direct_r2", "init response: {init}");
    assert_eq!(stack.store.active_multipart_count(), 1);
    tokio::time::sleep(Duration::from_millis(400)).await;
    forge_artifacts_core::run_janitor_sweep(
        &stack.registry,
        &JanitorConfig::default(),
        false,
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        stack.store.active_multipart_count(),
        1,
        "a direct-to-R2 session younger than direct_r2_session_timeout must survive"
    );
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let report = forge_artifacts_core::run_janitor_sweep(
        &stack.registry,
        &JanitorConfig::default(),
        false,
        false,
    )
    .await
    .unwrap();
    assert_eq!(report.stalled_uploads_failed, 1);
    assert_eq!(
        stack.store.active_multipart_count(),
        0,
        "abandoned direct-to-R2 multipart upload must be aborted"
    );
}

/// 25. The R2 multipart upload disappears mid-upload (lifecycle rule, external abort): later
///     part PUTs get `404 NoSuchUpload`. The client must restart cleanly with a NEW UploadId and
///     re-send every part (never resume onto the dead UploadId), and the handoff only reports
///     success once the artifact is committed and fetchable.
#[tokio::test]
async fn daemon_25_no_such_upload_mid_upload_restarts_with_new_upload_id_and_resends_all_parts() {
    use std::sync::atomic::Ordering;

    let tmp = TempDir::new().unwrap();
    let probe = Arc::new(MockR2Probe::default());
    probe.put_delay_ms.store(10, Ordering::Relaxed);
    // 5 parts; the multipart upload is aborted right after part 2 succeeds.
    probe.abort_after_parts.store(2, Ordering::SeqCst);
    let stack = start_direct_r2_stack(&tmp, probe.clone(), |_| {}, |_| {}).await;

    let payload = direct_r2_payload(5 * 64 * 1024 - 1000, 3);
    let expected_sha = hex::encode(Sha256::digest(&payload));
    let key = "soldr/2500/1/lost-session.tar";
    let src = NormalizedPath::new(tmp.path()).join("lost-session.tar");
    std::fs::write(&src, &payload).unwrap();

    let client = ArtifactClient::new(&stack.srv_url, Some("up-secret".into())).unwrap();
    let HandoffOutcome::Daemon(handoff) = client
        .handoff_with_priority(
            Some(&stack.daemon_url),
            key,
            &src,
            None,
            false,
            false,
            UploadPriority::High,
        )
        .await
        .unwrap()
    else {
        panic!("expected daemon handoff");
    };
    let rec = client
        .wait_for_daemon_commit(&stack.daemon_url, &handoff.job_id, Duration::from_secs(20))
        .await
        .expect("lost direct-to-R2 session must be restarted and committed");

    assert_eq!(rec.status, JobStatus::Completed);
    assert_eq!(rec.upload_mode, Some(UploadMode::DirectR2));
    assert_eq!(
        rec.attempts, 1,
        "the restart happens inside one upload attempt, not via daemon-level retries"
    );
    assert_eq!(
        stack.store.create_multipart_calls.load(Ordering::SeqCst),
        2,
        "exactly one restart with a fresh multipart UploadId"
    );
    // 2 parts ok + 1 NoSuchUpload on the dead session, then all 5 parts re-sent.
    assert_eq!(probe.put_calls.load(Ordering::SeqCst), 2 + 1 + 5);
    assert_eq!(stack.store.active_multipart_count(), 0);
    assert_eq!(stack.store.get_bytes(key).unwrap(), payload);

    let dl = ArtifactClient::new(&stack.srv_url, Some("dl-secret".into())).unwrap();
    let out = NormalizedPath::new(tmp.path()).join("lost-session.out");
    dl.fetch(
        key,
        &out,
        FetchOptions {
            wait_for_registration: Duration::from_secs(5),
            expected_sha256: Some(expected_sha),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), payload);
}

/// 26. When the upload can never be committed (every part PUT answers `NoSuchUpload`), the
///     handoff must NOT report success: `wait_for_daemon_commit` fails so the CI job takes its
///     GitHub `upload-artifact` fallback, and consumers never see the artifact as available.
#[tokio::test]
async fn daemon_26_handoff_reports_failure_when_upload_never_commits() {
    use std::sync::atomic::Ordering;

    let tmp = TempDir::new().unwrap();
    let probe = Arc::new(MockR2Probe::default());
    probe.always_no_such_upload.store(true, Ordering::SeqCst);
    let stack = start_direct_r2_stack(
        &tmp,
        probe.clone(),
        |_| {},
        |d| {
            d.max_retries = 2;
            d.initial_retry_backoff = Duration::from_millis(5);
        },
    )
    .await;

    let payload = direct_r2_payload(256 * 1024, 11);
    let key = "soldr/2600/1/never-commits.tar";
    let src = NormalizedPath::new(tmp.path()).join("never-commits.tar");
    std::fs::write(&src, &payload).unwrap();

    let client = ArtifactClient::new(&stack.srv_url, Some("up-secret".into())).unwrap();
    let HandoffOutcome::Daemon(handoff) = client
        .handoff_with_priority(
            Some(&stack.daemon_url),
            key,
            &src,
            None,
            false,
            false,
            UploadPriority::High,
        )
        .await
        .unwrap()
    else {
        panic!("expected daemon handoff");
    };
    let err = client
        .wait_for_daemon_commit(&stack.daemon_url, &handoff.job_id, Duration::from_secs(20))
        .await
        .expect_err("an upload that never commits must not report success");
    match &err {
        ClientError::HandoffNotCommitted { job_id, reason } => {
            assert_eq!(job_id, &handoff.job_id);
            assert!(reason.contains("NoSuchUpload"), "reason: {reason}");
        }
        other => panic!("unexpected error: {other:?}"),
    }
    let job = stack
        .dstate
        .jobs
        .read()
        .await
        .get(&handoff.job_id)
        .cloned()
        .unwrap();
    assert_eq!(job.status, JobStatus::Failed);
    assert!(stack.store.get_bytes(key).is_none());

    // Consumers must not find a committed artifact.
    let dl = ArtifactClient::new(&stack.srv_url, Some("dl-secret".into())).unwrap();
    let fetched = dl
        .fetch(
            key,
            &NormalizedPath::new(tmp.path()).join("never-commits.out"),
            FetchOptions {
                wait_for_registration: Duration::from_millis(500),
                ..Default::default()
            },
        )
        .await;
    assert!(
        fetched.is_err(),
        "uncommitted artifact must not be fetchable"
    );

    // An unknown job id is a failure too (the daemon lost the job), never a success.
    let unknown = client
        .wait_for_daemon_commit(&stack.daemon_url, "no-such-job", Duration::from_secs(5))
        .await;
    assert!(matches!(
        unknown,
        Err(ClientError::HandoffNotCommitted { .. })
    ));
}
