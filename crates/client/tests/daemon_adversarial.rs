use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::Path as AxumPath;
use axum::routing::get;
use axum::{http::StatusCode, Router};
use forge_artifact::{
    build_daemon_router, extract_tar_atomic, pack_paths_to_tar, ArtifactClient,
    ChunkedUploadOptions, DaemonConfig, DaemonState, FetchOptions, HandoffOutcome, JobStatus,
    DEFAULT_UPLOAD_CHUNK_SIZE,
};
use forge_artifacts_core::memory_store::InMemoryObjectStore;
use forge_artifacts_core::{ArtifactRegistry, AuthConfig, JanitorConfig, RegistryConfig};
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
                spool_dir: tmp.path().join("server-spool"),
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
    let mut dcfg = DaemonConfig::new(&srv_url, "up-secret", tmp.path().join("daemon-spool"));
    dcfg.upload_chunk_size = 64 * 1024;
    dcfg.test_chunk_delay = Some(Duration::from_millis(25));
    let dstate = DaemonState::new(dcfg).await.unwrap();
    let d_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = d_listener.local_addr().unwrap();
    let daemon_url = format!("http://{d_addr}");
    let dstate_for_check = dstate.clone();
    tokio::spawn(async move {
        let _ = axum::serve(d_listener, build_daemon_router(dstate)).await;
    });

    // Stage fake soldr cross-build bundle (~320 KiB -> 5+ chunks -> >125ms upload time).
    let dist_dir = tmp.path().join("dist");
    std::fs::create_dir_all(dist_dir.join("package")).unwrap();
    let bin_bytes = vec![0x7Fu8; 200 * 1024];
    let archive_bytes = vec![0x28u8; 160 * 1024];
    std::fs::write(dist_dir.join("package/soldr"), &bin_bytes).unwrap();
    std::fs::write(dist_dir.join("macos-arm64-tests.tar.zst"), &archive_bytes).unwrap();

    let bundle_tar = tmp.path().join("bundle.tar");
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
    let fetched_tar = tmp.path().join("fetched.tar");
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
    let extract_dir = tmp.path().join("extracted");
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
    let leftover = std::fs::read_dir(tmp.path().join("daemon-spool"))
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

    let spool_dir = tmp.path().join("daemon-spool");
    let mut dcfg1 = DaemonConfig::new(&srv_url, "up-secret", spool_dir.clone());
    dcfg1.initial_retry_backoff = Duration::from_millis(50);
    let dstate1 = DaemonState::new(dcfg1).await.unwrap();

    let src = tmp.path().join("payload.bin");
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
                spool_dir: tmp.path().join("server-spool"),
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
    let out = tmp.path().join("out.bin");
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
        tmp.path().join("spool"),
    );
    dcfg.max_local_spool_bytes = 1024;
    let dstate = DaemonState::new(dcfg).await.unwrap();

    let big = tmp.path().join("big.bin");
    std::fs::write(&big, vec![0u8; 2048]).unwrap();
    let err = dstate
        .accept_handoff(forge_artifact::HandoffRequest {
            key: "soldr/3003/1/big.bin".into(),
            src_path: big,
            ttl_secs: None,
            content_type: None,
            move_source: false,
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
                spool_dir: tmp.path().join("server-spool"),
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
    let mut dcfg = DaemonConfig::new(&srv_url, "up-secret", tmp.path().join("daemon-spool"));
    dcfg.allow_path_handoff = false;
    dcfg.upload_chunk_size = 64 * 1024;
    dcfg.test_chunk_delay = Some(Duration::from_millis(20));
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
    let out_path = tmp.path().join("fetched.tar");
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
        std::fs::read_dir(tmp.path().join("daemon-spool"))
            .unwrap()
            .count(),
        0
    );
}

/// 5. Streaming handoff exceeding `max_local_spool_bytes` returns 507 and unlinks partial blob.
#[tokio::test]
async fn daemon_05_streaming_handoff_507_overflow_unlinks_partial_blob() {
    let tmp = TempDir::new().unwrap();
    let spool_dir = tmp.path().join("daemon-spool");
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
    let spool_dir = tmp.path().join("daemon-spool");
    let mut dcfg = DaemonConfig::new("http://127.0.0.1:1", "tok", spool_dir.clone());
    dcfg.allow_path_handoff = false;
    let dstate = DaemonState::new(dcfg).await.unwrap();
    let dstate_check = dstate.clone();

    let d_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = d_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(d_listener, build_daemon_router(dstate)).await;
    });

    let secret_file = tmp.path().join("host-token");
    std::fs::write(&secret_file, "super-secret-host-token").unwrap();

    let resp = reqwest::Client::new()
        .post(format!("http://{d_addr}/handoff"))
        .json(&forge_artifact::HandoffRequest {
            key: "soldr/6006/1/exfil.txt".into(),
            src_path: secret_file,
            ttl_secs: None,
            content_type: None,
            move_source: false,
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
                spool_dir: tmp.path().join("server-spool"),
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

    // Keep default 4 MiB chunk size (`DEFAULT_UPLOAD_CHUNK_SIZE`) with 60ms delay per chunk.
    let mut dcfg = DaemonConfig::new(&srv_url, "up-secret", tmp.path().join("daemon-spool"));
    assert_eq!(dcfg.upload_chunk_size, DEFAULT_UPLOAD_CHUNK_SIZE);
    assert_eq!(dcfg.upload_chunk_size, 4 * 1024 * 1024);
    dcfg.test_chunk_delay = Some(Duration::from_millis(60));
    dcfg.allow_path_handoff = false;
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

    let src_file = tmp.path().join("large-artifact.tar");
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
    let out_live = tmp.path().join("fetched-live.tar");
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
        std::fs::read_dir(tmp.path().join("daemon-spool"))
            .unwrap()
            .count(),
        0
    );
    let m = registry_check.metrics_snapshot();
    assert_eq!(m.uploads_started, 1);
    assert!(m.reader_stall_waits > 0);

    // Subsequent fetch hits presigned R2 redirect directly!
    let out_r2 = tmp.path().join("fetched-r2.tar");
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
                spool_dir: tmp.path().join("server-spool"),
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
    let data_file = tmp.path().join("direct-multi.bin");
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
    let empty_file = tmp.path().join("empty.bin");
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
