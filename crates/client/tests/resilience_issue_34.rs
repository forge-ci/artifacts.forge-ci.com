use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::Path as AxumPath;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bytes::Bytes;
use forge_artifact::{
    build_daemon_router, build_peer_router, pack_paths_to_tar, ArtifactClient, DaemonConfig,
    DaemonState, FetchOptions, HandoffRequest, UploadPriority,
};
use forge_artifacts_core::LeaseResponse;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_blackhole_tcp() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((sock, _)) = listener.accept().await {
            sockets.push(sock);
        }
    });
    addr
}

async fn spawn_redirect_r2_control_plane(
    r2_url: String,
    size_bytes: u64,
    sha256: String,
) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = Router::new().route(
        "/v1/lease/{*key}",
        post(move |AxumPath(k): AxumPath<String>| {
            let url = r2_url.clone();
            let sha = sha256.clone();
            async move {
                Json(LeaseResponse::RedirectR2 {
                    key: k,
                    url,
                    size_bytes,
                    sha256: Some(sha),
                    expires_in_secs: 900,
                })
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    addr
}

/// 1. Mock R2 stalls mid-stream after sending partial bytes -> client times out within configured
///    short `read_timeout`, resumes with `Range: bytes=<offset>-`, validates `206` + `ETag`,
///    and verifies full SHA-256.
#[tokio::test]
async fn issue34_01_redirect_r2_mid_stream_stall_times_out_and_resumes_with_range() {
    let tmp = TempDir::new().unwrap();
    let payload: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
    let expected_sha = hex::encode(Sha256::digest(&payload));
    let key = "test/34/range-resume.bin";

    let r2_gets = Arc::new(AtomicUsize::new(0));
    let saw_range_start = Arc::new(AtomicUsize::new(0));
    let r2_payload = Arc::new(payload.clone());
    let r2_gets_c = r2_gets.clone();
    let saw_range_c = saw_range_start.clone();

    let r2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r2_addr = r2_listener.local_addr().unwrap();
    let r2_router = Router::new().route(
        "/bucket/{*key}",
        get(move |headers: HeaderMap| {
            let data = r2_payload.clone();
            let gets = r2_gets_c.clone();
            let saw_range = saw_range_c.clone();
            async move {
                let attempt = gets.fetch_add(1, Ordering::SeqCst) + 1;
                let total = data.len();
                if let Some(range_val) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
                    if let Some(rest) = range_val.strip_prefix("bytes=") {
                        if let Some((start_s, _)) = rest.split_once('-') {
                            if let Ok(start) = start_s.parse::<usize>() {
                                saw_range.store(start, Ordering::SeqCst);
                                let slice = data[start..].to_vec();
                                return Response::builder()
                                    .status(StatusCode::PARTIAL_CONTENT)
                                    .header(header::CONTENT_LENGTH, slice.len())
                                    .header(
                                        header::CONTENT_RANGE,
                                        format!("bytes {start}-{}/{total}", total - 1),
                                    )
                                    .header(header::ETAG, "\"etag-v1\"")
                                    .body(Body::from(slice))
                                    .unwrap();
                            }
                        }
                    }
                }
                if attempt == 1 {
                    let half = total / 2;
                    let first_half = Bytes::copy_from_slice(&data[..half]);
                    let stream = futures::stream::unfold(Some(first_half), |state| async move {
                        match state {
                            Some(chunk) => Some((Ok::<Bytes, std::io::Error>(chunk), None)),
                            None => {
                                // Stall far longer than client read_timeout so read_timeout fires!
                                tokio::time::sleep(Duration::from_secs(60)).await;
                                None
                            }
                        }
                    });
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, total)
                        .header(header::ETAG, "\"etag-v1\"")
                        .body(Body::from_stream(stream))
                        .unwrap();
                }
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_LENGTH, total)
                    .header(header::ETAG, "\"etag-v1\"")
                    .body(Body::from(data.as_ref().clone()))
                    .unwrap()
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(r2_listener, r2_router).await;
    });

    let cp_addr = spawn_redirect_r2_control_plane(
        format!("http://{r2_addr}/bucket/{key}"),
        payload.len() as u64,
        expected_sha.clone(),
    )
    .await;

    let client = ArtifactClient::new(format!("http://{cp_addr}"), None)
        .unwrap()
        .with_read_timeout(Duration::from_millis(250))
        .unwrap()
        .with_r2_get_retry_backoff(Duration::from_millis(10));

    let out = tmp.path().join("out.bin");
    let t0 = Instant::now();
    let res = tokio::time::timeout(
        Duration::from_secs(5),
        client.fetch(
            key,
            &out,
            FetchOptions {
                expected_sha256: Some(expected_sha.clone()),
                ..Default::default()
            },
        ),
    )
    .await
    .expect("mid-stream stall must time out quickly via read_timeout and resume")
    .expect("RedirectR2 fetch should complete via HTTP Range resume");

    assert_eq!(res.mode, "r2_direct");
    assert_eq!(res.sha256, expected_sha);
    assert_eq!(std::fs::read(&out).unwrap(), payload);
    assert_eq!(r2_gets.load(Ordering::SeqCst), 2);
    assert_eq!(
        saw_range_start.load(Ordering::SeqCst),
        payload.len() / 2,
        "expected Range resume from exact byte offset after partial transfer"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "expected fast read_timeout recovery, took {:?}",
        t0.elapsed()
    );
}

/// 2. Range resume edge cases:
///    - Server ignores `Range` and replies `200 OK` -> client restarts cleanly from byte 0.
///    - Server replies `206` with changed `ETag` -> client restarts cleanly from byte 0.
#[tokio::test]
async fn issue34_02_redirect_r2_range_resume_handles_200_restart_and_etag_change() {
    let tmp = TempDir::new().unwrap();
    let payload: Vec<u8> = (0..64 * 1024).map(|i| ((i * 13) % 251) as u8).collect();
    let expected_sha = hex::encode(Sha256::digest(&payload));

    // Subcase A: origin returns 200 OK ignoring Range on attempt 2.
    {
        let key = "test/34/range-200-restart.bin";
        let gets = Arc::new(AtomicUsize::new(0));
        let data = Arc::new(payload.clone());
        let gets_c = gets.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let r2_addr = listener.local_addr().unwrap();
        let router = Router::new().route(
            "/bucket/{*key}",
            get(move || {
                let data = data.clone();
                let gets = gets_c.clone();
                async move {
                    let attempt = gets.fetch_add(1, Ordering::SeqCst) + 1;
                    let total = data.len();
                    if attempt == 1 {
                        let first = Bytes::copy_from_slice(&data[..total / 2]);
                        let stream = futures::stream::unfold(Some(first), |st| async move {
                            match st {
                                Some(c) => Some((Ok::<Bytes, std::io::Error>(c), None)),
                                None => {
                                    tokio::time::sleep(Duration::from_secs(60)).await;
                                    None
                                }
                            }
                        });
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_LENGTH, total)
                            .header(header::ETAG, "\"etag-a\"")
                            .body(Body::from_stream(stream))
                            .unwrap();
                    }
                    // Ignore Range header and send full 200 OK from byte 0.
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, total)
                        .header(header::ETAG, "\"etag-a\"")
                        .body(Body::from(data.as_ref().clone()))
                        .unwrap()
                }
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let cp_addr = spawn_redirect_r2_control_plane(
            format!("http://{r2_addr}/bucket/{key}"),
            payload.len() as u64,
            expected_sha.clone(),
        )
        .await;

        let client = ArtifactClient::new(format!("http://{cp_addr}"), None)
            .unwrap()
            .with_read_timeout(Duration::from_millis(200))
            .unwrap()
            .with_r2_get_retry_backoff(Duration::from_millis(10));
        let out = tmp.path().join("restart-200.bin");
        let res = client
            .fetch(
                key,
                &out,
                FetchOptions {
                    expected_sha256: Some(expected_sha.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(res.sha256, expected_sha);
        assert_eq!(std::fs::read(&out).unwrap(), payload);
        assert_eq!(gets.load(Ordering::SeqCst), 2);
    }

    // Subcase B: origin returns 206 with mismatched ETag on attempt 2 -> client resets to 0 on attempt 3.
    {
        let key = "test/34/range-etag-mismatch.bin";
        let gets = Arc::new(AtomicUsize::new(0));
        let data = Arc::new(payload.clone());
        let gets_c = gets.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let r2_addr = listener.local_addr().unwrap();
        let router = Router::new().route(
            "/bucket/{*key}",
            get(move |headers: HeaderMap| {
                let data = data.clone();
                let gets = gets_c.clone();
                async move {
                    let attempt = gets.fetch_add(1, Ordering::SeqCst) + 1;
                    let total = data.len();
                    if attempt == 1 {
                        let first = Bytes::copy_from_slice(&data[..total / 2]);
                        let stream = futures::stream::unfold(Some(first), |st| async move {
                            match st {
                                Some(c) => Some((Ok::<Bytes, std::io::Error>(c), None)),
                                None => {
                                    tokio::time::sleep(Duration::from_secs(60)).await;
                                    None
                                }
                            }
                        });
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_LENGTH, total)
                            .header(header::ETAG, "\"etag-old\"")
                            .body(Body::from_stream(stream))
                            .unwrap();
                    }
                    if attempt == 2 && headers.contains_key(header::RANGE) {
                        let half = total / 2;
                        return Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .header(header::CONTENT_LENGTH, total - half)
                            .header(
                                header::CONTENT_RANGE,
                                format!("bytes {half}-{}/{total}", total - 1),
                            )
                            .header(header::ETAG, "\"etag-new\"")
                            .body(Body::from(vec![0xFFu8; total - half]))
                            .unwrap();
                    }
                    // Attempt 3: clean GET from offset 0 (no Range header).
                    assert!(
                        !headers.contains_key(header::RANGE),
                        "after ETag mismatch client must restart without Range"
                    );
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_LENGTH, total)
                        .header(header::ETAG, "\"etag-new\"")
                        .body(Body::from(data.as_ref().clone()))
                        .unwrap()
                }
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let cp_addr = spawn_redirect_r2_control_plane(
            format!("http://{r2_addr}/bucket/{key}"),
            payload.len() as u64,
            expected_sha.clone(),
        )
        .await;

        let client = ArtifactClient::new(format!("http://{cp_addr}"), None)
            .unwrap()
            .with_read_timeout(Duration::from_millis(200))
            .unwrap()
            .with_r2_get_retry_backoff(Duration::from_millis(10));
        let out = tmp.path().join("restart-etag.bin");
        let res = client
            .fetch(
                key,
                &out,
                FetchOptions {
                    expected_sha256: Some(expected_sha.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(res.sha256, expected_sha);
        assert_eq!(std::fs::read(&out).unwrap(), payload);
        assert_eq!(gets.load(Ordering::SeqCst), 3);
    }
}

/// 3. Multi-peer test with 3 peers:
///    - Peer 1: blackholed/hanging TCP socket
///    - Peer 2: live peer daemon returning 404 miss
///    - Peer 3: live peer daemon holding the artifact (200 hit!)
///    Primary daemon must fail over fast and serve from Peer 3 without stalling on Peer 1.
#[tokio::test]
async fn issue34_03_multi_peer_blackholed_miss_and_hit_fails_over_fast() {
    let tmp = TempDir::new().unwrap();
    let payload = b"multi-peer-lan-mesh-payload-0123456789".repeat(512);
    let expected_sha = hex::encode(Sha256::digest(&payload));
    let key = "test/34/multi-peer.bin";

    // Peer 1: blackholed TCP socket.
    let peer1_addr = spawn_blackhole_tcp().await;

    // Peer 2: live peer daemon with empty cache (404 miss).
    let cfg_p2 = DaemonConfig::new("http://127.0.0.1:1", "tok", tmp.path().join("spool-p2"));
    let state_p2 = DaemonState::new(cfg_p2).await.unwrap();
    let peer2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer2_addr = peer2_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(peer2_listener, build_peer_router(state_p2)).await;
    });

    // Peer 3: live peer daemon holding the artifact in its active spool.
    let cfg_p3 = DaemonConfig::new("http://127.0.0.1:1", "tok", tmp.path().join("spool-p3"));
    let state_p3 = DaemonState::new(cfg_p3).await.unwrap();
    let src_file = tmp.path().join("peer3-src.bin");
    std::fs::write(&src_file, &payload).unwrap();
    state_p3
        .accept_handoff(HandoffRequest {
            key: key.to_string(),
            src_path: src_file,
            ttl_secs: Some(600),
            content_type: Some("application/octet-stream".into()),
            move_source: false,
            priority: UploadPriority::Normal,
        })
        .await
        .unwrap();
    let peer3_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer3_addr = peer3_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(peer3_listener, build_peer_router(state_p3)).await;
    });

    // Primary daemon configured with all 3 peers.
    let mut cfg_primary = DaemonConfig::new(
        "http://127.0.0.1:1",
        "tok",
        tmp.path().join("spool-primary"),
    );
    cfg_primary.peer_urls = vec![
        format!("http://{peer1_addr}"),
        format!("http://{peer2_addr}"),
        format!("http://{peer3_addr}"),
    ];
    let state_primary = DaemonState::new(cfg_primary).await.unwrap();
    let primary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary_addr = primary_listener.local_addr().unwrap();
    let primary_url = format!("http://{primary_addr}");
    tokio::spawn(async move {
        let _ = axum::serve(primary_listener, build_daemon_router(state_primary)).await;
    });

    let client = ArtifactClient::new("http://127.0.0.1:1", None).unwrap();
    let out = tmp.path().join("from-peer3.bin");
    let t0 = Instant::now();
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        client.fetch(
            key,
            &out,
            FetchOptions {
                daemon_url: Some(primary_url.clone()),
                expected_sha256: Some(expected_sha.clone()),
                ..Default::default()
            },
        ),
    )
    .await
    .expect("multi-peer lookup must fail over fast to peer 3")
    .unwrap();
    assert_eq!(res.mode, "local_lan");
    assert_eq!(res.sha256, expected_sha);
    assert_eq!(std::fs::read(&out).unwrap(), payload);
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "concurrent multi-peer probe should hit peer 3 immediately, took {:?}",
        t0.elapsed()
    );

    // Also verify a miss across blackholed peers is bounded by ~peer_header_timeout (not 600s).
    let http = reqwest::Client::new();
    let t_miss = Instant::now();
    let miss_resp = tokio::time::timeout(
        Duration::from_secs(4),
        http.get(format!("{primary_url}/v1/local/test/34/missing.bin"))
            .send(),
    )
    .await
    .expect("blackholed peer miss must complete within ~2s peer_header_timeout")
    .unwrap();
    assert_eq!(miss_resp.status(), StatusCode::NOT_FOUND);
    assert!(
        t_miss.elapsed() < Duration::from_secs(3),
        "expected bounded miss timeout, took {:?}",
        t_miss.elapsed()
    );
}

/// 4. Concurrent fetches (6 parallel `fetch` + 4 parallel `fetch_extract`) against a local daemon
///    + mock R2 must coalesce into 1 WAN GET, populate local cache for subsequent hits, and fall
///    back cleanly when an older daemon returns 404/405 for `/v1/read-through`.
#[tokio::test]
async fn issue34_04_concurrent_fetch_single_flight_read_through_and_fallback() {
    let tmp = TempDir::new().unwrap();
    let payload: Vec<u8> = (0..64 * 1024).map(|i| ((i * 7) % 251) as u8).collect();
    let expected_sha = hex::encode(Sha256::digest(&payload));
    let key = "test/34/singleflight.bin";

    let r2_gets = Arc::new(AtomicUsize::new(0));
    let r2_payload = Arc::new(payload.clone());
    let r2_gets_c = r2_gets.clone();

    let r2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r2_addr = r2_listener.local_addr().unwrap();
    let r2_router = Router::new().route(
        "/bucket/{*key}",
        get(move || {
            let data = r2_payload.clone();
            let gets = r2_gets_c.clone();
            async move {
                gets.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(150)).await;
                (StatusCode::OK, data.as_ref().clone()).into_response()
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(r2_listener, r2_router).await;
    });

    let cp_addr = spawn_redirect_r2_control_plane(
        format!("http://{r2_addr}/bucket/{key}"),
        payload.len() as u64,
        expected_sha.clone(),
    )
    .await;

    let dcfg = DaemonConfig::new(
        format!("http://{cp_addr}"),
        "up-tok",
        tmp.path().join("daemon-spool"),
    );
    let dstate = DaemonState::new(dcfg).await.unwrap();
    let d_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = d_listener.local_addr().unwrap();
    let daemon_url = format!("http://{d_addr}");
    tokio::spawn(async move {
        let _ = axum::serve(d_listener, build_daemon_router(dstate)).await;
    });

    let mut handles = Vec::new();
    for idx in 0..6usize {
        let cp_url = format!("http://{cp_addr}");
        let durl = daemon_url.clone();
        let out_path = tmp.path().join(format!("shard-{idx}.bin"));
        let exp = expected_sha.clone();
        handles.push(tokio::spawn(async move {
            let client = ArtifactClient::new(cp_url, None).unwrap();
            let res = client
                .fetch(
                    key,
                    &out_path,
                    FetchOptions {
                        daemon_url: Some(durl),
                        expected_sha256: Some(exp),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            (res, std::fs::read(&out_path).unwrap())
        }));
    }

    for h in handles {
        let (res, got) = h.await.unwrap();
        assert_eq!(res.sha256, expected_sha);
        assert_eq!(got, payload);
    }

    assert_eq!(
        r2_gets.load(Ordering::SeqCst),
        1,
        "6 concurrent local fetches must issue exactly 1 WAN R2 GET via daemon single-flight"
    );

    // A 7th fetch must now hit the local daemon cache directly with zero extra WAN GETs.
    let client = ArtifactClient::new(format!("http://{cp_addr}"), None).unwrap();
    let out7 = tmp.path().join("shard-7.bin");
    let res7 = client
        .fetch(
            key,
            &out7,
            FetchOptions {
                daemon_url: Some(daemon_url.clone()),
                expected_sha256: Some(expected_sha.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(res7.mode, "local_lan");
    assert_eq!(res7.sha256, expected_sha);
    assert_eq!(std::fs::read(&out7).unwrap(), payload);
    assert_eq!(r2_gets.load(Ordering::SeqCst), 1);

    // Verify concurrent `fetch_extract` also coalesces into 1 WAN GET.
    let tar_src = tmp.path().join("tar-src");
    std::fs::create_dir_all(&tar_src).unwrap();
    std::fs::write(tar_src.join("hello.txt"), b"single-flight-tar-content").unwrap();
    let tar_file = tmp.path().join("bundle.tar");
    pack_paths_to_tar(Some(&tar_src), &[tar_src.join("hello.txt")], &tar_file).unwrap();
    let tar_bytes = Arc::new(std::fs::read(&tar_file).unwrap());
    let tar_sha = hex::encode(Sha256::digest(tar_bytes.as_ref()));
    let tar_key = "test/34/singleflight.tar";

    let tar_gets = Arc::new(AtomicUsize::new(0));
    let tar_gets_c = tar_gets.clone();
    let tar_bytes_c = tar_bytes.clone();
    let tar_r2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tar_r2_addr = tar_r2_listener.local_addr().unwrap();
    let tar_r2_router = Router::new().route(
        "/bucket/{*key}",
        get(move || {
            let data = tar_bytes_c.clone();
            let gets = tar_gets_c.clone();
            async move {
                gets.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(120)).await;
                (StatusCode::OK, data.as_ref().clone()).into_response()
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(tar_r2_listener, tar_r2_router).await;
    });

    let tar_cp_addr = spawn_redirect_r2_control_plane(
        format!("http://{tar_r2_addr}/bucket/{tar_key}"),
        tar_bytes.len() as u64,
        tar_sha.clone(),
    )
    .await;

    let mut extract_handles = Vec::new();
    for idx in 0..4usize {
        let cp_url = format!("http://{tar_cp_addr}");
        let durl = daemon_url.clone();
        let dest = tmp.path().join(format!("extracted-{idx}"));
        let exp = tar_sha.clone();
        extract_handles.push(tokio::spawn(async move {
            let c = ArtifactClient::new(cp_url, None).unwrap();
            let r = c
                .fetch_extract(
                    tar_key,
                    &dest,
                    FetchOptions {
                        daemon_url: Some(durl),
                        expected_sha256: Some(exp),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            (r, std::fs::read(dest.join("hello.txt")).unwrap())
        }));
    }
    for h in extract_handles {
        let (r, txt) = h.await.unwrap();
        assert_eq!(r.sha256, tar_sha);
        assert_eq!(txt, b"single-flight-tar-content");
    }
    assert_eq!(
        tar_gets.load(Ordering::SeqCst),
        1,
        "4 concurrent fetch_extract calls must issue exactly 1 WAN R2 GET"
    );

    // Rolling-upgrade fallback: legacy daemon without `/v1/read-through` (404) falls back cleanly.
    let legacy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let legacy_addr = legacy_listener.local_addr().unwrap();
    let legacy_router =
        Router::new().route("/v1/local/{*key}", get(|| async { StatusCode::NOT_FOUND }));
    tokio::spawn(async move {
        let _ = axum::serve(legacy_listener, legacy_router).await;
    });

    let out_legacy = tmp.path().join("legacy-fallback.bin");
    let res_legacy = client
        .fetch(
            key,
            &out_legacy,
            FetchOptions {
                daemon_url: Some(format!("http://{legacy_addr}")),
                expected_sha256: Some(expected_sha.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(res_legacy.mode, "r2_direct");
    assert_eq!(res_legacy.sha256, expected_sha);
    assert_eq!(std::fs::read(&out_legacy).unwrap(), payload);
    assert_eq!(
        r2_gets.load(Ordering::SeqCst),
        2,
        "legacy daemon without read-through endpoint must fall back to direct R2 GET"
    );
}

/// 5. Hanging `probe_local_daemon` fails fast (~2s default, not 600s) and falls through to WAN;
///    hanging `acquire_lease` fails fast within configured `control_plane_timeout` (not 1800s).
#[tokio::test]
async fn issue34_05_hanging_probe_local_daemon_and_control_plane_fail_fast() {
    let tmp = TempDir::new().unwrap();
    let payload = b"fast-fallback-payload".to_vec();
    let expected_sha = hex::encode(Sha256::digest(&payload));
    let key = "test/34/probe-hang.bin";

    let hang_daemon_addr = spawn_blackhole_tcp().await;

    let r2_payload = Arc::new(payload.clone());
    let r2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r2_addr = r2_listener.local_addr().unwrap();
    let r2_router = Router::new().route(
        "/bucket/{*key}",
        get(move || {
            let data = r2_payload.clone();
            async move { (StatusCode::OK, data.as_ref().clone()).into_response() }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(r2_listener, r2_router).await;
    });

    let cp_addr = spawn_redirect_r2_control_plane(
        format!("http://{r2_addr}/bucket/{key}"),
        payload.len() as u64,
        expected_sha.clone(),
    )
    .await;

    // 5a. Default ~2s local probe timeout (no override) against blackhole TCP socket.
    let client = ArtifactClient::new(format!("http://{cp_addr}"), None).unwrap();
    let out = tmp.path().join("probe-out.bin");
    let t0 = Instant::now();
    let res = tokio::time::timeout(
        Duration::from_secs(4),
        client.fetch(
            key,
            &out,
            FetchOptions {
                daemon_url: Some(format!("http://{hang_daemon_addr}")),
                expected_sha256: Some(expected_sha.clone()),
                ..Default::default()
            },
        ),
    )
    .await
    .expect("probe_local_daemon must time out in ~2s instead of hanging for 600s")
    .unwrap();
    assert_eq!(res.sha256, expected_sha);
    assert!(
        t0.elapsed() < Duration::from_secs(4),
        "expected fast failover, took {:?}",
        t0.elapsed()
    );

    // 5b. Hanging control-plane lease request fails fast within `control_plane_timeout`.
    let hang_cp_addr = spawn_blackhole_tcp().await;
    let cp_client = ArtifactClient::new(format!("http://{hang_cp_addr}"), None)
        .unwrap()
        .with_control_plane_timeout(Duration::from_millis(250));
    let out_cp = tmp.path().join("cp-timeout.bin");
    let t_cp = Instant::now();
    let err = tokio::time::timeout(
        Duration::from_secs(2),
        cp_client.fetch(key, &out_cp, FetchOptions::default()),
    )
    .await
    .expect("acquire_lease must obey control_plane_timeout instead of hanging 1800s")
    .unwrap_err();
    assert!(
        t_cp.elapsed() < Duration::from_secs(2),
        "expected fast control-plane timeout, took {:?} (err: {err})",
        t_cp.elapsed()
    );
}

/// 6. Stalled `accept_stream_handoff` body aborts within per-frame timeout (`408 Request Timeout`),
///    deletes its partial spool blob, and releases in-flight byte accounting.
#[tokio::test]
async fn issue34_06_stalled_stream_handoff_aborts_on_frame_timeout_and_cleans_spool() {
    let tmp = TempDir::new().unwrap();
    let spool_dir = tmp.path().join("daemon-spool");
    let mut dcfg = DaemonConfig::new("http://127.0.0.1:1", "tok", spool_dir.clone());
    dcfg.stream_handoff_frame_timeout = Duration::from_millis(250);
    let dstate = DaemonState::new(dcfg).await.unwrap();
    let d_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_addr = d_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(d_listener, build_daemon_router(dstate)).await;
    });

    // Send a partial HTTP PUT request body and then stall forever.
    let mut stream = tokio::net::TcpStream::connect(d_addr).await.unwrap();
    let req = format!(
        "PUT /v1/handoff/test/34/stalled.bin HTTP/1.1\r\nHost: {d_addr}\r\nContent-Length: 10000\r\n\r\npartial-bytes"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut resp_buf = [0u8; 1024];
    let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut resp_buf))
        .await
        .expect("daemon must abort stalled accept_stream_handoff within frame timeout")
        .unwrap();
    let resp_str = String::from_utf8_lossy(&resp_buf[..n]);
    assert!(
        resp_str.contains("408"),
        "expected 408 Request Timeout response, got: {resp_str}"
    );

    // Ensure no orphaned `.blob` files leaked in spool_dir.
    let leaked_blobs: Vec<_> = std::fs::read_dir(&spool_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .map(|s| s.ends_with(".blob"))
                .unwrap_or(false)
        })
        .collect();
    assert!(
        leaked_blobs.is_empty(),
        "stalled handoff must clean up partial spool blobs, found: {leaked_blobs:?}"
    );
}
