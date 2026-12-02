use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use chrono::Utc;
use forge_artifacts_core::memory_store::InMemoryObjectStore;
use forge_artifacts_core::{
    ArtifactPhase, ArtifactRegistry, AuthConfig, JanitorConfig, LeaseResponse, MultipartUploadInfo,
    RegisterRequest, RegisterResponse, RegistryConfig, SweepRequest,
};
use forge_artifacts_server::{serve_on_listener, AppState};
use futures::StreamExt;
use reqwest::{Client, StatusCode};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

struct TestHarness {
    _tmp: TempDir,
    addr: SocketAddr,
    base_url: String,
    state: AppState,
    store: Arc<InMemoryObjectStore>,
    http: Client,
}

impl TestHarness {
    async fn start(cfg_override: impl FnOnce(&mut RegistryConfig, &mut JanitorConfig)) -> Self {
        Self::start_with_auth(AuthConfig::open_for_tests(), cfg_override).await
    }

    async fn start_with_auth(
        auth: AuthConfig,
        cfg_override: impl FnOnce(&mut RegistryConfig, &mut JanitorConfig),
    ) -> Self {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
        let tmp = TempDir::new().unwrap();
        let mut rcfg = RegistryConfig {
            spool_dir: tmp.path().join("spool"),
            ..Default::default()
        };
        let mut jcfg = JanitorConfig::default();
        cfg_override(&mut rcfg, &mut jcfg);

        let store = Arc::new(InMemoryObjectStore::new(
            "https://r2.test.local/forge-ci-artifacts",
        ));
        let registry = Arc::new(ArtifactRegistry::new(rcfg, store.clone()).await.unwrap());
        let state = AppState {
            registry,
            auth: Arc::new(auth),
            janitor: jcfg,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serve_state = state.clone();
        tokio::spawn(async move {
            let _ = serve_on_listener(listener, serve_state).await;
        });

        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap();

        Self {
            _tmp: tmp,
            addr,
            base_url: format!("http://{addr}"),
            state,
            store,
            http,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    fn spool_file_count(&self) -> usize {
        std::fs::read_dir(&self.state.registry.config.spool_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("spool"))
            .count()
    }
}

fn deterministic_payload(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    for _ in 0..len {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        out.push((x >> 56) as u8);
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// 1. Slow trickle HTTP/1.1 chunked upload (unknown Content-Length) stalls a fast downloader
///    cleanly between chunks, then serves subsequent downloaders via 302 R2 redirect.
#[tokio::test]
async fn adv_01_slow_trickle_chunked_upload_stalls_fast_downloader() {
    let h = TestHarness::start(|_, _| {}).await;
    let payload = deterministic_payload(256 * 1024);
    let expected_sha = sha256_hex(&payload);
    let key = "soldr/1001/1/macos-arm64.tar";

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let body = reqwest::Body::wrap_stream(tokio_stream_from_mpsc(rx));

    let upload_url = h.url(&format!("/v1/upload/{key}"));
    let upload_client = h.http.clone();
    let expected_sha_up = expected_sha.clone();
    let upload_task = tokio::spawn(async move {
        upload_client
            .put(&upload_url)
            .header("x-artifact-sha256", expected_sha_up)
            .body(body)
            .send()
            .await
            .unwrap()
    });

    // Drip first chunk so upload is actively Uploading, then join downloader immediately.
    let chunks: Vec<Bytes> = payload
        .chunks(16 * 1024)
        .map(Bytes::copy_from_slice)
        .collect();
    tx.send(Ok(chunks[0].clone())).await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    let dl_client = h.http.clone();
    let dl_url = h.url(&format!("/v1/artifacts/{key}"));
    let dl_task = tokio::spawn(async move {
        let resp = dl_client.get(&dl_url).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("x-artifact-mode").unwrap(),
            "stream-spool"
        );
        // No Content-Length because upload was unknown-length chunked!
        assert!(resp.headers().get("content-length").is_none());
        resp.bytes().await.unwrap()
    });

    // Slowly trickle remaining chunks so downloader MUST stall repeatedly.
    for chunk in &chunks[1..] {
        tokio::time::sleep(Duration::from_millis(20)).await;
        tx.send(Ok(chunk.clone())).await.unwrap();
    }
    drop(tx);

    let up_resp = upload_task.await.unwrap();
    assert_eq!(up_resp.status(), StatusCode::OK);

    let got = dl_task.await.unwrap();
    assert_eq!(got.len(), payload.len());
    assert_eq!(sha256_hex(&got), expected_sha);

    // Verify downloader actually stalled waiting on slow uploader (not busy-spinning).
    let m = h.state.registry.metrics_snapshot();
    assert!(m.reader_stall_waits > 0, "expected reader_stall_waits > 0");
    assert_eq!(m.active_stream_leases, 0);

    // Wait briefly for async spool unlink after last lease dropped.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        h.spool_file_count(),
        0,
        "spool file must be unlinked after commit & lease drain"
    );

    // Next downloader MUST get 302 Found straight to presigned R2 URL!
    let r2_resp = h
        .http
        .get(h.url(&format!("/v1/artifacts/{key}")))
        .send()
        .await
        .unwrap();
    assert_eq!(r2_resp.status(), StatusCode::FOUND);
    assert_eq!(
        r2_resp.headers().get("x-artifact-mode").unwrap(),
        "r2-redirect"
    );
    let loc = r2_resp.headers().get("location").unwrap().to_str().unwrap();
    assert!(loc.contains("r2.test.local/forge-ci-artifacts/soldr/1001/1/macos-arm64.tar"));
}

/// 2. Downloader joins BEFORE byte 0 is ever written (`Pending -> Uploading` race).
#[tokio::test]
async fn adv_02_downloader_joins_before_first_byte_pending_to_uploading() {
    let h = TestHarness::start(|_, _| {}).await;
    let payload = deterministic_payload(96 * 1024);
    let expected_sha = sha256_hex(&payload);
    let key = "soldr/1002/1/win-x64.tar";

    // Register artifact first (Pending, 0 bytes written, spool file doesn't exist yet).
    let reg_resp: RegisterResponse = h
        .http
        .post(h.url("/v1/artifacts/register"))
        .json(&RegisterRequest {
            key: key.into(),
            expected_size: Some(payload.len() as u64),
            expected_sha256: Some(expected_sha.clone()),
            ttl_secs: Some(600),
            content_type: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reg_resp.state, ArtifactPhase::Pending);

    // Downloader acquires lease while still Pending!
    let lease: LeaseResponse = h
        .http
        .post(h.url(&format!("/v1/lease/{key}")))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let stream_url = match lease {
        LeaseResponse::StreamLease {
            stream_url, state, ..
        } => {
            assert_eq!(state, ArtifactPhase::Pending);
            h.url(&stream_url)
        }
        other => panic!("expected StreamLease, got {other:?}"),
    };

    // Downloader connects to /v1/stream while 0 bytes exist and stalls.
    let dl_client = h.http.clone();
    let dl_task = tokio::spawn(async move {
        let resp = dl_client.get(&stream_url).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.bytes().await.unwrap()
    });

    // Wait 120ms before uploader even starts PUT!
    tokio::time::sleep(Duration::from_millis(120)).await;

    let up_resp = h
        .http
        .put(h.url(&format!("/v1/upload/{key}")))
        .header("x-upload-id", &reg_resp.upload_id)
        .header("x-artifact-sha256", &expected_sha)
        .body(payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::OK);

    let got = dl_task.await.unwrap();
    assert_eq!(got.as_ref(), payload.as_slice());
}

/// 3. Thundering herd: 10 concurrent downloaders attach at staggered offsets while slow uploader streams.
#[tokio::test]
async fn adv_03_thundering_herd_10_staggered_concurrent_downloaders() {
    let h = TestHarness::start(|_, _| {}).await;
    let payload = deterministic_payload(384 * 1024);
    let expected_sha = sha256_hex(&payload);
    let key = "soldr/1003/1/linux-arm64.tar";

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let up_url = h.url(&format!("/v1/upload/{key}"));
    let up_client = h.http.clone();
    let sha_clone = expected_sha.clone();
    let up_task = tokio::spawn(async move {
        up_client
            .put(&up_url)
            .header("x-artifact-sha256", sha_clone)
            .body(reqwest::Body::wrap_stream(tokio_stream_from_mpsc(rx)))
            .send()
            .await
            .unwrap()
    });

    let chunks: Vec<Bytes> = payload
        .chunks(16 * 1024)
        .map(Bytes::copy_from_slice)
        .collect();
    tx.send(Ok(chunks[0].clone())).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Spawn 10 staggered downloaders.
    let mut dl_tasks = Vec::new();
    for i in 0..10u64 {
        let c = h.http.clone();
        let u = h.url(&format!("/v1/artifacts/{key}"));
        let store = h.store.clone();
        let exp = expected_sha.clone();
        dl_tasks.push(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(i * 25)).await;
            let resp = c.get(&u).send().await.unwrap();
            match resp.status() {
                StatusCode::OK => {
                    let b = resp.bytes().await.unwrap();
                    assert_eq!(sha256_hex(&b), exp);
                }
                StatusCode::FOUND => {
                    // Late joiners that arrived after R2 commit get a clean 302 redirect!
                    let b = store.get_bytes(key).unwrap();
                    assert_eq!(sha256_hex(&b), exp);
                }
                other => panic!("unexpected status {other} for reader {i}"),
            }
        }));
    }

    for chunk in &chunks[1..] {
        tokio::time::sleep(Duration::from_millis(12)).await;
        tx.send(Ok(chunk.clone())).await.unwrap();
    }
    drop(tx);

    assert_eq!(up_task.await.unwrap().status(), StatusCode::OK);
    for t in dl_tasks {
        t.await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(h.state.registry.metrics_snapshot().active_stream_leases, 0);
    assert_eq!(h.spool_file_count(), 0);
}

/// 4. Slow/stalled downloader does NOT block uploader or fast peers, AND pins spool until done.
///    Uses a large enough payload (12 MiB) to fill loopback TCP buffers so the server-side
///    `SpoolByteStream` genuinely experiences TCP backpressure while the uploader completes!
#[tokio::test]
async fn adv_04_slow_downloader_does_not_block_uploader_and_pins_spool() {
    let h = TestHarness::start(|_, _| {}).await;
    let payload = deterministic_payload(12 * 1024 * 1024);
    let expected_sha = sha256_hex(&payload);
    let key = "soldr/1004/1/slow-reader.tar";

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let up_url = h.url(&format!("/v1/upload/{key}"));
    let up_client = h.http.clone();
    let up_task = tokio::spawn(async move {
        let t0 = Instant::now();
        let resp = up_client
            .put(&up_url)
            .body(reqwest::Body::wrap_stream(tokio_stream_from_mpsc(rx)))
            .send()
            .await
            .unwrap();
        (resp.status(), t0.elapsed())
    });

    tx.send(Ok(Bytes::copy_from_slice(&payload[..64 * 1024])))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Slow reader opens connection, reads just the first chunk, then pauses without draining TCP!
    let slow_resp = h
        .http
        .get(h.url(&format!("/v1/artifacts/{key}")))
        .send()
        .await
        .unwrap();
    assert_eq!(slow_resp.status(), StatusCode::OK);
    let mut slow_stream = slow_resp.bytes_stream();
    let mut slow_buf = Vec::new();
    let first = slow_stream.next().await.unwrap().unwrap();
    slow_buf.extend_from_slice(&first);

    // Finish uploading all 12 MiB immediately while slow reader is paused!
    for chunk in payload[64 * 1024..].chunks(512 * 1024) {
        tx.send(Ok(Bytes::copy_from_slice(chunk))).await.unwrap();
    }
    drop(tx);

    let (up_status, up_elapsed) = up_task.await.unwrap();
    assert_eq!(up_status, StatusCode::OK);
    assert!(
        up_elapsed < Duration::from_secs(3),
        "slow reader blocked uploader! elapsed={up_elapsed:?}"
    );

    // Artifact is Ready in R2, BUT spool file MUST STILL EXIST because slow reader is backpressured!
    assert_eq!(
        h.spool_file_count(),
        1,
        "spool unlinked while slow reader active!"
    );
    assert_eq!(h.state.registry.metrics_snapshot().active_stream_leases, 1);

    // Pause, then let slow reader drain the full 12 MiB cleanly.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(h.spool_file_count(), 1);
    while let Some(chunk) = slow_stream.next().await {
        slow_buf.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(slow_buf.len(), payload.len());
    assert_eq!(sha256_hex(&slow_buf), expected_sha);

    // Once slow reader finishes & drops guard, spool MUST unlink!
    drop(slow_stream);
    for _ in 0..20 {
        if h.spool_file_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(h.state.registry.metrics_snapshot().active_stream_leases, 0);
    assert_eq!(h.spool_file_count(), 0);
}

/// 5. Mid-stream uploader crash (abrupt TCP close without chunked terminator) MUST abort stalled
///    downloaders with a stream error and NEVER deliver truncated data as clean EOF.
#[tokio::test]
async fn adv_05_mid_stream_uploader_crash_aborts_stalled_downloaders() {
    let h = TestHarness::start(|_, _| {}).await;
    let key = "soldr/1005/1/truncated.tar";

    // Open a raw TCP connection and send an incomplete HTTP/1.1 chunked PUT, then drop the socket!
    let mut raw_up = TcpStream::connect(h.addr).await.unwrap();
    let header = format!(
        "PUT /v1/upload/{key} HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    raw_up.write_all(header.as_bytes()).await.unwrap();
    let part1 = vec![0xABu8; 32 * 1024];
    let chunk_hdr = format!("{:x}\r\n", part1.len());
    raw_up.write_all(chunk_hdr.as_bytes()).await.unwrap();
    raw_up.write_all(&part1).await.unwrap();
    raw_up.write_all(b"\r\n").await.unwrap();
    raw_up.flush().await.unwrap();

    tokio::time::sleep(Duration::from_millis(50)).await;

    // Downloader connects and reads part1, then stalls waiting for more bytes.
    let dl_client = h.http.clone();
    let dl_url = h.url(&format!("/v1/artifacts/{key}"));
    let dl_task = tokio::spawn(async move {
        let resp = dl_client.get(&dl_url).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.bytes().await
    });

    tokio::time::sleep(Duration::from_millis(60)).await;

    // Abruptly crash the uploader TCP socket WITHOUT sending the `0\r\n\r\n` terminator!
    drop(raw_up);

    let dl_result = tokio::time::timeout(Duration::from_secs(5), dl_task)
        .await
        .expect("downloader hung after uploader crash!")
        .unwrap();
    assert!(
        dl_result.is_err(),
        "downloader MUST observe stream error on uploader crash, not clean EOF!"
    );

    // Nothing committed to R2; subsequent GET returns 410 Gone; spool cleaned up!
    assert!(h.store.is_empty());
    let after = h
        .http
        .get(h.url(&format!("/v1/artifacts/{key}")))
        .send()
        .await
        .unwrap();
    assert_eq!(after.status(), StatusCode::GONE);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(h.spool_file_count(), 0);
}

/// 6. SHA-256 mismatch at finalize is rejected (422), never hits R2, and cleans spool.
#[tokio::test]
async fn adv_06_sha256_corruption_rejected_and_never_committed() {
    let h = TestHarness::start(|_, _| {}).await;
    let payload = deterministic_payload(64 * 1024);
    let wrong_sha = "0".repeat(64);
    let key = "soldr/1006/1/corrupt.tar";

    let resp = h
        .http
        .put(h.url(&format!("/v1/upload/{key}")))
        .header("x-artifact-sha256", &wrong_sha)
        .body(payload)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(h.store.is_empty());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(h.spool_file_count(), 0);
}

/// 7. Declared size mismatch on chunked upload is rejected (400) and never hits R2.
#[tokio::test]
async fn adv_07_size_mismatch_rejected() {
    let h = TestHarness::start(|_, _| {}).await;
    let payload = deterministic_payload(4096);
    let key = "soldr/1007/1/short.tar";

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(2);
    tx.send(Ok(Bytes::from(payload))).await.unwrap();
    drop(tx);

    let resp = h
        .http
        .put(h.url(&format!("/v1/upload/{key}")))
        .header("x-artifact-size", "99999")
        .body(reqwest::Body::wrap_stream(tokio_stream_from_mpsc(rx)))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(h.store.is_empty());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(h.spool_file_count(), 0);
}

/// 8. Janitor vs active stream lease race: aggressive sweeps MUST NOT delete a leased spool
///    (tested with a 12 MiB backpressured active reader so the server stream stays pinned).
#[tokio::test]
async fn adv_08_janitor_vs_active_lease_no_use_after_delete() {
    let h = TestHarness::start(|_, _| {}).await;
    let payload = deterministic_payload(12 * 1024 * 1024);
    let expected_sha = sha256_hex(&payload);
    let key = "soldr/1008/1/janitor-race.tar";

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let up_url = h.url(&format!("/v1/upload/{key}"));
    let up_client = h.http.clone();
    let up_task = tokio::spawn(async move {
        up_client
            .put(&up_url)
            .body(reqwest::Body::wrap_stream(tokio_stream_from_mpsc(rx)))
            .send()
            .await
            .unwrap()
    });

    tx.send(Ok(Bytes::copy_from_slice(&payload[..64 * 1024])))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let dl_resp = h
        .http
        .get(h.url(&format!("/v1/artifacts/{key}")))
        .send()
        .await
        .unwrap();
    assert_eq!(dl_resp.status(), StatusCode::OK);
    let mut dl_stream = dl_resp.bytes_stream();
    let mut got = Vec::new();
    got.extend_from_slice(&dl_stream.next().await.unwrap().unwrap());

    // Finish upload -> Ready in R2 while reader is paused mid-12MiB stream.
    for chunk in payload[64 * 1024..].chunks(512 * 1024) {
        tx.send(Ok(Bytes::copy_from_slice(chunk))).await.unwrap();
    }
    drop(tx);
    assert_eq!(up_task.await.unwrap().status(), StatusCode::OK);

    // Hammer janitor 5 times while slow reader still holds its stream lease!
    for _ in 0..5 {
        let sweep = h
            .http
            .post(h.url("/v1/admin/janitor/sweep"))
            .json(&SweepRequest {
                dry_run: false,
                include_r2: Some(true),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(sweep.status(), StatusCode::OK);
    }
    assert_eq!(h.spool_file_count(), 1, "janitor deleted a leased spool!");

    // Reader finishes cleanly with byte-exact payload.
    while let Some(c) = dl_stream.next().await {
        got.extend_from_slice(&c.unwrap());
    }
    assert_eq!(got.len(), payload.len());
    assert_eq!(sha256_hex(&got), expected_sha);

    drop(dl_stream);
    for _ in 0..20 {
        if h.spool_file_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(h.spool_file_count(), 0);
}

/// 9. Abrupt downloader disconnect immediately releases its RAII lease (zero leak!).
#[tokio::test]
async fn adv_09_downloader_abrupt_disconnect_releases_raii_lease() {
    let h = TestHarness::start(|_, _| {}).await;
    let payload = deterministic_payload(64 * 1024);
    let key = "soldr/1009/1/client-abort.tar";

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let up_url = h.url(&format!("/v1/upload/{key}"));
    let up_client = h.http.clone();
    let up_task = tokio::spawn(async move {
        up_client
            .put(&up_url)
            .body(reqwest::Body::wrap_stream(tokio_stream_from_mpsc(rx)))
            .send()
            .await
            .unwrap()
    });

    tx.send(Ok(Bytes::copy_from_slice(&payload[..8 * 1024])))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Open a raw TCP downloader, read initial headers/bytes, then drop TCP socket mid-stall!
    {
        let mut raw_dl = TcpStream::connect(h.addr).await.unwrap();
        let req = format!("GET /v1/artifacts/{key} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        raw_dl.write_all(req.as_bytes()).await.unwrap();
        let mut buf = [0u8; 512];
        let n = raw_dl.read(&mut buf).await.unwrap();
        assert!(n > 0);
        assert_eq!(h.state.registry.metrics_snapshot().active_stream_leases, 1);
    } // raw_dl dropped here!

    // Send another chunk so server attempts write and notices TCP reset immediately.
    tx.send(Ok(Bytes::copy_from_slice(&payload[8 * 1024..])))
        .await
        .unwrap();
    drop(tx);
    assert_eq!(up_task.await.unwrap().status(), StatusCode::OK);

    // Poll briefly for Hyper to drop the aborted response body stream -> RAII guard drops!
    for _ in 0..30 {
        if h.state.registry.metrics_snapshot().active_stream_leases == 0
            && h.spool_file_count() == 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        h.state.registry.metrics_snapshot().active_stream_leases,
        0,
        "aborted downloader leaked a spool lease!"
    );
    assert_eq!(h.spool_file_count(), 0);
}

/// 10. `Committing -> Ready` boundary hammer: 30 concurrent GETs across a 150ms R2 commit window
///     must NEVER see 404/500/ENOENT.
#[tokio::test]
async fn adv_10_committing_to_ready_boundary_hammer_no_enoent() {
    let h = TestHarness::start(|_, _| {}).await;
    h.store.set_put_delay(Duration::from_millis(150));

    let payload = deterministic_payload(64 * 1024);
    let expected_sha = sha256_hex(&payload);
    let key = "soldr/1010/1/boundary.tar";

    let up_url = h.url(&format!("/v1/upload/{key}"));
    let up_client = h.http.clone();
    let up_payload = payload.clone();
    let up_task = tokio::spawn(async move {
        up_client
            .put(&up_url)
            .body(up_payload)
            .send()
            .await
            .unwrap()
    });

    tokio::time::sleep(Duration::from_millis(25)).await;

    let mut tasks = Vec::new();
    for i in 0..30u64 {
        let c = h.http.clone();
        let u = h.url(&format!("/v1/artifacts/{key}"));
        let exp = expected_sha.clone();
        tasks.push(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(i * 8)).await;
            let resp = c.get(&u).send().await.unwrap();
            match resp.status() {
                StatusCode::OK => {
                    let b = resp.bytes().await.unwrap();
                    assert_eq!(sha256_hex(&b), exp);
                    "stream"
                }
                StatusCode::FOUND => "redirect",
                other => panic!("boundary race produced unexpected HTTP {other}!"),
            }
        }));
    }

    assert_eq!(up_task.await.unwrap().status(), StatusCode::OK);
    let mut streams = 0;
    let mut redirects = 0;
    for t in tasks {
        match t.await.unwrap() {
            "stream" => streams += 1,
            "redirect" => redirects += 1,
            _ => unreachable!(),
        }
    }
    assert!(
        streams > 0 && redirects > 0,
        "expected mix of streams ({streams}) and redirects ({redirects})"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(h.spool_file_count(), 0);
}

/// 11. Duplicate concurrent upload returns 409 Conflict; retrying after Failed succeeds cleanly.
#[tokio::test]
async fn adv_11_duplicate_upload_conflict_and_retry_after_failure() {
    let h = TestHarness::start(|_, _| {}).await;
    let key = "soldr/1011/1/dup.tar";

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(2);
    let up1_url = h.url(&format!("/v1/upload/{key}"));
    let c1 = h.http.clone();
    let up1 = tokio::spawn(async move {
        c1.put(&up1_url)
            .header("x-artifact-sha256", "0".repeat(64)) // will fail digest check at EOF
            .body(reqwest::Body::wrap_stream(tokio_stream_from_mpsc(rx)))
            .send()
            .await
            .unwrap()
    });

    tx.send(Ok(Bytes::from_static(b"first-attempt")))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Concurrent second upload to same key MUST be rejected with 409 Conflict.
    let dup = h
        .http
        .put(h.url(&format!("/v1/upload/{key}")))
        .body("second-attempt")
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status(), StatusCode::CONFLICT);

    // Let first upload finish & fail SHA-256 verification.
    drop(tx);
    assert_eq!(
        up1.await.unwrap().status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // Now re-uploading the same key MUST succeed cleanly!
    let good_payload = b"clean-retry-payload".to_vec();
    let retry = h
        .http
        .put(h.url(&format!("/v1/upload/{key}")))
        .header("x-artifact-sha256", sha256_hex(&good_payload))
        .body(good_payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(retry.status(), StatusCode::OK);
    assert_eq!(h.store.get_bytes(key).unwrap(), good_payload);
}

/// 12. Stalled uploader dead-man timeout unblocks stalled downloaders instead of hanging forever.
#[tokio::test]
async fn adv_12_stalled_uploader_dead_man_timeout() {
    let h = TestHarness::start(|rcfg, _| {
        rcfg.upload_stall_timeout = Duration::from_millis(200);
    })
    .await;
    let key = "soldr/1012/1/wedged.tar";

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(2);
    let up_url = h.url(&format!("/v1/upload/{key}"));
    let up_client = h.http.clone();
    let up_task = tokio::spawn(async move {
        up_client
            .put(&up_url)
            .body(reqwest::Body::wrap_stream(tokio_stream_from_mpsc(rx)))
            .send()
            .await
            .unwrap()
    });

    tx.send(Ok(Bytes::from(vec![1u8; 4096]))).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let dl_client = h.http.clone();
    let dl_url = h.url(&format!("/v1/artifacts/{key}"));
    let dl_task = tokio::spawn(async move {
        let resp = dl_client.get(&dl_url).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.bytes().await
    });

    // Keep `tx` alive (simulating a hung uploader that never sends more bytes or EOF).
    let up_resp = tokio::time::timeout(Duration::from_secs(3), up_task)
        .await
        .expect("uploader did not time out!")
        .unwrap();
    assert_eq!(up_resp.status(), StatusCode::REQUEST_TIMEOUT);

    let dl_res = tokio::time::timeout(Duration::from_secs(3), dl_task)
        .await
        .expect("downloader stayed hung after upload_stall_timeout!")
        .unwrap();
    assert!(dl_res.is_err(), "downloader must fail on stalled upload");
    drop(tx);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(h.spool_file_count(), 0);
}

/// 13. Auth role enforcement, path traversal rejection, oversize DoS cap (413), and invalid Range (416).
#[tokio::test]
async fn adv_13_auth_traversal_oversize_and_range_hardening() {
    let auth = AuthConfig::from_raw_tokens(
        vec!["up-tok".into()],
        vec!["dl-tok".into()],
        vec!["adm-tok".into()],
    );
    let h = TestHarness::start_with_auth(auth, |rcfg, _| {
        rcfg.max_artifact_bytes = 1024;
    })
    .await;

    // Missing auth -> 401
    assert_eq!(
        h.http
            .get(h.url("/v1/artifacts/soldr/1/a.tar"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    // Download token cannot upload -> 403
    assert_eq!(
        h.http
            .put(h.url("/v1/upload/soldr/1/a.tar"))
            .bearer_auth("dl-tok")
            .body("abc")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    // Upload token cannot trigger admin sweep -> 403
    assert_eq!(
        h.http
            .post(h.url("/v1/admin/janitor/sweep"))
            .bearer_auth("up-tok")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    // Path traversal rejected -> 400
    assert_eq!(
        h.http
            .post(h.url("/v1/artifacts/register"))
            .bearer_auth("up-tok")
            .json(&RegisterRequest {
                key: "soldr/../etc/passwd".into(),
                expected_size: None,
                expected_sha256: None,
                ttl_secs: None,
                content_type: None,
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    // Oversize stream rejected -> 413 with zero spool leak
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    tx.send(Ok(Bytes::from(vec![0u8; 600]))).await.unwrap();
    tx.send(Ok(Bytes::from(vec![0u8; 600]))).await.unwrap();
    drop(tx);
    let oversize = h
        .http
        .put(h.url("/v1/upload/soldr/1/big.tar"))
        .bearer_auth("up-tok")
        .body(reqwest::Body::wrap_stream(tokio_stream_from_mpsc(rx)))
        .send()
        .await
        .unwrap();
    assert_eq!(oversize.status(), StatusCode::PAYLOAD_TOO_LARGE);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(h.spool_file_count(), 0);

    // Invalid Range header -> 416
    assert_eq!(
        h.http
            .get(h.url("/v1/artifacts/soldr/1/big.tar"))
            .bearer_auth("dl-tok")
            .header("range", "bytes=50-10")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::RANGE_NOT_SATISFIABLE
    );
}

/// 14. HTTP Range requests (`bytes=start-end` and open `bytes=start-`) work on live chunked streams!
#[tokio::test]
async fn adv_14_http_range_on_live_stalled_chunked_stream() {
    let h = TestHarness::start(|_, _| {}).await;
    let payload = deterministic_payload(128 * 1024);
    let key = "soldr/1014/1/range-live.tar";

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let up_url = h.url(&format!("/v1/upload/{key}"));
    let up_client = h.http.clone();
    let up_task = tokio::spawn(async move {
        up_client
            .put(&up_url)
            .body(reqwest::Body::wrap_stream(tokio_stream_from_mpsc(rx)))
            .send()
            .await
            .unwrap()
    });

    // Send first 16 KiB only; range readers start AFTER byte 32 KiB and MUST stall until those bytes arrive!
    tx.send(Ok(Bytes::copy_from_slice(&payload[..16 * 1024])))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let c1 = h.http.clone();
    let u1 = h.url(&format!("/v1/artifacts/{key}"));
    let bounded_task = tokio::spawn(async move {
        let resp = c1
            .get(&u1)
            .header("range", "bytes=32768-98303")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        resp.bytes().await.unwrap()
    });

    let c2 = h.http.clone();
    let u2 = h.url(&format!("/v1/artifacts/{key}"));
    let open_task = tokio::spawn(async move {
        let resp = c2
            .get(&u2)
            .header("range", "bytes=65536-")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        resp.bytes().await.unwrap()
    });

    for chunk in payload[16 * 1024..].chunks(16 * 1024) {
        tokio::time::sleep(Duration::from_millis(15)).await;
        tx.send(Ok(Bytes::copy_from_slice(chunk))).await.unwrap();
    }
    drop(tx);

    assert_eq!(up_task.await.unwrap().status(), StatusCode::OK);
    let bounded = bounded_task.await.unwrap();
    assert_eq!(bounded.as_ref(), &payload[32768..98304]);
    let open = open_task.await.unwrap();
    assert_eq!(open.as_ref(), &payload[65536..]);
}

/// 15. R2 transient fault retries, aggressive janitor (TTL + byte budget + orphan multipart abort),
///     and stateless Render restart hydration from R2.
#[tokio::test]
async fn adv_15_r2_fault_retry_aggressive_janitor_and_restart_hydration() {
    let h = TestHarness::start(|rcfg, jcfg| {
        rcfg.r2_commit_retries = 3;
        rcfg.r2_commit_retry_backoff = Duration::from_millis(20);
        jcfg.max_r2_bytes = 6 * 1024; // 6 KiB budget
        jcfg.multipart_abort_age = Duration::from_secs(3600);
    })
    .await;

    // 1. Inject 2 transient R2 503 failures; commit MUST retry and succeed on attempt 3!
    h.store.set_fail_next_puts(2);
    let data = deterministic_payload(2048);
    let sha = sha256_hex(&data);
    let live_key = "soldr/1015/1/retried.tar";
    let resp = h
        .http
        .put(h.url(&format!("/v1/upload/{live_key}")))
        .header("x-artifact-sha256", &sha)
        .body(data.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        h.store.put_calls.load(std::sync::atomic::Ordering::SeqCst),
        3
    );

    // 2. Seed R2 with: an expired object, two older live objects exceeding 6 KiB budget,
    //    one stale orphan multipart (2h old), and one fresh multipart (5m old).
    let now = Utc::now();
    h.store.insert_raw(
        "soldr/old/expired.tar",
        vec![1u8; 3000],
        sha256_hex(&vec![1u8; 3000]),
        now - chrono::Duration::hours(30),
        now - chrono::Duration::hours(1),
    );
    h.store.insert_raw(
        "soldr/old/budget-1.tar",
        vec![2u8; 4096],
        sha256_hex(&vec![2u8; 4096]),
        now - chrono::Duration::minutes(30),
        now + chrono::Duration::hours(12),
    );
    h.store.insert_raw(
        "soldr/old/budget-2.tar",
        vec![3u8; 4096],
        sha256_hex(&vec![3u8; 4096]),
        now - chrono::Duration::minutes(10),
        now + chrono::Duration::hours(12),
    );
    h.store.insert_orphan_multipart(MultipartUploadInfo {
        key: "soldr/orphan/stale.tar".into(),
        upload_id: "mp-stale".into(),
        initiated: now - chrono::Duration::hours(2),
    });
    h.store.insert_orphan_multipart(MultipartUploadInfo {
        key: "soldr/orphan/fresh.tar".into(),
        upload_id: "mp-fresh".into(),
        initiated: now - chrono::Duration::minutes(5),
    });

    // Dry-run sweep reports exact deletions without mutating R2.
    let dry: forge_artifacts_core::JanitorReport = h
        .http
        .post(h.url("/v1/admin/janitor/sweep"))
        .json(&SweepRequest {
            dry_run: true,
            include_r2: Some(true),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dry.r2_expired_deleted, 1);
    assert_eq!(dry.r2_budget_evicted, 1); // 4096 + 4096 + 2048 = 10240 -> drop oldest 4096 -> 6144 <= 6144!
    assert_eq!(dry.r2_multipart_aborted, 1);
    assert_eq!(h.store.len(), 4); // nothing deleted during dry run!

    // Real sweep executes all evictions & aborts stale multipart only.
    let real: forge_artifacts_core::JanitorReport = h
        .http
        .post(h.url("/v1/admin/janitor/sweep"))
        .json(&SweepRequest {
            dry_run: false,
            include_r2: Some(true),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(real.r2_expired_deleted, 1);
    assert_eq!(real.r2_budget_evicted, 1);
    assert_eq!(real.r2_multipart_aborted, 1);
    assert!(real.r2_bytes_after <= 6 * 1024);
    assert!(h.store.get_bytes("soldr/old/expired.tar").is_none());
    assert!(h.store.get_bytes("soldr/old/budget-1.tar").is_none());
    assert!(h.store.get_bytes("soldr/old/budget-2.tar").is_some());
    assert!(h.store.get_bytes(live_key).is_some());
    assert_eq!(h.store.multipart_uploads.lock().unwrap().len(), 1);
    assert_eq!(
        h.store.multipart_uploads.lock().unwrap()[0].upload_id,
        "mp-fresh"
    );

    // 3. Simulate Render restart: clear in-memory registry and verify HEAD+GET hydrates from R2!
    h.state.registry.entries.write().await.clear();
    let hydrated = h
        .http
        .get(h.url(&format!("/v1/artifacts/{live_key}")))
        .send()
        .await
        .unwrap();
    assert_eq!(hydrated.status(), StatusCode::FOUND);
    assert_eq!(
        hydrated.headers().get("x-artifact-sha256").unwrap(),
        sha.as_str()
    );
}

fn tokio_stream_from_mpsc(
    mut rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
) -> impl futures::Stream<Item = Result<Bytes, std::io::Error>> + Send {
    futures::stream::poll_fn(move |cx| rx.poll_recv(cx))
}
