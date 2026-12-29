use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bytes::Bytes;
use chrono::Utc;
use forge_artifacts_core::memory_store::InMemoryObjectStore;
use forge_artifacts_core::{
    mint_scoped_token, AdminSummaryResponse, ArtifactPhase, ArtifactRegistry, AuthConfig,
    DeletePrefixResponse, DirectR2CompleteRequest, DirectR2CompletedPart, DirectR2InitRequest,
    DirectR2InitResponse, DiskUsage, JanitorConfig, JanitorReport, LeaseResponse,
    MultipartUploadInfo, NormalizedPath, ObjectStore, OidcConfig, OidcExchange,
    OidcExchangeResponse, RegisterRequest, RegisterResponse, RegistryConfig, Role,
    ScopedTokenConfig, SweepRequest, UploadChunkResponse, UploadCompleteResponse,
};
use forge_artifacts_server::{serve_on_listener, spawn_background_janitor, AppState};
use futures::StreamExt;
use reqwest::{Client, StatusCode};
use rsa::pkcs1v15::SigningKey;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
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
            spool_dir: NormalizedPath::new(tmp.path()).join("spool"),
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
            .filter(|e| {
                NormalizedPath::from_dir_entry(e)
                    .extension()
                    .and_then(|x| x.to_str())
                    == Some("spool")
            })
            .count()
    }

    async fn wait_until_spool_empty(&self) {
        let deadline = Instant::now() + Duration::from_secs(1);
        while self.spool_file_count() != 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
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
    tokio::time::sleep(Duration::from_millis(20)).await;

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
        tokio::time::sleep(Duration::from_millis(8)).await;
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
    h.wait_until_spool_empty().await;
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

    // Wait 40ms before uploader even starts PUT!
    tokio::time::sleep(Duration::from_millis(40)).await;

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
            tokio::time::sleep(Duration::from_millis(i * 8)).await;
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
        tokio::time::sleep(Duration::from_millis(5)).await;
        tx.send(Ok(chunk.clone())).await.unwrap();
    }
    drop(tx);

    assert_eq!(up_task.await.unwrap().status(), StatusCode::OK);
    for t in dl_tasks {
        t.await.unwrap();
    }
    h.wait_until_spool_empty().await;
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
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(h.spool_file_count(), 1);
    while let Some(chunk) = slow_stream.next().await {
        slow_buf.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(slow_buf.len(), payload.len());
    assert_eq!(sha256_hex(&slow_buf), expected_sha);

    // Once slow reader finishes & drops guard, spool MUST unlink!
    drop(slow_stream);
    h.wait_until_spool_empty().await;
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
    h.wait_until_spool_empty().await;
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
    h.wait_until_spool_empty().await;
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
    h.wait_until_spool_empty().await;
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
    h.wait_until_spool_empty().await;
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
    h.store.set_put_delay(Duration::from_millis(80));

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

    tokio::time::sleep(Duration::from_millis(15)).await;

    let mut tasks = Vec::new();
    for i in 0..30u64 {
        let c = h.http.clone();
        let u = h.url(&format!("/v1/artifacts/{key}"));
        let exp = expected_sha.clone();
        tasks.push(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(i * 4)).await;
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
    h.wait_until_spool_empty().await;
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

/// 16. `POST /v1/admin/janitor/sweep` honors `dry_run=true` via EITHER query string OR JSON body.
#[tokio::test]
async fn adv_16_janitor_sweep_dry_run_query_param_and_json_body() {
    let auth = AuthConfig::from_raw_tokens(vec![], vec![], vec!["adm-tok".into()]);
    let h = TestHarness::start_with_auth(auth, |_, _| {}).await;

    let now = Utc::now();
    let expired_key = "soldr/1016/1/expired.tar";
    h.store.insert_raw(
        expired_key,
        vec![7u8; 2048],
        sha256_hex(&vec![7u8; 2048]),
        now - chrono::Duration::hours(30),
        now - chrono::Duration::hours(1),
    );

    // 1. Query string `?dry_run=true` with empty body must NOT mutate R2.
    let q_dry: JanitorReport = h
        .http
        .post(h.url("/v1/admin/janitor/sweep?dry_run=true"))
        .bearer_auth("adm-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(q_dry.dry_run);
    assert_eq!(q_dry.r2_expired_deleted, 1);
    assert!(
        h.store.get_bytes(expired_key).is_some(),
        "?dry_run=true must not delete R2 objects"
    );

    // 2. JSON body `{"dry_run": true}` must also NOT mutate R2.
    let b_dry: JanitorReport = h
        .http
        .post(h.url("/v1/admin/janitor/sweep"))
        .bearer_auth("adm-tok")
        .json(&serde_json::json!({ "dry_run": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(b_dry.dry_run);
    assert_eq!(b_dry.r2_expired_deleted, 1);
    assert!(h.store.get_bytes(expired_key).is_some());

    // 3. Query string `?dry_run=false` executes deletion.
    let real: JanitorReport = h
        .http
        .post(h.url("/v1/admin/janitor/sweep?dry_run=false"))
        .bearer_auth("adm-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!real.dry_run);
    assert_eq!(real.r2_expired_deleted, 1);
    assert!(h.store.get_bytes(expired_key).is_none());
}

/// 17. `GET /v1/admin/summary`, Prometheus `GET /metrics`, counters, janitor snapshot, and SLO alerts.
#[tokio::test]
async fn adv_17_admin_summary_prometheus_metrics_and_slo_alerts() {
    let auth = AuthConfig::from_raw_tokens(
        vec!["up-tok".into()],
        vec!["dl-tok".into()],
        vec!["adm-tok".into()],
    );
    let h = TestHarness::start_with_auth(auth, |rcfg, jcfg| {
        rcfg.r2_commit_retries = 2;
        rcfg.r2_commit_retry_backoff = Duration::from_millis(10);
        jcfg.max_r2_bytes = 50_000;
        jcfg.fallback_r2_ttl = Duration::from_secs(43_200);
    })
    .await;

    // Role enforcement on /v1/admin/summary.
    assert_eq!(
        h.http
            .get(h.url("/v1/admin/summary"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        h.http
            .get(h.url("/v1/admin/summary"))
            .bearer_auth("up-tok")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 1. Live streamed upload with 1 transient R2 commit error + 1 live stream lease + 1 R2 redirect.
    h.store.set_fail_next_puts(1);
    let payload = deterministic_payload(32 * 1024);
    let expected_sha = sha256_hex(&payload);
    let key = "soldr/1017/1/telemetry.tar";

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let up_client = h.http.clone();
    let up_url = h.url(&format!("/v1/upload/{key}"));
    let sha_up = expected_sha.clone();
    let up_task = tokio::spawn(async move {
        up_client
            .put(&up_url)
            .bearer_auth("up-tok")
            .header("x-artifact-sha256", sha_up)
            .body(reqwest::Body::wrap_stream(tokio_stream_from_mpsc(rx)))
            .send()
            .await
            .unwrap()
    });

    tx.send(Ok(Bytes::copy_from_slice(&payload[..8 * 1024])))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let dl_client = h.http.clone();
    let dl_url = h.url(&format!("/v1/artifacts/{key}"));
    let dl_task = tokio::spawn(async move {
        let resp = dl_client
            .get(&dl_url)
            .bearer_auth("dl-tok")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.bytes().await.unwrap()
    });

    tx.send(Ok(Bytes::copy_from_slice(&payload[8 * 1024..])))
        .await
        .unwrap();
    drop(tx);

    assert_eq!(up_task.await.unwrap().status(), StatusCode::OK);
    let streamed = dl_task.await.unwrap();
    assert_eq!(streamed.len(), payload.len());

    // Subsequent GET hits R2 redirect.
    let r2_resp = h
        .http
        .get(h.url(&format!("/v1/artifacts/{key}")))
        .bearer_auth("dl-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(r2_resp.status(), StatusCode::FOUND);

    // Trigger 1 failed upload (bad SHA-256).
    let fail_resp = h
        .http
        .put(h.url("/v1/upload/soldr/1017/1/bad.tar"))
        .bearer_auth("up-tok")
        .header("x-artifact-sha256", "f".repeat(64))
        .body(vec![1u8; 512])
        .send()
        .await
        .unwrap();
    assert_eq!(fail_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Run admin sweep so last_janitor_sweep is populated.
    let sweep_resp = h
        .http
        .post(h.url("/v1/admin/janitor/sweep"))
        .bearer_auth("adm-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(sweep_resp.status(), StatusCode::OK);

    // Verify GET /v1/admin/summary counters, disk metrics, and janitor snapshot.
    let summary: AdminSummaryResponse = h
        .http
        .get(h.url("/v1/admin/summary"))
        .bearer_auth("adm-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(summary.service, "artifacts.forge-ci.com");
    assert_eq!(summary.max_r2_bytes, 50_000);
    assert_eq!(summary.r2_ttl_secs, 43_200);
    #[cfg(unix)]
    assert!(summary.spool_disk_total_bytes > 0);
    assert_eq!(summary.counters.uploads_started, 2);
    assert_eq!(summary.counters.uploads_completed, 1);
    assert_eq!(summary.counters.uploads_failed, 1);
    assert_eq!(summary.counters.stream_leases_granted, 1);
    assert_eq!(summary.counters.r2_redirects_granted, 1);
    assert_eq!(
        summary.counters.bytes_uploaded_total,
        (payload.len() + 512) as u64
    );
    assert_eq!(summary.counters.bytes_streamed_total, payload.len() as u64);
    assert_eq!(summary.counters.r2_commit_errors, 1);
    let snap = summary
        .last_janitor_sweep
        .as_ref()
        .expect("last_janitor_sweep populated");
    assert!(snap.completed_at_unix > 0);
    assert_eq!(snap.report.r2_bytes_after, payload.len() as u64);

    // Verify Prometheus /metrics exposition format.
    let metrics_resp = h
        .http
        .get(h.url("/metrics"))
        .bearer_auth("dl-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let ct = metrics_resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(ct.starts_with("text/plain"));
    let metrics_text = metrics_resp.text().await.unwrap();
    assert!(metrics_text.contains("forge_artifacts_uploads_started_total 2"));
    assert!(metrics_text.contains("forge_artifacts_uploads_completed_total 1"));
    assert!(metrics_text.contains("forge_artifacts_uploads_failed_total 1"));
    assert!(metrics_text.contains("forge_artifacts_stream_leases_granted_total 1"));
    assert!(metrics_text.contains("forge_artifacts_r2_redirects_granted_total 1"));
    assert!(metrics_text.contains("forge_artifacts_r2_commit_errors_total 1"));
    assert!(metrics_text.contains(&format!(
        "forge_artifacts_bytes_streamed_total {}",
        payload.len()
    )));
    assert!(metrics_text.contains("forge_artifacts_spool_disk_total_bytes "));
    assert!(metrics_text.contains(&format!("forge_artifacts_r2_bytes_after {}", payload.len())));

    // Trigger all 3 SLO alerts: spool_disk_high, r2_budget_exceeded, janitor_warnings.
    h.state
        .registry
        .stats
        .set_disk_usage_override(Some(DiskUsage {
            total_bytes: 10_000_000,
            used_bytes: 8_200_000,
            free_bytes: 1_800_000,
            utilization_pct: 82.0,
        }));
    h.state.registry.stats.record_janitor_sweep(
        JanitorReport {
            r2_bytes_after: 90_000, // > 50_000 max_r2_bytes
            warnings: vec!["simulated R2 warning".into()],
            ..Default::default()
        },
        true,
    );

    let degraded: AdminSummaryResponse = h
        .http
        .get(h.url("/v1/admin/summary"))
        .bearer_auth("adm-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(degraded.status, "degraded");
    let codes: Vec<&str> = degraded.alerts.iter().map(|a| a.code.as_str()).collect();
    assert_eq!(
        codes,
        vec!["spool_disk_high", "r2_budget_exceeded", "janitor_warnings"]
    );

    let metrics_degraded = h
        .http
        .get(h.url("/metrics"))
        .bearer_auth("dl-tok")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics_degraded.contains("forge_artifacts_alerts_active 3"));
}

/// 18. Multi-tenant scoped tokens enforce strict key-prefix isolation and block traversal bypasses.
#[tokio::test]
async fn adv_18_multi_tenant_scoped_tokens_enforce_prefix_isolation() {
    let auth = AuthConfig::from_raw_tokens(vec![], vec![], vec!["adm-tok".into()])
        .with_scoped_tokens(vec![
            ScopedTokenConfig {
                token: "soldr-tok".into(),
                role: Role::Upload,
                key_prefixes: Some(vec!["forge-ci/soldr/".into()]),
                subject: Some("forge-ci/soldr".into()),
            },
            ScopedTokenConfig {
                token: "web-dl-tok".into(),
                role: Role::Download,
                key_prefixes: Some(vec!["forge-ci/web/".into()]),
                subject: Some("forge-ci/web".into()),
            },
        ]);
    let h = TestHarness::start_with_auth(auth, |_, _| {}).await;

    let allowed_key = "forge-ci/soldr/42/mac.tar";
    let cross_repo_key = "forge-ci/other/42/mac.tar";
    let prefix_confusion_key = "forge-ci/soldr-evil/42/mac.tar";
    let payload = b"scoped-artifact-bytes".to_vec();

    // Allowed prefix: register -> upload -> head -> lease -> get -> stream -> delete all succeed.
    let reg = h
        .http
        .post(h.url("/v1/artifacts/register"))
        .bearer_auth("soldr-tok")
        .json(&RegisterRequest {
            key: allowed_key.into(),
            expected_size: Some(payload.len() as u64),
            expected_sha256: Some(sha256_hex(&payload)),
            ttl_secs: Some(600),
            content_type: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::CREATED);
    let reg_body: RegisterResponse = reg.json().await.unwrap();

    let up = h
        .http
        .put(h.url(&format!("/v1/upload/{allowed_key}")))
        .bearer_auth("soldr-tok")
        .header("x-upload-id", &reg_body.upload_id)
        .body(payload.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(up.status(), StatusCode::OK);

    assert_eq!(
        h.http
            .head(h.url(&format!("/v1/artifacts/{allowed_key}")))
            .bearer_auth("soldr-tok")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        h.http
            .post(h.url(&format!("/v1/lease/{allowed_key}")))
            .bearer_auth("soldr-tok")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        h.http
            .get(h.url(&format!("/v1/artifacts/{allowed_key}")))
            .bearer_auth("soldr-tok")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FOUND
    );
    assert_eq!(
        h.http
            .get(h.url(&format!("/v1/stream/{allowed_key}")))
            .bearer_auth("soldr-tok")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FOUND
    );

    // Cross-repo / cross-org access rejected with 403 on EVERY endpoint!
    assert_eq!(
        h.http
            .post(h.url("/v1/artifacts/register"))
            .bearer_auth("soldr-tok")
            .json(&RegisterRequest {
                key: cross_repo_key.into(),
                expected_size: None,
                expected_sha256: None,
                ttl_secs: None,
                content_type: None,
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.http
            .put(h.url(&format!("/v1/upload/{cross_repo_key}")))
            .bearer_auth("soldr-tok")
            .body("x")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.http
            .put(h.url(&format!("/v1/upload/{prefix_confusion_key}")))
            .bearer_auth("soldr-tok")
            .body("x")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.http
            .post(h.url(&format!("/v1/lease/{cross_repo_key}")))
            .bearer_auth("soldr-tok")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.http
            .get(h.url(&format!("/v1/artifacts/{cross_repo_key}")))
            .bearer_auth("soldr-tok")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.http
            .get(h.url(&format!("/v1/stream/{cross_repo_key}")))
            .bearer_auth("soldr-tok")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.http
            .head(h.url(&format!("/v1/artifacts/{cross_repo_key}")))
            .bearer_auth("soldr-tok")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.http
            .delete(h.url(&format!("/v1/artifacts/{cross_repo_key}")))
            .bearer_auth("soldr-tok")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Path traversal bypass attempt rejected with 400 on JSON register AND raw HTTP PUT!
    assert_eq!(
        h.http
            .post(h.url("/v1/artifacts/register"))
            .bearer_auth("soldr-tok")
            .json(&RegisterRequest {
                key: "forge-ci/soldr/../other/42/escape.tar".into(),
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
    {
        let mut raw = TcpStream::connect(h.addr).await.unwrap();
        let req = "PUT /v1/upload/forge-ci/soldr/../other/escape.tar HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer soldr-tok\r\nContent-Length: 1\r\n\r\nx";
        raw.write_all(req.as_bytes()).await.unwrap();
        let mut buf = [0u8; 256];
        let n = raw.read(&mut buf).await.unwrap();
        let line = String::from_utf8_lossy(&buf[..n]);
        assert!(
            line.starts_with("HTTP/1.1 400") || line.starts_with("HTTP/1.1 403"),
            "traversal PUT must be 400/403, got: {line}"
        );
    }

    // Download-only scoped token cannot upload even inside its own prefix, and cannot download other prefix.
    assert_eq!(
        h.http
            .put(h.url("/v1/upload/forge-ci/web/1/a.tar"))
            .bearer_auth("web-dl-tok")
            .body("x")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.http
            .get(h.url(&format!("/v1/artifacts/{allowed_key}")))
            .bearer_auth("web-dl-tok")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Allowed DELETE succeeds.
    assert_eq!(
        h.http
            .delete(h.url(&format!("/v1/artifacts/{allowed_key}")))
            .bearer_auth("soldr-tok")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
}

fn sign_test_rs256_jwt(
    key: &RsaPrivateKey,
    kid: &str,
    alg: &str,
    claims: &serde_json::Value,
) -> String {
    let header = serde_json::json!({
        "alg": alg,
        "typ": "JWT",
        "kid": kid,
    });
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signing_key = SigningKey::<Sha256>::new(key.clone());
    let sig = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    format!("{signing_input}.{sig_b64}")
}

/// 19. GitHub Actions OIDC RS256 exchange against a local mock JWKS server with ephemeral RSA keys.
#[tokio::test]
async fn adv_19_github_oidc_exchange_rs256_and_strict_run_prefix_scoping() {
    // 1. When OIDC is NOT configured, POST /v1/auth/oidc returns 503 Service Unavailable.
    let disabled_h = TestHarness::start(|_, _| {}).await;
    assert_eq!(
        disabled_h
            .http
            .post(disabled_h.url("/v1/auth/oidc"))
            .bearer_auth("anything")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    // 2. Generate ephemeral 2048-bit RSA keypair + a rogue second keypair for invalid-sig tests.
    let mut rng = rand::thread_rng();
    let good_key = RsaPrivateKey::new(&mut rng, 2048).expect("generate 2048-bit RSA key");
    let rogue_key = RsaPrivateKey::new(&mut rng, 2048).expect("generate rogue RSA key");

    let n_b64 = URL_SAFE_NO_PAD.encode(good_key.n().to_bytes_be());
    let e_b64 = URL_SAFE_NO_PAD.encode(good_key.e().to_bytes_be());
    let jwks_json = serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "kid": "gh-key-1",
            "alg": "RS256",
            "use": "sig",
            "n": n_b64,
            "e": e_b64,
        }]
    });

    let jwks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let jwks_addr = jwks_listener.local_addr().unwrap();
    let jwks_router = axum::Router::new().route(
        "/.well-known/jwks",
        axum::routing::get(move || {
            let doc = jwks_json.clone();
            async move { axum::Json(doc) }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(jwks_listener, jwks_router).await;
    });

    let oidc_cfg = OidcConfig::new(
        b"ephemeral-hmac-signing-secret-for-oidc-tests".to_vec(),
        Some("https://artifacts.forge-ci.com".into()),
        vec!["forge-ci".into()],
        Some(format!("http://{jwks_addr}/.well-known/jwks")),
        Some(7200),
    );
    let auth = AuthConfig::from_raw_tokens(vec![], vec![], vec!["adm-tok".into()])
        .with_oidc(OidcExchange::new(oidc_cfg).unwrap());
    let h = TestHarness::start_with_auth(auth, |_, _| {}).await;

    let now = Utc::now().timestamp() as u64;
    let valid_jwt = sign_test_rs256_jwt(
        &good_key,
        "gh-key-1",
        "RS256",
        &serde_json::json!({
            "iss": "https://token.actions.githubusercontent.com",
            "aud": "https://artifacts.forge-ci.com",
            "exp": now + 300,
            "nbf": now - 5,
            "repository": "forge-ci/soldr",
            "repository_owner": "forge-ci",
            "run_id": "987654"
        }),
    );

    // Valid OIDC JWT mints a short-lived scoped Upload token!
    let ex_resp = h
        .http
        .post(h.url("/v1/auth/oidc"))
        .json(&serde_json::json!({ "token": valid_jwt }))
        .send()
        .await
        .unwrap();
    assert_eq!(ex_resp.status(), StatusCode::OK);
    let minted: OidcExchangeResponse = ex_resp.json().await.unwrap();
    assert!(minted.token.starts_with("fo1."));
    assert_eq!(minted.role, Role::Upload);
    assert_eq!(
        minted.key_prefixes,
        vec![
            "soldr/987654/".to_string(),
            "forge-ci/soldr/987654/".to_string()
        ]
    );

    // Minted token can upload + download under BOTH `<repo_name>/<run_id>/` and `<owner>/<repo_name>/<run_id>/`.
    let up1 = h
        .http
        .put(h.url("/v1/upload/soldr/987654/macos-arm64.tar"))
        .bearer_auth(&minted.token)
        .body("run-987654-short")
        .send()
        .await
        .unwrap();
    assert_eq!(up1.status(), StatusCode::OK);
    let dl1 = h
        .http
        .get(h.url("/v1/artifacts/soldr/987654/macos-arm64.tar"))
        .bearer_auth(&minted.token)
        .send()
        .await
        .unwrap();
    assert_eq!(dl1.status(), StatusCode::FOUND);

    let up2 = h
        .http
        .put(h.url("/v1/upload/forge-ci/soldr/987654/linux-x64.tar"))
        .bearer_auth(&minted.token)
        .body("run-987654-full")
        .send()
        .await
        .unwrap();
    assert_eq!(up2.status(), StatusCode::OK);

    // Minted token MUST be rejected (403) on another run_id, another repo, and admin endpoints!
    assert_eq!(
        h.http
            .put(h.url("/v1/upload/soldr/987655/other-run.tar"))
            .bearer_auth(&minted.token)
            .body("nope")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.http
            .put(h.url("/v1/upload/other-repo/987654/other.tar"))
            .bearer_auth(&minted.token)
            .body("nope")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        h.http
            .get(h.url("/v1/admin/summary"))
            .bearer_auth(&minted.token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Adversarial OIDC exchange rejections:
    // a) Invalid signature (rogue key) -> 401
    let bad_sig_jwt = sign_test_rs256_jwt(
        &rogue_key,
        "gh-key-1",
        "RS256",
        &serde_json::json!({
            "iss": "https://token.actions.githubusercontent.com",
            "aud": "https://artifacts.forge-ci.com",
            "exp": now + 300,
            "repository": "forge-ci/soldr",
            "repository_owner": "forge-ci",
            "run_id": "987654"
        }),
    );
    assert_eq!(
        h.http
            .post(h.url("/v1/auth/oidc"))
            .bearer_auth(&bad_sig_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // b) Wrong audience -> 401
    let wrong_aud_jwt = sign_test_rs256_jwt(
        &good_key,
        "gh-key-1",
        "RS256",
        &serde_json::json!({
            "iss": "https://token.actions.githubusercontent.com",
            "aud": "https://wrong-aud.example.com",
            "exp": now + 300,
            "repository": "forge-ci/soldr",
            "repository_owner": "forge-ci",
            "run_id": "987654"
        }),
    );
    assert_eq!(
        h.http
            .post(h.url("/v1/auth/oidc"))
            .bearer_auth(&wrong_aud_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // c) Disallowed repository_owner -> 403
    let bad_owner_jwt = sign_test_rs256_jwt(
        &good_key,
        "gh-key-1",
        "RS256",
        &serde_json::json!({
            "iss": "https://token.actions.githubusercontent.com",
            "aud": "https://artifacts.forge-ci.com",
            "exp": now + 300,
            "repository": "evil-org/soldr",
            "repository_owner": "evil-org",
            "run_id": "987654"
        }),
    );
    assert_eq!(
        h.http
            .post(h.url("/v1/auth/oidc"))
            .bearer_auth(&bad_owner_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // d) Expired JWT -> 401
    let expired_jwt = sign_test_rs256_jwt(
        &good_key,
        "gh-key-1",
        "RS256",
        &serde_json::json!({
            "iss": "https://token.actions.githubusercontent.com",
            "aud": "https://artifacts.forge-ci.com",
            "exp": now - 10,
            "repository": "forge-ci/soldr",
            "repository_owner": "forge-ci",
            "run_id": "987654"
        }),
    );
    assert_eq!(
        h.http
            .post(h.url("/v1/auth/oidc"))
            .bearer_auth(&expired_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // e) Algorithm confusion (`alg: none`) -> 401
    let alg_none_jwt = sign_test_rs256_jwt(
        &good_key,
        "gh-key-1",
        "none",
        &serde_json::json!({
            "iss": "https://token.actions.githubusercontent.com",
            "aud": "https://artifacts.forge-ci.com",
            "exp": now + 300,
            "repository": "forge-ci/soldr",
            "repository_owner": "forge-ci",
            "run_id": "987654"
        }),
    );
    assert_eq!(
        h.http
            .post(h.url("/v1/auth/oidc"))
            .bearer_auth(&alg_none_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

/// 20. Pre-first-byte stalled downloader streams live across multi-chunk `POST /v1/upload-chunk`
///     (with delays between chunks) -> idempotent `POST /v1/upload-complete` -> 302 R2 redirect,
///     plus 0-byte chunked upload and scoped auth enforcement.
#[tokio::test]
async fn adv_20_chunked_upload_live_cut_through_and_r2_redirect() {
    let h = TestHarness::start(|_, _| {}).await;
    let payload = deterministic_payload(256 * 1024);
    let expected_sha = sha256_hex(&payload);
    let key = "soldr/2020/1/windows-x64.tar";

    // 1. Register artifact (Pending, 0 bytes written).
    let reg: RegisterResponse = h
        .http
        .post(h.url("/v1/artifacts/register"))
        .json(&RegisterRequest {
            key: key.into(),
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
    assert_eq!(reg.state, ArtifactPhase::Pending);

    // 2. Downloader acquires lease & attaches BEFORE byte 0 is ever written!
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

    let dl_client = h.http.clone();
    let dl_task = tokio::spawn(async move {
        let resp = dl_client.get(&stream_url).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("x-artifact-mode").unwrap(),
            "stream-spool"
        );
        resp.bytes().await.unwrap()
    });

    // Give downloader time to attach and stall before chunk 0 arrives.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 3. Upload 4 sequential 64 KiB chunks with delays between them (mix header and query params).
    let mut offset = 0u64;
    for (idx, chunk) in payload.chunks(64 * 1024).enumerate() {
        let resp = if idx == 1 {
            // Exercise query parameter form (?upload_id=...&offset=...).
            h.http
                .post(h.url(&format!(
                    "/v1/upload-chunk/{key}?upload_id={}&offset={offset}",
                    reg.upload_id
                )))
                .header("content-type", "application/x-tar")
                .body(chunk.to_vec())
                .send()
                .await
                .unwrap()
        } else {
            h.http
                .post(h.url(&format!("/v1/upload-chunk/{key}")))
                .header("x-upload-id", &reg.upload_id)
                .header("x-upload-offset", offset.to_string())
                .header("x-artifact-size", payload.len().to_string())
                .header("x-artifact-sha256", &expected_sha)
                .header("content-type", "application/x-tar")
                .body(chunk.to_vec())
                .send()
                .await
                .unwrap()
        };
        assert_eq!(resp.status(), StatusCode::OK);
        let parsed: UploadChunkResponse = resp.json().await.unwrap();
        offset += chunk.len() as u64;
        assert_eq!(parsed.key, key);
        assert_eq!(parsed.upload_id, reg.upload_id);
        assert_eq!(parsed.written_bytes, offset);
        assert!(!parsed.deduplicated);
        tokio::time::sleep(Duration::from_millis(35)).await;
    }

    // 4. Finalize via POST /v1/upload-complete/{key}.
    let comp_resp = h
        .http
        .post(h.url(&format!("/v1/upload-complete/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .header("x-artifact-sha256", &expected_sha)
        .header("x-artifact-size", payload.len().to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(comp_resp.status(), StatusCode::OK);
    let comp: UploadCompleteResponse = comp_resp.json().await.unwrap();
    assert_eq!(comp.key, key);
    assert_eq!(comp.upload_id, reg.upload_id);
    assert_eq!(comp.state, ArtifactPhase::Ready);
    assert_eq!(comp.size_bytes, payload.len() as u64);
    assert_eq!(comp.sha256, expected_sha);

    // 5. Idempotent second POST /v1/upload-complete returns 200 OK with identical metadata.
    let comp2_resp = h
        .http
        .post(h.url(&format!(
            "/v1/upload-complete/{key}?upload_id={}",
            reg.upload_id
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(comp2_resp.status(), StatusCode::OK);
    let comp2: UploadCompleteResponse = comp2_resp.json().await.unwrap();
    assert_eq!(comp2.sha256, expected_sha);
    assert_eq!(comp2.size_bytes, payload.len() as u64);

    // 6. Verify stalled downloader received byte-exact payload and stalled across chunks.
    let got = tokio::time::timeout(Duration::from_secs(5), dl_task)
        .await
        .expect("stalled downloader timed out")
        .unwrap();
    assert_eq!(got.len(), payload.len());
    assert_eq!(sha256_hex(&got), expected_sha);

    let m = h.state.registry.metrics_snapshot();
    assert_eq!(
        m.uploads_started, 1,
        "uploads_started must increment exactly once"
    );
    assert!(m.reader_stall_waits > 0, "expected reader_stall_waits > 0");
    assert_eq!(m.active_stream_leases, 0);

    for _ in 0..20 {
        if h.spool_file_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(h.spool_file_count(), 0);

    // 7. Subsequent downloader receives 302 R2 redirect!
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
    assert!(loc.contains("r2.test.local/forge-ci-artifacts/soldr/2020/1/windows-x64.tar"));

    // 8. Zero-byte chunked upload works cleanly too (0-byte chunk at offset 0 + upload-complete).
    let empty_key = "soldr/2020/1/empty.bin";
    let empty_sha = sha256_hex(&[]);
    let empty_reg: RegisterResponse = h
        .http
        .post(h.url("/v1/artifacts/register"))
        .json(&RegisterRequest {
            key: empty_key.into(),
            expected_size: Some(0),
            expected_sha256: Some(empty_sha.clone()),
            ttl_secs: Some(600),
            content_type: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let empty_chunk: UploadChunkResponse = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{empty_key}")))
        .header("x-upload-id", &empty_reg.upload_id)
        .header("x-upload-offset", "0")
        .body(Vec::<u8>::new())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(empty_chunk.written_bytes, 0);
    assert!(!empty_chunk.deduplicated);
    let empty_done: UploadCompleteResponse = h
        .http
        .post(h.url(&format!("/v1/upload-complete/{empty_key}")))
        .header("x-upload-id", &empty_reg.upload_id)
        .header("x-artifact-sha256", &empty_sha)
        .header("x-artifact-size", "0")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(empty_done.size_bytes, 0);
    assert_eq!(empty_done.sha256, empty_sha);
    assert_eq!(h.store.get_bytes(empty_key).unwrap(), Vec::<u8>::new());
}

/// 21. Duplicate chunk retry idempotency (`deduplicated: true`), out-of-order positional `pwrite`
///     acceptance (Issue #2) with `409 Conflict` + `expected_offset` on `/v1/upload-complete`
///     when an unclosed gap remains, and oversize `413` cleanup.
#[tokio::test]
async fn adv_21_chunked_upload_dedup_retry_and_offset_mismatch_409() {
    let h = TestHarness::start(|rcfg, _| {
        rcfg.max_artifact_bytes = 256 * 1024;
    })
    .await;
    let payload = deterministic_payload(256 * 1024);
    let expected_sha = sha256_hex(&payload);
    let key = "soldr/2021/1/retry-dedup.tar";

    let reg: RegisterResponse = h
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

    let chunk0 = &payload[0..64 * 1024];
    let chunk1 = &payload[64 * 1024..128 * 1024];
    let chunk2 = &payload[128 * 1024..192 * 1024];
    let chunk3 = &payload[192 * 1024..256 * 1024];

    // Upload chunk 0 and chunk 1.
    let r0: UploadChunkResponse = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .header("x-upload-offset", "0")
        .body(chunk0.to_vec())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r0.written_bytes, 64 * 1024);
    assert!(!r0.deduplicated);

    let r1: UploadChunkResponse = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .header("x-upload-offset", (64 * 1024).to_string())
        .body(chunk1.to_vec())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r1.written_bytes, 128 * 1024);
    assert!(!r1.deduplicated);

    // Duplicate retry of chunk 0 and chunk 1 -> 200 OK with deduplicated == true, no bytes duplicated!
    for (dup_off, dup_bytes) in [(0u64, chunk0), (64 * 1024, chunk1)] {
        let dup_resp = h
            .http
            .post(h.url(&format!("/v1/upload-chunk/{key}")))
            .header("x-upload-id", &reg.upload_id)
            .header("x-upload-offset", dup_off.to_string())
            .body(dup_bytes.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(dup_resp.status(), StatusCode::OK);
        let parsed: UploadChunkResponse = dup_resp.json().await.unwrap();
        assert!(parsed.deduplicated, "retry must report deduplicated=true");
        assert_eq!(parsed.written_bytes, 128 * 1024);
    }

    // Out-of-order chunk 3 (offset 192 KiB > contiguous 128 KiB) is now accepted via positional pwrite,
    // while `written_bytes` stays at the contiguous watermark (128 KiB) until gap [128 KiB, 192 KiB) closes!
    let ooo_resp = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .header("x-upload-offset", (192 * 1024).to_string())
        .body(chunk3.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(ooo_resp.status(), StatusCode::OK);
    let ooo_parsed: UploadChunkResponse = ooo_resp.json().await.unwrap();
    assert!(!ooo_parsed.deduplicated);
    assert_eq!(ooo_parsed.written_bytes, 128 * 1024);

    // Calling `/v1/upload-complete` with an unclosed gap returns 409 Conflict with expected_offset == 128 KiB
    // and keeps the session alive so the client can fill the missing chunk!
    let gap_comp = h
        .http
        .post(h.url(&format!("/v1/upload-complete/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .send()
        .await
        .unwrap();
    assert_eq!(gap_comp.status(), StatusCode::CONFLICT);
    let gap_json: serde_json::Value = gap_comp.json().await.unwrap();
    assert_eq!(gap_json["code"], "offset_mismatch");
    assert_eq!(gap_json["expected_offset"], 128 * 1024);

    // Now upload missing chunk 2 at expected_offset (128 KiB) -> closes gap -> contiguous jumps to 256 KiB!
    let r2: UploadChunkResponse = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .header("x-upload-offset", (128 * 1024).to_string())
        .body(chunk2.to_vec())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r2.written_bytes, 256 * 1024);
    assert!(!r2.deduplicated);

    let comp: UploadCompleteResponse = h
        .http
        .post(h.url(&format!("/v1/upload-complete/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(comp.sha256, expected_sha);
    assert_eq!(h.store.get_bytes(key).unwrap(), payload);

    // Oversize chunked upload exceeding max_artifact_bytes (256 KiB) -> 413 + fail + unlink spool.
    let big_key = "soldr/2021/1/too-big.bin";
    let r_big0 = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{big_key}")))
        .header("x-upload-offset", "0")
        .body(vec![0xAAu8; 200 * 1024])
        .send()
        .await
        .unwrap();
    assert_eq!(r_big0.status(), StatusCode::OK);
    let big_uid = r_big0
        .json::<UploadChunkResponse>()
        .await
        .unwrap()
        .upload_id;

    let r_big1 = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{big_key}")))
        .header("x-upload-id", &big_uid)
        .header("x-upload-offset", (200 * 1024).to_string())
        .body(vec![0xBBu8; 100 * 1024])
        .send()
        .await
        .unwrap();
    assert_eq!(r_big1.status(), StatusCode::PAYLOAD_TOO_LARGE);
    for _ in 0..20 {
        if h.spool_file_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(h.spool_file_count(), 0);
}

/// 22. SHA-256 mismatch on `POST /v1/upload-complete` (`422`) fails entry, wakes stalled readers
///     with an error, never commits to R2, and unlinks spool.
#[tokio::test]
async fn adv_22_chunked_upload_complete_sha256_mismatch_fails_stalled_readers() {
    let h = TestHarness::start(|_, _| {}).await;
    let payload = deterministic_payload(128 * 1024);
    let wrong_sha = "0".repeat(64);
    let key = "soldr/2022/1/corrupt-chunked.tar";

    let reg: RegisterResponse = h
        .http
        .post(h.url("/v1/artifacts/register"))
        .json(&RegisterRequest {
            key: key.into(),
            // Unknown Content-Length forces HTTP/1.1 chunked streaming so readers must wait
            // for `/v1/upload-complete` SHA-256 verification before seeing EOF.
            expected_size: None,
            expected_sha256: Some(wrong_sha.clone()),
            ttl_secs: Some(600),
            content_type: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Upload chunk 0, then attach downloader so it reads chunk 0 and stalls for chunk 1 + complete.
    let r0 = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .header("x-upload-offset", "0")
        .body(payload[..64 * 1024].to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r0.status(), StatusCode::OK);

    let dl_client = h.http.clone();
    let dl_url = h.url(&format!("/v1/artifacts/{key}"));
    let dl_task = tokio::spawn(async move {
        let resp = dl_client.get(&dl_url).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.bytes().await
    });

    tokio::time::sleep(Duration::from_millis(60)).await;

    // Upload chunk 1.
    let r1 = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .header("x-upload-offset", (64 * 1024).to_string())
        .body(payload[64 * 1024..].to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);

    // Finalize -> 422 Unprocessable Entity due to SHA-256 mismatch!
    let comp_resp = h
        .http
        .post(h.url(&format!("/v1/upload-complete/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .header("x-artifact-sha256", &wrong_sha)
        .send()
        .await
        .unwrap();
    assert_eq!(comp_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Stalled downloader MUST wake immediately with an error (never silent EOF!).
    let dl_res = tokio::time::timeout(Duration::from_secs(5), dl_task)
        .await
        .expect("stalled downloader hung after 422 complete!")
        .unwrap();
    assert!(
        dl_res.is_err(),
        "stalled downloader MUST fail when upload-complete fails SHA-256 check"
    );

    assert!(h.store.is_empty());
    for _ in 0..20 {
        if h.spool_file_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(h.spool_file_count(), 0);
}

/// 23. Abandoned chunked upload (chunk 0 sent, uploader disappears) is reaped by dead-man
///     `upload_stall_timeout`, waking stalled readers with an error and cleaning up spool.
#[tokio::test]
async fn adv_23_abandoned_chunked_upload_reaped_by_stall_timeout_wakes_readers() {
    let h = TestHarness::start(|rcfg, jcfg| {
        rcfg.upload_stall_timeout = Duration::from_millis(200);
        jcfg.spool_interval = Duration::from_millis(50);
    })
    .await;
    let _janitor = spawn_background_janitor(h.state.clone());

    let key = "soldr/2023/1/abandoned-chunked.tar";
    let reg: RegisterResponse = h
        .http
        .post(h.url("/v1/artifacts/register"))
        .json(&RegisterRequest {
            key: key.into(),
            expected_size: Some(256 * 1024),
            expected_sha256: None,
            ttl_secs: Some(600),
            content_type: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Upload only chunk 0 (32 KiB) and then vanish!
    let r0 = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .header("x-upload-offset", "0")
        .body(vec![0x55u8; 32 * 1024])
        .send()
        .await
        .unwrap();
    assert_eq!(r0.status(), StatusCode::OK);

    // Downloader attaches, reads chunk 0, and stalls waiting for the rest of the 256 KiB.
    let dl_client = h.http.clone();
    let dl_url = h.url(&format!("/v1/artifacts/{key}"));
    let dl_task = tokio::spawn(async move {
        let resp = dl_client.get(&dl_url).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.bytes().await
    });

    // Dead-man janitor must reap the stalled upload and wake the downloader with an error!
    let dl_res = tokio::time::timeout(Duration::from_secs(3), dl_task)
        .await
        .expect("stalled downloader stayed hung after chunked upload_stall_timeout!")
        .unwrap();
    assert!(
        dl_res.is_err(),
        "downloader must observe stream error when abandoned chunked upload is reaped"
    );

    // Subsequent chunk from the dead uploader gets 410 Gone so clients know to re-register.
    let late_chunk = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .header("x-upload-offset", (32 * 1024).to_string())
        .body(vec![0x66u8; 32 * 1024])
        .send()
        .await
        .unwrap();
    assert_eq!(late_chunk.status(), StatusCode::GONE);

    assert!(h.store.is_empty());
    for _ in 0..20 {
        if h.spool_file_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(h.spool_file_count(), 0);
}

/// 24. Issue #2: Out-of-order concurrent chunks (chunk 2 -> chunk 0 -> chunk 1) stream live
///     to a stalled downloader strictly up to `contiguous_bytes`, verify exact gap-closing SHA-256,
///     reject `/v1/upload-complete` with `409 Conflict` (`expected_offset: contiguous_bytes`) while
///     a gap exists, and handle 4-way parallel pipelined chunks cleanly!
#[tokio::test]
async fn adv_24_out_of_order_concurrent_chunks_stream_live_and_gap_409_on_complete() {
    let h = TestHarness::start(|_, _| {}).await;
    let payload = deterministic_payload(192 * 1024);
    let expected_sha = sha256_hex(&payload);
    let key = "soldr/2024/1/ooo-stream.tar";

    // 1. Register artifact (Pending) and attach stalled downloader BEFORE byte 0.
    let reg: RegisterResponse = h
        .http
        .post(h.url("/v1/artifacts/register"))
        .json(&RegisterRequest {
            key: key.into(),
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

    let dl_client = h.http.clone();
    let dl_url = h.url(&format!("/v1/artifacts/{key}"));
    let (first_chunk_tx, first_chunk_rx) = tokio::sync::oneshot::channel::<usize>();
    let dl_task = tokio::spawn(async move {
        let resp = dl_client.get(&dl_url).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("x-artifact-mode").unwrap(),
            "stream-spool"
        );
        let mut stream = resp.bytes_stream();
        let mut out = Vec::new();
        let mut tx_opt = Some(first_chunk_tx);
        while let Some(item) = stream.next().await {
            let chunk = item.unwrap();
            out.extend_from_slice(&chunk);
            if out.len() >= 64 * 1024 {
                if let Some(tx) = tx_opt.take() {
                    let _ = tx.send(out.len());
                }
            }
        }
        out
    });

    tokio::time::sleep(Duration::from_millis(60)).await;

    let chunk0 = &payload[0..64 * 1024];
    let chunk1 = &payload[64 * 1024..128 * 1024];
    let chunk2 = &payload[128 * 1024..192 * 1024];

    // 2. Send chunk 2 FIRST (out-of-order while Pending)!
    //    Accepted via positional `pwrite`, but `written_bytes` watermark MUST stay at 0!
    let r2: UploadChunkResponse = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .header("x-upload-offset", (128 * 1024).to_string())
        .body(chunk2.to_vec())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r2.written_bytes, 0);
    assert!(!r2.deduplicated);

    // Calling `/v1/upload-complete` with missing prefix [0, 128 KiB) -> 409 with expected_offset == 0.
    let gap0 = h
        .http
        .post(h.url(&format!("/v1/upload-complete/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .send()
        .await
        .unwrap();
    assert_eq!(gap0.status(), StatusCode::CONFLICT);
    let gap0_json: serde_json::Value = gap0.json().await.unwrap();
    assert_eq!(gap0_json["code"], "offset_mismatch");
    assert_eq!(gap0_json["expected_offset"], 0);

    // 3. Send chunk 0 -> contiguous watermark jumps to 64 KiB and wakes stalled downloader immediately!
    let r0: UploadChunkResponse = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .header("x-upload-offset", "0")
        .body(chunk0.to_vec())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r0.written_bytes, 64 * 1024);
    assert!(!r0.deduplicated);

    let first_bytes = tokio::time::timeout(Duration::from_secs(3), first_chunk_rx)
        .await
        .expect("downloader did not wake immediately after chunk 0 arrived")
        .unwrap();
    assert_eq!(first_bytes, 64 * 1024);

    // Calling `/v1/upload-complete` with gap [64 KiB, 128 KiB) -> 409 with expected_offset == 64 KiB.
    let gap1 = h
        .http
        .post(h.url(&format!("/v1/upload-complete/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .send()
        .await
        .unwrap();
    assert_eq!(gap1.status(), StatusCode::CONFLICT);
    let gap1_json: serde_json::Value = gap1.json().await.unwrap();
    assert_eq!(gap1_json["code"], "offset_mismatch");
    assert_eq!(gap1_json["expected_offset"], 64 * 1024);

    // 4. Send chunk 1 -> closes gap! Contiguous jumps straight to 192 KiB, gap-closing SHA-256
    //    hashes [64 KiB..192 KiB), and downloader immediately receives chunks 1 + 2!
    let r1: UploadChunkResponse = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .header("x-upload-offset", (64 * 1024).to_string())
        .body(chunk1.to_vec())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r1.written_bytes, 192 * 1024);
    assert!(!r1.deduplicated);

    // 5. Finalize -> exact SHA-256 & byte-exact download + R2 commit!
    let comp: UploadCompleteResponse = h
        .http
        .post(h.url(&format!("/v1/upload-complete/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .header("x-artifact-sha256", &expected_sha)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(comp.state, ArtifactPhase::Ready);
    assert_eq!(comp.size_bytes, payload.len() as u64);
    assert_eq!(comp.sha256, expected_sha);

    let streamed = tokio::time::timeout(Duration::from_secs(5), dl_task)
        .await
        .expect("downloader timed out")
        .unwrap();
    assert_eq!(streamed, payload);
    assert_eq!(h.store.get_bytes(key).unwrap(), payload);

    // 6. Parallel 4-way pipelined upload: fire all 4 chunks concurrently via tokio::join!
    let par_payload = deterministic_payload(512 * 1024);
    let par_sha = sha256_hex(&par_payload);
    let par_key = "soldr/2024/1/parallel-4way.tar";
    let par_reg: RegisterResponse = h
        .http
        .post(h.url("/v1/artifacts/register"))
        .json(&RegisterRequest {
            key: par_key.into(),
            expected_size: Some(par_payload.len() as u64),
            expected_sha256: Some(par_sha.clone()),
            ttl_secs: Some(600),
            content_type: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let mut futs = Vec::new();
    for i in (0..4usize).rev() {
        let off = i * 128 * 1024;
        let slice = par_payload[off..off + 128 * 1024].to_vec();
        let client = h.http.clone();
        let url = h.url(&format!("/v1/upload-chunk/{par_key}"));
        let uid = par_reg.upload_id.clone();
        futs.push(tokio::spawn(async move {
            let resp = client
                .post(&url)
                .header("x-upload-id", &uid)
                .header("x-upload-offset", off.to_string())
                .body(slice)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }));
    }
    for f in futs {
        f.await.unwrap();
    }

    let par_comp: UploadCompleteResponse = h
        .http
        .post(h.url(&format!("/v1/upload-complete/{par_key}")))
        .header("x-upload-id", &par_reg.upload_id)
        .header("x-artifact-sha256", &par_sha)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(par_comp.sha256, par_sha);
    assert_eq!(h.store.get_bytes(par_key).unwrap(), par_payload);
}

/// 25. Issue #1: Stream-through R2 multipart upload dispatches parts *during* chunk ingest before
///     `/v1/upload-complete`, retries transient `UploadPart` 503s with backoff, cleanly aborts
///     in-progress R2 multipart on `422` SHA-256 mismatch and on dead-man janitor stall timeout!
#[tokio::test]
async fn adv_25_stream_through_r2_multipart_during_ingest_retry_and_abort_on_failure() {
    let h = TestHarness::start(|rcfg, _| {
        rcfg.r2_part_size = 64 * 1024; // 64 KiB parts for fast deterministic testing
        rcfg.r2_max_concurrent_parts = 3;
        rcfg.r2_commit_retries = 3;
        rcfg.r2_commit_retry_backoff = Duration::from_millis(10);
        rcfg.upload_stall_timeout = Duration::from_millis(50);
    })
    .await;

    // 1. 220 KiB payload uploaded in 4 x 55 KiB chunks:
    //    - Parts 1 (0..64K), 2 (64..128K), 3 (128..192K) MUST stream to R2 BEFORE `/v1/upload-complete`!
    //    - Only the 28 KiB tail (part 4) uploads at `/v1/upload-complete`!
    let payload = deterministic_payload(220 * 1024);
    let expected_sha = sha256_hex(&payload);
    let key = "soldr/2025/1/stream-through.tar";

    let reg: RegisterResponse = h
        .http
        .post(h.url("/v1/artifacts/register"))
        .json(&RegisterRequest {
            key: key.into(),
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

    // Chunk 0 (55 KiB < 64 KiB): multipart not yet started.
    let r0 = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .header("x-upload-offset", "0")
        .body(payload[0..55 * 1024].to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r0.status(), StatusCode::OK);
    assert_eq!(h.store.active_multipart_count(), 0);

    // Chunk 1 (55..110 KiB >= 64 KiB): lazily starts R2 multipart and dispatches Part 1 live!
    let r1 = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .header("x-upload-offset", (55 * 1024).to_string())
        .body(payload[55 * 1024..110 * 1024].to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);

    // Verify Part 1 landed in R2 *during* ingest (before `/v1/upload-complete`)!
    for _ in 0..40 {
        if h.store.active_multipart_part_count(key) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(
        h.store.active_multipart_part_count(key),
        1,
        "Part 1 must upload to R2 during chunk ingest before /v1/upload-complete"
    );

    // Inject 2 transient R2 UploadPart 503 errors; stream-through retries must recover!
    h.store.set_fail_next_upload_parts(2);

    // Chunks 2 & 3 bring total to 220 KiB -> Parts 2 & 3 stream to R2 live!
    let r2 = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .header("x-upload-offset", (110 * 1024).to_string())
        .body(payload[110 * 1024..165 * 1024].to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);

    let r3 = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .header("x-upload-offset", (165 * 1024).to_string())
        .body(payload[165 * 1024..220 * 1024].to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::OK);

    // Wait for Parts 1, 2, 3 to finish uploading to R2 BEFORE `/v1/upload-complete`!
    for _ in 0..60 {
        if h.store.active_multipart_part_count(key) >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(
        h.store.active_multipart_part_count(key),
        3,
        "All 3 full 64 KiB parts must upload before /v1/upload-complete"
    );

    // Finalize: uploads only the 28 KiB tail (part 4) and completes multipart!
    let comp_resp = h
        .http
        .post(h.url(&format!("/v1/upload-complete/{key}")))
        .header("x-upload-id", &reg.upload_id)
        .header("x-artifact-sha256", &expected_sha)
        .send()
        .await
        .unwrap();
    assert_eq!(comp_resp.status(), StatusCode::OK);
    let comp: UploadCompleteResponse = comp_resp.json().await.unwrap();
    assert_eq!(comp.state, ArtifactPhase::Ready);
    assert_eq!(comp.size_bytes, payload.len() as u64);
    assert_eq!(comp.sha256, expected_sha);

    assert_eq!(
        h.store.put_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "stream-through multipart must not fall back to single put_file"
    );
    assert_eq!(
        h.store
            .complete_multipart_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    // 4 real parts + 2 injected 503 failures = 6 upload_part attempts total!
    assert_eq!(
        h.store
            .upload_part_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        6
    );
    assert_eq!(h.store.active_multipart_count(), 0);
    assert_eq!(h.store.get_bytes(key).unwrap(), payload);

    // 2. SHA-256 mismatch (`422`) MUST abort the in-progress R2 multipart upload cleanly!
    let bad_key = "soldr/2025/1/corrupt-mp.tar";
    let bad_reg: RegisterResponse = h
        .http
        .post(h.url("/v1/artifacts/register"))
        .json(&RegisterRequest {
            key: bad_key.into(),
            expected_size: Some(128 * 1024),
            expected_sha256: Some("0".repeat(64)),
            ttl_secs: Some(600),
            content_type: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let b0 = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{bad_key}")))
        .header("x-upload-id", &bad_reg.upload_id)
        .header("x-upload-offset", "0")
        .body(vec![0x42u8; 128 * 1024])
        .send()
        .await
        .unwrap();
    assert_eq!(b0.status(), StatusCode::OK);
    assert_eq!(h.store.active_multipart_count(), 1);

    let aborts_before = h
        .store
        .abort_multipart_calls
        .load(std::sync::atomic::Ordering::SeqCst);
    let bad_comp = h
        .http
        .post(h.url(&format!("/v1/upload-complete/{bad_key}")))
        .header("x-upload-id", &bad_reg.upload_id)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_comp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        h.store.active_multipart_count(),
        0,
        "422 mismatch must abort in-progress R2 multipart upload!"
    );
    assert_eq!(
        h.store
            .abort_multipart_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        aborts_before + 1
    );
    assert!(h.store.get_bytes(bad_key).is_none());

    // 3. Dead-man stall timeout in janitor MUST abort abandoned stream-through R2 multipart!
    let stalled_key = "soldr/2025/1/stalled-mp.tar";
    let stalled_reg: RegisterResponse = h
        .http
        .post(h.url("/v1/artifacts/register"))
        .json(&RegisterRequest {
            key: stalled_key.into(),
            expected_size: Some(256 * 1024),
            expected_sha256: None,
            ttl_secs: Some(600),
            content_type: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let s0 = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{stalled_key}")))
        .header("x-upload-id", &stalled_reg.upload_id)
        .header("x-upload-offset", "0")
        .body(vec![0x99u8; 96 * 1024])
        .send()
        .await
        .unwrap();
    assert_eq!(s0.status(), StatusCode::OK);
    assert_eq!(h.store.active_multipart_count(), 1);

    tokio::time::sleep(Duration::from_millis(70)).await;
    let aborts_before_janitor = h
        .store
        .abort_multipart_calls
        .load(std::sync::atomic::Ordering::SeqCst);
    let sweep = h
        .http
        .post(h.url("/v1/admin/janitor/sweep"))
        .json(&SweepRequest {
            dry_run: false,
            include_r2: Some(false),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(sweep.status(), StatusCode::OK);
    assert_eq!(
        h.store.active_multipart_count(),
        0,
        "janitor stall reap must abort in-progress R2 multipart upload!"
    );
    assert_eq!(
        h.store
            .abort_multipart_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        aborts_before_janitor + 1
    );
}

/// 26. Issue #4: Hybrid direct-to-R2 presigned multipart endpoints (`POST /v1/direct-r2/init/{*key}`
///     + `POST /v1/direct-r2/complete/{*key}`):
///     - Small artifacts (`< direct_r2_min_bytes`) fall back to `relay_chunked`.
///     - Artifacts with an active `stream_lease` waiter fall back to `relay_chunked`.
///     - Large artifacts with no waiter upload directly to presigned R2 `UploadPart` URLs with
///       ZERO bytes touching Render spool disk, then complete via HEAD verification to `Ready`!
///     - Auth prefix isolation (`403`) and `max_artifact_bytes` (`413`) are enforced.
#[tokio::test]
async fn adv_26_hybrid_direct_r2_presigned_multipart_and_relay_fallback() {
    let tmp = TempDir::new().unwrap();

    // Spin up a real local mock R2 HTTP server wired directly to `InMemoryObjectStore` so
    // presigned PUT UploadPart URLs upload bytes over HTTP and return real ETags!
    #[derive(serde::Deserialize)]
    struct MockR2Query {
        #[serde(rename = "uploadId")]
        upload_id: Option<String>,
        #[serde(rename = "partNumber")]
        part_number: Option<u32>,
    }

    let r2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r2_addr = r2_listener.local_addr().unwrap();
    let store = Arc::new(InMemoryObjectStore::new(format!(
        "http://{r2_addr}/forge-ci-artifacts"
    )));
    let s_put = store.clone();
    let s_get = store.clone();
    let r2_router = axum::Router::new().route(
        "/forge-ci-artifacts/{*key}",
        axum::routing::put(
            move |axum::extract::Path(key): axum::extract::Path<String>,
                  axum::extract::Query(q): axum::extract::Query<MockR2Query>,
                  body: Bytes| {
                let st = s_put.clone();
                async move {
                    let uid = q.upload_id.expect("uploadId");
                    let pnum = q.part_number.expect("partNumber");
                    let etag = forge_artifacts_core::ObjectStore::upload_part(
                        st.as_ref(),
                        &key,
                        &uid,
                        pnum,
                        body,
                    )
                    .await
                    .unwrap();
                    axum::response::Response::builder()
                        .status(axum::http::StatusCode::OK)
                        .header("etag", etag)
                        .body(axum::body::Body::empty())
                        .unwrap()
                }
            },
        )
        .get(
            move |axum::extract::Path(key): axum::extract::Path<String>| {
                let st = s_get.clone();
                async move {
                    match st.get_bytes(&key) {
                        Some(b) => (axum::http::StatusCode::OK, b),
                        None => (axum::http::StatusCode::NOT_FOUND, Vec::new()),
                    }
                }
            },
        ),
    );
    tokio::spawn(async move {
        let _ = axum::serve(r2_listener, r2_router).await;
    });

    let auth = AuthConfig::from_raw_tokens(vec!["up-tok".into()], vec!["dl-tok".into()], vec![])
        .with_scoped_tokens(vec![ScopedTokenConfig {
            token: "soldr-tok".into(),
            role: Role::Upload,
            key_prefixes: Some(vec!["soldr/".into()]),
            subject: Some("soldr".into()),
        }]);
    let rcfg = RegistryConfig {
        spool_dir: NormalizedPath::new(tmp.path()).join("spool"),
        max_artifact_bytes: 512 * 1024,
        r2_part_size: 64 * 1024,
        direct_r2_min_bytes: 128 * 1024,
        ..Default::default()
    };
    let registry = Arc::new(ArtifactRegistry::new(rcfg, store.clone()).await.unwrap());
    let state = AppState {
        registry,
        auth: Arc::new(auth),
        janitor: JanitorConfig::default(),
    };
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let serve_state = state.clone();
    tokio::spawn(async move {
        let _ = serve_on_listener(srv_listener, serve_state).await;
    });
    let base = format!("http://{srv_addr}");
    let http = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();

    // 1. Auth prefix isolation (`403`) & oversize (`413`) on /v1/direct-r2/init.
    let forbidden = http
        .post(format!("{base}/v1/direct-r2/init/other-repo/1/a.tar"))
        .bearer_auth("soldr-tok")
        .json(&DirectR2InitRequest {
            size_bytes: 200 * 1024,
            sha256: None,
            content_type: None,
            ttl_secs: None,
            restart_upload_id: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let too_big = http
        .post(format!("{base}/v1/direct-r2/init/soldr/1/huge.tar"))
        .bearer_auth("soldr-tok")
        .json(&DirectR2InitRequest {
            size_bytes: 1024 * 1024,
            sha256: None,
            content_type: None,
            ttl_secs: None,
            restart_upload_id: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 2. Small artifact (< direct_r2_min_bytes) returns `relay_chunked`.
    let small_resp: DirectR2InitResponse = http
        .post(format!("{base}/v1/direct-r2/init/soldr/2026/1/small.tar"))
        .bearer_auth("soldr-tok")
        .json(&DirectR2InitRequest {
            size_bytes: 32 * 1024,
            sha256: None,
            content_type: None,
            ttl_secs: None,
            restart_upload_id: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        matches!(small_resp, DirectR2InitResponse::RelayChunked { .. }),
        "small artifact must fall back to relay_chunked"
    );

    // 3. Active `stream_lease` waiter attached -> returns `relay_chunked`!
    let waiter_key = "soldr/2026/1/has-waiter.tar";
    let reg_waiter: RegisterResponse = http
        .post(format!("{base}/v1/artifacts/register"))
        .bearer_auth("soldr-tok")
        .json(&RegisterRequest {
            key: waiter_key.into(),
            expected_size: Some(200 * 1024),
            expected_sha256: None,
            ttl_secs: Some(600),
            content_type: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let lease_waiter: LeaseResponse = http
        .post(format!("{base}/v1/lease/{waiter_key}"))
        .bearer_auth("dl-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(matches!(lease_waiter, LeaseResponse::StreamLease { .. }));

    let waiter_init: DirectR2InitResponse = http
        .post(format!("{base}/v1/direct-r2/init/{waiter_key}"))
        .bearer_auth("soldr-tok")
        .json(&DirectR2InitRequest {
            size_bytes: 200 * 1024,
            sha256: None,
            content_type: None,
            ttl_secs: Some(600),
            restart_upload_id: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    match waiter_init {
        DirectR2InitResponse::RelayChunked { upload_id, .. } => {
            assert_eq!(upload_id.as_deref(), Some(reg_waiter.upload_id.as_str()));
        }
        other => panic!("expected RelayChunked when waiter attached, got {other:?}"),
    }

    // 4. Full direct-to-R2 presigned multipart flow (200 KiB, 4 parts, ZERO bytes touch server spool)!
    let payload = deterministic_payload(200 * 1024);
    let expected_sha = sha256_hex(&payload);
    let direct_key = "soldr/2026/1/direct-upload.tar";

    let init_resp: DirectR2InitResponse = http
        .post(format!("{base}/v1/direct-r2/init/{direct_key}"))
        .bearer_auth("soldr-tok")
        .json(&DirectR2InitRequest {
            size_bytes: payload.len() as u64,
            sha256: Some(expected_sha.clone()),
            content_type: Some("application/x-tar".into()),
            ttl_secs: Some(600),
            restart_upload_id: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let (upload_id, parts) = match init_resp {
        DirectR2InitResponse::DirectR2 {
            upload_id,
            part_size,
            parts,
            ..
        } => {
            assert_eq!(part_size, 64 * 1024);
            assert_eq!(parts.len(), 4);
            (upload_id, parts)
        }
        other => panic!("expected DirectR2, got {other:?}"),
    };

    // Upload all 4 parts concurrently straight to the presigned mock-R2 URLs!
    let mut upload_futs = Vec::new();
    for p in parts {
        let client = http.clone();
        let slice = payload[p.offset as usize..(p.offset + p.size) as usize].to_vec();
        upload_futs.push(tokio::spawn(async move {
            let resp = client.put(&p.url).body(slice).send().await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let etag = resp
                .headers()
                .get("etag")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            DirectR2CompletedPart {
                part_number: p.part_number,
                etag,
            }
        }));
    }
    let mut completed_parts = Vec::new();
    for f in upload_futs {
        completed_parts.push(f.await.unwrap());
    }

    // Verify ZERO spool files were ever created on the server!
    let spool_count = std::fs::read_dir(&state.registry.config.spool_dir)
        .unwrap()
        .count();
    assert_eq!(
        spool_count, 0,
        "direct-R2 must never touch local spool disk"
    );

    // Complete direct-R2 upload -> HEAD verification -> Ready!
    let comp_resp = http
        .post(format!("{base}/v1/direct-r2/complete/{direct_key}"))
        .bearer_auth("soldr-tok")
        .json(&DirectR2CompleteRequest {
            upload_id: upload_id.clone(),
            parts: completed_parts,
            sha256: Some(expected_sha.clone()),
            size_bytes: Some(payload.len() as u64),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(comp_resp.status(), StatusCode::OK);
    let comp: UploadCompleteResponse = comp_resp.json().await.unwrap();
    assert_eq!(comp.state, ArtifactPhase::Ready);
    assert_eq!(comp.size_bytes, payload.len() as u64);
    assert_eq!(comp.sha256, expected_sha);

    // Subsequent GET returns 302 redirect straight to R2 and serves byte-exact payload!
    let get_resp = http
        .get(format!("{base}/v1/artifacts/{direct_key}"))
        .bearer_auth("dl-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::FOUND);
    let r2_loc = get_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let fetched = http
        .get(&r2_loc)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(fetched.as_ref(), payload.as_slice());
    assert_eq!(
        std::fs::read_dir(&state.registry.config.spool_dir)
            .unwrap()
            .count(),
        0
    );
}

/// 27. Issue #9: Global R2 `UploadPart` semaphore caps concurrent in-flight R2 parts across
///     multiple simultaneous chunked uploads, and large frames (> 512 KiB) stream to positional
///     `pwrite` in bounded slices with byte-exact integrity.
#[tokio::test]
async fn adv_27_global_r2_part_semaphore_and_bounded_chunk_streaming() {
    let h = TestHarness::start(|rcfg, _| {
        rcfg.r2_part_size = 64 * 1024;
        rcfg.r2_max_concurrent_parts = 3;
        rcfg.max_global_r2_parts = 2;
    })
    .await;
    h.store.set_upload_part_delay(Duration::from_millis(40));

    // Fire 4 simultaneous chunked uploads (including a >512 KiB single chunk body to exercise
    // bounded slice streaming without allocating a giant `pending` buffer).
    let mut tasks = Vec::new();
    for idx in 0..4usize {
        let client = h.http.clone();
        let base = h.base_url.clone();
        let size = if idx == 0 { 768 * 1024 } else { 256 * 1024 };
        let payload = deterministic_payload(size);
        let expected_sha = sha256_hex(&payload);
        let key = format!("soldr/2027/1/concurrent-{idx}.tar");
        tasks.push(tokio::spawn(async move {
            let reg: RegisterResponse = client
                .post(format!("{base}/v1/artifacts/register"))
                .json(&RegisterRequest {
                    key: key.clone(),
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

            let chunk_resp = client
                .post(format!("{base}/v1/upload-chunk/{key}"))
                .header("x-upload-id", &reg.upload_id)
                .header("x-upload-offset", "0")
                .body(payload.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(chunk_resp.status(), StatusCode::OK);

            let comp_resp = client
                .post(format!("{base}/v1/upload-complete/{key}"))
                .header("x-upload-id", &reg.upload_id)
                .header("x-artifact-sha256", &expected_sha)
                .send()
                .await
                .unwrap();
            assert_eq!(comp_resp.status(), StatusCode::OK);
            let comp: UploadCompleteResponse = comp_resp.json().await.unwrap();
            assert_eq!(comp.sha256, expected_sha);
            assert_eq!(comp.size_bytes, payload.len() as u64);
            (key, payload)
        }));
    }

    for t in tasks {
        let (key, payload) = t.await.unwrap();
        assert_eq!(h.store.get_bytes(&key).unwrap(), payload);
    }

    let peak = h.store.peak_concurrent_upload_parts();
    assert!(
        peak <= 2,
        "global R2 part semaphore must cap concurrent UploadPart calls at 2, observed peak={peak}"
    );
    assert!(
        peak >= 1,
        "expected at least 1 stream-through UploadPart call"
    );
}

/// 28. Issue #9: Terminal (`Ready`/`Failed`) metadata pruning bounds `ArtifactRegistry::entries`
///     without touching active/in-flight entries, and `/v1/admin/summary` + `/metrics` expose
///     `process_rss_bytes` and fire `process_rss_high` warning when RSS > `rss_warn_bytes`.
#[tokio::test]
async fn adv_28_terminal_metadata_pruning_and_process_rss_slo_alerts() {
    let auth = AuthConfig::from_raw_tokens(
        vec!["up-tok".into()],
        vec!["dl-tok".into()],
        vec!["adm-tok".into()],
    );
    let h = TestHarness::start_with_auth(auth, |rcfg, _| {
        rcfg.max_terminal_entries = 3;
        rcfg.terminal_metadata_retention = Duration::from_millis(180);
        rcfg.rss_warn_bytes = 384 * 1024 * 1024;
    })
    .await;

    // Keep 1 Pending and 1 active Uploading entry in-flight — pruning MUST NOT touch either.
    let pending_key = "soldr/2028/1/active-pending.tar";
    let reg_pending = h
        .http
        .post(h.url("/v1/artifacts/register"))
        .bearer_auth("up-tok")
        .json(&RegisterRequest {
            key: pending_key.into(),
            expected_size: Some(4096),
            expected_sha256: None,
            ttl_secs: Some(600),
            content_type: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(reg_pending.status(), StatusCode::CREATED);

    let uploading_key = "soldr/2028/1/active-uploading.tar";
    let chunk0 = h
        .http
        .post(h.url(&format!("/v1/upload-chunk/{uploading_key}")))
        .bearer_auth("up-tok")
        .header("x-upload-offset", "0")
        .body(vec![0xABu8; 4096])
        .send()
        .await
        .unwrap();
    assert_eq!(chunk0.status(), StatusCode::OK);

    // Upload 6 completed artifacts so terminal entries exceed `max_terminal_entries = 3`.
    for i in 0..6usize {
        let key = format!("soldr/2028/1/ready-{i}.tar");
        let resp = h
            .http
            .put(h.url(&format!("/v1/upload/{key}")))
            .bearer_auth("up-tok")
            .body(vec![i as u8; 1024])
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // Wait briefly for async spool unlinks of the 6 completed artifacts
    // (`uploading_key` still holds 1 active spool file), then ensure terminal entries
    // are capped at <= 3 (opportunistic pruning during uploads + explicit prune keeps
    // active entries untouched).
    let unlink_deadline = Instant::now() + Duration::from_millis(100);
    while h.spool_file_count() > 1 && Instant::now() < unlink_deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let _ = h.state.registry.prune_terminal_entries().await;
    {
        let map = h.state.registry.entries.read().await;
        assert!(
            map.contains_key(pending_key),
            "Pending entry must not be pruned"
        );
        assert!(
            map.contains_key(uploading_key),
            "Uploading entry must not be pruned"
        );
        assert_eq!(
            map.len(),
            5,
            "expected 2 active + 3 capped terminal entries, got {}",
            map.len()
        );
    }

    // After retention window elapses, janitor sweep prunes ALL remaining idle terminal entries,
    // leaving only the 2 active in-flight entries!
    tokio::time::sleep(Duration::from_millis(200)).await;
    let sweep_resp = h
        .http
        .post(h.url("/v1/admin/janitor/sweep"))
        .bearer_auth("adm-tok")
        .json(&SweepRequest {
            dry_run: false,
            include_r2: Some(false),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(sweep_resp.status(), StatusCode::OK);
    {
        let map = h.state.registry.entries.read().await;
        assert_eq!(map.len(), 2, "only the 2 active entries should remain");
        assert!(map.contains_key(pending_key));
        assert!(map.contains_key(uploading_key));
    }

    // Pruned `Ready` artifact still transparently hydrates from R2 on GET!
    let hydrated = h
        .http
        .get(h.url("/v1/artifacts/soldr/2028/1/ready-0.tar"))
        .bearer_auth("dl-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(hydrated.status(), StatusCode::FOUND);

    // Check `process_rss_bytes` in /v1/admin/summary and /metrics.
    let summary: AdminSummaryResponse = h
        .http
        .get(h.url("/v1/admin/summary"))
        .bearer_auth("adm-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    #[cfg(target_os = "linux")]
    assert!(
        summary.process_rss_bytes.unwrap_or(0) > 0,
        "Linux /proc/self/statm must populate process_rss_bytes"
    );

    let metrics_txt = h
        .http
        .get(h.url("/metrics"))
        .bearer_auth("dl-tok")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    #[cfg(target_os = "linux")]
    assert!(metrics_txt.contains("forge_artifacts_process_rss_bytes "));

    // Override RSS above `rss_warn_bytes` (384 MiB) -> `process_rss_high` warning alert fires!
    h.state
        .registry
        .stats
        .set_process_rss_override(Some(Some(420 * 1024 * 1024)));
    let degraded: AdminSummaryResponse = h
        .http
        .get(h.url("/v1/admin/summary"))
        .bearer_auth("adm-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(degraded.status, "degraded");
    assert_eq!(degraded.process_rss_bytes, Some(420 * 1024 * 1024));
    assert!(
        degraded
            .alerts
            .iter()
            .any(|a| a.code == "process_rss_high" && a.severity == "warning"),
        "expected process_rss_high warning alert, got {:?}",
        degraded.alerts
    );
    let metrics_override = h
        .http
        .get(h.url("/metrics"))
        .bearer_auth("dl-tok")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics_override.contains("forge_artifacts_process_rss_bytes 440401920"));
}

/// 29. Issue #10: `DELETE /v1/artifacts/prefix/{*prefix}` enforces token scope isolation (`403`
///     on broader or sibling prefixes), minimum 2-segment depth guard (`400` prevents accidental
///     bucket wipes), deletes matching R2 objects + idle entries, and preserves in-flight entries.
#[tokio::test]
async fn adv_29_prefix_purge_auth_isolation_depth_guard_and_reclaim() {
    let oidc_secret = b"prefix-purge-oidc-signing-secret";
    let oidc_cfg = OidcConfig::new(
        oidc_secret.to_vec(),
        None,
        vec!["forge-ci".into()],
        None,
        Some(3600),
    );
    let auth = AuthConfig::from_raw_tokens(
        vec!["global-up".into()],
        vec!["global-dl".into()],
        vec!["global-adm".into()],
    )
    .with_scoped_tokens(vec![ScopedTokenConfig {
        token: "repo-soldr-tok".into(),
        role: Role::Upload,
        key_prefixes: Some(vec!["soldr/".into()]),
        subject: Some("forge-ci/soldr".into()),
    }])
    .with_oidc(OidcExchange::new(oidc_cfg).unwrap());

    let (oidc_run_tok, _) = mint_scoped_token(
        oidc_secret,
        Role::Upload,
        vec!["soldr/12345/".into(), "forge-ci/soldr/12345/".into()],
        "forge-ci/soldr:run/12345".into(),
        3600,
    );

    let h = TestHarness::start_with_auth(auth, |_, _| {}).await;

    // Seed objects across run 12345 (root + sub-prefix), run 99999, and another repo.
    let uploads = [
        ("soldr/12345/a.tar", vec![1u8; 2000]),
        ("soldr/12345/sub/b.tar", vec![2u8; 3000]),
        ("soldr/12345/sub/c.tar", vec![3u8; 1500]),
        ("soldr/99999/keep.tar", vec![4u8; 4000]),
        ("other/12345/keep.tar", vec![5u8; 5000]),
    ];
    for (key, body) in &uploads {
        let resp = h
            .http
            .put(h.url(&format!("/v1/upload/{key}")))
            .bearer_auth("global-up")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // Also keep an active `Pending` entry under `soldr/12345/` — idle-entry removal must leave it safe.
    let inflight_key = "soldr/12345/inflight.tar";
    let reg = h
        .http
        .post(h.url("/v1/artifacts/register"))
        .bearer_auth(&oidc_run_tok)
        .json(&RegisterRequest {
            key: inflight_key.into(),
            expected_size: Some(1024),
            expected_sha256: None,
            ttl_secs: Some(600),
            content_type: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::CREATED);

    // 1. Unauthenticated -> 401; Download-only -> 403.
    assert_eq!(
        h.http
            .delete(h.url("/v1/artifacts/prefix/soldr/12345"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        h.http
            .delete(h.url("/v1/artifacts/prefix/soldr/12345"))
            .bearer_auth("global-dl")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 2. OIDC run-scoped token MUST get 403 on broader prefix (`soldr/`), sibling run (`soldr/99999`),
    //    and another repo (`other/12345`).
    for forbidden_path in [
        "/v1/artifacts/prefix/soldr/",
        "/v1/artifacts/prefix/soldr",
        "/v1/artifacts/prefix/soldr/99999",
        "/v1/artifacts/prefix/soldr/123456",
        "/v1/artifacts/prefix/other/12345",
    ] {
        assert_eq!(
            h.http
                .delete(h.url(forbidden_path))
                .bearer_auth(&oidc_run_tok)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN,
            "OIDC token must receive 403 for {forbidden_path}"
        );
    }

    // 3. Depth guard (`400 Bad Request`) refuses single-segment or empty prefixes even for Admin/repo tokens!
    for broad_path in [
        "/v1/artifacts/prefix",
        "/v1/artifacts/prefix/soldr",
        "/v1/artifacts/prefix/soldr/",
    ] {
        assert_eq!(
            h.http
                .delete(h.url(broad_path))
                .bearer_auth("global-adm")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST,
            "admin must receive 400 depth-guard rejection for {broad_path}"
        );
    }
    assert_eq!(
        h.http
            .delete(h.url("/v1/artifacts/prefix/soldr"))
            .bearer_auth("repo-soldr-tok")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // 4. Traversal prefix (sent over raw TCP so client URL parser does not normalize `..`) -> 400 Bad Request.
    {
        let mut raw = TcpStream::connect(h.addr).await.unwrap();
        let req = format!(
            "DELETE /v1/artifacts/prefix/soldr/12345/../99999 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {oidc_run_tok}\r\nConnection: close\r\n\r\n"
        );
        raw.write_all(req.as_bytes()).await.unwrap();
        let mut resp_buf = Vec::new();
        raw.read_to_end(&mut resp_buf).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_str.starts_with("HTTP/1.1 400"),
            "raw traversal prefix must return 400, got: {resp_str}"
        );
    }
    assert_eq!(
        h.http
            .delete(h.url("/v1/artifacts/prefix/soldr/12345/bad%20space"))
            .bearer_auth(&oidc_run_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // 5. OIDC token purges sub-prefix `soldr/12345/sub` -> deletes 2 objects (4500 bytes).
    let sub_resp = h
        .http
        .delete(h.url("/v1/artifacts/prefix/soldr/12345/sub"))
        .bearer_auth(&oidc_run_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(sub_resp.status(), StatusCode::OK);
    let sub_body: DeletePrefixResponse = sub_resp.json().await.unwrap();
    assert_eq!(sub_body.prefix, "soldr/12345/sub/");
    assert_eq!(sub_body.deleted_r2_objects, 2);
    assert_eq!(sub_body.deleted_entries, 2);
    assert_eq!(sub_body.bytes_reclaimed, 4500);
    assert!(h.store.get_bytes("soldr/12345/sub/b.tar").is_none());
    assert!(h.store.get_bytes("soldr/12345/a.tar").is_some());

    // 6. OIDC token purges run prefix `soldr/12345/` -> deletes remaining `a.tar` (2000 bytes),
    //    preserves active `inflight.tar`, `soldr/99999/keep.tar`, and `other/12345/keep.tar`!
    let run_resp = h
        .http
        .delete(h.url("/v1/artifacts/prefix/soldr/12345/"))
        .bearer_auth(&oidc_run_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(run_resp.status(), StatusCode::OK);
    let run_body: DeletePrefixResponse = run_resp.json().await.unwrap();
    assert_eq!(run_body.prefix, "soldr/12345/");
    assert_eq!(run_body.deleted_r2_objects, 1);
    assert_eq!(run_body.deleted_entries, 1);
    assert_eq!(run_body.bytes_reclaimed, 2000);
    assert!(h.store.get_bytes("soldr/12345/a.tar").is_none());
    assert!(h.store.get_bytes("soldr/99999/keep.tar").is_some());
    assert!(h.store.get_bytes("other/12345/keep.tar").is_some());
    assert!(
        h.state
            .registry
            .entries
            .read()
            .await
            .contains_key(inflight_key),
        "in-flight Pending entry must remain untouched by prefix purge"
    );

    // 7. Single-key DELETE `/v1/artifacts/{*key}` still routes and works cleanly.
    let single_del = h
        .http
        .delete(h.url("/v1/artifacts/soldr/99999/keep.tar"))
        .bearer_auth("repo-soldr-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(single_del.status(), StatusCode::OK);
    assert!(h.store.get_bytes("soldr/99999/keep.tar").is_none());
}

/// 30. Issues #8 + #10: Per-upload TTL via `X-Artifact-Ttl-Secs` header and JSON `ttl_secs`
///     (clamped to `max_ttl_secs`) on `POST /v1/upload-init/{*key}` and `POST /v1/direct-r2/init/{*key}`
///     is persisted into R2 metadata, and direct-R2 counters (`direct_r2_uploads_completed`,
///     `direct_r2_bytes_uploaded`, `direct_r2_fallbacks_to_relay`) are exposed in `ArtifactMetrics`,
///     `GET /v1/admin/summary`, and `GET /metrics`.
#[tokio::test]
async fn adv_30_per_upload_ttl_and_direct_r2_telemetry_counters() {
    #[derive(serde::Deserialize)]
    struct MockR2Q {
        #[serde(rename = "uploadId")]
        upload_id: String,
        #[serde(rename = "partNumber")]
        part_number: u32,
    }

    let tmp = TempDir::new().unwrap();
    let r2_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r2_addr = r2_listener.local_addr().unwrap();
    let store = Arc::new(InMemoryObjectStore::new(format!(
        "http://{r2_addr}/forge-ci-artifacts"
    )));
    let s_put = store.clone();
    let r2_router = axum::Router::new().route(
        "/forge-ci-artifacts/{*key}",
        axum::routing::put(
            move |axum::extract::Path(key): axum::extract::Path<String>,
                  axum::extract::Query(q): axum::extract::Query<MockR2Q>,
                  body: Bytes| {
                let st = s_put.clone();
                async move {
                    let etag = ObjectStore::upload_part(
                        st.as_ref(),
                        &key,
                        &q.upload_id,
                        q.part_number,
                        body,
                    )
                    .await
                    .unwrap();
                    axum::response::Response::builder()
                        .status(axum::http::StatusCode::OK)
                        .header("etag", etag)
                        .body(axum::body::Body::empty())
                        .unwrap()
                }
            },
        ),
    );
    tokio::spawn(async move {
        let _ = axum::serve(r2_listener, r2_router).await;
    });

    let auth = AuthConfig::from_raw_tokens(
        vec!["up-tok".into()],
        vec!["dl-tok".into()],
        vec!["adm-tok".into()],
    );
    let max_ttl = 3600u64;
    let rcfg = RegistryConfig {
        spool_dir: NormalizedPath::new(tmp.path()).join("spool"),
        default_ttl_secs: 1800,
        max_ttl_secs: max_ttl,
        r2_part_size: 64 * 1024,
        direct_r2_min_bytes: 128 * 1024,
        ..Default::default()
    };
    let registry = Arc::new(ArtifactRegistry::new(rcfg, store.clone()).await.unwrap());
    let state = AppState {
        registry,
        auth: Arc::new(auth),
        janitor: JanitorConfig::default(),
    };
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let serve_state = state.clone();
    tokio::spawn(async move {
        let _ = serve_on_listener(srv_listener, serve_state).await;
    });
    let base = format!("http://{srv_addr}");
    let http = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap();

    // 1. POST /v1/upload-init/{*key} with X-Artifact-Ttl-Secs header (empty body) -> persisted to R2!
    let t_before = Utc::now();
    let key_hdr = "soldr/2030/1/init-hdr-ttl.tar";
    let init_hdr_resp = http
        .post(format!("{base}/v1/upload-init/{key_hdr}"))
        .bearer_auth("up-tok")
        .header("x-artifact-ttl-secs", "180")
        .send()
        .await
        .unwrap();
    assert_eq!(init_hdr_resp.status(), StatusCode::CREATED);
    let reg_hdr: RegisterResponse = init_hdr_resp.json().await.unwrap();
    let up_hdr = http
        .post(format!("{base}/v1/upload-chunk/{key_hdr}"))
        .bearer_auth("up-tok")
        .header("x-upload-id", &reg_hdr.upload_id)
        .header("x-upload-offset", "0")
        .body(vec![0x11u8; 4096])
        .send()
        .await
        .unwrap();
    assert_eq!(up_hdr.status(), StatusCode::OK);
    let comp_hdr = http
        .post(format!("{base}/v1/upload-complete/{key_hdr}"))
        .bearer_auth("up-tok")
        .header("x-upload-id", &reg_hdr.upload_id)
        .send()
        .await
        .unwrap();
    assert_eq!(comp_hdr.status(), StatusCode::OK);

    let head_hdr = store.head_object(key_hdr).await.unwrap().unwrap();
    let ttl_hdr_actual = (head_hdr.expires_at.unwrap() - t_before).num_seconds();
    assert!(
        (170..=195).contains(&ttl_hdr_actual),
        "expected ~180s TTL persisted to R2, got {ttl_hdr_actual}s"
    );

    // 2. POST /v1/upload-init/{*key} with excessive JSON ttl_secs -> clamped to max_ttl_secs!
    let key_clamped = "soldr/2030/1/init-clamped-ttl.tar";
    let init_clamped: RegisterResponse = http
        .post(format!("{base}/v1/upload-init/{key_clamped}"))
        .bearer_auth("up-tok")
        .json(&serde_json::json!({ "ttl_secs": 999_999 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let exp_clamped = chrono::DateTime::parse_from_rfc3339(&init_clamped.expires_at)
        .unwrap()
        .with_timezone(&Utc);
    let clamped_secs = (exp_clamped - t_before).num_seconds();
    assert!(
        (3590..=3615).contains(&clamped_secs),
        "expected TTL clamped to max_ttl_secs (3600s), got {clamped_secs}s"
    );

    // 3. Direct-R2 fallback #1: small artifact (< direct_r2_min_bytes).
    let small_fb: DirectR2InitResponse = http
        .post(format!("{base}/v1/direct-r2/init/soldr/2030/1/small.tar"))
        .bearer_auth("up-tok")
        .json(&DirectR2InitRequest {
            size_bytes: 16 * 1024,
            sha256: None,
            content_type: None,
            ttl_secs: None,
            restart_upload_id: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(matches!(
        small_fb,
        DirectR2InitResponse::RelayChunked { .. }
    ));

    // 4. Direct-R2 fallback #2: active stream_lease waiter.
    let waiter_key = "soldr/2030/1/waiter.tar";
    let _ = http
        .post(format!("{base}/v1/upload-init/{waiter_key}"))
        .bearer_auth("up-tok")
        .json(&serde_json::json!({ "expected_size": 160 * 1024 }))
        .send()
        .await
        .unwrap();
    let _ = http
        .post(format!("{base}/v1/lease/{waiter_key}"))
        .bearer_auth("dl-tok")
        .send()
        .await
        .unwrap();
    let waiter_fb: DirectR2InitResponse = http
        .post(format!("{base}/v1/direct-r2/init/{waiter_key}"))
        .bearer_auth("up-tok")
        .json(&DirectR2InitRequest {
            size_bytes: 160 * 1024,
            sha256: None,
            content_type: None,
            ttl_secs: None,
            restart_upload_id: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(matches!(
        waiter_fb,
        DirectR2InitResponse::RelayChunked { .. }
    ));

    // 5. Direct-R2 upload #1 with X-Artifact-Ttl-Secs header (240s) + idempotent second complete!
    let p1 = deterministic_payload(160 * 1024);
    let sha1 = sha256_hex(&p1);
    let d1_key = "soldr/2030/1/direct-hdr-ttl.tar";
    let t_d1 = Utc::now();
    let d1_init: DirectR2InitResponse = http
        .post(format!("{base}/v1/direct-r2/init/{d1_key}"))
        .bearer_auth("up-tok")
        .header("x-artifact-ttl-secs", "240")
        .json(&DirectR2InitRequest {
            size_bytes: p1.len() as u64,
            sha256: Some(sha1.clone()),
            content_type: Some("application/x-tar".into()),
            ttl_secs: None,
            restart_upload_id: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (d1_uid, d1_parts) = match d1_init {
        DirectR2InitResponse::DirectR2 {
            upload_id, parts, ..
        } => (upload_id, parts),
        other => panic!("expected DirectR2, got {other:?}"),
    };
    let mut d1_done_parts = Vec::new();
    for p in d1_parts {
        let slice = p1[p.offset as usize..(p.offset + p.size) as usize].to_vec();
        let r = http.put(&p.url).body(slice).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let etag = r
            .headers()
            .get("etag")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        d1_done_parts.push(DirectR2CompletedPart {
            part_number: p.part_number,
            etag,
        });
    }
    let complete_req = DirectR2CompleteRequest {
        upload_id: d1_uid,
        parts: d1_done_parts,
        sha256: Some(sha1),
        size_bytes: Some(p1.len() as u64),
    };
    assert_eq!(
        http.post(format!("{base}/v1/direct-r2/complete/{d1_key}"))
            .bearer_auth("up-tok")
            .json(&complete_req)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    // Idempotent replay MUST NOT double-count direct_r2_uploads_completed or bytes!
    assert_eq!(
        http.post(format!("{base}/v1/direct-r2/complete/{d1_key}"))
            .bearer_auth("up-tok")
            .json(&complete_req)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let head_d1 = store.head_object(d1_key).await.unwrap().unwrap();
    let d1_ttl_actual = (head_d1.expires_at.unwrap() - t_d1).num_seconds();
    assert!(
        (230..=255).contains(&d1_ttl_actual),
        "expected ~240s header TTL persisted to R2 direct upload, got {d1_ttl_actual}s"
    );

    // 6. Direct-R2 upload #2 with JSON ttl_secs (clamped to max_ttl_secs).
    let p2 = deterministic_payload(140 * 1024);
    let sha2 = sha256_hex(&p2);
    let d2_key = "soldr/2030/1/direct-json-ttl.tar";
    let t_d2 = Utc::now();
    let d2_init: DirectR2InitResponse = http
        .post(format!("{base}/v1/direct-r2/init/{d2_key}"))
        .bearer_auth("up-tok")
        .json(&DirectR2InitRequest {
            size_bytes: p2.len() as u64,
            sha256: Some(sha2.clone()),
            content_type: None,
            ttl_secs: Some(999_999),
            restart_upload_id: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (d2_uid, d2_parts) = match d2_init {
        DirectR2InitResponse::DirectR2 {
            upload_id, parts, ..
        } => (upload_id, parts),
        other => panic!("expected DirectR2, got {other:?}"),
    };
    let mut d2_done_parts = Vec::new();
    for p in d2_parts {
        let slice = p2[p.offset as usize..(p.offset + p.size) as usize].to_vec();
        let r = http.put(&p.url).body(slice).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let etag = r
            .headers()
            .get("etag")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        d2_done_parts.push(DirectR2CompletedPart {
            part_number: p.part_number,
            etag,
        });
    }
    assert_eq!(
        http.post(format!("{base}/v1/direct-r2/complete/{d2_key}"))
            .bearer_auth("up-tok")
            .json(&DirectR2CompleteRequest {
                upload_id: d2_uid,
                parts: d2_done_parts,
                sha256: Some(sha2),
                size_bytes: Some(p2.len() as u64),
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let head_d2 = store.head_object(d2_key).await.unwrap().unwrap();
    let d2_ttl_actual = (head_d2.expires_at.unwrap() - t_d2).num_seconds();
    assert!(
        (3590..=3615).contains(&d2_ttl_actual),
        "expected JSON TTL clamped to 3600s in R2 direct upload, got {d2_ttl_actual}s"
    );

    // 7. Verify Issue #8 direct-R2 counters in ArtifactMetrics, /v1/admin/summary, and /metrics!
    let expected_direct_bytes = (p1.len() + p2.len()) as u64;
    let m = state.registry.metrics_snapshot();
    assert_eq!(m.direct_r2_uploads_completed, 2);
    assert_eq!(m.direct_r2_bytes_uploaded, expected_direct_bytes);
    assert_eq!(m.direct_r2_fallbacks_to_relay, 2);

    let summary: AdminSummaryResponse = http
        .get(format!("{base}/v1/admin/summary"))
        .bearer_auth("adm-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(summary.counters.direct_r2_uploads_completed, 2);
    assert_eq!(
        summary.counters.direct_r2_bytes_uploaded,
        expected_direct_bytes
    );
    assert_eq!(summary.counters.direct_r2_fallbacks_to_relay, 2);

    let metrics_txt = http
        .get(format!("{base}/metrics"))
        .bearer_auth("dl-tok")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics_txt.contains("forge_artifacts_direct_r2_uploads_completed_total 2"));
    assert!(metrics_txt.contains(&format!(
        "forge_artifacts_direct_r2_bytes_uploaded_total {expected_direct_bytes}"
    )));
    assert!(metrics_txt.contains("forge_artifacts_direct_r2_fallbacks_to_relay_total 2"));
}

/// Reproducible benchmark harness comparing (1) sequential chunked + deferred R2 commit,
/// (2) 4-way pipelined positional pwrite + stream-through R2 multipart (#1+#2), and
/// (3) hybrid direct-to-R2 presigned multipart (#4) on a 32 MiB artifact with simulated
/// R2 per-part upload latency (80ms) and WAN RTT (25ms).
///
/// Run with:
/// `cargo test --release -p forge-artifacts-server --test adversarial bench_compare_upload_paths -- --ignored --nocapture`
#[tokio::test]
#[ignore]
async fn bench_compare_upload_paths() {
    let payload_len = 32 * 1024 * 1024; // 32 MiB
    let chunk_size = 4 * 1024 * 1024; // 4 MiB chunks (8 chunks)
    let r2_part_size = 8 * 1024 * 1024; // 8 MiB R2 parts (4 parts)
    let r2_part_delay = Duration::from_millis(80);
    let payload = deterministic_payload(payload_len);
    let sha = sha256_hex(&payload);

    // 1. Simulated v0.3.0 baseline: sequential chunks + deferred R2 commit at /v1/upload-complete
    //    (r2_part_size set > payload so multipart doesn't start early; put_delay = 4 * 80ms = 320ms).
    let h_base = TestHarness::start(|rcfg, _| {
        rcfg.r2_part_size = 64 * 1024 * 1024; // defer R2 upload to /v1/upload-complete
    })
    .await;
    h_base.store.set_put_delay(r2_part_delay * 4);
    let t0 = Instant::now();
    let reg_b: RegisterResponse = h_base
        .http
        .post(h_base.url("/v1/artifacts/register"))
        .json(&RegisterRequest {
            key: "bench/base.tar".into(),
            expected_size: Some(payload_len as u64),
            expected_sha256: Some(sha.clone()),
            ttl_secs: Some(600),
            content_type: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for (idx, chunk) in payload.chunks(chunk_size).enumerate() {
        let off = idx * chunk_size;
        tokio::time::sleep(Duration::from_millis(25)).await; // simulated WAN RTT
        let r = h_base
            .http
            .post(h_base.url("/v1/upload-chunk/bench/base.tar"))
            .header("x-upload-id", &reg_b.upload_id)
            .header("x-upload-offset", off.to_string())
            .body(chunk.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
    let t_before_comp_b = t0.elapsed();
    let c_b = h_base
        .http
        .post(h_base.url("/v1/upload-complete/bench/base.tar"))
        .header("x-upload-id", &reg_b.upload_id)
        .send()
        .await
        .unwrap();
    assert_eq!(c_b.status(), StatusCode::OK);
    let base_total = t0.elapsed();
    let base_complete_tail = base_total - t_before_comp_b;

    // 2. v0.4.0 pipelined 4-way concurrent pwrite + stream-through R2 multipart (#1 + #2).
    let h_pipe = TestHarness::start(|rcfg, _| {
        rcfg.r2_part_size = r2_part_size;
        rcfg.r2_max_concurrent_parts = 3;
    })
    .await;
    h_pipe.store.set_upload_part_delay(r2_part_delay);
    let t1 = Instant::now();
    let reg_p: RegisterResponse = h_pipe
        .http
        .post(h_pipe.url("/v1/artifacts/register"))
        .json(&RegisterRequest {
            key: "bench/pipe.tar".into(),
            expected_size: Some(payload_len as u64),
            expected_sha256: Some(sha.clone()),
            ttl_secs: Some(600),
            content_type: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sem = Arc::new(tokio::sync::Semaphore::new(4));
    let mut futs = Vec::new();
    for (idx, chunk) in payload.chunks(chunk_size).enumerate() {
        let permit = sem.clone().acquire_owned().await.unwrap();
        let off = idx * chunk_size;
        let data = chunk.to_vec();
        let client = h_pipe.http.clone();
        let url = h_pipe.url("/v1/upload-chunk/bench/pipe.tar");
        let uid = reg_p.upload_id.clone();
        futs.push(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await; // simulated WAN RTT
            let r = client
                .post(&url)
                .header("x-upload-id", &uid)
                .header("x-upload-offset", off.to_string())
                .body(data)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            drop(permit);
        }));
    }
    for f in futs {
        f.await.unwrap();
    }
    let t_before_comp_p = t1.elapsed();
    let c_p = h_pipe
        .http
        .post(h_pipe.url("/v1/upload-complete/bench/pipe.tar"))
        .header("x-upload-id", &reg_p.upload_id)
        .send()
        .await
        .unwrap();
    assert_eq!(c_p.status(), StatusCode::OK);
    let pipe_total = t1.elapsed();
    let pipe_complete_tail = pipe_total - t_before_comp_p;

    // 3. v0.4.0 hybrid direct-to-R2 presigned multipart (#4): 4 concurrent 8 MiB parts directly to R2.
    #[derive(serde::Deserialize)]
    struct BenchR2Q {
        #[serde(rename = "uploadId")]
        upload_id: String,
        #[serde(rename = "partNumber")]
        part_number: u32,
    }
    let r2_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r2_a = r2_l.local_addr().unwrap();
    let d_store = Arc::new(InMemoryObjectStore::new(format!(
        "http://{r2_a}/forge-ci-artifacts"
    )));
    d_store.set_upload_part_delay(r2_part_delay);
    let ds_put = d_store.clone();
    let r2_r = axum::Router::new()
        .route(
            "/forge-ci-artifacts/{*key}",
            axum::routing::put(
                move |axum::extract::Path(key): axum::extract::Path<String>,
                      axum::extract::Query(q): axum::extract::Query<BenchR2Q>,
                      body: Bytes| {
                    let st = ds_put.clone();
                    async move {
                        let etag = forge_artifacts_core::ObjectStore::upload_part(
                            st.as_ref(),
                            &key,
                            &q.upload_id,
                            q.part_number,
                            body,
                        )
                        .await
                        .unwrap();
                        axum::response::Response::builder()
                            .status(axum::http::StatusCode::OK)
                            .header("etag", etag)
                            .body(axum::body::Body::empty())
                            .unwrap()
                    }
                },
            ),
        )
        .layer(axum::extract::DefaultBodyLimit::disable());
    tokio::spawn(async move {
        let _ = axum::serve(r2_l, r2_r).await;
    });
    let tmp = TempDir::new().unwrap();
    let d_reg = Arc::new(
        ArtifactRegistry::new(
            RegistryConfig {
                spool_dir: NormalizedPath::new(tmp.path()).join("spool"),
                r2_part_size,
                direct_r2_min_bytes: r2_part_size,
                ..Default::default()
            },
            d_store.clone(),
        )
        .await
        .unwrap(),
    );
    let d_state = AppState {
        registry: d_reg,
        auth: Arc::new(AuthConfig::open_for_tests()),
        janitor: JanitorConfig::default(),
    };
    let s_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s_a = s_l.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_on_listener(s_l, d_state).await;
    });
    let d_base = format!("http://{s_a}");
    let t2 = Instant::now();
    let init: DirectR2InitResponse = h_base
        .http
        .post(format!("{d_base}/v1/direct-r2/init/bench/direct.tar"))
        .json(&DirectR2InitRequest {
            size_bytes: payload_len as u64,
            sha256: Some(sha.clone()),
            content_type: None,
            ttl_secs: Some(600),
            restart_upload_id: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (uid, parts) = match init {
        DirectR2InitResponse::DirectR2 {
            upload_id, parts, ..
        } => (upload_id, parts),
        other => panic!("expected DirectR2, got {other:?}"),
    };
    let mut dfuts = Vec::new();
    for p in parts {
        let client = h_base.http.clone();
        let slice = payload[p.offset as usize..(p.offset + p.size) as usize].to_vec();
        dfuts.push(tokio::spawn(async move {
            let r = client.put(&p.url).body(slice).send().await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            let etag = r
                .headers()
                .get("etag")
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            DirectR2CompletedPart {
                part_number: p.part_number,
                etag,
            }
        }));
    }
    let mut cparts = Vec::new();
    for f in dfuts {
        cparts.push(f.await.unwrap());
    }
    let t_before_comp_d = t2.elapsed();
    let c_d = h_base
        .http
        .post(format!("{d_base}/v1/direct-r2/complete/bench/direct.tar"))
        .json(&DirectR2CompleteRequest {
            upload_id: uid,
            parts: cparts,
            sha256: Some(sha),
            size_bytes: Some(payload_len as u64),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(c_d.status(), StatusCode::OK);
    let direct_total = t2.elapsed();
    let direct_complete_tail = direct_total - t_before_comp_d;

    eprintln!("=== 32 MiB Upload Path Benchmark (80ms/part R2 latency, 25ms WAN RTT) ===");
    eprintln!(
        "1. Baseline sequential + deferred R2 : total={:?}, complete_tail={:?}, spool_bytes={}",
        base_total, base_complete_tail, payload_len
    );
    eprintln!(
        "2. Pipelined 4x + stream-through R2  : total={:?}, complete_tail={:?}, spool_bytes={}",
        pipe_total, pipe_complete_tail, payload_len
    );
    eprintln!(
        "3. Direct-to-R2 presigned multipart  : total={:?}, complete_tail={:?}, spool_bytes=0",
        direct_total, direct_complete_tail
    );
}

fn tokio_stream_from_mpsc(
    mut rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
) -> impl futures::Stream<Item = Result<Bytes, std::io::Error>> + Send {
    futures::stream::poll_fn(move |cx| rx.poll_recv(cx))
}
