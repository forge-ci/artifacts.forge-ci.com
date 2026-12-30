use super::*;
use crate::observer::{ArtifactPin, PieceObserver, VerifiedPiece};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

const REPO: &str = "forge-ci/sample";
const KEY: &str = "sample/layer.tar";

fn mapping(data: &[u8], stride: usize) -> (ArtifactPin, String, Vec<[u8; 32]>) {
    let hashes: Vec<_> = data
        .chunks(stride)
        .map(|p| *blake3::hash(p).as_bytes())
        .collect();
    let mut raw = b"soldr-chunk-merkle-v1\0".to_vec();
    raw.extend_from_slice(&(stride as u64).to_le_bytes());
    for (i, bytes) in data.chunks(stride).enumerate() {
        raw.extend_from_slice(&(i as u32).to_le_bytes());
        for _ in 0..2 {
            raw.extend_from_slice(hex::encode(hashes[i]).as_bytes());
            raw.push(0);
        }
        for _ in 0..2 {
            raw.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        }
    }
    let header = format!(
        r#"{{"schema_version":1,"repo":"{REPO}","chunks_merkle_root":"{}"}}"#,
        blake3::hash(&raw)
    );
    let pin = ArtifactPin {
        repo: REPO.into(),
        key: KEY.into(),
        size: data.len() as u64,
        sha256: Sha256::digest(data).into(),
        block_id: *blake3::hash(format!("soldr-cache-block-v1\0{header}").as_bytes()).as_bytes(),
    };
    (pin, header, hashes)
}

#[test]
fn checks_soldr_fixture_and_rejects_mismatched_mapping() {
    // soldr cache dag seal, 6 literal bytes "sample" at the default stride.
    let (mut pin, _, mut hashes) = mapping(b"sample", 4 << 20);
    let header = r#"{"schema_version":1,"parent_block_ids":[],"compat_key":"test","repo":"forge-ci/sample","branch":"main","git_commit":"abc","git_tree_id":"","toolchain_hash":"","target_triple":"x86_64-unknown-linux-gnu","profile":"dev","build_dir_layout":"new_layout","lockfile_hash":"","feature_set":"","dylint_driver_abi":"","codegen_env":"","chunks_merkle_root":"1ca5d02b736b25c54351502b0585c61cab8f99ee2b3c010f2c8f94d7d7b1efa4","tree_manifest_blake3":"15d61c69cbe868bcde776d350a56102fd8128d40415a8fefa508a53e9b8bf6d9"}"#;
    pin.block_id = hex::decode("a089d3a71fcd17bd0ce6ae079b2afdc2d637cd2985eef0f4e2644dd22e0e24c0")
        .unwrap()
        .try_into()
        .unwrap();
    assert!(PieceObserver::new(pin.clone(), header, 4 << 20, hashes.clone()).is_ok());
    assert!(PieceObserver::new(pin.clone(), header, 0, hashes.clone()).is_err());
    hashes[0][1] ^= 1;
    assert!(PieceObserver::new(pin.clone(), header, 4 << 20, hashes.clone()).is_err());
    hashes[0][1] ^= 1;
    pin.size += 1;
    assert!(PieceObserver::new(pin.clone(), header, 4 << 20, hashes.clone()).is_err());
    pin.size -= 1;
    pin.repo = "other/repo".into();
    assert!(PieceObserver::new(pin.clone(), header, 4 << 20, hashes.clone()).is_err());
    pin.repo = REPO.into();
    pin.block_id[0] ^= 1;
    assert!(PieceObserver::new(pin, header, 4 << 20, hashes).is_err());
}

async fn observed(
    tmp: &TempDir,
    data: &[u8],
    stride: usize,
) -> (DaemonState, mpsc::Receiver<VerifiedPiece>) {
    let (pin, header, hashes) = mapping(data, stride);
    let (observer, rx) = PieceObserver::new(pin, &header, stride, hashes).unwrap();
    let mut config = DaemonConfig::new("http://127.0.0.1:1", "", tmp.path().into());
    config.r2_get_initial_backoff = Duration::from_millis(1);
    config.local_cache_max_bytes = 0;
    let state = DaemonState::new(config).await.unwrap();
    (state.with_piece_observer(observer), rx)
}

async fn get_request(listener: &TcpListener) -> (tokio::net::TcpStream, String) {
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut buf = Vec::new();
    while !buf.ends_with(b"\r\n\r\n") {
        buf.push(socket.read_u8().await.unwrap());
        assert!(buf.len() < 8192);
    }
    (socket, String::from_utf8(buf).unwrap().to_ascii_lowercase())
}

async fn resume_case(data: Vec<u8>, ignore_range: bool) {
    let tmp = TempDir::new().unwrap();
    let stride = data.len().div_ceil(2);
    let (state, mut observer) = observed(&tmp, &data, stride).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let req = ReadThroughRequest {
        url: format!("http://{}/obj", listener.local_addr().unwrap()),
        expected_sha256: Some(hex::encode(Sha256::digest(&data))),
        expected_size: Some(data.len() as u64),
    };
    let (tx, rx) = watch::channel(InFlightState::Pending);
    let task = tokio::spawn(run_read_through_leader(state.clone(), KEY.into(), req, tx));
    let total = data.len();
    let (mut socket, _) = get_request(&listener).await;
    socket
        .write_all(
            format!("HTTP/1.1 200 OK\r\ncontent-length: {total}\r\nconnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let cut = stride + 1;
    socket.write_all(&data[..cut]).await.unwrap();
    let first = observer.recv().await.unwrap();
    assert_eq!(first.index, 0);
    assert_eq!(&first.bytes[..], &data[..stride]);
    assert!(state.open_local_blob(KEY).await.is_none());
    assert!(matches!(*rx.borrow(), InFlightState::Pending));
    drop(socket);
    let (mut socket, headers) = get_request(&listener).await;
    assert!(headers.contains(&format!("range: bytes={cut}-")));
    let (status, from) = if ignore_range {
        ("200 OK".to_owned(), 0)
    } else {
        (
            format!(
                "206 Partial Content\r\ncontent-range: bytes {cut}-{}/{total}",
                total - 1
            ),
            cut,
        )
    };
    socket
        .write_all(
            format!(
                "HTTP/1.1 {status}\r\ncontent-length: {}\r\n\r\n",
                total - from
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    socket.write_all(&data[from..]).await.unwrap();
    task.await.unwrap();
    let last = observer.try_recv().unwrap();
    assert_eq!(last.index, 1);
    assert_eq!(&last.bytes[..], &data[stride..]);
    assert!(observer.try_recv().is_err());
    let InFlightState::Ready(result) = rx.borrow().clone() else {
        panic!("leader failed")
    };
    assert_eq!(std::fs::read(&result.path).unwrap(), data);
    drop(rx);
    let path = result.path.clone();
    drop(result);
    assert!(!path.exists());
    assert_eq!(&first.bytes[..], &data[..stride]);
}

#[tokio::test]
async fn verified_prefix_before_completion_range_and_restart() {
    tokio::time::timeout(Duration::from_secs(4), async {
        resume_case(b"abcdefghijklmno".to_vec(), false).await;
        resume_case(
            zstd::encode_all(&b"compressed bytes compressed bytes"[..], 1).unwrap(),
            true,
        )
        .await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn truncated_upload_never_publishes_partial_cache_hit() {
    let tmp = TempDir::new().unwrap();
    let (state, mut rx) = observed(&tmp, b"abcdefgh", 4).await;
    let (release, pause) = oneshot::channel::<()>();
    let stream = futures::stream::once(async {
        Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"abcdef"))
    })
    .chain(futures::stream::once(async move {
        pause.await.unwrap();
        Err(std::io::Error::other("cancelled"))
    }));
    let upload = state.accept_stream_handoff(
        KEY,
        Some(8),
        None,
        None,
        UploadPriority::Normal,
        Body::from_stream(stream),
    );
    let consume = async {
        let first = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&first.bytes[..], b"abcd");
        assert!(state.open_local_blob(KEY).await.is_none());
        release.send(()).unwrap();
    };
    let (result, _) = tokio::join!(upload, consume);
    assert!(result.is_err());
    assert!(rx.try_recv().is_err());
    assert!(state.open_local_blob(KEY).await.is_none());
    assert!(!std::fs::read_dir(tmp.path())
        .unwrap()
        .flatten()
        .any(|f| f.path().extension().is_some_and(|ext| ext == "blob")));
}

#[test]
fn transfer_refuses_unpinned_requests_corruption_and_backpressure() {
    let data = b"abcdefghijklmnop";
    let (pin, header, hashes) = mapping(data, 4);
    let sha = hex::encode(pin.sha256);
    let (observer, mut rx) = PieceObserver::new(pin, &header, 4, hashes).unwrap();
    assert!(observer.download(KEY, None, Some(&sha)).is_none());
    assert!(observer.download(KEY, Some(15), Some(&sha)).is_none());
    assert!(observer.download(KEY, Some(16), None).is_none());
    assert!(observer
        .download(KEY, Some(16), Some(&"0".repeat(64)))
        .is_none());
    assert!(observer
        .download("other/layer.tar", Some(16), Some(&sha))
        .is_none());
    let mut transfer = observer.download(KEY, Some(16), Some(&sha)).unwrap();
    assert!(observer.stream(KEY, Some(16)).is_none());
    transfer.push(0, b"Xbcdefgh");
    assert!(rx.try_recv().is_err());
    drop(transfer);
    let mut next = observer.stream(KEY, Some(16)).unwrap();
    next.push(0, data);
    assert_eq!(rx.len(), 2);
    drop(rx);
    drop(next);
    assert!(observer.stream(KEY, Some(16)).is_none());
}

#[tokio::test]
async fn leader_digest_failure_preserves_only_previously_verified_pieces() {
    let tmp = TempDir::new().unwrap();
    let data = b"abcdefgh";
    let (state, mut observer) = observed(&tmp, data, 4).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let req = ReadThroughRequest {
        url: format!("http://{}/obj", listener.local_addr().unwrap()),
        expected_sha256: Some(hex::encode(Sha256::digest(data))),
        expected_size: Some(data.len() as u64),
    };
    let (tx, rx) = watch::channel(InFlightState::Pending);
    let task = tokio::spawn(run_read_through_leader(state.clone(), KEY.into(), req, tx));
    let (mut socket, _) = get_request(&listener).await;
    socket
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\n\r\nabcdXXXX")
        .await
        .unwrap();
    task.await.unwrap();
    assert!(matches!(*rx.borrow(), InFlightState::Failed(_)));
    assert_eq!(&observer.try_recv().unwrap().bytes[..], b"abcd");
    assert!(observer.try_recv().is_err());
    assert!(state.open_local_blob(KEY).await.is_none());
    assert!(!std::fs::read_dir(tmp.path().join("cache"))
        .unwrap()
        .flatten()
        .any(|f| f.path().extension().is_some_and(|ext| ext == "part")));
}

#[test]
#[ignore = "manual copy and hashing cost on a single thread"]
fn measure_piece_handoff() {
    fn cpu_ns() -> Option<u64> {
        std::fs::read_to_string("/proc/thread-self/schedstat")
            .ok()?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    }
    let payload = vec![17; 32 << 20];
    let (pin, header, hashes) = mapping(&payload, 4 << 20);
    let (observer, mut rx) = PieceObserver::new(pin, &header, 4 << 20, hashes).unwrap();
    for _ in 0..5 {
        for enabled in [false, true] {
            let mut transfer =
                enabled.then(|| observer.stream(KEY, Some(payload.len() as u64)).unwrap());
            let mut sha = Sha256::new();
            let start_cpu = cpu_ns();
            let start = Instant::now();
            let mut count = 0;
            for (i, buf) in payload.chunks(65536).enumerate() {
                sha.update(buf);
                if let Some(t) = &mut transfer {
                    t.push((i * 65536) as u64, buf);
                    if let Ok(piece) = rx.try_recv() {
                        count += piece.bytes.len();
                    }
                }
            }
            std::hint::black_box(sha.finalize());
            let elapsed = start.elapsed();
            let cpu = start_cpu
                .zip(cpu_ns())
                .map(|(before, after)| Duration::from_nanos(after - before));
            assert_eq!(count, if enabled { payload.len() } else { 0 });
            println!("enabled={enabled} elapsed={elapsed:?} cpu={cpu:?}");
        }
    }
}

#[tokio::test]
async fn job_cannot_install_a_mapping_for_another_object() {
    let tmp = TempDir::new().unwrap();
    let (state, mut observer) = observed(&tmp, b"abcdefgh", 4).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data = b"abcdXXXX";
    let (pin, header, hashes) = mapping(data, 4);
    let req: ReadThroughRequest = serde_json::from_value(serde_json::json!({
        "url":format!("http://{}/obj",listener.local_addr().unwrap()),
        "expected_sha256":hex::encode(pin.sha256),"expected_size":data.len(),
        "observer":{"header":header,"block_id":pin.block_id,"hashes":hashes}
    }))
    .unwrap();
    let (tx, rx) = watch::channel(InFlightState::Pending);
    let task = tokio::spawn(run_read_through_leader(state, KEY.into(), req, tx));
    let (mut socket, _) = get_request(&listener).await;
    socket
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\n\r\nabcdXXXX")
        .await
        .unwrap();
    task.await.unwrap();
    assert!(matches!(*rx.borrow(), InFlightState::Ready(_)));
    assert!(observer.try_recv().is_err());
}
