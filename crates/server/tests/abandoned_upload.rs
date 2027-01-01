//! soldr run 53125980816: a handoff left its key half-open, every retry got
//! 409 and the consumer waited on a session nobody was going to finish.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::mpsc;

use forge_artifacts_core::memory_store::InMemoryObjectStore;
use forge_artifacts_core::{
    ArtifactRegistry, AuthConfig, DirectR2InitRequest, DirectR2InitResponse, JanitorConfig,
    ObjectStore, RegistryConfig,
};
use forge_artifacts_server::{serve_on_listener, AppState};
use reqwest::{Client, StatusCode};
use tempfile::TempDir;
use tokio::net::TcpListener;

fn tokio_stream_from_mpsc(
    mut rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
) -> impl futures::Stream<Item = Result<Bytes, std::io::Error>> + Send {
    futures::stream::poll_fn(move |cx| rx.poll_recv(cx))
}

const SIZE: u64 = 200 * 1024;
const SHA: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
const KEY: &str = "soldr/1/1/replay.tar";

struct Server {
    _tmp: TempDir,
    base: String,
    store: Arc<InMemoryObjectStore>,
    http: Client,
}

async fn server() -> Server {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(InMemoryObjectStore::new("https://r2.test.local/b"));
    let config = RegistryConfig {
        spool_dir: tmp.path().join("spool"),
        r2_part_size: 64 * 1024,
        direct_r2_min_bytes: 128 * 1024,
        abandoned_upload_after: Duration::from_millis(200),
        ..Default::default()
    };
    let state = AppState {
        registry: Arc::new(ArtifactRegistry::new(config, store.clone()).await.unwrap()),
        auth: Arc::new(AuthConfig::from_raw_tokens(
            vec!["up".into()],
            vec!["dl".into()],
            vec![],
        )),
        janitor: JanitorConfig::default(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = serve_on_listener(listener, state).await;
    });
    Server {
        _tmp: tmp,
        base,
        store,
        http: Client::new(),
    }
}

impl Server {
    async fn init(&self) -> reqwest::Response {
        self.http
            .post(format!("{}/v1/direct-r2/init/{KEY}", self.base))
            .bearer_auth("up")
            .json(&DirectR2InitRequest {
                size_bytes: SIZE,
                sha256: Some(SHA.into()),
                content_type: None,
                ttl_secs: None,
                restart_upload_id: None,
            })
            .send()
            .await
            .unwrap()
    }

    async fn lease(&self, key: &str) -> StatusCode {
        self.http
            .post(format!("{}/v1/lease/{key}", self.base))
            .bearer_auth("dl")
            .send()
            .await
            .unwrap()
            .status()
    }
}

#[tokio::test]
async fn reinit_by_the_same_uploader_replaces_its_abandoned_session() {
    let server = server().await;
    assert_eq!(server.init().await.status(), StatusCode::OK);
    // The uploader never learned the upload_id (or lost it), so it cannot abort.
    assert_eq!(server.init().await.status(), StatusCode::OK);
    assert_eq!(server.store.active_multipart_count(), 1);
}

#[tokio::test]
async fn a_client_that_hangs_up_during_complete_does_not_strand_the_key() {
    let server = server().await;
    let DirectR2InitResponse::DirectR2 {
        upload_id,
        r2_upload_id,
        parts,
        ..
    } = server.init().await.json().await.unwrap()
    else {
        panic!("expected a direct-to-R2 session");
    };
    let mut done = Vec::new();
    for part in parts {
        let body = vec![0u8; part.size as usize];
        let etag = server
            .store
            .upload_part(KEY, &r2_upload_id, part.part_number, body.into())
            .await
            .unwrap();
        done.push(forge_artifacts_core::DirectR2CompletedPart {
            part_number: part.part_number,
            etag,
        });
    }
    server.store.set_put_delay(Duration::from_millis(500));
    let gave_up = server
        .http
        .post(format!("{}/v1/direct-r2/complete/{KEY}", server.base))
        .bearer_auth("up")
        .timeout(Duration::from_millis(100))
        .json(&forge_artifacts_core::DirectR2CompleteRequest {
            upload_id,
            parts: done,
            sha256: Some(SHA.into()),
            size_bytes: Some(SIZE),
        })
        .send()
        .await;
    assert!(gave_up.unwrap_err().is_timeout());
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_eq!(server.lease(KEY).await, StatusCode::OK);
}

#[tokio::test]
async fn a_relay_upload_that_stops_sending_answers_410() {
    let server = server().await;
    let key = "soldr/1/1/small.tar";
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let http = server.http.clone();
    let url = format!("{}/v1/upload/{key}", server.base);
    let upload = tokio::spawn(async move {
        let body = reqwest::Body::wrap_stream(tokio_stream_from_mpsc(rx));
        http.put(url).bearer_auth("up").body(body).send().await
    });
    tx.send(Ok(Bytes::from_static(b"first bytes")))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(server.lease(key).await, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(server.lease(key).await, StatusCode::GONE);
    upload.abort();
}
