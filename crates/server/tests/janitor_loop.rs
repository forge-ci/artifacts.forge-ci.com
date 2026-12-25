//! The background janitor loop (issue #25).

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use forge_artifacts_core::memory_store::InMemoryObjectStore;
use forge_artifacts_core::{
    run_janitor_sweep, ArtifactPhase, ArtifactRegistry, AuthConfig, JanitorConfig, RegistryConfig,
};
use forge_artifacts_server::{serve_on_listener, spawn_background_janitor, AppState};

#[tokio::test]
async fn spool_sweeps_continue_while_the_r2_pass_hangs() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemoryObjectStore::default());
    store.set_list_delay(Duration::from_secs(3600));
    let config = RegistryConfig {
        spool_dir: dir.path().to_path_buf(),
        pending_timeout: Duration::from_millis(50),
        ..Default::default()
    };
    let registry = Arc::new(ArtifactRegistry::new(config, store).await.unwrap());
    let _janitor = spawn_background_janitor(AppState {
        registry: registry.clone(),
        auth: Arc::new(AuthConfig::from_csv_env(None, None, None)),
        janitor: JanitorConfig {
            spool_interval: Duration::from_millis(50),
            r2_interval: Duration::from_millis(10),
            ..Default::default()
        },
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let entry = registry
        .register("repo/run/a.tar", None, None, None, None)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let phase = entry.state.lock().unwrap().phase;
    assert_eq!(phase, ArtifactPhase::Failed, "spool sweep is stuck");
}

#[tokio::test]
async fn r2_pass_outcome_is_visible_in_summary_and_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemoryObjectStore::default());
    let config = RegistryConfig {
        spool_dir: dir.path().to_path_buf(),
        ..Default::default()
    };
    let registry = Arc::new(ArtifactRegistry::new(config, store.clone()).await.unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(serve_on_listener(
        listener,
        AppState {
            registry: registry.clone(),
            auth: Arc::new(AuthConfig::open_for_tests()),
            janitor: JanitorConfig::default(),
        },
    ));
    let get = |path: &'static str| {
        let url = format!("{base}{path}");
        async move { reqwest::get(url).await.unwrap().text().await.unwrap() }
    };
    let sweep = |include_r2| {
        let registry = registry.clone();
        async move { run_janitor_sweep(&registry, &JanitorConfig::default(), false, include_r2).await }
    };

    sweep(true).await.unwrap();
    store.fail_next_lists.store(1, Ordering::SeqCst);
    assert!(sweep(true).await.is_err());
    // The spool sweep must not hide the failure.
    sweep(false).await.unwrap();
    let summary: serde_json::Value = serde_json::from_str(&get("/v1/admin/summary").await).unwrap();
    assert!(summary["r2_last_success_unix"].as_u64().unwrap_or(0) > 0);
    assert!(summary["r2_last_error"]
        .as_str()
        .unwrap_or("")
        .contains("LIST 503"));
    let metrics = get("/metrics").await;
    assert!(metrics.contains("forge_artifacts_r2_last_pass_failed 1"));
    assert!(metrics.contains("forge_artifacts_r2_last_success_timestamp_seconds"));

    sweep(true).await.unwrap();
    let metrics = get("/metrics").await;
    assert!(metrics.contains("forge_artifacts_r2_last_pass_failed 0"));
}
