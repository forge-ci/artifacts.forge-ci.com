//! The background janitor loop (issue #25).

use std::sync::Arc;
use std::time::Duration;

use forge_artifacts_core::memory_store::InMemoryObjectStore;
use forge_artifacts_core::{
    ArtifactPhase, ArtifactRegistry, AuthConfig, JanitorConfig, RegistryConfig,
};
use forge_artifacts_server::{spawn_background_janitor, AppState};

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
