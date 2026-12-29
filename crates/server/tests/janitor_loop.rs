//! The background janitor loop (issue #25).

use std::sync::Arc;
use std::time::{Duration, Instant};

use forge_artifacts_core::memory_store::InMemoryObjectStore;
use forge_artifacts_core::{
    ArtifactPhase, ArtifactRegistry, AuthConfig, JanitorConfig, NormalizedPath, RegistryConfig,
};
use forge_artifacts_server::{spawn_background_janitor, AppState};

#[tokio::test]
async fn spool_sweeps_continue_while_the_r2_pass_hangs() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemoryObjectStore::default());
    store.set_list_delay(Duration::from_secs(3600));
    let config = RegistryConfig {
        spool_dir: NormalizedPath::new(dir.path()),
        pending_timeout: Duration::from_millis(25),
        ..Default::default()
    };
    let registry = Arc::new(ArtifactRegistry::new(config, store).await.unwrap());
    let _janitor = spawn_background_janitor(AppState {
        registry: registry.clone(),
        auth: Arc::new(AuthConfig::from_csv_env(None, None, None)),
        janitor: JanitorConfig {
            spool_interval: Duration::from_millis(20),
            r2_interval: Duration::from_millis(10),
            ..Default::default()
        },
    });
    // Let the R2 pass fire once and hang on the delayed list call.
    tokio::time::sleep(Duration::from_millis(30)).await;
    let entry = registry
        .register("repo/run/a.tar", None, None, None, None)
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if entry.state.lock().unwrap().phase == ArtifactPhase::Failed {
            break;
        }
        assert!(Instant::now() < deadline, "spool sweep is stuck");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
