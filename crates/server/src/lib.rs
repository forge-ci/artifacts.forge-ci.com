use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, head, post, put};
use axum::{Json, Router};
use bytes::Bytes;
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;
use tower_http::trace::TraceLayer;
use tracing::{error, info, warn};

use forge_artifacts_core::{
    evaluate_alerts, run_janitor_sweep, validate_artifact_key, validate_artifact_prefix,
    AdminSummaryResponse, ArtifactPhase, ArtifactRegistry, AuthConfig, AuthPrincipal, ByteRange,
    ChunkUploadParams, DirectR2AbortRequest, DirectR2AbortResponse, DirectR2CompleteRequest,
    DirectR2InitRequest, JanitorConfig, OidcError, RegisterRequest, RegisterResponse,
    ResolveOutcome, Role, SpoolByteStream, SpoolError, SweepRequest, UploadCompleteResponse,
    UploadInitRequest,
};

#[derive(Clone)]
pub struct AppState {
    pub registry: Arc<ArtifactRegistry>,
    pub auth: Arc<AuthConfig>,
    pub janitor: JanitorConfig,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
    code: &'static str,
}

fn error_response(status: StatusCode, code: &'static str, msg: impl Into<String>) -> Response {
    (
        status,
        Json(ErrorBody {
            error: msg.into(),
            code,
        }),
    )
        .into_response()
}

fn spool_err_to_response(err: SpoolError) -> Response {
    match err {
        SpoolError::BadRequest(m) => error_response(StatusCode::BAD_REQUEST, "bad_request", m),
        SpoolError::NotFound(m) => error_response(StatusCode::NOT_FOUND, "not_found", m),
        SpoolError::Conflict(m) => error_response(StatusCode::CONFLICT, "conflict", m),
        SpoolError::OffsetMismatch {
            expected_offset, ..
        } => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "offset mismatch",
                "code": "offset_mismatch",
                "expected_offset": expected_offset,
            })),
        )
            .into_response(),
        SpoolError::UploadFailed(m) => error_response(StatusCode::GONE, "upload_failed", m),
        SpoolError::PayloadTooLarge { max_bytes } => error_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            format!("artifact exceeds maximum size of {max_bytes} bytes"),
        ),
        SpoolError::DigestMismatch { expected, actual } => error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "digest_mismatch",
            format!("sha256 mismatch: expected {expected}, got {actual}"),
        ),
        SpoolError::SizeMismatch { expected, actual } => error_response(
            StatusCode::BAD_REQUEST,
            "size_mismatch",
            format!("size mismatch: expected {expected}, got {actual}"),
        ),
        SpoolError::UploadStalled => error_response(
            StatusCode::REQUEST_TIMEOUT,
            "upload_stalled",
            "upload stalled past configured timeout",
        ),
        SpoolError::StreamInterrupted(m) => {
            error_response(StatusCode::BAD_REQUEST, "upload_interrupted", m)
        }
        SpoolError::RangeNotSatisfiable(m) => error_response(
            StatusCode::RANGE_NOT_SATISFIABLE,
            "range_not_satisfiable",
            m,
        ),
        SpoolError::InvalidLease(m) => error_response(StatusCode::FORBIDDEN, "invalid_lease", m),
        SpoolError::Io(e) => {
            error!(error = %e, "internal spool I/O error");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "io_error",
                format!("internal I/O error: {e}"),
            )
        }
        SpoolError::Store(e) => {
            error!(error = %e, "object store error");
            error_response(
                StatusCode::BAD_GATEWAY,
                "store_error",
                format!("object store error: {e}"),
            )
        }
    }
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
        .map(str::trim)
}

fn require_role(
    auth: &AuthConfig,
    headers: &HeaderMap,
    role: Role,
) -> Result<AuthPrincipal, Response> {
    let token = extract_bearer(headers);
    let Some(principal) = auth.authenticate_token(token) else {
        return Err(error_response(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            if token.is_none() {
                "missing Bearer token"
            } else {
                "invalid or expired Bearer token"
            },
        ));
    };
    if !principal.has_role(role) {
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "forbidden",
            "insufficient token permissions",
        ));
    }
    Ok(principal)
}

fn require_key_access(
    auth: &AuthConfig,
    headers: &HeaderMap,
    role: Role,
    raw_key: &str,
) -> Result<AuthPrincipal, Response> {
    let principal = require_role(auth, headers, role)?;
    let normalized = validate_artifact_key(raw_key)
        .map_err(|e| spool_err_to_response(SpoolError::BadRequest(e.to_string())))?;
    if !principal.allows_key(&normalized) {
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "key_prefix_forbidden",
            format!(
                "token subject '{}' is not permitted to access key '{normalized}'",
                principal.subject
            ),
        ));
    }
    Ok(principal)
}

fn require_prefix_access(
    auth: &AuthConfig,
    headers: &HeaderMap,
    role: Role,
    raw_prefix: &str,
) -> Result<(AuthPrincipal, String), Response> {
    let principal = require_role(auth, headers, role)?;
    let normalized = validate_artifact_prefix(raw_prefix)
        .map_err(|e| spool_err_to_response(SpoolError::BadRequest(e.to_string())))?;
    if !principal.allows_prefix(&normalized) {
        return Err(error_response(
            StatusCode::FORBIDDEN,
            "key_prefix_forbidden",
            format!(
                "token subject '{}' is not permitted to access prefix '{normalized}'",
                principal.subject
            ),
        ));
    }
    Ok((principal, normalized))
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/metrics", get(handle_metrics))
        .route("/v1/auth/oidc", post(handle_oidc_exchange))
        .route("/v1/artifacts/register", post(handle_register))
        .route("/v1/artifacts/prefix", delete(handle_delete_prefix_empty))
        .route(
            "/v1/artifacts/prefix/{*prefix}",
            delete(handle_delete_prefix),
        )
        .route("/v1/upload/{*key}", put(handle_upload))
        .route("/v1/upload-init/{*key}", post(handle_upload_init))
        .route("/v1/upload-chunk/{*key}", post(handle_upload_chunk))
        .route("/v1/upload-complete/{*key}", post(handle_upload_complete))
        .route("/v1/direct-r2/init/{*key}", post(handle_direct_r2_init))
        .route(
            "/v1/direct-r2/complete/{*key}",
            post(handle_direct_r2_complete),
        )
        .route("/v1/direct-r2/abort/{*key}", post(handle_direct_r2_abort))
        .route("/v1/lease/{*key}", post(handle_lease))
        .route("/v1/stream/{*key}", get(handle_download))
        .route("/v1/artifacts/{*key}", get(handle_download))
        .route("/v1/artifacts/{*key}", head(handle_head))
        .route("/v1/artifacts/{*key}", delete(handle_delete))
        .route("/v1/admin/summary", get(handle_admin_summary))
        .route("/v1/admin/janitor/sweep", post(handle_janitor_sweep))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    service: &'static str,
    active_entries: usize,
    active_stream_leases: usize,
    spool_bytes_live: u64,
}

async fn handle_healthz(State(state): State<AppState>) -> impl IntoResponse {
    let active_entries = state.registry.entries.read().await.len();
    let m = state.registry.metrics_snapshot();
    Json(HealthResponse {
        status: "ok",
        service: "artifacts.forge-ci.com",
        active_entries,
        active_stream_leases: m.active_stream_leases,
        spool_bytes_live: m.spool_bytes_live,
    })
}

async fn build_admin_summary(state: &AppState) -> AdminSummaryResponse {
    let active_entries = state.registry.entries.read().await.len();
    let m = state.registry.metrics_snapshot();
    let disk = state
        .registry
        .stats
        .disk_usage(&state.registry.config.spool_dir);
    let counters = state.registry.stats.counters_snapshot();
    let last_janitor_sweep = state.registry.stats.last_janitor_snapshot();
    let process_rss_bytes = state.registry.stats.process_rss_bytes();
    let alerts = evaluate_alerts(
        disk.utilization_pct,
        state.janitor.max_r2_bytes,
        last_janitor_sweep.as_ref(),
        process_rss_bytes,
        state.registry.config.rss_warn_bytes,
    );
    let status = if alerts.is_empty() { "ok" } else { "degraded" };

    AdminSummaryResponse {
        status: status.to_string(),
        service: "artifacts.forge-ci.com".to_string(),
        uptime_secs: state.registry.stats.uptime_secs(),
        active_entries,
        active_stream_leases: m.active_stream_leases,
        spool_bytes_live: m.spool_bytes_live,
        spool_disk_total_bytes: disk.total_bytes,
        spool_disk_used_bytes: disk.used_bytes,
        spool_disk_free_bytes: disk.free_bytes,
        spool_utilization_pct: disk.utilization_pct,
        process_rss_bytes,
        max_r2_bytes: state.janitor.max_r2_bytes,
        r2_ttl_secs: state.janitor.fallback_r2_ttl.as_secs(),
        counters,
        last_janitor_sweep,
        r2_last_success_unix: state.registry.stats.r2_last_success(),
        r2_last_error: state.registry.stats.r2_last_error(),
        alerts,
    }
}

async fn handle_admin_summary(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_role(&state.auth, &headers, Role::Admin) {
        return resp;
    }
    Json(build_admin_summary(&state).await).into_response()
}

async fn handle_metrics(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_role(&state.auth, &headers, Role::Download) {
        return resp;
    }
    let summary = build_admin_summary(&state).await;
    let m = state.registry.metrics_snapshot();
    let r2_bytes_after = summary
        .last_janitor_sweep
        .as_ref()
        .map(|s| s.report.r2_bytes_after)
        .unwrap_or(0);
    let r2_objects_scanned = summary
        .last_janitor_sweep
        .as_ref()
        .map(|s| s.report.r2_objects_scanned)
        .unwrap_or(0);

    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "# HELP forge_artifacts_uptime_seconds Process uptime in seconds."
    );
    let _ = writeln!(out, "# TYPE forge_artifacts_uptime_seconds gauge");
    let _ = writeln!(
        out,
        "forge_artifacts_uptime_seconds {}",
        summary.uptime_secs
    );

    let _ = writeln!(
        out,
        "# HELP forge_artifacts_active_entries Number of in-memory artifact entries."
    );
    let _ = writeln!(out, "# TYPE forge_artifacts_active_entries gauge");
    let _ = writeln!(
        out,
        "forge_artifacts_active_entries {}",
        summary.active_entries
    );

    let _ = writeln!(
        out,
        "# HELP forge_artifacts_active_stream_leases Active cut-through stream leases."
    );
    let _ = writeln!(out, "# TYPE forge_artifacts_active_stream_leases gauge");
    let _ = writeln!(
        out,
        "forge_artifacts_active_stream_leases {}",
        summary.active_stream_leases
    );

    let _ = writeln!(
        out,
        "# HELP forge_artifacts_spool_bytes_live Live bytes currently spooled on local disk."
    );
    let _ = writeln!(out, "# TYPE forge_artifacts_spool_bytes_live gauge");
    let _ = writeln!(
        out,
        "forge_artifacts_spool_bytes_live {}",
        summary.spool_bytes_live
    );

    let _ = writeln!(out, "# HELP forge_artifacts_spool_disk_total_bytes Total capacity of the spool filesystem in bytes.");
    let _ = writeln!(out, "# TYPE forge_artifacts_spool_disk_total_bytes gauge");
    let _ = writeln!(
        out,
        "forge_artifacts_spool_disk_total_bytes {}",
        summary.spool_disk_total_bytes
    );

    let _ = writeln!(
        out,
        "# HELP forge_artifacts_spool_disk_used_bytes Used bytes on the spool filesystem."
    );
    let _ = writeln!(out, "# TYPE forge_artifacts_spool_disk_used_bytes gauge");
    let _ = writeln!(
        out,
        "forge_artifacts_spool_disk_used_bytes {}",
        summary.spool_disk_used_bytes
    );

    let _ = writeln!(
        out,
        "# HELP forge_artifacts_spool_disk_free_bytes Available bytes on the spool filesystem."
    );
    let _ = writeln!(out, "# TYPE forge_artifacts_spool_disk_free_bytes gauge");
    let _ = writeln!(
        out,
        "forge_artifacts_spool_disk_free_bytes {}",
        summary.spool_disk_free_bytes
    );

    let _ = writeln!(
        out,
        "# HELP forge_artifacts_spool_utilization_pct Spool filesystem utilization percentage."
    );
    let _ = writeln!(out, "# TYPE forge_artifacts_spool_utilization_pct gauge");
    let _ = writeln!(
        out,
        "forge_artifacts_spool_utilization_pct {:.2}",
        summary.spool_utilization_pct
    );

    if let Some(rss_bytes) = summary.process_rss_bytes {
        let _ = writeln!(
            out,
            "# HELP forge_artifacts_process_rss_bytes Resident set size of the server process in bytes."
        );
        let _ = writeln!(out, "# TYPE forge_artifacts_process_rss_bytes gauge");
        let _ = writeln!(out, "forge_artifacts_process_rss_bytes {rss_bytes}");
    }

    let _ = writeln!(
        out,
        "# HELP forge_artifacts_max_r2_bytes Configured R2 storage budget in bytes."
    );
    let _ = writeln!(out, "# TYPE forge_artifacts_max_r2_bytes gauge");
    let _ = writeln!(out, "forge_artifacts_max_r2_bytes {}", summary.max_r2_bytes);

    let _ = writeln!(out, "# HELP forge_artifacts_r2_bytes_after R2 storage bytes remaining after last janitor sweep.");
    let _ = writeln!(out, "# TYPE forge_artifacts_r2_bytes_after gauge");
    let _ = writeln!(out, "forge_artifacts_r2_bytes_after {r2_bytes_after}");

    let _ = writeln!(out, "# HELP forge_artifacts_r2_objects_scanned R2 object count observed during last janitor sweep.");
    let _ = writeln!(out, "# TYPE forge_artifacts_r2_objects_scanned gauge");
    let _ = writeln!(
        out,
        "forge_artifacts_r2_objects_scanned {r2_objects_scanned}"
    );

    let r2_unreadable = summary
        .last_janitor_sweep
        .as_ref()
        .map_or(0, |s| s.report.r2_metadata_unreadable);
    let _ = writeln!(out, "# HELP forge_artifacts_r2_metadata_unreadable R2 objects kept by the last janitor sweep because their expiry could not be read.");
    let _ = writeln!(out, "# TYPE forge_artifacts_r2_metadata_unreadable gauge");
    let _ = writeln!(
        out,
        "forge_artifacts_r2_metadata_unreadable {r2_unreadable}"
    );

    let r2_last_success = summary.r2_last_success_unix.unwrap_or(0);
    let _ = writeln!(out, "# HELP forge_artifacts_r2_last_success_timestamp_seconds End of the last successful R2 janitor pass (0 = none since start).");
    let _ = writeln!(
        out,
        "# TYPE forge_artifacts_r2_last_success_timestamp_seconds gauge"
    );
    let _ = writeln!(
        out,
        "forge_artifacts_r2_last_success_timestamp_seconds {r2_last_success}"
    );
    let r2_failed = u8::from(summary.r2_last_error.is_some());
    let _ = writeln!(out, "# HELP forge_artifacts_r2_last_pass_failed Whether the latest R2 janitor pass failed (the error is in the admin summary).");
    let _ = writeln!(out, "# TYPE forge_artifacts_r2_last_pass_failed gauge");
    let _ = writeln!(out, "forge_artifacts_r2_last_pass_failed {r2_failed}");

    let _ = writeln!(
        out,
        "# HELP forge_artifacts_alerts_active Number of currently active SLO alerts."
    );
    let _ = writeln!(out, "# TYPE forge_artifacts_alerts_active gauge");
    let _ = writeln!(
        out,
        "forge_artifacts_alerts_active {}",
        summary.alerts.len()
    );

    let _ = writeln!(
        out,
        "# HELP forge_artifacts_uploads_started_total Total uploads started."
    );
    let _ = writeln!(out, "# TYPE forge_artifacts_uploads_started_total counter");
    let _ = writeln!(
        out,
        "forge_artifacts_uploads_started_total {}",
        summary.counters.uploads_started
    );

    let _ = writeln!(
        out,
        "# HELP forge_artifacts_uploads_completed_total Total uploads committed to R2."
    );
    let _ = writeln!(
        out,
        "# TYPE forge_artifacts_uploads_completed_total counter"
    );
    let _ = writeln!(
        out,
        "forge_artifacts_uploads_completed_total {}",
        summary.counters.uploads_completed
    );

    let _ = writeln!(
        out,
        "# HELP forge_artifacts_uploads_failed_total Total failed uploads."
    );
    let _ = writeln!(out, "# TYPE forge_artifacts_uploads_failed_total counter");
    let _ = writeln!(
        out,
        "forge_artifacts_uploads_failed_total {}",
        summary.counters.uploads_failed
    );

    let _ = writeln!(out, "# HELP forge_artifacts_stream_leases_granted_total Total cut-through stream leases granted.");
    let _ = writeln!(
        out,
        "# TYPE forge_artifacts_stream_leases_granted_total counter"
    );
    let _ = writeln!(
        out,
        "forge_artifacts_stream_leases_granted_total {}",
        summary.counters.stream_leases_granted
    );

    let _ = writeln!(
        out,
        "# HELP forge_artifacts_r2_redirects_granted_total Total presigned R2 redirects granted."
    );
    let _ = writeln!(
        out,
        "# TYPE forge_artifacts_r2_redirects_granted_total counter"
    );
    let _ = writeln!(
        out,
        "forge_artifacts_r2_redirects_granted_total {}",
        summary.counters.r2_redirects_granted
    );

    let _ = writeln!(
        out,
        "# HELP forge_artifacts_bytes_uploaded_total Total artifact bytes uploaded."
    );
    let _ = writeln!(out, "# TYPE forge_artifacts_bytes_uploaded_total counter");
    let _ = writeln!(
        out,
        "forge_artifacts_bytes_uploaded_total {}",
        summary.counters.bytes_uploaded_total
    );

    let _ = writeln!(
        out,
        "# HELP forge_artifacts_bytes_streamed_total Total artifact bytes streamed from spool."
    );
    let _ = writeln!(out, "# TYPE forge_artifacts_bytes_streamed_total counter");
    let _ = writeln!(
        out,
        "forge_artifacts_bytes_streamed_total {}",
        summary.counters.bytes_streamed_total
    );

    let _ = writeln!(
        out,
        "# HELP forge_artifacts_r2_commit_errors_total Total R2 commit attempt errors."
    );
    let _ = writeln!(out, "# TYPE forge_artifacts_r2_commit_errors_total counter");
    let _ = writeln!(
        out,
        "forge_artifacts_r2_commit_errors_total {}",
        summary.counters.r2_commit_errors
    );

    let _ = writeln!(
        out,
        "# HELP forge_artifacts_direct_r2_uploads_completed_total Total uploads completed directly to R2 bypassing the relay."
    );
    let _ = writeln!(
        out,
        "# TYPE forge_artifacts_direct_r2_uploads_completed_total counter"
    );
    let _ = writeln!(
        out,
        "forge_artifacts_direct_r2_uploads_completed_total {}",
        summary.counters.direct_r2_uploads_completed
    );

    let _ = writeln!(
        out,
        "# HELP forge_artifacts_direct_r2_bytes_uploaded_total Total bytes uploaded directly to R2 bypassing the relay."
    );
    let _ = writeln!(
        out,
        "# TYPE forge_artifacts_direct_r2_bytes_uploaded_total counter"
    );
    let _ = writeln!(
        out,
        "forge_artifacts_direct_r2_bytes_uploaded_total {}",
        summary.counters.direct_r2_bytes_uploaded
    );

    let _ = writeln!(
        out,
        "# HELP forge_artifacts_direct_r2_fallbacks_to_relay_total Total direct-to-R2 init requests that fell back to chunked relay."
    );
    let _ = writeln!(
        out,
        "# TYPE forge_artifacts_direct_r2_fallbacks_to_relay_total counter"
    );
    let _ = writeln!(
        out,
        "forge_artifacts_direct_r2_fallbacks_to_relay_total {}",
        summary.counters.direct_r2_fallbacks_to_relay
    );

    let _ = writeln!(
        out,
        "# HELP forge_artifacts_spools_unlinked_total Total local spool files unlinked."
    );
    let _ = writeln!(out, "# TYPE forge_artifacts_spools_unlinked_total counter");
    let _ = writeln!(
        out,
        "forge_artifacts_spools_unlinked_total {}",
        m.spools_unlinked
    );

    let _ = writeln!(
        out,
        "# HELP forge_artifacts_reader_stall_waits_total Total reader wait cycles on live streams."
    );
    let _ = writeln!(
        out,
        "# TYPE forge_artifacts_reader_stall_waits_total counter"
    );
    let _ = writeln!(
        out,
        "forge_artifacts_reader_stall_waits_total {}",
        m.reader_stall_waits
    );

    Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(out))
        .unwrap()
}

#[derive(Debug, Default, Deserialize)]
struct OidcExchangeBody {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    jwt: Option<String>,
}

async fn handle_oidc_exchange(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(exchange) = state.auth.oidc_exchange() else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "oidc_disabled",
            "GitHub Actions OIDC exchange is not configured on this server",
        );
    };

    let body_token = if body.is_empty() {
        None
    } else {
        match serde_json::from_slice::<OidcExchangeBody>(&body) {
            Ok(parsed) => parsed.token.or(parsed.jwt),
            Err(e) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_json",
                    format!("invalid OIDC exchange request JSON: {e}"),
                );
            }
        }
    };

    let raw_jwt = body_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| extract_bearer(&headers));

    let Some(jwt) = raw_jwt else {
        return error_response(
            StatusCode::UNAUTHORIZED,
            "missing_oidc_jwt",
            "provide GitHub OIDC JWT in Authorization Bearer header or JSON body {\"token\": \"...\"}",
        );
    };

    match exchange.exchange_jwt(jwt).await {
        Ok(resp) => Json(resp).into_response(),
        Err(OidcError::OwnerNotAllowed(owner)) => error_response(
            StatusCode::FORBIDDEN,
            "oidc_owner_forbidden",
            format!("repository owner '{owner}' is not permitted"),
        ),
        Err(OidcError::Expired) => error_response(
            StatusCode::UNAUTHORIZED,
            "oidc_token_expired",
            "OIDC JWT has expired",
        ),
        Err(OidcError::InvalidSignature) => error_response(
            StatusCode::UNAUTHORIZED,
            "oidc_invalid_signature",
            "OIDC JWT signature verification failed",
        ),
        Err(OidcError::MalformedToken(m)) => {
            error_response(StatusCode::UNAUTHORIZED, "oidc_malformed_token", m)
        }
        Err(OidcError::InvalidClaims(m)) => {
            error_response(StatusCode::UNAUTHORIZED, "oidc_invalid_claims", m)
        }
        Err(OidcError::JwksFetchFailed(m)) => {
            warn!(error = %m, "OIDC JWKS fetch failed");
            error_response(StatusCode::BAD_GATEWAY, "oidc_jwks_unavailable", m)
        }
    }
}

async fn handle_register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Response {
    if let Err(resp) = require_key_access(&state.auth, &headers, Role::Upload, &req.key) {
        return resp;
    }
    let ttl_hdr = match parse_optional_u64_header(&headers, "x-artifact-ttl-secs") {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let ttl_secs = req.ttl_secs.or(ttl_hdr);
    match state
        .registry
        .register(
            &req.key,
            req.expected_size,
            req.expected_sha256.as_deref(),
            ttl_secs,
            req.content_type,
        )
        .await
    {
        Ok(entry) => {
            let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            let resp = RegisterResponse {
                key: entry.key.clone(),
                upload_id: st.upload_id.clone(),
                state: st.phase,
                upload_url: format!("/v1/upload/{}", entry.key),
                download_url: format!("/v1/artifacts/{}", entry.key),
                lease_url: format!("/v1/lease/{}", entry.key),
                expires_at: st.expires_at.to_rfc3339(),
            };
            (StatusCode::CREATED, Json(resp)).into_response()
        }
        Err(e) => spool_err_to_response(e),
    }
}

async fn handle_upload_init(
    State(state): State<AppState>,
    Path(raw_key): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_key_access(&state.auth, &headers, Role::Upload, &raw_key) {
        return resp;
    }
    let req: UploadInitRequest = if body.is_empty() {
        UploadInitRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(e) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_json",
                    format!("invalid upload-init request JSON: {e}"),
                );
            }
        }
    };

    let ttl_hdr = match parse_optional_u64_header(&headers, "x-artifact-ttl-secs") {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let size_hdr = match parse_optional_u64_header(&headers, "x-artifact-size") {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let sha_hdr = headers
        .get("x-artifact-sha256")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let ct_hdr = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.to_ascii_lowercase().starts_with("application/json"))
        .map(|s| s.to_string());

    let expected_size = req.expected_size.or(size_hdr);
    let expected_sha256 = req.expected_sha256.or(sha_hdr);
    let ttl_secs = req.ttl_secs.or(ttl_hdr);
    let content_type = req.content_type.or(ct_hdr);

    match state
        .registry
        .register(
            &raw_key,
            expected_size,
            expected_sha256.as_deref(),
            ttl_secs,
            content_type,
        )
        .await
    {
        Ok(entry) => {
            let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            let resp = RegisterResponse {
                key: entry.key.clone(),
                upload_id: st.upload_id.clone(),
                state: st.phase,
                upload_url: format!("/v1/upload/{}", entry.key),
                download_url: format!("/v1/artifacts/{}", entry.key),
                lease_url: format!("/v1/lease/{}", entry.key),
                expires_at: st.expires_at.to_rfc3339(),
            };
            (StatusCode::CREATED, Json(resp)).into_response()
        }
        Err(e) => spool_err_to_response(e),
    }
}

async fn handle_upload(
    State(state): State<AppState>,
    Path(raw_key): Path<String>,
    headers: HeaderMap,
    mut body: Body,
) -> Response {
    if let Err(resp) = require_key_access(&state.auth, &headers, Role::Upload, &raw_key) {
        return resp;
    }

    let upload_id_hdr = headers
        .get("x-upload-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let expected_sha = headers
        .get("x-artifact-sha256")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let expected_size = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| {
            headers
                .get("x-artifact-size")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
        });
    let ttl_secs = headers
        .get("x-artifact-ttl-secs")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let (entry, mut file, mut session_guard) = match state
        .registry
        .begin_upload(
            &raw_key,
            upload_id_hdr,
            expected_size,
            expected_sha,
            ttl_secs,
            content_type,
        )
        .await
    {
        Ok(v) => v,
        Err(e) => return spool_err_to_response(e),
    };

    let mut hasher = Sha256::new();
    let stall_timeout = state.registry.config.upload_stall_timeout;

    loop {
        let next_frame = tokio::time::timeout(stall_timeout, body.frame()).await;
        match next_frame {
            Ok(Some(Ok(frame))) => {
                if let Some(chunk) = frame.data_ref() {
                    if let Err(e) = state
                        .registry
                        .append_chunk(&entry, &mut file, &mut hasher, chunk)
                        .await
                    {
                        session_guard.disarm();
                        return spool_err_to_response(e);
                    }
                }
            }
            Ok(Some(Err(err))) => {
                warn!(key = %entry.key, error = %err, "upload HTTP body stream error");
                entry.mark_failed(format!("upload stream interrupted: {err}"));
                session_guard.disarm();
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "upload_interrupted",
                    format!("upload stream interrupted: {err}"),
                );
            }
            Ok(None) => {
                // Clean EOF on upload HTTP stream!
                break;
            }
            Err(_) => {
                warn!(key = %entry.key, "upload timed out waiting for next chunk");
                entry.mark_failed("upload stalled past timeout");
                session_guard.disarm();
                return spool_err_to_response(SpoolError::UploadStalled);
            }
        }
    }

    match state
        .registry
        .finish_upload(&entry, file, hasher, session_guard)
        .await
    {
        Ok((size_bytes, sha256, expires_at)) => {
            let upload_id = entry
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .upload_id
                .clone();
            Json(UploadCompleteResponse {
                key: entry.key.clone(),
                upload_id,
                state: ArtifactPhase::Ready,
                size_bytes,
                sha256,
                expires_at: expires_at.to_rfc3339(),
            })
            .into_response()
        }
        Err(e) => spool_err_to_response(e),
    }
}

#[derive(Debug, Default, Deserialize)]
struct UploadChunkQuery {
    #[serde(default)]
    upload_id: Option<String>,
    #[serde(default)]
    offset: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
struct UploadCompleteQuery {
    #[serde(default)]
    upload_id: Option<String>,
}

fn parse_optional_u64_header(headers: &HeaderMap, name: &str) -> Result<Option<u64>, Response> {
    let Some(val) = headers.get(name) else {
        return Ok(None);
    };
    let s = val.to_str().map(str::trim).map_err(|_| {
        error_response(
            StatusCode::BAD_REQUEST,
            "bad_request",
            format!("invalid UTF-8 in header '{name}'"),
        )
    })?;
    if s.is_empty() {
        return Ok(None);
    }
    s.parse::<u64>().map(Some).map_err(|_| {
        error_response(
            StatusCode::BAD_REQUEST,
            "bad_request",
            format!("invalid integer in header '{name}': '{s}'"),
        )
    })
}

async fn handle_upload_chunk(
    State(state): State<AppState>,
    Path(raw_key): Path<String>,
    Query(query): Query<UploadChunkQuery>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if let Err(resp) = require_key_access(&state.auth, &headers, Role::Upload, &raw_key) {
        return resp;
    }

    let upload_id_hdr = headers
        .get("x-upload-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            query
                .upload_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });

    let offset_hdr = match parse_optional_u64_header(&headers, "x-upload-offset") {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(offset) = offset_hdr.or(query.offset) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "missing X-Upload-Offset header or offset query parameter",
        );
    };

    let expected_size = match parse_optional_u64_header(&headers, "x-artifact-size") {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let ttl_secs = match parse_optional_u64_header(&headers, "x-artifact-ttl-secs") {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let expected_sha = headers
        .get("x-artifact-sha256")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    let frame_stream = Box::pin(futures::stream::unfold(body, |mut b| async move {
        loop {
            match b.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        return Some((Ok::<Bytes, String>(data), b));
                    }
                    // Ignore HTTP trailers frames.
                }
                Some(Err(err)) => {
                    return Some((Err(err.to_string()), b));
                }
                None => return None,
            }
        }
    }));

    let params = ChunkUploadParams {
        raw_key: &raw_key,
        upload_id: upload_id_hdr,
        offset,
        expected_size,
        expected_sha256: expected_sha,
        ttl_secs,
        content_type,
    };

    match state
        .registry
        .upload_chunk_stream(
            params,
            frame_stream,
            state.registry.config.upload_stall_timeout,
        )
        .await
    {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => spool_err_to_response(e),
    }
}

async fn handle_upload_complete(
    State(state): State<AppState>,
    Path(raw_key): Path<String>,
    Query(query): Query<UploadCompleteQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_key_access(&state.auth, &headers, Role::Upload, &raw_key) {
        return resp;
    }

    let upload_id_hdr = headers
        .get("x-upload-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            query
                .upload_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    let expected_size = match parse_optional_u64_header(&headers, "x-artifact-size") {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let expected_sha = headers
        .get("x-artifact-sha256")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match state
        .registry
        .complete_chunked_upload(&raw_key, upload_id_hdr, expected_size, expected_sha)
        .await
    {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => spool_err_to_response(e),
    }
}

async fn handle_direct_r2_init(
    State(state): State<AppState>,
    Path(raw_key): Path<String>,
    headers: HeaderMap,
    Json(mut req): Json<DirectR2InitRequest>,
) -> Response {
    if let Err(resp) = require_key_access(&state.auth, &headers, Role::Upload, &raw_key) {
        return resp;
    }
    let ttl_hdr = match parse_optional_u64_header(&headers, "x-artifact-ttl-secs") {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if req.ttl_secs.is_none() {
        req.ttl_secs = ttl_hdr;
    }
    match state.registry.init_direct_r2_upload(&raw_key, req).await {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => spool_err_to_response(e),
    }
}

async fn handle_direct_r2_complete(
    State(state): State<AppState>,
    Path(raw_key): Path<String>,
    headers: HeaderMap,
    Json(req): Json<DirectR2CompleteRequest>,
) -> Response {
    if let Err(resp) = require_key_access(&state.auth, &headers, Role::Upload, &raw_key) {
        return resp;
    }
    match state
        .registry
        .complete_direct_r2_upload(&raw_key, req)
        .await
    {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => spool_err_to_response(e),
    }
}

async fn handle_direct_r2_abort(
    State(state): State<AppState>,
    Path(raw_key): Path<String>,
    headers: HeaderMap,
    Json(req): Json<DirectR2AbortRequest>,
) -> Response {
    if let Err(resp) = require_key_access(&state.auth, &headers, Role::Upload, &raw_key) {
        return resp;
    }
    match state
        .registry
        .abort_direct_r2_upload(&raw_key, &req.upload_id)
        .await
    {
        Ok(aborted) => Json(DirectR2AbortResponse {
            key: raw_key.trim_start_matches('/').to_string(),
            aborted,
        })
        .into_response(),
        Err(e) => spool_err_to_response(e),
    }
}

async fn handle_lease(
    State(state): State<AppState>,
    Path(raw_key): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_key_access(&state.auth, &headers, Role::Download, &raw_key) {
        return resp;
    }
    match state.registry.acquire_lease_reservation(&raw_key).await {
        Ok(lease) => Json(lease).into_response(),
        Err(e) => spool_err_to_response(e),
    }
}

#[derive(Debug, Deserialize)]
struct DownloadQuery {
    lease: Option<String>,
}

async fn handle_download(
    State(state): State<AppState>,
    Path(raw_key): Path<String>,
    Query(query): Query<DownloadQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_key_access(&state.auth, &headers, Role::Download, &raw_key) {
        return resp;
    }

    let range = match headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        Some(raw) => match ByteRange::parse(raw) {
            Ok(r) => Some(r),
            Err(e) => return spool_err_to_response(SpoolError::RangeNotSatisfiable(e.to_string())),
        },
        None => None,
    };

    let outcome = match state
        .registry
        .resolve_download(&raw_key, query.lease.as_deref())
        .await
    {
        Ok(o) => o,
        Err(e) => return spool_err_to_response(e),
    };

    match outcome {
        ResolveOutcome::RedirectR2 {
            url,
            size_bytes,
            sha256,
            ..
        } => {
            let mut resp = Response::builder()
                .status(StatusCode::FOUND)
                .header(header::LOCATION, url)
                .header("x-artifact-mode", "r2-redirect")
                .header("x-artifact-size", size_bytes.to_string())
                .header(header::CACHE_CONTROL, "no-store");
            if let Some(sha) = sha256 {
                resp = resp.header("x-artifact-sha256", sha);
            }
            resp.body(Body::empty()).unwrap()
        }
        ResolveOutcome::StreamSpool {
            guard,
            content_type,
            expected_size,
            phase,
            ..
        } => {
            // Validate Range against expected_size if already known.
            let mut effective_range = range;
            if let (Some(mut r), Some(total)) = (range, expected_size) {
                if r.start >= total {
                    drop(guard);
                    return spool_err_to_response(SpoolError::RangeNotSatisfiable(format!(
                        "range start {} >= total size {}",
                        r.start, total
                    )));
                }
                if let Some(end) = r.end_inclusive {
                    if end >= total {
                        r.end_inclusive = Some(total - 1);
                    }
                } else {
                    r.end_inclusive = Some(total - 1);
                }
                effective_range = Some(r);
            }

            let stream = SpoolByteStream::new(
                guard,
                effective_range,
                state.registry.config.reader_stall_timeout,
            );
            let body = Body::from_stream(stream);

            let status = if effective_range.is_some() {
                StatusCode::PARTIAL_CONTENT
            } else {
                StatusCode::OK
            };

            let mut builder = Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, content_type)
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::CACHE_CONTROL, "no-store")
                .header("x-artifact-mode", "stream-spool")
                .header(
                    "x-artifact-state",
                    serde_json::to_string(&phase)
                        .unwrap_or_default()
                        .trim_matches('"'),
                );

            match (effective_range, expected_size) {
                (Some(r), Some(total)) => {
                    let end = r.end_inclusive.unwrap_or(total - 1);
                    let len = end - r.start + 1;
                    builder = builder
                        .header(
                            header::CONTENT_RANGE,
                            format!("bytes {}-{end}/{total}", r.start),
                        )
                        .header(header::CONTENT_LENGTH, len.to_string());
                }
                (Some(r), None) => {
                    if let Some(end) = r.end_inclusive {
                        let len = end - r.start + 1;
                        builder = builder
                            .header(header::CONTENT_RANGE, format!("bytes {}-{end}/*", r.start))
                            .header(header::CONTENT_LENGTH, len.to_string());
                    } else {
                        builder =
                            builder.header(header::CONTENT_RANGE, format!("bytes {}-*/*", r.start));
                    }
                }
                (None, Some(total)) => {
                    builder = builder.header(header::CONTENT_LENGTH, total.to_string());
                }
                (None, None) => {
                    // Chunked HTTP/1.1 streaming (unknown total size until uploader sends EOF).
                }
            }

            builder.body(body).unwrap()
        }
    }
}

async fn handle_head(
    State(state): State<AppState>,
    Path(raw_key): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_key_access(&state.auth, &headers, Role::Download, &raw_key) {
        return resp;
    }
    match state.registry.lookup_or_hydrate(&raw_key).await {
        Ok(entry) => {
            let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut builder = Response::builder()
                .status(StatusCode::OK)
                .header(header::ACCEPT_RANGES, "bytes")
                .header(
                    "x-artifact-state",
                    serde_json::to_string(&st.phase)
                        .unwrap_or_default()
                        .trim_matches('"'),
                )
                .header("x-artifact-written-bytes", st.written_bytes.to_string())
                .header("x-artifact-expires-at", st.expires_at.to_rfc3339());
            if let Some(sz) = st.final_size.or(st.expected_size) {
                builder = builder.header(header::CONTENT_LENGTH, sz.to_string());
            }
            if let Some(sha) = st.sha256.as_ref().or(st.expected_sha256.as_ref()) {
                if let Ok(hv) = HeaderValue::from_str(sha) {
                    builder = builder.header("x-artifact-sha256", hv);
                }
            }
            builder.body(Body::empty()).unwrap()
        }
        Err(e) => spool_err_to_response(e),
    }
}

async fn handle_delete(
    State(state): State<AppState>,
    Path(raw_key): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_key_access(&state.auth, &headers, Role::Upload, &raw_key) {
        return resp;
    }
    match state.registry.delete_artifact(&raw_key).await {
        Ok(existed) => {
            let mut map = HashMap::new();
            map.insert("deleted", existed);
            Json(map).into_response()
        }
        Err(e) => spool_err_to_response(e),
    }
}

async fn handle_delete_prefix_empty(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_role(&state.auth, &headers, Role::Upload) {
        return resp;
    }
    error_response(
        StatusCode::BAD_REQUEST,
        "bad_request",
        "prefix must contain at least 2 path segments (e.g. <repo>/<run_id>)",
    )
}

async fn handle_delete_prefix(
    State(state): State<AppState>,
    Path(raw_prefix): Path<String>,
    headers: HeaderMap,
) -> Response {
    let (_principal, normalized) =
        match require_prefix_access(&state.auth, &headers, Role::Upload, &raw_prefix) {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    match state.registry.delete_prefix(&normalized).await {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => spool_err_to_response(e),
    }
}

#[derive(Debug, Default, Deserialize)]
struct SweepQuery {
    #[serde(default)]
    dry_run: Option<bool>,
    #[serde(default)]
    include_r2: Option<bool>,
}

async fn handle_janitor_sweep(
    State(state): State<AppState>,
    Query(query): Query<SweepQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = require_role(&state.auth, &headers, Role::Admin) {
        return resp;
    }
    let body_req: SweepRequest = if body.is_empty() {
        SweepRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(req) => req,
            Err(e) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_json",
                    format!("invalid sweep request JSON: {e}"),
                );
            }
        }
    };
    let dry_run = query.dry_run.unwrap_or(false) || body_req.dry_run;
    let include_r2 = query.include_r2.or(body_req.include_r2).unwrap_or(true);
    match run_janitor_sweep(&state.registry, &state.janitor, dry_run, include_r2).await {
        Ok(report) => Json(report).into_response(),
        Err(e) => spool_err_to_response(SpoolError::Store(e)),
    }
}

/// Spawn the aggressive background janitor loops (frequent spool GC + periodic R2 TTL/budget GC).
/// Returns a shutdown sender that cleanly stops the background tasks on drop/send.
pub fn spawn_background_janitor(state: AppState) -> oneshot::Sender<()> {
    let (tx, mut rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let mut spool_tick = tokio::time::interval(state.janitor.spool_interval);
        let mut r2_tick = tokio::time::interval(state.janitor.r2_interval);
        spool_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        r2_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip immediate initial ticks so startup doesn't hammer R2 before readiness.
        spool_tick.tick().await;
        r2_tick.tick().await;

        info!(
            spool_secs = state.janitor.spool_interval.as_secs(),
            r2_secs = state.janitor.r2_interval.as_secs(),
            max_r2_bytes = state.janitor.max_r2_bytes,
            "background aggressive janitor started"
        );

        // The R2 pass runs in its own task, so a slow or hanging R2 never holds up the spool sweep.
        let r2_state = state.clone();
        let r2_task = tokio::spawn(async move {
            loop {
                r2_tick.tick().await;
                if let Err(e) =
                    run_janitor_sweep(&r2_state.registry, &r2_state.janitor, false, true).await
                {
                    warn!(error = %e, "R2 janitor sweep failed");
                }
            }
        });

        loop {
            tokio::select! {
                _ = &mut rx => {
                    info!("background janitor shutting down");
                    break;
                }
                _ = spool_tick.tick() => {
                    if let Err(e) = run_janitor_sweep(&state.registry, &state.janitor, false, false).await {
                        warn!(error = %e, "spool janitor sweep failed");
                    }
                }
            }
        }
        r2_task.abort();
    });
    tx
}

/// Bind an `AppState` to a real loopback TCP listener for integration tests or local runs.
pub async fn serve_on_listener(
    listener: tokio::net::TcpListener,
    state: AppState,
) -> std::io::Result<()> {
    let router = build_router(state);
    axum::serve(listener, router).await
}

pub fn default_test_timeout() -> Duration {
    Duration::from_secs(10)
}
