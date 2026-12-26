# Forge CI Streaming Artifact Cache (`artifacts.forge-ci.com`) — Design & Implementation Plan

## 1. Problem Statement & Goal Restatement

In `forge-ci/soldr`, cross-compilation is already optimized by compiling target binaries and nextest test archives for macOS (`x86_64-apple-darwin`, `aarch64-apple-darwin`), Windows (`x86_64-pc-windows-msvc`, `x86_64-pc-windows-gnu`), and Linux ARM64/musl on fast x86_64 Linux Dell runners (`_ci-cross-build-linux.yml`), then transferring those artifacts to native platform runners (`_ci-target-run.yml`) for execution.

However, **artifact transfer is now one of the largest bottlenecks** (measured in `forge-ci/soldr#4519`: **7,810 s = 2.17 job-hours** spent in `Upload artifact` alone in run `46592312841`, with 9 concurrent 395–557 MiB cross-build uploads stalling 469 s–1,217 s per lane over WAN to Azure Blob Storage before the downstream native runner can even start).

### What we are building
1. **Per-runner Async Artifact Uploader (`forge-artifact daemon`)** running on each `gh-runner` host:
   - A `soldr` cross-build job hands off its packaged artifact locally to the runner's async uploader daemon and **exits immediately** once the artifact is registered on `artifacts.forge-ci.com`.
   - The daemon streams the artifact in the background to `artifacts.forge-ci.com` with bounded uplink concurrency, retry/backoff, crash-safe queue persistence, and automatic local spool cleanup.
2. **Persistent Rust Cut-Through Streaming Relay (`artifacts.forge-ci.com`) on Render.com:**
   - An async Rust web service (`tokio` + `axum`) backed by a persistent Render spool disk and Cloudflare R2 (`forge-ci-artifacts`).
   - Makes an artifact **instantly available to downloaders** the moment the uploader registers or starts uploading:
     - If already committed to **Cloudflare R2**, downloaders receive a **direct presigned R2 URL** (`302 Found` or JSON lease response) — zero Render egress.
     - If **not ready in R2 yet** (`Pending` / `Uploading` / `Committing`), downloaders are granted a **stream lease** pinning the disk-spooled upload and begin downloading bytes immediately as they arrive.
     - Supports **HTTP/1.1 streaming (both known-length and chunked transfer encoding)** and **stalls the HTTP response stream cleanly** whenever a fast downloader catches up to a slow uploader, without busy-spinning or buffering whole artifacts in RAM.
     - Slow or disconnected downloaders never block the uploader or other downloaders; uploader failures/aborts/checksum mismatches immediately propagate as stream errors (never silent truncated EOF).
3. **Cloudflare R2 Storage (`forge-ci-artifacts`) + Aggressive Janitor:**
   - Durable R2 storage via S3 SigV4 multipart uploads, with **$0 egress**.
   - An **aggressive janitor service** (background loop + admin sweep endpoint + defense-in-depth R2 native lifecycle rule) that:
     - Deletes local Render spool files immediately once committed to R2 and `active_leases == 0`.
     - Reaps stalled/abandoned uploads and expired leases.
     - Aggressively prunes R2 objects by short TTL (default 24h) and strict total byte budget (default 8 GiB, staying safely under the 10 GB R2 free tier), and aborts incomplete S3 multipart uploads.
4. **Adversarial Design & Test Suite:**
   - Explicit adversarial unit & real-TCP integration tests targeting subtle streaming, concurrency, crash, race, truncation, lease-vs-janitor, transition-boundary, and fault-injection bugs.
5. **End-to-End Spike (`soldr` + `gh-runner`):**
   - `forge-ci/gh-runner` NixOS module (`modules/artifact-uploader.nix`) to run the per-runner uploader daemon.
   - `forge-ci/soldr` opt-in spike wiring in `_ci-cross-build-linux.yml` and `_ci-target-run.yml` with transparent fallback to `actions/upload-artifact` / `actions/download-artifact`.

---

## 2. End-to-End Architecture

```mermaid
flowchart LR
  subgraph Dell["Dell gh-runner Host (x86_64 Linux)"]
    Job["soldr cross-build job<br/>(exits in <1s after handoff)"]
    SpoolLocal["Local Spool Queue<br/>(/var/cache/forge-artifact-uploader)"]
    Daemon["forge-artifact daemon<br/>(background uploader)"]
    Job -->|"1. atomic handoff"| Daemon
    Daemon <--> SpoolLocal
  end

  subgraph Render["Render.com: artifacts.forge-ci.com (Rust / Axum / Tokio)"]
    API["Async HTTP Handler<br/>register / upload / lease / stream"]
    DiskSpool["Persistent Disk Spool<br/>(/var/data/spool + watch channel)"]
    Janitor["Aggressive Janitor<br/>(Spool GC + R2 TTL/Budget + Multipart Abort)"]
    API -->|"2. register (Pending)<br/>3. stream PUT -> disk"| DiskSpool
    DiskSpool -->|"4. async multipart commit"| R2
    Janitor --> DiskSpool
    Janitor --> R2
  end

  subgraph Cloudflare["Cloudflare R2 (forge-ci-artifacts)"]
    R2["S3-compatible Object Store<br/>($0 egress, 10GB free tier)"]
  end

  subgraph Native["Native Target Runner (macOS / Windows / ARM64)"]
    Fetch["forge-artifact fetch / HTTP client"]
  end

  Daemon -->|"background chunked/stream PUT"| API
  Fetch -->|"if Uploading: 200 OK stalled HTTP stream (lease)"| API
  Fetch -->|"if Ready: 302 Found presigned GET"| R2
```

---

## 3. Component Design

### Part A — `artifacts.forge-ci.com` Rust Service (`forge-artifacts-core` + `forge-artifacts-server`)

#### Artifact State Machine
```
          register()            PUT /upload starts           EOF + SHA-256 OK          R2 complete
[Absent] ───────────▶ [Pending] ──────────────────▶ [Uploading] ─────────────▶ [Committing] ─────▶ [Ready (R2)]
                          │                             │                           │
                          │ register/stall timeout      │ disconnect / stall /      │ R2 permanent error
                          ▼                             │ bad digest / oversize     ▼
                       [Failed] ◀───────────────────────┴────────────────────── [Failed]
```

- **State Transitions & Invariants:**
  - `Pending`: Created by `POST /v1/artifacts/register`. Holds expected metadata (`expected_size`, `expected_sha256`, `ttl_secs`) and a `tokio::sync::watch::Sender<UploadProgress>` initialized at `written_bytes = 0, phase = Pending`. Downloaders arriving NOW can immediately acquire a lease and stall on the HTTP stream waiting for byte 0!
  - `Uploading`: Exactly one active uploader owns a generation token (`upload_id`). Each received chunk is written sequentially to `<spool_dir>/<safe_id>.spool` (via async `tokio::fs::File`), fed into an incremental `sha2::Sha256`, updates `written_bytes`, updates `last_activity_at`, and publishes the new progress via `watch::Sender::send`.
  - `Committing`: Uploader reached clean EOF, byte count matches `expected_size` (if provided), and computed SHA-256 matches `expected_sha256` (if provided). Readers can still stream directly from the local spool at full speed while the background task streams the spool file into R2 (`PutObject` for <= 8 MiB, S3 Multipart Upload for > 8 MiB).
  - `Ready`: Durable in R2 with verified `size_bytes` and `sha256`. Stored in the persistent SQLite/JSON metadata index (survives Render restarts!). New downloaders receive a `302 Found` redirect to a short-lived presigned R2 GET URL. Existing active stream leases finish reading cleanly from the still-open spool file; once `active_leases` drops to `0`, the spool file is unlinked!
  - `Failed`: Triggered on premature uploader disconnect, `upload_stall_timeout`, `pending_timeout`, digest mismatch, size mismatch, or unrecoverable R2 error. Publishes `Phase::Failed(reason)` on the `watch` channel. All stalled downloaders immediately wake and yield an `io::Error` into Hyper's HTTP response body stream — forcing an abrupt chunked termination / TCP reset so clients **never** mistake truncated bytes for a valid EOF.

#### Disk-Spooled Cut-Through Streaming & Lease Safety
- **Zero-RAM-Blowup:** Upload chunks (e.g. 64 KiB) go straight to disk; each downloader opens an independent read handle (`tokio::fs::File`) on the spool path and reads 64 KiB chunks sequentially.
- **No Uploader Backpressure from Slow Readers:** Readers tail the disk file independently; a slow or stalled downloader never slows down the uploader or faster peer downloaders.
- **RAII Lease Guard (`SpoolLeaseGuard`):** Every active HTTP stream or explicit lease increments `spool.active_leases: AtomicUsize` (and tracks a lease entry with deadline). Dropping the response body stream (normal completion, client TCP reset, timeout, or panic) unconditionally decrements `active_leases` and triggers immediate spool unlink if `state == Ready && active_leases == 0`.
- **Zero-`ENOENT` Transition Boundary:** When transitioning `Committing → Ready`, the spool file is NEVER unlinked while holding a valid `SpoolLeaseGuard`; a request arriving during the transition either acquires a guard while `spool_present == true` (and reads from disk) OR sees `state == Ready` (and redirects to R2).

#### HTTP API Surface
| Endpoint | Auth | Semantics |
|---|---|---|
| `GET /healthz` | Public | Health check + spool/R2/active-stream summary |
| `GET /metrics` | Download/Admin | JSON + Prometheus-friendly counters (uploads, active streams, stalled readers, spool bytes, R2 evictions) |
| `POST /v1/artifacts/register` | Upload | Register key in `Pending` state (`expected_size`, `expected_sha256`, `ttl_secs`, `content_type`); returns `upload_id` & URLs |
| `PUT /v1/artifacts/{*key}/upload` | Upload | Stream artifact bytes (supports chunked transfer encoding with unknown length OR `Content-Length`, optional `X-Artifact-Sha256`, `X-Artifact-Ttl-Secs`, `X-Upload-Id`); returns final `{key, sha256, size_bytes, state}` |
| `POST /v1/artifacts/{*key}/lease` | Download | Returns either `{mode: "redirect_r2", url, sha256, size_bytes}` (if Ready) or `{mode: "stream_lease", lease_id, stream_url, state, written_bytes, expected_bytes}` (if Pending/Uploading/Committing) |
| `GET /v1/artifacts/{*key}` | Download | Direct HTTP endpoint: `302 Found` to presigned R2 URL if `Ready` (unless `?stream=1` while spool hot); otherwise `200 OK` streaming response from disk spool, stalling cleanly as bytes arrive! Supports `Range: bytes=N-` |
| `GET /v1/artifacts/{*key}/stream` | Download | Explicit stream endpoint (accepts optional `?lease=<lease_id>`), same cut-through stalled HTTP streaming + `Range` semantics |
| `HEAD /v1/artifacts/{*key}` | Download | Metadata & state (`X-Artifact-State`, `X-Artifact-Written-Bytes`, `X-Artifact-Sha256`, `Content-Length` if known) |
| `DELETE /v1/artifacts/{*key}` | Admin/Upload | Delete artifact from index, spool (once leases drain), and R2 |
| `POST /v1/admin/janitor/sweep` | Admin | Trigger immediate janitor pass (`{"dry_run": true|false}`) and return detailed eviction report |

---

### Part B — Cloudflare R2 Storage & Aggressive Janitor

- **Backing Bucket:** `forge-ci-artifacts` (Cloudflare R2, `WNAM`, `Standard` class, 10 GB/mo free tier, $0 egress).
- **Pure Rust SigV4 S3 Client (`R2ObjectStore`):**
  - Implements the async `ObjectStore` trait (`put_object`, `put_file_multipart`, `head_object`, `list_objects`, `delete_object`, `list_multipart_uploads`, `abort_multipart_upload`, `presign_get_url`).
  - Uses multipart upload (8 MiB parts) for large artifacts so Render RAM stays tiny even for 500+ MiB bundles.
  - Presigned GET URLs expire in 15 minutes by default.
- **Aggressive Janitor (Three-Layer Enforcement):**
  1. **Local Spool Janitor (every 15 s):**
     - Immediately unlinks spools where `state == Ready && active_leases == 0`.
     - Reaps `Pending` uploads that never received bytes within `pending_timeout` (default 120 s) and `Uploading` sessions with no new bytes for `upload_stall_timeout` (default 90 s), waking & aborting stalled readers.
     - Expires unused lease reservations past `lease_reservation_ttl` (default 60 s) and enforces `max_spool_bytes` disk cap.
  2. **R2 Aggressive Janitor (every 5 min + on-demand API):**
     - Deletes expired objects past their TTL (default **24 hours**, hard max **72 hours**).
     - Enforces `max_r2_bytes` cap (default **8 GiB** to keep comfortably inside the 10 GiB R2 free tier), evicting oldest-first.
     - Expiry is the object's own `x-amz-meta-expires-at` (read once per object version); the fallback TTL applies only to objects without it. A failed read keeps the object and is counted and alerted; `HEAD`, `DELETE` and multipart abort have a 10 s deadline and each `LIST` page 60 s; a pass stops reading, deleting or aborting after 3 failures in a row, and retries what failed last, longest-untried first. The R2 pass runs apart from the spool sweep, which waits at most 10 s for each abort of a stalled direct upload; past the TTL ceiling plus one upload session it is deleted without a read.
     - TTL expiry and budget eviction skip keys with a still-valid presigned download URL; because the grants are in memory, budget eviction is suspended for one URL lifetime after a restart and TTL deletion waits one URL lifetime past expiry. The wait uses the current `PRESIGN_TTL_SECS`, so after lowering it, URLs issued before the restart need one old lifetime of patience: lower it when no long download is running. Pins are checked again right before each delete.
     - Lists and aborts incomplete S3 multipart uploads older than **1 hour** so crashed uploads never leak hidden storage.
  3. **R2 Native Bucket Lifecycle Policy (Defense in Depth):**
     - Bucket-level rule: expire all objects after 3 days + abort incomplete multipart uploads after 1 day.

---

### Part C — Per-Runner Async Uploader Daemon & Client CLI (`forge-artifact`)

- **`forge-artifact daemon` (runs on each Dell `gh-runner` host):**
  - Listens on loopback HTTP (`127.0.0.1:7891`, configurable) + local spool dir (`/var/cache/forge-artifact-uploader`).
  - `POST /handoff`: accepts a local file or directory path + artifact key + TTL; atomically moves/hardlinks or tars it into the daemon's local spool, computes SHA-256, calls `POST /v1/artifacts/register` on `artifacts.forge-ci.com` (with short timeout so registration is immediate), persists the job record to disk (`queue.json` / per-item `.meta.json` for crash recovery), enqueues it to the bounded background worker pool (`max_concurrent_uploads = 3`), and returns `202 Accepted` immediately!
  - Background workers stream each queued artifact via chunked `PUT /v1/artifacts/{key}/upload` with exponential backoff retry on 5xx / transient network errors, delete the local spool file on `200 OK`, and enforce a local spool disk cap (`max_local_spool_bytes`, default 20 GiB).
- **`forge-artifact handoff` (called by CI build job):**
  - Packages target paths (if multiple files/dirs) into an uncompressed `.tar` (since `*-tests.tar.zst` is already zstd-compressed!) or passes a single file directly.
  - Sends handoff to local daemon (`FORGE_ARTIFACT_UPLOADER_URL`, e.g. `http://127.0.0.1:7891`); if no local daemon is present (e.g. GitHub-hosted runner), falls back to direct streaming upload to `artifacts.forge-ci.com`!
- **`forge-artifact fetch` (called by downstream native runner on Linux / macOS / Windows):**
  - Calls `POST /v1/artifacts/{key}/lease` (with retry/wait if the producer is milliseconds away from registering).
  - If `redirect_r2`: downloads directly from the presigned R2 URL.
  - If `stream_lease`: opens the streaming HTTP connection (`GET /v1/artifacts/{key}/stream?lease=...`), stalls cleanly as bytes stream in, supports `Range` resume on transient TCP drops, verifies final SHA-256, and extracts atomically!

---

### Part D — `gh-runner` & `soldr` Spike Integration

1. **`forge-ci/gh-runner`:**
   - New NixOS module `modules/artifact-uploader.nix` provisioning `forge-artifact-uploader.service` (hardened systemd unit, root-only token file `/var/lib/forge-artifact-uploader/token`, persistent local spool `/var/cache/forge-artifact-uploader`, loopback listener on `127.0.0.1:7891` reachable from runner containers alongside the existing cache gateway).
   - Unit/eval tests verifying module structure and configuration.
2. **`forge-ci/soldr`:**
   - Opt-in spike path in `.github/workflows/_ci-cross-build-linux.yml` and `.github/workflows/_ci-target-run.yml` gated on `vars.FORGE_ARTIFACT_CACHE_URL` / `inputs.artifact_cache_url`:
     - Key format: `soldr/<run_id>/<run_attempt>/<artifact_name>.tar`.
     - Cross-build job hands off `dist/package/` + `dist/<artifact_name>-tests.tar.zst` via `forge-artifact handoff` (exiting in < 2 s instead of blocking 8–20 min!), with automatic fallback to `actions/upload-artifact` if disabled or unreachable.
     - Target-run job fetches via `forge-artifact fetch` (joining the live stream or downloading straight from R2), verifies SHA-256, and falls back transparently to `actions/download-artifact` if unavailable.

---

### Part E — Adversarial Test Matrix

Every subtle concurrency/streaming failure mode is covered by deterministic automated tests (including real loopback TCP sockets, not only in-memory mocks):

1. **Slow trickle uploader vs. fast downloader (HTTP chunked stream stalling):** Uploader drips tiny chunks with delays; downloader stalls cleanly without spinning and receives byte-exact payload.
2. **Pre-first-byte race (`Pending → Uploading`):** Downloader connects before byte 0 is sent; stalls until uploader starts, then streams to completion.
3. **Thundering herd fan-out (10 staggered concurrent downloaders):** Readers attach at 0%, 20%, 50%, 90%, and post-commit; every reader verifies exact SHA-256.
4. **Slow-reader isolation:** One reader halts reading its TCP socket; uploader and fast readers still finish at full speed; slow reader finishes afterward without spool eviction.
5. **Mid-stream uploader crash / truncation attack:** Uploader disconnects after 50% of bytes; stalled downloaders MUST receive a stream error / incomplete read and NEVER accept truncated data as clean EOF.
6. **SHA-256 corruption / spoofed digest:** Uploader sends corrupted bytes mismatching `X-Artifact-Sha256`; upload fails with `422`, R2 commit is skipped, readers fail, spool is deleted.
7. **Janitor vs. active stream lease race (use-after-delete):** Janitor sweeps aggressively while an artifact is `Uploading` and right after `Ready` while a slow reader holds a lease; spool survives until lease drops, then deletes cleanly.
8. **Downloader abrupt disconnect (RAII lease leak test):** Downloader resets TCP connection mid-stall; `active_leases` drops immediately to `0` and spool is freed on completion.
9. **`Committing → Ready` R2 handoff boundary race:** Hammer `GET /v1/artifacts/{key}` across the exact microsecond of R2 commit + spool unlink; zero `404`/`500`/`ENOENT` responses — every caller gets either `200` full stream or `302` R2 redirect.
10. **Duplicate concurrent upload race:** Two uploaders race on the same key — active upload rejects second with `409 Conflict`; failed upload allows clean retry; `Ready` upload with same digest is idempotent.
11. **Stalled uploader dead-man timeout:** Uploader writes 1 KiB and hangs; `upload_stall_timeout` fires, transitions to `Failed`, and unblocks+errors all stalled readers.
12. **Auth, path traversal, & DoS hardening:** Rejects missing/bad tokens (`401`/`403`), `../` and null-byte keys (`400`), oversized streams exceeding `max_artifact_bytes` (`413`) with immediate spool cleanup, and invalid `Range` headers (`416`).
13. **Real TCP HTTP/1.1 chunked streaming + `Range: bytes=N-` resume mid-upload:** Verified over raw TCP / `reqwest` against a bound `TcpListener`.
14. **R2 fault injection & aggressive janitor enforcement:** Simulated R2 503/timeout failures, retry recovery, stale multipart upload abortion, TTL eviction, and `max_r2_bytes` oldest-first eviction.
15. **Runner uploader daemon crash recovery & retry queue:** Handoff succeeds while server is offline (`503` / refused); daemon persists queue, recovers after restart, uploads once server returns, and cleans up local spool.

---

## 4. Implementation & Verification Checklist

- [ ] Create `forge-ci/artifacts.forge-ci.com` Rust workspace (`forge-artifacts-core`, `forge-artifacts-server`, `forge-artifact`)
- [ ] Implement disk-spooled cut-through streaming relay, lease registry, R2 SigV4 store, and aggressive janitor
- [ ] Implement runner async uploader daemon + `handoff` / `fetch` CLI
- [ ] Pass full adversarial test suite + `cargo fmt --check` + `cargo clippy --all-targets -- -D warnings` + multi-stage `Dockerfile` build
- [ ] Add `modules/artifact-uploader.nix` to `forge-ci/gh-runner` + spike integration in `forge-ci/soldr`
- [ ] Provision R2 S3 API keys + R2 lifecycle rule, deploy `artifacts-forge-ci-com` on Render.com with persistent disk, and wire `artifacts.forge-ci.com` DNS
- [ ] Run live end-to-end slow-upload → stalled-stream-download → R2-redirect → janitor-sweep proof against production `https://artifacts.forge-ci.com`
