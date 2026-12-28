# artifacts.forge-ci.com

Streaming cut-through artifact cache for `forge-ci` — eliminates the cross-build upload bottleneck between x86_64 Linux Dell runners and native macOS / Windows / ARM64 target runners.

## Architecture

- **`forge-artifacts-server`** (Render.com persistent Rust service at `artifacts.forge-ci.com`):
  - Disk-spooled async cut-through streaming relay (`tokio` + `axum`).
  - Makes artifacts available to downloaders **immediately** upon registration/upload start.
  - Supports **direct presigned Cloudflare R2 redirects (`302 Found`)** once committed, and **stalled HTTP/1.1 streaming (known-length + chunked + `Range`)** pinned by RAII stream leases while an upload is still in flight.
  - Built-in **aggressive janitor** for local spool GC, R2 TTL expiry, R2 byte-budget eviction (8 GiB default cap under the 10 GB R2 free tier), and orphan S3 multipart abort.
- **`forge-artifact`** (per-runner async uploader daemon + CLI):
  - `forge-artifact daemon`: runs on each `gh-runner` host, accepts local handoffs in `< 1 s`, registers immediately with `artifacts.forge-ci.com`, streams uploads in the background with bounded concurrency & crash recovery, and cleans up its local spool.
  - `forge-artifact handoff`: invoked by CI build jobs (`soldr`) for instant handoff with automatic fallback to direct upload.
  - `forge-artifact fetch`: invoked by downstream native runners to download via R2 redirect or join the live cut-through stream with `Range` resume and SHA-256 verification.

See [`DESIGN.md`](DESIGN.md) for the complete architecture, API contract, and adversarial test matrix.

## Development & Adversarial Verification

```bash
./lint                                     # soldr lint --check + zccache fp cache
soldr lint --check                         # direct Rust fmt + clippy via soldr
soldr cargo test --workspace --all-targets
```
