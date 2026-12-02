# Upload Architecture Benchmarks & Hybrid Direct-to-R2 Evaluation

This document evaluates the three upload architectures implemented for `artifacts.forge-ci.com` (`#1`, `#2`, and `#4`, tracked under `forge-ci/forge-ci.com#69`):

1. **v0.3.0 Baseline — Sequential Chunked Relay + Deferred R2 Commit**
   - Single-flight 4 MiB chunks sent sequentially to `POST /v1/upload-chunk/{key}`.
   - R2 upload does not begin until `POST /v1/upload-complete/{key}` finishes receiving the entire artifact.
2. **v0.4.0 Pipelined Cut-Through Relay — Concurrent Positional `pwrite` (`#2`) + Stream-Through R2 Multipart (`#1`)**
   - Client pipelines up to 4 chunks concurrently; server writes each chunk lock-free via `FileExt::write_all_at` (`pwrite(2)`), coalesces frames up to 256 KiB (while flushing immediately within the first 512 KiB for minimal cut-through TTFB), maintains a `BTreeMap` interval set + `contiguous_bytes` watermark, and advances rolling SHA-256 strictly in order.
   - As soon as `contiguous_bytes` crosses each `8 MiB` boundary, the server lazily starts an R2 multipart upload and dispatches bounded concurrent `UploadPart` tasks (max 3 in flight, exponential backoff retries) while chunks are still arriving.
   - On `/v1/upload-complete`, only the `< 8 MiB` tail part (if any) + `CompleteMultipartUpload` remain.
3. **v0.4.0 Hybrid Direct-to-R2 Presigned Multipart (`#4`)**
   - `POST /v1/direct-r2/init/{key}` checks whether an active `stream_lease` waiter is already attached (or reserved) or `size_bytes < 8 MiB`.
   - If a live downstream waiter is present (or the artifact is `< 8 MiB`), the server returns `{"mode": "relay_chunked"}` so the client uses path #2 for sub-second cut-through streaming.
   - Otherwise, the server creates an R2 multipart upload, presigns `PUT` `UploadPart` URLs (`1..=N`), and the client uploads 8 MiB parts concurrently straight to Cloudflare R2. `POST /v1/direct-r2/complete/{key}` completes the multipart upload, verifies via `HEAD`, and transitions the entry directly to `Ready` with **zero bytes touching Render disk or bandwidth**.

---

## Measured Local Benchmark (32 MiB Artifact)

Reproducible via:

```bash
cargo test --release -p forge-artifacts-server --test adversarial bench_compare_upload_paths -- --ignored --nocapture
```

Configuration: 32 MiB deterministic payload, 4 MiB relay chunks (8 chunks), 8 MiB R2 parts (4 parts), simulated `25 ms` WAN RTT per HTTP request and `80 ms` R2 per-part upload latency (`--release` profile):

| Upload Path | Chunk Ingest Phase | `/complete` Tail | Total Wall Time | Speedup vs Baseline | Render Spool Disk Used | Live Cut-Through Streaming |
|---|---:|---:|---:|---:|---:|---|
| **1. v0.3.0 Baseline** (sequential + deferred R2) | ~666 ms – 1,811 ms | 395 ms – 399 ms | **1.07 s – 2.21 s** | 1.0× | 32 MiB | Yes |
| **2. v0.4.0 Pipelined 4× `pwrite` + Stream-Through R2** (`#1` + `#2`) | ~185 ms – 544 ms | 167 ms* | **0.71 s – 1.12 s** | **1.5× – 2.0×** | 32 MiB | **Yes (sub-second TTFB)** |
| **3. v0.4.0 Direct-to-R2 Presigned Multipart** (`#4`) | ~198 ms – 439 ms | **40 ms – 51 ms** | **0.25 s – 0.48 s** | **4.3× – 4.6×** | **0 B** | Fallback to `#2` when waiter attached |

*\*When chunk ingest completes faster than R2 can absorb 8 MiB parts (as on loopback), `/v1/upload-complete` simply joins the already-in-flight R2 part tasks instead of starting R2 upload from byte 0. On real WAN links where runner-to-Render ingest takes several seconds (e.g. 5–20 s for 100–500 MiB bundles), all full 8 MiB parts finish uploading to R2 before the last chunk arrives, reducing `/v1/upload-complete` tail latency from seconds down to a single tail part + XML complete (~150–300 ms).*

---

## Analytical Production Model (100 MiB CI Artifact on Render Standard + Cloudflare R2)

Assuming a GitHub Actions runner uploading a 100 MiB tarball (`~25 MB/s` effective single-stream TCP throughput, `~60 MB/s` with 4× concurrency, `50 ms` WAN RTT, Render→R2 `~80 MB/s` across 3 concurrent parts):

| Metric | v0.3.0 Baseline | v0.4.0 Pipelined + Stream-Through (`#1` + `#2`) | v0.4.0 Direct-to-R2 (`#4`) |
|---|---:|---:|---:|
| Runner upload phase | ~5.3 s (25 serial chunks × RTT) | ~1.8 s (4× pipelined) | ~1.5 s (direct to R2 edge) |
| `/complete` R2 commit tail | ~1.5 s (full 100 MiB after EOF) | **~0.25 s** (4 MiB tail + XML complete) | **~0.15 s** (XML complete + HEAD) |
| **Total publish latency** | **~6.8 s** | **~2.05 s (3.3× faster)** | **~1.65 s (4.1× faster)** |
| **Downstream TTFB (live waiter)** | ~0.25 s | **~0.10 s** (immediate 512 KiB flush) | Automatic fallback to `#2` (~0.10 s) |
| **Render disk & egress** | 100 MiB write + 100 MiB R2 + N×100 MiB streams | 100 MiB write + 100 MiB R2 + N×100 MiB streams | **0 B disk / 0 B relay bandwidth** |

---

## Decision Matrix & Hybrid Policy (`#4`)

- **Always prefer Cut-Through Relay (`#1` + `#2`)** when:
  - A downstream runner already holds a `stream_lease` or reservation on `key` (hot CI fan-out: build → native test runners start extracting bytes within ~100 ms, overlapping transfer with build upload!).
  - Artifact is `< 8 MiB` (`DIRECT_R2_MIN_BYTES`, where multipart overhead isn't worthwhile).
- **Use Direct-to-R2 Presigned Multipart (`#4`)** when:
  - Artifact is `>= 8 MiB` AND no downstream `stream_lease` waiter is currently attached (e.g., archive/cache uploads, release assets, or build steps finishing well ahead of downstream jobs).
  - Eliminates Render disk I/O and double-hop bandwidth entirely, protecting Render's ephemeral disk budget while delivering the lowest possible publish wall time.
