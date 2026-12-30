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

## Verified pieces for an isolated supervisor

The `forge-artifact` library's `piece-observer` feature is off by default.
Even with the feature compiled, only an in-process supervisor can install
an observer. No CLI flag, HTTP field or environment variable enables it.

1. Give each repository trust domain its own daemon, private listener and
   spool. Never share an observed daemon with forks or untrusted jobs.
2. Independently authorize the Soldr block and its signer. Supply an
   `observer::ArtifactPin` with the trusted repository, exact key, encoded
   byte count, SHA-256 and Soldr block ID. Never derive a pin from a job's
   request, the downloaded bytes or a manifest accompanying them.
3. Call `PieceObserver::new(pin, canonical_header, stride, hashes)` with the
   exact compact Soldr v1 header JSON in its original field order, the
   manifest chunk size and ordered raw BLAKE3 hashes. The constructor
   checks the pinned header and reconstructs the Merkle root for raw slices.
   For a compressed archive, slice the compressed file itself.
4. Pass the observer to `DaemonState::with_piece_observer` before building
   routers. Keep the returned receiver private to this one block. A
   `VerifiedPiece` owns its bytes and identifies the index within that block.
   The supervisor owns authorization, peer transfers and shutdown.

The single-flight download leader requires matching key, expected size
and expected SHA-256. Stream uploads require a matching key and declared
size. Their final SHA-256 becomes available only after ingestion. Each
piece must independently match its pinned digest before delivery. A
piece proves only its own bytes. It never signals a completed upload,
durability or a cache hit. Whole-file validation and publication retain
their original behavior. A restart discards the incomplete piece and
skips previously reported indices within that transfer.

One observer admits one active transfer, up to 65,536 hashes, one assembly
buffer and two queued pieces of up to 4 MiB each. It retains no file
handles or spool entries. Cancellation, a missing mapping, a full queue,
a closed receiver or a digest mismatch leaves the normal path running.
A supervisor may miss pieces and must retain its fallback.

Run the loopback tests and optional single-thread SHA-256 plus handoff
measurement with

```sh
soldr cargo test -p forge-artifact --lib --features piece-observer observer_tests -- --include-ignored --nocapture
```

### Verify a producer's full layer

With the same feature enabled, a trusted supervisor can use
`observer::producer::bind_layer` for steps 2–3 above. It verifies one
immutable, fully encoded file against both the Forge cache FCM1 mirror
manifest and the signed Soldr v1 block. It supports raw Soldr slices of
that file, including a compressed file. Deltas are unsupported.

* Build a `LayerScope` from independent approvals. Pin the exact repository,
  branch, commit, compatibility key, artifact key, byte count, SHA-256,
  Soldr block ID, Ed25519 signer and digest of already validated v2
  evidence. Enforce repository ID, ref, event, run/attempt, fork policy,
  expiry and access controls outside this library. The block's trust
  tier is unsigned and cannot authorize a signer.
* On a blocking worker, call
  `bind_layer(&scope, mirror_key, fcm1_bytes, signed_block_json, file)`.
  Use a private mirror key of at least 32 bytes specific to that trust
  domain. FCM1 authenticates content without repository or key names.
  Supply a finite file starting at offset zero and cap each metadata
  input at 16 MiB. Keep all authority and key material outside jobs.
* The helper checks the HMAC, exactly one block signature, header and
  Merkle root. In one pass with a 64 KiB buffer it verifies both sets
  of piece digests and both whole-file digests, allowing different
  chunk sizes. Only then does it return a `VerifiedLayer` with the pin,
  observer and receiver for step 4. This pass runs on the producer
  before handoff. It does not register a daemon, persist a mapping,
  issue evidence or enable a peer transfer.
