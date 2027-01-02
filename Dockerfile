# syntax=docker/dockerfile:1
# Multi-stage Rust build for artifacts.forge-ci.com.
# Runs the full adversarial test suite inside the image build so Render cannot
# deploy broken binaries; formatting and Clippy are gated in CI via
# `soldr lint --check` (GEN-039).

FROM rust:1-bookworm AS builder
WORKDIR /src

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates crates

# Run the adversarial test suite before producing the release binaries.
RUN cargo test --workspace --all-targets \
 && cargo build --release --bin forge-artifacts-server --bin forge-artifact \
 && strip target/release/forge-artifacts-server target/release/forge-artifact

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --no-create-home app \
 && mkdir -p /var/data/spool \
 && chown -R app:app /var/data

COPY --from=builder /src/target/release/forge-artifacts-server /usr/local/bin/forge-artifacts-server
COPY --from=builder /src/target/release/forge-artifact /usr/local/bin/forge-artifact

USER app
ENV PORT=8080
ENV SPOOL_DIR=/var/data/spool
ENV MALLOC_ARENA_MAX=2
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/forge-artifacts-server"]
