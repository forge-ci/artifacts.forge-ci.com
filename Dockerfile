# syntax=docker/dockerfile:1
# Multi-stage Rust build for artifacts.forge-ci.com.
# Runs rustfmt, clippy (-D warnings), and the full adversarial test suite inside
# the image build so Render cannot deploy code that fails any gate.

FROM rust:1-bookworm AS builder
WORKDIR /src

# Install rustfmt & clippy for the in-build gate.
RUN rustup component add rustfmt clippy

COPY Cargo.toml Cargo.lock ./
COPY crates crates

# Run full quality & adversarial test gates before producing the release binary.
RUN cargo fmt --all -- --check \
 && cargo clippy --workspace --all-targets -- -D warnings \
 && cargo test --workspace --all-targets \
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
