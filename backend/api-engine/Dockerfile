# syntax=docker/dockerfile:1
# ---------------------------------------------------------------------------
# FlowForge engine image.
#
#   docker build -t flowforge-api .
#
# Multi-stage: compile in a full Rust image, ship a slim runtime.
# The binary is dynamically linked against glibc; Debian slim carries it.
# ---------------------------------------------------------------------------

FROM rust:1-slim-bookworm AS builder

RUN apt-get update \
 && apt-get install -y --no-install-recommends pkg-config libssl-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Cache dependency compilation: copy manifests first, build a stub, then source.
COPY Cargo.toml Cargo.lock ./
COPY crates/core-engine/Cargo.toml crates/core-engine/Cargo.toml
RUN mkdir -p crates/core-engine/src \
 && echo 'fn main() {}' > crates/core-engine/src/main.rs \
 && echo '' > crates/core-engine/src/lib.rs \
 && cargo build --release --bin flowforge-api \
 && rm -rf crates/core-engine/src

COPY crates ./crates
# Touch so cargo rebuilds the (now real) sources.
RUN touch crates/core-engine/src/main.rs crates/core-engine/src/lib.rs \
 && cargo build --release --bin flowforge-api

# ---------------------------------------------------------------------------

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --create-home flowforge

COPY --from=builder /build/target/release/flowforge-api /usr/local/bin/flowforge-api

USER flowforge
EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=5 \
  CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/flowforge-api"]
