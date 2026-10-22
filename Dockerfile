# syntax=docker/dockerfile:1.7

FROM rust:1-bookworm AS builder
WORKDIR /app

COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src/bin && \
    echo 'fn main() {}' > src/main.rs && \
    echo 'fn main() {}' > src/bin/behemoth_mcp.rs && \
    echo '' > src/lib.rs && \
    cargo build --release --bin behemoth && \
    rm -rf src

COPY src ./src
COPY migrations ./migrations
COPY static ./static
COPY AGENTS.md ./
RUN touch src/main.rs src/lib.rs src/bin/behemoth_mcp.rs && cargo build --release --bin behemoth

# Named volumes are root-owned; pre-create /data as uid 65532 (distroless cannot chown).
FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 65532 nonroot \
    && mkdir -p /app /data \
    && useradd --uid 65532 --gid 65532 --home-dir /app --shell /usr/sbin/nologin nonroot \
    && chown -R nonroot:nonroot /data /app

WORKDIR /app
COPY --from=builder --chown=nonroot:nonroot /app/target/release/behemoth /app/behemoth

ENV BEHEMOTH_DB=/data/behemoth.db \
    BEHEMOTH_BIND=0.0.0.0:3000

EXPOSE 3000
USER nonroot:nonroot
VOLUME ["/data"]

ENTRYPOINT ["/app/behemoth"]
