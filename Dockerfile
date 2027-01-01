# syntax=docker/dockerfile:1.7
FROM rust:1.85-bookworm AS engine-builder
WORKDIR /src
COPY engine ./engine
RUN cargo build --manifest-path engine/Cargo.toml --release -p e84n-api

FROM node:22-bookworm AS ui-builder
WORKDIR /src/ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci
COPY ui ./
RUN npm run build

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl python3 bash unzip procps \
    && rm -rf /var/lib/apt/lists/*
RUN groupadd --gid 10001 84n && useradd --uid 10001 --gid 10001 --home-dir /app --shell /usr/sbin/nologin 84n
WORKDIR /app
COPY --from=engine-builder /src/engine/target/release/e84n-api /app/e84n-api
COPY --from=ui-builder /src/ui/dist /app/ui/dist
COPY scripts /app/scripts
COPY deploy /app/deploy
COPY schemas /app/schemas
RUN mkdir -p /app/data/db /app/data/reports /app/data/artifacts /app/data/wordlists /app/data/payloads \
    && chown -R 84n:84n /app
ENV E84N_BIND=0.0.0.0:8411 \
    E84N_DATA_DIR=/app/data \
    E84N_DB_PATH=/app/data/db/84n.db \
    E84N_SCRIPTS_DIR=/app/scripts \
    E84N_PHASES_DIR=/app/scripts/phases \
    E84N_WORDLISTS_DIR=/app/data/wordlists \
    E84N_UI_DIR=/app/ui/dist \
    E84N_EGRESS_ALLOW_DIRECT=false \
    TERMINAL_ENABLED=false \
    RUST_LOG=e84n_api=info,tower_http=info
USER 84n:84n
EXPOSE 8411
VOLUME ["/app/data"]
HEALTHCHECK --interval=15s --timeout=3s --retries=5 CMD curl -fsS http://127.0.0.1:8411/healthz || exit 1
ENTRYPOINT ["/app/e84n-api"]
