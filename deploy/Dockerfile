# Stage 1: UI build
FROM node:22-alpine AS ui-build
WORKDIR /ui
COPY ui/package*.json ./
RUN npm ci
COPY ui/ ./
RUN npm run build

# Stage 2: Rust build
FROM rust:1-bookworm AS engine-build
WORKDIR /engine
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev ca-certificates && rm -rf /var/lib/apt/lists/*
COPY engine/ ./
RUN cargo build --release -p e84n-api

# Stage 3: Runtime
FROM debian:bookworm-slim AS runtime
ENV DEBIAN_FRONTEND=noninteractive
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl wget git jq sqlite3 tzdata iproute2 iputils-ping dnsutils procps file unzip \
  && rm -rf /var/lib/apt/lists/*

COPY deploy/tool-install.sh /tmp/tool-install.sh
RUN chmod +x /tmp/tool-install.sh && /tmp/tool-install.sh && rm /tmp/tool-install.sh

COPY --from=engine-build /engine/target/release/e84n-api /usr/local/bin/84n-engine
COPY --from=ui-build /ui/dist /app/ui/dist
COPY engine/catalog /app/catalog
COPY assets/brand /app/assets/brand
COPY deploy/entrypoint.sh /usr/local/bin/84n-entrypoint
RUN chmod +x /usr/local/bin/84n-engine /usr/local/bin/84n-entrypoint

ENV E84N_BIND=0.0.0.0:8411
ENV E84N_DATA_DIR=/app/data
EXPOSE 8411
VOLUME ["/app/data"]
HEALTHCHECK --interval=30s --timeout=5s --retries=5 --start-period=20s CMD curl -fsS http://localhost:8411/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/84n-entrypoint"]
CMD ["84n-engine"]
