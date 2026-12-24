# Multi-stage static musl build -> distroless/static:nonroot (<25 MB, zero shell, zero glibc).
FROM rust:1.97-alpine AS builder

RUN apk add --no-cache musl-dev gcc g++ make cmake perl linux-headers

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY ui/dist ./ui/dist
COPY docs/assets/hallow-mark.svg ./docs/assets/hallow-mark.svg

RUN cargo build --release --bin hallow \
    && mkdir -p /data/hallow-cold /data/hallow-wal \
    && chown 65532:65532 /data/hallow-cold /data/hallow-wal

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /src/target/release/hallow /usr/local/bin/hallow
COPY --from=builder --chown=65532:65532 /data/hallow-cold /data/hallow-cold
COPY --from=builder --chown=65532:65532 /data/hallow-wal /data/hallow-wal

EXPOSE 4317 4318 9090 9095

ENTRYPOINT ["/usr/local/bin/hallow"]
CMD ["run"]
