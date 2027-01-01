# Multi-stage build -> distroless/cc:nonroot, which has no shell. With glibc and not with musl, which
# copies memory so slowly that short logs only run at 86% of the speed.
FROM rust:1.97-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends autoconf automake cmake libtool nasm \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY THIRD_PARTY_NOTICES.md ./
COPY src ./src
COPY crates ./crates
COPY assets ./assets
COPY ui/dist ./ui/dist
COPY docs/assets/hallow-mark.svg ./docs/assets/hallow-mark.svg

RUN cargo build --release --bin hallow --features fast-gzip \
    && mkdir -p /data/hallow-cold /data/hallow-wal \
    && chown 65532:65532 /data/hallow-cold /data/hallow-wal

# What reads the journal of the host for [sources.journald], with its libraries. Some are only loaded
# when a text in the journal is compressed.
FROM debian:13-slim AS journal

RUN apt-get update \
    && apt-get install -y --no-install-recommends systemd \
    && libraries="$(ldd /usr/bin/journalctl | grep -o '/[^ ]*') \
        $(ldconfig -p | grep -oE '/[^ ]*/lib(zstd|lz4|lzma|gcrypt|gpg-error)\.so\.[0-9]+$')" \
    && for file in /usr/bin/journalctl $libraries; do \
        folder="/journal$(readlink -f "$(dirname "$file")")"; \
        mkdir -p "$folder" && cp -L "$file" "$folder/"; \
    done

FROM gcr.io/distroless/cc-debian13:nonroot

LABEL org.opencontainers.image.title="Hallow" \
      org.opencontainers.image.description="Ultra-fast router and collector for logs, metrics, traces and security. Cuts log bills by up to 96.6%." \
      org.opencontainers.image.source="https://github.com/surya-koritala/Hallow" \
      org.opencontainers.image.url="https://github.com/surya-koritala/Hallow" \
      org.opencontainers.image.licenses="AGPL-3.0-only AND LicenseRef-Hallow-Enterprise"

COPY --from=journal /journal /
COPY --from=builder /src/target/release/hallow /usr/local/bin/hallow
COPY --from=builder --chown=65532:65532 /data/hallow-cold /data/hallow-cold
COPY --from=builder --chown=65532:65532 /data/hallow-wal /data/hallow-wal

EXPOSE 4317 4318 9090 9095

ENTRYPOINT ["/usr/local/bin/hallow"]
CMD ["run"]
