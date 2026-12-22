# Runtime image for `arc`. Nothing is compiled here: `.github/workflows/release.yml`
# unpacks the Linux musl release archives into dist/linux-amd64/arc and
# dist/linux-arm64/arc before the build.
ARG TARGETARCH

FROM debian:bookworm-slim AS base-amd64
COPY --chmod=0755 dist/linux-amd64/arc /usr/local/bin/arc

FROM debian:bookworm-slim AS base-arm64
COPY --chmod=0755 dist/linux-arm64/arc /usr/local/bin/arc

FROM base-${TARGETARCH}

RUN apt-get update \
    && apt-get install -y --no-install-recommends tesseract-ocr openssh-client ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# arc keeps the device store, master key and audit log in ARC_CONFIG_DIR and reads its
# policy and tokens from ARC_CONFIG. Mount /config writable by uid 65534 and put a
# config.toml there (policy and [[tokens]]): ARC_CONFIG names that file, so a missing
# config is an error, and arc serve refuses a non-loopback listener without tokens, so
# the container fails fast without them.
ENV ARC_CONFIG_DIR=/config \
    ARC_CONFIG=/config/config.toml \
    HOME=/config

VOLUME /config

EXPOSE 8787

# nobody
USER 65534:65534

ENTRYPOINT ["arc"]
CMD ["serve", "--http", "0.0.0.0:8787"]
