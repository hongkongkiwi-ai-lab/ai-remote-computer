# A controlled RustDesk endpoint for end-to-end tests of the RustDesk backend:
# RustDesk 1.5.5 in service mode on an Xvfb display with a terminal, registered
# with the rendezvous server named in ARC_RUSTDESK_SERVER.
FROM debian:bookworm-slim
ARG RUSTDESK_VERSION=1.5.5
ARG TARGETARCH
RUN set -eux; apt-get update; apt-get install -y --no-install-recommends xvfb xterm x11-xserver-utils ca-certificates curl; rm -rf /var/lib/apt/lists/*
# The tray library is only a Recommends of the package, and `rustdesk --server`
# panics without it.
RUN set -eux; arch=x86_64; checksum=351ad84e10042e061170287ef5332c9fd8d2c8a41596441ea1fefbc452f4f26f; if [ "$TARGETARCH" = arm64 ]; then arch=aarch64; checksum=3d9e5f106b7844a306f6b7041075c47510693b62b3aff3b37d69edb99e5d2520; fi; curl -fsSLo /tmp/rustdesk.deb "https://github.com/rustdesk/rustdesk/releases/download/${RUSTDESK_VERSION}/rustdesk-${RUSTDESK_VERSION}-${arch}.deb"; echo "$checksum  /tmp/rustdesk.deb" | sha256sum -c -; apt-get update; apt-get install -y --no-install-recommends /tmp/rustdesk.deb libayatana-appindicator3-1; rm -f /tmp/rustdesk.deb; rm -rf /var/lib/apt/lists/*
COPY start.sh /start.sh
RUN chmod +x /start.sh
ENTRYPOINT ["/start.sh"]
