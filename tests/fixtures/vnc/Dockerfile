# A tiny X11 desktop with a VNC server, for end-to-end tests.
FROM debian:bookworm-slim
RUN set -eux; apt-get update; apt-get install -y --no-install-recommends xvfb x11vnc xterm x11-apps x11-xserver-utils xdotool xfonts-base openssl; rm -rf /var/lib/apt/lists/*
COPY start.sh /start.sh
RUN chmod +x /start.sh
# Screen size and VNC password are fixed so tests can rely on them.
ENV ARC_VNC_PASSWORD=vncpass ARC_VNC_SIZE=1280x800
# 5900 speaks plain RFB; 5902 adds TLS through VeNCrypt with a self-signed certificate.
EXPOSE 5900 5902
ENTRYPOINT ["/start.sh"]
