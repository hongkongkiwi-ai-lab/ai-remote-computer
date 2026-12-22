# A tiny X11 desktop with a VNC server, for end-to-end tests.
FROM debian:bookworm-slim
RUN set -eux; apt-get update; apt-get install -y --no-install-recommends xvfb x11vnc xterm x11-apps x11-xserver-utils xdotool xfonts-base; rm -rf /var/lib/apt/lists/*
COPY start.sh /start.sh
RUN chmod +x /start.sh
# Screen size and VNC password are fixed so tests can rely on them.
ENV ARC_VNC_PASSWORD=vncpass ARC_VNC_SIZE=1280x800
EXPOSE 5900
ENTRYPOINT ["/start.sh"]
