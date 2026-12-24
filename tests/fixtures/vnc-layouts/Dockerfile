# Four tiny X11 desktops with a VNC server each, under a different keyboard
# layout, for the non-US typing test. German (`de`) listens on 5960, French
# (`fr`) on 5961, Russian (`ru`) on 5962 and Japanese (`jp`) on 5963.
FROM debian:bookworm-slim
RUN set -eux; apt-get update; apt-get install -y --no-install-recommends xvfb x11vnc xterm x11-xserver-utils x11-xkb-utils xkb-data xclip xfonts-base; rm -rf /var/lib/apt/lists/*
COPY start.sh /start.sh
COPY cliphex /usr/local/bin/
RUN chmod +x /start.sh /usr/local/bin/cliphex
# Screen size and VNC password are fixed so tests can rely on them. A UTF-8
# locale makes the terminal accept characters outside Latin-1.
ENV ARC_VNC_PASSWORD=vncpass ARC_VNC_SIZE=1280x800 LANG=C.UTF-8
# 5960 de, 5961 fr, 5962 ru, 5963 jp; see start.sh.
EXPOSE 5960 5961 5962 5963
ENTRYPOINT ["/start.sh"]
