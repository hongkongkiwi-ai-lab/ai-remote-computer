# An xrdp server whose session runs under a German keyboard layout, for the
# typing test of the RDP backend. Same values as tests/fixtures/rdp: sign in as
# `tester` with password `rdppass`; xrdp negotiates TLS security only.
FROM debian:trixie-slim
RUN set -eux; apt-get update; apt-get install -y --no-install-recommends xrdp xorgxrdp xterm xfonts-base x11-xserver-utils x11-xkb-utils xkb-data xclip; rm -rf /var/lib/apt/lists/*; useradd -m -s /bin/bash tester; echo 'tester:rdppass' | chpasswd; adduser xrdp ssl-cert
COPY start.sh /start.sh
RUN chmod +x /start.sh
EXPOSE 3389
ENTRYPOINT ["/start.sh"]
