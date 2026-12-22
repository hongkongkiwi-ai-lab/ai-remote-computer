# An xrdp server with an Xorg session, for end-to-end tests of the RDP backend.
# Sign in as `tester` with password `rdppass`. xrdp negotiates TLS security only: it
# does not implement NLA (CredSSP), so that path needs a Windows machine.
# `adduser xrdp ssl-cert` lets the packaged `xrdp` user read the TLS key.
# Trixie for xrdp 0.10: xrdp 0.9 answers the licensing step with a placeholder
# certificate whose RSA modulus is shorter than 512 bits, which IronRDP refuses.
FROM debian:trixie-slim
RUN set -eux; apt-get update; apt-get install -y --no-install-recommends xrdp xorgxrdp xterm xfonts-base x11-xserver-utils; rm -rf /var/lib/apt/lists/*; useradd -m -s /bin/bash tester; echo 'tester:rdppass' | chpasswd; adduser xrdp ssl-cert
COPY start.sh /start.sh
RUN chmod +x /start.sh
EXPOSE 3389
ENTRYPOINT ["/start.sh"]
