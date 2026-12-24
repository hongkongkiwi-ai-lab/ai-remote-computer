# An xrdp 0.9 server with an Xorg session, for the licence limit of the RDP backend.
# Same values as tests/fixtures/rdp: sign in as `tester` with password `rdppass`; xrdp
# negotiates TLS security only (no NLA).
#
#   docker build -t arc-test-rdp09 tests/fixtures/rdp09
#   docker run -d --rm -p 3391:3389 arc-test-rdp09
#   ARC_TEST_RDP=127.0.0.1:3391 ARC_TEST_RDP_PASSWORD=rdppass \
#     cargo test -p arc-backend-rdp --test live_rdp -- --ignored --nocapture
#
# That test fails until IronRDP accepts the licence certificate. xrdp 0.9 answers the
# logon with one hard-coded SERVER_LICENSE_REQUEST whose placeholder certificate declares
# a 512-bit RSA key but holds a 511-bit modulus, which IronRDP refuses ("RSA public key
# modulus is shorter than 512 bits"), and then takes any licence PDU as a valid answer.
# xrdp 0.10 (tests/fixtures/rdp) sends a real certificate instead. The IronRDP change
# that would let the test pass is ironrdp-license-modulus.patch next to this file.
# Debian 11 ships xrdp 0.9.21.1 and has moved from deb.debian.org to archive.debian.org,
# whose Release files are past their date.
FROM debian:bullseye-slim
RUN set -eux; \
    printf 'deb http://archive.debian.org/debian bullseye main\ndeb http://archive.debian.org/debian-security bullseye-security main\n' > /etc/apt/sources.list; \
    apt-get -o Acquire::Check-Valid-Until=false update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends xrdp xorgxrdp xterm xfonts-base x11-xserver-utils; \
    rm -rf /var/lib/apt/lists/*; \
    useradd -m -s /bin/bash tester; echo 'tester:rdppass' | chpasswd; adduser xrdp ssl-cert
COPY start.sh /start.sh
RUN chmod +x /start.sh
EXPOSE 3389
ENTRYPOINT ["/start.sh"]
