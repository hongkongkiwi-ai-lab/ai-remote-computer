#!/bin/sh
# Starts Xvfb, waits for it, then runs a terminal and a clock (so the screen is
# not static) on a blue root, and finally x11vnc on display :99.
#
# Port 5900 speaks plain RFB. Port 5902 speaks TLS through VeNCrypt (security
# type 19) with a self-signed certificate made here at start, so every run has a
# new fingerprint; a client that connects with tls-verify=accept-untrusted reports
# it. Both take the password in ARC_VNC_PASSWORD.
set -eu
Xvfb :99 -screen 0 "${ARC_VNC_SIZE}x24" -nolisten tcp &
export DISPLAY=:99
# Clients exit at once if they start before the X server accepts connections.
until xsetroot -solid '#336699' 2>/dev/null; do
    sleep 0.2
done
xterm -geometry 80x24+0+0 &
xclock -update 1 -geometry +200+0 &
x11vnc -display :99 -forever -shared -rfbport 5900 -passwd "$ARC_VNC_PASSWORD" -quiet &
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
    -keyout /tmp/arc-vnc-tls.key -out /tmp/arc-vnc-tls.crt \
    -subj "/CN=arc-test-vnc-tls" 2>/dev/null
cat /tmp/arc-vnc-tls.key /tmp/arc-vnc-tls.crt > /tmp/arc-vnc-tls.pem
exec x11vnc -display :99 -forever -shared -rfbport 5902 \
    -passwd "$ARC_VNC_PASSWORD" -ssl /tmp/arc-vnc-tls.pem -quiet
