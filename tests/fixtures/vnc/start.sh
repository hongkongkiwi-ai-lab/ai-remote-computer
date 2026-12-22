#!/bin/sh
# Starts Xvfb, waits for it, then runs a terminal and a clock (so the screen is
# not static) on a blue root, and finally x11vnc on display :99.
set -eu
Xvfb :99 -screen 0 "${ARC_VNC_SIZE}x24" -nolisten tcp &
export DISPLAY=:99
# Clients exit at once if they start before the X server accepts connections.
until xsetroot -solid '#336699' 2>/dev/null; do
    sleep 0.2
done
xterm -geometry 80x24+0+0 &
xclock -update 1 -geometry +200+0 &
exec x11vnc -display :99 -forever -shared -rfbport 5900 -passwd "$ARC_VNC_PASSWORD" -quiet
