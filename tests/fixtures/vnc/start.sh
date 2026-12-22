#!/bin/sh
# Starts Xvfb, a terminal and a clock (so the screen is not static), then x11vnc on :0.
set -eu
Xvfb :99 -screen 0 "${ARC_VNC_SIZE}x24" -nolisten tcp &
sleep 1
DISPLAY=:99 xterm -geometry 80x24+0+0 -title "arc-test" &
DISPLAY=:99 xclock -update 1 -geometry +200+0 &
DISPLAY=:99 xsetroot -solid '#336699' &
exec x11vnc -display :99 -forever -shared -rfbport 5900 -passwd "$ARC_VNC_PASSWORD" -quiet
