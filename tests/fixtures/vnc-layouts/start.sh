#!/bin/sh
# Starts four Xvfb displays, each with its own keyboard layout, a terminal on a
# blue root and an x11vnc of its own.
#
#   display  port  layout  a keysym only that layout has
#   :99      5960  de      adiaeresis
#   :98      5961  fr      eacute
#   :97      5962  ru      yrillic   (as in Cyrillic_*)
#   :96      5963  jp      uhenkan   (as in Muhenkan)
#
# Every server takes the password in ARC_VNC_PASSWORD.
set -eu

# x11vnc waits for a display manager to go before it watches the selections, 45
# seconds without a window manager; this says there is none.
export X11VNC_AVOID_WINDOWS=never

desktop() {
    # An X server undoes setxkbmap again once its last client exits.
    Xvfb "$1" -screen 0 "${ARC_VNC_SIZE}x24" -nolisten tcp -noreset &
    DISPLAY="$1"
    export DISPLAY
    # Clients exit at once if they start before the X server accepts connections.
    until xsetroot -solid '#336699' 2>/dev/null; do
        sleep 0.2
    done
    setxkbmap "$3"
    # Without its layout a desktop would pass the typing test untested.
    if ! xmodmap -pke | grep -q "$4"; then
        echo "layout $3 is not in the key table of $1: no $4 key" >&2
        exit 1
    fi
    xterm -geometry 80x24+0+0 &
    x11vnc -display "$1" -forever -shared -rfbport "$2" -passwd "$ARC_VNC_PASSWORD" -quiet &
}

desktop :99 5960 de adiaeresis
desktop :98 5961 fr eacute
desktop :97 5962 ru yrillic
desktop :96 5963 jp uhenkan

# This script is PID 1: stay until a process exits or docker stops the container.
trap 'exit 0' TERM INT
wait
