#!/bin/sh
# Registers with the rendezvous server (ARC_RUSTDESK_SERVER, host:port) under
# the server key ARC_RUSTDESK_KEY, then runs RustDesk in service mode on
# display :99: a terminal on a blue root, 1280x800, reached with the permanent
# password `rustdeskpass`. Screen size and password are fixed so tests can
# rely on them.
set -eu
server=${ARC_RUSTDESK_SERVER:-127.0.0.1:21116}
relay=${ARC_RUSTDESK_RELAY:-127.0.0.1:21117}
password=${ARC_RUSTDESK_PASSWORD:-rustdeskpass}
size=${ARC_RUSTDESK_SIZE:-1280x800}
key=${ARC_RUSTDESK_KEY:?set ARC_RUSTDESK_KEY to the public key of the rendezvous server}
config=/root/.config/rustdesk/RustDesk.toml
mkdir -p /root/.config/rustdesk
cat > /root/.config/rustdesk/RustDesk2.toml <<EOF
[options]
custom-rendezvous-server = '$server'
relay-server = '$relay'
key = '$key'
verification-method = 'use-permanent-password'
EOF
rm -rf /tmp/.X99-lock /tmp/RustDesk-0
Xvfb :99 -screen 0 "${size}x24" -nolisten tcp &
export DISPLAY=:99
# Clients exit at once if they start before the X server accepts connections.
until xsetroot -solid '#336699' 2>/dev/null; do
    sleep 0.2
done
xterm -geometry 100x30+0+0 &
rustdesk --server &
server_pid=$!
# `rustdesk --password` hands the password to the running server over IPC;
# without a running server it reports success and sets nothing. Before the
# server has written its ID into RustDesk.toml the command would create an ID
# of its own instead, so it waits for that too.
tries=0
until [ "$(grep -c '^enc_id = ' "$config" 2>/dev/null)" = 1 ] &&
    rustdesk --password "$password" 2>/dev/null | grep -q '^Done'; do
    tries=$((tries + 1))
    kill -0 "$server_pid" 2>/dev/null || { echo 'rustdesk --server exited' >&2; exit 1; }
    [ "$tries" -lt 60 ] || { echo 'the server did not take the password' >&2; exit 1; }
    sleep 1
done
# The colour set before the server started is gone by the first session, so
# the root is painted again once the server runs.
xsetroot -solid '#336699'
wait "$server_pid"
