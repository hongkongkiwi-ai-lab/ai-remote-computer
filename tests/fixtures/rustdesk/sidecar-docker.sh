#!/bin/bash
# Runs the headless-client sidecar in its public image through Docker, which is
# how the live test uses it on every machine: the sidecar is a Linux binary and
# makes each screenshot by running `ffmpeg`, which only its image is known to
# have. It takes the sidecar's own arguments and stdin, so it stands in for
# ARC_RUSTDESK_CLIENT or a device's `binary`.
#
# The container shares the Docker host's network: the rendezvous server is the
# one `docker run --network host` started, as 127.0.0.1:21116, and the
# WebSocket API binds that host's loopback (on a Mac with Lima the VM's, which
# Lima forwards to the Mac's).
#
# The sidecar runs for as long as this script lives: the script holds the
# write end of the container's stdin, and the container stops the sidecar when
# that end closes, whether the script exited or was killed.
#
# The program that starts the sidecar discards its output, so it goes to
# arc-rustdesk-sidecar.log in the temporary directory instead.
set -euo pipefail
image=ghcr.io/hongkongkiwi-ai-lab/rustdesk-ai-remote:latest
log=${TMPDIR:-/tmp}/arc-rustdesk-sidecar.log
password=
for arg in "$@"; do
    [ "$arg" = --password-stdin ] && password=1
done
inner='
sidecar=/opt/rd-mcp/headless-client
password=
for arg in "$@"; do [ "$arg" = --password-stdin ] && password=1; done
if [ -n "$password" ]; then
    IFS= read -r line
    printf "%s\n" "$line" | "$sidecar" "$@" &
else
    "$sidecar" "$@" </dev/null &
fi
sidecar=$!
# A background job of a non-interactive shell gets /dev/null for stdin unless
# told otherwise, and PID 1 ignores signals, hence the explicit stdin and the
# child process.
(cat >/dev/null; kill -KILL "$sidecar" 2>/dev/null) <&0 &
wait "$sidecar"
'
fifo=$(mktemp -u "${TMPDIR:-/tmp}/arc-rustdesk-sidecar.XXXXXX")
mkfifo "$fifo"
docker run --rm -i --network host --entrypoint bash "$image" -c "$inner" sidecar "$@" <"$fifo" >>"$log" 2>&1 &
docker_pid=$!
exec 3>"$fifo"
rm -f "$fifo"
if [ -n "$password" ]; then
    IFS= read -r line
    printf '%s\n' "$line" >&3
fi
wait "$docker_pid"
