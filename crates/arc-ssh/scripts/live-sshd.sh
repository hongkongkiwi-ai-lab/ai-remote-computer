#!/bin/sh
# Throwaway sshd for crates/arc-ssh/tests/live_ssh.rs, run as the current user.
#
#   eval "$(crates/arc-ssh/scripts/live-sshd.sh up)"
#   cargo test -p arc-ssh -- --include-ignored
#   crates/arc-ssh/scripts/live-sshd.sh down
#
# `up` starts sshd on a free loopback port with a fresh client key and host key,
# waits until that key logs in, and prints the ARC_TEST_SSH_* assignments the
# test reads, including ARC_TEST_SSH_BAD_OPTIONS, which use a key sshd does not
# know. `env` prints them again for a later shell. `down` stops sshd and
# deletes its directory. Nothing under ~/.ssh is written: the test uses its own
# key and known_hosts file.
#
# Needs sshd, ssh, ssh-keygen and an sftp-server binary. Override where they are
# looked up with ARC_TEST_SSHD and ARC_TEST_SFTP_SERVER; the state file (default
# $TMPDIR/arc-ssh-live-sshd-<uid>.state) with ARC_TEST_SSHD_STATE. The temp
# directory must not contain spaces, because ARC_TEST_SSH_OPTIONS is split on
# whitespace. On Debian and Ubuntu the privilege separation directory has to
# exist first: sudo mkdir -p /run/sshd

set -eu

state=${ARC_TEST_SSHD_STATE:-${TMPDIR:-/tmp}/arc-ssh-live-sshd-$(id -u).state}

fail() {
	echo "live-sshd: $*" >&2
	exit 1
}

quote() {
	printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

first_executable() {
	for candidate in "$@"; do
		if [ -x "$candidate" ]; then
			printf '%s\n' "$candidate"
			return 0
		fi
	done
	return 1
}

# Follows a symlink chain; BSD readlink has no -f.
resolve() {
	resolved=$1
	while [ -L "$resolved" ]; do
		target=$(readlink "$resolved")
		case $target in
		/*) resolved=$target ;;
		*) resolved=$(dirname "$resolved")/$target ;;
		esac
	done
	printf '%s\n' "$resolved"
}

usage() {
	echo "usage: $0 up | env | down" >&2
}

up() {
	if [ -e "$state" ]; then
		fail "state file $state exists; run '$0 down' first"
	fi
	sshd=${ARC_TEST_SSHD:-$(first_executable /opt/homebrew/sbin/sshd /usr/sbin/sshd /usr/local/sbin/sshd /usr/bin/sshd || true)}
	[ -n "$sshd" ] || fail "sshd not found; set ARC_TEST_SSHD"
	bindir=$(dirname "$(resolve "$sshd")")
	ssh=$(first_executable "$bindir/ssh" "$(command -v ssh || true)" || true)
	ssh_keygen=$(first_executable "$bindir/ssh-keygen" "$(command -v ssh-keygen || true)" || true)
	sftp_server=${ARC_TEST_SFTP_SERVER:-$(first_executable "$bindir/../libexec/sftp-server" /usr/libexec/sftp-server /usr/lib/openssh/sftp-server /usr/libexec/openssh/sftp-server /usr/lib/ssh/sftp-server || true)}
	[ -n "$ssh" ] || fail "ssh not found"
	[ -n "$ssh_keygen" ] || fail "ssh-keygen not found"
	[ -n "$sftp_server" ] || fail "sftp-server not found; set ARC_TEST_SFTP_SERVER"
	sftp_server=$(resolve "$sftp_server")
	user=$(id -un)

	dir=$(mktemp -d "${TMPDIR:-/tmp}/arc-ssh-sshd.XXXXXX")
	trap 'rm -rf "$dir"' EXIT
	"$ssh_keygen" -q -t ed25519 -N '' -f "$dir/key"
	"$ssh_keygen" -q -t ed25519 -N '' -f "$dir/hostkey"
	# Never authorised: ARC_TEST_SSH_BAD_OPTIONS uses it for the negative checks.
	"$ssh_keygen" -q -t ed25519 -N '' -f "$dir/badkey"
	cp "$dir/key.pub" "$dir/authorized_keys"
	chmod 600 "$dir/authorized_keys"

	# sshd is started up to five times so that a port taken by another process
	# costs one retry, not a failed run.
	attempt=0
	while :; do
		attempt=$((attempt + 1))
		port=$(awk 'BEGIN { srand(); printf "%d\n", 20000 + int(rand() * 20000) }')
		cat >"$dir/sshd_config" <<EOF
ListenAddress 127.0.0.1
Port $port
HostKey $dir/hostkey
PidFile $dir/pid
LogLevel VERBOSE
StrictModes no
UsePAM no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthorizedKeysFile $dir/authorized_keys
MaxStartups 100
PerSourcePenalties no
AllowTcpForwarding yes
Subsystem sftp $sftp_server
EOF
		# sshd 9.8 and later stop serving an address whose authentication keeps
		# failing; that would turn the negative checks into refused connections.
		# Older versions do not know the keyword.
		if ! "$sshd" -T -f "$dir/sshd_config" >/dev/null 2>&1; then
			grep -v '^PerSourcePenalties ' "$dir/sshd_config" >"$dir/sshd_config.tmp"
			mv "$dir/sshd_config.tmp" "$dir/sshd_config"
		fi
		nohup "$sshd" -D -f "$dir/sshd_config" -E "$dir/sshd.log" </dev/null >/dev/null 2>&1 &
		pid=$!
		ready=false
		poll=0
		while [ "$poll" -lt 50 ]; do
			if "$ssh" -F /dev/null -o BatchMode=yes -o ConnectTimeout=2 -o IdentitiesOnly=yes \
				-i "$dir/key" -o "UserKnownHostsFile=$dir/known_hosts" -o StrictHostKeyChecking=no \
				-p "$port" "$user@127.0.0.1" true 2>/dev/null; then
				ready=true
				break
			fi
			kill -0 "$pid" 2>/dev/null || break
			poll=$((poll + 1))
			sleep 0.1
		done
		if [ "$ready" = true ]; then
			break
		fi
		kill "$pid" 2>/dev/null || true
		if [ "$attempt" -ge 5 ] || kill -0 "$pid" 2>/dev/null; then
			echo "live-sshd: sshd ($sshd) did not accept the test key on 127.0.0.1:$port; its log follows" >&2
			cat "$dir/sshd.log" >&2
			exit 1
		fi
	done
	trap - EXIT

	common="IdentitiesOnly=yes UserKnownHostsFile=$dir/known_hosts StrictHostKeyChecking=no"
	{
		echo "ARC_TEST_SSHD_DIR=$(quote "$dir")"
		echo "ARC_TEST_SSHD_PID=$pid"
		echo "export ARC_TEST_SSH_DEST=$(quote "$user@127.0.0.1")"
		echo "export ARC_TEST_SSH_OPTIONS=$(quote "Port=$port IdentityFile=$dir/key $common")"
		echo "export ARC_TEST_SSH_BAD_OPTIONS=$(quote "Port=$port IdentityFile=$dir/badkey $common")"
		echo "export ARC_TEST_SSH_TUNNEL=self"
	} >"$state"
	cat "$state"
}

env() {
	[ -e "$state" ] || fail "no state file $state; run '$0 up' first"
	cat "$state"
}

down() {
	[ -e "$state" ] || fail "no state file $state; run '$0 up' first"
	# shellcheck source=/dev/null
	. "$state"
	case $ARC_TEST_SSHD_DIR in
	*/arc-ssh-sshd.*) ;;
	*) fail "refusing to remove unexpected directory $ARC_TEST_SSHD_DIR" ;;
	esac
	if kill -0 "$ARC_TEST_SSHD_PID" 2>/dev/null; then
		kill "$ARC_TEST_SSHD_PID" 2>/dev/null || true
		waited=0
		while kill -0 "$ARC_TEST_SSHD_PID" 2>/dev/null && [ "$waited" -lt 50 ]; do
			waited=$((waited + 1))
			sleep 0.1
		done
		kill -9 "$ARC_TEST_SSHD_PID" 2>/dev/null || true
	fi
	rm -rf "$ARC_TEST_SSHD_DIR"
	rm -f "$state"
}

case ${1:-} in
up) up ;;
env) env ;;
down) down ;;
*)
	usage
	exit 2
	;;
esac
