#!/bin/sh
# WACHANGA supervisor start script (Linux / macOS / Docker ENTRYPOINT)
#
# Usage:
#   ./start.sh                       run in foreground (Ctrl-C to stop)
#   nohup ./start.sh >wachanga.log 2>&1 &   run detached in background
#   ./start.sh -addr :9000           extra arguments are passed through to wachanga as-is
#
# It does only one thing: run wachanga and, after the process exits, decide by exit code whether to start it again.
#
#   0      normal user stop        → exit loop
#   75     program requested restart        → rerun immediately (page clicked "one-click update" or "rollback")
#   other  crash                → backoff rerun (1→2→4… up to 60 seconds)
#
# Deliberately do not download, validate SHA256, or swap binaries here: that logic would have to be written twice for sh and bat,
# and it is exactly the part that must not go wrong — once a non-working binary is swapped in, this script would faithfully
# keep starting it and the user would have to rescue the machine by hand. So validation/swap stays in Go (selfupdate package),
# done by wachanga itself on startup; the script stays deliberately dumb.
set -u

cd "$(dirname "$0")" || exit 1

BIN=./wachanga
[ -x "$BIN" ] || { echo "[wachanga] executable not found: $BIN" >&2; exit 1; }

RESTART_CODE=75
MAX_DELAY=60

child=0
stopping=0

# Forward stop signals to the wachanga process itself.
#
# This is required under Docker: `docker stop` only sends SIGTERM to PID 1 (i.e. this script),
# not to child processes. Without forwarding, wachanga never receives the signal, cannot shut down gracefully,
# and is hard-killed by SIGKILL after 10 seconds, leaving running tasks cut off mid-flight.
forward() {
	stopping=1
	if [ "$child" -ne 0 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
}
trap forward INT TERM

delay=1
while :; do
	"$BIN" "$@" &
	child=$!

	# A signal interrupts wait and makes it return >128. The child may still be shutting down gracefully,
	# so wait once more to get its real exit code.
	wait "$child"
	code=$?
	if [ "$code" -gt 128 ]; then
		wait "$child"
		code=$?
	fi
	child=0

	if [ "$stopping" -eq 1 ]; then
		echo "[wachanga] already stopping"
		exit 0
	fi

	case "$code" in
		0)
			echo "[wachanga] exited normally"
			exit 0
			;;
		"$RESTART_CODE")
			# update/rollback already prepared: after rerunning, wachanga completes the swap on startup (see selfupdate.Bootstrap).
			echo "[wachanga] restart requested (applying new version)…"
			delay=1
			;;
		*)
			echo "[wachanga] abnormal exit (code=$code), restarting in ${delay}s" >&2
			sleep "$delay"
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
