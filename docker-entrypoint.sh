#!/bin/sh
# Start the service directly as the container user.
#
# No privilege drop at all: Altare runs Docker images non-root (or as a
# mapped uid-0 inside a user namespace where setresgid is denied), and
# an earlier setpriv-based drop crashed the app there with exit 127 --
# even the "test the drop first, fall back if denied" version, because
# the test invocation could succeed while the real exec was refused.
# Running as the container user Altare gives us is accepted and
# documented; the app itself isolates customers per access key.
set -e
DATA_DIR="${AGENT_DATA:-/data}"
mkdir -p "$DATA_DIR" 2>/dev/null || true

# HOME must be writable for Chromium's cache/profile; if the image's
# /home/app is not writable by whoever Altare runs us as, keep HOME
# inside the persistent data folder instead.
if [ -z "$HOME" ] || ! mkdir -p "$HOME/.cache" 2>/dev/null || [ ! -w "$HOME" ]; then
    HOME="$DATA_DIR/home"
    export HOME
    mkdir -p "$HOME/.cache" 2>/dev/null || true
fi

if [ ! -w "$DATA_DIR" ]; then
    echo "[entrypoint] WARNING: data folder $DATA_DIR is not writable by uid $(id -u); the service may fail to save data." >&2
fi

# Version marker: lets the hosting log prove which image actually ran.
echo "[entrypoint] anas-agent entrypoint v3 (no setpriv) uid=$(id -u) data=$DATA_DIR home=$HOME"
exec python3 app.py
