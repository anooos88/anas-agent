#!/bin/sh
# Start the service, dropping to the unprivileged "app" user only when
# that is actually possible. Altare runs Docker images non-root (or as
# a mapped uid-0 inside a user namespace where setresgid is denied),
# so a failed privilege drop must fall back to running directly
# instead of crashing with exit 127.
set -e
DATA_DIR="${AGENT_DATA:-/data}"
mkdir -p "$DATA_DIR" 2>/dev/null || true

# HOME must be writable for Chromium's cache/profile; if the image's
# /home/app is not writable by whoever Altare runs us as, keep HOME
# inside the persistent data folder instead.
if ! mkdir -p "$HOME/.cache" 2>/dev/null || [ ! -w "$HOME" ]; then
    HOME="$DATA_DIR/home"
    export HOME
    mkdir -p "$HOME/.cache" 2>/dev/null || true
fi

if [ ! -w "$DATA_DIR" ]; then
    echo "[entrypoint] WARNING: data folder $DATA_DIR is not writable by uid $(id -u); the service may fail to save data." >&2
fi

if [ "$(id -u)" = "0" ]; then
    chown -R app:app "$DATA_DIR" /home/app 2>/dev/null || true
    if setpriv --reuid=app --regid=app --clear-groups true 2>/dev/null; then
        exec setpriv --reuid=app --regid=app --clear-groups python3 app.py
    fi
    echo "[entrypoint] Cannot drop privileges here (setpriv denied); running directly as uid 0 in this container." >&2
fi
exec python3 app.py
