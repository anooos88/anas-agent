#!/bin/sh
# Start the service as the unprivileged "app" user. Altare may mount
# the data folder root-owned, so when we start as root we fix its
# ownership first, then drop privileges for good.
set -e
DATA_DIR="${AGENT_DATA:-/data}"
mkdir -p "$DATA_DIR" "$HOME/.cache" 2>/dev/null || true
if [ "$(id -u)" = "0" ]; then
    chown -R app:app "$DATA_DIR" "$HOME" 2>/dev/null || true
    exec setpriv --reuid=app --regid=app --clear-groups python3 app.py
fi
exec python3 app.py
