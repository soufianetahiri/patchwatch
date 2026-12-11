#!/bin/sh
set -eu

# PatchWatch is CLI-only in this image: the CVE/analysis UI lives in Asteroid.
# The Winbindex metadata mirror is served on loopback for the pipeline; it is not
# exposed and is not a web UI.
mkdir -p /data/ghidriff /data/logs
python3 -m http.server 8088 --bind 127.0.0.1 --directory /app/winbindex \
  >/data/logs/winbindex-http.log 2>&1 &

if [ "$#" -eq 0 ]; then
  # Daemon mode: stay up so the Asteroid server can `docker exec` the CLI.
  exec sleep infinity
fi
exec /app/patchwatch --config /app/config.yaml "$@"
