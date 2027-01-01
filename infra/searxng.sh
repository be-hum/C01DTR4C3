#!/usr/bin/env bash
# Start the local SearXNG the dup-checker searches with (loopback only). Does nothing when it already runs.
# Queries still go on to the public engines SearXNG asks.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAME=coldtrace-searxng
PORT="${COLDTRACE_SEARXNG_PORT:-8899}"
[ "$(docker inspect -f '{{.State.Running}}' $NAME 2>/dev/null || true)" = true ] && exit 0
docker rm -f $NAME >/dev/null 2>&1 || true
docker run -d --name $NAME -p "127.0.0.1:$PORT:8080" -e SEARXNG_SECRET="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" \
  -v "$ROOT/infra/searxng/settings.yml:/etc/searxng/settings.yml:ro" searxng/searxng:latest >/dev/null
for _ in $(seq 1 30); do curl -sf "http://127.0.0.1:$PORT/healthz" >/dev/null && exit 0; sleep 1; done
echo "searxng did not answer on port $PORT: docker logs $NAME" >&2
exit 1
