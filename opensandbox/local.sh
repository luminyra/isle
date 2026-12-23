#!/bin/sh
set -eu
# ISLE_EGRESS_MODE=dns runs a server that does not contain its sandboxes, and
# ISLE_PIDS_LIMIT sets how many processes each may have. ISLE_EXECD_TAG is the
# release of the agent: v1.1.0, the example's, leaks a connection a request.
tmp=$(mktemp -d)
pid=
cleanup(){
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
uvx opensandbox-server@1.3.0 init-config "$tmp/base.toml" --example docker
export OPENSANDBOX_SERVER_API_KEY=$(openssl rand -hex 32)
port=$(python3 -c 'import socket; s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
export ISLE_ORIGIN="http://127.0.0.1:$port"
export DOCKER_HOST=$(docker context inspect --format '{{.Endpoints.docker.Host}}')
sed -e "s#^execd_image = .*#execd_image = \"opensandbox/execd:${ISLE_EXECD_TAG:-release-1.3.0}\"#" -e 's/^mode = "dns"/mode = "'"${ISLE_EGRESS_MODE:-dns+nft}"'"/' -e 's/^# publish_host = .*/publish_host = "127.0.0.1"/' -e "s/^pids_limit = .*/pids_limit = ${ISLE_PIDS_LIMIT:-4096}/" -e "s/^port = 8080/port = $port/" -e 's/^resolve_internal = true/resolve_internal = false/' -e "s|^path = .*|path = \"$tmp/runtime.db\"|" "$tmp/base.toml" >"$tmp/server.toml"
uvx opensandbox-server@1.3.0 --config "$tmp/server.toml" >"$tmp/log" 2>&1 &
pid=$!
for i in $(seq 1 60); do
  if curl -fs "$ISLE_ORIGIN/health" >/dev/null; then break; fi
  sleep 1
done
if ! "$@"; then tail -20 "$tmp/log"; exit 1; fi
