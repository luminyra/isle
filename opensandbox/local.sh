#!/bin/sh
set -eu
# ISLE_EGRESS_MODE=dns runs a server that does not contain its sandboxes, and
# ISLE_PIDS_LIMIT sets how many processes each may have. ISLE_EXECD_IMAGE is
# the agent: opensandbox/execd:v1.1.0, the example's, leaks a connection a
# request. The digests are of execd release-1.3.0 and egress v1.1.7.
# ISLE_SERVER_LOG keeps the server's log.
execd=${ISLE_EXECD_IMAGE:-opensandbox/execd@sha256:98b148fd299dd1b806692a9fcedc489e6ce1eaf69bf6e55d41b79cf4f6a52167}
egress=opensandbox/egress@sha256:db7345d567b0970f384b8e3fa7a93a71b7f43d4b16bb2009de34096e9a87b3b5
tmp=$(mktemp -d)
pid=
log=${ISLE_SERVER_LOG:-$tmp/log}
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
sed -e "s#^execd_image = .*#execd_image = \"$execd\"#" -e "s#^image = \"opensandbox/egress.*#image = \"$egress\"#" -e 's/^mode = "dns"/mode = "'"${ISLE_EGRESS_MODE:-dns+nft}"'"/' -e 's/^# publish_host = .*/publish_host = "127.0.0.1"/' -e "s/^pids_limit = .*/pids_limit = ${ISLE_PIDS_LIMIT:-4096}/" -e "s/^port = 8080/port = $port/" -e 's/^resolve_internal = true/resolve_internal = false/' -e "s|^path = .*|path = \"$tmp/runtime.db\"|" "$tmp/base.toml" >"$tmp/server.toml"
for image in "$execd" "$egress"; do
  grep -qF "\"$image\"" "$tmp/server.toml" || { echo "the server's configuration does not take $image" >&2; exit 1; }
done
uvx opensandbox-server@1.3.0 --config "$tmp/server.toml" >"$log" 2>&1 &
pid=$!
for i in $(seq 1 60); do
  if curl -fs "$ISLE_ORIGIN/health" >/dev/null; then break; fi
  sleep 1
done
if ! "$@"; then tail -20 "$log"; exit 1; fi
