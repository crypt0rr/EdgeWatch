#!/usr/bin/env bash

# Start an image on a bridge network with a web listener that is not loopback,
# as behind a reverse proxy in another container, and require it to answer only
# loopback and the addresses in web.allowed_peers. The Go tests cover the rules;
# this checks the addresses that a container engine really presents for another
# container, a published port, and the daemon's own requests.
set -euo pipefail

image="${1:?usage: $0 IMAGE}"
project="edgewatch-remote-listener-$$"
config_dir="$(mktemp -d)"
# shellcheck disable=SC2317 # The EXIT trap calls it.
cleanup() {
  docker rm --force "$project" "$project-proxy" "$project-other" >/dev/null 2>&1 || true
  docker network rm "$project" >/dev/null 2>&1 || true
  rm -f "$config_dir/config.yaml"
  rmdir "$config_dir"
}
trap cleanup EXIT
fail() {
  echo "Remote listener check failed: $*" >&2
  docker logs "$project" 2>&1 | grep -v setup_token | tail -40 >&2 || true
  exit 1
}

# The documentation networks of RFC 5737 collide with no real network.
prefix=""
for candidate in 192.0.2 198.51.100 203.0.113; do
  if docker network create --subnet "$candidate.0/24" "$project" >/dev/null 2>&1; then
    prefix="$candidate"
    break
  fi
done
[[ -n "$prefix" ]] || fail "no test network could be created"
proxy="$prefix.2" daemon="$prefix.3" other="$prefix.4"

cat > "$config_dir/config.yaml" <<YAML
database: /var/lib/edgewatch/edgewatch.db
retention: 24h
web:
  listen: 0.0.0.0:8080
  allowed_peers: [$proxy]
  trusted_proxies: [$proxy]
  allowed_hosts: [edgewatch.example.com]
updates:
  enabled: false
YAML
chmod 0755 "$config_dir"
chmod 0644 "$config_dir/config.yaml"

for client in "proxy $proxy" "other $other"; do
  docker run --detach --name "$project-${client%% *}" --network "$project" --ip "${client##* }" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --entrypoint /bin/sleep "$image" 600 >/dev/null
done
docker run --detach --name "$project" --network "$project" --ip "$daemon" --publish 127.0.0.1::8080 \
  --read-only --tmpfs /tmp:size=128m,mode=1777 --tmpfs /var/lib/edgewatch:mode=0750 \
  --cap-drop ALL --cap-add NET_RAW --cap-add SETUID --cap-add SETGID --cap-add KILL \
  --security-opt no-new-privileges:true \
  --volume "$config_dir/config.yaml:/etc/edgewatch/config.yaml:ro" "$image" >/dev/null

# The console answers this path with 503 while the daemon starts, and with 200
# once it serves. The first expectation below fails if it never does.
for _ in $(seq 1 60); do
  if docker exec "$project" wget -q -T 5 -O /dev/null http://127.0.0.1:8080/api/v1/setup/status 2>/dev/null; then
    break
  fi
  [[ "$(docker inspect --format '{{.State.Running}}' "$project")" == true ]] || fail "the daemon exited during startup"
  sleep 1
done

# answer CONTAINER HOST ADDRESS PATH prints the HTTP status, or closed when the
# connection was opened and then closed without an answer.
answer() {
  local output
  output="$(docker exec "$1" wget -S -T 10 -O /dev/null --header "Host: $2" "http://$3:8080$4" 2>&1 || true)"
  if [[ "$output" =~ HTTP/1\.[01]\ ([0-9]{3}) ]]; then
    echo "${BASH_REMATCH[1]}"
  elif [[ "$output" == *"error getting response"* ]]; then
    echo closed
  else
    echo "no answer: $output"
  fi
}
expect() {
  local want="$1" what="$2" got
  shift 2
  got="$(answer "$@")"
  [[ "$got" == "$want" ]] || fail "$what: $4 answered '$got', want '$want'"
  echo "$what: $4 -> $got"
}

host=edgewatch.example.com
expect 200 "the listed proxy" "$project-proxy" "$host" "$daemon" /api/v1/setup/status
expect 200 "the listed proxy" "$project-proxy" "$host" "$daemon" /healthz
expect 421 "the listed proxy, for the listener's address" "$project-proxy" "$daemon" "$daemon" /api/v1/setup/status
expect 421 "the listed proxy, for 0.0.0.0" "$project-proxy" 0.0.0.0 "$daemon" /api/v1/setup/status
expect 200 "loopback in the container" "$project" 127.0.0.1 127.0.0.1 /api/v1/setup/status
for path in / /healthz /metrics /api/v1/setup/status /api/public/v1/dashboard; do
  expect closed "another container" "$project-other" "$host" "$daemon" "$path"
  expect closed "the daemon's own address" "$project" "$host" "$daemon" "$path"
done

# A published port presents the client as the gateway, or as the client itself;
# neither is listed. curl reports a closed connection as 52 or 56.
published="$(docker port "$project" 8080/tcp | head -n 1)"
status=0
curl --silent --output /dev/null --max-time 10 --header "Host: $host" "http://$published/healthz" || status=$?
[[ "$status" == 52 || "$status" == 56 ]] || fail "the published port: curl exited $status, want a closed connection"
echo "the published port: /healthz -> closed"

logs="$(docker logs "$project" 2>&1)"
[[ "$logs" == *"refused a connection to the web interface"* ]] || fail "no refused peer was logged"

echo "Remote listener verified for $image"
