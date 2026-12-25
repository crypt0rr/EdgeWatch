---
title: Tailscale Serve and reverse proxies
description: Configure HTTPS access, host validation, and trusted proxy headers.
---

Keep EdgeWatch bound to loopback when exposing it through Tailscale Serve or a
reverse proxy on the Docker host. For a proxy in its own container, such as
Traefik on a bridge network, see
[A proxy in another container](#a-proxy-in-another-container). Serve the
public hostname over HTTPS and add the hostname that users open to
`web.allowed_hosts`:

```yaml
web:
  listen: 127.0.0.1:8080
  allowed_hosts:
    - edgewatch.example.ts.net
  forwarded_header: x-forwarded-for
  trusted_proxies:
    - 127.0.0.1/32
    - ::1/128
```

Replace `edgewatch.example.ts.net` with your tailnet or proxy hostname. Use the
bare hostname only; do not include `https://`, a path, or a port. EdgeWatch
checks the forwarded `Host` value before authentication, so an unlisted proxy
hostname is rejected with `421 Misdirected Request` even when the loopback
listener is healthy. HTTPS requests receive the host-only
`__Host-edgewatch_session` cookie with `Secure`, `HttpOnly`, `SameSite=Strict`,
and `Path=/`; it has no `Domain` attribute. HTTPS requests accept only this
cookie name. A stale cookie with the other transport's name is ignored, so it
cannot select or shadow a session; repeated cookies with the active name are
ambiguous and unauthenticated. Direct loopback HTTP continues to use
`edgewatch_session` for local administration and SSH tunnels. Existing HTTPS
sessions signed in before this cookie-name change must sign in again. Logout
expires both cookie names. The example trusts a local proxy and its sanitized
`X-Forwarded-For` client address; replace these networks with the addresses that
actually connect to EdgeWatch when the proxy runs elsewhere. If a
TLS-terminating proxy rewrites the upstream `Host` to a loopback address, list
the proxy address or network in `web.trusted_proxies` so EdgeWatch can trust its
`X-Forwarded-Proto: https` (or RFC 7239 `Forwarded: ...;proto=https`) signal,
use the prefixed session cookie, and accept the
[origin of the browser](#the-origin-of-the-browser). Trust only proxies you
control, and configure them to sanitize forwarding headers.

After changing the bind-mounted configuration, recreate the container:

```console
docker compose up -d --force-recreate edgewatch
```

You can verify both paths from the Docker host (replace the example hostname
with the one configured above):

```console
curl -i http://127.0.0.1:8080/api/v1/setup/status
curl -i -H 'Host: edgewatch.example.ts.net:8443' \
  http://127.0.0.1:8080/api/v1/setup/status
```

Both requests should return a successful response. If the direct request works
but the request with the proxy `Host` returns `421`, correct
`web.allowed_hosts`. This setting approves the public name, not a new network
bind address.

These two requests only read. Check a request that changes state too, through
the proxy, with the address that users open, including its port:

```console
curl -i -H 'Origin: https://edgewatch.example.ts.net:8443' \
  -H 'Content-Type: application/json' --data 'check' \
  https://edgewatch.example.ts.net:8443/api/v1/auth/login
```

`400` with the code `invalid_json` is the right answer: EdgeWatch accepted the
origin and refused the body, which is no sign-in and costs no attempt. `403`
with the code `origin` means that nobody can sign in through the proxy yet; see
the next section.

## The origin of the browser

Sign-in, the first-run setup, the platform setup, and account activation change
state before a session exists. EdgeWatch checks the `Origin` header that the
browser sends with these requests, and accepts it when one of these is true:

- It has exactly the host and port of the `Host` header that EdgeWatch receives.
  Let the proxy forward the browser's `Host` unchanged.
- It is an HTTPS origin whose name is in `web.allowed_hosts`, and the request
  comes directly from a proxy in `web.trusted_proxies` that reports HTTPS with
  `X-Forwarded-Proto: https` or `Forwarded: ...;proto=https`. The port of the
  origin does not matter then, and `Host` can be any name that EdgeWatch accepts,
  so the proxy may drop the port or send a loopback `Host`.

EdgeWatch answers `403` with the code `origin` to every other origin. The second
rule covers every port of a listed name, so list only names whose HTTPS services
you control. Changes in a session need its CSRF token instead.

## A proxy in another container

The bundled `compose.yaml` uses host networking, so a proxy on the Docker host
reaches the loopback listener. A proxy in a container on a bridge network does
not: the loopback address of EdgeWatch is not reachable from another container,
and the proxy answers `502 Bad Gateway`. For such a proxy, let EdgeWatch listen
on its container address and name the proxy as the only peer that may connect:

```yaml
web:
  listen: 0.0.0.0:8080
  allowed_peers:
    - 172.30.0.2
  trusted_proxies:
    - 172.30.0.2
  allowed_hosts:
    - edgewatch.example.com
```

`web.allowed_peers` lists exact IP addresses, never networks or container
names. EdgeWatch closes a connection from any other address before it reads
from it, on every path, and logs the refused address at most once a minute.
Loopback connections inside the container still work. EdgeWatch refuses to start
on an address that is not loopback without `web.allowed_peers`, without
`web.allowed_hosts`, with `web.forwarded_header: none`, or when
`web.trusted_proxies` contains none of the peers, or `0.0.0.0/0` or `::/0`. It
also refuses its own address in `web.allowed_peers`.

In your copy of `compose.yaml`, replace `network_mode: host` with a network on
which the proxy has a fixed address, and keep the other settings:

```yaml
services:
  edgewatch:
    networks:
      - proxy
    labels:
      traefik.enable: "true"
      traefik.http.routers.edgewatch.rule: Host(`edgewatch.example.com`)
      traefik.http.routers.edgewatch.entrypoints: websecure
      traefik.http.routers.edgewatch.tls: "true"
      traefik.http.services.edgewatch.loadbalancer.server.port: "8080"

  traefik:
    # Your Traefik service, with a fixed address on the same network.
    networks:
      proxy:
        ipv4_address: 172.30.0.2

networks:
  proxy:
    ipam:
      config:
        - subnet: 172.30.0.0/24
          gateway: 172.30.0.1
          # Containers without a fixed address get one from this range, so
          # none of them can get the address of the proxy.
          ip_range: 172.30.0.128/25
```

If Traefik runs in its own Compose project, define the network there, with the
same settings and a fixed `name`, and start that project first. In the
project of EdgeWatch, refer to the network by that name:

```yaml
networks:
  proxy:
    name: proxy
    external: true
```

Before you use this setup:

- Serve the console over HTTPS at the proxy. EdgeWatch marks the session cookie
  `Secure` for every peer that is not loopback. Over plain HTTP the sign-in
  succeeds, but the browser drops the cookie and shows the sign-in page again.
- Do not publish the port of EdgeWatch itself. The proxy is the only way in.
- Put only containers that you trust on the network. The connection from the
  proxy to EdgeWatch is plain HTTP, and EdgeWatch recognizes the proxy by its
  address alone.
- Let the proxy overwrite `X-Forwarded-For`, as Traefik does by default. Traefik
  passes the `Forwarded` header of a client on, so do not set
  `web.forwarded_header: forwarded` with it.
- List a container that is no proxy, such as Prometheus, in `web.allowed_peers`
  only. It can then connect, and EdgeWatch ignores the client addresses that it
  sends.
- Scans leave through the container network. Targets outside it see the address
  of the Docker host, and scans get no MAC addresses of hosts on your LAN. Jobs
  can also reach the other containers on the network. To keep them and the
  notification destinations of business units away from it, add its subnets to
  `scanner.target_exclusions`. Your list replaces the defaults, so include the
  [default ranges](/reference/configuration/#important-defaults) in it.
- The network in the example has no IPv6. EdgeWatch then skips the IPv6
  addresses of names that also have an IPv4 address, and a scan of an IPv6
  address that a job lists ends as
  [incomplete](/user-guide/scanning/#addresses-without-a-network-route). To scan
  IPv6, add it to the network as described [below](#ipv6-targets).
- `127.0.0.1` is now the EdgeWatch container, no longer the Docker host. Give a
  notification receiver on the Docker host, such as a local ntfy server, an
  address that the container can reach, and test the destination after the
  change. If you exclude the network as described above, a business unit cannot
  use the gateway `172.30.0.1` for its receivers; use another address of the
  host. A job that scanned the loopback address of the host now scans the
  container.

After the first sign-in from another computer, check its source address in the
audit log. A sign-in on the Docker host itself, for example through an SSH
tunnel, shows the gateway on a correct setup too. When another computer appears
as the address of the proxy or of the network's gateway, such as `172.30.0.1`,
the proxy sends no `X-Forwarded-For`, or the container engine hides the clients
from the proxy, as rootless port forwarding can. All clients then share one set
of rate limits and one audit address. For the proxy's own address, wrong
passwords cause the
[two-second cooldown](/reference/configuration/#important-defaults) of a shared
address. For the gateway, five wrong passwords block every client for five
minutes. If the proxy overwrites `X-Forwarded-For`, you can add the exact address
of the gateway to `web.trusted_proxies`, but not to `web.allowed_peers`, to get
the cooldown instead. A network that contains the gateway does not have this
effect.

EdgeWatch's own tests use Docker.

### IPv6 targets

To scan IPv6 targets from this network, add `enable_ipv6` and an IPv6 subnet, and
keep the IPv4 settings:

```yaml
networks:
  proxy:
    enable_ipv6: true
    ipam:
      config:
        - subnet: 172.30.0.0/24
          gateway: 172.30.0.1
          ip_range: 172.30.0.128/25
        - subnet: fd12:3456:789a:1::/64
```

The Docker host needs a working IPv6 connection itself, and Docker Engine 27 or
later, which translates the private IPv6 addresses of the network by default.

Recreate the network with `docker compose down` and `docker compose up -d`. If
the project of the proxy defines the network, stop EdgeWatch with
`docker compose down` first, run both commands in the project of the proxy, and
then start EdgeWatch again.

Then scan an IPv6 address with a port that you know is open, and check that the
scan finds it. EdgeWatch still accepts only IPv4 connections on `0.0.0.0:8080`,
so let the proxy connect to its IPv4 address.

### Rollback

Releases before v0.46.0 refuse `web.allowed_peers`. Before a rollback to one,
remove the setting, set `web.listen` to a loopback address, and put
`network_mode: host` back in place of `networks` in `compose.yaml`. The console
is then reachable only on the Docker host or through an SSH tunnel, not through
the proxy container.

## Live updates

The console receives live updates over one long-lived Server-Sent Events
response from `/api/v1/stream`. EdgeWatch writes a heartbeat comment every 25
seconds and sends `X-Accel-Buffering: no`, which nginx honors by default. Make
sure the proxy:

- passes each event through as it is written instead of buffering the
  response;
- keeps an idle upstream read open for longer than the 25-second heartbeat;
- does not compress or cache `text/event-stream` responses.

A minimal nginx location:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_buffering off;
    proxy_read_timeout 120s;
}
```

`$http_host` is the `Host` of the browser with its port. `$host` drops the port,
so [sign-in](#the-origin-of-the-browser) on another port than 443 then depends on
`web.trusted_proxies`. For HTTP/3 requests `$http_host` is empty, and nginx sends
the address in `proxy_pass` instead. If your nginx serves HTTP/3, use
`proxy_set_header Host $host$is_request_port$request_port;`, which gives the name
and the port for every HTTP version and needs nginx 1.29.3 or later.

Overwriting `X-Forwarded-For` with `$remote_addr` keeps a client-supplied header
from reaching EdgeWatch. Tailscale Serve and Caddy stream responses without
extra settings. When a proxy buffers the stream anyway, the console shows
**Reconnecting…** or updates only after a reload, while ordinary pages keep
working.

## Health and metrics

`GET /healthz` answers only `{"status":"ready"}`, `{"status":"starting"}`,
or `{"status":"unhealthy"}`, needs no session, and accepts any `Host`, as the
public status pages do, so an uptime checker can reach it through the proxy
or on the loopback listener. On a listener that is not loopback, a checker in
another container that does not use the proxy must be in `web.allowed_peers`.
The daemon answers `/healthz` while it migrates the database too; until the
console is up, the proxy gets `503` for every other path. The endpoint is rate
limited to 120 requests a minute for each client; behind a proxy that `web.trusted_proxies` does not list, every
client shares the proxy's budget.

Keep the opt-in `GET /metrics` off the public proxy, even though it needs a
bearer token. Let Prometheus scrape it on the loopback listener or, from
another container, as [a listed peer](#a-proxy-in-another-container), and
refuse the path at the proxy, for example in nginx:

```nginx
location = /metrics {
    return 404;
}
```

With Tailscale Serve, publish only the console's path and scrape the
listener from the host. EdgeWatch never adds the token to a response or a
log; anyone who holds it can read the deployment's aggregates, but nothing
else.
