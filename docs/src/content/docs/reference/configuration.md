---
title: Deployment configuration
description: Understand deployment settings, defaults, rate limits, and legacy configuration.
---

`config.yaml` contains deployment settings. Create monitoring jobs and manage
users, destinations, scanner profiles, baselines, and public status in the web
console. See [config.example.yaml](https://github.com/crypt0rr/EdgeWatch/blob/main/config.example.yaml) for the complete
validated schema.

| Configuration | Managed in | Purpose |
| --- | --- | --- |
| `database`, `retention` | YAML | SQLite location and history retention. |
| `timezone` | YAML | Optional IANA timezone for log, CLI, notification, and console times, and the default for new jobs. |
| `web.listen`, `web.allowed_hosts`, `web.trusted_proxies`, `web.forwarded_header` | YAML | Listener, loopback by default, approved proxy hostnames, trusted proxy networks, and the single forwarding header used for client IPs. |
| `web.allowed_peers` | YAML | The exact addresses that may connect to a listener that is not loopback; see [A proxy in another container](/deployment/reverse-proxies/#a-proxy-in-another-container). |
| `web.ipv6_rate_limit_prefix` | YAML | Prefix length by which the rate limits group IPv6 client addresses. |
| `web.auth_key_file` | YAML/secrets | Optional separate key for the encrypted TOTP seeds. |
| `web.source_url` | YAML | Source of a modified or forked build, the target of the console's **Source code** link. |
| `web.max_live_streams`, `web.max_live_streams_per_unit` | YAML | Live-update streams the deployment keeps open, and the most that one business unit may hold. |
| `web.metrics.enabled`, `web.metrics.token_file` | YAML/secrets | The opt-in Prometheus endpoint `GET /metrics` and its bearer token; see [Metrics](#metrics). |
| `log.level` | YAML | Log verbosity: `debug`, `info`, `warn`, or `error`. |
| `scheduler.*` | YAML | Concurrent scans and probe budgets. |
| `scanner.target_exclusions` | YAML | Addresses that may never be scanned. |
| `scanner.sandbox` | YAML | Whether Nmap and Naabu use a leased per-invocation identity and seccomp filter; see [the scanner sandbox](/deployment/container-hardening/#scanner-sandbox). |
| `scanner.landlock` | YAML | Whether Landlock independently restricts the files Nmap and Naabu can open; see [Landlock](/deployment/container-hardening/#landlock). |
| `scanner.max_job_hosts` | YAML | The most addresses the targets of one job may expand to when it scans, for every unit. |
| `enrichment.rdap.enabled` | YAML | Enable or disable on-demand public network-registration lookups. |
| `updates.enabled` | YAML | Enable or disable the three-hour stable-release check. |
| `notifications.encryption_key_file` | YAML/secrets | Optional separate key for the encrypted notification destinations. |
| `notifications.sandbox` | YAML | Whether the notification process runs as an unprivileged identity, restricted with Landlock; see [the notification sandbox](/deployment/container-hardening/#notification-sandbox). |
| `notifications.urls`, `urls_file` | YAML/secrets | Deprecated. Imported once as web-managed destinations; see [Notifications](/user-guide/notifications/). |
| `backup.directory`, `backup.schedule`, `backup.keep` | YAML | Optional verified scheduled backups and pre-migration backups; see [Scheduled backups](/operations/backup-recovery/#scheduled-backups). |
| Jobs, users, profiles, notification destinations | Web console | Runtime administration stored in SQLite. |

The YAML jobs section from older deployments is not imported into the scheduler.
Such jobs remain inactive and EdgeWatch shows a startup warning so they can be
recreated and reviewed explicitly in the console.

## Defaults and limits

| Setting | Default | Allowed values |
| --- | --- | --- |
| `database` | `/var/lib/edgewatch/edgewatch.db` | A file path. |
| `retention` | `90d` | At least `24h`. Durations use Go syntax such as `36h`, plus a `d` suffix for days. |
| `log.level` | `info` | `debug`, `info`, `warn`, or `error`. |
| `scheduler.max_concurrent_scans` | `1` | 1 to 64. |
| `scheduler.max_probe_count` | `5000000` | 1 to 100000000; `0` is rejected. |
| `scheduler.max_naabu_probe_count` | `20000000` | 1 to 100000000; `0` is rejected. |
| `scanner.sandbox` | `auto` | `auto`, `required`, or `off`. |
| `scanner.landlock` | `auto` | `auto`, `required`, or `off`; `required` needs `scanner.sandbox` other than `off`. |
| `scanner.max_job_hosts` | `65536` | 1 to 1000000. |
| `web.ipv6_rate_limit_prefix` | `64` | 32 to 128; `128` counts each IPv6 address on its own. |
| `web.auth_key_file` | `auth.key` next to the database | A regular file of 32 raw bytes or 64 hexadecimal characters, without group or other permissions. |
| `notifications.encryption_key_file` | `notification.key` next to the database | A regular file of 32 raw bytes or 64 hexadecimal characters with mode `0400` or `0600`. |
| `notifications.sandbox` | `auto` | `auto`, `required`, or `off`. |
| `web.source_url` | The exact Git tag of an official build | An absolute HTTPS URL without credentials, a query, or a fragment, at most 2048 bytes. |
| `web.max_live_streams` | `256` | 1 to 4096; `0` is rejected. |
| `web.max_live_streams_per_unit` | `64`, or `web.max_live_streams` when that is lower | 1 to `web.max_live_streams`; `0` is rejected. |
| `web.metrics.enabled` | `false` | `true` or `false`; `true` requires `web.metrics.token_file`. |
| `web.metrics.token_file` | Not set | The absolute path of a regular file, without group or other permissions, that holds one token of 32 to 1024 printable ASCII characters without spaces. Requires `web.metrics.enabled: true`. |
| `backup.directory` | Not set: no automatic backups | The absolute path of an existing directory, other than `/`. |
| `backup.schedule` | `0 3 * * *` (daily at 03:00) | A five-field cron expression that fires, in `timezone` when it is set and UTC otherwise, without a `TZ=` or `CRON_TZ=` prefix. Requires `backup.directory`. |
| `backup.keep` | `7` | 1 to 1000 scheduled backups. Requires `backup.directory`. |

The **Jobs** and **Perimeter** pages compare each business unit's scheduled
scan demand with its effective scan-slot capacity, which is the lower of this
deployment limit and the unit's own limit. That capacity is shared, not
reserved: `scheduler.max_concurrent_scans` is one pool of slots for every
unit's scans, and a unit's own limit only caps its share, so units that each
fit their own capacity can still need more slots together than the
deployment has. The platform console's **Status** page compares the
scheduled demand of all active units together with this limit. See [Jobs,
baselines, and incidents](/user-guide/jobs-baselines-incidents/) for how
demand is estimated and when the warning appears, and [Business
units](/administration/business-units/) for the platform's view.

Jobs are configured in the console, which enforces these limits:

| Job setting | Default | Allowed values |
| --- | --- | --- |
| Timeout | `1h` | `1s` to `30d`. |
| Resume window | `8d` | `1h` to `30d`. |
| Timing profile | Balanced | Conservative, balanced, or fast. |
| Maximum expanded hosts | 256 | 1 to 1000000; scans also stop at `scanner.max_job_hosts`. |
| Baseline samples | 2 in the console; 1 when omitted through the API | 1 to 100 matching scans in a row. |
| Change confirmations | 1 | 1 to 100. |

## Important defaults

- `timezone` is omitted by default: the daemon and CLI keep the process
  timezone (UTC in the container image), and each signed-in console shows its
  browser's timezone. Set it to an IANA name such as `Europe/Amsterdam` to use
  one timezone everywhere. The public status page keeps the visitor's browser
  timezone and never receives the configured value. Invalid names stop
  startup; host recovery commands ignore them.
- The web listener defaults to `127.0.0.1:8080`. Another address than a
  loopback one is rejected unless `web.allowed_peers` lists the exact address
  of the reverse proxy, and `web.allowed_hosts` and `web.trusted_proxies` are
  set for it. EdgeWatch then closes every connection that comes from neither
  loopback nor a listed address. On a loopback listener `web.allowed_peers` has
  no effect, but its entries must still be exact addresses. See
  [A proxy in another container](/deployment/reverse-proxies/#a-proxy-in-another-container).
- Requests using a proxy or tunnel host must match `web.allowed_hosts`; foreign
  `Host` headers are rejected before authentication. Keep this list limited to
  names you control.
- Forwarding headers are ignored unless the connecting proxy addresses are
  explicitly listed in `web.trusted_proxies`. By default, EdgeWatch reads only
  `web.forwarded_header: x-forwarded-for`; set it to `forwarded` only when your
  trusted proxy controls that header, or `none` to ignore forwarded client IPs.
  Each entry of the header is one hop. A hop without a readable address, such as
  an element of `Forwarded` without `for`, ends the chain: EdgeWatch then uses
  the address of the proxy after it, and the clients of that proxy share it.
  EdgeWatch never combines the two conventions, so configure the header that
  your proxy sanitizes or constructs for the trusted proxy chain.
- Session cookies use the same trusted-proxy boundary for forwarded HTTPS
  protocol headers. A trusted TLS-terminating proxy must send
  `X-Forwarded-Proto: https` or `Forwarded: ...;proto=https` when it forwards a
  loopback `Host`; otherwise EdgeWatch keeps the direct-loopback HTTP behavior.
  On a listener that is not loopback, only loopback peers get that behavior.
- Sign-in, setup, and account activation accept a browser only from the origin
  that the received `Host` header names, with its port. When a trusted proxy
  reports HTTPS as above, they also accept an HTTPS origin whose name is in
  `web.allowed_hosts`, on any port, also when the proxy rewrites `Host`. See
  [The origin of the browser](/deployment/reverse-proxies/#the-origin-of-the-browser).
- If a tunnel or reverse proxy is not listed in `web.trusted_proxies`, every
  client may appear as the same loopback peer. After five failed login or TOTP
  attempts within five minutes, all logins through that shared peer receive a
  short two-second cooldown instead of a five-minute lockout. A successful
  sign-in through the peer, with any account, does not reset the count; each
  failure expires five minutes after it happened. Applying the same
  cooldown to known and unknown usernames avoids revealing account existence.
  The first-run setup, the platform setup, and account activation through that
  peer get the same cooldown after five wrong tokens, so wrong tokens cannot
  block them for five minutes. Password and TOTP confirmations through that
  peer are limited per account: an account that fails five confirmations
  within five minutes is refused for five minutes, and other accounts, in any
  unit or on the platform, are not affected. Configure the proxy network and
  forwarding header when you need per-client rate limits and audit
  identities. EdgeWatch logs a startup warning when approved proxy hosts lack
  trusted client-IP forwarding. On a listener that is not loopback, the same
  cooldown and per-account limits apply to the address of a trusted proxy that
  names no client. That is an address in `web.allowed_peers` that
  `web.trusted_proxies` contains, or one that `web.trusted_proxies` lists
  exactly. A client whose address only lies in a trusted network keeps its own
  limits when the proxy overwrites the forwarding header. When the proxy appends
  to it, such a client can name another address as its own, so list the exact
  addresses of your proxies.
- A client identified by its own address may fail five sign-ins within five
  minutes. Every failed sign-in counts the same: an unknown username, a
  disabled account, an account whose unit is not active, and a wrong
  password, one-time code, or recovery code. After that, every sign-in from
  that client, with any username, receives the same `429 rate_limited` answer
  for five minutes, so neither the answer nor the number of attempts left
  reveals which accounts exist. A successful sign-in does not reset the
  count; each failure expires five minutes after it happened. Clients that
  share one address, such as the clients of an untrusted proxy on another
  host, share this budget, and a hundred wrong setup or activation tokens from
  that address block setup and activation for all of them for five minutes.
  When requests come through a proxy that EdgeWatch does not trust, EdgeWatch
  logs a warning at most once an hour and shows the proxy's address on the
  dashboard of a single unit's administrators and on the platform status
  page. Such a proxy is a peer that is not listed in `web.trusted_proxies` and
  sends `X-Forwarded-For` or `Forwarded`, such as an unlisted proxy on the host,
  or, behind the listed proxies, the first unlisted address in the forwarding
  chain when the chain names another client before it, such as an unlisted
  proxy on another host in front of the proxy on the host. A client can send
  these headers itself and have its own address shown, so add the address to
  `web.trusted_proxies` only when it is a proxy that you run.
- The rate limits count an IPv6 client by its network of
  `web.ipv6_rate_limit_prefix` bits, a /64 by default, so all addresses of
  one /64 share the sign-in budget and the other per-client limits, including
  the anonymous limits of the public pages and of the setup status, which the
  console reads on each load. A request for the setup status with a valid session
  is neither counted nor refused. IPv4 and loopback addresses are
  counted as they are, and audit records keep the full address. Set
  `web.ipv6_rate_limit_prefix: 128` when unrelated clients share one /64, or
  a shorter prefix, down to 32, when one client holds a larger network.
- Each account with TOTP may fail ten one-time or recovery codes within 24
  hours, whichever clients send them; only a sign-in with the right password
  or a TOTP confirmation of a signed-in account counts. After that, the
  account's codes are not checked for 15 minutes: every sign-in with the
  right password gets the answer of a wrong code, whatever code it carries,
  and a confirmation is refused without spending its code. While the ten
  latest wrong codes are less than 24 hours old, each further wrong code
  starts another lockout, twice as long as the one before, up to four hours.
  Each lockout is recorded once as `auth.second_factor_locked`. Unless the
  account's owner sent the codes, someone else holds the account's password,
  so change it. The counts are kept in memory, so restarting the daemon
  starts them over.
- Each open console holds one live-update stream, and one account at most
  four. With more than one active business unit, each unit may hold an equal
  share of `web.max_live_streams`, at least four and at most
  `web.max_live_streams_per_unit`, so busy units cannot lock the others out
  while the active units number at most a quarter of `web.max_live_streams`.
  A stream over a limit is told to retry later and the console keeps
  reconnecting. Raise `web.max_live_streams` for more than 64 active units or
  many consoles per unit.
- Sessions end after 24 hours without activity and 30 days after sign-in; the
  daemon removes ended sessions at startup and once a day. An account keeps
  at most 20 sessions: a new sign-in beyond that ends the account's least
  recently used session. A TOTP code or recovery code counts as used only
  when its sign-in creates a session.
- By default, `scanner.target_exclusions` covers the loopback and link-local
  ranges `127.0.0.0/8`, `::1/128`, `169.254.0.0/16`, and `fe80::/10`. The IPv4
  link-local range includes the `169.254.169.254` cloud metadata endpoint. Other
  metadata endpoints are not excluded by default; add the ones your provider
  uses, such as `fd00:ec2::254/128` on AWS with the IPv6 instance metadata
  endpoint enabled or `100.100.100.200/32` on Alibaba Cloud. An explicit list
  replaces the defaults, so keep the default ranges when you add entries.
  Change `scanner.target_exclusions` only when you understand the host-network
  exposure. The same list keeps a unit's notification destinations away from
  these addresses, and EdgeWatch refuses a unit's destination on an
  unspecified, loopback, link-local, or interface-local multicast address
  whatever the list holds. An
  explicitly empty list, `[]`, allows every address for both; see
  [destination addresses](/user-guide/notifications/#destination-addresses).
- An excluded IPv4 address is also refused in the form that a NAT64 translator
  uses. For the reserved ranges `64:ff9b::/96` and `64:ff9b:1::/48`, EdgeWatch
  checks the IPv4 address inside the IPv6 address: with `10.0.0.0/8` in
  `scanner.target_exclusions`, `64:ff9b::a00:1`, which stands for `10.0.0.1`,
  is refused as a target, as the answer for a target's DNS name, and as a
  unit's notification destination. A CIDR target is refused when it contains
  such an address. An address in `64:ff9b:1::/48` does not show where its IPv4
  address is, so EdgeWatch refuses it when any of the positions that RFC 6052
  allows holds an excluded address. EdgeWatch does not know a NAT64 prefix
  that your network took from its own addresses. List that prefix, or the
  excluded ranges within it, yourself: with the prefix `2001:db8:64::/96`, the
  entry `2001:db8:64::a00:0/104` stands for `10.0.0.0/8`.
- `scanner.sandbox: auto` and `required` start each Nmap and Naabu invocation
  with a distinct leased UID/GID from the bounded range 60000–60063, no
  supplementary groups, and a no-escape seccomp filter. The daemon needs the
  bundled Compose capabilities `SETUID`, `SETGID`, and `KILL` to establish and
  supervise those identities; `NET_RAW` and the optional `NET_ADMIN` remain
  the scanners' only ambient capabilities. Both modes fail closed when the
  identity pool or seccomp filter is unavailable, exhausted, or has unsafe
  state; they never fall back to running a scanner as the daemon. `required`
  also requires Landlock when `scanner.landlock` is `required`. `off` is the
  explicit unconfined mode and disables all scanner isolation.
- The identity pool has a capacity of 64 concurrent reservations. The daemon
  keeps its reservation journal and boot marker under
  `/var/lib/edgewatch/scanner-identities*`, outside SQLite and its database
  backups. Do not delete, copy, or restore these files independently. The
  trusted supervisor releases an identity only after it proves the scanner's
  process tree is gone and invocation cleanup succeeds. If that proof or
  cleanup is uncertain, the identity is quarantined while any process still
  holds its liveness reference; quarantined identities reduce available
  capacity. When a scan caused the quarantine, the daemon's log names it.
  Missing or damaged same-boot state fails closed rather than reusing an
  identity whose process may still exist. A clean container restart
  can archive and reset the old scope after every EdgeWatch process using the
  volume has exited and the new private PID namespace is verified. Older v2
  state has no liveness references and may require a host reboot or the
  documented recovery command.
- `scanner.landlock: auto` independently restricts Nmap and Naabu to the
  system files a scan reads and the files EdgeWatch passes to them. Naabu can
  use only its per-invocation temporary leaf below `/tmp`; it cannot execute
  files there. The no-escape seccomp filter applies whether Landlock is
  enabled or not; it prevents scanners from leaving their supervised process
  group or creating namespaces. Landlock `required` refuses scanner work when
  the kernel or container cannot enforce that file restriction. Landlock
  `off` leaves the leased identity and seccomp protections enabled. The
  `identity_pool` and `seccomp` fields in `edgewatch health` report these
  controls independently.
- EdgeWatch keeps the files it passes to scanners, Nmap's XML output and
  Naabu's target list, in `tmp/scanner` beside the database, which only the
  daemon can open, whatever `TMPDIR` names; see
  [scanner files](/deployment/container-hardening/#scanner-files).
- Naabu's own temporary files use a root-owned namespace below `/tmp` and a
  `0700` leaf owned by that invocation's leased UID/GID. Another invocation
  uses a different identity, so it cannot open the leaf or reopen the scanner's
  inherited target-list descriptor. Landlock adds a per-process file boundary
  when enabled. With the sandbox off there is no scanner boundary. Cleanup
  failure makes the scan fail without advancing its baseline and keeps the
  identity reserved or quarantined.
- `scanner.max_job_hosts`, 65,536 by default, a /16, caps the addresses the
  targets of one job expand to when it scans, whatever the job's own
  `max_expanded_hosts` allows: a scan keeps a scope and a result for every
  address in the daemon's memory, which every business unit shares. A job
  whose targets expand to more fails to scan with
  `expanded targets exceed scanner.max_job_hosts=65536`; split its targets
  into several jobs. The daemon logs such jobs at startup, `edgewatch health`
  lists them in `warnings`, and the job editor warns while you enter them.
  Raise the setting only with matching container memory: a resumable scan of
  a /16 peaked at about 344 MB in the 512 MiB limit of the bundled
  `compose.yaml`, and a /14 did not fit. Only `config.yaml` sets it, never a
  unit or the API. A resumable cycle that a release before v0.36.0 planned
  keeps its pinned addresses and is not checked again; discard it to replan
  a job whose targets now exceed the setting.
- `notifications.sandbox: auto` delivers notifications from a process that runs
  as UID 65531 without capabilities, restricted with Landlock, when the
  container grants `SETUID`, `SETGID` and `KILL` and that process can read the
  certificate authorities `SSL_CERT_FILE` and `SSL_CERT_DIR` name. Set
  `required` to refuse to start without it, or `off` to deliver from an
  unconfined process.
- RDAP is enabled by default and is requested only when an authenticated user
  opens a public host. Private and special-use addresses are never queried.
  Set `enrichment.rdap.enabled: false` for isolated or privacy-sensitive
  deployments. RDAP lookups need direct HTTPS egress to IANA and the regional
  registries: they ignore `HTTPS_PROXY` and the other proxy variables, which
  update checks use, because a proxy would resolve and connect to the registry
  itself, past the checks that keep lookups away from private addresses. A
  regional registry can refer a lookup to a national registry. EdgeWatch follows
  such a referral only to `rdap.registro.br`, to which LACNIC refers addresses in
  Brazil. A referral to any other server outside IANA's list is refused, and the
  host page shows RDAP as unavailable with the reason.
  Unit-managed notification destinations with the target policy connect
  directly; an environment proxy selected by an HTTP provider causes that
  send to fail closed, while `NO_PROXY` can select direct egress. Platform,
  deployment-file, and not-yet-replaced imported destinations retain
  Shoutrrr's existing proxy behavior. Where only a proxy reaches the internet,
  host pages show RDAP as unavailable; set `enrichment.rdap.enabled: false`
  there. The daemon logs a warning at startup when RDAP is enabled and a proxy
  variable is set.
- Scheduled backups are off by default. Setting `backup.directory` turns them
  on: the daemon writes a backup there on `backup.schedule`, checks it as the
  `backup` command does before it publishes it, and keeps the newest
  `backup.keep` of them. When an existing database needs a schema upgrade, the
  daemon also creates and verifies a backup in that directory before migration
  writes begin. Separately from `backup.keep`, it keeps the copy just written,
  the latest three other pre-migration backups, and the newest copy for each
  qualifying `(upgrade limit, source schema)` pair in the unfinished-upgrade
  chain. The same source schema can have multiple protected copies at different
  limits, so retrying a failed upgrade never removes the copy the previous
  release can open, as
  [Scheduled backups](/operations/backup-recovery/#scheduled-backups) describes.
  A failure to create or verify this pre-migration backup stops the
  migration; without `backup.directory`, startup warns and continues.
  Scheduled rotation removes only its own files, named
  `edgewatch-scheduled-YYYYMMDDTHHMMSSZ.db`; pre-migration rotation removes
  only its reserved automatic files, so manual backups are left alone.
  `edgewatch health` and the console report scheduled backup status.
- Update checks are enabled by default, run at startup and every three hours,
  and consider stable GitHub releases only. Set `updates.enabled: false` for
  offline deployments. Checks reveal the host's public IP and EdgeWatch user
  agent to GitHub; EdgeWatch reports updates but never upgrades itself.

## Metrics

From v0.36.0, EdgeWatch can serve deployment metrics in the Prometheus text
format at `GET /metrics` on the console's listener. The endpoint is off by
default; while it is off, `/metrics` answers `404`. Turn it on with a bearer
token that only the scraper knows:

```sh
install -d -m 0700 ./secrets
umask 077
openssl rand -hex 32 > ./secrets/metrics.token
```

```yaml
web:
  metrics:
    enabled: true
    token_file: /run/secrets/edgewatch-metrics-token
```

Mount the file read-only into the container and give Prometheus the same
token:

```yaml
scrape_configs:
  - job_name: edgewatch
    authorization:
      credentials_file: /etc/prometheus/edgewatch-metrics.token
    static_configs:
      - targets: ["127.0.0.1:8080"]
```

The daemon and `config validate` refuse to start while the token file is
missing, readable by its group or other users, or holds no valid token, and
no message repeats the token. EdgeWatch reads it once at startup, so restart
the container after replacing it. A request without the token, or with
another one, gets `401` with `WWW-Authenticate: Bearer`, and each client may
send 120 requests a minute. The metrics are deployment aggregates only: no
metric has a label that names a business unit, an account, a job, a target,
or a destination. Their names are a compatibility contract, listed in
[the API reference](/reference/api-compatibility/#health-and-metrics). Keep
the endpoint off a public proxy; see
[Reverse proxies](/deployment/reverse-proxies/#health-and-metrics).
`GET /healthz` needs no configuration; see
[Monitor the monitor](/operations/troubleshooting/#monitor-the-monitor).

## Validate changes

Validate the edited file in a fresh container before you restart the service.
A running container can still see the previous file when an editor replaces
the bind-mounted file instead of rewriting it, so `docker compose exec` could
validate the old configuration:

```sh
docker compose run --rm --no-deps edgewatch config validate \
  --config /etc/edgewatch/config.yaml
```

When the result is `"valid": true`, recreate the container so the daemon reads
the new file:

```sh
docker compose up -d --force-recreate edgewatch
```

## Settings and older releases

Every release refuses a `config.yaml` with a setting it does not know, and
exits with an error that names it, such as
`field max_job_hosts not found in type config.ScannerConfig`. Before you start
an older release, for a [rollback](/deployment/updates/#rollback) or to
upgrade a database or backup through v0.35.0, as under
[Upgrade from a release before v0.20.0](/deployment/updates/#upgrade-from-a-release-before-v0200),
remove or comment out the settings that a later release introduced. Set them
again once you run the release that introduced them:

| Setting | Introduced in |
| --- | --- |
| `web.allowed_peers` | v0.46.0 |
| `scanner.max_job_hosts` | v0.36.0 |
| `web.metrics.enabled`, `web.metrics.token_file` | v0.36.0 |
| `backup.directory`, `backup.schedule`, `backup.keep` | v0.35.0 |
| `web.max_live_streams`, `web.max_live_streams_per_unit` | v0.35.0 |
| `web.ipv6_rate_limit_prefix` | v0.34.0 |
| `notifications.sandbox` | v0.29.0 |
| `scanner.landlock` | v0.28.0 |
| `scanner.sandbox` | v0.27.0 |
| `web.source_url` | v0.25.0 |

Releases before v0.46.0 also accept only a loopback address in `web.listen`; see
[A proxy in another container](/deployment/reverse-proxies/#a-proxy-in-another-container)
for a rollback to one.

`config.example.yaml` leaves every setting that v0.35.0 does not know
commented out, so a configuration copied from it also starts v0.35.0.
