---
title: Host commands
description: Validate configuration, check health, inspect scans, and recover accounts from the host.
---

## Command examples

Run these commands from the host with `docker compose exec`:

```console
# Validate deployment configuration
docker compose exec edgewatch edgewatch config validate \
  --config /etc/edgewatch/config.yaml

# Check migrations, leases, and runtime health
docker compose exec edgewatch edgewatch health \
  --config /etc/edgewatch/config.yaml --output json

# Inspect jobs and their latest scan state
docker compose exec edgewatch edgewatch status \
  --config /etc/edgewatch/config.yaml --output json

# Run or inspect a managed job from the CLI
docker compose exec edgewatch edgewatch scan \
  --config /etc/edgewatch/config.yaml --job JOB_NAME
docker compose exec edgewatch edgewatch history \
  --config /etc/edgewatch/config.yaml --job JOB_NAME --limit 20

# Test configured notification delivery
docker compose exec edgewatch edgewatch notify test \
  --config /etc/edgewatch/config.yaml

# Act on one business unit by its slug
docker compose exec edgewatch edgewatch status \
  --config /etc/edgewatch/config.yaml --tenant UNIT_SLUG --output json

# List a unit's declared perimeter ranges
docker compose exec edgewatch edgewatch perimeter list \
  --config /etc/edgewatch/config.yaml --tenant UNIT_SLUG --output json

# Declare reviewed ranges from a host file through standard input
docker compose exec -T edgewatch edgewatch perimeter declare \
  --config /etc/edgewatch/config.yaml --tenant UNIT_SLUG \
  --kind prefix --from - < ./perimeter-ranges.txt
```

## Commands and options

Commands that read deployment settings accept `--config`
(default `/etc/edgewatch/config.yaml`); commands that support structured
output accept `--output text|json` (default `text`). The table lists each
command's additional options. Commands refuse options that do not apply.
`edgewatch help` and `edgewatch --help` list the commands, and
`edgewatch COMMAND --help` lists the options of one command with their
defaults.

| Command | Further options |
| --- | --- |
| `daemon` | `--nmap` (fixed runtime binary; override only for local tests) |
| `config validate` | none |
| `scan` | `--job NAME`, `--tenant`, `--nmap` |
| `status` | `--job NAME`, `--tenant` |
| `history` | `--job NAME`, `--limit N` (default 50, from 1 to 1000), `--tenant` |
| `baseline approve` | `--job NAME`, `--scan-id ID` (required: a scan of the job's current configuration whose result becomes the baseline), `--tenant` |
| `baseline reset` | `--job NAME`, `--tenant` |
| `baseline export` | `--job NAME`, `--out FILE`, `--tenant` |
| `perimeter list` | `--tenant SLUG` (required) |
| `perimeter declare` | `--tenant SLUG` (required), `--kind prefix\|authorized` (required), `--from FILE\|-` (required) |
| `backup` | `--out FILE` (must not exist yet), `--full-check` (SQLite's `integrity_check` instead of `quick_check`) |
| `restore` | `--from FILE`, `--dry-run`, `--pending-deliveries quarantine\|discard\|preserve` (default `quarantine`), and the [emergency overrides](/operations/backup-recovery/#emergency-restore-overrides), including `--allow-key-mismatch` |
| `verify` | `--from FILE` (check a backup file instead of the configured database), `--allow-key-mismatch` (with `--from` only) |
| `health` | none |
| `notify test` | `--tenant` |
| `scanner-identities recover` | `--confirm-all-volume-users-stopped` (required; text output only, no `--config`) |
| `admin setup-token` | `--force` (required, because it replaces the current token); `admin reissue-setup-token` is the same command |
| `admin platform-setup-token` | `--force`, required only while an unused platform setup token exists |
| `admin reset-password` | `--username` (default `admin`), `--password-file FILE`, `--tenant` |
| `admin disable-totp` | `--username` (default `admin`), `--tenant` |
| `version` | none |

See [Account recovery](/operations/backup-recovery/#account-recovery) for
copyable `admin reset-password` and `admin disable-totp` commands.

Successful `admin setup-token`, `admin reissue-setup-token`, and
`admin platform-setup-token` commands with `--output json` print one object on
stdout with `token` and `expires_in_seconds` (900). Treat that output as a
secret: the token permits administrator creation and remains valid for 15
minutes. Successful
`admin reset-password` and `admin disable-totp` commands print one object with
`username`, `scope`, `role`, and `action`; for example, `scope` is `unit
default` for the default business unit or `platform` for a platform account.
Text mode retains the readable account summary. Errors remain on stderr and
do not print a success object.

## Configuration validation

`config validate` runs every check of the daemon's startup that needs no
database: the deployment settings, the notification URLs file, the key in
`web.auth_key_file` and in `notifications.encryption_key_file` when they are
set (present, private to its owner, and well formed), the bearer token in
`web.metrics.token_file` when `web.metrics.enabled` is true (a regular file
without group or other permissions that holds 32 to 1024 printable
characters without spaces), and the syntax of each notification URL in
`notifications.urls` and `notifications.urls_file`. It
prints the normalized configuration with `"valid": true`, or `"valid": false`
with the reason and exits non-zero. An invalid URL is named only by its
position, as in `configured notification URL 2 of 3`, never by the URL or a
digest of it. The daemon runs the same checks before it opens the
database, so a start that they refuse leaves the database as it was. One check
is the daemon's alone: `config validate` accepts an address of EdgeWatch's own
container in `web.allowed_peers`, because it may run elsewhere. The daemon
refuses it at startup, also before it migrates the database.

## Backups and their verification

`backup` checks the new file before it publishes it: SQLite's `quick_check`,
or `integrity_check` with `--full-check`, the foreign-key check, and a
supported EdgeWatch schema. It prints `path`, `bytes`, `schema_version`,
`check`, `integrity_check`, and `foreign_key_violations`, and a backup that
fails a check leaves no file. `verify --from FILE` checks a backup file on a
private copy below `TMPDIR`, without opening the configured database or its
lease, so it works while the daemon runs and leaves the file unchanged. It
prints one JSON document with the checks, `key_check` with the number of
web-managed destinations and TOTP seeds that the configured keys cannot open,
and `valid`, and exits non-zero when the file is not valid; with
`--allow-key-mismatch`, locked secrets are reported without failing. `restore`
and `restore --dry-run` run the same key check on the staged copy, print
`key_check`, and refuse a backup with locked secrets unless
`--allow-key-mismatch` is given. See
[Backup and recovery](/operations/backup-recovery/#verify-a-backup).

## Business-unit selection and recovery

`scan`, `status`, `history`, `baseline approve|reset|export`, and `notify test`
act on the default business unit. `--tenant UNIT_SLUG` makes them act on that
unit's jobs, scans, baselines, and destinations instead, and record their
audit entries in that unit; the key check of `notify test` still covers every
unit and the platform. A disabled unit can still be read with `status`,
`history`, and `baseline export`; the other commands refuse it until it is
enabled, and every command refuses a unit that is being deleted. These rules
apply to the default unit with or without `--tenant`, even after it is
renamed. A `scan` that is still running when its unit is disabled records its
scan as canceled when it finishes, without changing the unit's baseline,
incidents, or alerts, and exits non-zero with a message that the unit was
disabled.
`admin reset-password` and `admin disable-totp` find the account by
`--username` in any unit; they print the account's unit and role before they
act, and `--tenant UNIT_SLUG` makes them stop without a change unless the
account belongs to that unit. Their security audit record names the account
by username and ID, with its unit or the platform. Every other command
refuses `--tenant`.

## Health checks

`health` exits non-zero when the configuration or database cannot be read, or
when migrations or the daemon heartbeat are unhealthy, and writes the reason
to stderr. The heartbeat is stale two minutes after the daemon last renewed
it. Before saving its own large scan result, the daemon renews its heartbeat
for the expected finalization interval. A host process holding SQLite's writer
lock for more than two minutes can still block heartbeats long enough for the
lease to become stale. Once the writer releases the lock, a second daemon can
take over and reclaim the first daemon's job leases; the first daemon stops
its scans when its next heartbeat detects lease loss. Check `health` before
starting a replacement daemon if a host write has been held open for a long
time. With a valid `--output json`, health prints one JSON
document on success and on command failures: an unhealthy result includes
`"status": "unhealthy"` and the reason in `error`; failures before a full
health report is available include those same fields. For configuration-load
failures, JSON and stderr use a generic error message so malformed values are
not echoed; the command still exits non-zero.
Invalid flags or output values are rejected before the health report is
produced. Text output prints nothing on stdout when health is unhealthy or the
configuration/database cannot be read. A healthy or starting
daemon prints its status, and `warnings` list actions that do not stop
EdgeWatch, such as removing imported notification URLs from `config.yaml` or a
scanner identity-pool or seccomp failure. Scanner health reads the lease
journal without leasing an identity and reports active, quarantined,
in-use-by-other-processes, and free counts. Its warning uses shared pool
capacity and treats every active lease as reachable because the journal does
not identify its owner; this keeps the daemon's own running scans from causing
a health warning, and means the command cannot identify an orphaned active
lease. The daemon's low-capacity deployment alert separately counts leases
acquired by its allocator and subtracts active leases held by other processes,
so it detects a lease left active by a killed host `edgewatch scan`. A live host
scan can temporarily trigger that alert. In `auto` mode, a scanner failure
prevents launches; it does not start scanners as UID 0. The scanner sandbox is
unconfined only when `scanner.sandbox: off` is explicit. Notifications in
`notifications.sandbox: auto` can fall back to the daemon's identity. Both
documents include `scanner_sandbox`, which reports how scanner processes start
in this container: `state` is `enforced`, `disabled`, or `unavailable`;
`identity_pool` reports the per-invocation strategy, UID/GID range, maximum
parallel leases, live counts, and any pool reason. Scanner status has no single
`process_uid`, because each invocation leases its own identity.
`capabilities` lists what a sandboxed scanner keeps, and `reason` explains an
unavailable sandbox. Its
`landlock` object reports the Landlock restriction with its own `state` and
`reason`, and `abi`, the kernel's Landlock version, and its `seccomp` object
reports the seccomp filter with its `state` and `reason`. Its `limits` object,
present when Landlock applies, reports the scanner's `oom_score_adj` and
`max_open_files`; see
[resource limits](/deployment/container-hardening/#resource-limits). See
[the scanner sandbox](/deployment/container-hardening/#scanner-sandbox).
`notification_sandbox` reports the process that delivers notifications in the
same form; see
[the notification sandbox](/deployment/container-hardening/#notification-sandbox).
When `backup.directory` turns scheduled backups on, `backups` reports their
outcome: the newest good backup with `last_success_at` and
`last_success_age_seconds`, and the latest failure with `last_error` and
`consecutive_failures`. A failed scheduled backup adds a warning without
making the daemon unhealthy. So do backups that stopped, which `overdue`
reports; see
[Scheduled backups](/operations/backup-recovery/#scheduled-backups). Health
refuses a database below the oldest schema this release upgrades. JSON mode
prints the full unhealthy health document, including the schema error,
sandbox states, and backup status when available; text mode exits non-zero and
prints no health document. Health does not refuse a newer schema: it reports
the migration state and daemon lease recorded in that database, so a fresh
lease from a newer daemon can produce a healthy report. The daemon and
write-capable host commands refuse a newer schema before changing it.

`health` needs shell access to the container. From v0.36.0, a monitor
outside it can poll `GET /healthz` on the console's listener instead, which
reports the migration and heartbeat outcome as one word, `ready`,
`starting`, or `unhealthy`, without the reason, the warnings, or the
sandboxes. The daemon answers it from before it migrates the database; a
migration that fails ends the daemon, so only `health` reports that
failure; Prometheus can scrape the opt-in `GET /metrics`. See
[Monitor the monitor](/operations/troubleshooting/#monitor-the-monitor). The
bundled Compose health check keeps running `health`, which also covers the
sandboxes and backups.

## Notification tests

`notify test` sends one test message to each enabled destination of the unit
and prints the number of the unit's destinations `tested`, `failed`, and
`locked`. The notification key is one for the whole deployment, so it also
opens every enabled web-managed destination of every unit and of the platform
with the key, and prints how many it cannot open as `deployment_locked`. It
exits non-zero when a send fails or when any enabled web-managed destination
in the deployment is locked because the notification key is missing,
replaced, or unreadable, whichever unit `--tenant` selects, so it can confirm
a restored key for the whole deployment. Paused destinations are neither
tested nor counted.

## Perimeter commands

`perimeter list` prints a unit's declared ranges; use `--output json` for a
JSON array. `perimeter declare` reads one IP address or CIDR prefix per
non-blank line, with an optional label after whitespace. `--from FILE` reads
a file in the container, and `--from -` reads standard input. Runs of spaces,
tabs, and Unicode space, line, and paragraph separators within a label are
joined as one space, matching the Perimeter form; other control characters in
labels are rejected. The unit slug is required for both commands so a host
script cannot accidentally use the default unit. A declaration accepts 1 to
256 entries and uses the same
validation and canonicalization as the Perimeter page. Repeated entries in
the same kind are skipped, including ranges already declared, while any
invalid entry refuses the whole declaration. A successful declaration writes
one `perimeter.seeds_added` audit record attributed to `host-cli`; listing is
read-only. Host command changes do not send a live update to an open Perimeter
page, so reload the page to see them. Neither command starts scans or changes
monitors. See [Perimeter coverage](/user-guide/perimeter/#host-commands).

## Status and structured output

Each `status` row has a `state`: `scheduled`, `paused`, `archived`,
`unit_disabled` for an enabled job of a disabled unit, which is off the
schedule until the unit is enabled, or `legacy` for an inactive YAML job.
Only scheduled jobs have a `next_run`. A managed job's `last_scan_id`,
`last_scan_status`, and `last_scan_finished` describe its latest attempt as
the **Jobs** list shows it: a scan that recovers a completed scan cycle whose
result an earlier attempt could not finalize replaces that failed attempt,
and reports the cycle's earlier completion time. For a unit without jobs,
`status --output json` prints `[]`, and `history --output json` prints empty
`scans` and `events` lists for a unit without history. Commands print
their result on stdout and write log lines to stderr, so `--output json` output
can be piped straight into a JSON parser. Only the daemon logs to stdout.

## Audit records

Commands that change state, such as `scan`, `baseline approve` and
`baseline reset`, record a `host-cli` entry in the security audit log. A CLI
scan is recorded as `scan.run_requested`, like a run started from the console,
with the job ID and the scan outcome.

## Stalled and resumable scans

For a scan that appears stuck, open its live details in the dashboard first.
Broad jobs report scanner phase, process heartbeat, completed probes, and
resumable work. If a cycle has timed out, it will resume on the next scheduled
or manual run until its resume window expires. A stalled cycle holds scheduled
runs until an operator retries or discards it, or until its resume window
ends; the first scheduled run after that records the expiry, and the next one
starts a fresh cycle. Check `docker compose logs --tail 100 edgewatch` for a
bounded error summary; do not assume a zero-progress display means the process
is idle.
