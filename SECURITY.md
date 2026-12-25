# Security policy

Please report security vulnerabilities privately through GitHub's security advisory feature for this repository. Do not open a public issue containing exploit details, credentials, notification URLs, or target information.

EdgeWatch executes Nmap with validated argument arrays and does not expose arbitrary Nmap flags. Treat its configuration, SQLite volume, backups, notification encryption key, and any remaining notification URL file as sensitive. Only configure targets you own or are explicitly authorized to scan.

Incident review notes, reviewer labels, and follow-up times are stored in the
SQLite database and its backups. They are plain text, limited to 4,096 UTF-8
bytes per edit, and may contain sensitive operational context; restrict access
to the database and backups accordingly. Review history keeps at most 20 edits
per occurrence. Active reviews remain with their active incident, while closed
reviews expire with the configured database history retention. Deleting a job
or business unit erases its review records through the resumable purge. Review
reads and writes are tenant-scoped and permission-checked; audit and live-update
messages contain no note or occurrence token, and the public status surface
does not expose review data.

Planned change windows store an operator-provided reason and label, the job's
time zone, and a bounded closing summary of observed changes and currently
open incidents in the SQLite database and its backups. Treat these details as
operationally sensitive. Window records inherit their job's tenant and are
available only through tenant-scoped job routes; the public status surface
never exposes them. Job readers see bounded window metadata, while incident
details in a closing summary require incident-read permission. The close
notification contains counts and fixed wording rather than change or incident
identities. Open and scheduled windows remain stored; closed windows without
a pending review and their evidence expire under configured history retention.
Review-due summaries remain until reviewed, and permanent job or tenant
deletion erases them through the resumable purge.

Perimeter declarations store the address ranges that a business unit says it
owns or may scan, each with an optional label and the username that declared
it, in the SQLite database and its backups. They map the unit's address space
and the third parties it works with, so treat them as operationally
sensitive. Declarations are unit data: each row carries its unit, which a
trigger keeps fixed, and requests and host commands read and write them only
through the unit's tenant-scoped store; the daemon's purge of a deleted unit
and whole-database backup and restore also touch them. They are
never shared with another unit and never appear on the public status surface
or in the platform console. The unit's administrators and operators read the
declarations and the coverage report computed from them (`perimeter.read`);
only its administrators declare and remove ranges (`perimeter.manage`), and
viewers and platform administrators can do neither. The report is computed on
each request from the declarations, the configuration and scan status of the
unit's own unarchived jobs, its probe budgets, and the deployment's
`scanner.max_job_hosts` and `scanner.target_exclusions`. It returns job
names, states, and IP and CIDR targets, never scan evidence, a profile's
contents, or another unit's data, and computing it sends no packet and opens
no connection. It counts the addresses of each range that
`scanner.target_exclusions` holds and leaves them out of the gaps it reports,
so the same roles that may save jobs can read which addresses of their
declared ranges are excluded, as refusing such a job's target already tells
them. Suggested monitors create nothing: a monitor is created only through
the job API, which applies the exclusions, probe budgets, and high-cost
approval as for any other job. Alongside gaps-only suggestions, the report
may offer a bounded coalesced plan that includes already-covered addresses:
each repeated target is at most a `/24`, and each monitor and complete plan
are limited to 16 targets and 16 monitors respectively. Excluded addresses
remain outside both plans, and repeated addresses count toward probe
estimates and budgets. A change to the declarations sends the unit's own
live-update streams a notice that names no range when changed in the
console; the host CLI sends no live update. The host CLI lists and declares
ranges only with an explicit unit slug. Its list command is read-only, and its
declare command reads a file or standard input, accepts at most 256 entries,
and uses the same validation and all-or-nothing transaction as the console.
Every successful host declaration is attributed to `host-cli`; its audit
record omits range values, labels, and input paths, and refusal messages do
not echo submitted values. Each addition and removal is recorded in the
unit's audit as a data record, which the platform audit does not show.
Deleting the business unit erases its declarations through
the resumable purge. A declared range states ownership or permission for
coverage reporting; it does not authorize scanning that range, and EdgeWatch
never starts a scan or creates, changes, pauses, or deletes a job because of a
declaration.

TCP jobs may use the optional Naabu discovery-to-Nmap pipeline. Both scanners
are fixed, image-bundled executables (`/usr/local/bin/naabu` and
`/usr/bin/nmap`); administrators can edit only validated argument arrays and
approved placeholders. EdgeWatch invokes them directly without a shell, so
shell syntax, alternate binaries, arbitrary output paths, and unapproved NSE
scripts are rejected. A new or changed profile may pass an approved NSE script
only arguments of that script's own, without commas or quotes, so no profile
can set an NSE library argument such as `newtargets`, which would let a
script add targets that the exclusions and budgets never see; a revision
saved before v0.36.0 with other arguments keeps scanning, and the daemon warns
about it on every scan. The deployment's `scanner.max_job_hosts`, 65,536 by
default and settable only in `config.yaml`, caps the addresses one job's
targets expand to, so that one unit's scan cannot exhaust the memory of the
daemon that every unit shares. Naabu discovery is JSONL and Nmap confirmation remains
authoritative for baselines and incidents. EdgeWatch parses Naabu output as a
stream, rejects records for addresses outside the invocation, keeps each
distinct result once, and stops the child on an oversized line or an
implausible number of repeated records. Naabu never runs its own host
discovery: EdgeWatch never passes its host-discovery switches, a scanner
profile can add no Naabu flags of its own (verbosity flags in profiles saved
by earlier releases are ignored, because Naabu runs with `-silent`), and
EdgeWatch states the
policy with `-skip-host-discovery` for every scan type and profile. Naabu
therefore probes only the addresses EdgeWatch gives it. Only Nmap runs host
discovery, in the Nmap-only TCP and UDP scans of a job with
`assume_alive: false`; Naabu discovery and its Nmap confirmation (`-Pn`) run
without it. Whatever the setting, every scan of an address on a network of the
EdgeWatch host starts with a request for its link address (ARP or IPv6 neighbor
discovery), which the kernel or, in a UDP or SYN scan, Nmap sends before the
first probe. Connect discovery is the least
privileged default; SYN discovery additionally requires the explicitly opted-in
`NET_ADMIN` and `NET_RAW` container capabilities.

Nmap XML is checked as a token stream before EdgeWatch builds observations.
Each invocation is limited to 16 MiB, 1,000,000 XML tokens, 128 levels of
nesting, 64 attributes per element, and 500,000 top-level Nmap host records.
The standard Nmap `<!DOCTYPE nmaprun>` declaration is accepted; internal DTD
subsets are rejected before XML decoding so their markup cannot bypass the
attribute bound. The same 64-attribute guard applies to incremental
`taskprogress` tags; malformed or over-limit progress updates are discarded.
On Linux, when the scanner helper is available, Nmap also inherits a soft and
hard `RLIMIT_FSIZE` of 16 MiB plus one byte, in both Landlock and identity-only
helper modes. The extra byte makes a too-large XML file detectable even when
Nmap exits before the next 200 ms size poll. Without a helper, including when
the sandbox is off or on non-Linux systems, EdgeWatch polls every 200 ms and
checks the final file size after exit; a fast writer can exceed 16 MiB until a
poll stops it or it exits. The limit is per file and is inherited by Nmap's
children; it does not apply to Naabu's LevelDB temporary files.
It decodes selected numeric host addresses only, up to 128 per invocation,
and caps their combined address-by-scanned-port scope at 65,536 slots. The
slot count uses unique selected addresses actually present in the XML, so
omitted targets, foreign hosts, and duplicate address records do not consume
another selected address's allowance. Direct Nmap scans reduce their address
batch to fit this limit; resumable work units use the same address-by-port
ceiling. A single host may still scan all 65,535 ports. Foreign host subtrees
are tokenized and cancellation-checked without creating host or port objects.
For each selected host, distinct listed and folded ports cannot exceed the
configured scan scope; an eight-record allowance for repeated listed records
never increases that scope. The parser checks metadata cardinalities before
materializing a selected host: up to 40 hostname elements, 42 address
elements, 40 CPEs per service with an aggregate cap of
`min((scan scope + 8) × 40, 500,000)`, 16 folded-state records, 16 state
summaries, and 40 distinct reasons per state. Each folded state can contain at
most 40 reason records. Stored hostnames, addresses, CPEs, and reasons keep
their existing 32-item output caps. NSE script elements have no per-port or
per-host count limit: the parser processes them one at a time and retains at
most 32 bounded summaries. The XML decoder may hold one raw attribute or text
token before the retained value is shortened; the 16 MiB document cap bounds
that transient token. A folded-port list is limited to 1 MiB, enough to name
every port in Nmap's 1–65,535 range. Descriptive values remain limited to 512
bytes. A selected host set above the 65,536-slot limit fails before host
decoding, and a positive-port record counter is checked again before output
expansion. An XML result over these limits fails the scan instead of being
accepted as complete, so it cannot advance a baseline. This is a per-invocation
result bound; resumable scans still merge completed work units into the final
snapshot. The bounds protect the daemon
while it handles XML emitted by the scanner and scan targets; scanner output
and host metadata remain untrusted input.

The compatibility endpoint that returns a complete scan holds its stored
snapshot and a SQLite reader until the response finishes. It therefore admits
at most two such responses across the deployment and at most one per business
unit. Its waiting queue is bounded deployment-wide and per unit. A full queue
or a wait of up to two seconds returns `503 scan_slots_busy` with
`Retry-After: 1` while the listener still has time to write the refusal.
Admission stops at the listener's existing response-write deadline rather than
extending it; if that budget is spent, the handler does not load the scan result
and the listener may close without a response. This bounds concurrent
full-result readers, not the size of an individual response or the time a slow
client can take to receive it.

The daemon intentionally retains UID 0 because the supported Docker
capability model does not reliably expose raw packet privileges to an
unprivileged process. Nmap UDP/SYN and Naabu SYN fail closed without those
privileges. The scanner processes themselves run in a sandbox: with the
default `scanner.sandbox: auto` and bundled Compose capabilities
(`NET_RAW`, `SETUID`, `SETGID`, `KILL`), EdgeWatch starts each Nmap and Naabu
invocation with a distinct UID and GID leased from 60000–60063, no
supplementary groups, and only `NET_RAW` (and `NET_ADMIN` when granted) as
ambient capabilities. The pool holds at most 64 concurrent identities. EdgeWatch
passes private scanner files through inherited file descriptors; a scanner
cannot list the UID 0 data directory or reach `config.yaml`, and so cannot read
the database or encryption keys. If the container lacks a
required control capability, UID/GID mapping, safe lease state, or the
required seccomp filter, `auto` lets the daemon start and reports the identity
pool unavailable in health, records a deployment alert, and refuses each
scanner launch. It never falls back to starting a scanner as UID 0.
`scanner.sandbox: required` refuses daemon startup and direct scan commands when
the pool or seccomp is unavailable. `scanner.sandbox: off` is the explicit
unconfined mode: it disables scanner identity leases, Landlock, and scanner
seccomp.

In sandboxed scanner modes, the seccomp filter denies Unix socket pairs and
Unix socket creation except for Nmap's specific interface-name lookup request
shape.
The supervisor substitutes a verified IPv4 datagram descriptor for that
request; scanner processes inherit no Unix sockets that could carry
`SCM_RIGHTS`. If the broker cannot reply, the supervisor kills and reaps the
process tree before it returns cleanup proof. The leased identity is released
only after that proof; otherwise it remains quarantined.

The allocator records each lease under
`/var/lib/edgewatch/scanner-identities`, with a boot marker beside it. This is
filesystem state outside the SQLite database. The built-in `backup` and
`restore` commands neither include nor reset it; a raw snapshot of the full
`./data` directory does include it. Keep the journal and marker with the same
live data volume and never copy, edit, or restore them separately. Stop the
daemon and scans before taking or restoring a raw volume snapshot. The v3
allocator passes a read-only kernel liveness reference through the scanner
supervisor and every scanner/helper process. A private PID namespace can move
to a new scope only after the kernel confirms no process retains that
reference; the allocator archives any old journal before resetting it. If the
supervisor cannot prove the scanner process tree is gone, the scan fails, its
artifacts are retained, and its UID is quarantined. If the reference or durable
state is uncertain, the pool remains fail-closed. A host reboot proves that
processes from the previous boot cannot survive, so the allocator archives and
resets prior-boot state.

Releases through v0.40.0 used a v2 journal and did not give scanner processes
the kernel liveness reference. After upgrading, a nonempty same-boot v2 journal
cannot be reclaimed automatically because it cannot prove whether an old
scanner descendant still uses an identity. Keep the pool fail-closed until an
operator has stopped every EdgeWatch process/container using the volume and
explicitly migrates it with `edgewatch scanner-identities recover
--confirm-all-volume-users-stopped`. The command takes an exclusive liveness
lock, requires root as PID 1 in the private scanner runtime, and preserves
hash-named copies of the old journal and marker before writing an empty v3
scope. The Compose deployment provides this runtime through the one-off
container command in the deployment guide; do not run recovery from a host
shell. It never overwrites an occupied v3 liveness lock. The flag is an
operator assertion: the command cannot discover old processes in another PID
namespace. If the state files are malformed or their metadata is unsafe, do
not delete them; preserve the volume and investigate or restore a complete
matching snapshot.

Per-invocation UIDs and Landlock protect scanner files, but do not hide scanner
arguments. Nmap command lines include target addresses and ports; depending on
the host's procfs policy, another process may read them through
`/proc/<pid>/cmdline`. The scanners retain `NET_RAW` where the selected mode
needs it, so processes able to observe the host network may also observe their
traffic.

EdgeWatch creates Nmap XML and Naabu target-list files in `tmp/scanner` beside
the database, a daemon-owned `0700` directory. Concurrent scans have different
UIDs, so filesystem ownership and procfs access checks prevent one scanner
from opening another invocation's files or inherited descriptors. Landlock
adds a per-process file boundary when available. These file boundaries do not
hide Nmap command lines: Nmap's arguments include its target addresses and port
list, which another scanner can read from `/proc/<pid>/cmdline` without ptrace
access. A compromised scanner can learn the scope of concurrent Nmap scans.
When deployed with host networking, scanners retain `NET_RAW`, so separate
identities do not isolate scan traffic; a compromised scanner may be able to
observe packets from concurrent scans. In identity-isolated mode,
Naabu's own temporary files start in a daemon-owned `0731` namespace below
`/tmp` while a helper creates an invocation-owned `0700` leaf. The namespace's
write-enabled group is that invocation's unique leased GID; the helper has no
supplementary groups, and the daemon verifies the namespace owner, group, mode,
and that `/tmp` is root-owned, is not setgid, and is sticky whenever group or
other write access is enabled. This prevents scanner peers from renaming
another namespace in a writable parent. It sets the filesystem GID only on a
locked OS thread for namespace creation and verifies restoration before that
thread is reused. Once the helper reports readiness, the daemon seals the
pinned namespace to `0711` before acknowledging startup: the daemon owner retains
write access for cleanup while other identities can search but cannot create
sibling entries. With the scanner sandbox off, Naabu uses a daemon-owned
`0711` namespace and a `0700` leaf without an isolation boundary. In
identity-isolated modes, each leaf has an unpredictable name and a distinct
leased UID/GID. The scanner controls its leaf's permissions and contents;
after the supervisor proves the process tree
exited and was reaped, the trusted cleaner validates the pinned identity,
restores mode `0700`, and iteratively removes entries without following
symlinks, with limits of 100,000 entries and ten seconds. A cleanup or proof
failure retains artifacts and quarantines the UID, and the daemon logs which
scan caused it. A setup failure before any
supervised scanner process starts releases its unused lease; after process
start, a lease is released only after descendant reaping and cleanup are
proven. The supervisor announces a scanner's start before it starts the
process. A cancelled scan whose supervisor announced no start releases its
lease only when the termination signal that EdgeWatch sent ended the
supervisor; every other end without proof quarantines the UID. Cancellation,
timeout, and scanner output-limit failures terminate the invocation's process
group.

The default `scanner.landlock: auto` independently restricts scanner file
access to the system files a scan needs and its inherited files; Naabu's leaf
cannot be used to execute a file. If the kernel or container cannot enforce
Landlock, the leased identity and seccomp filter remain active, and health
reports Landlock unavailable. `scanner.landlock: required` refuses work
without Landlock, including daemon startup and direct scan commands. The
no-escape seccomp filter is required in the sandboxed
scanner modes regardless of Landlock. It refuses calls such as `ptrace`,
io_uring, BPF, namespace and mount changes, `setsid`, and `setpgid`, which
could let a scanner process escape its supervised process group. Each scanner
also gets an `oom_score_adj` of 1000 and at most 65,536 open files. On Linux,
startup sets a zero core file size limit and a zero
`/proc/self/coredump_filter`, reads the filter back, then clears the dumpable
flag before any child starts. A re-executed EdgeWatch child verifies an
already-zero inherited filter when Landlock prevents rewriting the proc
control file; it stops if the filter is nonzero or cannot be read. Children
inherit the limit and filter across `fork` and `exec`. The filter excludes
normal memory mappings from core data, but Linux always includes the vDSO
mapping and a configured piped core handler may still be invoked and receive
core metadata; `RLIMIT_CORE` does not limit piped handlers.

`scanner_sandbox.identity_pool` in `edgewatch health` reports the pool's
`per_invocation` strategy, fixed UID range and 64-lease capacity, active and
quarantined leases, identities in use by unleased processes, and free slots.
The capacity is fixed; the other counts describe current use. The scanner
status does not expose one `process_uid`, `uid`, or `gid` because concurrent
invocations have different identities. Its `seccomp` and
`landlock` fields report those controls independently. The notification child
process, which receives one destination URL, runs in a sandbox of its own with
`notifications.sandbox: auto`: as UID and GID 65531 without capabilities,
restricted with Landlock to reading the system files and certificate
authorities it trusts, and unable to write any file. With Landlock, it has the
same `oom_score_adj` as a scanner, so the kernel stops it before the daemon
when memory runs out. With or without the sandbox, it reads at most 1 MiB of a
provider's answer and 256 KiB of the answer's header. The compatibility matrix,
the sandbox, bind-mount
ownership guidance, and the criteria for a non-root daemon are maintained in
[`docs/src/content/docs/deployment/container-hardening.md`](docs/src/content/docs/deployment/container-hardening.md).

The administration console is bound to a loopback address by default and uses
server-side sessions, CSRF protection, and Argon2id password storage. Another
address, for a reverse proxy in another container, needs `web.allowed_peers`
with the exact addresses that may connect; EdgeWatch refuses to start without
it, and with a network in it. The daemon closes a connection from any other
address, except loopback, when it accepts it and before it reads from it, so an
unlisted peer reaches no path of the console, the public pages, `/healthz`,
`/metrics`, or the startup server. The daemon's own addresses are refused as
peers, so a unit's webhook cannot use the console as a proxy does. On such a
listener the session cookie is always `Secure` for a peer that is not loopback,
whatever `Host` it sends, the listener's own address is not an approved host
name, and `web.trusted_proxies` must contain a listed peer and may not contain
`0.0.0.0/0` or `::/0`. A peer that is listed but not trusted cannot choose its client
address. The rules rest on the address that the container engine presents:
whoever can take over the proxy's address on that network is trusted as the
proxy, and the connection from the proxy is not encrypted. Give the proxy a
fixed address outside the range for other containers, and do not publish the
port of EdgeWatch. None of these rules changes a loopback listener.

Two endpoints on the console's listener answer outside the console's API.
`GET /healthz`
needs no session and no approved host name, like the public status pages,
and is limited to 120 requests a minute per client; it answers one word,
`ready`, `starting`, `unhealthy`, or `rate_limited`, and never a reason, a
version, or a unit. The daemon opens the listener before it migrates the
database; until the console is up, a startup server without a store or a
session answers only these two endpoints, from the startup state that it
reads through a read-only database handle, and every other path with `503`.
`GET /metrics` is off unless `web.metrics.enabled` is
true, and then needs the bearer token of `web.metrics.token_file`, a file
without group or other permissions that the daemon checks before it opens
the database; the token is compared by its SHA-256 digest in constant time,
never logged, and limited to 120 requests a minute per client. The metrics
are deployment aggregates: health, heartbeat age, migration state, scan
slots, notification backlog, locked notification destinations, database
size, sandbox states, release status, scheduled-backup outcomes, scanner
identity counts, skipped runs, overdue jobs, and stalled cycles. They do not
label a unit, account, job, target, or destination. Keep `/metrics` off a
public proxy.

HTTPS sessions use the host-only `__Host-edgewatch_session` cookie with
`Secure`, `HttpOnly`, `SameSite=Strict`, and `Path=/`, with no `Domain`
attribute. Secure requests reject the legacy `edgewatch_session` name and
reject duplicate `__Host-edgewatch_session` cookies. A cookie with the other
transport's name is ignored, so a stale cookie cannot select or shadow the
active session; repeated copies of the active name are ambiguous and
unauthenticated. Direct loopback HTTP uses the unprefixed name so local
administration and SSH tunnels continue to work, and rejects duplicate
`edgewatch_session` cookies. Upgrading signs HTTPS sessions out once; logout
expires both cookie names. Keep the HTTPS hostname scoped to the intended
EdgeWatch host and trust only proxies that sanitize the forwarded scheme and
host headers.

The requests that change state without a session are the first-run setup, the
platform setup, sign-in, and account activation. They have no CSRF token, so
EdgeWatch checks the browser's `Origin` header instead. It accepts the origin
with exactly the host and port of the received `Host`. Otherwise it accepts only
an HTTPS origin whose host name is in `web.allowed_hosts`, and only when the
directly connected peer is in `web.trusted_proxies` and reports HTTPS in
`X-Forwarded-Proto` or `Forwarded`, because such a proxy may drop the port from
`Host` or send its own upstream address. Every other origin gets `403 origin`:
a foreign name, `null`, a plain HTTP origin that is not the received `Host`, a
peer that is not trusted, and a trusted proxy that does not report HTTPS. A
request without an `Origin` header, which browsers always send here, is allowed
for command-line clients. The second rule ignores the port, so a page on another
port of a listed name can send these requests, but cannot read the answer. List
only names whose HTTPS services you control. Every change in a session still
needs its CSRF token, whatever the origin.

The daemon also reports the deployment's own health to the platform
destinations that platform administrators select for deployment alerts: a
scanner or notification sandbox that lost confinement since the last alert,
or regained it, scheduled backups that fail, fewer scanner identities that the
daemon's scans can reach than `max_concurrent_scans`, a version rollback, and
the number of alerts that failed for good. Backup and identity alerts contain
counts only, without a backup path, destination, URL, or provider's answer.
Each is recorded in the platform audit as `application.health_alert`, and none
reaches a unit's destinations. A restart with the same state records nothing;
sandbox, rollback, backup, and identity-condition alerts are sent at most once
an hour, and failed deliveries are reported at most every six hours, without
counting a failed deployment alert. A missing or replaced notification key locks the
platform's destinations too, so it cannot be reported this way, and
`/healthz`, which reads only the migration and daemon state, still answers
`ready`; the `edgewatch_notification_destinations_locked` metric, the locked
count on Notifications, and `notify test` are the way to see it. Keep the
Docker host and any SSH tunnel access restricted to trusted administrators.
When an untrusted tunnel or reverse proxy makes every remote client appear as
the same loopback peer, all login attempts are throttled after five failed
password or TOTP attempts in five minutes with a short two-second retry delay.
Each account's own budget of wrong one-time and recovery codes, described
below, applies there too.
A successful sign-in through the peer, with any account, does not reset those
failures; each one expires five minutes after it happened, so signing in
between failed attempts gains no further attempts.
The shared response avoids both a long lockout and revealing account existence,
but cannot provide per-client attribution. The first-run setup, the platform
setup, and account activation through such a shared loopback peer get the
same two-second cooldown after five wrong tokens, instead of the five-minute
block that a hundred failures from one address otherwise cause. Password and
TOTP confirmations of signed-in accounts through such a peer count each
failure against the confirming account only: an account that fails five
confirmations within five minutes is refused for five minutes, while every
other account, in any unit or on the platform, keeps confirming, and the peer
is never blocked after a hundred failed confirmations as an address that is
not loopback is. On a listener that is not loopback, the same cooldown and
per-account limits apply to the address of a trusted proxy that names no client,
because all of its clients share that address. Only an address that the operator
listed exactly counts: one in `web.allowed_peers` that `web.trusted_proxies`
contains, or a single address in `web.trusted_proxies`. A client whose address
only lies in a trusted network keeps the limits below when the proxy overwrites
the forwarding header. When the proxy appends to it, on any listener, such a
client counts as a proxy and can name another address as its own. For per-client
rate limits and audit identities, configure only the actual proxy addresses in
`web.trusted_proxies` and the sanitized `web.forwarded_header`. An entry of that
header that names no readable address, such as an element of `Forwarded` without
`for`, keeps its place as a hop: EdgeWatch uses the address of the proxy after it
and reads no entry before it.
A client identified by its own address has a budget of five failed sign-ins
in five minutes. Every failed sign-in costs it the same, whether the username
is unknown, the account is disabled or its unit is not active, or the
password, one-time code, or recovery code is wrong. A username longer than 80
bytes, which no account can have, counts as one unknown name, so the limiter
never keeps a copy of a long name. Once the budget is used, every
sign-in from that client is refused with the same `429 rate_limited` answer
for five minutes, whether or not the username exists, so neither the answer
nor the number of attempts left reveals which accounts exist. A refused
sign-in answers without waiting for its `auth.rate_limited` record, which is
written in the background, so the refusal takes as long for every username.
A separate account-wide detector records `auth.sign_in_failures` after five
wrong passwords for the same known, enabled account within five minutes,
across client addresses. It does not lock the account, and a successful
sign-in does not reset the window. Unknown and disabled accounts are not
aggregated. The detector is bounded and process-local, so a daemon restart
clears its current window and cooldown. This aggregate audit record and its
alert omit the client address; ordinary failed-login audit records keep their
existing source attribution.
A successful sign-in does not reset the budget, so a client that holds one
valid account cannot sign in between failed attempts to gain more. Other
clients are not affected; clients that share one address, such as the clients
of an untrusted proxy on another host, share the budget, and they share the
backstop of the setups and activation, which blocks the address for five
minutes after a hundred wrong tokens. An IPv6 client is identified by its
network of `web.ipv6_rate_limit_prefix` bits, a /64 by default, so every
address of one /64 shares one budget, and rotating the addresses of a
network gains nothing; IPv4 and loopback addresses are counted as they are.
The same identity applies to the limits of the setups, activation, the
password and TOTP confirmations, and the anonymous requests for the public
pages and the setup status. A request for the setup status with a valid session
is not anonymous: it is neither counted nor refused, while one whose cookie names
no valid session is both. Set the prefix to 128 to count each IPv6
address on its own, for example when unrelated clients share one /64. Audit
records and the untrusted-proxy notice keep the full address. EdgeWatch
keeps these limits for an address that is not loopback, except for the shared
address of a trusted proxy as described above. When requests come
through a proxy that EdgeWatch does not trust, it logs a warning that recommends
`web.trusted_proxies`, at most once an hour, and the console shows the
proxy's address to the administrators of a deployment with one unit and on
the platform status page, until a day after its last request. Such a proxy
is a directly connected peer that is not listed in `web.trusted_proxies` and
sends `X-Forwarded-For` or `Forwarded`, such as an unlisted proxy on the
host, which connects from a loopback address; or, behind listed proxies, the
first address from the right of the configured forwarding header that is not
listed, when the header names another client before it, such as an unlisted
proxy on another host in front of the listed proxy on the host. A client can
send these headers itself and have its own address shown, so list an address
only when it is a proxy that you run. The notice never changes the address
that EdgeWatch uses for a client. EdgeWatch also logs a startup warning when
proxy hostnames are approved without trusted client-IP forwarding. Failed
login and TOTP attempts, second-factor lockouts, and rate-limit events are
written to the security audit log. A fixed set of these records also sends a
security alert to destinations that their owner selected: the start of a
rate-limited episode (`auth.rate_limited`), an account-wide wrong-password
threshold (`auth.sign_in_failures`), a second-factor lockout
(`auth.second_factor_locked`), a sign-in with a recovery code
(`auth.recovery_code_used`), and a platform administrator's invitation of a
unit administrator, password-reset link for one, or end of a unit account's
sessions. A record of a unit goes to that unit's destinations only, and a
record in platform scope to the platform's only. Security alerts are off
until an administrator selects a destination with its **Security alerts**
toggle, which needs the account password, and only web-managed destinations
can receive them. The alert is queued in the transaction of its record, and
a failure to queue it never fails the record or the action. Each owner gets
at most one alert of each kind every 15 minutes; the events of a kind within
that window are reported once it ends as one count. An alert carries only
fixed wording, the unit's name, usernames, a client address, counts, and
times: never a password, a code, a token or link, a URL, or a path. A
rate-limit alert in platform scope leaves out the username, which may be any
name a client sent, and an alert about a platform administrator's action
leaves out the administrator's address. The alerts tell a unit's
administrators when they are attacked or when a platform administrator acts
on their accounts, which is their purpose; they also reveal the timing of
those events to whoever reads the selected destinations.

Each account with TOTP also has a budget of wrong one-time and recovery
codes of its own, whichever clients send them and however many addresses
they use, so the second factor still bounds guesses after a password leak.
Only a sign-in with the account's right password, from any client including
a shared loopback peer, and a TOTP confirmation of a signed-in account reach
it: a wrong password never counts, so the budget reveals nothing about which
usernames exist. After ten wrong codes within 24 hours, the account's codes
are not checked for 15 minutes. During that lockout every sign-in with the
right password gets the same `401 login_failed` answer as a wrong code,
whatever code or recovery code it carries, costs the client's budget as a
wrong code does, and is recorded as `auth.totp_failed`; a TOTP confirmation
gets `401 totp_required`. Neither spends the code it carries. Concurrent
requests cannot check more codes than the budget has left. While the ten
latest wrong codes are less than 24 hours old, each further wrong code
starts another lockout, twice as long as the one before, up to four hours;
after 24 hours without a wrong code the count and the doubling start over. A
successful sign-in resets neither. Each lockout is recorded once, as
`auth.second_factor_locked`, in the account's unit or, for a platform
administrator, in platform scope, with the address of the code that started
it. Unless the account's owner sent the codes, such a record means that
someone else holds the account's password, so change the password; a lockout
can also keep the account's owner out until it ends. The counts are kept in the daemon's memory, so a restart starts
them over.

Setting up or replacing an authenticator requires the account password, plus
the current authenticator or a recovery code when TOTP is already enabled. The
new secret then stays pending for ten minutes and accepts at most five incorrect
verification codes. A mistyped code can be retried against the same secret;
after the fifth incorrect code, or once the ten minutes pass, the pending secret
is discarded and setup must start again. The code that confirms the new secret
counts as used for its time step, as a code accepted at sign-in or for a TOTP
confirmation does, so neither accepts it again; the first sign-in after
enrolment takes the authenticator's next code. A sign-in records its TOTP time
step, or marks its recovery code used, in the transaction that creates its
session. A sign-in that creates no session, because the security audit or the
session cannot be written, the password-check queue is full, or the
account's credentials change at the same moment, leaves the code unused, and
of two sign-ins with the same code only one gets a session.

Activation and password-reset links are single-use, expire after 30 minutes,
and are stored only as the SHA-256 digest of their token. An account has one
usable link at a time: issuing a new link stops the older ones. A link also
stops working, whoever issued it, when the account's password changes in any
other way (its own change, the host's `admin reset-password`, or the
redemption of another link), when its role changes, and when the account is
disabled; the links an administrator issued stop when that administrator is
demoted or disabled. A role change stops a pending account's activation link
too, so a link issued for one role, such as a platform administrator's reset
link for a unit administrator, never sets the password of the account in
another role; the account then needs a new link. Each stopped link that could
still have been used is recorded, in the same transaction as the change and
with its actor, as `user.activation_revoked` in the account's unit, or
`platform_admin.activation_revoked` in platform scope for a platform
administrator, naming the account whose link stopped and why; that includes
the links an issuer's demotion or disable stops, so a platform
administrator's disable is recorded in each unit whose administrator's link
it stopped. A link that had already expired gets no record. Every writer of
an account's role, enabled state, or password ends the same sessions and
links through one transactional rule. An account that was disabled after it
activated gets no new link: the write is refused with `409 user_disabled` in
the transaction that would store the link, so a link requested while the
account is being disabled is never stored, and enabling the account again
revives none. A browser that holds a session never redeems a link with it: the
console asks the visitor to sign out first and keeps the link until then.

## Business units and the platform administrator

Every installation has at least one business unit, the default unit, which
holds everything that existed before business units. A single unit behaves
as before, apart from the unit audit, the `/public/default` alias of the
public page, the `--tenant` option of the host commands, and the platform
setup token that the host can issue.

### Trust boundary

Business units separate teams that trust the deployment's operators. The
application enforces the separation in the console, the API, the live-update
stream, and the public pages. Units share one process, one SQLite database,
and the notification and authentication keys (`notification.key` and
`auth.key`, or the configured key files). Anyone with access to the Docker
host, the container, the host commands, the database file, or a backup can
read and change every unit's data: host commands reach any unit with
`--tenant`, and a backup or restore covers every unit together. Run separate
deployments for parties that must not trust each other or the operators.

Every API request passes its route's permission check before the handler
runs. One route table lists each route's method, path, and permission with
its handler, and a request that matches no route is refused before any
handler runs: `401` without a session, and `403` otherwise. The handler
reads and writes through a store bound to the session's unit; the platform
console's handlers use the platform's store and never a unit's. An ID of
another unit's job, scan, host, account, scanner profile, notification
destination, or perimeter range gets a response byte-identical to an unknown
ID's. That is a 404, except where both get another answer: cancelling a scan
answers any scan that is not running in the unit with 409 `scan_not_active`,
and validating or previewing a scanner profile checks only the submitted
definition.

### The platform administrator

A platform administrator is a separate account without a unit. It manages
the units and their administrators and holds no permission on any unit's
jobs, scans, baselines, incidents, notifications, perimeter, or public
status: every route of a unit's console refuses it except its own account's
password, TOTP, session, and sign-out routes. Only a platform administrator
reaches the platform console's API, under `/api/v1/platform/`, and it never
returns a unit's data: a unit appears with its name, slug, state, and counts
of its accounts, administrators, jobs, stored scans, and scan slots in use;
its accounts as summaries without credentials; and its
capacity as numbers. The stored scan count is a number of rows, never a
scan's content. The platform status adds deployment totals, and the
scheduled scan demand of all active units together against the deployment's
scan slots: the daemon estimates the schedules, timeouts, scopes, scanner
rates, and recent scan durations of each unit's enabled jobs, and which of
them have a stalled resumable cycle. Each run lasts the mean of a job's
recent run durations with its current key, including the recorded attempts
of a cycle in progress that has not stalled, at most its timeout, and a
timed-out run lasts the job's current timeout; when a job's newest runs all
timed out, every run does. A job whose cycle stalled adds nothing until the
cycle is retried or its resume window ends. It simulates their cron ticks and
skips a tick while an estimated run is still active, and a tick at exactly the
timeout of a run that the timeout ends. Each job's simulation and the whole
estimate have work limits, and jobs over them are counted, not estimated. The
estimate reads each unit through that unit's tenant-scoped store and keeps its
jobs only for the request; across requests the daemon remembers only schedule
expansions and simulations, each keyed by a schedule and a run length, never a
unit, job, or target. It caps each unit's contribution at its effective
scan-slot capacity for a day. It returns only the sums and counts of jobs,
never a unit or job ID
or name, a target, or any unit's own figure. With a single active unit, the
platform total can be lower than the Jobs page estimate when that estimate
exceeds the unit's effective capacity. The platform's own notification
destinations are write-only like a unit's, and the platform cannot read,
select, or change a unit's destinations. Usernames stay unique across every
unit and the platform.

Only the host creates the first platform administrator: `edgewatch admin
platform-setup-token` prints a one-time token, valid for 15 minutes, once the
first administrator exists and while no enabled platform administrator does,
at most once a minute, and replaces an unused token only with `--force`. The
token cannot complete the first setup, and the first setup token cannot
create a platform administrator. The console's setup page redeems it through
`POST /api/v1/setup/platform`, which checks the browser origin and applies
the first setup's per-client failure budget; a wrong, used, or expired token
gets one generic answer, and each failure is recorded in platform scope.
While the token is valid, `/api/v1/setup/status` reports
`platform_setup_available`, which the sign-in page uses to offer the setup.
Once the first administrator exists, the setup page never shows the first-run
form.
An enabled platform
administrator can then invite another after confirming its password; the
invited account stays pending and disabled until it redeems its one-time
link, which expires after 30 minutes. Until then, a platform administrator
can revoke the invitation, which stops the link; a pending account is neither
enabled nor disabled. A platform administrator can also renew a pending
account's invitation, including one that expired or was revoked: the new
one-time link is returned once, and every earlier link stops working. It can
remove a pending account, with its links, so the username can be invited
again; an account that redeemed its link is never removed, only disabled.
A platform administrator can disable or enable another, never its own
account, and disabling one ends its sessions and revokes the links it issued
or received.

A platform administrator invites only unit administrators, and resets only
unit administrators' passwords; a unit's administrators invite and reset the
accounts of their own unit, including its operators and viewers, and cannot
reach another unit's accounts or a platform administrator. The rule follows
the target account's role and unit, not the request. No platform
administrator can reset another through the product; the host commands
`admin reset-password` and `admin disable-totp` remain the break-glass path
for every account. Each unit keeps at least one enabled administrator, and
the platform at least one enabled platform administrator, whose role never
changes. The platform console's changes to units, their capacity and
accounts, the platform administrators, and the platform's notifications each
check in their own transaction that the acting account is still an enabled
platform administrator. Creating and renaming a unit and changing its
capacity need only a platform administrator's session.
Disabling, enabling, and deleting a unit, inviting a unit or platform
administrator, renewing or revoking a platform administrator's invitation,
removing a pending platform administrator, issuing a password reset, ending
an account's sessions, enabling or disabling a platform administrator, and
every change to the platform's notification destinations and routing also
require its password, and deleting also the unit's typed name.

The platform administrator is trusted with the units' accounts, not their
data, and the product makes its reach visible rather than impossible.
Inviting a unit administrator and issuing a password reset return the
one-time link to the platform administrator, who could redeem it and sign in
to the unit. Both are recorded in the unit's audit as platform actions, and
an invited account appears among the unit's users. A password reset keeps
the account's TOTP secret and recovery codes, so it lets nobody sign in to an
administrator who has enrolled TOTP without that authenticator; the reset
response reports `totp_enrolled`. It does not protect an administrator who
has not enrolled yet, because the new password is enough to enrol a new
authenticator. Keep unit administrators on TOTP, and have them turn on
security alerts for one of their unit's destinations, so they learn of a
platform administrator's invitation, password-reset link, or end of sessions
for their unit's accounts when it happens, or review the platform actions in
their audit. The platform administrator also sees each
unit's account list, with usernames, display names, roles, TOTP state, and
last sign-in, and every unit's account records in the platform audit,
including the source addresses of sign-in attempts.

Once more than one unit exists, every unit administrator and platform
administrator must use TOTP. Until one without TOTP enrols, its sessions
report `totp_enrollment_required` and may only use its own account's
settings (password, TOTP enrolment, display name, and sessions) and sign
out; everything else is refused. Units that are disabled or being deleted
count. If the units cannot be counted, the restriction applies. With a
single unit nothing changes.

### Public pages, audit, and deletion

Each unit's public status page is served at `/public/<slug>` and
`/api/public/v1/dashboard/<slug>`, from that unit's published hosts only;
`/public` keeps serving the default unit's page. An unknown slug, a unit's
page that is not enabled, a paused unit, and a unit being deleted get the
same 404 `public_disabled` answer as a disabled page, so the address does not
reveal whether a unit has that slug. Each page
has its own per-client rate limit of 120 requests a minute and its own
cache: a busy page does not throttle another, and saving one page does not
drop another page's cache. Every well-formed slug is limited as a page,
whether or not a unit has it, so a client also has a budget of 600 requests
a minute for all pages together: rotating slugs gains it no unlimited
lookups, and once the budget is spent every page answers it with
`429 rate_limited` until the minute passes. The limiter keeps at most 4096
client and page buckets and drops the least recently used one first.

A platform administrator's action on a unit's account, and a change of the
unit's capacity, is recorded in that unit's security audit with the
`platform` actor kind, so the unit's administrators see it. The unit's
lifecycle changes, the platform administrator's other actions, sign-in
attempts on its account, and sign-in attempts with a username that no
account has are recorded in platform scope, outside every unit's audit. The
record that a sign-in, password confirmation, or TOTP confirmation became
rate limited follows the same rule: it belongs to the unit of the account it
names, or to platform scope for a platform administrator or an unknown
username. A failed redemption of an activation or password-reset link, and
the record that its redemptions became rate limited, belong to the unit of
the link's account, or to platform scope for a platform administrator's
invitation, where the link's successful redemption is recorded too; that
holds for an expired or used link and a link of a disabled unit. A token that
matches no link names no account, so its records stay in the default unit,
whose console serves activation. Such rate-limit records are coalesced per
client, operation and scope for five minutes, so a client throttled on
accounts of several units gets a record in each of them. A unit's
administrators read their unit's audit, which hides the source address of a
platform administrator's actions; the platform audit shows the records in
platform scope and every unit's account and platform records, never a unit's
data records. Both views are read-only.

Disabling a unit ends its sessions and revokes its open invitations in the
same transaction; from then on its accounts cannot sign in or redeem a link,
and a sign-in gets the answer of a wrong password, whatever one-time code or
recovery code comes with it. The sign-in is refused before it uses up that
code, so a recovery code presented while the unit is disabled still works
once the unit is enabled again. A unit administrator's
account changes, including new invitations and password-reset links, check
again when they are written that the administrator is still an enabled
administrator of an active unit. A request that is still in progress when
the administrator is demoted or disabled, or the unit is disabled, is
refused with `403 forbidden` and writes nothing, so no link outlives the
change. Deleting a unit erases its rows in bounded batches with SQLite's
`secure_delete` on, then compacts the search indexes and truncates the
write-ahead log, both of which may still hold copies of the erased rows.
Between the two it clears the database's free pages, which may hold rows of
the unit that other writers, such as retention, deleted without
`secure_delete` while it existed, or search terms of it that a retention
merge freed during the deletion: a database with incremental auto-vacuum,
the mode of every database created by v0.18.31 or later, returns them to the
file system, and in a database without auto-vacuum, which `edgewatch verify`
reports as `auto_vacuum` `none`, the purge allocates every free page to a
scratch table and frees them again with `secure_delete` on, so SQLite
overwrites each of them with zeros. The pages in use are not rewritten, so
stale bytes in their unused space are not covered. The unit stays in the
deleting state until the compaction and the overwrite have finished and a
checkpoint has truncated the log: each purge pass continues them within a
bounded time, and a reader that holds an older snapshot of the database,
such as a running backup, keeps the log from being truncated until it ends,
which the daemon logs as a warning. Deleting a destination removes its
delivery health; the purge also erases the delivery health that earlier
releases kept for deleted destinations, which names no owner and counts in
no unit's totals. Backups taken before the deletion still hold the unit's
data, and the records of platform administrators' actions on it stay in the
platform audit. Releases before schema 55 marked a unit deleted before the
compaction and the truncation had finished, so after such a deletion the
search index segments, which backups copy, and the log may still hold
copies of the erased rows. When the database holds a deleted unit, the
upgrade to schema 55 records a one-time cleanup that the daemon runs in the
background with the same bounded, resumable passes: it compacts every search
index and then truncates the log, again waiting for a reader that holds an
older snapshot, and while a unit is being deleted it leaves the work to that
unit's deletion. `edgewatch health` reports the cleanup as `maintenance`
until it has finished, and `edgewatch verify` lists its
`legacy_tenant_purge_maintenance` checkpoint. Backups taken before it has
finished may still hold the erased rows of those units. Releases before
schema 56 did not overwrite free pages, so in a database without
auto-vacuum the free pages, which raw copies of `./data` include, may still
hold rows of the units they deleted. When such a database holds a deleted
unit, the upgrade to schema 56 records the same cleanup as pending again
from its overwrite of free pages, which then truncates the log without
compacting the indexes again, and sends a deletion that had reached its
log truncation back to the overwrite.

### Signals between units

Some signals cross units by design:

- Usernames are unique across the deployment, so inviting a name that another
  unit or the platform uses fails with `username is not available`, which
  tells the inviting administrator that the name exists elsewhere.
- The RDAP cache is shared. It holds only public registry data, never which
  unit observed an address, but a lookup can come back as `cached`, with its
  original fetch time, because another unit opened the same public address
  first.
- The scan slots and the scanning host are shared: a unit's scans can wait
  while other units' scans hold the slots, and every unit's probes leave from
  the same host. A slot cap limits a unit but reserves nothing for it.
- Full scan-result responses share two deployment-wide response slots in
  addition to each unit's own limit. A GET may receive `503 scan_slots_busy`
  with `Retry-After: 1` while both are occupied; the refused request does not
  read the stored scan document.
- Live-update event IDs, the replay window, and the deployment-wide stream
  limit are shared; see
  [Live-update streams and session revocation](#live-update-streams-and-session-revocation).
- The default unit's status reports the size of the whole database, which
  grows with every unit's data.
- Anonymous callers of `/api/v1/setup/status` can tell from
  `platform_setup_available` whether a platform setup token is waiting to be
  used.
- Behind a proxy that is not listed in `web.trusted_proxies`, or a listed one
  that sends no client address, the shared sign-in limits apply to the accounts
  of every unit. Password and TOTP confirmations through a peer that gets the
  shared cooldown are limited per account, so they do not cross units.
- A redemption with a token that matches no link, such as a mistyped link of
  any unit or of a platform administrator's invitation, is recorded in the
  default unit's audit with its source address, because the token names no
  account.

The remaining status and data signals are scoped. Once more than one unit
exists, a unit's status leaves out the deployment-wide live-update counters,
and it leaves them out too when the units cannot be counted. A unit's status
counts, notification totals, and telemetry cover its own rows only, its scan
slots and probe budgets are its own limits, the Hosts view keeps each unit's
newest observation of an address apart, and a public slug does not reveal
whether a unit has it. The inactive YAML jobs in config.yaml belong to the
default unit, so only its status names them.
The unit status keeps release-check failures visible but replaces the raw
diagnostic with the fixed `update_check_failed` category; only platform status
retains the raw diagnostic, which can include proxy, resolver, peer, or TLS
details.

## Live-update streams and session revocation

The authenticated live-update stream (`/api/v1/stream`) is authorized to the
specific browser session that opened it. Two browser sessions for the same
account are independent: revoking one session does not grant, revoke, or close
the other. Disabling an account, changing its role, changing its password
(including by redeeming an administrator-issued password-reset link), or
changing its TOTP settings revokes the affected sessions, and a stream stops
delivering once its next authorization check observes that revocation. A
unit's administrator can also end another account's sessions from Users,
after confirming its password; the unit's audit records it as
`user.sessions_revoked`, and the account's password, TOTP, and links stay as
they were.

The stream rechecks its session before the initial response, before delivering
events, and on its 25-second heartbeat. To avoid a database lookup for every
event, successful checks are cached for at most two seconds. Consequently, a
quiet stream can remain connected until its next heartbeat, while activity
causes a revoked stream to close within the two-second authorization-cache
bound. Stream connections, reconnects, heartbeats, and subscriber-limit
responses use read-only authentication and do not extend the session's idle
timeout. Security mutations handled by the running web process cancel matching
streams immediately and invalidate their cached authorization; a TOTP change
that deliberately preserves the current browser session leaves only that
session's stream connected. Revocations performed by another process (such as
host recovery tooling) use the bounded revalidation fallback. Server shutdown
closes all live streams. These bounds are a security property, not a
replacement for revoking a compromised account or session.

Each live update has one audience, and replay after a reconnect is filtered
the same way. A business unit's streams receive only that unit's updates: its
jobs, scans, incidents, baselines, scan cycles, scanner profiles,
notification destinations and perimeter, and the unit's own copy of an update
alert. The notice that the application update status changed carries no
unit's data and reaches every stream. Platform administrators hold no stream
permission and receive no live updates; the platform's copy of an update
alert is addressed to platform streams only, and a platform stream would
never receive a unit's update. Disabling or deleting a unit through the
running daemon ends the unit's open streams at once; the change also ends the
unit's sessions, so a disable from another process takes effect through the
revalidation fallback.
The deployment keeps at most 256 streams open (`web.max_live_streams`), and
one account at most four. Once more than one unit is active, each unit (and
the platform) may hold an equal share of the deployment's streams: the limit
divided by the number of active units, at least four, one account's streams,
and at most 64 (`web.max_live_streams_per_unit`). While the active units
number at most a quarter of the deployment-wide limit, 64 units with the
default, the shares fit within it, so the units' streams cannot lock any unit
out of its share; with more active units, raise `web.max_live_streams`. A
share that shrinks when a unit is added applies to new streams; streams that
are already open are kept. A stream over any limit receives the in-band
`stream_limit` backoff. With a single active unit only the deployment-wide
limit applies. Event IDs
and the in-memory replay window are shared by every unit: a unit can tell
from gaps in its event IDs that other units received updates, but not what
they were, and a burst in another unit can shorten its replay window, after
which a reconnecting browser receives a full-refresh marker instead. The
deployment-wide replay counters (`live_updates` in `/api/v1/status`) are
left out of a unit's status once more than one unit exists, and when the
units cannot be counted.

Other authenticated API reads, including the status and page-polling requests,
also validate sessions without refreshing their idle timestamp. Actual browser
pointer, keyboard, click, or scroll input and authorized state-changing
requests refresh the idle timestamp through a CSRF-protected activity path.
Refreshes are coalesced to at most one database write per session every five
minutes. The activity write has a short timeout so SQLite writer contention
cannot delay normal read-only requests. A session with no real activity expires
after 24 hours; polling in an unattended tab does not keep it alive. The
absolute session lifetime remains 30 days. The daemon removes sessions past
either limit when it starts and once a day. An account keeps at most 20
sessions: a sign-in beyond that ends the account's least recently used
session, whose live-update stream stops at its next authorization check.

Web-managed Shoutrrr destinations are write-only through the API. Their URLs
are encrypted at rest with AES-256-GCM; the key is stored in
`./data/notification.key` unless `notifications.encryption_key_file` is
configured. The default key always sits next to the database file, also when
`database` is a `file:` URI. Protect that key as a credential, keep it mode
`0600`, and include it in backups of the corresponding SQLite database. An explicitly configured
key is checked at startup and must be present, valid, and owner-readable.
Do not report notification URLs or key material in issues, logs, screenshots,
or audit records.

Notification secrets now live encrypted in the database. The
`notifications.urls` and `notifications.urls_file` keys in config.yaml are
deprecated: on its first start, the daemon imports each configured URL once as
an encrypted web-managed destination, in one transaction that also moves the
job routing, update-alert routing, queued alerts, and delivery health to it.
The import uses the same key, and creates the default key exactly as the
first web-managed destination does. After the import, EdgeWatch no longer
reads those URLs for delivery; remove them, and any mounted URL file, from the
deployment, because the file keeps a second plaintext copy of the credentials.
Back up `notification.key` with the database: without it, the imported
destinations are locked and cannot be recovered from config.yaml. An import
that cannot complete, for example because the key is missing, unreadable, or
cannot decrypt the existing destinations, imports nothing and leaves delivery
on the configured URLs. Logs, the `edgewatch health` warning, and the
`notifications.config_imported` audit record contain only counts, destination
IDs, and a bounded reason, never a URL or its digest. While a URL file is
still configured, it is checked at startup, must be a regular file with mode
`0400` or `0600`, and is capped at 1 MiB. A later release will refuse to start
while either key is set.

Notification delivery health is exposed only as named-destination counts and
timestamps. A unit sees the health of its own destinations only, and the
platform console that of the platform's own destinations only. Failed
deliveries store a bounded error code and an error fingerprint derived only
from that code and the class of failure that the notification process reports
through its exit status, such as a DNS, connection, TLS, or timeout failure,
refused credentials, or a rate limit. The classes are a fixed list. The
process derives them from the kind of an error, an HTTP status, or a mail
server's reply code, and hands over nothing else of an answer. The API returns
the class, which it reads from the stored fingerprint, and a failed
destination test returns a fixed text for it. An alert that a mail server did
not accept for every recipient is stored as sent, with the code
`partly_delivered` and without an address.
The fingerprint is the same for every destination that fails the same way, so
it cannot confirm a guessed URL. Earlier releases derived it from the error
text, which held a digest of the URL; such stored fingerprints are no longer
returned, and drop events recorded before the upgrade keep theirs in the
activity history until retention removes them. Raw provider responses, URLs,
their digests, and credentials are not included in API responses, logs, or
system events. Saved routing that still names a deployment destination by a
digest is shown with the destination's ID, or with a fixed placeholder when it
has none. A unit administrator can list a destination's terminally
failed alerts, by event, job, time, attempts, and error code only, and
redeliver those queued for its current credentials; each redelivery is
audited with a count. Once a destination's URL replacement is saved, an
alert raised afterwards is sent only to the new URL, even while a delivery
worker is still reading the destinations from before the replacement. An
administrator who repairs a URL can choose to keep the alerts queued for the
old credentials and send them with the new ones; the choice and its counts
are audited, and without it they are discarded.

A unit's destinations cannot reach the addresses that the scanner refuses.
The daemon refuses a unit destination whose host is, or resolves to, an
address in `scanner.target_exclusions` or an unspecified, loopback, link-local,
or interface-local multicast address, with a redacted error that names neither the URL nor the
address. It checks the host when the destination is saved and again in the
isolated notification child before each delivery and test. HTTP redirects and
the final direct dial are checked, and the SMTP DNS filter rejects every
prohibited A or AAAA answer before Go can connect. Literal addresses and
hosts-file results are checked in the child's preflight; the DNS packet filter
does not inspect hosts-file lookups. For destinations and for scan targets, an
IPv6 address in the NAT64 ranges `64:ff9b::/96` and `64:ff9b:1::/48` is refused
when the IPv4 address that it embeds is refused. EdgeWatch does not know a
NAT64 prefix from a network's own addresses, so the operator lists that prefix
in `scanner.target_exclusions`. The system resolver and hosts file are
host-operator-controlled, and their configuration is assumed stable for the
short send. A URL that names no host is refused too, because there is no
address to check. The daemon itself never contacts a provider: it checks only
the form of a URL and the address of its host, and the child installs these
guards before it initializes the provider.

While the policy is active, saving a destination or replacing its
URL also requires the host to resolve. A DNS error, empty answer, or lookup
timeout is a fixed, redacted `400 validation_failed` response and saves
nothing. During delivery, DNS errors, empty answers, malformed responses, and
unverifiable targets still fail closed and remain retryable; only a confirmed
prohibited address is classified `destination_excluded`. An explicitly empty
`scanner.target_exclusions` is the one override, as it is for scans. Platform
destinations, URLs that config.yaml lists, and a destination imported from
config.yaml until a unit administrator replaces its URL are not checked,
because platform administrators and the host operator configure them.

Policy-bearing unit HTTP sends use direct connections. An environment proxy
selected by the provider's transport, or a custom proxy function, is refused
because it would resolve or connect outside the address check; `NO_PROXY` can
select direct egress for environment proxies. Provider transports that were
already configured direct remain direct. Platform and deployment-owned
destinations retain Shoutrrr's existing proxy behavior.

Optional TOTP seeds are encrypted independently with AES-256-GCM. The default
authentication key is `./data/auth.key`; set `web.auth_key_file` for a separate
mode-`0600` mount. Back up that key with the database. If it is unavailable,
TOTP verification fails closed while password reset or the host recovery
command can still disable TOTP and invalidate sessions.

If the key is lost or replaced, web-managed destinations become unavailable;
they cannot be recovered from the database alone. Restore the original key and
database together, or delete and recreate the affected destinations after
confirming that the old credentials are revoked. The restore command and its
dry run open the staged copy of the backup with the configured
`notification.key` and `auth.key` before it can replace the database, and
refuse it while either key cannot open a web-managed destination, paused or
not, of any unit or of the platform, or a stored TOTP seed, unless the
operator passes `--allow-key-mismatch`; `verify --from` reports the same
check for a backup file. They report only the counts of destinations and seeds
and of those the keys cannot open, never a URL, a seed, or an account, and
they never create a key. A restore therefore needs the configured key files
to be readable. After restoring a key, run
`notify test`: it fails while any enabled web-managed destination of any unit
or of the platform is still locked, whichever unit `--tenant` selects, and
reports that count as `deployment_locked`, never a URL. The console
notification test covers only the unit's own destinations, so a unit's
administrators learn nothing about another unit's or the platform's. A
database upgraded to schema 80 must not be opened by an older EdgeWatch
binary; downgrade by restoring the complete pre-upgrade `./data` backup
before starting the old version. The
daemon and the host commands that write to the database, including `backup`,
refuse a schema newer than the binary supports before they write anything.
From v0.36.0 they also refuse a schema older than 54, the schema of v0.20.0,
before anything writes, so its schema version and startup state stay
unchanged, with the advice to upgrade through v0.35.0 first; `health`,
`verify`, and a restore of such a backup report the same refusal. A new
database starts from a frozen copy of schema 54 that a test keeps identical
to what the retired migrations created.
When `backup.directory` is configured, a schema upgrade first writes and
verifies a pre-migration backup there. Separately from scheduled backups, it
retains the copy just written, the latest three other automatic copies, and,
for each `(upgrade limit, source schema)` pair in the unfinished-upgrade
chain, the newest copy whose target is above that limit. This is evaluated at
each limit, so the same source schema can have more than one protected copy;
retrying a failed upgrade therefore keeps the newest copy the previous release
can open. If it cannot create or verify that copy, migration stops before
schema writes; without the directory, startup warns and continues. Retain the
backup with the database's encryption keys.
Schema 63 also marks legacy unsent deliveries with at least eight attempts
and a retry scheduled before v0.22.1 as terminal; deliveries still retrying
under the newer fifteen-attempt policy remain eligible. Schema 64 adds an
index for pruning old restore-quarantine records without rewriting delivery
history. Schema 65 records how each new scan was compared with its job's
baseline; existing scans and their results are not changed. Schema 66
replaces scan history indexes with ones that hold each scan's tenant, job,
and outcome, and records when the backfill of the host index of pre-index
scans has completed; scans, their results, and the guard that keeps a
latest-host row in its scan's tenant are unchanged.
Schema 67 adds each unit's security alert routing and the platform's
security and deployment alert routing, all empty, the deployment's sandbox
and alert state, and the security alert windows; a unit's windows are erased
with the unit.
Schema 68 adds tenant-scoped incident reviews and bounded edit history.
The startup backfill adds occurrence and ordering metadata to the replaceable
active-incident projection in restartable batches; it does not change scan
results or baselines. Review notes are retained with active incidents and
closed reviews are pruned under the configured history retention.
Schema 69 adds tenant-scoped planned change windows and compact references for
their closing reviews. For unsent outbox rows, a valid JSON payload supplies
the event type and job ID; malformed payloads leave empty metadata without
blocking migration. Sent rows remain unchanged: they can have empty metadata
after a direct schema-68 upgrade or populated metadata from an earlier v0.39
upgrade. This does not change delivery state. The migration builds two
pending-delivery indexes over all outbox rows, so duration and temporary WAL
depend on total outbox size even though the payload update targets only unsent
rows. Window summaries preserve aggregate counts while bounding stored detail
lists; old truncated event payloads remain explicitly incomplete.
Unreviewed due summaries are retained past the normal history cutoff, while
other closed windows and their evidence expire in bounded batches. The daemon
continues scanning and recording incidents during quiet windows; only the
three change-notification event types are held or coalesced.
Schema 70 rebuilds the scan identity index to include the recorded comparison
outcome. The Investigation Inbox can read status and comparison metadata from
that index without reading scan snapshots; it loads newer successful,
compared snapshots only when coverage evidence is needed and only once per
distinct scan in a request. The Inbox commits its consistent page-metadata
read before loading those blobs. Finished scan rows are immutable; each
snapshot is fetched by its fixed tenant, job, and scan ID, then the read
connection is released before JSON decoding. Retention may delete a scan
between metadata selection and the blob read; that item is reported as
unclassifiable. The Inbox classifies each scan's incidents before loading the
next and releases its raw and decoded snapshot, so it does not retain all
distinct page snapshots together or hold a shared read connection during
decode. It changes no scan results or baselines.
Schema 71 adds an all-row index on outbox tenant and row ID. Tenant deletion
uses it to select bounded batches of every delivery, including sent history
whose event metadata may be blank or populated by an earlier upgrade. It does
not read or rewrite payloads or change delivery state.
Schema 72 replaces the tenant event-order index and adds tenant-qualified
indexes for legacy job-name and stable job-ID history lookups. Counts use
covering indexes; ordered pages apply purge filtering and pagination before
fetching only the selected event payloads. The migration builds indexes over
existing history without rewriting or deleting events.
Schema 73 adds partial priority indexes for retained change windows. The job
details query reads at most 100 candidates per priority group before merging
the groups; due reviews and open windows remain retained until resolved, so
their indexes avoid sorting all retained history for each page. The migration
does not change window state, summaries, or evidence.
Schema 74 adds a scalar job-runtime projection for scheduled probe-budget
skips and an index for rows awaiting the copy. The daemon backfills in
restartable batches of 250 from validated legacy runtime JSON; malformed or
oversized values become empty markers. It does not rewrite scan history,
runtime snapshots, or baselines. Schema 75 adds separate projections for scan
unit results and compact coverage status. Coverage omits port inventories and
service evidence; the immutable full snapshot remains unchanged. Startup
backfills small batches in restartable transactions, leaving malformed legacy
snapshots untouched and marking their projections empty. An older release must
not open the upgraded database; rollback requires the complete pre-upgrade
backup.
Schema 76 adds `perimeter_seeds`, the address ranges that each unit declares
as owned or authorized space, with a trigger that keeps each row in its unit.
The migration creates an empty table and changes no existing row; an older
release must not open the upgraded database either.
Schema 78 records the latest scan-cycle attempt start for recovery and capacity
history; it does not alter existing scan or baseline rows. An older release
must not open the upgraded database.
Schema 79 adds an index of completed scan cycles by job and execution hash for
the scan-slot demand estimate. A unit's own estimate reads only that unit's
enabled jobs and bounded recent duration history. Platform status estimates
all active units together, reading each unit's enabled jobs, bounded recent
duration history, and effective capacity through that unit's tenant-scoped
store; it returns aggregate counts and sums only, with no per-unit values.
Building the index changes no rows. An older release must not open the
upgraded database.
Schema 80 copies each scan cycle's execution hash onto that cycle's scan rows
and adds partial indexes for timeout history, so the estimate reads only a
job's newest runs with its current settings; the copy adds no new data and
changes no baseline. An older release must not open the upgraded database.
Only the daemon migrates, and only one process at a time: from v0.36.0 the
daemon holds an advisory lock on the database directory, which restores take
too, from before it opens the database until migration and startup finish and
the daemon lease is committed. The daemon runs only on Linux because this
directory lock is implemented only there; non-Linux daemon startup fails
closed before migration. A second daemon on the same data volume exits without
writing while the existing daemon lease is live, and each migration step
checks the schema version inside its own transaction. The daemon also needs a
Linux database filesystem that supports advisory directory locks; if it
cannot lock the directory, startup fails before changing state. The daemon
requires a persistent file-backed SQLite database too: in-memory SQLite
paths have no directory to lock and are refused before startup work.
Startup work uses the daemon's signal context. Completed migration steps and
backfill batches remain committed, while unfinished transactions roll back
and the next start resumes the remaining work. Startup phases that read
before they write take the write lock first, so a concurrent host command
delays them instead of failing the start. Daemon and scheduled-job lease
acquisition likewise reserve the write lock before reading ownership or job
revision. The host commands' writes that read the current state first, such
as a setup token, an account recovery, a baseline approval or reset, a
perimeter declaration, and the scan cycle progress of `scan`, also take the
write lock first, so a running daemon delays them up to the five-second busy
timeout instead of failing them with `database is locked`. A heartbeat that
receives `SQLITE_BUSY` retries at the next tick without counting as missed; lease loss,
`SQLITE_LOCKED`, and other database errors keep their existing failure
behavior. A host process that holds SQLite's writer lock for more than two
minutes can still prevent a successful heartbeat long enough for the daemon
lease to become stale. After that writer releases the lock, a second daemon
can take over and reclaim the first daemon's job leases. The first daemon
may remain alive until its next
heartbeat detects lease loss; it then stops its scans. Taking over a stale
lease means a second daemon is not always refused merely because
the first process is still running. The host commands that act on
business units or accounts (`admin`, `scan`, `status`, `history`, `baseline`, and `notify
test`) refuse a schema that the daemon has not upgraded yet, such as a
restored backup of an older release, before they read or write anything, so
account recovery never reports an existing account as missing. The daemon
checks `web.auth_key_file`, `notifications.encryption_key_file`, the
notification URLs in config.yaml, and, with `web.metrics.enabled`, the token
in `web.metrics.token_file` before it opens the database, so a start that
these refuse never migrates it; `config validate` runs the same checks.
Schema 51 keeps every security audit record, attributes it to the default
tenant, and adds a category derived from its action. Update alert routing and
the public status publication move to the default tenant unchanged: alerts go
to the same destinations, and the public page still shows only the explicitly
published hosts. Schema 52 rebuilds the users, jobs, scanner profiles, and
notification destinations tables with the tenant that owns each row, and
removes the legacy administrator row. Sign-in, password and TOTP
confirmation, first setup, and the host recovery commands use only the users
table, so a leftover legacy row can no longer authenticate or recreate an
administrator. Schema 53 attributes each scan, event, and notification
delivery to the tenant of its job, and database triggers refuse a scan or
event in another tenant than its job, a new scan or event for a tenant that
is being deleted, a later change of that tenant, and a published host whose
job belongs to another tenant than the public page. An update alert has one
copy for the platform, which belongs to no tenant, and one for each active
tenant; each copy and its deliveries belong to their owner, reach only the
owner's destinations, and appear only in the owner's history. Schema 54
keeps the newest observation of an address per tenant, and a database
trigger refuses a latest-host row in another tenant than its scan or for a
tenant that is being deleted. Schema 55 changes no table: when a tenant has
been deleted, it records the one-time cleanup after deleted tenants
described under [Public pages, audit, and deletion](#public-pages-audit-and-deletion),
and sends a deletion that was already compacting the search indexes back to
the start of its compaction. Schema 56 changes no table either: in a
database without auto-vacuum that holds a deleted tenant, it records that
cleanup as pending again at its overwrite of free pages, and it sends a
deletion that had reached its log truncation back to that overwrite. Schema
57 records whether a unit has a high-cost grant. A unit without one, as
every new unit starts, keeps its probe budgets for a job approved for
high-cost work, whatever config.yaml sets; earlier releases stored the
budgets in force at the unit's creation as its ceiling, which let such an
approval raise the budgets once config.yaml lowered them. The upgrade removes that ceiling from every unit
other than the default one whose capacity no platform administrator has
saved, and a database check keeps a unit without a grant from holding a
ceiling. A ceiling that a platform administrator saved stays a grant, so
review the ceiling of those units after the upgrade. Back up the complete
`./data` directory before the upgrade.

Recovery codes are stored in the salted `v2` representation. Schema 38 removes
legacy unsalted SHA-256 recovery-code digests and records only their count in
the security audit; every database that this release upgrades has passed it.
Generate new recovery codes from the Security page after an upgrade from a
release before it. The old plaintext cannot be recovered or safely re-hashed.

Single-file restores create a new notification epoch. Pending deliveries are
quarantined by default so alerts from the backup cannot be replayed; operators
may explicitly choose `--pending-deliveries discard` or
`--pending-deliveries preserve` when running the host restore command. The
choice and a bounded count are recorded in a redacted audit event. Quarantined
payloads remain in the restored database but are never claimed by the delivery
worker; records older than the configured history retention are pruned in
bounded batches. Records owned by a unit whose deletion is pending are left to
that unit's purge. Restore policies count, quarantine, or discard only
claimable pending deliveries; terminal failures stay in the outbox. For older
backups that predate the retry-budget migration, deliveries already exhausted
under the former retry limit remain terminal and are excluded from quarantine
or discard. A restore also clears the daemon and scan leases copied from the
backup, because no process runs on the restored copy. It still refuses to
replace a database whose own daemon heartbeat is recent, unless the operator
passes the emergency `--allow-active-daemon` override.

The backup command, and each scheduled backup, check the file they wrote
before it is published, as a restore checks its source: SQLite's
`quick_check` (or `integrity_check` with `--full-check`), the foreign-key
check, and a supported EdgeWatch schema. A file that fails is never
published. The backup is written, made owner-only, and checked inside a
private `0700` directory next to the output, then linked into place without
replacing an existing file; nothing changes the mode of any other file in the
output directory afterwards, including files named like the backup's SQLite
companions. `verify --from` reads a backup file once into a
private `0700` directory below `TMPDIR`, checks that copy, which holds the
encrypted secrets of every unit, and removes it; it never opens the configured
database or its lease, and leaves the backup file unchanged.

A process that is killed outright, or a host crash, leaves the private
directory of a backup, export, or verification with its copy. The next backup,
verification, or daemon start removes it from the places it uses. It removes
only a directory with EdgeWatch's name and a random number, mode `0700`, and
the same owner, that holds nothing but the copy and its SQLite companions,
never a symbolic link, and never one that a running process holds: each
process keeps an advisory lock on its directory, which the kernel releases
when the process ends. Where no such lock can be taken, nothing is removed.

Scheduled backups are off unless `backup.directory` is set. The daemon then
writes a checked backup there on `backup.schedule` as
`edgewatch-scheduled-YYYYMMDDTHHMMSSZ.db` with mode `0600`, and keeps the
newest `backup.keep`. It removes only regular `0600` files with exactly that
name, never a symbolic link or any other file in the directory, and removes
nothing after a failed backup. Each backup holds every unit's data and is only
usable with its keys: keep the directory as private as `./data`, and copy the
backups off the host together with `notification.key` and `auth.key`. The
daemon records the outcome in `backup-status.json` next to the database: the
directory, schedule, file names, times, sizes, schema versions, and a bounded
error reason, without any secret. `edgewatch health` and the platform status
report it, and so does the status of a single unit's administrators; with more
than one unit, a unit's status leaves it out. Scheduled backups are logged,
not recorded in the security audit.

Before an existing database's schema upgrade, a configured backup directory
also receives a verified `edgewatch-preupgrade-s<from>-s<to>-*.db` copy of the
old schema, on every start that needs a migration. Each schema step commits on
its own, so restarts after a failed upgrade write copies of an intermediate
schema that the previous release refuses. After each copy, the daemon keeps,
separately from scheduled retention, the copy just written; the newest copy
for each qualifying `(upgrade limit, source schema)` pair in the
unfinished-upgrade chain, whichever release wrote it; and the latest three
other automatic copies by timestamp. It evaluates each limit separately, so
the same source schema can have more than one protected copy. It leaves manual
backups alone. The directory thus holds at most three automatic copies plus
the copy just written plus one per qualifying pair in the descending chain,
so retries at one schema never grow it. An older copy holds a pair only after
it is verified from a private copy under `TMPDIR`; one whose verification
cannot complete is kept and logged, and the start continues. If the configured
pre-migration copy
cannot be created or verified, schema migration stops before it writes;
without `backup.directory`, startup warns and continues.
These copies hold all units' data and encrypted secrets, so protect them and
retain their keys like other database backups. They have no age limit: only a
later pre-migration copy removes one, so on a deployment that upgrades rarely
a copy can hold a deleted unit's data long after the deletion; delete it by
hand once it is no longer needed for a rollback.

Restore and dry-run commands cancel staging on `SIGINT` or `SIGTERM` and
remove the temporary copy. The next restore or dry run removes abandoned
`.edgewatch-restore-*` staging directories left by a process killed outright
or by a host crash. On Linux, concurrent restore commands are serialized with
an advisory lock on the database directory, without leaving a lock file
behind; the daemon holds the same lock while it migrates, so a restore never
replaces a database that is being migrated. Other platforms skip automatic
orphan removal when cross-process locking is unavailable.

A backup can hold sessions, activation and password-reset links, and a setup
or platform setup token that were revoked, redeemed, or replaced after it was
taken. In the same transaction that clears the leases, a restore therefore
deletes the copied sessions and marks every unused link and setup token in
the copy as used, so none of them works again; the dry run does the same to
its private copy. Administrators issue new links after the restore, the host
prints a new platform setup token with `admin platform-setup-token`, and
while no administrator exists the daemon prints a new setup token at startup.

Host CLI commands that change state (`scan`, `baseline approve` and `reset`,
`notify test`, `backup`, `restore`, and administrator recovery) record a
security audit entry with the actor `host-cli`. The details are bounded to job
IDs, file base names, and outcomes, and for `admin reset-password` and
`admin disable-totp` the username and ID of the account changed with its unit,
or the platform; they never include scan targets, notification URLs, full
paths, passwords, or TOTP secrets. A CLI scan uses the same
`scan.run_requested` action as a run started from the console. Read-only
commands, including `restore --dry-run` and `verify --from`, write no audit
entries.

Releases are built by the release workflow only from commits on `main` whose
CI passed. It builds the image from scratch, without build caches, and with
the QEMU, BuildKit, and SBOM generator images pinned by digest; no job that
can publish runs npm packages, and no checkout keeps the job token. Before
publishing, it scans the bundled Naabu with govulncheck and the image's
Alpine packages with Grype, and runs the image natively on AMD64 and ARM64.
Known vulnerabilities in the bundled Naabu that no Naabu release fixes yet
are listed, and accepted, in `scripts/naabu-vulncheck-allowlist.txt`. A
finding in an Alpine package can be accepted in `.grype.yaml`, with its reason,
for example while Alpine has the fixed package for one architecture only. The
workflow publishes build provenance for the image and the archives; verify it
and pin the image by digest as described in
[Verify a release](docs/src/content/docs/deployment/updates.md#verify-a-release).
Images tagged `candidate-<run>-<attempt>` are unverified staging images.

By default, EdgeWatch checks the latest stable release on GitHub at startup and
every three hours. This outbound request reveals the Docker host's public IP
and the EdgeWatch user agent to GitHub; set `updates.enabled: false` for
isolated or privacy-sensitive deployments. Update checks and notifications
use the daemon's proxy variables. RDAP lookups ignore them and connect
directly to IANA and the regional registries, to the addresses they resolved
and checked, so a proxy cannot carry a lookup past the refusal of private and
special-use addresses; disable RDAP where only a proxy reaches the internet.
A lookup follows at most three redirects, over HTTPS only, to the servers in
IANA's list and to a fixed list of national registries to which a regional
registry refers some addresses. That list holds only `rdap.registro.br`. The
address checks apply to each of them, and a redirect to any other server is
refused before a connection.

Retention pruning deliberately keeps the security audit log indefinitely.
Only completed scans, historical events, sent or terminally failed outbox
deliveries, and superseded job revisions are eligible for automatic removal;
active baselines, current revisions, and pending deliveries are protected. A
scan that is approved as the baseline while a pass runs is protected from then
on, with the host rows that the pass has not deleted yet.
Each retention transaction deletes at most 500 rows of one kind, and fewer
when they take long to delete. The host rows and search entries of expired
scans, and the units and discovery checkpoints of expired scan cycles, are
deleted in their own transactions before the scans and cycles, so other
writers are not held behind a broad scan's history. The pass, the erasure of
deleted jobs and units, and the return of free space to the file system take
turns, one transaction at a time, and all of them pause together after a short
while, so that other processes can write.
The pass also empties the saved progress of resumable scan cycles that expired
or were discarded, which never resume.
