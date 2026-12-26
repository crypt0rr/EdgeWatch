---
title: Scanning and profiles
description: Understand Nmap and Naabu confirmation, scanner profiles, probe budgets, and resumable scans.
---

EdgeWatch observes authorized targets using fixed scanner executables and
validated argument arrays. Choose the engine and profile that match your
network and runtime capabilities.

The guided monitor setup starts with full-range TCP discovery: Naabu checks
ports 1–65535 and Nmap confirms discoveries. Choosing specific TCP ports
switches that job to Nmap-only partial coverage. UDP is optional and uses Nmap
for the selected ports. Switching between full-range and selected TCP coverage
preserves the prior settings for each mode; the full editor also keeps a pinned
profile revision and its tuning when you return to that mode. Review the actual
engine, port scope, profile revision, and estimate before creating the job.

## Nmap or Naabu to Nmap

Each TCP job chooses a scanner engine:

| Engine | Behavior |
| --- | --- |
| **Naabu discovery to Nmap** | Naabu discovers TCP ports 1-65535, then Nmap confirms discovered ports and can identify services. Only Nmap-confirmed positive states affect baselines and incidents. |
| **Nmap only** | Nmap scans the configured TCP port expression directly. |

Naabu connect discovery is the built-in default for new TCP jobs. Naabu SYN
discovery requires both `NET_RAW` and `NET_ADMIN`, which the `compose.syn.yaml`
override adds. Nmap-only SYN scans need only `NET_RAW`, which the default
Compose file grants. UDP is always Nmap-only. Naabu evidence and disagreements are retained as diagnostic
data, but they do not independently create incidents. Each Naabu invocation
scans addresses of one family, IPv4 or IPv6, so the profile's rate bounds all
of its probes; Naabu paces SYN probes of the two families separately.

On a network that the EdgeWatch host is connected to, prefer connect discovery.
There, Naabu SYN discovery falls far below its rate when three or more
addresses are unused: the probes to an address that does not answer the request
for its link address wait in a queue of the kernel, and Naabu waits with them.
In a measurement with a rate of 1,000 probes per second, 20,000 probes took
22 seconds without unused addresses and 83 seconds with seven of them, and a
higher rate did not help. A large job can then reach its timeout. If you need SYN
discovery on such a network, a smaller queue avoids the wait: with
`net.ipv4.neigh.<interface>.unres_qlen_bytes=8192` as a `sysctl` setting of the
network interface, the same scan took 22 seconds. EdgeWatch uses the host's
network in the bundled Compose file, so it is a setting of the Docker host.

Naabu reports open ports only, so Nmap also confirms every TCP port the job
still tracks: baseline ports and the ports of open incidents, pending changes,
and suppressed changes. It checks them on every address the target resolves
to in that scan, also after a DNS name has moved to a new address. A single
Naabu miss cannot close them. EdgeWatch never runs Naabu's own host
discovery, so Naabu probes every address it is given, in both modes. An
address with no Naabu result counts as complete coverage only when the job
assumes its targets are alive (`assume_alive`, the default). Naabu cannot
tell a down address from one without open ports, so with
`assume_alive: false` that address stays incomplete. With **Nmap only** and
host discovery enabled (`assume_alive: false`), EdgeWatch adds Nmap verbosity
level 1 (`-v`) so explicit down hosts appear in Nmap's XML output. Those results
are tracked as host-state changes, not as sets of closed ports, and the
incidents of a down host's ports do not recover while it is down. During Naabu
enrichment, each address has already been discovered, so Nmap uses `-Pn` to
confirm discovered ports without a second host-discovery pass or a verbose
down-host signal. Omitted Nmap hosts and timed-out probes remain incomplete.
Naabu connect discovery requires `assume_alive`: EdgeWatch rejects a job
that combines it with `assume_alive: false` when the job is saved. Naabu SYN
discovery accepts `assume_alive: false`, but still runs without host
discovery and only leaves silent addresses incomplete. For host-state
tracking, use **Nmap only**.

`assume_alive` does not stop one kind of request. For an address on a network
that the EdgeWatch host is connected to, a UDP or SYN scan first asks for the
link address (ARP or IPv6 neighbor discovery), also with `-Pn`. In a UDP or
Nmap-only SYN scan, an address that does not answer counts as scanned without
open ports, as it does in a connect scan. Its host details show **no answer at
this address on the local network**, and switching a host off reports the ports
that it had open. When Nmap confirms Naabu discoveries with a SYN scan, such an
address stays incomplete instead, because Naabu has just seen an open port on it.

Repeated Naabu results are
counted once. One Naabu invocation keeps at most 131,070 distinct open ports,
the equivalent of two addresses with every port open. Beyond that, the
addresses with the most results are recorded as incomplete with the reason
`naabu-too-many-open-ports`.

Nmap folds more than 25 `open|filtered` UDP ports into a summary line (the
threshold rises with `-v` and `-vv`). EdgeWatch records the ports listed in
that summary, so the baseline does not depend on the port count or on profile
verbosity. If a result lacks that list, the host's UDP coverage is marked
incomplete (`open-filtered-ports-unlisted`) rather than treating the ports as
closed.

Jobs can configure TCP and UDP independently, service detection, timing,
timeouts, host discovery (`assume_alive`), and approved scanner-profile
overrides. EdgeWatch executes fixed Nmap and Naabu binaries with validated
argument arrays; it never runs browser-supplied shell commands or arbitrary
executables.

Full-range scans are deliberately bounded by scheduler probe budgets. A scan
that runs as a single invocation resolves DNS again when it starts, and the
budget is checked against that resolution before any scanner runs.

A job's targets expand to at most its **Maximum expanded hosts**, and to at
most the deployment's `scanner.max_job_hosts`, 65,536 addresses, a /16, by
default. The daemon, which every business unit shares, keeps a scope and a
result for every address of a running scan in its memory, and a scan of a /16
was tested within the 512 MiB limit of the bundled `compose.yaml`. A job whose
targets expand to more fails to scan with
`expanded targets exceed scanner.max_job_hosts=65536`; split its targets into
several jobs. The editor and the guided setup warn while targets expand to
more, the daemon logs such jobs at startup, and `edgewatch health` lists
them. See the [configuration reference](/reference/configuration/) before
raising the setting.

A job whose estimated work exceeds its unit's budget needs an administrator's
high-cost approval. **Scan now** on such a job is refused with an error. A
scheduled run is skipped before it starts and is reported in Activity as
**Scheduled scan skipped**, with a notification to the job's destinations. It
is reported once for each scope and budget, and again after a scan of the job
has run. The job page shows when a job exceeds its budget and whether an
approval would let it run. An operator's change to a job's targets, ports, or
scanner clears its high-cost approval; the scope-change confirmation says so. A broad
scan may be split into resumable address, discovery, enrichment, and UDP work
units. A timeout or restart preserves completed work for the configured resume
window; partial work cannot change a baseline. When a cycle completes but
EdgeWatch cannot read the job's notification destinations, the cycle's result
is kept and compared on the next run instead of being scanned again. Once a
cycle expires or is discarded, its saved progress is deleted, at the latest by
the next daily retention pass. The dashboard shows scanner
phase, heartbeat, completed probes, ports found, and the last sanitized output.
A completed cycle whose result repeatedly fails during finalization is retried
once from its saved work. After a second persisted finalization failure,
the next trigger discards that cycle and plans a fresh scan. The server log
records a WARN with the discarded cycle ID. A destination lookup failure is
not counted as a finalization failure, and a restart between cycle completion
and scan-history insertion still recovers the completed result. Recovery keeps
the cycle's original completion time in scan history and the job silence
watchdog, rather than treating the recovery attempt as a new successful scan.
The recovered scan is still the job's latest attempt in the Jobs list, the
Perimeter report, the job page's Next steps card, and `edgewatch status`, and
the Investigation Inbox reads it as an incident's newer evidence: it
supersedes the failed attempt whose result could not be finalized, which stays
in scan history with its later time.
A paused resumable cycle with recent completed work inside its resume window is
reported as in progress; the watchdog treats that progress as activity, and
the latest timed-out attempt does not count as a failure while the saved work
remains current. Perimeter coverage stays unproven until a successful scan
establishes the current scope, including when no successful scan exists yet or
the monitored scope changed. Cycles that stall, expire, or stop progressing
keep their existing retry and watchdog behavior.
A resumed cycle keeps the scanner-profile arguments it started with, and its
scans record that job and profile revision; a profile change applies from the
next cycle. Accepting an incident, approving or resetting the baseline, or
changing the monitored scope discards paused progress, and the next run starts
a fresh cycle.

**Cancel scan** stops the scanner and every process it started, and the job
page and Overview show **Cancellation requested** until the scan ends; see
[stopping scanners](/deployment/container-hardening/#stopping-scanners). Once EdgeWatch is saving a
scan's result, the scan can no longer be canceled. A scan that stops because
EdgeWatch itself stopped is recorded as interrupted rather than canceled; see
[notifications](/user-guide/notifications/#delivery-retries-and-health).

## Addresses without a network route

A connect scan of an address that the EdgeWatch host has no network route to
looks the same as a scan of a host that answers nothing. A host without an IPv6
connection, for example, reaches no IPv6 address. EdgeWatch therefore checks the
route to every address before and after each scanner run. The check sends no
packet, and it applies to every scan type and to both address families. An
address without a route is not scanned. If the route disappears during a run,
the ports that the run found stay visible in the scan and are not compared.

What happens next depends on how the job names the address:

- **A name with another address that has a route:** EdgeWatch skips the address
  and scans the others. The scan succeeds. The comparison uses what a scan last
  saw on the skipped address: what the baseline records for it, and what an
  incident that is still open says about it. Its ports are not reported as
  closed, its incidents do not recover, and the name's DNS answer does not
  change. A port that closes on an address that was scanned is still reported,
  for that address.
- **An address or network that the job lists itself, or a name without any
  address that has a route:** the scan ends as incomplete with an error such as
  `Scan incomplete: no network route to 2001:db8::10`. Like every incomplete
  scan, it is not a baseline sample and does not report closed ports. The other
  targets of the job are still compared.

The scan results, the host page, and the Hosts page show **No network route**
for such an address. They show the latest scan, as the public status page does
for a published host, so they list no open ports for an address that was
skipped. A broad scan that resumes later checks again: when an
address has lost its route since the first attempt, none of its results are
compared.

A baseline that was learned while an address was skipped does not include that
address. When the address gets a route, its open ports are reported as changes.

An incident for a port or a service of a name can involve several addresses. It
stays open while a skipped address may still show it, with the state that it
had before the route was lost. For a UDP port that was open or silent on several
addresses before that, EdgeWatch does not know which of them answered, so such an
incident can also stay open after the port went silent on an address that was
scanned. When an address loses its route for good, incidents on it stay open
until you accept or suppress them.

An incident that opens while the route is missing involves only the addresses
that were scanned, so it ends when none of them shows it any more. A service is
compared for the name as a whole: while a scan misses a fingerprint that the
baseline has, a service incident stays open. When a job needs several
confirmations, only a scan that saw a change itself confirms it.

In **Aggregate port and service surface** mode, EdgeWatch does not report on
which address a port is open. A port that moved to the skipped address after the
baseline was learned can therefore be reported as closed until the route is
back.

To scan IPv6 targets from a container network, see
[IPv6 targets](/deployment/reverse-proxies/#ipv6-targets). If you do not need
the IPv6 addresses, list the IPv4 addresses in the job instead of the names, or
leave the names: their IPv6 addresses are skipped.

A route does not prove that the target is reachable. A host with a default route
has one to every address, also when a firewall or a router further on drops the
packets.

## Runtime capabilities

The default Compose configuration grants `NET_RAW`. Naabu SYN additionally
requires the explicit `compose.syn.yaml` override with `NET_ADMIN`:

```sh
docker compose -f compose.yaml -f compose.syn.yaml up -d
```

Review the [container capability matrix](/deployment/container-hardening/)
before enabling SYN discovery. Preserve target exclusions and deployment probe
budgets when editing profiles or increasing scan scope.

## Profile revisions

Scheduled jobs retain scanner-profile revisions. Editing a profile does not
silently change the profile revision of existing jobs. A resumable cycle uses
the arguments with which it started; updated settings apply to a new cycle.

A Naabu profile decides which discovery settings a job may tune and within
which range. The profile revision that the job is pinned to decides this, also
when the profile has a newer revision. The job editor enables only those
fields, shows each range, and keeps every field disabled until that revision
has loaded. A number that you leave blank takes the value of that revision, and
the saved job shows it. To tune a field that only a newer revision allows,
select **Apply latest profile** first. When you archive a profile, the jobs that
use it keep it, and the job editor shows it as archived.

The built-in Naabu profile fixes every discovery setting. An administrator can
create a profile that allows tuning on the **Scanner profiles** page: tick a
setting under **Operator-adjustable fields**, and enter the lowest and the
highest value that a job may use. A setting that you tick starts with the
widest range that EdgeWatch allows. For example, a minimum of `100` and a
maximum of `2000` for `rate` let a job use any rate from 100 to 2000.

Keep the profile's own value of a setting within its range. Otherwise EdgeWatch
refuses to create or save a job with this profile until the job sets its own
value in the full editor. The guided setup cannot set it.

EdgeWatch asks before you leave the page, start a new profile, or open another
profile with changes that are not saved.

## NSE scripts

A scanner profile can run one approved NSE script with Nmap, and pass it
arguments of its own:

| Script | Arguments |
| --- | --- |
| `banner` | `banner.ports`, `banner.timeout` |
| `http-headers` | `http-headers.path`, `http-headers.useget` |
| `http-title` | `http-title.url` |
| `ssh-hostkey` | `ssh_hostkey` |
| `ssl-cert` | none |
| `dns-recursion` | none |

On the **Scanner profiles** page, enter one argument per line as `key=value`,
for example `banner.timeout=5s`. The page names a line that has another form or
that repeats a key, and sends nothing until you correct it.

A script also reads the arguments of the NSE libraries and of other scripts,
such as `newtargets`, which would let a script add scan targets that the
target exclusions and probe budgets never see, so saving a profile refuses
any other argument. Values cannot contain a comma or a quote, which would
start another argument, nor paths, wildcards, or `@file` references. A
profile revision saved before v0.36.0 with other arguments keeps
working for the jobs that use it, and the daemon logs a warning naming those
arguments each time such a job scans. Saving the profile again requires
removing them; then update the jobs to the new revision.

## Nmap tuning values

A scanner profile can set Nmap's timing options, such as `--host-timeout` or
`--max-rate`. Nmap itself refuses some values, and then a scan that uses the
profile fails. EdgeWatch refuses them when you validate or save a profile:

| Option | Refused | Use instead |
| --- | --- | --- |
| `--host-timeout` | a number of 10000 or more without a unit | `10800s` or `3h` |
| `--initial-rtt-timeout`, `--min-rtt-timeout`, `--max-rtt-timeout` | a number of 50 or more without a unit | `500ms` or `50s` |
| `--max-rtt-timeout` | less than 5 milliseconds | `5ms` or more |
| Every option that takes a time | the units `us` and `ns` | `ms`, `s`, `m`, or `h` |
| `--min-rate`, `--min-hostgroup`, `--min-parallelism` | a value above the matching `--max-` option | a value up to that maximum |

A number without a unit means seconds.

One combination depends on the job, so EdgeWatch does not check it when you save
the profile. **Conservative (T2)** timing sets the maximum parallelism to 1. If a
job with that timing uses a profile that sets `--min-parallelism` above 1, the
profile must also set `--max-parallelism`, or every scan of the job fails.

A profile revision that was saved with such a value before EdgeWatch refused it
does not change. You can still open the profile, and the jobs that use the
revision fail with the same Nmap error as before. To repair them, correct the
value, save the profile, and select **Apply latest profile** in each job.

## Scanner output

Nmap's terminal status stream is only a progress hint while Nmap writes its
XML result to a file, so a long scan is never stopped for the amount of status
it prints. The XML result is limited to 16 MiB and Nmap's diagnostic output to
8 MiB; a scanner that exceeds either is stopped and the error names the
limit. On Linux, when the scanner helper is available, Nmap also inherits a
soft and hard per-file limit of 16 MiB plus one byte, in both Landlock and
identity-only helper modes. The extra byte lets EdgeWatch recognize an
oversized file after Nmap exits, even when it exits before the next 200 ms
size poll. Without that helper, including when the sandbox is off or on a
non-Linux system, EdgeWatch relies on the 200 ms polling check and a final
size check after exit; the file can grow past 16 MiB until a poll stops the
scanner or it exits. EdgeWatch checks the XML token by token before it decodes
observations for the addresses in that invocation. The parser also caps XML complexity at
1,000,000 tokens, 128 levels of nesting, 64 attributes per element, and
500,000 top-level Nmap host records, while decoding at most the 128 host
records selected for a scanner batch. Foreign host subtrees are checked as
tokens without building host or port objects.
The standard Nmap `<!DOCTYPE nmaprun>` declaration is accepted; internal DTD
subsets are rejected before decoding so the attribute limit is enforced before
the decoder allocates the following element's attributes. Incremental
`taskprogress` tags use the same guard; malformed or over-limit progress is
ignored for progress reporting, while the completed XML document is still
validated by the full parser.
The selected addresses in one invocation share a 65,536-slot limit: the
number of unique selected addresses present in the result multiplied by the
configured scanned-port count cannot exceed that value. Missing targets,
foreign hosts, and duplicate address records do not consume additional slots.
Direct scans shrink their address batches to fit; resumable work units use the
same ceiling, and one address can still scan all 65,535 ports. The parser checks
the scope before decoding selected hosts and checks positive-port records
again before expansion. This bounds each Nmap result; completed resumable
units are still combined into the scan's final snapshot.
Listed and folded ports must fit the configured scan scope; duplicate listed
records have a separate eight-record allowance that never expands coverage.
Selected-host metadata is bounded before materialization: up to 40 hostname
elements, 42 address elements, 40 CPEs per service within an aggregate
scope/token budget, 16 folded states, and 40 reason records per folded state.
Stored hostname, address, CPE, and reason summaries keep their existing
32-item caps. NSE script records have no per-port or per-host count limit; the
parser processes them one at a time and retains at most 32 stored summaries.
The XML decoder may hold one raw attribute or text token before shortening the
retained value; the 16 MiB document cap bounds that transient token. A result
that exceeds a parser bound fails the scan, so it cannot be treated as
complete or advance a baseline. Descriptive values keep their existing
512-byte display limit.

See the [configuration reference](/reference/configuration/) for deployment
budgets and exclusions, and [Your first scan](/getting-started/first-scan/)
for the baseline workflow.
