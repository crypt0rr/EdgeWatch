---
title: Jobs, baselines, and incidents
description: Schedule jobs, choose DNS aggregation, review hosts, and act on confirmed changes.
---

Job names can have at most 200 characters and cannot contain control
characters. Existing jobs with longer names are not changed, but saving an edit
to one requires a shorter name.

Jobs accept individual IP addresses, CIDRs, and DNS names. DNS names remain
logical targets while each resolved effective address is shown separately in
host evidence. If a DNS target cannot be resolved, EdgeWatch still scans other
targets it could resolve, marks the overall scan incomplete, and protects the
unresolved target's baseline from false removals until a complete scan succeeds.
The same applies when the name server answers for one address family only: if
the lookup of the IPv6 addresses fails while the IPv4 addresses are found, or
the other way around, EdgeWatch scans the addresses that it found. The scan is
incomplete when the baseline or an open finding has an address of the missing
family. Otherwise it is complete, so a name whose IPv6 lookup always fails can
still get a baseline. A baseline that is learned during such a failure lacks the
missing addresses, and a later scan reports them as new.
By default, in **Address-sensitive** mode, DNS answer membership, each resolved
host's reachability, and the resolved addresses that expose each port are part
of the monitored baseline. A port that opens on one address while another
address of the name already exposes it, or that closes on one address while
another keeps it open, is reported as a change on that address, for example
`edge.example tcp/22 on 2001:db8::10: not-open -> open`. A port that no address
exposed before, or that no address exposes any more, is a port change, and an
address that joins or leaves the DNS answer is a DNS change; the ports of an
address that joined the answer are compared after you accept that DNS change.
The host state and per-address port changes of an address that left the answer
are no longer compared, so their incidents close without a recovery. A port
missing from an address whose host is down is reported as that host's state
change, when the baseline expects that host to be up. While an address's scan
coverage is incomplete, a port that opened on another, complete address is
still reported, and closures wait for a complete scan. Baseline samples
converge only when they agree on which addresses expose each port.

A UDP port can be `open` on one address of a name, because it answered, and
`open|filtered` on another, because it stayed silent. EdgeWatch compares the
state of each address, and the name's port is `open` as soon as one address
answers:

- A silent address that starts to answer while another address already answers
  is a critical change on that address, for example
  `edge.example udp/161 on 2001:db8::10: open|filtered -> open`. When no address
  answered before, it is one port change for the name.
- A port that appears on an address without an answer is a warning on that
  address: `not-open -> open|filtered`.
- An address that no longer answers, while another address does, is not a
  change. The port is still exposed on the address, and UDP answers can get
  lost. For the same reason, an incident for a port that appeared on an address
  stays open, with the state `open`, when the address becomes silent.
- An incident for a silent address that started to answer recovers when the
  address is silent again.

An incident records the state of each address on which scans saw the port. When
you accept it, the baseline takes these states. An address on which no scan saw
the port, because it was closed, down, or without a network route, keeps the
state that the baseline had. A later answer on a silent address is therefore
reported. Baseline samples converge only when they also agree on which addresses
answer.

When a job needs several confirmations, each scan that sees a port on a new
address of the name confirms that it is exposed there, with or without an
answer. The state `open` needs that many answers in a row.

A port that you accept from an incident enters the baseline with the addresses
that the incident recorded. That includes an address that joined the DNS answer,
so the port is not reported again when you accept that DNS change afterwards. If
the port has opened on another address of the name since, the next scan reports
that address. A baseline port without recorded addresses, such as one from an
older release, takes its addresses from the next complete scan without a report.
That scan must reach every address of the name that may expose the port, so it
waits while such an address has
[no network route](/user-guide/scanning/#addresses-without-a-network-route).

Jobs can opt into **Aggregate port and service surface** in the job editor when
DNS answers rotate routinely. Aggregate mode continues comparing the logical DNS
target's positive ports and service fingerprints, but intentionally ignores
answer additions/removals, individual backend reachability, and which address
exposes a port. IP and CIDR targets remain address-sensitive, so list addresses
as IP targets when they need per-address monitoring under a name whose answers
rotate. Per-IP scan evidence is retained for investigation. This is a
security-relevant change and requires an explicit new baseline.

Releases before per-address port comparison merged a DNS target's ports
across its addresses. After an upgrade, the first scans of an
address-sensitive job can report per-address changes that built up before the
upgrade; review them and accept the ones that are expected. A DNS target's
baseline that is still being learned during the upgrade may need one more
sample. The same applies to releases before the comparison of UDP states on
each address: the first UDP scans after the upgrade can report addresses that
started to answer some time ago. An answer that you accepted for a name before
that upgrade counts as `open` on each of its addresses.

Schedules use five-field cron syntax in the selected IANA timezone. New jobs
default to the deployment `timezone` from `config.yaml`, or to the browser's
timezone when it is omitted. New jobs receive an optional 30-minute
schedule-offset suggestion when another active job is nearby; the administrator
can keep concurrent times.

Schedules follow the system clock of the host. The daemon checks every 30
seconds whether the clock jumped, for example because the machine was suspended
or the network time corrected it. A run that became due with the jump then
starts, once, even when the job missed several times. After a long suspend, all
overdue jobs start together and wait for free scan slots. When the clock moves
back by less than one interval of its schedule, a job does not repeat its last
run. After a longer jump back, the job follows its schedule from the new time,
so times that already came can run again. For example, an hourly job repeats
some runs after the clock moved back by three hours, but a daily job does not.

The **Jobs** and **Perimeter** pages show the business unit's scheduled
scan-slot demand against its effective slot capacity. The figure and any
warning are always visible; **How this is estimated** opens a summary of the
method, which this section describes in full. The estimate is a best
estimate of a typical day. Jobs with scan history from their current scan
settings use their 11 most recent samples, and each run of a job holds a slot
for the mean of those samples' run durations:

- A successful, incomplete, or timed-out scan without a cycle is one run at
  its recorded duration.
- Each attempt of a completed resumable cycle is one run, without the idle time
  between scheduled attempts. A cycle whose attempt count is higher than its
  recorded attempts spreads its recorded time over all its attempts.
- Each recorded attempt of the job's cycle in progress is one run, so a cycle
  that keeps timing out counts before it completes. A stalled cycle's
  attempts are not runs: scheduled runs skip a job whose cycle stalled until
  someone retries the cycle or its resume window ends, so until then the job
  adds no demand, and afterwards its next run expires the cycle and its
  other samples estimate its runs.

A run that timed out needed at least the timeout, so it counts at the job's
current timeout rather than at its recorded duration: a job whose runs often
time out counts those runs at its timeout, and raising the timeout of a job
whose scans time out raises its estimate. When the job's newest 11 runs with
the current settings all timed out, including the attempts of a cycle in
progress, every run counts at the configured timeout, whatever older samples
took. Cycle attempts match by their cycle's execution hash; scans without a
cycle match by their recorded scope and TCP scanner profile revision.

Which edits keep a job's samples depends on what a scan records:

- Renaming a job, editing its schedule or its notification destinations, and
  pausing and resuming it keep its samples, because none of these changes how
  a scan runs. A paused job adds no demand until it is resumed, and a schedule
  edit changes the simulated schedule and its expected starts immediately.
- Editing its targets, ports, protocols, or other monitored scope, such as
  the TCP scanner engine, service detection, or the NSE script, or selecting
  another TCP scanner profile or profile revision, starts new samples.
- A completed resumable cycle records the job's execution settings, so for
  it any other scan setting edit starts new samples too: the timeout, the
  resume window, the timing, the UDP scanner profile, and the scanner
  arguments. A scan without a cycle records only its scope and its TCP scanner
  profile revision, so these edits keep its samples.

Samples from earlier settings remain in scan history but do not determine the
current estimate. A scan without a cycle counts only while it is one of the
job's 44 most recent successful, incomplete, or timed-out scans, so the
estimate never reads further back in a job's history. Until a scan with the
current settings completes, EdgeWatch uses the known-work lower bound. That
lower bound divides only known probe work by a configured maximum scanner
rate, and is counted only when the configured scope is known to fit both the
job's **Maximum expanded hosts** and the deployment's `scanner.max_job_hosts`.
An over-limit or
unresolved DNS scope adds no lower bound because the scanner may reject it
before sending probes. DNS, target responses, retries, and data-dependent Nmap
confirmation can make a scan take longer, and work without a configured rate
ceiling is called out as unestimated.

The job's **Timeout** ends each run, so a run counts at most the timeout,
whether its duration comes from samples or from the lower bound. A resumable
cycle whose attempts add up to more than the timeout continues in the job's
later runs, so each attempt counts at most the timeout rather than the whole
cycle. The estimate simulates the job's cron ticks in its timezone over a
representative four-year calendar cycle, averaging leap-day schedules over
that cycle and following the schedule through daylight-saving changes as the
scheduler does, including the days after some changes whose first ticks the
scheduler's search for the next tick skips. When a
previous estimated run is still active at a tick, the scheduler skips that
tick; the estimate counts only runs that could start. A run that the timeout
ends is still being finished when the timeout passes, so it also skips a tick
at exactly its timeout: an hourly job whose runs time out after one hour runs
every other hour. Runs of different lengths each skip the ticks they overlap,
and the estimate combines them by how often each kind of run occurs. A job
runs at most once at a time, so its estimate adds at most one slot-day, 24
slot-hours, per day. The cadence count includes any job for which at least one
scheduled tick is skipped, even when its daily demand is below one slot-day.
Lengthen the job's schedule interval or shorten its scans to keep its cadence.
A warning appears at 80% utilization and when estimated demand exceeds
capacity. The notice refreshes when live updates report a job change or a
completed scan, and at least every five minutes.

Expanding a schedule over the sample takes work for its timezone's
daylight-saving changes and for the runs of days on which it ticks, not for
each day, and a run that ends before the schedule's next tick needs no
simulation, so the estimate of ordinary schedules costs almost nothing. A
tick always falls on a whole minute, so runs that end in the same minute skip
the same ticks and share one simulation, within a job and across jobs. The
daemon remembers each schedule's expansion and the simulations of runs that
skip ticks across estimates. Expanding a schedule and simulating its runs are
bounded: each job has its own work limit for each, and the whole estimate has
a bound. Every job first gets a small share of its limit for each, until half
of the bound is spent. A job whose schedule's known work, such as ticking
often through the daylight-saving days, shows that its simulation needs more
than the share waits without spending it. An expansion or simulation that
runs over the share spends it once for its schedule, and that schedule's
jobs then wait without spending more. The jobs that wait get the rest of
their limit after every other job. A job whose schedule cannot be expanded
or simulated within its limit, or within the bound of the whole estimate, is
counted as left out at the work limit, separately from jobs whose work cannot
be estimated, and adds nothing to the total, so actual demand may be higher.
A job whose run time cannot be estimated at all is counted as not fully
estimated without expanding its schedule.

The effective slot capacity is the most slots the unit may use, not slots
reserved for it: every business unit's scans share the deployment's scan
slots, so other units' scans can take them, and the notice says so. A unit
whose own demand stays below its capacity can therefore still wait for slots
when other units are busy. Platform administrators see the scheduled demand of
all active units together on the platform console's **Status** page; see
[Business units](/administration/business-units/#the-platform-administrator).

## Planned change windows

On a job page, an operator or administrator can schedule one finite change
window, or start it immediately. Enter a reason and an end time; a scheduled
window also needs a start time. A window lasts no more than 24 hours, and
windows for the same job cannot overlap. Times use that job's IANA timezone,
with the numeric UTC offset shown before saving. Choose another wall time when
the local time is skipped by a daylight-saving change. When a local time is
repeated, select the matching UTC offset so the window has one exact instant.
The window is saved durably and continues across an EdgeWatch restart.

A window holds only that job's **change detected**, **change reminder**, and
**change recovered** notifications. Scans, baseline learning and comparison,
incident tracking, scan-health alerts, operator alerts, security alerts,
deployment alerts, and delivery-failure alerts continue normally. Pending
change alerts raised before the window are held too. When the window ends or an
operator cancels an active window, EdgeWatch coalesces those alerts rather than
replaying an old backlog afterward. A provider handoff that began before the
window cannot be recalled and may still finish while the window is active. If
its claim is still live at close, the review records it separately as in
flight. If its claim was released or recovered without a recorded result, the
review records an unknown prior outcome instead; this does not claim that a
provider is still running. Neither category counts as an alert held during the
window. When a summary is queued, a later provider failure does not replay that
stale individual alert or change the closing snapshot.

When there was change activity, closing the window creates one summary
notification for the job's configured destinations and a durable review task.
The review remains due if the notification cannot be delivered; normal
notification retries and delivery-health reporting continue. The closing
review shows unique new or recovered changes from held event records, the
incidents still open at close, the number of held change events, a separate
count of change events whose provider handoff was still in flight at close, and
a count of earlier provider attempts with unknown outcomes after recovery or
lease release. It can include a pending alert raised before the window if that
alert had not been delivered before the window started. Some event payloads are truncated or do
not contain enough change identity to count unique changes; EdgeWatch reports
those events as incomplete instead of guessing. When an incomplete event
reports a number of entries, that is shown as a reported count, not a unique
change count. The totals remain exact for identities EdgeWatch could retain.
Job readers can see the summary counts on the job page, and in the **Jobs**
list while the review is due. EdgeWatch counts once, when the window closes.
Until then, both pages say that changes are counted when the window closes. A
window that has reached its end time is shown as **Expired**, even if EdgeWatch
has not closed it yet. A window that closed with change activity is shown as
**Review due** instead, and as **Reviewed** once the review is complete. When a
window closes without change activity, the job page says that no closing review
was created. A window that was canceled before its start has no counts.
Incident details and evidence links require `incidents.read`; marking the
review complete requires `incidents.manage`. Canceling before a scheduled
window starts produces no closing review. Canceling an active window closes it
early and produces the same durable review as an expiry.
If EdgeWatch cannot read the job's notification destinations when an expired
window is due, it keeps the window open and its alerts held while retrying the
lookup for up to one hour after the window ends. If destinations become
available during that period, expiry creates the normal summary notification
and review. If they remain unavailable at the one-hour bound, EdgeWatch closes
the window with a durable review but does not queue a summary notification.
The summary includes `summary_notification_status` set to
`not_queued_destinations_unavailable`. Eligible held alerts are released for
individual delivery, or linked to a later open window when one applies. A
provider attempt already in flight keeps its claim; a later failure remains
retryable. The closing review remains available even though no summary was
sent.

If EdgeWatch cannot load the job's notification destinations, it can still
cancel a window that is strictly before its scheduled start because that path
creates no closing summary. If the window has started or expired, cancellation
fails and leaves it unchanged; retry when destinations are available.
Creation errors remain by the form, cancellation errors stay in the open
confirmation dialog so the operator can retry, and review errors remain beside
the affected window.

The **Jobs** list can be searched case-insensitively by job name or configured
target. Search applies to the jobs already shown, including archived jobs,
updates the result count, and combines with the **Needs attention** filter.
The search and filter stay in the URL while you inspect a job, so browser Back
and **← Jobs** restore the same list. **← Jobs** still restores it after you
explore the job's baseline, edit the job, or open a scan or baseline host and
then return to the job through the page's own back link, **Cancel**, or a save.
If a search finds jobs that the **Needs attention** filter hides, choose
**Show all jobs** to see those matches. Clear the search to return to the
selected filter's full list.

The **Jobs** list shows each job's latest scan attempt separately from its
latest successful scan, along with its next scheduled run and current queued,
running, resumable, or progressing work. A paused cycle with a recent completed
work-unit checkpoint inside its resume window is shown as **Scan cycle in
progress** with its completed and total units; its timed-out attempt is not
listed under **Needs attention** while that checkpoint remains recent. The
cycle's last completed-work checkpoint, not its lifecycle update time, controls
freshness, so starting or pausing an attempt without completing another unit
does not refresh it. A cycle with no recent progress remains resumable until
three consecutive timed-out attempts without a completed unit stall it, after
which it stays marked for a manual retry. A job
with no scan history is distinct
from one whose monitoring summary could not be read. Missing schedule, paused,
manual-only, and archived states do not create attention by themselves.
The list shows an active change window first, then an expired but unclosed
window, then the nearest scheduled window. Unclosed windows remain ahead of a
due review in the Jobs list. In job details, due reviews remain visible even
when many windows are still open or scheduled. The next scheduled run is shown
in the job's scheduler timezone displayed beside it. Job details list up to
500 windows: at most 100 active, expired-unclosed, scheduled, due-review, and
reviewed-history rows each, in that order.

Choose **Needs attention** to filter the full tenant job list to jobs whose
latest attempt failed, timed out, or was incomplete without current progressing
resumable work, whose saved scan cycle stalled, whose last scheduled run was
skipped because it exceeded the probe budget, or whose first baseline does
[not converge](#when-a-baseline-does-not-converge).
That saved marker reports the last skip rather than predicting the next run:
DNS answers, job settings, or the unit's budget can change. The job keeps its
next scheduled time, and a later scan clears the marker when its result is
finalized. Queued or running work supersedes an older failed or incomplete
attempt or budget-skip marker; a later successful attempt clears that older
failure. When a run recovers a completed scan cycle whose result an earlier
attempt could not finalize, the recovered scan clears that attempt's failure
too, although it keeps the cycle's earlier completion time; the failed attempt
stays in scan history. A progressing resumable cycle is also current work and
does not add failure attention for its latest timed-out attempt. A stalled
cycle remains actionable while a retry waits or runs. So does a baseline that
does not converge, because one more scan rarely settles it. A card names one
reason, and any other reason comes before the unconverged baseline. The
filter does not infer problems from elapsed time or the absence of a schedule.
Unavailable summaries remain visible in **All jobs** and are reported as
unavailable rather than treated as healthy or as having no scan history. When
a summary is unavailable, known attention reasons remain eligible for **Needs
attention**; jobs without a known attention reason are not included. Readers
with `jobs.read` can see the summary; opening scan details from it requires
`scans.read`.

Choose how many matching successful samples in a row establish a baseline and
how many matching changes confirm an incident. The same number of scans in a
row must observe the expected state again before an open incident recovers. A
scan that sees another change of the same port, service, or address starts that
count again.

A host-state incident recovers only when a scan observes the host in its
expected state again. A host that host discovery reports down shows none of its
ports, so its state change is reported instead. That needs a baseline that
expects the host to be up. When the baseline has no state of the host yet, or
expects it to be down, no host change can report the outage. EdgeWatch then
reports the missing ports as closed. Otherwise the incidents, pending changes,
and one-scan suppressions of its ports and services stay as they are until a
scan observes the host up again. A port that is still changed when its host
returns keeps its target-level incident, without a recovery or a new alert. For
a DNS name in **Address-sensitive** mode, a target-level port finding that
opened outside the baseline waits while any of the name's addresses is down. A
per-address port finding for an address whose host discovery completes down
cannot be compared, so that complete scan retires the finding without a
recovery even if the address remains in the DNS answer. If the same exposure is
present when the address returns, it opens as a new per-address incident. An
address that leaves the DNS answer also retires its per-address findings
without a recovery.

When you accept that a host is down, the baseline no longer expects its ports.
The same decision accepts the open incidents for the services of these ports,
because no scan can end them any more, and the event lists them. When the host
returns, its ports and services are reported as new changes. A port of a DNS
name stays in the baseline while another address may still expose it, and so do
the incidents for its service. That includes an address whose DNS change you
did not accept yet, and an address that came back in the last scan. In
**Aggregate port and service surface** mode, the last scans tell which other
addresses still expose the port, because no incident does.

Host states exist only in jobs with **Assume targets are alive** turned off.
After you accept a DNS change, the next complete scan that finds a new address
up adds that state to the baseline, and a later outage of the address is
reported as one host change. An outage before that scan is reported as closed
ports, unless the baseline already has a port on the address. An address that
is already down then has no state yet: EdgeWatch learns it when the address
comes up, and reports outages from then on. An address that you accepted as
removed no longer counts for the ports of the name, unless the name resolves to
it again.

When a security-impacting job setting changes,
EdgeWatch shows the affected scope and asks for explicit rebaselining. Schedule
and execution-tuning changes do not reset the baseline. A run that waits for a
free scan slot uses the job's settings when it starts; if the job is paused or
archived while a scheduled run waits, that run is skipped. **Cancel queued
scan** on the job page or the Overview withdraws a run that is still waiting
for a slot, so it never starts; a scan that has started is stopped with
**Cancel scan** instead.

**Pause schedule** on the job page stops a job's scheduled runs without
editing the job, and **Resume schedule** starts them again; **Scan now** keeps
working while a job is paused. Pausing and resuming are unavailable while the
job's scan is running.

## Find coverage gaps

The **Perimeter** page compares the address ranges that the unit declares
with what its monitors will scan per protocol. It lists the declared space
that no monitor scans, the monitors that cannot scan or have not proven their
coverage, such as paused, over-budget, or stale ones, and the monitored IP and
CIDR targets outside the declared ranges. For uncovered IPv4 space it suggests
monitors sized to the unit's probe budget. See
[Perimeter coverage](/user-guide/perimeter/).

## First scan and baseline learning

On the final review, choose **Create and start first scan** to save and open the
job page, then request one scan, or choose **Create without starting** to save
the job without requesting an immediate scan. Creating the job and starting its
scan are separate actions.
If the scan request fails, the job remains saved on its page; retrying starts a
scan for that job and does not create another copy. Refreshing the page or
returning to it later does not replay the one-time create-and-start action.
Existing schedule settings and the configured `run_on_start` behavior remain
authoritative, including when EdgeWatch restarts.

The job page's **Next steps** card reads the saved job, scan, and baseline
state. It shows matching successful samples collected in a row against the
configured sample count and, while the schedule is enabled, the next scheduled
sample in the job's timezone. A paused schedule has no automatic next sample.
A job with no schedule can still be sampled manually by a permitted operator
or administrator. If the unit's scan slots are full, an explicit manual
request waits in the queue and can be canceled before it starts.

Only successful scans with complete coverage count toward learning. Failed,
canceled, timed-out, and incomplete scans stay in history but do not count as
samples or remove expected results. A scan that skips an address of a DNS name
[without a network route](/user-guide/scanning/#addresses-without-a-network-route)
has complete coverage. Next steps reports the latest attempt as
the **Jobs** list does, so a scan that recovers a completed cycle replaces the
failed attempt that could not finalize it. If learning stalls after incomplete
coverage, open the scan evidence and correct target reachability or the saved
scanner profile, then retry. The scan uses the job's current saved settings;
the next scheduled run also uses the current revision. Once the configured
number of complete successful samples in a row match, EdgeWatch establishes
the baseline automatically. It never lowers that sample count or performs the
explicit **Use as baseline** override on your behalf. Incident acceptance
remains an explicit decision. When complete scans keep differing, see
[When a baseline does not converge](#when-a-baseline-does-not-converge).

An incomplete scan also does not recover a service incident just because its
port is closed. The incident stays open until a complete scan can verify the
closure; if the port is still closed then, EdgeWatch retires the service finding
without reporting that its previous fingerprint returned.

An active baseline applies to the targets and TCP/UDP ports configured for that
job. It can be complete even when no positive ports were found; the job page
states this as a valid empty baseline. When the card says **Ready (updating
scope)**, the existing baseline remains active while its stored scope is
re-keyed by the next finalized scan or a saved job change.

Archiving stops a job while keeping its results and incidents available. An
administrator can permanently delete an archived job by typing its exact name;
this also removes that job's scan results, incidents, saved scan progress,
change-window history, and notification delivery records. The job and its
evidence disappear from the interface and from `edgewatch baseline export`
immediately, and another job can use its name at once. The retained data is
erased in the background, in short steps with pauses between them, so scans,
the console, and host commands keep working; a restart continues where the
erasure stopped. Deliveries are removed before their window history. The
security audit record is retained. This action is irreversible and does not
delete history belonging to other jobs, even when they monitor the same IP
address. The database file shrinks later, not at once; see
[Free space in the database file](/operations/backup-recovery/#free-space-in-the-database-file).

An address that the deleted job saw last shows the newest result of the
unit's other jobs on the **Hosts** page once the erasure has reached it. Until
then the page leaves the address out.

From **Incidents**, administrators and operators can:

- **Accept change** to make the current observation expected while preserving
  the original scan history. Accepting a service on a newly opened port also
  accepts that port; accepting the port alone leaves its service for a
  separate decision. Until you accept a service for that port, its
  fingerprint is reported as a change, also after a suppression or a scan
  without a fingerprint, and never enters the baseline on its own. Accepting
  a change on one address of a DNS target updates which addresses the
  baseline expects to expose the port. Accepting a closure also recomputes
  the port's expected service from the remaining addresses and accepts a
  reported service change that matches it. Accepting that a host is down also
  accepts the reported service changes of the ports that only this host has.
- **Suppress 1 scan** to defer the alert for the next successful scan. If the
  change remains, it is reported again afterward.

The **Investigation inbox** adds shared review metadata for active incidents;
it does not change scan comparisons, notifications, or reminders. Reviewers
with `incidents.read` can inspect the inbox, while saving review status, a note,
or a follow-up time requires `incidents.manage`. **Needs review** includes
incidents with no saved review and incidents explicitly returned for review.
**Investigating** includes an investigation with no follow-up time or one due in
the future. **Follow-up due** includes investigations whose follow-up instant
has arrived or passed. **All active** shows every active incident. Returning an
incident to **Needs review** clears its follow-up time but keeps its note.

When an investigation's follow-up becomes due, the inbox API supplies the next
upcoming instant and its server time, including when the **Follow-up due** view
is currently empty. The console schedules one refresh from that server-time
pair, so a browser clock that is ahead does not mark a follow-up due early. An
open, visible inbox refreshes when the instant arrives; if the page is hidden
then or a refresh fails, it retries when you return to the page. The console
does not poll while waiting, including for follow-ups scheduled up to 30 days
away.

The inbox can filter by job, severity, and change kind. It orders matching
incidents by severity (critical, warning, then info), oldest opening time,
and stable tie-breakers before paging, so pages preserve the same priority
order. The displayed total follows the selected view and filters; the global
active-incident count remains unfiltered. Opening an incident keeps these
filters and its page in the URL. Its evidence panel shows the observed change,
scan provenance, reviewer metadata, and any known observation uncertainty.
That uncertainty comes from the job's newest scan after the incident was last
seen; a scan that recovers a completed cycle replaces the failed attempt that
could not finalize it. When scan or host evidence is available, its link is
labelled as opening in a new tab so the inbox context stays open.

A plain-text review note is shared with other reviewers and can contain up to
4096 UTF-8 bytes. A follow-up is an exact instant entered in the console's
displayed timezone; that timezone is shown beside the field and the resulting
instant is shown before saving. A time already past is allowed and appears
immediately in **Follow-up due**. Times more than 30 days ahead are not
accepted. During a daylight-saving clock change, a local time that does not exist must be changed;
if a local time occurs twice, select which displayed UTC offset to use. These
review fields record operator context only; they do not silence or alter
existing alerts and reminders.

Unsaved reviews are kept by incident while you change the filters or open
another incident. EdgeWatch asks before you leave the page with one.

The editor keeps the review revision from when you first change a field in a
draft. If a refresh or another review update shows a newer revision, your
edited fields stay in the form and the latest status, note, and follow-up time
appear above it. Compare those values before choosing **Rebase my draft to
revision N**. Rebase keeps your edits and changes only the revision expected
when you save; it does not copy the shared fields into your draft or save it.
Until you rebase, saving still uses the revision your draft started from, so a
newer shared review cannot be silently replaced. After rebasing, choose **Save
review** to publish your edits.

The **Hosts** page aggregates the latest successful result for each effective
IP. A host detail page shows configured-target relationships, TCP/UDP coverage,
positive ports, services, scanner provenance, and summarized closed/filtered
results. Opening a public host may load normalized RDAP information from the
authoritative registry; raw responses and contact records are not retained.

When several jobs scan the same address, for example an hourly TCP job and a
weekly UDP job, its row shows the newest result of all of them. Below the row,
**Also covered by** names up to five other jobs whose newest successful scan
has a result for the address, with their open ports and a link to that result,
and counts any others. Archived jobs are not named. The search and the filters
read only the result in the row: a host whose newest result comes from a UDP
job does not match the TCP filter, although a TCP job covers it too.

Host searches cover partial IP addresses, DNS names, targets, job names, and
service names or products. Enter at least 3 and no more than 256 characters;
searches stay on the indexed path and service names/products are prioritized
within the bounded search document. A later page can become empty if the
inventory shrinks; choose **Go to first page** to return to the remaining hosts.
On the **Hosts** page and a job's baseline explorer, **Clear search** returns
keyboard focus to the search field. **Go to first page** and **Reset filters**
move it to the host list's heading once the reloaded list appears, or to the
search field if the list cannot be loaded.

## When a baseline does not converge

Samples must match, not only succeed. Two samples match when they agree on the
open ports, the host states, and, in **Address-sensitive** mode, the DNS
answers and the addresses that expose each port. Service details do not have
to match. A complete scan that differs from the one before it starts the count
again at one.

A baseline counts as not converging when the last samples do not match after
three times the configured number of samples, and after at least three complete
scans. With two samples that is the sixth complete scan. EdgeWatch then sends
one alert, the job card shows **Baseline not converging**, and the job appears
under **Needs attention**. Until a baseline forms, the job compares nothing and
reports no changes. A port that opens in the meantime becomes part of the
baseline when it forms.

Learning continues with every complete scan, and the state clears as soon as
enough scans in a row match. A baseline that needs many samples can therefore
show this state for a while and still succeed. Lowering **Baseline samples**
keeps the samples that already match; if they are enough, the next matching
scan completes the baseline. To resolve the state:

- Choose **Review recent scan evidence** in Next steps, which moves to
  **Recent scans** on the job page, and compare the results of the last scans
  to find what changes.
- Edit the job to take the unstable port or target out of its scope.
- If the answers of a DNS name rotate, set **DNS comparison** to **Aggregate
  port and service surface** in the job editor.
- If one of the recent scans shows the results that you expect, open it and
  choose **Use as baseline**. Later scans are compared with it, so an unstable
  port is then reported as a change when it differs.

If three or more scans since the last complete one were incomplete, the job
page shows **Stalled** instead, because missing coverage must be resolved
first.

## Scan comparison

Each scan's detail says how the scan was compared with the job's baseline when
it finished. That description is recorded with the scan, so it stays the same
after the baseline is established, an incident is accepted, or the baseline is
reset.

- **Baseline sample:** the job was still learning its baseline, so there was
  nothing to compare the scan with. A successful scan counts as one of the
  job's baseline samples; an incomplete scan does not. Jobs created in the
  console learn from two samples by default, so their first scan is a baseline
  sample. Each scope change or baseline reset starts a new set of samples.
- **Established the baseline:** the scan was the sample that completed the
  baseline.
- **Changes recorded at scan time:** the scan was compared with the baseline
  that existed when it finished. Its changes are kept with it and are not
  recalculated later.
- **Not compared because it did not complete successfully:** the scan failed,
  timed out, or was canceled.
- **Not compared with the baseline:** the scan completed, but EdgeWatch kept
  its result without a comparison, for example because the job's security
  settings changed while it ran.

Scans recorded before v0.26.0 have no recorded comparison. When such a scan has
no changes recorded at scan time, its detail compares it with the current
baseline and reports the changes against the current baseline.
