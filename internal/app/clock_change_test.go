package app

import (
	"context"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
	"github.com/robfig/cron/v3"
)

// steppedClocks is a system clock that a test can move and a running-time
// clock that no such step moves. Both follow the clocks of the test process.
type steppedClocks struct {
	mu      sync.Mutex
	started time.Time
	offset  time.Duration
	// reads counts the readings of the running time. The daemon takes one in
	// each check of its schedules.
	reads atomic.Int64
}

// newSteppedClocks returns clocks whose system clock differs from time.Now by
// offset.
func newSteppedClocks(offset time.Duration) *steppedClocks {
	return &steppedClocks{started: time.Now(), offset: offset}
}

func (c *steppedClocks) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(c.offset)
}

func (c *steppedClocks) runningTime() time.Duration {
	c.reads.Add(1)
	return time.Since(c.started)
}

func (c *steppedClocks) step(by time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.offset += by
}

// waitForChecks waits until the daemon finished at least n more checks.
func (c *steppedClocks) waitForChecks(t *testing.T, n int64) {
	t.Helper()
	// The next check may have started already, and the last one may still run.
	want := c.reads.Load() + n + 2
	waitFor(t, "checks of the job schedules", func() bool { return c.reads.Load() >= want })
}

// setPlannedRuns gives every entry of c the planned time next. The scheduler
// library reads time.Now, which a test cannot move, and compares it with the
// planned times. So moving those has the same effect on the library as a step
// of the clock, and it leaves the timer that c already started alone, as a
// step does.
func setPlannedRuns(c *cron.Cron, next time.Time) {
	// The answer comes from the goroutine that uses the entries, which then
	// waits for its timer or for another call.
	c.Entries()
	field := reflect.ValueOf(c).Elem().FieldByName("entries")
	for _, entry := range *(*[]*cron.Entry)(unsafe.Pointer(field.UnsafeAddr())) {
		entry.Next = next
	}
}

// dailyAt returns the schedule that fires once a day at the time of at.
func dailyAt(at time.Time) string {
	return at.UTC().Format("4 15") + " * * *"
}

// startClockTestCron starts a scheduler with one job on the schedule spec, in
// UTC, and counts its runs.
func startClockTestCron(t *testing.T, a *App, spec string) (*cron.Cron, *atomic.Int64) {
	t.Helper()
	c := cron.New(cron.WithLogger(cronSlogLogger{logger: a.Logger}))
	a.installCron(c)
	var runs atomic.Int64
	id, err := c.AddFunc("CRON_TZ=UTC "+spec, func() { runs.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	a.entries["job"] = id
	c.Start()
	t.Cleanup(func() { <-c.Stop().Done() })
	return c, &runs
}

// The daemon starts a run that became due with a jump of the clock in its next
// check, and starts it once.
func TestDaemonStartsARunThatAClockJumpMadeDue(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	scans := &countingScanner{}
	var logs syncBuffer
	a, db := newLifecycleTestApp(t, scans, &logs)
	a.ReleaseChecker = nil
	a.scheduleCheckEvery = 5 * time.Millisecond
	clocks := newSteppedClocks(-8 * time.Hour)
	a.clock, a.runningTime = clocks.now, clocks.runningTime
	job := lifecycleJob("nightly")
	job.Schedule = dailyAt(time.Now().Add(12 * time.Hour))
	record, err := defaultTenant(db).CreateJob(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- a.Daemon(ctx) }()
	clocks.waitForChecks(t, 1)

	scheduler := func() (*cron.Cron, cron.EntryID) {
		a.scheduleMu.Lock()
		defer a.scheduleMu.Unlock()
		return a.cron, a.entries[record.ID]
	}
	c, entryID := scheduler()
	if entryID == 0 {
		t.Fatal("the job is not scheduled")
	}
	setPlannedRuns(c, time.Now().Add(-4*time.Hour))
	clocks.waitForChecks(t, 3)
	if runs := scans.calls.Load(); runs != 0 {
		t.Fatalf("the job ran %d times before the clock jumped", runs)
	}
	if strings.Contains(logs.String(), "the system clock changed") {
		t.Fatalf("a check without a jump reported one: %s", logs.String())
	}

	clocks.step(8 * time.Hour)
	waitFor(t, "the run that the jump made due", func() bool { return scans.calls.Load() > 0 })
	waitFor(t, "the end of that run", func() bool { return strings.Contains(logs.String(), "scan complete") })
	clocks.waitForChecks(t, 5)
	if runs := scans.calls.Load(); runs != 1 {
		t.Fatalf("the job ran %d times after the jump, want 1", runs)
	}
	if _, kept := scheduler(); kept != entryID {
		t.Fatalf("the jump replaced entry %d of the job with %d", entryID, kept)
	}
	if strings.Count(logs.String(), "the system clock changed") != 1 {
		t.Fatalf("want one report of the jump: %s", logs.String())
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// countingScanner counts its scans.
type countingScanner struct{ calls atomic.Int64 }

func (*countingScanner) Version(context.Context) string { return "counting" }
func (s *countingScanner) Scan(context.Context, config.Job) (model.Snapshot, error) {
	s.calls.Add(1)
	return model.Snapshot{}, nil
}

// A check that finds no jump, or only a small one, leaves the scheduler alone.
func TestFollowClockLeavesTheSchedulerAloneWithoutAJump(t *testing.T) {
	t.Parallel()
	var logs syncBuffer
	a := &App{Logger: slog.New(slog.NewTextHandler(&logs, nil))}
	system, running := time.Date(2026, 10, 1, 2, 0, 0, 0, time.UTC), time.Hour
	a.clock = func() time.Time { return system }
	a.runningTime = func() time.Duration { return running }
	c, _ := startClockTestCron(t, a, dailyAt(time.Now().Add(12*time.Hour)))
	first := a.readClocks()
	before, logged := c.Entries(), logs.String()

	system, running = system.Add(30*time.Second), running+30*time.Second
	last := a.followClock(c, first)
	system, running = system.Add(33*time.Second), running+30*time.Second
	last = a.followClock(c, last)
	if last != first {
		t.Fatalf("reading after checks without a jump = %+v, want %+v", last, first)
	}
	if after := c.Entries(); len(after) != 1 || after[0].ID != before[0].ID || !after[0].Next.Equal(before[0].Next) {
		t.Fatalf("entries = %+v, want %+v", after, before)
	}
	if logs.String() != logged {
		t.Fatalf("the scheduler was touched without a jump: %s", strings.TrimPrefix(logs.String(), logged))
	}

	// Small jumps add up, so they cannot delay a run for longer than the limit.
	system, running = system.Add(33*time.Second), running+30*time.Second
	if last = a.followClock(c, last); last == first || !strings.Contains(logs.String(), "change=6s") {
		t.Fatalf("two jumps of three seconds were not followed: %+v, %s", last, logs.String())
	}
}

// When the clock moves back by less than one interval of the schedule, the job
// does not repeat its last run. After a longer jump it follows its schedule
// from the new time, so it does not wait for a planned time that is far away,
// and an hourly job repeats the hours that came already.
func TestFollowClockAfterAJumpBack(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	// After the jump, the clock shows about half an hour before the first time
	// of either schedule.
	first := time.Now().Add(30 * time.Minute).Truncate(time.Minute)
	daily, hourly := dailyAt(first), first.UTC().Format("4")+" * * * *"
	for _, test := range []struct {
		name, schedule string
		planned, want  time.Time
		jump           time.Duration
	}{
		{name: "daily, some hours after a run", schedule: daily, planned: first.Add(day), want: first.Add(day), jump: -4 * time.Hour},
		{name: "daily, months", schedule: daily, planned: first.Add(300 * day), want: first, jump: -300 * day},
		{name: "hourly, less than an hour after a run", schedule: hourly, planned: first.Add(time.Hour), want: first.Add(time.Hour), jump: -45 * time.Minute},
		{name: "hourly, some hours", schedule: hourly, planned: first.Add(3 * time.Hour), want: first, jump: -150 * time.Minute},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			a := &App{Logger: slog.New(slog.DiscardHandler)}
			clocks := newSteppedClocks(-test.jump)
			a.clock, a.runningTime = clocks.now, clocks.runningTime
			c, runs := startClockTestCron(t, a, test.schedule)
			setPlannedRuns(c, test.planned)
			last := a.readClocks()
			clocks.step(test.jump)
			for range 2 {
				last = a.followClock(c, last)
			}
			entries := c.Entries()
			if len(entries) != 1 || !entries[0].Next.Equal(test.want) || entries[0].ID != a.entries["job"] {
				t.Fatalf("entries after the jump = %+v, want one planned for %s", entries, test.want)
			}
			entries[0].WrappedJob.Run()
			if got := runs.Load(); got != 1 {
				t.Fatalf("the job counted %d runs, want only the one that the test started", got)
			}
		})
	}
}

// Only a jump back makes a planned time later than the second time of its
// schedule. A schedule that does not fire again keeps the planned time.
func TestPlannedTooFar(t *testing.T) {
	t.Parallel()
	parse := func(spec string) cron.Schedule {
		schedule, err := config.ParseBackupSchedule(spec)
		if err != nil {
			t.Fatal(err)
		}
		return schedule
	}
	now := time.Date(2026, 10, 1, 2, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		schedule string
		next     time.Time
		want     bool
	}{
		{"0 3 * * *", now.Add(time.Hour), false},
		{"0 3 * * *", now.Add(25 * time.Hour), false},
		{"0 3 * * *", now.Add(49 * time.Hour), true},
		{"*/5 * * * *", now.Add(time.Hour), true},
		{"0 3 30 2 *", now.Add(9000 * time.Hour), false},
	} {
		if got := plannedTooFar(parse(test.schedule), test.next, now); got != test.want {
			t.Errorf("%s planned for %s at %s: too far = %t", test.schedule, test.next, now, got)
		}
	}
}
