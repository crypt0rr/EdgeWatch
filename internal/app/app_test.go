package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/model"
	"github.com/crypt0rr/edgewatch/internal/scanner"
	"github.com/crypt0rr/edgewatch/internal/store"
	"github.com/crypt0rr/edgewatch/internal/store/storetest"
	"github.com/robfig/cron/v3"
)

type schedulerFake struct{}

func (schedulerFake) Version(context.Context) string { return "fake" }
func (schedulerFake) Scan(context.Context, config.Job) (model.Snapshot, error) {
	return model.Snapshot{}, nil
}

type failingScanner struct{ err error }

func (s failingScanner) Version(context.Context) string { return "failing" }
func (s failingScanner) Scan(context.Context, config.Job) (model.Snapshot, error) {
	return model.Snapshot{}, s.err
}

type deadlineScanner struct{}

func (deadlineScanner) Version(context.Context) string { return "deadline" }
func (deadlineScanner) Scan(ctx context.Context, _ config.Job) (model.Snapshot, error) {
	<-ctx.Done()
	return model.Snapshot{}, ctx.Err()
}

type resumableTestScanner struct {
	mu    sync.Mutex
	calls map[int]int
	// timesOut makes the first call for the second unit report a timeout at
	// once, so that a test needs no short timeout that a busy machine also
	// exceeds in the other calls. Otherwise that call waits for its context.
	timesOut bool
}

func (s *resumableTestScanner) Version(context.Context) string { return "resumable-test" }
func (s *resumableTestScanner) Scan(context.Context, config.Job) (model.Snapshot, error) {
	return model.Snapshot{}, errors.New("ordinary scan path should not be used")
}
func (s *resumableTestScanner) Plan(context.Context, config.Job) (scanner.WorkPlan, error) {
	return scanner.WorkPlan{CreatedAt: time.Now().UTC(), Scopes: []model.Scope{{Target: "192.0.2.1", Protocol: "tcp", Ports: "1-2"}}, Units: []scanner.WorkUnit{
		{Sequence: 0, Protocol: "tcp", Family: 4, Targets: []scanner.ResolvedTarget{{Name: "192.0.2.1", ConfiguredTarget: "192.0.2.1", Addresses: []string{"192.0.2.1"}}}, Addresses: []string{"192.0.2.1"}, Ports: "1", PortCount: 1, Probes: 1},
		{Sequence: 1, Protocol: "tcp", Family: 4, Targets: []scanner.ResolvedTarget{{Name: "192.0.2.1", ConfiguredTarget: "192.0.2.1", Addresses: []string{"192.0.2.1"}}}, Addresses: []string{"192.0.2.1"}, Ports: "2", PortCount: 1, Probes: 1},
	}, TotalUnits: 2, TotalProbes: 2, Job: config.Job{}}, nil
}
func (s *resumableTestScanner) ScanWorkUnit(ctx context.Context, _ config.Job, unit scanner.WorkUnit, _ scanner.ProgressReporter) (model.Snapshot, error) {
	s.mu.Lock()
	if s.calls == nil {
		s.calls = map[int]int{}
	}
	s.calls[unit.Sequence]++
	call := s.calls[unit.Sequence]
	s.mu.Unlock()
	if unit.Sequence == 1 && call == 1 {
		if s.timesOut {
			if _, ok := ctx.Deadline(); !ok {
				return model.Snapshot{}, errors.New("the work unit runs without a deadline")
			}
			return model.Snapshot{}, context.DeadlineExceeded
		}
		<-ctx.Done()
		return model.Snapshot{}, ctx.Err()
	}
	return model.Snapshot{Units: []model.Unit{{Target: "192.0.2.1", Protocol: unit.Protocol, Addresses: unit.Addresses, Ports: []model.PortState{{Port: unit.PortCount, State: "open"}}}}}, nil
}

func TestNewFreezesLegacyNotificationSelections(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	legacy := config.NormalizeJob(config.Job{
		Name:     "legacy-routing",
		Schedule: "0 * * * *",
		Timezone: "UTC",
		Targets:  []string{"127.0.0.1"},
		TCP:      &config.Protocol{Ports: "1", Mode: "connect"},
		Timeout:  config.Duration(time.Minute),
		Timing:   "balanced",
	})
	legacyRecord, err := defaultTenant(s).CreateJob(ctx, legacy)
	if err != nil {
		t.Fatal(err)
	}
	silent := legacy
	silent.Name = "silent-routing"
	silent.NotificationDestinations = []string{}
	silentRecord, err := defaultTenant(s).CreateJob(ctx, silent)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Version: 1, Database: s.Path, Retention: config.Duration(24 * time.Hour),
		Scheduler:     config.Scheduler{MaxConcurrent: 1},
		Web:           config.Web{Listen: "127.0.0.1:8080"},
		Notifications: config.Notifications{URLs: []string{"generic://localhost/deployment?disabletls=yes&template=json"}},
	}
	if _, err := New(cfg, s, "missing-nmap", slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}

	storedLegacy, err := defaultTenant(s).GetJob(ctx, legacyRecord.ID)
	if err != nil {
		t.Fatal(err)
	}
	if storedLegacy.Revision != legacyRecord.Revision+1 || storedLegacy.Job.NotificationDestinations == nil || len(storedLegacy.Job.NotificationDestinations) != 1 || !strings.HasPrefix(storedLegacy.Job.NotificationDestinations[0], "file:") {
		t.Fatalf("legacy job after startup freeze = %#v, want one deployment selector at revision 2", storedLegacy)
	}
	storedSilent, err := defaultTenant(s).GetJob(ctx, silentRecord.ID)
	if err != nil {
		t.Fatal(err)
	}
	if storedSilent.Revision != silentRecord.Revision || storedSilent.Job.NotificationDestinations == nil || len(storedSilent.Job.NotificationDestinations) != 0 {
		t.Fatalf("explicit silent job changed during startup freeze = %#v", storedSilent)
	}
}

type blockingScanner struct {
	started chan struct{}
	release chan struct{}
}

type progressBlockingScanner struct {
	started chan struct{}
}

func (s *progressBlockingScanner) Version(context.Context) string { return "progress" }
func (s *progressBlockingScanner) Scan(ctx context.Context, job config.Job) (model.Snapshot, error) {
	return s.ScanWithProgress(ctx, job, nil)
}
func (s *progressBlockingScanner) ScanWithProgress(ctx context.Context, _ config.Job, report scanner.ProgressReporter) (model.Snapshot, error) {
	if report != nil {
		report(scanner.Progress{TotalProbes: 2, TotalInvocations: 1, Phase: "scanning"})
	}
	close(s.started)
	<-ctx.Done()
	return model.Snapshot{}, ctx.Err()
}

func (s *blockingScanner) Version(context.Context) string { return "blocking" }
func (s *blockingScanner) Scan(ctx context.Context, _ config.Job) (model.Snapshot, error) {
	close(s.started)
	select {
	case <-s.release:
		return model.Snapshot{}, nil
	case <-ctx.Done():
		return model.Snapshot{}, ctx.Err()
	}
}

type releaseOnlyScanner struct {
	started chan struct{}
	release chan struct{}
}

func TestScanWorkBudgetIsCheckedBeforeLease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := &config.Config{Version: 1, Database: "test", Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1, MaxProbeCount: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
	a, err := New(cfg, s, "missing", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	record, err := defaultTenant(s).CreateJob(ctx, config.NormalizeJob(config.Job{Name: "budget", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"}, TCP: &config.Protocol{Ports: "1-2", Mode: "connect"}, Timeout: config.Duration(time.Minute), Timing: "balanced"}))
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = a.RunJobRecord(ctx, record)
	var budgetErr *ScanWorkBudgetError
	if !errors.As(err, &budgetErr) {
		t.Fatalf("expected budget error, got %v", err)
	}
	active, err := defaultTenant(s).JobActive(ctx, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if active {
		t.Fatal("budget rejection acquired a lease")
	}
	if _, err := defaultTenant(s).ListJobScans(ctx, record.ID, 10); err != nil {
		t.Fatal(err)
	}
}

func TestResumableScanCheckpointsTimeoutAndRecovers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := &config.Config{Version: 1, Database: "test", Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
	a, err := New(cfg, s, "missing", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	a.Scanner = &resumableTestScanner{timesOut: true}
	record, err := defaultTenant(s).CreateJob(ctx, config.NormalizeJob(config.Job{Name: "broad", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"192.0.2.1"}, TCP: &config.Protocol{Ports: "1-2", Mode: "syn"}, Timeout: config.Duration(time.Minute), ResumeWindow: config.Duration(time.Hour)}))
	if err != nil {
		t.Fatal(err)
	}
	first, events, firstErr := a.RunJobRecord(ctx, record)
	if firstErr == nil || first.Status != "timed_out" || !first.Resumable || first.CycleStatus != "paused" {
		t.Fatalf("first resumable attempt = %#v, events=%#v, err=%v", first, events, firstErr)
	}
	cycle, err := defaultTenant(s).GetActiveScanCycle(ctx, record.ID)
	if err != nil || cycle.Status != "paused" || cycle.CompletedUnits != 1 {
		t.Fatalf("paused cycle = %#v, %v", cycle, err)
	}
	state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.Baseline != nil || len(state.Incidents) != 0 {
		t.Fatalf("partial cycle changed comparison state: %#v", state)
	}
	second, events, secondErr := a.RunJobRecord(ctx, record)
	if secondErr != nil || second.Status != "success" || second.CycleStatus != "completed" || second.CompletedUnits != 2 {
		t.Fatalf("recovered attempt = %#v, events=%#v, err=%v", second, events, secondErr)
	}
	state, err = defaultTenant(s).RuntimeState(ctx, record.ID)
	if err != nil || state.Baseline == nil {
		t.Fatalf("completed cycle did not establish baseline: %#v, %v", state, err)
	}
	var paused, recovered bool
	for _, event := range events {
		if event.Type == "scan-recovered" {
			recovered = true
		}
		if event.Type == "scan-paused" {
			paused = true
		}
	}
	if !recovered || paused {
		t.Fatalf("second attempt events = %#v", events)
	}
}

func TestExpiredResumableCycleProducesFailureBeforeFreshCycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := &config.Config{Version: 1, Database: "test", Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
	a, err := New(cfg, s, "missing", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	probe := &resumableTestScanner{}
	a.Scanner = probe
	record, err := defaultTenant(s).CreateJob(ctx, config.NormalizeJob(config.Job{Name: "expired", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"192.0.2.1"}, TCP: &config.Protocol{Ports: "1-2", Mode: "syn"}, Timeout: config.Duration(time.Minute), ResumeWindow: config.Duration(time.Hour)}))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := probe.Plan(ctx, record.Job)
	if err != nil {
		t.Fatal(err)
	}
	cycle, err := s.System().CreateScanCycle(ctx, store.ScanCycleRecord{JobID: record.ID, Job: record.Job.Name, JobRevision: record.Revision, ConfigHash: record.Job.SecurityHash(), ExecutionHash: record.Job.ExecutionHash(), Plan: plan, ExpiresAt: time.Now().UTC().Add(-time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	// The expired cycle is reported as a failed attempt. It is not silently
	// replaced in the same trigger, so the next schedule/manual run starts the
	// fresh cycle explicitly.
	scan, events, runErr := a.runJobRecord(ctx, record, false)
	if runErr == nil || scan.Status != "timed_out" || scan.CycleID != cycle.ID || scan.CycleStatus != "expired" {
		t.Fatalf("expired cycle = %#v events=%#v err=%v", scan, events, runErr)
	}
	if len(events) != 1 || events[0].Type != "scan-failure" {
		t.Fatalf("expired cycle events = %#v", events)
	}
	if _, err := defaultTenant(s).GetActiveScanCycle(ctx, record.ID); !errors.Is(err, store.ErrNoScanCycle) {
		t.Fatalf("expired cycle remained active: %v", err)
	}
	// A later trigger creates a new cycle after the expiry failure has been
	// persisted. The fake scanner completes it deterministically.
	probe.mu.Lock()
	probe.calls = map[int]int{1: 1}
	probe.mu.Unlock()
	second, _, secondErr := a.RunJobRecord(ctx, record)
	if secondErr != nil || second.Status != "success" || second.CycleID == cycle.ID {
		t.Fatalf("fresh cycle = %#v err=%v", second, secondErr)
	}
}

func TestCompletedCycleWithoutScanIsRecovered(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := &config.Config{Version: 1, Database: "test", Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
	a, err := New(cfg, s, "missing", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	probe := &resumableTestScanner{}
	a.Scanner = probe
	record, err := defaultTenant(s).CreateJob(ctx, config.NormalizeJob(config.Job{Name: "promote", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"192.0.2.1"}, TCP: &config.Protocol{Ports: "1-2", Mode: "syn"}, Timeout: config.Duration(time.Minute), ResumeWindow: config.Duration(time.Hour)}))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := probe.Plan(ctx, record.Job)
	if err != nil {
		t.Fatal(err)
	}
	cycle, err := s.System().CreateScanCycle(ctx, store.ScanCycleRecord{JobID: record.ID, Job: record.Job.Name, JobRevision: record.Revision, ConfigHash: record.Job.SecurityHash(), ExecutionHash: record.Job.ExecutionHash(), Plan: plan})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.System().StartScanCycleAttempt(ctx, cycle.ID); err != nil {
		t.Fatal(err)
	}
	for _, unit := range plan.Units {
		claimed, claimErr := s.System().ClaimScanCycleUnit(ctx, cycle.ID, unit.Sequence)
		if claimErr != nil {
			t.Fatal(claimErr)
		}
		if err := s.System().CompleteScanCycleUnit(ctx, cycle.ID, claimed.Sequence, model.Snapshot{Units: []model.Unit{{Target: "192.0.2.1", Protocol: "tcp", Ports: []model.PortState{{Port: claimed.Unit.PortCount, State: "open"}}}}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.System().CompleteScanCycle(ctx, cycle.ID); err != nil {
		t.Fatal(err)
	}

	scan, events, runErr := a.RunJobRecord(ctx, record)
	if runErr != nil || scan.Status != "success" || scan.CycleID != cycle.ID || scan.CycleStatus != "completed" {
		t.Fatalf("recovered cycle = %#v events=%#v err=%v", scan, events, runErr)
	}
	rows, err := defaultTenant(s).ListJobScans(ctx, record.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Status != "success" || rows[0].CycleID != cycle.ID {
		t.Fatalf("recovered scan history = %#v", rows)
	}
}

func (s *releaseOnlyScanner) Version(context.Context) string { return "release-only" }
func (s *releaseOnlyScanner) Scan(context.Context, config.Job) (model.Snapshot, error) {
	close(s.started)
	<-s.release
	return model.Snapshot{}, nil
}

func TestStopRunWaitsForManualManagedRun(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := &config.Config{Version: 1, Database: "test", Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
	a, err := New(cfg, s, "missing", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	blocking := &releaseOnlyScanner{started: make(chan struct{}), release: make(chan struct{})}
	a.Scanner = blocking
	record, err := defaultTenant(s).CreateJob(ctx, config.NormalizeJob(config.Job{Name: "shutdown", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"}, TCP: &config.Protocol{Ports: "1", Mode: "connect"}, Timeout: config.Duration(time.Minute), Timing: "balanced"}))
	if err != nil {
		t.Fatal(err)
	}
	if _, owned := a.BeginRun(ctx); !owned {
		t.Fatal("expected test to own the run context")
	}
	completed := make(chan error, 1)
	if err := a.StartManagedRun(defaultTenant(a.Store), record.ID, func(_ model.Scan, _ []model.Event, runErr error) { completed <- runErr }); err != nil {
		t.Fatal(err)
	}
	select {
	case <-blocking.started:
	case <-time.After(20 * time.Second):
		t.Fatal("manual scan did not start")
	}
	stopped := make(chan struct{})
	go func() {
		a.StopRun()
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Fatal("shutdown returned before the manual scan finished")
	case <-time.After(100 * time.Millisecond):
	}
	close(blocking.release)
	select {
	case <-stopped:
	case <-time.After(20 * time.Second):
		t.Fatal("shutdown did not wait for the manual scan")
	}
	select {
	case runErr := <-completed:
		if runErr != nil {
			t.Fatalf("manual scan failed: %v", runErr)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("manual scan callback did not run")
	}
	scans, err := defaultTenant(s).ListJobScans(ctx, record.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(scans) != 1 || scans[0].Status != "success" {
		t.Fatalf("manual scan was not persisted before shutdown: %#v", scans)
	}
}

type panicScanner struct{ started chan struct{} }

func (s panicScanner) Version(context.Context) string { return "panic" }
func (s panicScanner) Scan(context.Context, config.Job) (model.Snapshot, error) {
	close(s.started)
	panic("scanner defect")
}

func newManagedRunTestApp(t *testing.T, scan Scanner) (*App, *store.Store, store.JobRecord) {
	t.Helper()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	cfg := &config.Config{Version: 1, Database: s.Path, Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
	a, err := New(cfg, s, "missing", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	a.Scanner = scan
	record, err := defaultTenant(s).CreateJob(context.Background(), config.NormalizeJob(config.Job{Name: "scan-now", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"}, TCP: &config.Protocol{Ports: "1", Mode: "connect"}, Timeout: config.Duration(time.Minute), Timing: "balanced"}))
	if err != nil {
		t.Fatal(err)
	}
	return a, s, record
}

// The console re-enables Scan now when the completion callback broadcasts
// scan.completed, so the finished run must release its reservation before
// that callback runs. Otherwise the next manual run is refused as busy.
func TestStartManagedRunAcceptsNextRunFromCompletionCallback(t *testing.T) {
	t.Parallel()
	a, s, record := newManagedRunTestApp(t, schedulerFake{})
	firstErr := make(chan error, 1)
	restartErr := make(chan error, 1)
	secondErr := make(chan error, 1)
	if err := a.StartManagedRun(defaultTenant(a.Store), record.ID, func(_ model.Scan, _ []model.Event, runErr error) {
		firstErr <- runErr
		restartErr <- a.StartManagedRun(defaultTenant(a.Store), record.ID, func(_ model.Scan, _ []model.Event, runErr error) { secondErr <- runErr })
	}); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		name string
		ch   chan error
	}{{"first run", firstErr}, {"Scan now from the completion callback", restartErr}, {"second run", secondErr}} {
		select {
		case err := <-step.ch:
			if err != nil {
				t.Fatalf("%s: %v", step.name, err)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("%s did not finish", step.name)
		}
	}
	a.StopRun()
	scans, err := defaultTenant(s).ListJobScans(context.Background(), record.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(scans) != 2 {
		t.Fatalf("managed scans = %d, want both runs persisted", len(scans))
	}
}

// Once a run has released its reservation, a newer run may hold the job. The
// earlier run's goroutine must never remove that newer reservation, neither
// before its completion callback nor when it returns.
func TestManagedRunReleaseKeepsNewerReservation(t *testing.T) {
	t.Parallel()
	blocking := &releaseOnlyScanner{started: make(chan struct{}), release: make(chan struct{})}
	a, _, record := newManagedRunTestApp(t, blocking)
	seen := make(chan any, 1)
	if err := a.StartManagedRun(defaultTenant(a.Store), record.ID, func(model.Scan, []model.Event, error) {
		value, _ := a.runs.reservationOf(record.ID)
		seen <- value
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-blocking.started:
	case <-time.After(20 * time.Second):
		t.Fatal("managed scan did not start")
	}
	a.runs.replaceReservation(record.ID, "newer-reservation")
	close(blocking.release)
	select {
	case value := <-seen:
		if value != "newer-reservation" {
			t.Fatalf("reservation during completion callback = %v, want the newer reservation", value)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("completion callback did not run")
	}
	// StopRun waits for the earlier goroutine, including its deferred release.
	a.StopRun()
	if value, ok := a.runs.reservationOf(record.ID); !ok || value != "newer-reservation" {
		t.Fatalf("reservation after the earlier run returned = %v, %v; want the newer reservation", value, ok)
	}
}

// A defect that panics before the run returns must still release the
// reservation, so the job does not stay busy until the process restarts.
func TestManagedRunReleasesReservationAfterPanic(t *testing.T) {
	t.Parallel()
	panicking := panicScanner{started: make(chan struct{})}
	a, _, record := newManagedRunTestApp(t, panicking)
	if err := a.StartManagedRun(defaultTenant(a.Store), record.ID, func(model.Scan, []model.Event, error) {
		t.Error("completion callback ran after a panic")
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-panicking.started:
	case <-time.After(20 * time.Second):
		t.Fatal("managed scan did not start")
	}
	a.StopRun()
	if value, ok := a.runs.reservationOf(record.ID); ok {
		t.Fatalf("reservation after a panicking run = %v, want released", value)
	}
}

func TestDaemonReturnsWhenLeaseIsLost(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := &config.Config{Version: 1, Database: "test", Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
	a, err := New(cfg, s, "missing", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	a.heartbeatInterval = 10 * time.Millisecond
	done := make(chan error, 1)
	go func() { done <- a.Daemon(ctx) }()
	deadline := time.Now().Add(20 * time.Second)
	for {
		var owner string
		if scanErr := s.DB.QueryRowContext(ctx, `SELECT owner FROM daemon_lease WHERE id=1`).Scan(&owner); scanErr == nil && owner != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("daemon did not acquire its lease")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE daemon_lease SET owner='other' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "daemon lease lost") {
			t.Fatalf("daemon returned unexpected error: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("daemon did not return after losing its lease")
	}
}

func TestDaemonStopsSharedManagedRunWhenLeaseIsLost(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := &config.Config{Version: 1, Database: "test", Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
	a, err := New(cfg, s, "missing", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	a.heartbeatInterval = 10 * time.Millisecond
	scanner := &blockingScanner{started: make(chan struct{}), release: make(chan struct{})}
	a.Scanner = scanner
	record, err := defaultTenant(s).CreateJob(ctx, config.NormalizeJob(config.Job{
		Name: "shared-lease-loss-shutdown", Schedule: "0 * * * *", Timezone: "UTC",
		Targets: []string{"127.0.0.1"}, TCP: &config.Protocol{Ports: "1", Mode: "connect"},
		Timeout: config.Duration(time.Minute), Timing: "balanced",
	}))
	if err != nil {
		t.Fatal(err)
	}
	boundCtx, owned := a.BeginRun(ctx)
	if !owned {
		t.Fatal("expected test to own the shared run context")
	}
	done := make(chan error, 1)
	go func() { done <- a.Daemon(boundCtx) }()
	deadline := time.Now().Add(20 * time.Second)
	for {
		var owner string
		if scanErr := s.DB.QueryRowContext(ctx, `SELECT owner FROM daemon_lease WHERE id=1`).Scan(&owner); scanErr == nil && owner != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("daemon did not acquire its lease")
		}
		time.Sleep(5 * time.Millisecond)
	}
	completed := make(chan error, 1)
	if err := a.StartManagedRun(defaultTenant(a.Store), record.ID, func(_ model.Scan, _ []model.Event, runErr error) { completed <- runErr }); err != nil {
		t.Fatal(err)
	}
	select {
	case <-scanner.started:
	case <-time.After(20 * time.Second):
		t.Fatal("managed scan did not start")
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE daemon_lease SET owner='other' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "daemon lease lost") {
			t.Fatalf("daemon returned unexpected error: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("daemon did not stop the shared managed run after losing its lease")
	}
	select {
	case <-completed:
	case <-time.After(20 * time.Second):
		t.Fatal("managed scan callback did not run after daemon shutdown")
	}
	var owner string
	if err := s.DB.QueryRowContext(ctx, `SELECT owner FROM daemon_lease WHERE id=1`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	if owner != "other" {
		t.Fatalf("daemon shutdown released another owner's lease: %q", owner)
	}
}

func TestDaemonStartupPreservesLiveJobLease(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now().UTC()
	if err := s.System().AcquireJobLease(ctx, "job", "cli-scan", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Version: 1, Database: "test", Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
	a, err := New(cfg, s, "missing", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	a.heartbeatInterval = 10 * time.Millisecond
	done := make(chan error, 1)
	go func() { done <- a.Daemon(ctx) }()
	deadline := time.Now().Add(20 * time.Second)
	for {
		var owner string
		if scanErr := s.DB.QueryRowContext(ctx, `SELECT owner FROM daemon_lease WHERE id=1`).Scan(&owner); scanErr == nil && owner != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("daemon did not acquire its lease")
		}
		time.Sleep(5 * time.Millisecond)
	}
	var owner string
	var expiresAt string
	if err := s.DB.QueryRowContext(ctx, `SELECT owner,expires_at FROM job_leases WHERE job=?`, "job").Scan(&owner, &expiresAt); err != nil {
		t.Fatal(err)
	}
	if owner != "cli-scan" {
		t.Fatalf("daemon startup replaced live job lease owner %q", owner)
	}
	if expiresAt == "" {
		t.Fatal("daemon startup removed job lease expiry")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("daemon returned unexpected error: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("daemon did not stop after cancellation")
	}
}

func TestManagedScanLeaseBlocksScopeEditUntilScanCompletes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := &config.Config{Version: 1, Database: "test", Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
	a, err := New(cfg, s, "missing", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	blocking := &blockingScanner{started: make(chan struct{}), release: make(chan struct{})}
	a.Scanner = blocking
	record, err := defaultTenant(s).CreateJob(ctx, config.NormalizeJob(config.Job{Name: "locked", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"}, TCP: &config.Protocol{Ports: "1", Mode: "connect"}, Timeout: config.Duration(time.Minute), Timing: "balanced"}))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, runErr := a.RunJobRecord(ctx, record)
		done <- runErr
	}()
	select {
	case <-blocking.started:
	case <-time.After(20 * time.Second):
		t.Fatal("scan did not start")
	}
	changed := record.Job
	changed.Targets = []string{"127.0.0.2"}
	if _, _, updateErr := defaultTenant(s).UpdateJob(ctx, record.ID, record.Revision, changed, true, false, true); !errors.Is(updateErr, store.ErrJobScanActive) {
		t.Fatalf("scope edit was allowed during active scan: %v", updateErr)
	}
	close(blocking.release)
	select {
	case runErr := <-done:
		if runErr != nil {
			t.Fatalf("scan failed: %v", runErr)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("scan did not complete")
	}
}

func TestActiveScansReportsInFlightManagedScan(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := &config.Config{Version: 1, Database: "test", Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
	a, err := New(cfg, s, "missing", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	blocking := &blockingScanner{started: make(chan struct{}), release: make(chan struct{})}
	a.Scanner = blocking
	record, err := defaultTenant(s).CreateJob(ctx, config.NormalizeJob(config.Job{Name: "active", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"}, TCP: &config.Protocol{Ports: "1", Mode: "connect"}, Timeout: config.Duration(time.Minute), Timing: "balanced"}))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, runErr := a.RunJobRecord(ctx, record)
		done <- runErr
	}()
	select {
	case <-blocking.started:
	case <-time.After(20 * time.Second):
		t.Fatal("scan did not start")
	}
	active := a.ActiveScans(store.DefaultTenantScope())
	if len(active) != 1 || active[0].ID == "" || active[0].JobID != record.ID || active[0].Job != record.Job.Name {
		t.Fatalf("unexpected active scan snapshot: %#v", active)
	}
	close(blocking.release)
	select {
	case runErr := <-done:
		if runErr != nil {
			t.Fatalf("scan failed: %v", runErr)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("scan did not complete")
	}
	if active := a.ActiveScans(store.DefaultTenantScope()); len(active) != 0 {
		t.Fatalf("completed scan remained active: %#v", active)
	}
}

func TestHighCostManagedScanReportsProgressAndCanBeCanceled(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := &config.Config{Version: 1, Database: "test", Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1, MaxProbeCount: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
	a, err := New(cfg, s, "missing", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	blocking := &progressBlockingScanner{started: make(chan struct{})}
	a.Scanner = blocking
	record, err := defaultTenant(s).CreateJob(ctx, config.NormalizeJob(config.Job{Name: "high-cost", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"}, TCP: &config.Protocol{Ports: "1-2", Mode: "connect"}, Timeout: config.Duration(time.Minute), Timing: "balanced", AllowHighCost: true}))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var scan model.Scan
	go func() {
		scan, _, _ = a.RunJobRecord(ctx, record)
		close(done)
	}()
	select {
	case <-blocking.started:
	case <-time.After(20 * time.Second):
		t.Fatal("high-cost scan did not start")
	}
	active := a.ActiveScans(store.DefaultTenantScope())
	if len(active) != 1 || active[0].TotalProbes != 2 || active[0].ProgressPercent != 0 || active[0].Phase != "scanning" {
		t.Fatalf("unexpected progress snapshot: %#v", active)
	}
	if err := a.CancelScan(store.DefaultTenantScope(), active[0].ID); err != nil {
		t.Fatalf("cancel scan: %v", err)
	}
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("canceled scan did not finish")
	}
	if scan.Status != "canceled" || scan.Error != "scan canceled" {
		t.Fatalf("unexpected canceled scan: %#v", scan)
	}
	state, err := defaultTenant(s).RuntimeState(ctx, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.Baseline != nil || state.CandidateCount != 0 || len(state.Incidents) != 0 {
		t.Fatalf("canceled scan mutated baseline state: %#v", state)
	}
	if active := a.ActiveScans(store.DefaultTenantScope()); len(active) != 0 {
		t.Fatalf("canceled scan remained active: %#v", active)
	}
}

func TestManagedTerminalOutcomesQueueNotifications(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := &config.Config{
		Version:   1,
		Database:  "test",
		Retention: config.Duration(24 * time.Hour),
		Scheduler: config.Scheduler{MaxConcurrent: 1},
		Web:       config.Web{Listen: "127.0.0.1:8080"},
		Notifications: config.Notifications{URLs: []string{
			"generic://localhost/edgewatch?disabletls=yes&template=json",
		}},
	}
	a, err := New(cfg, s, "missing", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	job := config.NormalizeJob(config.Job{
		Name: "terminal-outcomes", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"},
		TCP: &config.Protocol{Ports: "1", Mode: "connect"}, Timing: "balanced", Timeout: config.Duration(time.Minute),
		Baseline: config.Baseline{Samples: 1}, Change: config.Change{Confirmations: 1},
	})
	record, err := defaultTenant(s).CreateJob(ctx, job)
	if err != nil {
		t.Fatal(err)
	}

	a.Scanner = failingScanner{err: errors.New("network unavailable")}
	failed, events, runErr := a.RunJobRecord(ctx, record)
	if runErr == nil || failed.Status != "failed" || len(events) != 1 || events[0].Type != "scan-failure" {
		t.Fatalf("failed run = scan=%#v events=%#v err=%v", failed, events, runErr)
	}

	blocking := &blockingScanner{started: make(chan struct{}), release: make(chan struct{})}
	a.Scanner = blocking
	canceledDone := make(chan struct{})
	var canceled model.Scan
	var canceledEvents []model.Event
	var canceledErr error
	go func() {
		canceled, canceledEvents, canceledErr = a.RunJobRecord(ctx, record)
		close(canceledDone)
	}()
	select {
	case <-blocking.started:
	case <-time.After(20 * time.Second):
		t.Fatal("cancellable scan did not start")
	}
	active := a.ActiveScans(store.DefaultTenantScope())
	if len(active) != 1 {
		t.Fatalf("active scans = %#v", active)
	}
	if err := a.CancelScan(store.DefaultTenantScope(), active[0].ID); err != nil {
		t.Fatal(err)
	}
	select {
	case <-canceledDone:
	case <-time.After(20 * time.Second):
		t.Fatal("canceled scan did not finish")
	}
	if !errors.Is(canceledErr, context.Canceled) || canceled.Status != "canceled" || len(canceledEvents) != 1 || canceledEvents[0].Type != "scan-canceled" {
		t.Fatalf("canceled run = scan=%#v events=%#v err=%v", canceled, canceledEvents, canceledErr)
	}

	rows, err := s.DB.QueryContext(ctx, `SELECT payload_json FROM outbox ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var types []string
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var event model.Event
		if err := json.Unmarshal(raw, &event); err != nil {
			t.Fatal(err)
		}
		types = append(types, event.Type)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(types) != 2 || types[0] != "scan-failure" || types[1] != "scan-canceled" {
		t.Fatalf("terminal outcome notifications = %v", types)
	}
}

func TestManagedRunQueuesOnlyJobSelectedNotifications(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := &config.Config{
		Version:   1,
		Database:  "test",
		Retention: config.Duration(24 * time.Hour),
		Scheduler: config.Scheduler{MaxConcurrent: 1},
		Web:       config.Web{Listen: "127.0.0.1:8080"},
		Notifications: config.Notifications{URLs: []string{
			"generic://localhost/deployment?disabletls=yes&template=json",
		}},
	}
	a, err := New(cfg, s, "missing", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	managed, err := a.Notifier.Tenant(defaultTenant(s)).CreateManagedWithAudit(ctx, "Operations", "generic://localhost/managed?disabletls=yes&template=json", true, store.AuditEntry{})
	if err != nil {
		t.Fatal(err)
	}
	job := config.NormalizeJob(config.Job{
		Name: "selected-notifications", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"},
		TCP: &config.Protocol{Ports: "1", Mode: "connect"}, Timing: "balanced", Timeout: config.Duration(time.Minute),
		Baseline: config.Baseline{Samples: 1}, Change: config.Change{Confirmations: 1},
		NotificationDestinations: []string{managed.ID},
	})
	record, err := defaultTenant(s).CreateJob(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	a.Scanner = failingScanner{err: errors.New("selected notification test")}
	if _, _, runErr := a.RunJobRecord(ctx, record); runErr == nil {
		t.Fatal("failed scan unexpectedly succeeded")
	}
	var count int
	if err := s.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("outbox rows = %d, want only the selected destination", count)
	}
	var destination string
	if err := s.DB.QueryRowContext(ctx, `SELECT destination FROM outbox`).Scan(&destination); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(destination, "managed:"+managed.ID+":") {
		t.Fatalf("queued destination = %q, want managed revision", destination)
	}
}

func TestManagedTimeoutIsPersistedAsDistinctTerminalStatus(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := &config.Config{Version: 1, Database: "test", Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
	a, err := New(cfg, s, "missing", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	a.Scanner = deadlineScanner{}
	job := config.NormalizeJob(config.Job{
		Name: "timeout", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"},
		TCP: &config.Protocol{Ports: "1", Mode: "connect"}, Timing: "balanced", Timeout: config.Duration(time.Second),
		Baseline: config.Baseline{Samples: 1}, Change: config.Change{Confirmations: 1},
	})
	record, err := defaultTenant(s).CreateJob(ctx, job)
	if err != nil {
		t.Fatal(err)
	}
	scan, events, runErr := a.RunJobRecord(ctx, record)
	if !errors.Is(runErr, context.DeadlineExceeded) || scan.Status != "timed_out" || scan.Error != "scan timed out" {
		t.Fatalf("timeout run = scan=%#v events=%#v err=%v", scan, events, runErr)
	}
	if len(events) != 1 || events[0].Type != "scan-failure" || !strings.Contains(events[0].Message, "Scan timed out") {
		t.Fatalf("timeout event = %#v", events)
	}
	stored, err := defaultTenant(s).ListJobScans(ctx, record.ID, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 || stored[0].Status != "timed_out" {
		t.Fatalf("stored timeout = %#v", stored)
	}
}

func TestManagedSchedulerReconcilesCreateUpdateAndArchive(t *testing.T) {
	t.Parallel()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := &config.Config{Version: 1, Database: "test", Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
	a, err := New(cfg, s, "missing", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	a.Scanner = schedulerFake{}
	c := cron.New(cron.WithParser(cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow)))
	a.installCron(c)
	job := config.NormalizeJob(config.Job{Name: "hourly", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"}, TCP: &config.Protocol{Ports: "1", Mode: "connect"}, Timeout: config.Duration(time.Minute), Timing: "balanced"})
	record, err := defaultTenant(s).CreateJob(context.Background(), job)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.reconcileSchedules(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if len(a.entries) != 1 {
		t.Fatalf("entries after create: %d", len(a.entries))
	}
	entryBeforeUpdate := a.entries[record.ID]
	if err := a.reconcileSchedules(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if a.entries[record.ID] != entryBeforeUpdate {
		t.Fatalf("unchanged reconciliation replaced cron entry %d with %d", entryBeforeUpdate, a.entries[record.ID])
	}
	updated := record.Job
	updated.Schedule = "15 * * * *"
	if _, _, err := defaultTenant(s).UpdateJob(context.Background(), record.ID, record.Revision, updated, true, false, false); err != nil {
		t.Fatal(err)
	}
	if err := a.reconcileSchedules(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if len(a.entries) != 1 {
		t.Fatalf("entries after update: %d", len(a.entries))
	}
	if err := defaultTenant(s).SetJobArchived(context.Background(), record.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := a.reconcileSchedules(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if len(a.entries) != 0 {
		t.Fatalf("entries after archive: %d", len(a.entries))
	}
}

func TestManagedSchedulerContinuesPastUnreadableJobDefinitions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newTwoTenants(t, schedulerFake{}, lifecycleJob)
	archived, err := f.db.Tenant(f.a).CreateJob(ctx, lifecycleJob("archived-corrupt"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.DB.ExecContext(ctx, `UPDATE jobs SET enabled=0,archived=1,definition_json=? WHERE id=? AND tenant_id=?`, []byte(`{"name":42}`), archived.ID, f.a.ID()); err != nil {
		t.Fatal(err)
	}
	f.app.installCron(cron.New(cron.WithParser(cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow))))
	if err := f.app.reconcileSchedules(ctx, false); err != nil {
		t.Fatalf("initial healthy reconciliation = %v", err)
	}
	lastKnownGood := f.app.entries[f.jobA.ID]
	corrupt, err := f.db.Tenant(f.a).CreateJob(ctx, lifecycleJob("corrupt-without-schedule"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.DB.ExecContext(ctx, `UPDATE jobs SET definition_json=? WHERE id IN (?,?) AND tenant_id=?`, []byte(`{"name":42}`), f.jobA.ID, corrupt.ID, f.a.ID()); err != nil {
		t.Fatal(err)
	}
	err = f.app.reconcileSchedules(ctx, false)
	if err == nil || !strings.Contains(err.Error(), f.jobA.ID) || !strings.Contains(err.Error(), corrupt.ID) || strings.Contains(err.Error(), `{"name":42}`) {
		t.Fatalf("schedule reconciliation error = %v; want the affected job ID", err)
	}
	if f.app.entries[f.jobA.ID] != lastKnownGood {
		t.Fatalf("unreadable job entry = %d, want its last-known-good entry %d", f.app.entries[f.jobA.ID], lastKnownGood)
	}
	if _, exists := f.app.entries[corrupt.ID]; exists {
		t.Fatal("an unreadable job without a last-known-good schedule was installed")
	}
	if _, exists := f.app.entries[f.jobB.ID]; !exists {
		t.Fatal("the healthy job in the other unit was not scheduled")
	}
	if _, exists := f.app.entries[archived.ID]; exists {
		t.Fatal("an archived unreadable job was scheduled")
	}

	added, err := f.db.Tenant(f.b).CreateJob(ctx, lifecycleJob("healthy-added"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.app.reconcileSchedules(ctx, false); err == nil {
		t.Fatal("the remaining unreadable active job was not reported")
	}
	if _, exists := f.app.entries[added.ID]; !exists {
		t.Fatal("a healthy job was not installed while another definition was unreadable")
	}

	goodDefinition, err := json.Marshal(f.jobA.Job)
	if err != nil {
		t.Fatal(err)
	}
	corruptDefinition, err := json.Marshal(corrupt.Job)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.DB.ExecContext(ctx, `UPDATE jobs SET definition_json=CASE id WHEN ? THEN ? ELSE ? END WHERE id IN (?,?) AND tenant_id=?`, f.jobA.ID, goodDefinition, corruptDefinition, f.jobA.ID, corrupt.ID, f.a.ID()); err != nil {
		t.Fatal(err)
	}
	if err := f.app.reconcileSchedules(ctx, false); err != nil {
		t.Fatalf("reconciliation after repairing the job = %v", err)
	}
	if _, exists := f.app.entries[f.jobA.ID]; !exists {
		t.Fatal("the repaired job was not scheduled on retry")
	}
}

func TestManagedSchedulerInstallsEntriesForEachNewCronInstance(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newTwoTenants(t, schedulerFake{}, lifecycleJob)
	parser := cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow)
	first := cron.New(cron.WithParser(parser))
	f.app.installCron(first)
	if err := f.app.reconcileSchedules(ctx, false); err != nil {
		t.Fatal(err)
	}
	if len(first.Entries()) != 2 {
		t.Fatalf("first cron entries = %d, want both tenants", len(first.Entries()))
	}

	second := cron.New(cron.WithParser(parser))
	f.app.installCron(second)
	if len(f.app.entries) != 0 || len(f.app.scheduleSpecs) != 0 {
		t.Fatalf("entry cache survived cron replacement: entries=%v specs=%v", f.app.entries, f.app.scheduleSpecs)
	}
	if err := f.app.reconcileSchedules(ctx, false); err != nil {
		t.Fatal(err)
	}
	if len(second.Entries()) != 2 || len(f.app.entries) != 2 {
		t.Fatalf("second cron entries=%d cache=%d; want both tenants", len(second.Entries()), len(f.app.entries))
	}
	if _, owned := f.app.BeginRun(ctx); !owned {
		t.Fatal("the application run was already active")
	}
	defer f.app.StopRun()
	f.fireSchedule(t, f.jobB.ID)
	scans, err := f.db.Tenant(f.b).ListJobScans(ctx, f.jobB.ID, 10)
	if err != nil || len(scans) != 1 {
		t.Fatalf("the second cron callback did not run tenant B's job: scans=%v err=%v", scans, err)
	}
}

func TestManagedSchedulerPreservesEntriesWhenScheduleReadsFail(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newTwoTenants(t, schedulerFake{}, lifecycleJob)
	c := cron.New(cron.WithParser(cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow)))
	f.app.installCron(c)
	if err := f.app.reconcileSchedules(ctx, false); err != nil {
		t.Fatal(err)
	}
	entryA, entryB := f.app.entries[f.jobA.ID], f.app.entries[f.jobB.ID]
	if entryA == 0 || entryB == 0 {
		t.Fatalf("initial scheduled entries = %v; want both tenants", f.app.entries)
	}
	if err := f.db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.app.reconcileSchedules(ctx, false); err == nil {
		t.Fatal("reconciliation succeeded after every schedule read failed")
	}
	if f.app.entries[f.jobA.ID] != entryA || f.app.entries[f.jobB.ID] != entryB || len(c.Entries()) != 2 {
		t.Fatalf("schedule read failure changed the active entries: cache=%v cron=%v", f.app.entries, c.Entries())
	}
}

func TestManagedSchedulerRejectsInvalidDesiredSetWithoutUnscheduling(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := &config.Config{Version: 1, Database: "test", Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
	a, err := New(cfg, s, "missing", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	c := cron.New(cron.WithParser(cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow)))
	a.installCron(c)
	job := config.NormalizeJob(config.Job{Name: "stable", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"}, TCP: &config.Protocol{Ports: "1", Mode: "connect"}, Timeout: config.Duration(time.Minute), Timing: "balanced"})
	record, err := defaultTenant(s).CreateJobWithEnabled(ctx, job, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.reconcileSchedules(ctx, false); err != nil {
		t.Fatal(err)
	}
	entry := a.entries[record.ID]
	otherJob := job
	otherJob.Name = "other"
	otherRecord, err := defaultTenant(s).CreateJobWithEnabled(ctx, otherJob, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.reconcileSchedules(ctx, false); err != nil {
		t.Fatal(err)
	}
	otherEntry := a.entries[otherRecord.ID]
	invalid := job
	invalid.Schedule = "not a cron expression"
	raw, err := json.Marshal(invalid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE jobs SET definition_json=? WHERE id=?`, raw, record.ID); err != nil {
		t.Fatal(err)
	}
	if err := a.reconcileSchedules(ctx, false); err == nil {
		t.Fatal("invalid desired schedule was accepted")
	}
	if got := a.entries[record.ID]; got != entry {
		t.Fatalf("failed reconciliation changed the active entry from %d to %d", entry, got)
	}
	if got := a.entries[otherRecord.ID]; got != otherEntry {
		t.Fatalf("failed reconciliation disturbed a healthy entry from %d to %d", otherEntry, got)
	}
	// robfig/cron accepts calendar expressions such as 30 February but its
	// schedule returns the zero time because no occurrence can ever exist.
	// Keep the last-known-good entry and report the persisted job as invalid.
	impossible := job
	impossible.Schedule = "0 0 30 2 *"
	rawImpossible, err := json.Marshal(impossible)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE jobs SET definition_json=? WHERE id=?`, rawImpossible, record.ID); err != nil {
		t.Fatal(err)
	}
	if err := a.reconcileSchedules(ctx, false); err == nil || !strings.Contains(err.Error(), "schedule never fires") {
		t.Fatalf("never-firing schedule was accepted: %v", err)
	}
	if got := a.entries[record.ID]; got != entry {
		t.Fatalf("never-firing schedule changed the active entry from %d to %d", entry, got)
	}
}

func TestManagedScanPublishesLifecycleEvents(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := store.Open(storetest.FreshPath(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := &config.Config{Version: 1, Database: "test", Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
	a, err := New(cfg, s, "missing", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	a.Scanner = schedulerFake{}
	record, err := defaultTenant(s).CreateJob(ctx, config.NormalizeJob(config.Job{Name: "events", Schedule: "0 * * * *", Timezone: "UTC", Targets: []string{"127.0.0.1"}, TCP: &config.Protocol{Ports: "1", Mode: "connect"}, Timeout: config.Duration(time.Minute), Timing: "balanced"}))
	if err != nil {
		t.Fatal(err)
	}
	var events []model.Event
	a.SetEventHandler(func(event model.Event) { events = append(events, event) })
	if _, _, err := a.RunJobRecord(ctx, record); err != nil {
		t.Fatal(err)
	}
	if len(events) < 2 || events[0].Type != "scan.started" {
		t.Fatalf("unexpected lifecycle events: %#v", events)
	}
	var completed *model.Event
	for i := range events {
		if events[i].Type == "scan.completed" {
			completed = &events[i]
			break
		}
	}
	if completed == nil || events[0].ScanID == "" || events[0].ScanID != completed.ScanID || events[0].JobID != record.ID {
		t.Fatalf("lifecycle event metadata not linked: %#v", events)
	}
}
