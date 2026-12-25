package app

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/updatecheck"
)

// waitFor polls until done holds. Its limit only bounds a failing test.
func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func daemonLoopEnded(a *App) bool {
	a.scheduleMu.Lock()
	defer a.scheduleMu.Unlock()
	return a.cron == nil
}

func requireQuietStop(t *testing.T, done <-chan error, logs *syncBuffer) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("a normal stop returned %v", err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the daemon did not stop")
	}
	for _, unwanted := range []string{"daemon lease heartbeat failed", "job schedule reconciliation", "context canceled"} {
		if strings.Contains(logs.String(), unwanted) {
			t.Fatalf("a normal stop logged %q: %s", unwanted, logs.String())
		}
	}
}

// A stop that arrives while the heartbeat waits for the database is a normal
// stop, not a missed heartbeat.
func TestDaemonStopDuringAHeartbeatIsNotAFailure(t *testing.T) {
	t.Parallel()
	var logs syncBuffer
	a, db := newLifecycleTestApp(t, schedulerFake{}, &logs)
	a.ReleaseChecker = nil
	a.heartbeatInterval = 5 * time.Millisecond
	a.heartbeatTimeout = time.Second
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- a.Daemon(ctx) }()
	waitFor(t, "the daemon lease", func() bool { return a.currentDaemonOwner() != "" })
	release := holdExternalWriter(t, db)
	waitFor(t, "a heartbeat that waited for the writer", func() bool {
		return strings.Contains(logs.String(), "daemon heartbeat timed out waiting for the database writer")
	})
	// The next heartbeat starts at once and waits for the writer again.
	waitFor(t, "the next heartbeat", func() bool { return db.DB.Stats().InUse > 0 })
	cancel()
	// Keep the writer until the loop ended, so the heartbeat cannot succeed.
	// The shutdown itself needs the writer.
	waitFor(t, "the end of the daemon loop", func() bool { return daemonLoopEnded(a) })
	release()
	requireQuietStop(t, done, &logs)
}

type blockingReleaseChecker struct {
	entered chan struct{}
	release chan struct{}
}

func (c *blockingReleaseChecker) Check(context.Context, string) (updatecheck.Result, error) {
	close(c.entered)
	<-c.release
	return updatecheck.Result{NotModified: true}, nil
}

// When a stop and other work are both waiting for the daemon loop, the loop
// may see the work first. It must not report that work as failed.
func TestDaemonStopWithPendingWorkIsNotAFailure(t *testing.T) {
	t.Parallel()
	for range 4 {
		var logs syncBuffer
		a, _ := newLifecycleTestApp(t, schedulerFake{}, &logs)
		a.Version = "1.0.0"
		checker := &blockingReleaseChecker{entered: make(chan struct{}), release: make(chan struct{})}
		a.ReleaseChecker = checker
		a.heartbeatInterval = time.Millisecond
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- a.Daemon(ctx) }()
		select {
		case <-checker.entered:
		case <-time.After(60 * time.Second):
			cancel()
			t.Fatal("the daemon did not reach its first update check")
		}
		// The loop has not started yet, so it finds the stop, a heartbeat, and
		// a schedule refresh together.
		a.RefreshSchedules()
		cancel()
		close(checker.release)
		requireQuietStop(t, done, &logs)
	}
}

// The checks that run with the heartbeat report a real failure, but nothing
// when the stopping daemon interrupted them.
func TestHeartbeatChecksReportOnlyRealFailures(t *testing.T) {
	t.Parallel()
	var logs syncBuffer
	a, db := newLifecycleTestApp(t, schedulerFake{}, &logs)
	stopping, stop := context.WithCancel(context.Background())
	stop()
	now := time.Now().UTC()
	a.checkJobSilence(stopping, now)
	a.checkDeploymentAlerts(stopping, now)
	if err := a.reconcileSchedules(stopping, false); err != nil {
		t.Fatalf("schedule reconciliation without a scheduler = %v", err)
	}
	if got := logs.String(); got != "" {
		t.Fatalf("interrupted checks logged: %s", got)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	a.checkJobSilence(context.Background(), now)
	a.checkDeploymentAlerts(context.Background(), now)
	for _, expected := range []string{"job silence watchdog could not list jobs", "failed delivery alert could not be recorded"} {
		if !strings.Contains(logs.String(), expected) {
			t.Errorf("log of a failed check misses %q: %s", expected, logs.String())
		}
	}
}

// An update lookup that the stopping daemon interrupted is not a failed one.
func TestInterruptedUpdateCheckIsNotRecordedAsFailed(t *testing.T) {
	t.Parallel()
	var logs syncBuffer
	a, db := newLifecycleTestApp(t, schedulerFake{}, &logs)
	a.Version = "1.0.0"
	ctx, stop := context.WithCancel(context.Background())
	a.ReleaseChecker = releaseCheckerFunc(func(ctx context.Context) error {
		stop()
		return ctx.Err()
	})
	a.runUpdateCheck(ctx)
	if got := logs.String(); got != "" {
		t.Fatalf("an interrupted update check logged: %s", got)
	}
	state, err := db.Platform().GetApplicationUpdateState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if state.LastError != "" {
		t.Fatalf("an interrupted update check recorded the failure %q", state.LastError)
	}
	a.ReleaseChecker = releaseCheckerFunc(func(context.Context) error { return io.ErrUnexpectedEOF })
	a.runUpdateCheck(context.Background())
	if !strings.Contains(logs.String(), "application release check failed") {
		t.Fatalf("a failed update check was not logged: %s", logs.String())
	}
}

type releaseCheckerFunc func(context.Context) error

func (f releaseCheckerFunc) Check(ctx context.Context, _ string) (updatecheck.Result, error) {
	return updatecheck.Result{}, f(ctx)
}
