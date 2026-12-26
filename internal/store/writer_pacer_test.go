package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The pacer pauses once the transactions since the last pause held the write
// lock for its limit, however many they were.
func TestWriterPacerPausesAfterTheHoldLimit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var pauses []time.Duration
	pacer := &writerPacer{wait: func(_ context.Context, pause time.Duration) error {
		pauses = append(pauses, pause)
		return nil
	}}
	for i, step := range []struct {
		held   time.Duration
		pauses int
	}{
		{maintenanceHoldLimit / 2, 0},
		{maintenanceHoldLimit / 4, 0},
		{maintenanceHoldLimit / 4, 1},
		{maintenanceHoldLimit / 2, 1},
		{maintenanceHoldLimit / 2, 2},
		{10 * maintenanceHoldLimit, 3},
		{0, 3},
	} {
		if err := pacer.turn(ctx, heldFor(step.held)); err != nil {
			t.Fatal(err)
		}
		if len(pauses) != step.pauses {
			t.Fatalf("%d pauses after transaction %d, want %d", len(pauses), i, step.pauses)
		}
	}
	for _, pause := range pauses {
		if pause != maintenancePause {
			t.Fatalf("pause = %v, want %v", pause, maintenancePause)
		}
	}
	ran := false
	if err := (*writerPacer)(nil).write(ctx, func() error { ran = true; return nil }); err != nil || !ran {
		t.Fatalf("write without a pacer = %v, ran %v", err, ran)
	}
}

// heldFor is the transaction of a turn that held the write lock for held.
func heldFor(held time.Duration) func() (time.Duration, error) {
	return func() (time.Duration, error) { return held, nil }
}

func TestWriterPacerStopsWithItsContext(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	stop := errors.New("stop")
	if err := (&writerPacer{wait: func(context.Context, time.Duration) error { return stop }}).turn(ctx, heldFor(time.Hour)); !errors.Is(err, stop) {
		t.Fatalf("error of the pause = %v, want %v", err, stop)
	}
	canceled, cancel := context.WithCancel(ctx)
	pacer := &writerPacer{}
	if err := pacer.turn(canceled, func() (time.Duration, error) { cancel(); return maintenanceHoldLimit / 2, nil }); err != nil {
		t.Fatalf("a transaction below the limit = %v, want no pause", err)
	}
	if err := pacer.turn(canceled, func() (time.Duration, error) {
		t.Error("a turn began with a canceled context")
		return 0, nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("turn with a canceled context = %v", err)
	}
	canceled, cancel = context.WithCancel(ctx)
	if err := pacer.turn(canceled, func() (time.Duration, error) { cancel(); return maintenanceHoldLimit, nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("pause of a canceled context = %v", err)
	}
	if err := pacer.turn(ctx, heldFor(maintenanceHoldLimit)); err != nil {
		t.Fatalf("pause = %v", err)
	}
}

// Only one turn runs at a time, with the pause that follows it, and a turn
// that fails ends for the next one, which counts its time too.
func TestWriterPacerTakesOneTurnAtATime(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pacer := &writerPacer{}
	// tryTurn asks for a turn while another one runs.
	tryTurn := func(when string) {
		t.Helper()
		waiting, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
		defer cancel()
		if err := pacer.write(waiting, func() error {
			t.Errorf("another turn began during %s", when)
			return nil
		}); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a turn during %s = %v, want it to wait", when, err)
		}
	}
	pauses := 0
	pacer.wait = func(context.Context, time.Duration) error {
		pauses++
		tryTurn("a pause")
		return nil
	}
	if err := pacer.turn(ctx, func() (time.Duration, error) {
		tryTurn("a transaction")
		return maintenanceHoldLimit, nil
	}); err != nil || pauses != 1 {
		t.Fatalf("turn = %v after %d pauses", err, pauses)
	}

	stop := errors.New("stop")
	if err := pacer.turn(ctx, func() (time.Duration, error) { return maintenanceHoldLimit, stop }); !errors.Is(err, stop) || pauses != 1 {
		t.Fatalf("failed turn = %v after %d pauses, want the error of the transaction and no pause", err, pauses)
	}
	if err := pacer.turn(ctx, heldFor(0)); err != nil || pauses != 2 {
		t.Fatalf("turn after a failed one = %v after %d pauses, want the pause that the failed one left", err, pauses)
	}
}

func TestBatchSizerFollowsTheTimeOfTheTransactions(t *testing.T) {
	t.Parallel()
	const fast, steady = maintenanceHoldLimit / 100, maintenanceHoldLimit / 2
	sizer := newBatchSizer("scans", 100)
	for i, step := range []struct {
		held time.Duration
		size int
	}{
		{fast, 2 * maintenanceFirstBatch},
		{fast, 4 * maintenanceFirstBatch},
		{fast, 100},
		{fast, 100},
		{steady, 100},
		{maintenanceHoldLimit + 1, 50},
		{10 * maintenanceHoldLimit, 5},
		{fast, 10},
		{100 * maintenanceHoldLimit, 1},
		{100 * maintenanceHoldLimit, 1},
		{fast, 2},
	} {
		if sizer.committed(step.held); sizer.size != step.size {
			t.Fatalf("size after transaction %d of %v = %d, want %d", i, step.held, sizer.size, step.size)
		}
	}
	if small := newBatchSizer("scans", 3); small.size != 3 {
		t.Fatalf("first batch of a limit of 3 = %d", small.size)
	}
	if hosts := newBatchSizer("scan_hosts", 100); hosts.size != 100 {
		t.Fatalf("first batch of a table with small rows = %d, want the limit", hosts.size)
	}
}
