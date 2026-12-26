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

// sizedTransactions runs count transactions with the sizes of a sizer, each of
// which takes the fixed time and perRow for each of its rows. It returns
// their rows and the longest time.
func sizedTransactions(sizer *batchSizer, count int, fixed, perRow time.Duration) (rows int, longest time.Duration) {
	for range count {
		held := fixed + time.Duration(sizer.size)*perRow
		rows, longest = rows+sizer.size, max(longest, held)
		sizer.committed(int64(sizer.size), held)
	}
	return rows, longest
}

func TestBatchSizerFollowsTheTimeOfTheRows(t *testing.T) {
	t.Parallel()
	for _, first := range []struct {
		table       string
		limit, size int
	}{{"scans", 100, maintenanceFirstBatch}, {"scans", 3, 3}, {"scan_hosts", 100, 100}} {
		if sizer := newBatchSizer(first.table, first.limit); sizer.size != first.size {
			t.Errorf("first batch of %s with a limit of %d = %d, want %d", first.table, first.limit, sizer.size, first.size)
		}
	}

	for _, series := range []struct {
		name   string
		perRow time.Duration
		// least is the fewest rows of 100 later transactions.
		least int
	}{
		{"small rows", maintenanceHoldLimit / 5000, 100 * 500},
		{"rows of which the limit fits", maintenanceHoldTarget / 500, 100 * 500},
		{"larger rows", maintenanceHoldTarget / 50, 100 * 40},
		{"large rows", maintenanceHoldTarget / 4, 100 * 3},
	} {
		for _, table := range []string{"scans", "scan_hosts"} {
			sizer := newBatchSizer(table, 500)
			sizedTransactions(&sizer, 20, 0, series.perRow)
			if rows, longest := sizedTransactions(&sizer, 100, 0, series.perRow); rows < series.least || longest > maintenanceHoldLimit {
				t.Errorf("%s: 100 transactions on %s delete %d rows, the longest takes %v; want at least %d in %v", series.name, table, rows, longest, series.least, maintenanceHoldLimit)
			}
		}
	}

	// One transaction that is too long ends the large ones at once.
	sizer := newBatchSizer("scan_hosts", 500)
	if sizer.committed(500, 100*maintenanceHoldLimit); sizer.size > 5 {
		t.Errorf("%d rows after 500 rows that took 100 times the limit, want 5 at most", sizer.size)
	}
	// Rows that take longer than the limit themselves are deleted one or two
	// at a time.
	sizedTransactions(&sizer, 10, 0, 4*maintenanceHoldLimit)
	if _, longest := sizedTransactions(&sizer, 100, 0, 4*maintenanceHoldLimit); longest > 8*maintenanceHoldLimit {
		t.Errorf("transactions of rows that take %v each take up to %v", 4*maintenanceHoldLimit, longest)
	}

	// A few rows, such as the last ones of a window, or none do not make the
	// next batch larger.
	sizer = newBatchSizer("scans", 500)
	for _, rows := range []int64{0, 0, 8, 7, 0, 2} {
		if sizer.committed(rows, 2*time.Millisecond); sizer.size != maintenanceFirstBatch {
			t.Errorf("%d rows after a transaction of %d, want the %d of the first batch", sizer.size, rows, maintenanceFirstBatch)
		}
	}
}

// A part of the transactions that takes the same time for any number of rows
// does not make them small: they would repeat that part for a few rows each,
// and a long deletion would take many times as long.
func TestBatchSizerKeepsBatchesWithAFixedCost(t *testing.T) {
	t.Parallel()
	const smallRow = maintenanceHoldTarget / 2000
	for _, series := range []struct {
		name          string
		fixed, perRow time.Duration
		// least is the fewest rows of 100 transactions, and longest what one
		// of them may take.
		least   int
		longest time.Duration
	}{
		{"short", maintenanceHoldLimit / 5, smallRow, 100 * 500, maintenanceHoldLimit},
		{"below the limit", maintenanceHoldLimit * 3 / 5, smallRow, 100 * 250, maintenanceHoldLimit},
		{"at the limit", maintenanceHoldLimit, smallRow, 100 * 350, maintenanceHoldLimit * 3 / 2},
		{"above the limit", 4 * maintenanceHoldLimit, smallRow, 100 * 350, 6 * maintenanceHoldLimit},
		{"above the limit with larger rows", 4 * maintenanceHoldLimit, maintenanceHoldTarget / 50, 100 * 80, 6 * maintenanceHoldLimit},
	} {
		for start, sizer := range map[string]batchSizer{"small rows": newBatchSizer("scan_hosts", 500), "large rows": newBatchSizer("scans", 500), "one row": {size: 1, limit: 500}} {
			sizedTransactions(&sizer, 20, series.fixed, series.perRow)
			// Transactions that wait for a busy disk change the size for a
			// moment only.
			for range 3 {
				sizer.committed(int64(sizer.size), 100*maintenanceHoldLimit)
			}
			sizedTransactions(&sizer, 20, series.fixed, series.perRow)
			if rows, longest := sizedTransactions(&sizer, 100, series.fixed, series.perRow); rows < series.least || longest > series.longest {
				t.Errorf("fixed cost %s, starting with %s: 100 transactions delete %d rows, the longest takes %v; want at least %d in at most %v", series.name, start, rows, longest, series.least, series.longest)
			}
		}
	}
}
