package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"slices"
	"testing"
	"time"
)

// freeSpaceRun drives returnFreeSpace with a clock that only its pauses move,
// and records what the run did between its pauses.
type freeSpaceRun struct {
	t *testing.T
	s *Store
	// clock is the time that the run sees.
	clock time.Time
	// onPause, when set, runs in each pause, with the number of the pause.
	onPause func(pause int) error
	pauses  []time.Duration
	// free holds the number of free pages at the start and in each pause.
	free []int
}

func newFreeSpaceRun(t *testing.T, s *Store) *freeSpaceRun {
	t.Helper()
	return &freeSpaceRun{t: t, s: s, clock: time.Unix(0, 0), free: []int{freePageCount(t, s)}}
}

func (r *freeSpaceRun) options(timeLimit time.Duration) freeSpaceOptions {
	return freeSpaceOptions{
		timeLimit: timeLimit,
		now:       func() time.Time { return r.clock },
		wait: func(ctx context.Context, pause time.Duration) error {
			r.clock = r.clock.Add(pause)
			r.pauses = append(r.pauses, pause)
			r.free = append(r.free, freePageCount(r.t, r.s))
			if r.onPause != nil {
				if err := r.onPause(len(r.pauses)); err != nil {
					return err
				}
			}
			return ctx.Err()
		},
	}
}

// steps returns the number of free pages that went back before each pause.
func (r *freeSpaceRun) steps() []int {
	steps := make([]int, 0, len(r.pauses))
	for i := 1; i < len(r.free); i++ {
		steps = append(steps, r.free[i-1]-r.free[i])
	}
	return steps
}

func freePageCount(t *testing.T, s *Store) int {
	t.Helper()
	return countRows(t, s.DB, `PRAGMA freelist_count`)
}

func databaseFileSize(t *testing.T, s *Store) int64 {
	t.Helper()
	info, err := os.Stat(s.FilePath())
	if err != nil {
		t.Fatal(err)
	}
	return info.Size()
}

// secondConnection opens the store's database as another process would, and
// fails instead of waiting when it cannot get a lock at once.
func secondConnection(t *testing.T, s *Store) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", s.FilePath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA busy_timeout=0`); err != nil {
		t.Fatal(err)
	}
	return db
}

func assertDatabaseIntact(t *testing.T, s *Store) {
	t.Helper()
	var integrity string
	if err := s.DB.QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatalf("integrity check = %q, %v", integrity, err)
	}
}

// The permanent deletion of the largest job leaves most of the file free. The
// daily cleanups give that space back within a few days, although none of them
// finds an expired scan: each day ends at its time limit, the next day
// continues, and the days after that leave the rest of the free space alone.
// No step returns more pages than an incremental vacuum step may.
func TestReturnFreeSpaceAfterAJobDeletion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	tenant := defaultTenant(s)
	large, err := tenant.CreateJob(ctx, testJob("large-history"))
	if err != nil {
		t.Fatal(err)
	}
	kept, err := tenant.CreateJob(ctx, testJob("kept-history"))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().Add(-time.Hour)
	seedLargeEvidenceScans(t, s.DB, DefaultTenantID, large.ID, "large", 60, 256<<10, start)
	seedLargeEvidenceScans(t, s.DB, DefaultTenantID, kept.ID, "kept", 10, 64<<10, start)
	if err := tenant.SetJobArchived(ctx, large.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := tenant.DeleteJobWithAudit(ctx, large.ID, AuditEntry{Action: "job.deleted", Detail: large.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.System().PurgeDeletedJobHistories(ctx); err != nil {
		t.Fatal(err)
	}
	if busy, err := checkpointTruncate(ctx, s.DB); err != nil || busy {
		t.Fatalf("truncate the write-ahead log: busy %v, %v", busy, err)
	}
	size := databaseFileSize(t, s)
	if free, pages := freePageCount(t, s), countRows(t, s.DB, `PRAGMA page_count`); 2*free < pages || free < 3*incrementalVacuumPageLimit {
		t.Fatalf("%d of %d pages are free after the deletion; the test needs most of a larger file", free, pages)
	}

	days, returned := 0, int64(0)
	for {
		days++
		if days > 7 {
			t.Fatalf("%d pages are still free after a week of cleanups", freePageCount(t, s))
		}
		run := newFreeSpaceRun(t, s)
		// The limit ends the day after a few steps.
		stats, err := s.System().returnFreeSpace(ctx, run.options(3*freeSpacePause))
		if err != nil {
			t.Fatal(err)
		}
		returned += stats.ReturnedPages
		if stats.ReturnedPages == 0 || stats.FreePages != int64(freePageCount(t, s)) {
			t.Fatalf("day %d = %+v with %d pages free", days, stats, freePageCount(t, s))
		}
		if largest := slices.Max(run.steps()); largest > incrementalVacuumPageLimit {
			t.Fatalf("a step returned %d pages, more than %d", largest, incrementalVacuumPageLimit)
		}
		// The checkpoint after the last step shortens the file at once.
		if now := databaseFileSize(t, s); now >= size {
			t.Fatalf("day %d: the file has %d bytes, %d before", days, now, size)
		} else {
			size = now
		}
		pruned, err := s.System().PruneWithStats(ctx, start.Add(-time.Hour))
		if err != nil || pruned.Scans != 0 {
			t.Fatalf("retention = %+v, %v; want no expired scan", pruned, err)
		}
		if !stats.Deferred {
			break
		}
	}
	if days < 2 {
		t.Fatal("the first day returned everything; the test does not show that the next day continues")
	}
	space, err := readFreeSpace(ctx, s.DB)
	if err != nil {
		t.Fatal(err)
	}
	if space.worthReturning() {
		t.Fatalf("free space after %d days = %+v; want it below the limit", days, space)
	}

	// The rest stays for the next scans.
	run := newFreeSpaceRun(t, s)
	if stats, err := s.System().returnFreeSpace(ctx, run.options(freeSpaceTimeLimit)); err != nil || stats.ReturnedPages != 0 || stats.Deferred || len(run.pauses) != 0 {
		t.Fatalf("the day after = %+v, %v with pauses %v; want nothing to do", stats, err, run.pauses)
	}
	if scans := countRows(t, s.DB, `SELECT COUNT(*) FROM scans`); scans != 10 {
		t.Fatalf("%d scans of the other job are left, want 10", scans)
	}
	assertDatabaseIntact(t, s)
}

// ReturnFreeSpace, with its real clock and pauses, brings the free space
// below the limit in one call when the time limit allows it.
func TestReturnFreeSpaceInOneCall(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	free := freeMarkerPages(t, s, incrementalVacuumPageLimit+400)
	stats, err := s.System().ReturnFreeSpace(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	left := freePageCount(t, s)
	if stats.Deferred || left > incrementalVacuumPageLimit || stats.FreePages != int64(left) || stats.ReturnedPages != int64(free-left) {
		t.Fatalf("stats = %+v; %d of %d free pages are left", stats, left, free)
	}
	if pageSize := int64(countRows(t, s.DB, `PRAGMA page_size`)); stats.ReturnedBytes != stats.ReturnedPages*pageSize {
		t.Fatalf("%d pages of %d bytes are reported as %d bytes", stats.ReturnedPages, pageSize, stats.ReturnedBytes)
	}
	assertDatabaseIntact(t, s)
}

// On storage without support for the write-ahead log, every step changes the
// file directly, so no step waits for a checkpoint.
func TestReturnFreeSpaceWithoutWriteAheadLog(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := freshTestDatabasePath(t)
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	var mode string
	err = raw.QueryRow(`PRAGMA journal_mode=DELETE`).Scan(&mode)
	if closeErr := raw.Close(); err != nil || closeErr != nil || mode != "delete" {
		t.Fatalf("journal mode = %q, %v, %v", mode, err, closeErr)
	}
	s, err := OpenExistingContext(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.ReadDB != nil {
		t.Fatal("the store uses the write-ahead log")
	}
	freeMarkerPages(t, s, 2*incrementalVacuumPageLimit)
	size := databaseFileSize(t, s)
	run := newFreeSpaceRun(t, s)
	stats, err := s.System().returnFreeSpace(ctx, run.options(freeSpaceTimeLimit))
	if err != nil || stats.Deferred || stats.FreePages > incrementalVacuumPageLimit {
		t.Fatalf("stats = %+v, %v; want the free space below the limit", stats, err)
	}
	if steps := run.steps(); slices.Contains(steps, 0) {
		t.Fatalf("the steps returned %v pages; want no wait", steps)
	}
	if after := databaseFileSize(t, s); after > size-stats.ReturnedBytes {
		t.Fatalf("the file has %d bytes, %d before", after, size)
	}
	assertDatabaseIntact(t, s)
}

// A few free pages, which the next scans use, stay in the file, and a
// database without incremental auto-vacuum has nothing to return.
func TestReturnFreeSpaceLeavesTheFileAlone(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, mode string
		free       int
	}{
		{"few free pages", "INCREMENTAL", incrementalVacuumPageLimit / 2},
		{"no auto-vacuum", "NONE", 2 * incrementalVacuumPageLimit},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := openTestStore(t)
			useAutoVacuum(t, s, test.mode)
			free := freeMarkerPages(t, s, test.free)
			pages := countRows(t, s.DB, `PRAGMA page_count`)
			run := newFreeSpaceRun(t, s)
			stats, err := s.System().returnFreeSpace(context.Background(), run.options(freeSpaceTimeLimit))
			if err != nil || stats != (FreeSpaceStats{FreePages: int64(free)}) || len(run.pauses) != 0 {
				t.Fatalf("stats = %+v, %v with pauses %v; want no work", stats, err, run.pauses)
			}
			if after := countRows(t, s.DB, `PRAGMA page_count`); after != pages {
				t.Fatalf("the file has %d pages, %d before", after, pages)
			}
		})
	}
}

// A tenth of the file, and at least incrementalVacuumPageLimit pages, may
// stay free.
func TestFreeSpaceWorthReturning(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name  string
		space freeSpace
		want  bool
	}{
		{"a tenth of a large file", freeSpace{incremental: true, freePages: 10_000, pages: 100_000}, false},
		{"more than a tenth of a large file", freeSpace{incremental: true, freePages: 10_001, pages: 100_000}, true},
		{"most of a small file", freeSpace{incremental: true, freePages: incrementalVacuumPageLimit, pages: 1_200}, false},
		{"more than the smallest limit", freeSpace{incremental: true, freePages: incrementalVacuumPageLimit + 1, pages: 1_200}, true},
		{"no auto-vacuum", freeSpace{freePages: 90_000, pages: 100_000}, false},
	} {
		if got := test.space.worthReturning(); got != test.want {
			t.Errorf("%s: worth returning = %v, want %v", test.name, got, test.want)
		}
	}
}

// Between two steps neither the store's own writer connection nor the write
// lock is held, so the daemon and other processes write.
func TestReturnFreeSpaceLetsOtherWritersIn(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	freeMarkerPages(t, s, 2*incrementalVacuumPageLimit)
	other := secondConnection(t, s)
	run := newFreeSpaceRun(t, s)
	run.onPause = func(int) error {
		for _, db := range []*sql.DB{s.DB, other} {
			tx, err := beginWriteTx(ctx, db)
			if err != nil {
				return err
			}
			if err := tx.Commit(); err != nil {
				return err
			}
		}
		return nil
	}
	stats, err := s.System().returnFreeSpace(ctx, run.options(freeSpaceTimeLimit))
	if err != nil {
		t.Fatalf("another writer could not write between two steps: %v", err)
	}
	if stats.Deferred || len(run.pauses) < 2 {
		t.Fatalf("stats = %+v with pauses %v; want several steps", stats, run.pauses)
	}
}

// No other maintenance pass takes the write lock while the return of free
// space pauses, and the turn is free again when it is done.
func TestReturnFreeSpacePausesWithinItsTurn(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	freeMarkerPages(t, s, 2*incrementalVacuumPageLimit)
	run := newFreeSpaceRun(t, s)
	run.onPause = func(pause int) error {
		waiting, cancel := context.WithTimeout(ctx, time.Millisecond)
		defer cancel()
		err := s.maintenance.turn(waiting, func() (time.Duration, error) {
			t.Errorf("another pass had a turn in pause %d", pause)
			return 0, nil
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("another pass stopped waiting in pause %d with %v", pause, err)
		}
		return nil
	}
	if _, err := s.System().returnFreeSpace(ctx, run.options(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if len(run.pauses) == 0 {
		t.Fatal("the return of free space did not pause")
	}
	taken := false
	if err := s.maintenance.turn(ctx, func() (time.Duration, error) { taken = true; return 0, nil }); err != nil || !taken {
		t.Fatalf("the next turn ran: %t, %v", taken, err)
	}
}

// While a reader, such as a running backup, holds an older snapshot, the
// write-ahead log cannot be copied into the file. No further step then makes
// the log larger. The work continues once the reader has finished, and ends
// at the time limit when it does not.
func TestReturnFreeSpaceWaitsForAReader(t *testing.T) {
	t.Parallel()
	const readerEnds = 5
	for _, finishes := range []bool{true, false} {
		name := "the reader finishes"
		if !finishes {
			name = "the reader does not finish"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			s := openTestStore(t)
			freeMarkerPages(t, s, 2*incrementalVacuumPageLimit)
			reader, err := secondConnection(t, s).Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = reader.Rollback() }()
			var jobs int
			if err := reader.QueryRow(`SELECT COUNT(*) FROM jobs`).Scan(&jobs); err != nil {
				t.Fatal(err)
			}
			run := newFreeSpaceRun(t, s)
			run.onPause = func(pause int) error {
				if finishes && pause == readerEnds {
					return reader.Rollback()
				}
				return nil
			}
			stats, err := s.System().returnFreeSpace(ctx, run.options(20*freeSpacePause))
			if err != nil {
				t.Fatal(err)
			}
			steps := run.steps()
			if len(steps) <= readerEnds {
				t.Fatalf("the steps returned %v pages; want pauses while the reader runs", steps)
			}
			want := []int{freeSpaceFirstStep, 0, 0, 0, 0}
			if !slices.Equal(steps[:readerEnds], want) {
				t.Fatalf("with a reader the steps returned %v pages, want %v", steps[:readerEnds], want)
			}
			if stats.Deferred == finishes {
				t.Fatalf("stats = %+v; want it deferred only while the reader runs", stats)
			}
			if !finishes && stats.ReturnedPages != freeSpaceFirstStep {
				t.Fatalf("%d pages were returned next to a reader, want one step", stats.ReturnedPages)
			}
		})
	}
}

// A shutdown ends the work at once, keeps the steps that are complete, and
// the next start continues.
func TestReturnFreeSpaceStopsOnCancellation(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	free := freeMarkerPages(t, s, 2*incrementalVacuumPageLimit)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	run := newFreeSpaceRun(t, s)
	run.onPause = func(int) error {
		cancel()
		return nil
	}
	stats, err := s.System().returnFreeSpace(ctx, run.options(freeSpaceTimeLimit))
	if !errors.Is(err, context.Canceled) || len(run.pauses) != 1 || stats.ReturnedPages != freeSpaceFirstStep {
		t.Fatalf("canceled run = %+v, %v with %d pauses; want it to end after one step", stats, err, len(run.pauses))
	}
	if stats, err := s.System().ReturnFreeSpace(ctx); !errors.Is(err, context.Canceled) || stats.ReturnedPages != 0 {
		t.Fatalf("run after the cancellation = %+v, %v", stats, err)
	}
	if left := freePageCount(t, s); left != free-freeSpaceFirstStep {
		t.Fatalf("%d of %d pages are free after one step of %d", left, free, freeSpaceFirstStep)
	}
	next := newFreeSpaceRun(t, s)
	if stats, err := s.System().returnFreeSpace(context.Background(), next.options(freeSpaceTimeLimit)); err != nil || stats.Deferred || stats.ReturnedPages == 0 {
		t.Fatalf("next run = %+v, %v; want it to continue", stats, err)
	}
	assertDatabaseIntact(t, s)

	if err := waitForPause(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled pause = %v", err)
	}
	if err := waitForPause(context.Background(), 0); err != nil {
		t.Fatalf("pause = %v", err)
	}
}

// On a fast disk the steps grow, but none returns more pages than an
// incremental vacuum step may.
func TestReturnFreeSpaceLimitsFastSteps(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	freeMarkerPages(t, s, 4*incrementalVacuumPageLimit)
	run := newFreeSpaceRun(t, s)
	stats, err := s.System().returnFreeSpace(context.Background(), run.options(freeSpaceTimeLimit))
	if err != nil || stats.Deferred {
		t.Fatalf("stats = %+v, %v; want the free space below the limit", stats, err)
	}
	want := []int{freeSpaceFirstStep, 2 * freeSpaceFirstStep, 4 * freeSpaceFirstStep, incrementalVacuumPageLimit, incrementalVacuumPageLimit}
	if steps := run.steps(); len(steps) < len(want) || !slices.Equal(steps[:len(want)], want) || slices.Max(steps) > incrementalVacuumPageLimit {
		t.Fatalf("the steps returned %v pages; want them to begin with %v and to stay within %d", steps, want, incrementalVacuumPageLimit)
	}
}

// A step that holds the write lock for long is followed by a pause of the
// same length and by smaller steps.
func TestReturnFreeSpaceSlowsDownOnASlowDisk(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	freeMarkerPages(t, s, 2*incrementalVacuumPageLimit)
	run := newFreeSpaceRun(t, s)
	options := run.options(10 * time.Second)
	// Every look at the clock takes a second, so each step does too.
	options.now = func() time.Time {
		run.clock = run.clock.Add(time.Second)
		return run.clock
	}
	stats, err := s.System().returnFreeSpace(context.Background(), options)
	if err != nil || !stats.Deferred {
		t.Fatalf("stats = %+v, %v; want the time limit to end the run", stats, err)
	}
	steps := run.steps()
	if len(steps) < 2 {
		t.Fatalf("the steps returned %v pages; want several steps", steps)
	}
	want := freeSpaceFirstStep
	for i, step := range steps {
		if step != want || run.pauses[i] != time.Second {
			t.Fatalf("steps %v with pauses %v; want each step half as large and a pause of a second", steps, run.pauses)
		}
		want /= 2
	}
}

func TestNextFreeSpaceStep(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		pages int
		held  time.Duration
		want  int
	}{
		{125, freeSpaceHold / 10, 250},
		{800, freeSpaceHold / 10, incrementalVacuumPageLimit},
		{incrementalVacuumPageLimit, 0, incrementalVacuumPageLimit},
		{250, freeSpaceHold / 2, 250},
		{250, freeSpaceHold, 250},
		{250, freeSpaceHold + time.Millisecond, 125},
		{1, time.Minute, 1},
	} {
		if got := nextFreeSpaceStep(test.pages, test.held); got != test.want {
			t.Errorf("step after %d pages in %v = %d, want %d", test.pages, test.held, got, test.want)
		}
	}
}

// Every database error ends the run and is reported.
func TestReturnFreeSpaceReportsErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	freeMarkerPages(t, s, 2*incrementalVacuumPageLimit)
	other := secondConnection(t, s)
	if _, err := s.DB.Exec(`PRAGMA busy_timeout=0`); err != nil {
		t.Fatal(err)
	}
	tx, err := beginWriteTx(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	run := newFreeSpaceRun(t, s)
	if stats, err := s.System().returnFreeSpace(ctx, run.options(freeSpaceTimeLimit)); !IsSQLiteBusy(err) || stats.ReturnedPages != 0 {
		t.Fatalf("run while another process holds the write lock = %+v, %v; want SQLITE_BUSY", stats, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.System().ReturnFreeSpace(ctx); err == nil {
		t.Fatal("returning free space of a closed database succeeded")
	}
}
