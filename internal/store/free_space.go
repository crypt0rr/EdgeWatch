package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// The return of free space to the file system, a step of the daily cleanup.
//
// SQLite keeps the pages that deleted rows leave on the database's freelist,
// inside the file, and uses them again before it makes the file larger. That
// is right for the space that the next scans need. It is not for the space
// that the deletion of a job or a shorter retention leaves for good, so
// ReturnFreeSpace gives that back while much of the file is free.
//
// Only a database with incremental auto-vacuum can do this. One created
// before v0.18.31 has no auto-vacuum, which only a VACUUM of the whole file
// changes, so it keeps its free pages.

const (
	// freeSpaceShare is the part of the file, one in freeSpaceShare pages,
	// that may stay free for the next scans. Up to incrementalVacuumPageLimit
	// free pages stay in any case, since a small file is not worth the
	// writes.
	freeSpaceShare = 10
	// freeSpaceTimeLimit ends the return of free space for the day. The next
	// daily cleanup continues. A few days are usually enough for about 1 GB of
	// free pages. With several gigabytes a day returns far less, since the time
	// for each page grows with the freelist; the guide on backup and recovery
	// then advises to restore a fresh backup.
	freeSpaceTimeLimit = 5 * time.Minute
	// freeSpaceHold is how long a step should hold the write lock at most.
	// SQLite reads the freelist for each page that it returns, so the time a
	// page takes depends on the disk and on the length of the freelist.
	freeSpaceHold = 250 * time.Millisecond
	// freeSpacePause is the shortest pause between two steps. A process that
	// waits for the write lock, such as a host command, asks for it again at
	// least every 100 ms, so it gets a turn.
	freeSpacePause = 150 * time.Millisecond
	// freeSpaceFirstStep is the number of pages that the first step returns.
	freeSpaceFirstStep = incrementalVacuumPageLimit / 8
)

// FreeSpaceStats reports what ReturnFreeSpace did.
type FreeSpaceStats struct {
	// ReturnedPages and ReturnedBytes are the free space that went back to
	// the file system.
	ReturnedPages int64
	ReturnedBytes int64
	// FreePages is the number of free pages that are left in the file.
	FreePages int64
	// Deferred reports that the time limit ended the work while more than
	// the allowed part of the file was still free.
	Deferred bool
}

// freeSpaceOptions bound the return of free space. Tests replace the clock
// and the pause.
type freeSpaceOptions struct {
	timeLimit time.Duration
	now       func() time.Time
	wait      func(ctx context.Context, pause time.Duration) error
}

var defaultFreeSpaceOptions = freeSpaceOptions{timeLimit: freeSpaceTimeLimit, now: time.Now, wait: waitForPause}

// ReturnFreeSpace gives free pages back to the file system while more than a
// tenth of the database file is free. It does nothing in a database without
// incremental auto-vacuum.
//
// It works in short transactions of at most incrementalVacuumPageLimit pages
// and pauses after each of them for at least as long as it held the write
// lock, so scans, the console and host commands keep writing. Every step is
// complete on its own, so cancellation, a restart or the time limit loses at
// most the running step.
//
// Call it before retention deletes expired history. The space that is free
// then is what a day of scans did not use, while the space that retention is
// about to free is what the next day of scans needs.
func (ss *SystemStore) ReturnFreeSpace(ctx context.Context) (FreeSpaceStats, error) {
	return ss.returnFreeSpace(ctx, defaultFreeSpaceOptions)
}

func (ss *SystemStore) returnFreeSpace(ctx context.Context, options freeSpaceOptions) (FreeSpaceStats, error) {
	var stats FreeSpaceStats
	db := ss.store.DB
	deadline := options.now().Add(options.timeLimit)
	pages := freeSpaceFirstStep
	for logCopied := true; ; {
		space, err := readFreeSpace(ctx, db)
		if err != nil {
			return stats, fmt.Errorf("read free space: %w", err)
		}
		stats.FreePages = space.freePages
		if !space.worthReturning() {
			return stats, nil
		}
		if !options.now().Before(deadline) {
			stats.Deferred = true
			return stats, nil
		}
		// A step and its pause are one turn, so no other maintenance pass
		// takes the write lock in the pause.
		if err := ss.store.maintenance.turn(ctx, func() (time.Duration, error) {
			pause := freeSpacePause
			// The file only shrinks once the write-ahead log is copied into it.
			// A long read, such as a running backup, delays that. More steps
			// would then only make the log larger, so wait for the reader
			// instead.
			if logCopied {
				returned, held, err := returnFreePages(ctx, db, pages, options.now)
				if err != nil {
					return 0, fmt.Errorf("return free pages: %w", err)
				}
				stats.ReturnedPages += returned
				stats.ReturnedBytes += returned * space.pageSize
				pause = max(pause, held)
				pages = nextFreeSpaceStep(pages, held)
			}
			var err error
			if logCopied, err = checkpointPassive(ctx, db); err != nil {
				return 0, fmt.Errorf("checkpoint after returning free pages: %w", err)
			}
			// The turn already contains the pause for the time that this step
			// held the lock.
			return 0, options.wait(ctx, pause)
		}); err != nil {
			return stats, err
		}
	}
}

// freeSpace is the free space of a database file.
type freeSpace struct {
	incremental bool
	freePages   int64
	pages       int64
	pageSize    int64
}

// worthReturning reports whether the file has more free pages than it should
// keep for the next scans, and can return them.
func (f freeSpace) worthReturning() bool {
	return f.incremental && f.freePages > max(f.pages/freeSpaceShare, incrementalVacuumPageLimit)
}

func readFreeSpace(ctx context.Context, db *sql.DB) (freeSpace, error) {
	var space freeSpace
	var autoVacuum int
	err := db.QueryRowContext(ctx, `SELECT (SELECT auto_vacuum FROM pragma_auto_vacuum),(SELECT freelist_count FROM pragma_freelist_count),(SELECT page_count FROM pragma_page_count),(SELECT page_size FROM pragma_page_size)`).
		Scan(&autoVacuum, &space.freePages, &space.pages, &space.pageSize)
	space.incremental = autoVacuum == 2
	return space, err
}

// returnFreePages returns at most the given number of free pages in one
// transaction. It reports how many it returned and how long the transaction
// held the write lock, without the time that it waited for the lock.
func returnFreePages(ctx context.Context, db *sql.DB, pages int, now func() time.Time) (int64, time.Duration, error) {
	tx, err := beginWriteTx(ctx, db)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	started := now()
	var before, after int64
	if err := tx.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&before); err != nil {
		return 0, 0, err
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA incremental_vacuum(%d)`, pages)); err != nil {
		return 0, 0, err
	}
	if err := tx.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&after); err != nil {
		return 0, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return before - after, now().Sub(started), nil
}

// nextFreeSpaceStep is the number of pages for the step after one that
// returned up to the given number of pages and held the write lock for held.
func nextFreeSpaceStep(pages int, held time.Duration) int {
	switch {
	case held > freeSpaceHold:
		return max(pages/2, 1)
	case held < freeSpaceHold/2:
		return min(2*pages, incrementalVacuumPageLimit)
	}
	return pages
}

// checkpointPassive copies the write-ahead log into the database file as far
// as readers allow, without waiting for them or for writers. It reports
// whether the whole log is copied, after which SQLite shortens the file and
// starts the log from its beginning again.
func checkpointPassive(ctx context.Context, db *sql.DB) (bool, error) {
	var busy, logFrames, copied int64
	if err := db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(PASSIVE)`).Scan(&busy, &logFrames, &copied); err != nil {
		return false, err
	}
	return busy == 0 && copied == logFrames, nil
}

// waitForPause waits for the pause, or until ctx ends.
func waitForPause(ctx context.Context, pause time.Duration) error {
	timer := time.NewTimer(pause)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
