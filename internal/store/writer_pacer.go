package store

import (
	"context"
	"sync"
	"time"
)

const (
	// maintenanceHoldLimit is how long maintenance work holds SQLite's write
	// lock, over its consecutive transactions, before it pauses.
	maintenanceHoldLimit = 250 * time.Millisecond
	// maintenancePause is how long it then leaves the lock alone. A process
	// that waits for the lock, such as a host command, asks for it again at
	// least every 100 ms until its busy timeout ends, so a longer pause gives
	// it a turn. A shorter one, or none, lets the next transaction take the
	// lock first each time.
	maintenancePause = 150 * time.Millisecond
	// maintenanceHoldTarget is how long a transaction of a batchSizer should
	// hold the lock. It leaves some room below the limit, because the time
	// of a transaction varies.
	maintenanceHoldTarget = maintenanceHoldLimit * 4 / 5
	// maintenanceFirstBatch is the number of rows that the first of a series
	// of transactions deletes from a table of largeRowTables.
	maintenanceFirstBatch = 16
)

// writerPacer makes the maintenance work of a store, such as a purge or a
// retention pass, leave the database's single writer to other processes in
// between. Short transactions alone do not do that: SQLite hands the lock to
// whoever asks first, not to whoever waits.
//
// Every write of such a pass takes a turn, which lasts until the pause that
// may follow the write has ended. The passes of a store run at the same time
// and share its pacer, so none of them takes the lock while another pauses.
// The zero value is ready to use.
type writerPacer struct {
	once sync.Once
	// taken holds a value during a turn.
	taken chan struct{}
	// total is how long the turns since the last pause held the write lock.
	// Only the current turn uses it.
	total time.Duration
	// limit replaces maintenanceHoldLimit in tests, and wait the pause.
	limit time.Duration
	wait  func(ctx context.Context, pause time.Duration) error
}

// turn waits for the turns of the other passes, runs transaction, which
// returns how long it held the write lock, and pauses once the turns since
// the last pause held it for maintenanceHoldLimit. It returns the error of
// the transaction, or that of the context when it ends the wait or the
// pause; the transaction is committed in the latter case. A caller must not
// hold the store's writer connection, and must not take a turn within a turn.
// A nil pacer runs the transaction alone.
func (p *writerPacer) turn(ctx context.Context, transaction func() (held time.Duration, err error)) error {
	if p == nil {
		_, err := transaction()
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p.once.Do(func() { p.taken = make(chan struct{}, 1) })
	select {
	case p.taken <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-p.taken }()
	held, err := transaction()
	p.total += held
	if err != nil {
		return err
	}
	limit := p.limit
	if limit == 0 {
		limit = maintenanceHoldLimit
	}
	if p.total < limit {
		return nil
	}
	p.total = 0
	if p.wait != nil {
		return p.wait(ctx, maintenancePause)
	}
	timer := time.NewTimer(maintenancePause)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// write is a turn that counts all of its time as time that it held the write
// lock, for a write that does not measure it.
func (p *writerPacer) write(ctx context.Context, write func() error) error {
	return p.turn(ctx, func() (time.Duration, error) {
		started := time.Now()
		err := write()
		return time.Since(started), err
	})
}

// largeRowTables hold the result of a scan, or of a part of it, in each row,
// which can be many megabytes.
var largeRowTables = map[string]bool{"scans": true, "scan_cycle_units": true}

// batchSizer sets how many rows of a table each of a series of transactions
// deletes. The time that deleting a row takes depends on its size and its
// indexes, so a fixed number of rows does not bound how long a transaction
// holds the write lock. The series starts with the limit, or with a few rows
// of a table whose rows can be large, and goes on with the number that takes
// about maintenanceHoldTarget. It grows to twice the rows of a transaction at
// most, because the next rows can be larger.
//
// A transaction can also have a part that takes the same time for any number
// of rows, such as a search for them or a slow disk at the commit. Fewer rows
// do not make that part shorter, they only repeat it more often. So the sizer
// compares transactions of different sizes to tell the two parts apart, and
// gives the rows at least half the time of the fixed part. A transaction
// exceeds the limit for that only when the fixed part takes most of it.
type batchSizer struct {
	size, limit int
	// rows and held are those of the last transaction, and fixed is the time
	// that its rows did not take, as far as the sizer knows.
	rows        int
	held, fixed time.Duration
}

func newBatchSizer(table string, limit int) batchSizer {
	size := limit
	if largeRowTables[table] {
		size = min(maintenanceFirstBatch, limit)
	}
	return batchSizer{size: size, limit: limit}
}

// committed sets the size after a transaction that deleted rows and held the
// lock for held.
func (b *batchSizer) committed(deleted int64, held time.Duration) {
	rows, last, lastHeld := int(deleted), b.rows, b.held
	b.rows, b.held = rows, held
	switch {
	case lastHeld > 0 && rows != last && 2*min(rows, last) <= max(rows, last):
		perRow := max(0, (held-lastHeld)/time.Duration(rows-last))
		b.fixed = max(0, held-time.Duration(rows)*perRow)
		b.size = min(max(b.size, 2*rows), b.fitting(perRow))
	case rows == 0:
		// Only the fixed part, which the next transaction is compared with.
	case held > maintenanceHoldLimit, held > maintenanceHoldLimit/2 && b.size < b.limit:
		// The rows or the fixed part: a transaction of another size tells.
		b.size = min(rows/2, b.fitting((held-b.fixed)/time.Duration(rows)))
		if rows == 1 {
			b.size = 2
		}
	case held <= maintenanceHoldLimit/2 && rows >= b.size:
		b.size *= 2
	}
	b.size = min(max(1, b.size), b.limit)
}

// fitting returns how many rows, which take perRow each, fit into a
// transaction with the fixed part.
func (b *batchSizer) fitting(perRow time.Duration) int {
	return int(max(maintenanceHoldTarget-b.fixed, b.fixed/2) / max(1, perRow))
}
