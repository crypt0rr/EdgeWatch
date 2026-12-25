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
// holds the write lock. The series cuts the number when a transaction held
// the lock longer than maintenanceHoldLimit, and doubles it, up to the limit,
// while the transactions are short. It starts with the limit, or with a few
// rows of a table whose rows can be large.
type batchSizer struct {
	size, limit int
}

func newBatchSizer(table string, limit int) batchSizer {
	size := limit
	if largeRowTables[table] {
		size = min(maintenanceFirstBatch, limit)
	}
	return batchSizer{size: size, limit: limit}
}

// committed sets the size after a transaction that held the lock for held.
func (b *batchSizer) committed(held time.Duration) {
	switch {
	case held > maintenanceHoldLimit:
		b.size = max(1, min(b.size/2, int(int64(b.size)*int64(maintenanceHoldLimit)/int64(held))))
	case held < maintenanceHoldLimit/4:
		b.size = min(b.limit, 2*b.size)
	}
}
