package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// parentWindows lists the rows of a parent table, such as scans, that still
// have rows for a maintenance pass in a child table, one window after the
// other. The pass deletes or changes the child rows of a window in short
// transactions, which then neither look for the parents nor pass those that
// have no rows left: in a long history that would take longer than the work.
//
// A window is read outside a write transaction. It holds the IDs of parents,
// which are random and never used again, so it stays right whatever another
// writer does until a transaction uses it. The rowids of the child rows would
// not: SQLite gives the rowid of a deleted row to a new one, which can belong
// to another job. The transactions look them up themselves.
type parentWindows struct {
	db *sql.DB
	// statement selects the next parents that have rows: the columns of
	// their position in the order of the list, and then their ID. Its
	// arguments are args, the position that they follow, and their number.
	statement string
	args      []any
	// size is the most parents that a window lists. A transaction looks at
	// each of them once, so a few hundred take it a millisecond or two.
	size int
	// first is a position before every parent, and position that of the last
	// parent of the previous window, or nil before the first window.
	first, position []any
}

// next returns the IDs of the next window as a JSON array, or "" when no
// parent has rows. It looks through all parents again before it says so,
// because the position of a parent can change while the pass runs, as that
// of a scan cycle does when it ends.
func (w *parentWindows) next(ctx context.Context) (string, error) {
	for {
		again := w.position != nil
		ids, err := w.read(ctx)
		if err != nil {
			return "", err
		}
		if len(ids) < w.size {
			w.position = nil
		}
		if len(ids) > 0 {
			window, err := json.Marshal(ids)
			return string(window), err
		}
		if !again {
			return "", nil
		}
	}
}

func (w *parentWindows) read(ctx context.Context) ([]string, error) {
	position := w.position
	if position == nil {
		position = w.first
	}
	args := append(slices.Concat(w.args, position), w.size)
	rows, err := w.db.QueryContext(ctx, w.statement, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		last := make([]any, len(w.first))
		columns := make([]any, 0, len(last)+1)
		for i := range last {
			columns = append(columns, &last[i])
		}
		if err := rows.Scan(append(columns, &id)...); err != nil {
			return nil, err
		}
		ids, w.position = append(ids, id), last
	}
	return ids, rows.Err()
}

// purgeChildTables are the tables whose rows a purge finds through
// parentWindows, with their parent table and the column that holds the
// parent's ID. A job or a tenant can have hundreds of thousands of scans and
// scan cycles. The other parents, such as the jobs of a tenant, are few
// enough for each transaction to pass them all.
var purgeChildTables = map[string]struct{ parent, column string }{
	"scan_hosts":                       {"scans", "scan_id"},
	"legacy_scan_host_backfill":        {"scans", "scan_id"},
	"scan_cycle_units":                 {"scan_cycles", "cycle_id"},
	"scan_cycle_discovery_checkpoints": {"scan_cycles", "cycle_id"},
}

// purgeParents selects the parents that belong to a purge.
type purgeParents struct {
	// owner is their predicate on the alias parent, with the arguments of
	// the purge's steps.
	owner string
	// position lists columns that an index holds in this order, after those
	// that owner compares with a value, and which tell all parents apart. A
	// window begins where the previous one ended. first is a position before
	// every parent.
	position string
	first    []any
}

// windows returns the statement of parentWindows for a child table.
func (p purgeParents) windows(table, child, column string) string {
	return `SELECT ` + p.position + `,parent.id FROM ` + table + ` AS parent
WHERE ` + p.owner + ` AND (` + p.position + `)>(?` + strings.Repeat(`,?`, len(p.first)-1) + `)
 AND EXISTS (SELECT 1 FROM ` + child + ` AS child WHERE child.` + column + `=parent.id)
ORDER BY ` + p.position + ` LIMIT ?`
}

// purgeRows deletes the rows of one purge step, a batch for each transaction.
type purgeRows struct {
	table string
	// rowids selects the rows of the step, with args. The step of a search
	// index has none, and deletes nothing itself.
	rowids string
	args   []any
	// windows lists the parents of the rows of a table in purgeChildTables,
	// whose ID is in column, and window is the current one.
	windows *parentWindows
	column  string
	window  string
}

// newPurgeRows returns the rows of a step, found through windows of at most
// windowSize parents when its table is in purgeChildTables.
func newPurgeRows(db *sql.DB, table, rowids string, parents map[string]purgeParents, windowSize int, args ...any) *purgeRows {
	rows := &purgeRows{table: table, rowids: rowids, args: args}
	if child, ok := purgeChildTables[table]; ok {
		owned := parents[child.parent]
		rows.column = child.column
		rows.windows = &parentWindows{db: db, statement: owned.windows(child.parent, table, child.column), args: args, size: windowSize, first: owned.first}
	}
	return rows
}

// prepare lists the parents of the next batch, before its transaction.
func (r *purgeRows) prepare(ctx context.Context) (err error) {
	if r.windows != nil && r.window == "" {
		if r.window, err = r.windows.next(ctx); err != nil {
			return fmt.Errorf("list the parents of %s: %w", r.table, err)
		}
	}
	return nil
}

// statement returns the statement that deletes the next rows, and its
// arguments apart from the last, which is their number. It is "" when the
// step has nothing to delete.
func (r *purgeRows) statement() (string, []any) {
	rowids, args := r.rowids, r.args
	if r.windows != nil {
		if r.window == "" {
			return "", nil
		}
		// The CROSS JOIN keeps the window in front, so the transaction reads
		// the rows of its parents only.
		rowids, args = `SELECT child.rowid FROM json_each(?) AS parent CROSS JOIN `+r.table+` AS child ON child.`+r.column+`=parent.value`, []any{r.window}
	}
	if rowids == "" {
		return "", nil
	}
	return `DELETE FROM ` + r.table + ` WHERE rowid IN (` + rowids + ` LIMIT ?)`, args
}

// deleteBatch deletes at most size of the rows in tx. It returns how many it
// deleted, and whether that ends the step because no row is left.
func (r *purgeRows) deleteBatch(ctx context.Context, tx *sql.Tx, size int) (deleted int64, done bool, err error) {
	statement, args := r.statement()
	if statement == "" {
		return 0, true, nil
	}
	deleted, err = execCount(ctx, tx, statement, append(slices.Clone(args), size)...)
	if err != nil || deleted == int64(size) {
		return deleted, false, err
	}
	// The window has no rows left. The step ends when there is no other one.
	r.window = ""
	return deleted, r.windows == nil, nil
}
