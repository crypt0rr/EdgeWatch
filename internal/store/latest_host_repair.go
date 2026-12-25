package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const (
	// latestHostRepairTime ends a repair transaction once it has run this
	// long, whatever number of addresses it was given. It repairs at least
	// one.
	latestHostRepairTime = 200 * time.Millisecond

	// latestHostFirstWindow and latestHostWindowGrowth size the steps of
	// newestObservation.
	latestHostFirstWindow  = 32
	latestHostWindowGrowth = 4
)

// latestScanHostKey is the primary key of a latest_scan_hosts row.
type latestScanHostKey struct {
	tenantID string
	address  string
}

// observedScanSQL is the predicate of a scan whose hosts the latest-host
// projection may show, on the alias s: a successful scan of a job whose
// history is not being purged.
const observedScanSQL = `s.status='success'
 AND NOT EXISTS (SELECT 1 FROM job_history_purges AS purge WHERE purge.tenant_id=s.tenant_id AND purge.job_id=s.job_id)`

const (
	// latestHostRowsSQL counts the host rows of an address, in every retained
	// scan, up to a limit.
	latestHostRowsSQL = `SELECT COUNT(*) FROM (SELECT 1 FROM scan_hosts WHERE address=? LIMIT ?)`

	// latestHostByAddressSQL reads every host row of an address and returns
	// the tenant's newest scan among them. The CROSS JOIN keeps the address
	// in front: the planner could otherwise read every scan of the tenant.
	latestHostByAddressSQL = `SELECT s.id FROM scan_hosts AS h CROSS JOIN scans AS s ON s.id=h.scan_id
WHERE h.address=? AND s.tenant_id=? AND ` + observedScanSQL + `
ORDER BY s.finished_at DESC,s.id DESC LIMIT 1`

	// latestHostWindowEndSQL returns the scan that ends a window of the
	// tenant's scans, which begins below the given scan, newest first.
	latestHostWindowEndSQL = `SELECT s.finished_at,s.id FROM scans AS s
WHERE s.tenant_id=? AND (s.finished_at,s.id)<(?,?)
ORDER BY s.finished_at DESC,s.id DESC LIMIT 1 OFFSET ?`

	// latestHostByScanSQL reads that window from new to old and stops at the
	// first scan that has the address.
	latestHostByScanSQL = `SELECT s.id FROM scans AS s
WHERE s.tenant_id=? AND (s.finished_at,s.id)<(?,?) AND (s.finished_at,s.id)>=(?,?) AND ` + observedScanSQL + `
 AND EXISTS (SELECT 1 FROM scan_hosts AS h WHERE h.scan_id=s.id AND h.address=?)
ORDER BY s.finished_at DESC,s.id DESC LIMIT 1`

	// latestHostDeleteSQL and latestHostInsertSQL replace a projection row
	// with a scan's observation of the address. The columns mirror
	// saveScanHostsExec.
	latestHostDeleteSQL = `DELETE FROM latest_scan_hosts WHERE tenant_id=? AND address=?`
	latestHostInsertSQL = `INSERT INTO latest_scan_hosts(tenant_id,address,scan_id,job_id,job,finished_at,data_quality,address_family,source_targets_json,dns_names_json,host_json,search_text,open_ports,open_filtered_ports,tcp_present,udp_present,tcp_open_ports,tcp_open_filtered_ports,udp_open_ports,udp_open_filtered_ports)
SELECT s.tenant_id,h.address,h.scan_id,COALESCE(s.job_id,''),s.job,s.finished_at,h.data_quality,h.address_family,h.source_targets_json,h.dns_names_json,h.host_json,h.search_text,h.open_ports,h.open_filtered_ports,h.tcp_present,h.udp_present,h.tcp_open_ports,h.tcp_open_filtered_ports,h.udp_open_ports,h.udp_open_filtered_ports
FROM scan_hosts AS h CROSS JOIN scans AS s ON s.id=h.scan_id
WHERE h.scan_id=? AND h.address=? AND s.tenant_id=?`
)

// latestHostRepair replaces rows of latest_scan_hosts, one address at a
// time, with what rebuildLatestScanHostsTx would write for them: the newest
// retained observation in the address's tenant, or none. It belongs to one
// transaction.
type latestHostRepair struct {
	tx                                              *sql.Tx
	rows, byAddress, windowEnd, byScan, del, insert *sql.Stmt
	// tenants records which tenants may have rows: those that are neither
	// being deleted nor deleted.
	tenants map[string]bool
	// firstWindow is latestHostFirstWindow, or another window in tests.
	firstWindow int
	// read is how many scans and rows the lookups could read so far, for
	// tests.
	read int
}

func newLatestHostRepair(ctx context.Context, tx *sql.Tx) (*latestHostRepair, error) {
	var err error
	prepare := func(statement string) *sql.Stmt {
		if err != nil {
			return nil
		}
		var stmt *sql.Stmt
		stmt, err = tx.PrepareContext(ctx, statement)
		return stmt
	}
	r := &latestHostRepair{
		tx:          tx,
		rows:        prepare(latestHostRowsSQL),
		byAddress:   prepare(latestHostByAddressSQL),
		windowEnd:   prepare(latestHostWindowEndSQL),
		byScan:      prepare(latestHostByScanSQL),
		del:         prepare(latestHostDeleteSQL),
		insert:      prepare(latestHostInsertSQL),
		tenants:     map[string]bool{},
		firstWindow: latestHostFirstWindow,
	}
	if err != nil {
		r.close()
		return nil, err
	}
	return r, nil
}

func (r *latestHostRepair) close() {
	for _, stmt := range []*sql.Stmt{r.rows, r.byAddress, r.windowEnd, r.byScan, r.del, r.insert} {
		if stmt != nil {
			_ = stmt.Close()
		}
	}
}

// repair replaces the row of key.
func (r *latestHostRepair) repair(ctx context.Context, key latestScanHostKey) error {
	if _, err := r.del.ExecContext(ctx, key.tenantID, key.address); err != nil {
		return err
	}
	shown, known := r.tenants[key.tenantID]
	if !known {
		if err := r.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM tenants WHERE id=? AND state IN ('active','disabled'))`, key.tenantID).Scan(&shown); err != nil {
			return err
		}
		r.tenants[key.tenantID] = shown
	}
	if !shown {
		return nil
	}
	scanID, err := r.newestObservation(ctx, key)
	if err != nil || scanID == "" {
		return err
	}
	_, err = r.insert.ExecContext(ctx, scanID, key.address, key.tenantID)
	return err
}

// newestObservation returns the tenant's newest scan that observed the
// address, in the order of the full rebuild, or "" when none is retained.
//
// Neither way to find it is fast for every address. Reading the tenant's
// scans from new to old ends at once for an address that a recent scan saw,
// however long its history is, but passes every scan for one that only old
// scans saw, or none of them. Reading the address's own rows is fast for a
// rare address, but reads its complete history for a common one. So this
// looks through a window of the newest scans, and widens it until the
// address has no more rows than the window has scans. The work then stays
// within a small factor of the cheaper way.
func (r *latestHostRepair) newestObservation(ctx context.Context, key latestScanHostKey) (string, error) {
	// Every stored time sorts before "~" and at or after "".
	fromTime, fromID := "~", ""
	for window := r.firstWindow; ; window *= latestHostWindowGrowth {
		var rows int
		if err := r.rows.QueryRowContext(ctx, key.address, window+1).Scan(&rows); err != nil || rows == 0 {
			return "", err
		}
		if rows <= window {
			r.read += rows
			return scanIDOrNone(r.byAddress.QueryRowContext(ctx, key.address, key.tenantID))
		}
		r.read += window
		endTime, endID := "", ""
		err := r.windowEnd.QueryRowContext(ctx, key.tenantID, fromTime, fromID, window-1).Scan(&endTime, &endID)
		last := errors.Is(err, sql.ErrNoRows)
		if err != nil && !last {
			return "", err
		}
		scanID, err := scanIDOrNone(r.byScan.QueryRowContext(ctx, key.tenantID, fromTime, fromID, endTime, endID, key.address))
		if err != nil || scanID != "" || last {
			return scanID, err
		}
		fromTime, fromID = endTime, endID
	}
}

// scanIDOrNone reads a scan ID, or "" when the statement found none.
func scanIDOrNone(row *sql.Row) (string, error) {
	var id string
	if err := row.Scan(&id); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	return id, nil
}

// repairLatestScanHostsTx repairs the rows of keys in order until limit has
// passed since started, and returns how many it repaired, at least one. The
// caller commits, and repairs the others in its next transaction.
func repairLatestScanHostsTx(ctx context.Context, tx *sql.Tx, keys []latestScanHostKey, started time.Time, limit time.Duration) (int, error) {
	if len(keys) == 0 {
		return 0, nil
	}
	repair, err := newLatestHostRepair(ctx, tx)
	if err != nil {
		return 0, err
	}
	defer repair.close()
	for i, key := range keys {
		if i > 0 && time.Since(started) >= limit {
			return i, nil
		}
		if err := repair.repair(ctx, key); err != nil {
			return i, err
		}
	}
	return len(keys), nil
}
