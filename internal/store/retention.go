package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/crypt0rr/edgewatch/internal/model"
)

type PruneStats struct {
	Scans              int64
	Events             int64
	SentOutbox         int64
	FailedOutbox       int64
	CoalescedOutbox    int64
	ChangeWindowEvents int64
	ChangeWindowRefs   int64
	ChangeWindows      int64
	QuarantinedOutbox  int64
	Revisions          int64
	Cycles             int64
	IncidentReviews    int64
	RDAPCache          int64
	FTSOptimized       bool
	FTSDeferred        bool
	ReclaimedPages     int64
}

// retentionBatchSize bounds both lock duration and rollback cost. Retention
// is maintenance work and may be resumed safely after cancellation or a
// process restart; one very large transaction must not monopolize SQLite's
// writer connection for the lifetime of the deployment. A transaction
// deletes at most this many rows of one table, and the rows that their
// foreign keys cascade into stay within the same bound: the host rows of
// expired scans and the units and discovery checkpoints of expired cycles
// are deleted before their parents, and a scan has at most one backfill
// checkpoint.
const retentionBatchSize = 500

// retentionOptions bound the transactions that delete expired scans and
// cycles with their child rows.
type retentionOptions struct {
	// parentBatchSize bounds the scans, or the cycles, that one transaction
	// deletes.
	parentBatchSize int
	// childBatchSize bounds the child rows that one transaction deletes: a
	// scan's host rows, each with its search row, or a cycle's units or
	// discovery checkpoints.
	childBatchSize int
	// afterBatch runs after each committed transaction that deletes
	// expired scans, cycles or their child rows, with the table it deleted
	// from. Tests use it to measure each transaction and to prove that
	// other writers make progress between them.
	afterBatch func(ctx context.Context, table string) error
}

var defaultRetentionOptions = retentionOptions{parentBatchSize: retentionBatchSize, childBatchSize: retentionBatchSize}

// ftsMaintenanceBudget keeps maintenance from monopolizing the single
// writable SQLite connection. A later retention pass can retry if a large FTS
// index cannot be optimized within this bounded window.
const ftsMaintenanceBudget = 10 * time.Second

// incrementalVacuumPageLimit caps the amount of file reclamation performed by
// one retention pass. Full VACUUM is intentionally not run by the daemon: it
// requires an exclusive lock and can pause scans for the size of the database.
const incrementalVacuumPageLimit = 1000

// ftsMergePageLimit bounds the amount of FTS5 segment work performed for one
// index during a retention pass.  Unlike the optimize command, merge only
// processes a finite number of pages; subsequent passes continue from the
// remaining segments instead of restarting a whole-index operation.
const ftsMergePageLimit = 128

// retentionProtectedScans is a connection-local temporary projection.  It is
// populated once before the scan-pruning loop, so every bounded DELETE batch
// performs an indexed lookup rather than repeatedly decoding each job's
// runtime JSON while SQLite's writer is held.
const retentionProtectedScans = "edgewatch_retention_protected_scans"

// retentionExpiredScans is a connection-local temporary list of the expired
// scans that one batch deletes. Their host rows are deleted first, in
// transactions of their own, so the transaction that deletes the scans
// cascades only into their legacy backfill checkpoints, at most one each.
const retentionExpiredScans = "edgewatch_retention_expired_scans"

// retentionExpiredCycles is the same list for expired cycles, whose units
// and discovery checkpoints are deleted before the cycles.
const retentionExpiredCycles = "edgewatch_retention_expired_cycles"

// purgedTenantStates is the SQL list of the tenant states in which retention
// leaves a tenant's rows to the tenant purge: a tenant that is being deleted,
// and the tombstone of a deleted one. The purge erases those rows itself, so
// retention neither deletes nor rewrites them. A disabled tenant is paused,
// but its history keeps ageing out.
const purgedTenantStates = `('` + TenantStateDeleting + `','` + TenantStateDeleted + `')`

func (p PruneStats) Total() int64 {
	return p.Scans + p.Events + p.SentOutbox + p.FailedOutbox + p.CoalescedOutbox + p.ChangeWindowEvents + p.ChangeWindowRefs + p.ChangeWindows + p.QuarantinedOutbox + p.Revisions + p.Cycles + p.IncidentReviews + p.RDAPCache
}

// PruneWithStats removes rows outside the configured retention window while
// preserving every active baseline scan and the current revision of each job.
// Delivery rows that are still pending (or have retry attempts remaining) are
// never removed; only sent rows and terminal failures are eligible. Each
// bounded batch is committed independently, making the operation resumable
// and allowing cancellation between batches without holding the writer lock
// for the whole retained history.
// Restore-quarantined deliveries are expired by the same cutoff, except while
// their tenant purge is pending.
//
// The pass covers every tenant, and a disabled tenant's history keeps ageing
// out. The history of a tenant that is being deleted, or has been deleted, is
// left alone, because the tenant purge owns it; the projection repair only
// drops such a tenant's latest-host rows once the purge has removed their
// scans. Events and deliveries without a tenant belong to the platform and
// are pruned as before.
func (ss *SystemStore) PruneWithStats(ctx context.Context, before time.Time) (PruneStats, error) {
	return ss.pruneWithStats(ctx, before, defaultRetentionOptions)
}

func (ss *SystemStore) pruneWithStats(ctx context.Context, before time.Time, options retentionOptions) (PruneStats, error) {
	var stats PruneStats
	// Retained timestamps are stored with sqliteTimestamp's fixed-width
	// fractional seconds. Keep the cutoff in that same representation so
	// SQLite's text ordering remains chronological when a value has trailing
	// zeroes (RFC3339Nano would trim them and make a newer row sort before the
	// cutoff).
	cutoff := sqliteTimestamp(before)
	// NOT EXISTS avoids SQL's NULL semantics: most state rows do not yet have a
	// baseline_scan_id, and a NOT IN subquery containing NULL would protect every
	// old scan from pruning.
	deletedScans, err := ss.deleteScanRetentionBatches(ctx, cutoff, options)
	if err != nil {
		return stats, err
	}
	stats.Scans = deletedScans
	// A projection row is a copy rather than a foreign-key child of its source
	// scan. Repair on every pass, even when this pass removed no scans, so a row
	// left dangling by an interrupted/older retention run cannot survive until
	// another deletion happens to trigger cleanup. Each repair transaction is
	// bounded by retentionBatchSize.
	if err := ss.store.repairLatestScanHosts(ctx); err != nil {
		return stats, err
	}

	stats.Events, err = ss.deleteRetentionBatches(ctx, `DELETE FROM events WHERE rowid IN (SELECT rowid FROM events AS event WHERE created_at < ?
		AND NOT EXISTS (SELECT 1 FROM tenants WHERE tenants.id = event.tenant_id AND tenants.state IN `+purgedTenantStates+`) ORDER BY created_at,rowid LIMIT ?)`, cutoff)
	if err != nil {
		return stats, err
	}
	stats.SentOutbox, err = ss.deleteRetentionBatches(ctx, `DELETE FROM outbox WHERE rowid IN (SELECT rowid FROM outbox AS delivery WHERE sent_at IS NOT NULL AND sent_at < ?
		AND NOT EXISTS (SELECT 1 FROM tenants WHERE tenants.id = delivery.tenant_id AND tenants.state IN `+purgedTenantStates+`) ORDER BY sent_at,rowid LIMIT ?)`, cutoff)
	if err != nil {
		return stats, err
	}
	stats.FailedOutbox, err = ss.deleteRetentionBatches(ctx, `DELETE FROM outbox WHERE rowid IN (SELECT rowid FROM outbox AS delivery WHERE sent_at IS NULL AND (attempts >= ? OR terminal_at <> '') AND next_at < ?
		AND NOT EXISTS (SELECT 1 FROM tenants WHERE tenants.id = delivery.tenant_id AND tenants.state IN `+purgedTenantStates+`) ORDER BY next_at,rowid LIMIT ?)`, deliveryMaxAttempts, cutoff)
	if err != nil {
		return stats, err
	}
	// Coalesced change alerts are intentionally neither sent nor terminal.
	// Keep them out of delivery health while allowing the normal retention
	// window to reclaim them after their summary has been durable.
	stats.CoalescedOutbox, err = ss.deleteRetentionBatches(ctx, `DELETE FROM outbox WHERE rowid IN (SELECT rowid FROM outbox AS delivery WHERE sent_at IS NULL AND coalesced_at<>'' AND coalesced_at < ?
		AND NOT EXISTS (SELECT 1 FROM tenants WHERE tenants.id = delivery.tenant_id AND tenants.state IN `+purgedTenantStates+`) ORDER BY coalesced_at,rowid LIMIT ?)`, cutoff)
	if err != nil {
		return stats, err
	}
	// Close summaries and their compact evidence live independently from the
	// ordinary event-retention table. Keep due reviews and open windows
	// indefinitely; expire other closed windows only after the configured
	// history cutoff. Children are deleted in bounded batches before parents,
	// and a parent stays while any delivery still points to it. Sent, terminal,
	// and coalesced deliveries are pruned above when they have aged out.
	windowEligible := `window.closed_at<>'' AND window.closed_at < ? AND window.review_state<>'due'
		AND NOT EXISTS (SELECT 1 FROM outbox AS delivery WHERE delivery.change_window_id=window.id)
		AND NOT EXISTS (SELECT 1 FROM tenants WHERE tenants.id=job.tenant_id AND tenants.state IN ` + purgedTenantStates + `)`
	windowEvents, err := ss.deleteRetentionBatches(ctx, `DELETE FROM change_window_events WHERE rowid IN (
		SELECT event.rowid FROM change_window_events AS event JOIN change_windows AS window ON window.id=event.window_id
		JOIN jobs AS job ON job.id=window.job_id WHERE `+windowEligible+` ORDER BY window.closed_at,event.rowid LIMIT ?)`, cutoff)
	if err != nil {
		return stats, err
	}
	stats.ChangeWindowEvents = windowEvents
	windowRefs, err := ss.deleteRetentionBatches(ctx, `DELETE FROM change_window_refs WHERE rowid IN (
		SELECT ref.rowid FROM change_window_refs AS ref JOIN change_windows AS window ON window.id=ref.window_id
		JOIN jobs AS job ON job.id=window.job_id WHERE `+windowEligible+` ORDER BY window.closed_at,ref.rowid LIMIT ?)`, cutoff)
	if err != nil {
		return stats, err
	}
	stats.ChangeWindowRefs = windowRefs
	windowRows, err := ss.deleteRetentionBatches(ctx, `DELETE FROM change_windows WHERE rowid IN (
		SELECT window.rowid FROM change_windows AS window JOIN jobs AS job ON job.id=window.job_id WHERE `+windowEligible+`
		AND NOT EXISTS (SELECT 1 FROM change_window_events AS event WHERE event.window_id=window.id)
		AND NOT EXISTS (SELECT 1 FROM change_window_refs AS ref WHERE ref.window_id=window.id)
		ORDER BY window.closed_at,window.rowid LIMIT ?)`, cutoff)
	if err != nil {
		return stats, err
	}
	stats.ChangeWindows = windowRows
	stats.QuarantinedOutbox, err = ss.deleteRetentionBatches(ctx, `DELETE FROM restore_quarantined_deliveries WHERE rowid IN (SELECT delivery.rowid FROM restore_quarantined_deliveries AS delivery WHERE quarantined_at < ?
		AND NOT EXISTS (SELECT 1 FROM tenants WHERE tenants.id = delivery.tenant_id AND tenants.state IN `+purgedTenantStates+`) ORDER BY quarantined_at,rowid LIMIT ?)`, cutoff)
	if err != nil {
		return stats, err
	}

	// Older releases kept completed cycle payloads until the cycle itself was
	// pruned. Once a merged scan already references a completed cycle, those
	// per-unit snapshots are no longer needed for crash recovery, and an
	// expired or discarded cycle never resumes; reclaim them during the
	// regular retention pass while preserving unit metadata.
	if err := ss.clearFinishedCyclePayloads(ctx); err != nil {
		return stats, err
	}

	// Keep the newest revision for every job regardless of age. Older revisions
	// contain immutable historical definitions and may be discarded after their
	// retention window because scans retain their own snapshots.
	stats.Revisions, err = ss.deleteRetentionBatches(ctx, `DELETE FROM job_revisions WHERE rowid IN (SELECT revision.rowid FROM job_revisions AS revision
			WHERE created_at < ?
			AND revision < COALESCE((SELECT MAX(current.revision) FROM jobs AS current WHERE current.id = revision.job_id), revision)
			AND NOT EXISTS (SELECT 1 FROM scans WHERE scans.job_id = revision.job_id AND scans.job_revision = revision.revision)
			AND NOT EXISTS (SELECT 1 FROM jobs AS owner JOIN tenants ON tenants.id = owner.tenant_id WHERE owner.id = revision.job_id AND tenants.state IN `+purgedTenantStates+`) ORDER BY revision.created_at,revision.rowid LIMIT ?)`, cutoff)
	if err != nil {
		return stats, err
	}

	// Cycle metadata is part of the resumable execution history. Keep active
	// cycles indefinitely (their finished_at is empty) and keep terminal cycles
	// while a retained scan still points at them. Once both the cycle and any
	// referencing scan fall outside retention, the cycle goes with its units
	// and discovery checkpoints, which are deleted first, in bounded
	// transactions, rather than through the foreign-key cascade.
	stats.Cycles, err = ss.deleteCycleRetentionBatches(ctx, cutoff, options)
	if err != nil {
		return stats, err
	}
	stats.IncidentReviews, err = ss.deleteIncidentReviewRetentionBatches(ctx, cutoff)
	if err != nil {
		return stats, err
	}

	// RDAP registration data is a short-lived enrichment cache rather than
	// retained scan history. Remove rows once their seven-day stale window has
	// elapsed, even when the deployment retains scans for much longer.
	rdapCutoff := sqliteTimestamp(time.Now())
	stats.RDAPCache, err = ss.deleteRetentionBatches(ctx, `DELETE FROM rdap_cache WHERE rowid IN (SELECT rowid FROM rdap_cache WHERE stale_until < ? ORDER BY stale_until,rowid LIMIT ?)`, rdapCutoff)
	if err != nil {
		return stats, err
	}
	if stats.Scans > 0 {
		maintenance, maintenanceErr := ss.store.maintainSearchIndexes(ctx)
		stats.FTSOptimized = maintenance.Optimized
		stats.FTSDeferred = maintenance.Deferred
		stats.ReclaimedPages = maintenance.ReclaimedPages
		if maintenanceErr != nil {
			return stats, maintenanceErr
		}
	}
	return stats, nil
}

// deleteIncidentReviewRetentionBatches bounds both the number of review
// parents deleted and the cascading history snapshots (at most 20 per row).
// Active reviews and rows owned by a tenant/job purge are left to those
// lifecycles.
func (ss *SystemStore) deleteIncidentReviewRetentionBatches(ctx context.Context, cutoff string) (int64, error) {
	const parentBatch = 25
	const statement = `DELETE FROM incident_reviews WHERE rowid IN (
		SELECT review.rowid FROM incident_reviews AS review
		JOIN jobs AS job ON job.id=review.job_id
		JOIN tenants AS tenant ON tenant.id=job.tenant_id
		WHERE review.closed_at<>'' AND review.closed_at<?
		AND tenant.state NOT IN ` + purgedTenantStates + `
		AND NOT EXISTS (SELECT 1 FROM job_history_purges AS purge WHERE purge.tenant_id=job.tenant_id AND purge.job_id=job.id)
		ORDER BY review.closed_at,review.rowid LIMIT ?)`
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		tx, err := ss.store.DB.BeginTx(ctx, nil)
		if err != nil {
			return total, err
		}
		result, err := tx.ExecContext(ctx, statement, cutoff, parentBatch)
		if err != nil {
			_ = tx.Rollback()
			return total, fmt.Errorf("incident review retention batch: %w", err)
		}
		count, err := result.RowsAffected()
		if err != nil {
			_ = tx.Rollback()
			return total, err
		}
		if err := tx.Commit(); err != nil {
			return total, err
		}
		total += count
		if count < parentBatch {
			return total, nil
		}
	}
}

type searchMaintenanceStats struct {
	Optimized      bool
	Deferred       bool
	ReclaimedPages int64
}

// maintainSearchIndexes compacts FTS5 segments after retention deletes and
// performs a bounded incremental page vacuum when the database was created
// with incremental auto-vacuum enabled. The operation is deliberately
// best-effort in scope but returns errors so callers can surface a retryable
// maintenance failure; all history deletions have already committed in
// bounded transactions by this point.
func (s *Store) maintainSearchIndexes(ctx context.Context) (searchMaintenanceStats, error) {
	var stats searchMaintenanceStats
	if err := ctx.Err(); err != nil {
		return stats, err
	}
	maintenanceCtx, cancel := context.WithTimeout(ctx, ftsMaintenanceBudget)
	defer cancel()
	for _, table := range []string{"scan_host_search", "latest_host_search"} {
		// FTS5's merge command accepts a page budget through the special rank
		// column.  Table names are static constants, never user input.  Keeping
		// this operation incremental prevents a large index from consuming the
		// entire maintenance budget on every retention pass.
		statement := "INSERT INTO " + table + "(" + table + ",rank) VALUES('merge',?)"
		if _, err := s.DB.ExecContext(maintenanceCtx, statement, ftsMergePageLimit); err != nil {
			return stats, maintenanceError(ctx, maintenanceCtx, &stats, "fts merge", err)
		}
	}
	stats.Optimized = true

	var autoVacuum int64
	if err := s.DB.QueryRowContext(maintenanceCtx, "PRAGMA auto_vacuum").Scan(&autoVacuum); err != nil {
		return stats, maintenanceError(ctx, maintenanceCtx, &stats, "read auto-vacuum mode", err)
	}
	if autoVacuum != 2 { // SQLITE_AUTO vacuum incremental
		return stats, nil
	}
	var before int64
	if err := s.DB.QueryRowContext(maintenanceCtx, "PRAGMA freelist_count").Scan(&before); err != nil {
		return stats, maintenanceError(ctx, maintenanceCtx, &stats, "read freelist", err)
	}
	if before == 0 {
		return stats, nil
	}
	if _, err := s.DB.ExecContext(maintenanceCtx, fmt.Sprintf("PRAGMA incremental_vacuum(%d)", incrementalVacuumPageLimit)); err != nil {
		return stats, maintenanceError(ctx, maintenanceCtx, &stats, "incremental vacuum", err)
	}
	var after int64
	if err := s.DB.QueryRowContext(maintenanceCtx, "PRAGMA freelist_count").Scan(&after); err != nil {
		return stats, maintenanceError(ctx, maintenanceCtx, &stats, "read freelist after vacuum", err)
	}
	if before > after {
		stats.ReclaimedPages = before - after
	}
	return stats, nil
}

// maintenanceError turns expiry of the internal maintenance budget into a
// resumable no-op while preserving cancellation and real database errors.
// Keeping this policy in one helper also makes the timeout behavior explicit
// and deterministic to test without waiting for a ten-second SQLite call.
func maintenanceError(ctx, maintenanceCtx context.Context, stats *searchMaintenanceStats, operation string, err error) error {
	if maintenanceCtx.Err() != nil && ctx.Err() == nil {
		stats.Deferred = true
		return nil
	}
	return fmt.Errorf("%s: %w", operation, err)
}

// deleteScanRetentionBatches prepares a compact protected-ID projection once
// and reuses it for every bounded scan delete.  Baseline markers are read from
// job_runtime_meta on current databases; the JSON fallbacks cover legacy rows
// and hand-written recovery fixtures that have no metadata (or whose marker is
// still empty).  Incident references are likewise expanded once, before the
// retention loop, rather than once per candidate batch. The scans of a tenant
// that the purge owns are never candidates.
//
// Each batch lists the oldest expired scans that are not protected, deletes
// their host rows in transactions of options.childBatchSize rows, and then
// deletes the scans in one more transaction, which checks each scan again. A
// scan's host rows, and the search rows that their trigger deletes, would
// otherwise cascade from the scan's deletion, so a batch of broad scans held
// the writer for every host they had. An interrupted batch leaves expired
// scans without host rows, which the next pass deletes.
func (ss *SystemStore) deleteScanRetentionBatches(ctx context.Context, cutoff string, options retentionOptions) (int64, error) {
	if _, err := ss.store.DB.ExecContext(ctx, "CREATE TEMP TABLE IF NOT EXISTS "+retentionProtectedScans+" (scan_id TEXT PRIMARY KEY); DELETE FROM "+retentionProtectedScans); err != nil {
		return 0, fmt.Errorf("prepare retention protection: %w", err)
	}
	// The statements below are static and only insert non-empty identifiers.
	// INSERT OR IGNORE also makes duplicate references (for example an incident
	// and a baseline sharing a scan) inexpensive.
	protectionQueries := []string{
		"INSERT OR IGNORE INTO " + retentionProtectedScans + "(scan_id) SELECT baseline_scan_id FROM job_runtime_meta WHERE baseline_scan_id <> ''",
		"INSERT OR IGNORE INTO " + retentionProtectedScans + "(scan_id) SELECT json_extract(state_json,'$.baseline_scan_id') FROM job_runtime AS managed WHERE json_valid(managed.state_json) AND json_extract(managed.state_json,'$.baseline_scan_id') <> '' AND (NOT EXISTS (SELECT 1 FROM job_runtime_meta WHERE job_runtime_meta.job_id=managed.job_id) OR NOT EXISTS (SELECT 1 FROM job_runtime_meta WHERE job_runtime_meta.job_id=managed.job_id AND job_runtime_meta.baseline_scan_id <> ''))",
		"INSERT OR IGNORE INTO " + retentionProtectedScans + "(scan_id) SELECT json_extract(state_json,'$.baseline_scan_id') FROM job_states AS legacy WHERE json_valid(legacy.state_json) AND json_extract(legacy.state_json,'$.baseline_scan_id') <> ''",
		// CASE keeps json_each on a valid empty object even when a legacy row is
		// malformed; SQLite may evaluate table-valued functions before WHERE
		// predicates, so a json_valid filter alone is not sufficient protection.
		"INSERT OR IGNORE INTO " + retentionProtectedScans + "(scan_id) SELECT json_extract(incident.value,'$.scan_id') FROM job_runtime AS active, json_each(CASE WHEN json_valid(active.state_json) THEN active.state_json ELSE '{}' END,'$.incidents') AS incident WHERE json_extract(incident.value,'$.scan_id') <> ''",
		"INSERT OR IGNORE INTO " + retentionProtectedScans + "(scan_id) SELECT json_extract(incident.value,'$.scan_id') FROM job_states AS legacy, json_each(CASE WHEN json_valid(legacy.state_json) THEN legacy.state_json ELSE '{}' END,'$.incidents') AS incident WHERE json_extract(incident.value,'$.scan_id') <> ''",
		// Keep one successful history entry per logical job even when no
		// baseline or open incident references it. This preserves the scan that
		// drives the Hosts page and published status view for paused/archived jobs.
		retentionNewestJobScanSQL,
		retentionNewestUnmanagedScanSQL,
	}
	for _, query := range protectionQueries {
		if _, err := ss.store.DB.ExecContext(ctx, query); err != nil {
			return 0, fmt.Errorf("populate retention protection: %w", err)
		}
	}
	if _, err := ss.store.DB.ExecContext(ctx, "CREATE TEMP TABLE IF NOT EXISTS "+retentionExpiredScans+" (scan_id TEXT PRIMARY KEY)"); err != nil {
		return 0, fmt.Errorf("prepare retention batch: %w", err)
	}
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		if _, err := ss.store.DB.ExecContext(ctx, "DELETE FROM "+retentionExpiredScans); err != nil {
			return total, fmt.Errorf("prepare retention batch: %w", err)
		}
		// The list is a temporary table, so selecting it holds no lock on the
		// database. A scan's tenant_id is read for the scans that are about to
		// be deleted, whose rows the deletion reads anyway.
		listed, err := ss.store.DB.ExecContext(ctx, `INSERT INTO `+retentionExpiredScans+`(scan_id) SELECT candidate.id FROM scans AS candidate WHERE `+retentionExpiredScanSQL+` ORDER BY candidate.finished_at,candidate.id LIMIT ?`, cutoff, options.parentBatchSize)
		if err != nil {
			return total, fmt.Errorf("retention batch: %w", err)
		}
		if count, err := listed.RowsAffected(); err != nil || count == 0 {
			return total, err
		}
		if _, err := ss.retentionBatches(ctx, options, "scan_hosts", `DELETE FROM scan_hosts WHERE rowid IN (SELECT host.rowid FROM `+retentionExpiredScans+` AS expired JOIN scan_hosts AS host ON host.scan_id=expired.scan_id LIMIT ?)`, options.childBatchSize); err != nil {
			return total, err
		}
		// The scans' host rows are gone, so this transaction deletes at most
		// parentBatchSize scans and their backfill checkpoints. It checks each
		// scan again, so a tenant whose deletion began meanwhile keeps its
		// scans for the purge.
		deleted, err := ss.retentionBatch(ctx, options, "scans", `DELETE FROM scans AS candidate WHERE candidate.id IN (SELECT scan_id FROM `+retentionExpiredScans+`) AND `+retentionExpiredScanSQL, cutoff)
		total += deleted
		if err != nil || deleted == 0 {
			return total, err
		}
	}
}

// deleteCycleRetentionBatches deletes the terminal cycles that retention no
// longer keeps, as deleteScanRetentionBatches deletes scans: each batch lists
// the oldest of them, deletes their discovery checkpoints and units in
// transactions of options.childBatchSize rows, and then deletes the cycles
// in one more transaction, which checks each cycle again. A broad cycle has
// a unit for every slice of its plan, which the cycle's deletion would
// otherwise cascade into in one transaction.
func (ss *SystemStore) deleteCycleRetentionBatches(ctx context.Context, cutoff string, options retentionOptions) (int64, error) {
	if _, err := ss.store.DB.ExecContext(ctx, "CREATE TEMP TABLE IF NOT EXISTS "+retentionExpiredCycles+" (cycle_id TEXT PRIMARY KEY)"); err != nil {
		return 0, fmt.Errorf("prepare retention batch: %w", err)
	}
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		if _, err := ss.store.DB.ExecContext(ctx, "DELETE FROM "+retentionExpiredCycles); err != nil {
			return total, fmt.Errorf("prepare retention batch: %w", err)
		}
		listed, err := ss.store.DB.ExecContext(ctx, `INSERT INTO `+retentionExpiredCycles+`(cycle_id) SELECT candidate.id FROM scan_cycles AS candidate WHERE `+retentionExpiredCycleSQL+` ORDER BY candidate.finished_at,candidate.rowid LIMIT ?`, cutoff, options.parentBatchSize)
		if err != nil {
			return total, fmt.Errorf("retention batch: %w", err)
		}
		if count, err := listed.RowsAffected(); err != nil || count == 0 {
			return total, err
		}
		for _, child := range []string{"scan_cycle_discovery_checkpoints", "scan_cycle_units"} {
			if _, err := ss.retentionBatches(ctx, options, child, `DELETE FROM `+child+` WHERE rowid IN (SELECT child.rowid FROM `+retentionExpiredCycles+` AS expired JOIN `+child+` AS child ON child.cycle_id=expired.cycle_id LIMIT ?)`, options.childBatchSize); err != nil {
				return total, err
			}
		}
		deleted, err := ss.retentionBatch(ctx, options, "scan_cycles", `DELETE FROM scan_cycles AS candidate WHERE candidate.id IN (SELECT cycle_id FROM `+retentionExpiredCycles+`) AND `+retentionExpiredCycleSQL, cutoff)
		total += deleted
		if err != nil || deleted == 0 {
			return total, err
		}
	}
}

// retentionExpiredCycleSQL is the predicate of a cycle that retention
// deletes, on the alias candidate; its argument is the cutoff. The cycle
// ended before the cutoff, is completed, discarded or expired, has no
// retained scan, and is not of a tenant that the purge owns.
const retentionExpiredCycleSQL = `candidate.finished_at <> '' AND candidate.finished_at < ?
		AND candidate.status IN ('completed','discarded','expired')
		AND NOT EXISTS (SELECT 1 FROM scans WHERE scans.cycle_id = candidate.id)
		AND NOT EXISTS (SELECT 1 FROM jobs AS owner JOIN tenants ON tenants.id = owner.tenant_id WHERE owner.id = candidate.job_id AND tenants.state IN ` + purgedTenantStates + `)`

// retentionExpiredScanSQL is the predicate of an expired scan that retention
// deletes, on the alias candidate; its argument is the cutoff. The scan is
// older than the cutoff, not protected, and not of a tenant that the purge
// owns.
const retentionExpiredScanSQL = `candidate.finished_at < ?
		AND NOT EXISTS (SELECT 1 FROM ` + retentionProtectedScans + ` AS protected WHERE protected.scan_id = candidate.id)
		AND NOT EXISTS (SELECT 1 FROM tenants WHERE tenants.id = candidate.tenant_id AND tenants.state IN ` + purgedTenantStates + `)`

// retentionNewestJobScanSQL protects the newest successful scan of each
// job. A job's scans all belong to the job's tenant, which neither can
// change, so the newest scan of a job ID is the newest of the job in its
// tenant. The window reads scans_job_id_history in its order, and nothing
// else, so the pass leaves every snapshot unread.
const retentionNewestJobScanSQL = `INSERT OR IGNORE INTO ` + retentionProtectedScans + `(scan_id)
		SELECT id FROM (SELECT id,tenant_id,ROW_NUMBER() OVER (PARTITION BY job_id ORDER BY finished_at DESC,id DESC) AS newest FROM scans WHERE job_id>'' AND status='success')
		WHERE newest=1 AND tenant_id IN (SELECT id FROM tenants WHERE state IN ('active','disabled'))`

// retentionNewestUnmanagedScanSQL protects the newest successful scan of
// each job name among the scans without a job ID, which config.yaml jobs
// of earlier releases saved. It reads them from a covering index too.
const retentionNewestUnmanagedScanSQL = `INSERT OR IGNORE INTO ` + retentionProtectedScans + `(scan_id)
		SELECT id FROM (SELECT id,tenant_id,ROW_NUMBER() OVER (PARTITION BY tenant_id,job ORDER BY finished_at DESC,id DESC) AS newest FROM scans WHERE COALESCE(job_id,'')='' AND status='success')
		WHERE newest=1 AND tenant_id IN (SELECT id FROM tenants WHERE state IN ('active','disabled'))`

// retentionBatches repeats the bounded statement of retentionBatch until a
// transaction affects fewer rows than limit, and returns how many rows the
// transactions affected.
func (ss *SystemStore) retentionBatches(ctx context.Context, options retentionOptions, table, statement string, limit int) (int64, error) {
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		count, err := ss.retentionBatch(ctx, options, table, statement, limit)
		total += count
		if err != nil || count < int64(limit) {
			return total, err
		}
	}
}

// retentionBatch runs one statement of the scan retention in a transaction
// of its own and returns how many rows it affected. options.afterBatch runs
// after the commit.
func (ss *SystemStore) retentionBatch(ctx context.Context, options retentionOptions, table, statement string, args ...any) (int64, error) {
	tx, err := ss.store.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, statement, args...)
	if err != nil {
		// Like deleteRetentionBatches, keep the statement out of the error.
		return 0, fmt.Errorf("retention batch: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	if options.afterBatch != nil {
		if err := options.afterBatch(ctx, table); err != nil {
			return count, err
		}
	}
	return count, nil
}

// deleteRetentionBatches repeatedly executes one bounded DELETE transaction.
// The caller supplies only static SQL; the helper appends the batch limit to
// each statement and therefore never interpolates data values into SQL.
func (ss *SystemStore) deleteRetentionBatches(ctx context.Context, statement string, args ...any) (int64, error) {
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		tx, err := ss.store.DB.BeginTx(ctx, nil)
		if err != nil {
			return total, err
		}
		batchArgs := append(append([]any(nil), args...), retentionBatchSize)
		result, execErr := tx.ExecContext(ctx, statement, batchArgs...)
		if execErr != nil {
			_ = tx.Rollback()
			// Do not echo SQL text into logs or API errors: retention statements
			// contain implementation details and may include deployment-specific
			// expressions. Keep the wrapped database error useful without leaking
			// the query itself.
			return total, fmt.Errorf("retention batch: %w", execErr)
		}
		count, countErr := result.RowsAffected()
		if countErr != nil {
			_ = tx.Rollback()
			return total, countErr
		}
		if err := tx.Commit(); err != nil {
			return total, err
		}
		total += count
		if count == 0 {
			return total, nil
		}
	}
}

func (s *Store) rebuildLatestScanHosts(ctx context.Context) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := rebuildLatestScanHostsTx(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// repairLatestScanHosts restores only projection rows whose source scan was
// removed by retention. The tenant and address keys are selected and repaired
// in one bounded transaction at a time, so the writer lock and rollback cost
// stay independent of total retained history. Keys with no retained
// successful observation are intentionally left absent.
func (s *Store) repairLatestScanHosts(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		tx, err := s.DB.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		keys, err := danglingLatestScanHostKeys(ctx, tx)
		if err != nil {
			_ = tx.Rollback()
			return err
		}
		if len(keys) == 0 {
			if err := tx.Commit(); err != nil {
				return err
			}
			return nil
		}

		deleteSQL, insertSQL, args := latestScanHostRepairQueries(keys)
		if _, err := tx.ExecContext(ctx, deleteSQL, args...); err != nil {
			_ = tx.Rollback()
			return err
		}
		if _, err := tx.ExecContext(ctx, insertSQL, args...); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
}

// latestScanHostKey is the primary key of a latest_scan_hosts row.
type latestScanHostKey struct {
	tenantID string
	address  string
}

// latestScanHostRepairQueries returns the statements that delete the given
// projection rows and insert them again from the retained history, with the
// arguments of both. The projection columns intentionally mirror
// saveScanHostsExec. The window rank preserves the same finished-at/id
// tie-breaker as the full rebuild while restricting work to the affected
// keys. The CROSS JOINs keep the lookup driven by each affected address
// through scan_hosts_address: the planner could otherwise read every scan
// of the tenant for each key. A tenant that is being deleted gets no rows.
func latestScanHostRepairQueries(keys []latestScanHostKey) (deleteSQL, insertSQL string, args []any) {
	values := make([]string, len(keys))
	args = make([]any, 0, 2*len(keys))
	for i, key := range keys {
		values[i] = "(?,?)"
		args = append(args, key.tenantID, key.address)
	}
	affected := strings.Join(values, ",")
	deleteSQL = `DELETE FROM latest_scan_hosts WHERE (tenant_id,address) IN (VALUES ` + affected + `)`
	insertSQL = `WITH affected(tenant_id,address) AS (VALUES ` + affected + `)
INSERT INTO latest_scan_hosts(tenant_id,address,scan_id,job_id,job,finished_at,data_quality,address_family,source_targets_json,dns_names_json,host_json,search_text,open_ports,open_filtered_ports,tcp_present,udp_present,tcp_open_ports,tcp_open_filtered_ports,udp_open_ports,udp_open_filtered_ports)
SELECT tenant_id,address,scan_id,COALESCE(job_id,''),job,finished_at,data_quality,address_family,source_targets_json,dns_names_json,host_json,search_text,open_ports,open_filtered_ports,tcp_present,udp_present,tcp_open_ports,tcp_open_filtered_ports,udp_open_ports,udp_open_filtered_ports
FROM (
 SELECT s.tenant_id,h.address,h.scan_id,s.job_id,s.job,s.finished_at,h.data_quality,h.address_family,h.source_targets_json,h.dns_names_json,h.host_json,h.search_text,h.open_ports,h.open_filtered_ports,h.tcp_present,h.udp_present,h.tcp_open_ports,h.tcp_open_filtered_ports,h.udp_open_ports,h.udp_open_filtered_ports,
        ROW_NUMBER() OVER (PARTITION BY s.tenant_id,h.address ORDER BY s.finished_at DESC,s.id DESC) AS rn
 FROM affected
 CROSS JOIN scan_hosts h ON h.address=affected.address
 CROSS JOIN scans s ON s.id=h.scan_id
 WHERE s.tenant_id=affected.tenant_id AND s.status='success' AND s.tenant_id IN (SELECT id FROM tenants WHERE state IN ('active','disabled'))
   AND NOT EXISTS (SELECT 1 FROM job_history_purges AS purge WHERE purge.tenant_id=s.tenant_id AND purge.job_id=s.job_id)
) ranked WHERE rn=1`
	return deleteSQL, insertSQL, args
}

func danglingLatestScanHostKeys(ctx context.Context, tx *sql.Tx) ([]latestScanHostKey, error) {
	rows, err := tx.QueryContext(ctx, `SELECT tenant_id,address FROM latest_scan_hosts AS current WHERE NOT EXISTS (SELECT 1 FROM scans WHERE scans.id=current.scan_id) ORDER BY tenant_id,address LIMIT ?`, retentionBatchSize)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys := make([]latestScanHostKey, 0, retentionBatchSize)
	for rows.Next() {
		var key latestScanHostKey
		if err := rows.Scan(&key.tenantID, &key.address); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}

// clearFinishedCyclePayloads empties the unit checkpoints that no cycle
// needs any more: those of completed cycles whose merged scan was saved, and
// those of expired and discarded cycles, which never resume. An expiry
// empties its cycle's checkpoints itself once it has committed, but leaves
// them when that cleanup fails or is canceled; this pass finishes it, with
// the same last error. A tenant that the purge owns keeps its checkpoints
// for the purge.
func (ss *SystemStore) clearFinishedCyclePayloads(ctx context.Context) error {
	const notPurged = `AND NOT EXISTS (SELECT 1 FROM jobs AS owner JOIN tenants ON tenants.id=owner.tenant_id WHERE owner.id=cycle.job_id AND tenants.state IN ` + purgedTenantStates + `)`
	for _, statement := range []string{
		`UPDATE scan_cycle_units SET snapshot_json='{}' WHERE rowid IN (SELECT unit.rowid FROM scan_cycle_units AS unit WHERE unit.snapshot_json <> '{}' AND unit.cycle_id IN (SELECT cycle.id FROM scan_cycles AS cycle WHERE cycle.status='completed' AND EXISTS (SELECT 1 FROM scans WHERE scans.cycle_id=cycle.id AND scans.cycle_status='completed' AND scans.status IN ('success','incomplete'))
		` + notPurged + `) ORDER BY unit.rowid LIMIT ?)`,
		`UPDATE scan_cycle_units SET snapshot_json='{}',last_error='cycle expired' WHERE rowid IN (SELECT unit.rowid FROM scan_cycle_units AS unit WHERE unit.snapshot_json <> '{}' AND unit.cycle_id IN (SELECT cycle.id FROM scan_cycles AS cycle WHERE cycle.status='expired'
		` + notPurged + `) ORDER BY unit.rowid LIMIT ?)`,
		`UPDATE scan_cycle_units SET snapshot_json='{}' WHERE rowid IN (SELECT unit.rowid FROM scan_cycle_units AS unit WHERE unit.snapshot_json <> '{}' AND unit.cycle_id IN (SELECT cycle.id FROM scan_cycles AS cycle WHERE cycle.status='discarded'
		` + notPurged + `) ORDER BY unit.rowid LIMIT ?)`,
	} {
		if _, err := ss.deleteRetentionBatches(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

// rebuildLatestScanHostsTx recreates the projection from the retained
// history: the newest successful observation of each address in each tenant
// that is not being deleted.
func rebuildLatestScanHostsTx(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM latest_scan_hosts`); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO latest_scan_hosts(tenant_id,address,scan_id,job_id,job,finished_at,data_quality,address_family,source_targets_json,dns_names_json,host_json,search_text,open_ports,open_filtered_ports,tcp_present,udp_present,tcp_open_ports,tcp_open_filtered_ports,udp_open_ports,udp_open_filtered_ports)
SELECT tenant_id,address,scan_id,COALESCE(job_id,''),job,finished_at,data_quality,address_family,source_targets_json,dns_names_json,host_json,search_text,open_ports,open_filtered_ports,tcp_present,udp_present,tcp_open_ports,tcp_open_filtered_ports,udp_open_ports,udp_open_filtered_ports
FROM (
 SELECT s.tenant_id,h.address,h.scan_id,s.job_id,s.job,s.finished_at,h.data_quality,h.address_family,h.source_targets_json,h.dns_names_json,h.host_json,h.search_text,h.open_ports,h.open_filtered_ports,h.tcp_present,h.udp_present,h.tcp_open_ports,h.tcp_open_filtered_ports,h.udp_open_ports,h.udp_open_filtered_ports,
        ROW_NUMBER() OVER (PARTITION BY s.tenant_id,h.address ORDER BY s.finished_at DESC,s.id DESC) AS rn
 FROM scan_hosts h JOIN scans s ON s.id=h.scan_id
 WHERE s.status='success' AND s.tenant_id IN (SELECT id FROM tenants WHERE state IN ('active','disabled'))
   AND NOT EXISTS (SELECT 1 FROM job_history_purges AS purge WHERE purge.tenant_id=s.tenant_id AND purge.job_id=s.job_id)
) ranked WHERE rn=1`)
	return err
}

// Prune is retained for callers that only need the total row count.
func (ss *SystemStore) Prune(ctx context.Context, before time.Time) (int64, error) {
	stats, err := ss.PruneWithStats(ctx, before)
	return stats.Total(), err
}

// AcquireLease claims the singleton daemon lease without reclaiming the job
// leases of the daemon it replaces.
func (ss *SystemStore) AcquireLease(ctx context.Context, owner string) error {
	_, err := ss.acquireLease(ctx, owner, false)
	return err
}

// AcquireDaemonLease claims the singleton daemon lease and, when replacing a
// daemon whose heartbeat is stale, releases only job leases that were owned by
// that previous daemon instance. CLI/manual leases are deliberately left
// untouched. The transaction makes the ownership decision and reclamation
// atomic, so a second daemon cannot race the cleanup into stealing live work.
func (ss *SystemStore) AcquireDaemonLease(ctx context.Context, owner string) (int64, error) {
	return ss.acquireLease(ctx, owner, true)
}

var ErrDaemonLeaseBusy = errors.New("another EdgeWatch daemon holds the database lease")

// DaemonLeaseStatus is a read-only view used by host-side recovery commands.
// Active is derived from the same two-minute heartbeat window used by daemon
// takeover, so a restore can refuse to replace a database that a live process
// may still have open.
type DaemonLeaseStatus struct {
	Owner     string
	Heartbeat time.Time
	Active    bool
}

// DaemonLeaseStatus reads the singleton daemon lease without running any
// migrations or changing SQLite state. A missing table/row means that no
// daemon has claimed this database. Malformed rows fail closed so callers do
// not replace a database when liveness cannot be established reliably.
func (ss *SystemStore) DaemonLeaseStatus(ctx context.Context) (DaemonLeaseStatus, error) {
	var status DaemonLeaseStatus
	if ss == nil || ss.store == nil || ss.store.DB == nil {
		return status, errors.New("database is not open")
	}
	reader := ss.store.reader()
	var tableCount int
	if err := reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='daemon_lease'`).Scan(&tableCount); err != nil {
		return status, err
	}
	if tableCount == 0 {
		return status, nil
	}
	var owner, rawHeartbeat string
	if err := reader.QueryRowContext(ctx, `SELECT owner,heartbeat FROM daemon_lease WHERE id=1`).Scan(&owner, &rawHeartbeat); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return status, nil
		}
		return status, err
	}
	heartbeat, err := time.Parse(time.RFC3339Nano, rawHeartbeat)
	if err != nil || strings.TrimSpace(owner) == "" {
		return status, errors.New("daemon lease record is malformed")
	}
	status.Owner = owner
	status.Heartbeat = heartbeat
	status.Active = !heartbeat.Before(time.Now().UTC().Add(-2 * time.Minute))
	return status, nil
}

// CheckDaemonLeaseBeforeStartup lets a starting daemon refuse before it
// migrates the schema or writes startup state. It reads the lease through a
// read-only open and returns an error wrapping ErrDaemonLeaseBusy when
// another daemon's heartbeat is fresh. A missing database file (first start),
// an in-memory database, and a missing lease table or row are not busy. Any
// other error means the lease could not be read. AcquireDaemonLease still
// decides ownership after startup.
func CheckDaemonLeaseBeforeStartup(ctx context.Context, path string) error {
	if isSQLiteMemoryPath(path) {
		return nil
	}
	artifactPath, err := sqliteArtifactPath(path)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(artifactPath); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	reader, err := OpenReadOnlyExistingContext(ctx, path)
	if err != nil {
		return err
	}
	status, err := reader.System().DaemonLeaseStatus(ctx)
	// Close removes the probe's WAL/SHM pair only when no other connection
	// has the database open, so a live daemon keeps its files.
	closeErr := reader.Close()
	if err != nil {
		return err
	}
	if status.Active {
		return fmt.Errorf("%w (owner %s, heartbeat %s)", ErrDaemonLeaseBusy, status.Owner, status.Heartbeat.UTC().Format(time.RFC3339Nano))
	}
	return closeErr
}

func (ss *SystemStore) acquireLease(ctx context.Context, owner string, reclaimPreviousDaemon bool) (int64, error) {
	return ss.acquireLeaseWithClock(ctx, owner, reclaimPreviousDaemon, time.Now)
}

func (ss *SystemStore) acquireLeaseWithClock(ctx context.Context, owner string, reclaimPreviousDaemon bool, nowFn func() time.Time) (int64, error) {
	if strings.TrimSpace(owner) == "" {
		return 0, errors.New("daemon lease owner is required")
	}
	// Acquire the writer before reading the singleton row. Starting with a
	// deferred read transaction can fail immediately when a host command holds
	// SQLite's writer: SQLite does not run busy_timeout while upgrading a
	// transaction that has already read. The no-op startup_state update makes
	// acquisition wait consistently with the other startup phases.
	tx, err := beginWriteTx(ctx, ss.store.DB)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	// Do not age the lease cutoff while waiting for SQLite's writer. A
	// heartbeat can become stale during that wait, so sample the clock only
	// after the ownership decision can proceed.
	now := nowFn().UTC()
	stale := now.Add(-2 * time.Minute).Format(time.RFC3339Nano)
	var previousOwner, previousHeartbeat string
	queryErr := tx.QueryRowContext(ctx, `SELECT owner,heartbeat FROM daemon_lease WHERE id=1`).Scan(&previousOwner, &previousHeartbeat)
	if errors.Is(queryErr, sql.ErrNoRows) {
		if _, err := tx.ExecContext(ctx, `INSERT INTO daemon_lease(id,owner,heartbeat) VALUES(1,?,?)`, owner, now.Format(time.RFC3339Nano)); err != nil {
			return 0, err
		}
		if err := tx.Commit(); err != nil {
			return 0, err
		}
		return 0, nil
	}
	if queryErr != nil {
		return 0, queryErr
	}
	if previousOwner != owner {
		heartbeat, parseErr := time.Parse(time.RFC3339Nano, previousHeartbeat)
		if parseErr != nil || !heartbeat.Before(now.Add(-2*time.Minute)) {
			return 0, ErrDaemonLeaseBusy
		}
	}
	result, err := tx.ExecContext(ctx, `UPDATE daemon_lease SET owner=?,heartbeat=? WHERE id=1 AND (owner=? OR heartbeat<?)`, owner, now.Format(time.RFC3339Nano), owner, stale)
	if err != nil {
		return 0, err
	}
	changed, _ := result.RowsAffected()
	if changed == 0 {
		return 0, ErrDaemonLeaseBusy
	}
	var reclaimed int64
	if reclaimPreviousDaemon && previousOwner != "" && previousOwner != owner {
		escapedOwner := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(previousOwner)
		prefix := "daemon/" + escapedOwner + "/%"
		result, err := tx.ExecContext(ctx, `DELETE FROM job_leases WHERE owner LIKE ? ESCAPE '\'`, prefix)
		if err != nil {
			return 0, err
		}
		reclaimed, _ = result.RowsAffected()
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return reclaimed, nil
}

// Heartbeat renews the daemon lease that owner holds, or returns ErrLeaseLost
// when another daemon has taken it over.
func (ss *SystemStore) Heartbeat(ctx context.Context, owner string) error {
	r, err := ss.store.DB.ExecContext(ctx, `UPDATE daemon_lease SET heartbeat=? WHERE id=1 AND owner=?`, time.Now().UTC().Format(time.RFC3339Nano), owner)
	if err != nil {
		return err
	}
	n, _ := r.RowsAffected()
	if n == 0 {
		return ErrLeaseLost
	}
	return nil
}

// ReclaimExpiredJobLeases removes only leases whose owner can no longer be
// considered live. Every scan writes an opaque owner and a bounded expiry
// before it starts work. Managed daemon leases are reclaimed earlier by
// AcquireDaemonLease after the previous daemon's singleton heartbeat is stale;
// this expiry-only fallback remains conservative for CLI/manual leases and
// legacy rows whose owner cannot be tied to a daemon instance. Clean shutdowns
// release the exact owner through ReleaseJobLease.
func (ss *SystemStore) ReclaimExpiredJobLeases(ctx context.Context, now time.Time) (int64, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	result, err := ss.store.DB.ExecContext(ctx, `DELETE FROM job_leases WHERE expires_at<=?`, now.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// ReleaseAllJobLeases is retained as a source-compatible wrapper for older
// callers. Its historical delete-all behavior was unsafe across daemon and
// CLI processes; it now performs the same expiry-only reconciliation as the
// daemon startup path.
func (ss *SystemStore) ReleaseAllJobLeases(ctx context.Context) (int64, error) {
	return ss.ReclaimExpiredJobLeases(ctx, time.Now().UTC())
}

// ReleaseLease releases the daemon lease if owner still holds it.
func (ss *SystemStore) ReleaseLease(ctx context.Context, owner string) error {
	_, err := ss.store.DB.ExecContext(ctx, `DELETE FROM daemon_lease WHERE id=1 AND owner=?`, owner)
	return err
}

// Healthy returns the error of HealthStatus, if any.
func (ss *SystemStore) Healthy(ctx context.Context) error {
	_, err := ss.HealthStatus(ctx)
	return err
}

// AcquireJobLease claims the lease of a job, of any tenant, for owner until
// expires, unless another owner holds a lease that has not expired.
func (ss *SystemStore) AcquireJobLease(ctx context.Context, job, owner string, expires time.Time) error {
	if strings.TrimSpace(job) == "" {
		return errors.New("job lease job is required")
	}
	if strings.TrimSpace(owner) == "" {
		return errors.New("job lease owner is required")
	}
	if !expires.After(time.Now().UTC()) {
		return errors.New("job lease expiry must be in the future")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	result, err := ss.store.DB.ExecContext(ctx, `INSERT INTO job_leases(job,owner,expires_at)
SELECT ?,?,? WHERE NOT EXISTS (SELECT 1 FROM job_history_purges WHERE job_id=?)
ON CONFLICT(job) DO UPDATE SET owner=excluded.owner,expires_at=excluded.expires_at WHERE job_leases.expires_at < ?`, job, owner, expires.UTC().Format(time.RFC3339Nano), job, now)
	if err != nil {
		return err
	}
	changed, _ := result.RowsAffected()
	if changed == 0 {
		return fmt.Errorf("%w: %s", ErrJobBusy, job)
	}
	return nil
}

// AcquireJobLeaseForRevision atomically verifies that the queued scan still
// refers to the current managed job revision and acquires its lease. A job
// edit and a scan start therefore cannot cross between the revision check and
// the lease write: either the edit observes the lease, or the scan observes
// the newer revision and is rejected before it can touch runtime state. The
// job may belong to any tenant: the daemon runs every tenant's jobs. A job of
// a tenant that is not active is refused with ErrTenantNotActive, so a paused
// tenant starts no scan, scheduled or manual.
func (ss *SystemStore) AcquireJobLeaseForRevision(ctx context.Context, job, owner string, revision int64, expires time.Time) error {
	return ss.acquireJobLeaseForRevisionWithClock(ctx, job, owner, revision, expires, time.Now)
}

func (ss *SystemStore) acquireJobLeaseForRevisionWithClock(ctx context.Context, job, owner string, revision int64, expires time.Time, nowFn func() time.Time) error {
	if strings.TrimSpace(job) == "" {
		return errors.New("job lease job is required")
	}
	if strings.TrimSpace(owner) == "" {
		return errors.New("job lease owner is required")
	}
	if !expires.After(nowFn().UTC()) {
		return errors.New("job lease expiry must be in the future")
	}
	// The revision check and lease write must stay atomic, but a deferred
	// read transaction can fail immediately when another process holds the
	// SQLite writer. Reserve the writer before checking the job so busy_timeout
	// handles the same host-command contention as daemon lease acquisition.
	tx, err := beginWriteTx(ctx, ss.store.DB)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// The writer wait can outlast the caller's lease deadline. Recheck after
	// the lock is held so an already-expired lease is never persisted.
	if !expires.After(nowFn().UTC()) {
		return errors.New("job lease expiry must be in the future")
	}
	var current int64
	var archived int
	var tenantState string
	err = tx.QueryRowContext(ctx, `SELECT j.revision,j.archived,t.state FROM jobs AS j JOIN tenants AS t ON t.id=j.tenant_id WHERE j.id=? AND NOT EXISTS (SELECT 1 FROM job_history_purges AS purge WHERE purge.tenant_id=j.tenant_id AND purge.job_id=j.id)`, job).Scan(&current, &archived, &tenantState)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: job %s", ErrNotFound, job)
	}
	if err != nil {
		return err
	}
	if tenantState != TenantStateActive {
		return fmt.Errorf("%w: job %s", ErrTenantNotActive, job)
	}
	if archived != 0 {
		return errors.New("archived jobs cannot run")
	}
	if current != revision {
		return ErrJobRevisionChanged
	}
	now := nowFn().UTC()
	if !expires.After(now) {
		return errors.New("job lease expiry must be in the future")
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO job_leases(job,owner,expires_at) VALUES(?,?,?) ON CONFLICT(job) DO UPDATE SET owner=excluded.owner,expires_at=excluded.expires_at WHERE job_leases.expires_at < ?`, job, owner, expires.UTC().Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	changed, _ := result.RowsAffected()
	if changed == 0 {
		return fmt.Errorf("%w: %s", ErrJobBusy, job)
	}
	return tx.Commit()
}

// ReleaseJobLease releases the lease of a job if owner still holds it.
func (ss *SystemStore) ReleaseJobLease(ctx context.Context, job, owner string) error {
	if strings.TrimSpace(job) == "" || strings.TrimSpace(owner) == "" {
		return errors.New("job lease job and owner are required")
	}
	_, err := ss.store.DB.ExecContext(ctx, `DELETE FROM job_leases WHERE job=? AND owner=?`, job, owner)
	return err
}

// RenewJobLease extends an existing scan lease without allowing a different
// owner to take it over. Long resumable scans can outlive their initial
// timeout-plus-grace window while final scan promotion is still committing;
// callers must renew immediately before that finalization boundary.
func (ss *SystemStore) RenewJobLease(ctx context.Context, job, owner string, expires time.Time) error {
	if strings.TrimSpace(job) == "" || strings.TrimSpace(owner) == "" {
		return errors.New("job lease job and owner are required")
	}
	if !expires.After(time.Now().UTC()) {
		return errors.New("job lease expiry must be in the future")
	}
	result, err := ss.store.DB.ExecContext(ctx, `UPDATE job_leases SET expires_at=? WHERE job=? AND owner=?`, expires.UTC().Format(time.RFC3339Nano), job, owner)
	if err != nil {
		return err
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return ErrLeaseLost
	}
	return nil
}

// Approve makes a successful scan the baseline of the config.yaml job with
// the given name. Those jobs keep their state in job_states and belong to the
// default tenant.
func (ss *SystemStore) Approve(ctx context.Context, job string, scan model.Scan) ([]model.Event, error) {
	if scan.Job != job {
		return nil, fmt.Errorf("scan %s belongs to job %s", scan.ID, scan.Job)
	}
	if scan.Status != "success" {
		return nil, fmt.Errorf("scan %s is not successful", scan.ID)
	}
	return ss.UpdateState(ctx, job, func(state *model.JobState) ([]model.Event, error) {
		state.Baseline = &scan.Snapshot
		state.BaselineScanID = scan.ID
		state.BaselineConfigHash = scan.ConfigHash
		state.BaselineModified = false
		state.Candidate = nil
		state.CandidateHash = ""
		state.CandidateCount = 0
		state.CandidateAttempts = 0
		state.IncompleteCandidateAttempts = 0
		state.Pending = map[string]model.Pending{}
		state.Incidents = map[string]model.Incident{}
		state.Suppressed = map[string]int{}
		state.SuppressedChanges = map[string]model.Change{}
		state.SuppressedAddresses = nil
		state.FingerprintCandidates = map[string]model.ValueCount{}
		state.ServiceDecisionRequired = nil
		return []model.Event{{Type: "baseline-approved", Job: job, ScanID: scan.ID, Message: "Baseline manually approved", CreatedAt: time.Now().UTC()}}, nil
	})
}

// ResetBaseline clears the baseline of the config.yaml job with the given
// name, so it collects a new one.
func (ss *SystemStore) ResetBaseline(ctx context.Context, job string) ([]model.Event, error) {
	return ss.UpdateState(ctx, job, func(state *model.JobState) ([]model.Event, error) {
		state.Baseline = nil
		state.BaselineScanID = ""
		state.BaselineConfigHash = ""
		state.BaselineModified = false
		state.Candidate = nil
		state.CandidateHash = ""
		state.CandidateCount = 0
		state.CandidateAttempts = 0
		state.IncompleteCandidateAttempts = 0
		state.Pending = map[string]model.Pending{}
		state.Incidents = map[string]model.Incident{}
		state.Suppressed = map[string]int{}
		state.SuppressedChanges = map[string]model.Change{}
		state.SuppressedAddresses = nil
		state.FingerprintCandidates = map[string]model.ValueCount{}
		state.ServiceDecisionRequired = nil
		return []model.Event{{Type: "baseline-reset", Job: job, Message: "Baseline collection reset", CreatedAt: time.Now().UTC()}}, nil
	})
}
