package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// jobHistoryPurgeBatchSize bounds the writer lock held while a permanent job
// deletion erases history, scan evidence, baselines, and child runtime rows.
const jobHistoryPurgeBatchSize = 500

const (
	jobPurgePhaseCycleCheckpoints      = "scan_cycle_discovery_checkpoints"
	jobPurgePhaseCycleUnits            = "scan_cycle_units"
	jobPurgePhaseCycles                = "scan_cycles"
	jobPurgePhasePublicHosts           = "public_dashboard_hosts"
	jobPurgePhaseBaselineHosts         = "baseline_hosts"
	jobPurgePhaseIncidents             = "runtime_incidents"
	jobPurgePhaseIncidentReviewHistory = "incident_review_history"
	jobPurgePhaseIncidentReviews       = "incident_reviews"
	jobPurgePhaseRuntime               = "job_runtime"
	jobPurgePhaseRuntimeMeta           = "job_runtime_meta"
	jobPurgePhaseSilence               = "job_silence_state"
	jobPurgePhaseRevisions             = "job_revisions"
	jobPurgePhaseScanBackfill          = "legacy_scan_host_backfill"
	jobPurgePhaseScanHosts             = "scan_hosts"
	jobPurgePhaseScans                 = "scans"
	jobPurgePhaseEvents                = "events"
	jobPurgePhaseOutbox                = "outbox"
	jobPurgePhaseQuarantine            = "restore_quarantined_deliveries"
	jobPurgePhaseLeases                = "job_leases"
	jobPurgePhaseWindowOutboxJob       = "change_window_outbox_job"
	jobPurgePhaseWindowOutboxLinks     = "change_window_outbox_links"
	jobPurgePhaseWindowRefs            = "change_window_refs"
	jobPurgePhaseWindowEvents          = "change_window_events"
	jobPurgePhaseWindows               = "change_windows"
	jobPurgePhaseLatestHosts           = "latest_scan_hosts"
	jobPurgePhaseRepairHosts           = "repair_latest_scan_hosts"
	jobPurgePhaseDeleteJob             = "delete_job"
	jobPurgePhaseComplete              = "complete"
)

type jobHistoryPurgeOptions struct {
	batchSize int
	// repairTime ends a transaction that repairs latest hosts; zero is
	// latestHostRepairTime.
	repairTime time.Duration
	// afterBatch runs after each committed transaction. Tests use it to pause
	// between batches and prove unrelated writers can make progress.
	afterBatch func(ctx context.Context, tenantID, jobID, phase string) error
}

type jobHistoryPurgeRecord struct {
	tenantID string
	jobID    string
	phase    string
}

type jobHistoryPurgeStep struct {
	phase  string
	table  string
	rowids string
}

// The job row stays as a small tombstone until its child rows are erased. Its
// marker hides it from application reads and prevents new work; the final
// phase removes the tombstone after every potentially large child relation is
// already empty.
//
// A step does not order the rows it selects. It deletes all of them in the
// end, and an order would make each batch read and sort every row that is
// left.
var jobHistoryPurgeSteps = []jobHistoryPurgeStep{
	{jobPurgePhaseCycleCheckpoints, "scan_cycle_discovery_checkpoints", `SELECT rowid FROM scan_cycle_discovery_checkpoints WHERE cycle_id IN (SELECT id FROM scan_cycles WHERE job_id=?2)`},
	{jobPurgePhaseCycleUnits, "scan_cycle_units", `SELECT rowid FROM scan_cycle_units WHERE cycle_id IN (SELECT id FROM scan_cycles WHERE job_id=?2)`},
	{jobPurgePhaseCycles, "scan_cycles", `SELECT rowid FROM scan_cycles WHERE job_id=?2`},
	{jobPurgePhasePublicHosts, "public_dashboard_hosts", `SELECT rowid FROM public_dashboard_hosts WHERE job_id=?2`},
	{jobPurgePhaseBaselineHosts, "baseline_hosts", `SELECT rowid FROM baseline_hosts WHERE job_id=?2`},
	{jobPurgePhaseIncidents, "runtime_incidents", `SELECT rowid FROM runtime_incidents WHERE job_id=?2`},
	{jobPurgePhaseIncidentReviewHistory, "incident_review_history", `SELECT rowid FROM incident_review_history WHERE job_id=?2`},
	{jobPurgePhaseIncidentReviews, "incident_reviews", `SELECT rowid FROM incident_reviews WHERE job_id=?2`},
	{jobPurgePhaseRuntime, "job_runtime", `SELECT rowid FROM job_runtime WHERE job_id=?2`},
	{jobPurgePhaseRuntimeMeta, "job_runtime_meta", `SELECT rowid FROM job_runtime_meta WHERE job_id=?2`},
	{jobPurgePhaseSilence, "job_silence_state", `SELECT rowid FROM job_silence_state WHERE job_id=?2`},
	{jobPurgePhaseRevisions, "job_revisions", `SELECT rowid FROM job_revisions WHERE job_id=?2`},
	// The unary plus keeps SQLite from choosing the tenant's index for the
	// job's scans: both scans_tenant_history and scans_job_id_history hold
	// the tenant and the job, but only the job's index reads the job's scans
	// alone.
	{jobPurgePhaseScanBackfill, "legacy_scan_host_backfill", `SELECT rowid FROM legacy_scan_host_backfill WHERE scan_id IN (SELECT id FROM scans WHERE +tenant_id=?1 AND job_id=?2)`},
	{jobPurgePhaseScanHosts, "scan_hosts", `SELECT h.rowid FROM scan_hosts AS h JOIN scans AS s ON s.id=h.scan_id WHERE +s.tenant_id=?1 AND s.job_id=?2`},
	{jobPurgePhaseScans, "scans", `SELECT rowid FROM scans WHERE +tenant_id=?1 AND job_id=?2`},
	{jobPurgePhaseEvents, "events", `SELECT rowid FROM events WHERE tenant_id=?1 AND job_id=?2`},
	{jobPurgePhaseOutbox, "outbox", `SELECT rowid FROM outbox WHERE tenant_id=?1 AND json_valid(CAST(payload_json AS TEXT)) AND json_extract(CAST(payload_json AS TEXT),'$.job_id')=?2`},
	{jobPurgePhaseQuarantine, "restore_quarantined_deliveries", `SELECT rowid FROM restore_quarantined_deliveries WHERE tenant_id=?1 AND json_valid(CAST(payload_json AS TEXT)) AND json_extract(CAST(payload_json AS TEXT),'$.job_id')=?2`},
	{jobPurgePhaseLeases, "job_leases", `SELECT rowid FROM job_leases WHERE job=?2`},
	// These bounded selectors use schema 69's structured event and window
	// metadata rather than decoding tenant payload blobs to find a small page.
	// Unary + keeps the schema 71 all-row tenant index for tenant erasure only.
	{jobPurgePhaseWindowOutboxJob, "outbox", `SELECT rowid FROM outbox WHERE +tenant_id=?1 AND event_job_id=?2`},
	{jobPurgePhaseWindowOutboxLinks, "outbox", `SELECT rowid FROM outbox WHERE +tenant_id=?1 AND change_window_id IN (SELECT w.id FROM change_windows AS w JOIN jobs AS j ON j.id=w.job_id WHERE j.tenant_id=?1 AND j.id=?2)`},
	{jobPurgePhaseWindowRefs, "change_window_refs", `SELECT r.rowid FROM change_window_refs AS r WHERE r.window_id IN (SELECT w.id FROM change_windows AS w JOIN jobs AS j ON j.id=w.job_id WHERE j.tenant_id=?1 AND j.id=?2)`},
	{jobPurgePhaseWindowEvents, "change_window_events", `SELECT e.rowid FROM change_window_events AS e WHERE e.window_id IN (SELECT w.id FROM change_windows AS w JOIN jobs AS j ON j.id=w.job_id WHERE j.tenant_id=?1 AND j.id=?2)`},
	{jobPurgePhaseWindows, "change_windows", `SELECT w.rowid FROM change_windows AS w JOIN jobs AS j ON j.id=w.job_id WHERE j.tenant_id=?1 AND j.id=?2`},
}

// jobPurgeParents are the job's scans and scan cycles, with the arguments of
// jobHistoryPurgeSteps, for the steps of their child tables.
var jobPurgeParents = map[string]purgeParents{
	"scans":       {owner: `+parent.tenant_id=?1 AND parent.job_id=?2`, position: `parent.finished_at,parent.id`, first: []any{"", ""}},
	"scan_cycles": {owner: `parent.job_id=?2`, position: `parent.baseline_epoch,parent.status,parent.rowid`, first: []any{-1, "", 0}},
}

// purgedJobNameSQL is the name of the hidden row of a job whose history is
// being purged, in a statement on the jobs table. The control character
// keeps it apart from every name that a job can be given.
const purgedJobNameSQL = `'deleted'||char(31)||id`

// releasePurgedJobNames renames the hidden rows of the pending purges that an
// earlier release started, which kept the job's name until the purge ended.
func (ss *SystemStore) releasePurgedJobNames(ctx context.Context) error {
	_, err := ss.store.DB.ExecContext(ctx, `UPDATE jobs SET name=`+purgedJobNameSQL+` WHERE id IN (SELECT job_id FROM job_history_purges WHERE phase<>'complete') AND name<>`+purgedJobNameSQL)
	return err
}

func startJobHistoryPurgeTx(ctx context.Context, tx *sql.Tx, tenantID, jobID string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO job_history_purges(tenant_id,job_id,phase,created_at,updated_at) VALUES(?,?,?,?,?)`, tenantID, jobID, jobPurgePhaseCycleCheckpoints, sqliteTimestamp(now), sqliteTimestamp(now))
	return err
}

// PurgeDeletedJobHistories completes pending permanent job deletions. Each
// child-table batch and its checkpoint is committed separately, with pauses
// for other writers, so large retained histories do not monopolize SQLite's
// single writer and a restart resumes at the last committed phase.
func (ss *SystemStore) PurgeDeletedJobHistories(ctx context.Context) (int64, error) {
	return ss.purgeDeletedJobHistories(ctx, jobHistoryPurgeOptions{batchSize: jobHistoryPurgeBatchSize})
}

func (ss *SystemStore) purgeDeletedJobHistories(ctx context.Context, options jobHistoryPurgeOptions) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if options.batchSize < 1 {
		options.batchSize = jobHistoryPurgeBatchSize
	}
	if options.repairTime == 0 {
		options.repairTime = latestHostRepairTime
	}
	var purged int64
	for first := true; ; first = false {
		record, err := nextJobHistoryPurge(ctx, ss.store.reader())
		if err != nil {
			return purged, err
		}
		if record == nil {
			return purged, nil
		}
		if first {
			if err := ss.store.maintenance.write(ctx, func() error { return ss.releasePurgedJobNames(ctx) }); err != nil {
				return purged, fmt.Errorf("release the names of deleted jobs: %w", err)
			}
		}
		rows, err := ss.purgeJobHistory(ctx, *record, options)
		purged += rows
		if err != nil {
			return purged, fmt.Errorf("purge deleted job history: %w", err)
		}
	}
}

func nextJobHistoryPurge(ctx context.Context, db *sql.DB) (*jobHistoryPurgeRecord, error) {
	var record jobHistoryPurgeRecord
	err := db.QueryRowContext(ctx, `SELECT p.tenant_id,p.job_id,p.phase
FROM job_history_purges p JOIN tenants t ON t.id=p.tenant_id
WHERE t.state IN (?,?) AND p.phase<>'complete' ORDER BY p.created_at,p.tenant_id,p.job_id LIMIT 1`, TenantStateActive, TenantStateDisabled).Scan(&record.tenantID, &record.jobID, &record.phase)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &record, nil
}

func (ss *SystemStore) purgeJobHistory(ctx context.Context, record jobHistoryPurgeRecord, options jobHistoryPurgeOptions) (int64, error) {
	var erasedTotal int64
	sizer := newBatchSizer(record.phase, options.batchSize)
	// rows deletes the rows of the current step, once it has begun.
	var rows *purgeRows
	// latestAfter is the last address that the latest-host phase has read.
	latestAfter := ""
	for {
		if err := ctx.Err(); err != nil {
			return erasedTotal, err
		}
		if record.phase == jobPurgePhaseDeleteJob {
			var finished bool
			err := ss.store.maintenance.write(ctx, func() (err error) {
				finished, err = ss.finishJobHistoryPurge(ctx, record)
				return err
			})
			if finished {
				erasedTotal++
			}
			if err != nil || finished {
				return erasedTotal, err
			}
			record.phase = jobPurgePhaseWindowOutboxJob
			sizer = newBatchSizer(record.phase, options.batchSize)
			continue
		}
		stepIndex := -1
		if record.phase != jobPurgePhaseLatestHosts && record.phase != jobPurgePhaseRepairHosts {
			if stepIndex = jobHistoryPurgeStepIndex(record.phase); stepIndex < 0 {
				return erasedTotal, fmt.Errorf("unknown job history purge phase %q", record.phase)
			}
			if rows == nil {
				step := jobHistoryPurgeSteps[stepIndex]
				rows = newPurgeRows(ss.store.reader(), step.table, step.rowids, jobPurgeParents, options.batchSize, record.tenantID, record.jobID)
			}
			if err := rows.prepare(ctx); err != nil {
				return erasedTotal, err
			}
		}
		var batch jobPurgeBatch
		err := ss.store.maintenance.turn(ctx, func() (_ time.Duration, err error) {
			switch record.phase {
			case jobPurgePhaseLatestHosts:
				batch, latestAfter, err = ss.purgeJobLatestHostsBatch(ctx, record, latestAfter, sizer.size)
			case jobPurgePhaseRepairHosts:
				batch, err = ss.repairJobLatestHostsBatch(ctx, record, options.batchSize, options.repairTime)
			default:
				batch, err = ss.purgeJobTableBatch(ctx, record, stepIndex, rows, sizer.size)
			}
			return batch.held, err
		})
		erasedTotal += batch.rows
		if err != nil {
			return erasedTotal, err
		}
		phase := record.phase
		record.phase = batch.next
		if record.phase == phase {
			sizer.committed(batch.rows, batch.held)
		} else {
			sizer, rows = newBatchSizer(record.phase, options.batchSize), nil
		}
		if options.afterBatch != nil {
			if err := options.afterBatch(ctx, record.tenantID, record.jobID, phase); err != nil {
				return erasedTotal, err
			}
		}
	}
}

// jobPurgeBatch reports a committed transaction of a purge: how many rows it
// erased or repaired, the phase that follows, and how long it held the write
// lock.
type jobPurgeBatch struct {
	rows int64
	next string
	held time.Duration
}

func jobHistoryPurgeStepIndex(phase string) int {
	for i, step := range jobHistoryPurgeSteps {
		if step.phase == phase {
			return i
		}
	}
	return -1
}

// purgeJobTableBatch deletes at most batchSize of the rows of a step in one
// transaction, with the phase that follows.
func (ss *SystemStore) purgeJobTableBatch(ctx context.Context, record jobHistoryPurgeRecord, stepIndex int, rows *purgeRows, batchSize int) (jobPurgeBatch, error) {
	tx, err := beginWriteTx(ctx, ss.store.DB)
	if err != nil {
		return jobPurgeBatch{}, err
	}
	defer func() { _ = tx.Rollback() }()
	started := time.Now()
	count, done, err := rows.deleteBatch(ctx, tx, batchSize)
	if err != nil {
		return jobPurgeBatch{}, err
	}
	next := record.phase
	if done {
		if stepIndex+1 < len(jobHistoryPurgeSteps) {
			next = jobHistoryPurgeSteps[stepIndex+1].phase
		} else {
			next = jobPurgePhaseLatestHosts
		}
	}
	if err := updateJobHistoryPurgePhase(ctx, tx, record, next); err != nil {
		return jobPurgeBatch{}, err
	}
	if err := tx.Commit(); err != nil {
		return jobPurgeBatch{}, err
	}
	return jobPurgeBatch{rows: count, next: next, held: time.Since(started)}, nil
}

// purgeJobLatestHostsBatch deletes the next rows of the latest-host
// projection that show the job's scans, after the given address, and keeps
// their addresses for the repair. No index leads to a job's rows, so it finds
// them by reading the tenant's rows in address order, before it takes the
// write lock and never twice in a pass; a job whose history is being purged
// gets no new rows meanwhile. It returns the last address of the batch.
func (ss *SystemStore) purgeJobLatestHostsBatch(ctx context.Context, record jobHistoryPurgeRecord, after string, batchSize int) (jobPurgeBatch, string, error) {
	addresses, err := purgeAddresses(ctx, ss.store.reader(), `SELECT address FROM latest_scan_hosts WHERE tenant_id=? AND job_id=? AND address>? ORDER BY address LIMIT ?`, record.tenantID, record.jobID, after, batchSize)
	if err != nil {
		return jobPurgeBatch{}, after, err
	}
	tx, err := beginWriteTx(ctx, ss.store.DB)
	if err != nil {
		return jobPurgeBatch{}, after, err
	}
	defer func() { _ = tx.Rollback() }()
	started := time.Now()
	for _, address := range addresses {
		for _, statement := range []string{
			`INSERT OR IGNORE INTO job_history_purge_host_keys(tenant_id,job_id,address) VALUES(?,?,?)`,
			`DELETE FROM latest_scan_hosts WHERE tenant_id=? AND job_id=? AND address=?`,
		} {
			if _, err := tx.ExecContext(ctx, statement, record.tenantID, record.jobID, address); err != nil {
				return jobPurgeBatch{}, after, err
			}
		}
	}
	next := jobPurgePhaseLatestHosts
	if len(addresses) < batchSize {
		next = jobPurgePhaseRepairHosts
	}
	if err := updateJobHistoryPurgePhase(ctx, tx, record, next); err != nil {
		return jobPurgeBatch{}, after, err
	}
	if err := tx.Commit(); err != nil {
		return jobPurgeBatch{}, after, err
	}
	if len(addresses) > 0 {
		after = addresses[len(addresses)-1]
	}
	return jobPurgeBatch{rows: int64(len(addresses)), next: next, held: time.Since(started)}, after, nil
}

// repairJobLatestHostsBatch gives the next addresses that the job observed
// last their newest retained observation. The transaction ends after limit,
// so an address whose observation takes long to find delays the others, not
// the other writers.
func (ss *SystemStore) repairJobLatestHostsBatch(ctx context.Context, record jobHistoryPurgeRecord, batchSize int, limit time.Duration) (jobPurgeBatch, error) {
	tx, err := beginWriteTx(ctx, ss.store.DB)
	if err != nil {
		return jobPurgeBatch{}, err
	}
	defer func() { _ = tx.Rollback() }()
	started := time.Now()
	addresses, err := purgeAddresses(ctx, tx, `SELECT address FROM job_history_purge_host_keys WHERE tenant_id=? AND job_id=? ORDER BY address LIMIT ?`, record.tenantID, record.jobID, batchSize)
	if err != nil {
		return jobPurgeBatch{}, err
	}
	keys := make([]latestScanHostKey, len(addresses))
	for i, address := range addresses {
		keys[i] = latestScanHostKey{tenantID: record.tenantID, address: address}
	}
	repaired, err := repairLatestScanHostsTx(ctx, tx, keys, started, limit)
	if err != nil {
		return jobPurgeBatch{}, err
	}
	for _, key := range keys[:repaired] {
		if _, err := tx.ExecContext(ctx, `DELETE FROM job_history_purge_host_keys WHERE tenant_id=? AND job_id=? AND address=?`, record.tenantID, record.jobID, key.address); err != nil {
			return jobPurgeBatch{}, err
		}
	}
	next := jobPurgePhaseRepairHosts
	if repaired == len(keys) && len(keys) < batchSize {
		next = jobPurgePhaseDeleteJob
	}
	if err := updateJobHistoryPurgePhase(ctx, tx, record, next); err != nil {
		return jobPurgeBatch{}, err
	}
	if err := tx.Commit(); err != nil {
		return jobPurgeBatch{}, err
	}
	return jobPurgeBatch{rows: int64(repaired), next: next, held: time.Since(started)}, nil
}

// purgeAddresses reads the addresses that a statement selects.
func purgeAddresses(ctx context.Context, queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, statement string, args ...any) ([]string, error) {
	rows, err := queryer.QueryContext(ctx, statement, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var addresses []string
	for rows.Next() {
		var address string
		if err := rows.Scan(&address); err != nil {
			return nil, err
		}
		addresses = append(addresses, address)
	}
	return addresses, rows.Err()
}

func updateJobHistoryPurgePhase(ctx context.Context, tx *sql.Tx, record jobHistoryPurgeRecord, phase string) error {
	result, err := tx.ExecContext(ctx, `UPDATE job_history_purges SET phase=?,updated_at=? WHERE tenant_id=? AND job_id=? AND phase=?`, phase, sqliteTimestamp(time.Now().UTC()), record.tenantID, record.jobID, record.phase)
	if err != nil {
		return err
	}
	if rows, _ := result.RowsAffected(); rows != 1 {
		return fmt.Errorf("%w: job history purge phase changed for job %s", ErrConflict, record.jobID)
	}
	return nil
}

func (ss *SystemStore) finishJobHistoryPurge(ctx context.Context, record jobHistoryPurgeRecord) (bool, error) {
	tx, err := beginWriteTx(ctx, ss.store.DB)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	windowStep := jobHistoryPurgeStepIndex(jobPurgePhaseWindowOutboxJob)
	if windowStep < 0 {
		return false, fmt.Errorf("job history purge has no change-window cleanup phase")
	}
	for _, step := range jobHistoryPurgeSteps[windowStep:] {
		var remaining int
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(`+step.rowids+`)`, record.tenantID, record.jobID).Scan(&remaining); err != nil {
			return false, fmt.Errorf("check %s before deleting job %s: %w", step.table, record.jobID, err)
		}
		if remaining == 0 {
			continue
		}
		firstTailPhase := jobHistoryPurgeSteps[windowStep].phase
		result, err := tx.ExecContext(ctx, `UPDATE job_history_purges SET phase=?,updated_at=? WHERE tenant_id=? AND job_id=? AND phase=?`, firstTailPhase, sqliteTimestamp(time.Now().UTC()), record.tenantID, record.jobID, jobPurgePhaseDeleteJob)
		if err != nil {
			return false, err
		}
		if rows, _ := result.RowsAffected(); rows != 1 {
			return false, fmt.Errorf("%w: job history purge phase changed for job %s", ErrConflict, record.jobID)
		}
		if err := tx.Commit(); err != nil {
			return false, err
		}
		return false, nil
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM jobs WHERE id=? AND tenant_id=? AND EXISTS (
		SELECT 1 FROM job_history_purges WHERE tenant_id=? AND job_id=? AND phase=?)`, record.jobID, record.tenantID, record.tenantID, record.jobID, jobPurgePhaseDeleteJob)
	if err != nil {
		return false, err
	}
	if rows, _ := result.RowsAffected(); rows != 1 {
		return false, fmt.Errorf("%w: job history purge is no longer finalizable for job %s", ErrConflict, record.jobID)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM job_history_purge_host_keys WHERE tenant_id=? AND job_id=?`, record.tenantID, record.jobID); err != nil {
		return false, err
	}
	result, err = tx.ExecContext(ctx, `UPDATE job_history_purges SET phase=?,updated_at=? WHERE tenant_id=? AND job_id=? AND phase=?`, jobPurgePhaseComplete, sqliteTimestamp(time.Now().UTC()), record.tenantID, record.jobID, jobPurgePhaseDeleteJob)
	if err != nil {
		return false, err
	}
	if rows, _ := result.RowsAffected(); rows != 1 {
		return false, fmt.Errorf("%w: job history purge tombstone changed for job %s", ErrConflict, record.jobID)
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}
