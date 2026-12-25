package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/crypt0rr/edgewatch/internal/model"
)

const scanEvidenceProjectionPhase = "scan-evidence-projections"

// A batch holds up to scanEvidenceProjectionBatchSize scans, and ends early
// once their snapshots reach scanEvidenceProjectionBatchBytes, so a history of
// large scans needs neither much memory nor long transactions.
const (
	scanEvidenceProjectionBatchSize  = 100
	scanEvidenceProjectionBatchBytes = 8 << 20
)

const scanEvidenceProjectionPending = `(results_json IS NULL OR results_unit_count IS NULL OR coverage_summary_json IS NULL)`

// scanEvidenceProjectionBatchQuery continues after the last converted scan, so
// it does not pass the converted scans again in every batch.
const scanEvidenceProjectionBatchQuery = `SELECT id,snapshot_json FROM scans WHERE id>? AND ` + scanEvidenceProjectionPending + ` ORDER BY id LIMIT ?`

func migration75Statements() []string { return nil }

func migration75ConditionalStatements(ctx context.Context, tx *sql.Tx) ([]string, error) {
	columns := []struct{ name, statement string }{
		{"results_json", `ALTER TABLE scans ADD COLUMN results_json TEXT`},
		{"results_unit_count", `ALTER TABLE scans ADD COLUMN results_unit_count INTEGER`},
		{"coverage_summary_json", `ALTER TABLE scans ADD COLUMN coverage_summary_json TEXT`},
	}
	var statements []string
	for _, column := range columns {
		exists, err := migrationColumnExists(ctx, tx, "scans", column.name)
		if err != nil {
			return nil, err
		}
		if !exists {
			statements = append(statements, column.statement)
		}
	}
	return statements, nil
}

type scanEvidenceProjectionRow struct {
	id       string
	snapshot []byte
}

func readScanEvidenceProjectionBatch(ctx context.Context, tx *sql.Tx, after string) ([]scanEvidenceProjectionRow, error) {
	rows, err := tx.QueryContext(ctx, scanEvidenceProjectionBatchQuery, after, scanEvidenceProjectionBatchSize)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var batch []scanEvidenceProjectionRow
	for size := 0; size < scanEvidenceProjectionBatchBytes && rows.Next(); {
		var item scanEvidenceProjectionRow
		if err := rows.Scan(&item.id, &item.snapshot); err != nil {
			return nil, err
		}
		batch = append(batch, item)
		size += len(item.snapshot)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return batch, nil
}

// backfillScanEvidenceProjections converts the scans that a release before
// schema 75 stored, in restartable transactions. progress reports how many
// scans this run has converted and how many were waiting when it started.
func backfillScanEvidenceProjections(ctx context.Context, db *sql.DB, progress func(processed, total int64)) error {
	var processed, total int64
	var last string
	for {
		tx, err := beginWriteTx(ctx, db)
		if err != nil {
			return err
		}
		batch, err := readScanEvidenceProjectionBatch(ctx, tx, last)
		if err != nil {
			_ = tx.Rollback()
			return err
		}
		if len(batch) == 0 {
			if err := tx.Commit(); err != nil {
				return err
			}
			return nil
		}
		if last == "" {
			// Counting reads the whole table, so an ordinary start skips it.
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM scans WHERE `+scanEvidenceProjectionPending).Scan(&total); err != nil {
				_ = tx.Rollback()
				return err
			}
		}
		for _, item := range batch {
			var snapshot model.Snapshot
			if err := json.Unmarshal(item.snapshot, &snapshot); err != nil {
				// Corrupt legacy evidence remains corrupt in immutable history.
				// An empty projection makes it unclassifiable without keeping
				// the Inbox dependent on that malformed document.
				snapshot = model.Snapshot{}
			}
			results, coverage, err := marshalScanEvidenceProjections(snapshot)
			if err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("project scan %s evidence: %w", item.id, err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE scans SET results_json=?,results_unit_count=?,coverage_summary_json=? WHERE id=? AND `+scanEvidenceProjectionPending, results, len(snapshot.Units), coverage, item.id); err != nil {
				_ = tx.Rollback()
				return err
			}
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		last = batch[len(batch)-1].id
		processed += int64(len(batch))
		if progress != nil {
			progress(processed, total)
		}
	}
}
