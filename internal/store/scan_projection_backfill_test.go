package store

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/model"
)

// clearScanProjections leaves count scans as a release before schema 75 stored
// them: without the projections of their snapshots.
func clearScanProjections(t *testing.T, s *Store, count int) {
	t.Helper()
	now := time.Now().UTC()
	scan := model.Scan{ID: "scan-00001", Job: "legacy", StartedAt: now, FinishedAt: now, Status: "success", Snapshot: model.Snapshot{
		Scopes: []model.Scope{{Target: "192.0.2.4", Protocol: "tcp", Ports: "443"}},
		Units:  []model.Unit{{Target: "192.0.2.4", Protocol: "tcp", Ports: []model.PortState{{Port: 443, State: "open"}}}},
	}}
	if err := s.System().SaveScan(t.Context(), scan); err != nil {
		t.Fatal(err)
	}
	var columns []string
	for _, column := range tableColumns(t, s.DB, "scans") {
		if name := strings.Fields(column)[0]; name != "id" {
			columns = append(columns, name)
		}
	}
	list := strings.Join(columns, ",")
	if _, err := s.DB.ExecContext(t.Context(), `WITH RECURSIVE seq(n) AS (SELECT 2 UNION ALL SELECT n+1 FROM seq WHERE n<?) INSERT INTO scans(id,`+list+`) SELECT printf('scan-%05d',n),`+list+` FROM scans,seq WHERE id='scan-00001'`, count); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(t.Context(), `UPDATE scans SET results_json=NULL,results_unit_count=NULL,coverage_summary_json=NULL`); err != nil {
		t.Fatal(err)
	}
}

func TestScanProjectionBackfillContinuesAfterTheLastScan(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	plan := strings.Join(explainPlan(t, s.DB, scanEvidenceProjectionBatchQuery, "scan-1", 10), "\n")
	if !strings.Contains(plan, "SEARCH scans USING") || !strings.Contains(plan, "(id>?)") || strings.Contains(plan, "SCAN scans") || strings.Contains(plan, "TEMP B-TREE") {
		t.Fatalf("the batch query passes converted scans again: %s", plan)
	}
}

func TestScanProjectionBackfillConvertsEveryScanAfterARestart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	const scans = 2*scanEvidenceProjectionBatchSize + 50
	clearScanProjections(t, s, scans)
	for _, statement := range []string{
		// The third batch fails, so two batches are done when the start ends.
		fmt.Sprintf(`CREATE TRIGGER stop_backfill BEFORE UPDATE OF results_json ON scans WHEN OLD.id='scan-%05d' BEGIN SELECT RAISE(ABORT,'stopped'); END`, scans-1),
		`CREATE TABLE observed(progress INTEGER NOT NULL,total INTEGER NOT NULL)`,
		`CREATE TRIGGER observe AFTER UPDATE OF phase,progress ON startup_state WHEN NEW.phase='` + scanEvidenceProjectionPhase + `' AND NEW.progress>0 BEGIN INSERT INTO observed VALUES(NEW.progress,NEW.total); END`,
	} {
		if _, err := s.DB.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	observed := func() []string {
		values := queryStrings(t, s.DB, `SELECT progress || '/' || total FROM observed ORDER BY rowid`)
		if _, err := s.DB.ExecContext(ctx, `DELETE FROM observed`); err != nil {
			t.Fatal(err)
		}
		return values
	}
	waiting := func() int {
		return countRows(t, s.DB, `SELECT COUNT(*) FROM scans WHERE `+scanEvidenceProjectionPending)
	}
	if err := migrateContext(ctx, s.DB); err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("interrupted start = %v", err)
	}
	if got := waiting(); got != 50 {
		t.Fatalf("scans waiting after the interruption = %d, want 50", got)
	}
	// The health check reads these values.
	if got, want := observed(), []string{"100/250", "200/250"}; !slices.Equal(got, want) {
		t.Fatalf("progress = %v, want %v", got, want)
	}

	// The next start begins at the first scan again, so it also finds one
	// whose ID sorts before the scans that are done.
	for _, statement := range []string{
		`DROP TRIGGER stop_backfill`,
		`UPDATE scans SET results_json=NULL WHERE id='scan-00010'`,
	} {
		if _, err := s.DB.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := migrateContext(ctx, s.DB); err != nil {
		t.Fatal(err)
	}
	if got := waiting(); got != 0 {
		t.Fatalf("scans waiting after the restart = %d, want none", got)
	}
	if got, want := observed(), []string{"51/51"}; !slices.Equal(got, want) {
		t.Fatalf("progress after the restart = %v, want %v", got, want)
	}
	for _, id := range []string{"scan-00001", "scan-00010", fmt.Sprintf("scan-%05d", scans)} {
		page, err := defaultTenant(s).ListScanResultsPage(ctx, id, 10, 0)
		if err != nil || page.Total != 1 || len(page.Items) != 1 || page.Items[0].Target != "192.0.2.4" {
			t.Fatalf("results of %s = %#v, %v", id, page, err)
		}
	}

	// Without waiting scans, a start reports no progress for this phase.
	if err := migrateContext(ctx, s.DB); err != nil {
		t.Fatal(err)
	}
	if got := observed(); len(got) != 0 {
		t.Fatalf("progress without waiting scans = %v", got)
	}
}

func TestScanProjectionBatchIsBoundedInSize(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	clearScanProjections(t, s, 4)
	// Two of these snapshots exceed the limit of a batch together.
	large, err := json.Marshal(strings.Repeat("x", scanEvidenceProjectionBatchBytes*2/3))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE scans SET snapshot_json=?`, large); err != nil {
		t.Fatal(err)
	}
	var batches []int
	last := ""
	for {
		tx, err := beginWriteTx(ctx, s.DB)
		if err != nil {
			t.Fatal(err)
		}
		batch, err := readScanEvidenceProjectionBatch(ctx, tx, last)
		if rollbackErr := tx.Rollback(); err != nil || rollbackErr != nil {
			t.Fatal(err, rollbackErr)
		}
		if len(batch) == 0 {
			break
		}
		batches = append(batches, len(batch))
		last = batch[len(batch)-1].id
	}
	if want := []int{2, 2}; !slices.Equal(batches, want) {
		t.Fatalf("batches = %v, want %v", batches, want)
	}
	// A snapshot that is not an object keeps its content and gets empty
	// projections.
	if err := backfillScanEvidenceProjections(ctx, s.DB, nil); err != nil {
		t.Fatal(err)
	}
	if got := countRows(t, s.DB, `SELECT COUNT(*) FROM scans WHERE results_unit_count=0 AND length(snapshot_json)=?`, len(large)); got != 4 {
		t.Fatalf("converted scans with an unreadable snapshot = %d, want 4", got)
	}
}
