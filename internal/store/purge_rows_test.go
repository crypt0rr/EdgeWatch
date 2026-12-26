package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// windowFixture gives each job this many scans and scan cycles, and each of
// them this many hosts, units and discovery checkpoints.
const (
	windowFixtureParents = 7
	windowFixtureRows    = 3
)

// windowFixture writes, for each of three jobs, seven scans and seven scan
// cycles with rows in every child table: a kept job of the default tenant, a
// job of the second tenant, and last, so that its rows have the highest
// rowids, a job of the default tenant to delete. It returns the path of the
// store and the ID of the job to delete.
func windowFixture(t *testing.T) (*Store, string, string) {
	t.Helper()
	ctx := context.Background()
	s, path := openFreshFileStore(t)
	kept, err := defaultTenant(s).CreateJob(ctx, testJob("kept"))
	if err != nil {
		t.Fatal(err)
	}
	deleted, err := defaultTenant(s).CreateJob(ctx, testJob("deleted"))
	if err != nil {
		t.Fatal(err)
	}
	insertSecondTenant(t, s)
	insertSecondTenantJob(t, s, kept.ID, "other")
	for _, job := range []struct{ prefix, tenant, id string }{{"kept", DefaultTenantID, kept.ID}, {"other", secondTenantID, "other"}, {"deleted", DefaultTenantID, deleted.ID}} {
		windowFixtureJob(t, s.DB, job.prefix, job.tenant, job.id, windowFixtureParents)
	}
	if err := s.rebuildLatestScanHosts(ctx); err != nil {
		t.Fatal(err)
	}
	return s, path, deleted.ID
}

// windowFixtureJob writes parents scans and scan cycles of a job. The rows of
// the first ones, which a purge deletes first, are written last.
func windowFixtureJob(t *testing.T, db contextExecer, prefix, tenant, job string, parents int) {
	t.Helper()
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(context.Background(), statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	addresses := purgeAddressesFixture(windowFixtureRows)
	base := time.Now().Add(-time.Hour)
	for i := range parents {
		exec(`INSERT INTO scan_cycles(id,job_id,job,job_revision,config_hash,execution_hash,plan_json,status,total_units,total_probes,started_at,updated_at,expires_at,finished_at)
SELECT ?1,?2,?3,1,'hash','hash','{}','completed',?4,1,?5,?5,?5,?5`, fmt.Sprintf("%s-%d", prefix, i), job, prefix, windowFixtureRows, sqliteTimestamp(base))
	}
	for i := parents - 1; i >= 0; i-- {
		id := fmt.Sprintf("%s-%d", prefix, i)
		finished := base.Add(time.Duration(i) * time.Minute)
		repairFixtureScan(t, db, id, tenant, job, "success", finished, addresses)
		exec(`INSERT INTO legacy_scan_host_backfill(scan_id,processed_at) VALUES(?,?)`, id, sqliteTimestamp(finished))
		for sequence := range windowFixtureRows {
			exec(`INSERT INTO scan_cycle_units(cycle_id,sequence,work_unit_json) VALUES(?,?,'{}')`, id, sequence)
			exec(`INSERT INTO scan_cycle_discovery_checkpoints(cycle_id,sequence,processed_at) VALUES(?,?,?)`, id, sequence, sqliteTimestamp(finished))
		}
	}
}

// windowFixtureCounts returns how many rows the parents with the prefix have
// in each child table.
func windowFixtureCounts(t *testing.T, db *sql.DB, prefix string) map[string]int {
	t.Helper()
	counts := map[string]int{}
	for table, child := range purgeChildTables {
		counts[table] = countRows(t, db, `SELECT COUNT(*) FROM `+table+` WHERE `+child.column+` LIKE ?`, prefix+"-%")
	}
	return counts
}

func requireWindowFixtureRows(t *testing.T, db *sql.DB, prefix string, parents int) {
	t.Helper()
	for table, count := range windowFixtureCounts(t, db, prefix) {
		want := parents * windowFixtureRows
		if table == "legacy_scan_host_backfill" {
			want = parents
		}
		if count != want {
			t.Errorf("%d rows of %s are left in %s, want %d", count, prefix, table, want)
		}
	}
}

// purgeRowsOf returns the rows of a table that the purge of the job or, with
// no job, of the tenant deletes, found through windows of size parents.
func purgeRowsOf(s *Store, table, tenant, job string, size int) *purgeRows {
	if job == "" {
		return newPurgeRows(s.reader(), table, "", tenantPurgeParents, size, tenant)
	}
	return newPurgeRows(s.reader(), table, "", jobPurgeParents, size, tenant, job)
}

// The steps for the child rows of scans and scan cycles list each parent in
// one window. A window begins where the previous one ended, in the index and
// without a sort, so a list of any length is read about once. A transaction
// reads the rows of the parents in its window alone: neither the parents nor
// any other row.
func TestPurgeWindowsPassEachParentOnce(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _, deleted := windowFixture(t)
	indexes := map[string][2]string{
		"scans":       {"INDEX scans_tenant_history (tenant_id=? AND (finished_at,id)>(?,?))", "INDEX scans_job_id_history (job_id=? AND (finished_at,id)>(?,?))"},
		"scan_cycles": {"INDEX scan_cycles_job_epoch_status ((job_id,baseline_epoch,status)>(?,?,?))", "INDEX scan_cycles_job_epoch_status (job_id=? AND (baseline_epoch,status)>(?,?))"},
	}
	for table, child := range purgeChildTables {
		for i, owner := range []struct{ prefix, tenant, job string }{{"other", secondTenantID, ""}, {"deleted", DefaultTenantID, deleted}} {
			name := owner.prefix + " " + table
			rows := purgeRowsOf(s, table, owner.tenant, owner.job, 3)
			windows := rows.windows
			plan := strings.Join(explainPlan(t, s.DB, windows.statement, append(slices.Concat(windows.args, windows.first), 3)...), " | ")
			if !strings.Contains(plan, indexes[child.parent][i]) || !strings.Contains(plan, "SEARCH child EXISTS USING COVERING INDEX") || strings.Contains(plan, "TEMP B-TREE") || strings.Contains(plan, "SCAN") {
				t.Errorf("%s: a window is read with the plan %s, want %s", name, plan, indexes[child.parent][i])
			}

			// The windows go on although no row of them is deleted, and then
			// begin again.
			var listed []string
			for _, want := range []int{3, 3, 1, 3} {
				window, err := windows.next(ctx)
				if err != nil {
					t.Fatal(err)
				}
				var ids []string
				if err := json.Unmarshal([]byte(window), &ids); err != nil || len(ids) != want {
					t.Fatalf("%s: window after %q = %q, %v; want %d parents", name, listed, window, err, want)
				}
				listed = append(listed, ids...)
			}
			if !slices.Equal(listed[7:], listed[:3]) {
				t.Errorf("%s: the windows after the last one begin with %q, want the first one again", name, listed[7:])
			}
			slices.Sort(listed[:7])
			for i, id := range listed[:7] {
				if want := fmt.Sprintf("%s-%d", owner.prefix, i); id != want {
					t.Errorf("%s: the windows list %q, want each of the seven parents once", name, listed[:7])
					break
				}
			}

			if err := rows.prepare(ctx); err != nil {
				t.Fatal(err)
			}
			statement, args := rows.statement()
			steps := explainPlan(t, s.DB, statement, append(args, 2)...)
			want := []string{"SEARCH " + table + " USING INTEGER PRIMARY KEY (rowid=?)", "SCAN parent VIRTUAL TABLE", "SEARCH child USING COVERING INDEX"}
			for i, step := range slices.DeleteFunc(steps, func(step string) bool { return strings.HasPrefix(step, "LIST SUBQUERY") }) {
				if i >= len(want) || !strings.HasPrefix(step, want[i]) || i == 2 && !strings.HasSuffix(step, "("+child.column+"=?)") {
					t.Errorf("%s: a transaction reads its rows with the plan %q, want %q", name, steps, want)
					break
				}
			}
		}
	}
}

// The windows find a scan cycle whose place in the list changes while the
// pass runs, as when the last cycle of a job ends.
func TestPurgeWindowsFindACycleThatMoves(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _, deleted := windowFixture(t)
	// The cycles are listed by status first. The other six fill two windows.
	if _, err := s.DB.Exec(`UPDATE scan_cycles SET status='running' WHERE id='deleted-3'`); err != nil {
		t.Fatal(err)
	}
	rows := purgeRowsOf(s, "scan_cycle_units", DefaultTenantID, deleted, 3)
	for batches := 1; ; batches++ {
		if err := rows.prepare(ctx); err != nil {
			t.Fatal(err)
		}
		tx, err := s.DB.Begin()
		if err != nil {
			t.Fatal(err)
		}
		_, done, err := rows.deleteBatch(ctx, tx, 5)
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if done {
			break
		}
		if batches == 1 {
			if _, err := s.DB.Exec(`UPDATE scan_cycles SET status='cancelled' WHERE id='deleted-3'`); err != nil {
				t.Fatal(err)
			}
		}
		if batches > 20 {
			t.Fatal("the step does not end")
		}
	}
	if left := windowFixtureCounts(t, s.DB, "deleted")["scan_cycle_units"]; left != 0 {
		t.Fatalf("%d units are left, want none", left)
	}
}

// A purge that stops within a window goes on after a restart from its stored
// phase alone, and leaves the rows of the other jobs and tenants. A scan of
// another job that is saved meanwhile, and gets rowids of deleted rows, keeps
// its rows.
func TestPurgeStopsWithinAWindowAndKeepsReusedRowids(t *testing.T) {
	t.Parallel()
	for table, child := range purgeChildTables {
		for _, tenantPurge := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/tenant=%v", table, tenantPurge), func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				s, path, deletedJob := windowFixture(t)
				defer func() { _ = s.Close() }()
				keptJob, kept, deleted := "", []string{"kept"}, "deleted"
				if err := s.DB.QueryRow(`SELECT id FROM jobs WHERE name='kept'`).Scan(&keptJob); err != nil {
					t.Fatal(err)
				}
				if tenantPurge {
					// The rows of the second tenant get the highest rowids.
					for _, statement := range []string{`DELETE FROM scans WHERE job_id=?`, `DELETE FROM scan_cycles WHERE job_id=?`} {
						if _, err := s.DB.Exec(statement, deletedJob); err != nil {
							t.Fatal(err)
						}
					}
					deleted = "other"
					setTenantState(t, s, secondTenantID, TenantStateDeleting)
				} else {
					kept = append(kept, "other")
					if err := defaultTenant(s).SetJobArchived(ctx, deletedJob, true); err != nil {
						t.Fatal(err)
					}
					if err := defaultTenant(s).DeleteJob(ctx, deletedJob); err != nil {
						t.Fatal(err)
					}
				}
				purge := func(afterBatch func(phase string) error) error {
					if tenantPurge {
						_, err := s.System().purgeDeletingTenants(ctx, tenantPurgeOptions{batchSize: 2, afterBatch: func(_ context.Context, _ *sql.Conn, phase string) error { return afterBatch(phase) }})
						return err
					}
					_, err := s.System().purgeDeletedJobHistories(ctx, jobHistoryPurgeOptions{batchSize: 2, afterBatch: func(_ context.Context, _, _, phase string) error { return afterBatch(phase) }})
					return err
				}

				before := windowFixtureCounts(t, s.DB, deleted)[table]
				highest := countRows(t, s.DB, `SELECT MAX(rowid) FROM `+table)
				stop := errors.New("stop within a window")
				err := purge(func(phase string) error {
					if phase == table {
						return stop
					}
					return nil
				})
				if !errors.Is(err, stop) {
					t.Fatalf("interrupted purge = %v, want the stop", err)
				}
				if left := windowFixtureCounts(t, s.DB, deleted)[table]; left != before-2 {
					t.Fatalf("%d rows are left after a transaction, want %d", left, before-2)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				if s, err = Open(path); err != nil {
					t.Fatal(err)
				}
				other, err := OpenExisting(path)
				if err != nil {
					t.Fatal(err)
				}
				defer other.Close()
				batches, reused := 0, 0
				if err := purge(func(phase string) error {
					if phase != table {
						return nil
					}
					// The window of this transaction still has rows.
					if batches++; batches == 1 {
						windowFixtureJob(t, other.DB, "new", DefaultTenantID, keptJob, 1)
						reused = countRows(t, other.DB, `SELECT COUNT(*) FROM `+table+` WHERE `+child.column+`='new-0' AND rowid<=?`, highest)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				if batches < 3 || reused == 0 {
					t.Fatalf("the purge deleted from %s in %d transactions, and the new rows reuse %d rowids; the test needs more of both", table, batches, reused)
				}
				requireWindowFixtureRows(t, s.DB, deleted, 0)
				requireWindowFixtureRows(t, s.DB, "new", 1)
				for _, prefix := range kept {
					requireWindowFixtureRows(t, s.DB, prefix, windowFixtureParents)
				}
			})
		}
	}
}
