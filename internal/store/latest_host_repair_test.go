package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// latestHostRows returns the latest-host projection, one line per row.
func latestHostRows(tb testing.TB, db interface {
	Query(string, ...any) (*sql.Rows, error)
}) []string {
	tb.Helper()
	rows, err := db.Query(`SELECT tenant_id||'|'||address||'|'||scan_id||'|'||job_id||'|'||job||'|'||finished_at||'|'||host_json||'|'||search_text||'|'||open_ports FROM latest_scan_hosts ORDER BY tenant_id,address`)
	if err != nil {
		tb.Fatal(err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			tb.Fatal(err)
		}
		lines = append(lines, line)
	}
	if err := rows.Err(); err != nil {
		tb.Fatal(err)
	}
	return lines
}

// rebuiltLatestHostRows returns the rows that the full rebuild would leave,
// without keeping them.
func rebuiltLatestHostRows(tb testing.TB, s *Store) []string {
	tb.Helper()
	tx, err := s.DB.Begin()
	if err != nil {
		tb.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := rebuildLatestScanHostsTx(context.Background(), tx); err != nil {
		tb.Fatal(err)
	}
	return latestHostRows(tb, tx)
}

// repairFixtureScan writes a scan of the job with a host row per address.
func repairFixtureScan(tb testing.TB, db contextExecer, id, tenantID, jobID, status string, finished time.Time, addresses []string) {
	tb.Helper()
	ctx := context.Background()
	stamp := sqliteTimestamp(finished)
	if _, err := db.ExecContext(ctx, `INSERT INTO scans(id,tenant_id,job_id,job,started_at,finished_at,status,config_hash,snapshot_json) VALUES(?,?,?,?,?,?,?,'hash','{}')`, id, tenantID, nullString(jobID), "name of "+jobID, stamp, stamp, status); err != nil {
		tb.Fatal(err)
	}
	for i, address := range addresses {
		if _, err := db.ExecContext(ctx, `INSERT INTO scan_hosts(scan_id,address,job,host_json,search_text,open_ports) VALUES(?,?,?,?,?,?)`, id, address, "name of "+jobID, `{"address":"`+address+`","scan":"`+id+`"}`, address+" "+id, i); err != nil {
			tb.Fatal(err)
		}
	}
}

// The repair of single addresses leaves the rows that the full rebuild
// writes, whichever way it finds the newest observation: for addresses in
// most scans, in old scans only, and in the scans of another tenant, of a
// failed scan, or of a job that is being purged only, and for scans that
// ended at the same time.
func TestLatestHostRepairMatchesTheRebuild(t *testing.T) {
	t.Parallel()
	const deletingTenant = "00000000-0000-0000-0000-0000000001dd"
	for seed := range uint64(6) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			random := rand.New(rand.NewPCG(seed, 1))
			s := openTestStore(t)
			insertSecondTenant(t, s)
			stamp := sqliteTimestamp(time.Now())
			if _, err := s.DB.Exec(`INSERT INTO tenants(id,name,slug,state,created_at,updated_at) VALUES(?,'Leaving','leaving','active',?,?)`, deletingTenant, stamp, stamp); err != nil {
				t.Fatal(err)
			}
			type owner struct{ tenant, job string }
			owners := []owner{{DefaultTenantID, "a"}, {DefaultTenantID, "b"}, {DefaultTenantID, "purging"}, {DefaultTenantID, ""}, {secondTenantID, "c"}, {secondTenantID, "d"}, {deletingTenant, "e"}}
			for _, o := range owners {
				if o.job == "" {
					continue
				}
				if _, err := s.DB.Exec(`INSERT INTO jobs(id,tenant_id,name,definition_json,created_at,updated_at) VALUES(?,?,?,'{}',?,?)`, o.job, o.tenant, o.job, stamp, stamp); err != nil {
					t.Fatal(err)
				}
			}
			var addresses []string
			for i := range 16 {
				addresses = append(addresses, fmt.Sprintf("192.0.2.%d", i))
			}
			tx, err := s.DB.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			base := time.Now().Add(-time.Hour)
			const scans = 90
			for i := range scans {
				o := owners[random.IntN(len(owners))]
				status := "success"
				if random.IntN(5) == 0 {
					status = "failed"
				}
				var seen []string
				for j, address := range addresses {
					// The first addresses are common, the next ones are only
					// in the oldest scans, and the last ones are rare.
					switch {
					case j < 6 && random.IntN(3) > 0, j >= 6 && j < 11 && i < 12 && random.IntN(2) == 0, j >= 11 && j < 15 && random.IntN(40) == 0:
						seen = append(seen, address)
					}
				}
				// Several scans end at the same time.
				repairFixtureScan(t, tx, fmt.Sprintf("scan-%03d", random.IntN(100)*scans+i), o.tenant, o.job, status, base.Add(time.Duration(i/4)*time.Second), seen)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if _, err := s.DB.Exec(`INSERT INTO job_history_purges(tenant_id,job_id,phase,created_at,updated_at) VALUES(?,'purging',?,?,?)`, DefaultTenantID, jobPurgePhaseRepairHosts, stamp, stamp); err != nil {
				t.Fatal(err)
			}
			setTenantState(t, s, deletingTenant, TenantStateDeleting)
			want := rebuiltLatestHostRows(t, s)
			if len(want) < 10 {
				t.Fatalf("the fixture has only %d latest hosts", len(want))
			}
			for _, window := range []int{1, 3, latestHostFirstWindow, 1000} {
				tx, err := s.DB.Begin()
				if err != nil {
					t.Fatal(err)
				}
				// The projection first holds nothing, then only wrong rows.
				if _, err := tx.Exec(`DELETE FROM latest_scan_hosts`); err != nil {
					t.Fatal(err)
				}
				for range 2 {
					repair, err := newLatestHostRepair(ctx, tx)
					if err != nil {
						t.Fatal(err)
					}
					repair.firstWindow = window
					for _, tenantID := range []string{DefaultTenantID, secondTenantID, deletingTenant, "unknown"} {
						for _, address := range addresses {
							if err := repair.repair(ctx, latestScanHostKey{tenantID: tenantID, address: address}); err != nil {
								t.Fatal(err)
							}
						}
					}
					repair.close()
					if got := latestHostRows(t, tx); !slices.Equal(got, want) {
						t.Fatalf("first window %d:\n%s\nwant\n%s", window, strings.Join(got, "\n"), strings.Join(want, "\n"))
					}
					if _, err := tx.Exec(`UPDATE latest_scan_hosts SET host_json='{}',finished_at=''`); err != nil {
						t.Fatal(err)
					}
				}
				if err := tx.Rollback(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// The lookup reads only as many scans of the tenant, or rows of the address,
// as the cheaper of the two ways needs, within a small factor. An address of
// the newest scans does not read its history, and one of the oldest scans
// does not read the tenant's.
func TestLatestHostRepairReadsAFewScansOrRows(t *testing.T) {
	t.Parallel()
	s := openTestStore(t)
	insertSecondTenant(t, s)
	insertJobRows(t, s, "own")
	insertSecondTenantJob(t, s, "own", "other")
	tx, err := s.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	const history, window = 50, 2
	base := time.Now().Add(-time.Hour)
	for i := range history {
		own := []string{"192.0.2.1"}
		if i < 3 {
			own = append(own, "192.0.2.2")
		}
		if i >= 10 && i < 20 {
			own = append(own, "192.0.2.3")
		}
		finished := base.Add(time.Duration(i) * time.Second)
		repairFixtureScan(t, tx, fmt.Sprintf("own-%04d", i), DefaultTenantID, "own", "success", finished, own)
		repairFixtureScan(t, tx, fmt.Sprintf("other-%04d", i), secondTenantID, "other", "success", finished, []string{"192.0.2.2", "192.0.2.4"})
	}
	ctx := context.Background()
	repair, err := newLatestHostRepair(ctx, tx)
	if err != nil {
		t.Fatal(err)
	}
	defer repair.close()
	repair.firstWindow = window
	for _, check := range []struct {
		name, address, want string
		read                int
	}{
		{"common", "192.0.2.1", "own-0049", window},
		// This address has more rows than each of the first three windows has
		// scans, and fewer than the fourth.
		{"only old scans, but many rows", "192.0.2.2", "own-0002", 21*window + history + 3},
		{"few rows", "192.0.2.3", "own-0019", 5*window + 10},
		{"no scan of the tenant", "192.0.2.4", "", 21*window + history},
		{"no rows", "192.0.2.5", "", 0},
	} {
		repair.read = 0
		got, err := repair.newestObservation(ctx, latestScanHostKey{tenantID: DefaultTenantID, address: check.address})
		if err != nil || got != check.want {
			t.Errorf("%s: newest observation = %q, %v; want %q", check.name, got, err, check.want)
		}
		if repair.read > check.read {
			t.Errorf("%s: the lookup may read %d scans or rows, want at most %d", check.name, repair.read, check.read)
		}
	}
}

// A repair transaction ends after its time limit, but repairs at least one
// address, so the work continues however slow a lookup is.
func TestLatestHostRepairEndsAfterItsTimeLimit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	insertJobRows(t, s, "job")
	addresses := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}
	repairFixtureScan(t, s.DB, "scan", DefaultTenantID, "job", "success", time.Now(), addresses)
	keys := make([]latestScanHostKey, len(addresses))
	for i, address := range addresses {
		keys[i] = latestScanHostKey{tenantID: DefaultTenantID, address: address}
	}
	tx, err := s.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, check := range []struct {
		started time.Time
		want    int
	}{
		{time.Now().Add(-time.Hour), 1},
		{time.Now().Add(time.Hour), len(keys)},
	} {
		if repaired, err := repairLatestScanHostsTx(ctx, tx, keys, check.started, time.Minute); err != nil || repaired != check.want {
			t.Fatalf("repaired %d addresses, %v; want %d", repaired, err, check.want)
		}
		if got := len(latestHostRows(t, tx)); got != check.want {
			t.Fatalf("%d latest hosts, want %d", got, check.want)
		}
	}
	if repaired, err := repairLatestScanHostsTx(ctx, tx, nil, time.Now(), 0); err != nil || repaired != 0 {
		t.Fatalf("repair of no address = %d, %v", repaired, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := repairLatestScanHostsTx(canceled, tx, keys, time.Now(), time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("repair with a canceled context = %v", err)
	}
}

// The projection repair of a retention pass continues over transactions that
// each repair one address, and over the keys of every tenant.
func TestRetentionRepairsLatestHostsInSteps(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	insertSecondTenant(t, s)
	insertJobRows(t, s, "own")
	insertSecondTenantJob(t, s, "own", "other")
	var addresses []string
	for i := range 7 {
		addresses = append(addresses, fmt.Sprintf("192.0.2.%d", i))
	}
	base := time.Now().Add(-time.Hour)
	repairFixtureScan(t, s.DB, "own-old", DefaultTenantID, "own", "success", base, addresses[:4])
	repairFixtureScan(t, s.DB, "own-new", DefaultTenantID, "own", "success", base.Add(time.Minute), addresses)
	repairFixtureScan(t, s.DB, "other-old", secondTenantID, "other", "success", base, addresses[2:])
	repairFixtureScan(t, s.DB, "other-new", secondTenantID, "other", "success", base.Add(time.Minute), addresses[:3])
	if err := s.rebuildLatestScanHosts(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`DELETE FROM scans WHERE id IN ('own-new','other-new')`); err != nil {
		t.Fatal(err)
	}
	want := rebuiltLatestHostRows(t, s)
	pauses := 0
	s.maintenance.limit = 1
	s.maintenance.wait = func(context.Context, time.Duration) error { pauses++; return nil }
	if err := s.repairLatestScanHostsInSteps(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if got := latestHostRows(t, s.DB); !slices.Equal(got, want) {
		t.Fatalf("repaired rows:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Seven rows of the default tenant and three of the other one showed a
	// deleted scan.
	if pauses != 10 {
		t.Fatalf("%d transactions repaired the projection, want one for each of the 10 rows", pauses)
	}
}
