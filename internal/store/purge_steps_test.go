package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// deletedJobFixture writes, in one store file, a job of the default tenant
// with a history of the addresses, a job of a second tenant with the same,
// and a permanently deleted job of the default tenant, which saw every other
// address last. It returns the store, its path and the deleted job's ID.
func deletedJobFixture(t *testing.T, addresses []string) (*Store, string, string) {
	t.Helper()
	ctx := context.Background()
	s, path := openFreshFileStore(t)
	tenant := defaultTenant(s)
	kept, err := tenant.CreateJob(ctx, testJob("kept"))
	if err != nil {
		t.Fatal(err)
	}
	deleted, err := tenant.CreateJob(ctx, testJob("deleted"))
	if err != nil {
		t.Fatal(err)
	}
	insertSecondTenant(t, s)
	insertSecondTenantJob(t, s, kept.ID, "other")
	base := time.Now().Add(-time.Hour)
	for i := range 5 {
		// Only the oldest scan of the kept job saw the last addresses.
		seen := addresses[:len(addresses)-2]
		if i == 0 {
			seen = addresses
		}
		repairFixtureScan(t, s.DB, fmt.Sprintf("kept-%d", i), DefaultTenantID, kept.ID, "success", base.Add(time.Duration(i)*time.Minute), seen)
		repairFixtureScan(t, s.DB, fmt.Sprintf("other-%d", i), secondTenantID, "other", "success", base.Add(time.Duration(i)*time.Minute), addresses)
	}
	var last []string
	for i := 1; i < len(addresses); i += 2 {
		last = append(last, addresses[i])
	}
	repairFixtureScan(t, s.DB, "deleted-old", DefaultTenantID, deleted.ID, "success", base.Add(30*time.Second), addresses)
	repairFixtureScan(t, s.DB, "deleted-new", DefaultTenantID, deleted.ID, "success", base.Add(30*time.Minute), last)
	if err := s.rebuildLatestScanHosts(ctx); err != nil {
		t.Fatal(err)
	}
	if err := tenant.SetJobArchived(ctx, deleted.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := tenant.DeleteJob(ctx, deleted.ID); err != nil {
		t.Fatal(err)
	}
	return s, path, deleted.ID
}

func purgeAddressesFixture(count int) []string {
	addresses := make([]string, count)
	for i := range addresses {
		addresses[i] = fmt.Sprintf("192.0.2.%d", i+1)
	}
	return addresses
}

// A purge that stops while it repairs the latest hosts goes on after a
// restart with the addresses that are left. Each transaction repairs at
// least one address, however little time it has, and the projection then
// equals the full rebuild.
func TestJobHistoryPurgeRepairsLatestHostsInSteps(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	addresses := purgeAddressesFixture(10)
	s, path, deleted := deletedJobFixture(t, addresses)
	defer func() { _ = s.Close() }()
	shown := countRows(t, s.DB, `SELECT COUNT(*) FROM latest_scan_hosts WHERE job_id=?`, deleted)
	if shown < 5 || shown == len(addresses) {
		t.Fatalf("the deleted job saw %d of %d addresses last", shown, len(addresses))
	}
	want := rebuiltLatestHostRows(t, s)

	stop := errors.New("stop after the second repair")
	repairs := 0
	// The batches of the latest-host phase are smaller than the job's rows,
	// which lie between those of the kept job.
	options := jobHistoryPurgeOptions{batchSize: 2, repairTime: 1, afterBatch: func(_ context.Context, _, _, phase string) error {
		if phase == jobPurgePhaseRepairHosts {
			if repairs++; repairs == 2 {
				return stop
			}
		}
		return nil
	}}
	if _, err := s.System().purgeDeletedJobHistories(ctx, options); !errors.Is(err, stop) {
		t.Fatalf("interrupted purge = %v, want the stop", err)
	}
	if left := countRows(t, s.DB, `SELECT COUNT(*) FROM job_history_purge_host_keys WHERE job_id=?`, deleted); left != shown-2 {
		t.Fatalf("%d addresses are left to repair after two transactions, want %d", left, shown-2)
	}
	if left := countRows(t, s.DB, `SELECT COUNT(*) FROM latest_scan_hosts WHERE job_id=?`, deleted); left != 0 {
		t.Fatalf("%d latest hosts still show the deleted job", left)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s = reopened
	if _, err := s.System().PurgeDeletedJobHistories(ctx); err != nil {
		t.Fatal(err)
	}
	if got := latestHostRows(t, s.DB); !slices.Equal(got, want) {
		t.Fatalf("latest hosts after the purge:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if left := countRows(t, s.DB, `SELECT (SELECT COUNT(*) FROM job_history_purge_host_keys)+(SELECT COUNT(*) FROM jobs WHERE id=?1)+(SELECT COUNT(*) FROM scans WHERE job_id=?1)`, deleted); left != 0 {
		t.Fatalf("%d rows of the purge are left", left)
	}
	if scans := countRows(t, s.DB, `SELECT COUNT(*) FROM scans`); scans != 10 {
		t.Fatalf("%d scans are left, want the 10 of the other jobs", scans)
	}
}

// The purge of a job, the retention pass and the purge of a tenant leave the
// database to other processes between their transactions: during each pause, a
// second connection, as a host command has, takes the write lock at once.
func TestMaintenancePausesLetAnotherProcessWrite(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, path, deleted := deletedJobFixture(t, purgeAddressesFixture(6))
	command, err := OpenExisting(path)
	if err != nil {
		t.Fatal(err)
	}
	defer command.Close()
	if _, err := command.DB.Exec(`PRAGMA busy_timeout=0`); err != nil {
		t.Fatal(err)
	}
	pauses := 0
	// The passes pause after every transaction.
	s.maintenance.limit = 1
	s.maintenance.wait = func(ctx context.Context, _ time.Duration) error {
		pauses++
		tx, err := beginWriteTx(ctx, command.DB)
		if err != nil {
			return fmt.Errorf("another process cannot write during pause %d: %w", pauses, err)
		}
		return tx.Commit()
	}
	check := func(name string, atLeast int) {
		t.Helper()
		if pauses < atLeast {
			t.Errorf("%s paused %d times, want at least %d", name, pauses, atLeast)
		}
		pauses = 0
	}

	if _, err := s.System().PurgeDeletedJobHistories(ctx); err != nil {
		t.Fatal(err)
	}
	check("the job purge", len(jobHistoryPurgeSteps)+2)
	if left := countRows(t, s.DB, `SELECT COUNT(*) FROM jobs WHERE id=?`, deleted); left != 0 {
		t.Fatal("the job purge did not finish")
	}

	stats, err := s.System().PruneWithStats(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Each of the two jobs keeps its newest scan.
	if stats.Scans != 8 {
		t.Fatalf("retention deleted %d scans, want 8", stats.Scans)
	}
	check("the retention pass", 10)

	setTenantState(t, s, secondTenantID, TenantStateDeleting)
	results, err := s.System().PurgeDeletingTenants(ctx)
	if err != nil || len(results) != 1 || !results[0].Complete {
		t.Fatalf("tenant purge = %+v, %v", results, err)
	}
	check("the tenant purge", len(tenantPurgeSteps))
}

// A purge and a retention pass that run at the same time, as after a restart
// during a deletion, take turns: while one of them pauses, the other does not
// write either, so another process still takes the write lock at once. Both
// finish, and leave what they leave when they run one after the other.
func TestMaintenancePassesPauseTogether(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, path, deleted := deletedJobFixture(t, purgeAddressesFixture(6))
	setTenantState(t, s, secondTenantID, TenantStateDeleting)
	command, err := OpenExisting(path)
	if err != nil {
		t.Fatal(err)
	}
	defer command.Close()
	if _, err := command.DB.Exec(`PRAGMA busy_timeout=0`); err != nil {
		t.Fatal(err)
	}
	var started sync.WaitGroup
	started.Add(2)
	// Only one turn runs at a time, so the pauses need no lock of their own.
	pauses := 0
	s.maintenance.limit = 1
	s.maintenance.wait = func(ctx context.Context, _ time.Duration) error {
		started.Wait()
		pauses++
		for range 10 {
			tx, err := beginWriteTx(ctx, command.DB)
			if err != nil {
				return fmt.Errorf("another process cannot write during pause %d: %w", pauses, err)
			}
			if err := tx.Commit(); err != nil {
				return err
			}
		}
		return nil
	}
	var passes sync.WaitGroup
	passes.Go(func() {
		started.Done()
		// A read of the other pass can keep a pass from truncating the
		// write-ahead log, which the next pass then does.
		for complete := false; !complete; {
			results, err := s.System().PurgeDeletingTenants(ctx)
			if err != nil || len(results) != 1 {
				t.Errorf("tenant purge = %+v, %v", results, err)
				return
			}
			complete = results[0].Complete
		}
		if _, err := s.System().PurgeDeletedJobHistories(ctx); err != nil {
			t.Errorf("job purge = %v", err)
		}
	})
	passes.Go(func() {
		started.Done()
		// The kept job keeps its newest scan.
		if stats, err := s.System().PruneWithStats(ctx, time.Now()); err != nil || stats.Scans < 4 {
			t.Errorf("retention = %+v, %v", stats, err)
		}
	})
	passes.Wait()
	if least := len(tenantPurgeSteps) + len(jobHistoryPurgeSteps); pauses < least {
		t.Errorf("the passes paused %d times, want at least %d", pauses, least)
	}
	if jobs, scans := countRows(t, s.DB, `SELECT COUNT(*) FROM jobs WHERE id=?`, deleted), countRows(t, s.DB, `SELECT COUNT(*) FROM scans`); jobs != 0 || scans != 1 {
		t.Errorf("%d rows of the deleted job and %d scans are left, want none and the newest scan of the kept job", jobs, scans)
	}
	if got, want := latestHostRows(t, s.DB), rebuiltLatestHostRows(t, s); !slices.Equal(got, want) {
		t.Errorf("latest hosts after the passes:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A pause that is canceled ends a purge with the context's error, and the
// next pass finishes it.
func TestTenantPurgeStopsInAPause(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, _, _ := deletedJobFixture(t, purgeAddressesFixture(3))
	setTenantState(t, s, secondTenantID, TenantStateDeleting)
	stopping, cancel := context.WithCancel(ctx)
	defer cancel()
	s.maintenance.limit = 1
	s.maintenance.wait = func(ctx context.Context, _ time.Duration) error {
		if countRows(t, s.DB, `SELECT COUNT(*) FROM tenants WHERE id=? AND purge_phase<>''`, secondTenantID) == 1 {
			cancel()
		}
		return ctx.Err()
	}
	results, err := s.System().PurgeDeletingTenants(stopping)
	if !errors.Is(err, context.Canceled) || len(results) != 1 || results[0].Complete || results[0].Phase != tenantPurgeSteps[1].table {
		t.Fatalf("stopped purge = %+v, %v; want it to stop after its first step", results, err)
	}
	s.maintenance.limit, s.maintenance.wait = 0, nil
	if results, err := s.System().PurgeDeletingTenants(ctx); err != nil || len(results) != 1 || !results[0].Complete {
		t.Fatalf("next purge = %+v, %v", results, err)
	}
}
