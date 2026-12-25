package store

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/model"
)

// jobRowCounts counts the rows of a job in the tables that a purge erases.
func jobRowCounts(t *testing.T, s *Store, jobID string) map[string]int {
	t.Helper()
	counts := map[string]int{}
	for table, condition := range map[string]string{
		"jobs": "id=?", "job_revisions": "job_id=?", "job_runtime": "job_id=?", "job_runtime_meta": "job_id=?", "runtime_incidents": "job_id=?",
		"job_silence_state": "job_id=?", "scans": "job_id=?", "events": "job_id=?", "latest_scan_hosts": "job_id=?",
		"scan_hosts": "scan_id IN (SELECT id FROM scans WHERE job_id=?)",
	} {
		counts[table] = countRows(t, s.DB, `SELECT COUNT(*) FROM `+table+` WHERE `+condition, jobID)
	}
	return counts
}

// seedPurgeJob gives a job a scan of the addresses, an event and an active
// incident.
func seedPurgeJob(t *testing.T, s *Store, job JobRecord, finished time.Time, addresses ...string) {
	t.Helper()
	ctx := context.Background()
	hosts := make([]model.HostObservation, len(addresses))
	for i, address := range addresses {
		hosts[i] = model.HostObservation{Address: address}
	}
	scan := model.Scan{ID: "scan-of-" + job.ID, JobID: job.ID, JobRevision: job.Revision, Job: job.Job.Name, StartedAt: finished, FinishedAt: finished, Status: "success", Snapshot: model.Snapshot{Hosts: hosts}}
	if err := s.System().SaveScan(ctx, scan); err != nil {
		t.Fatal(err)
	}
	if _, err := s.System().UpdateRuntime(ctx, job.ID, func(state *model.JobState) ([]model.Event, error) {
		state.BaselineScanID = scan.ID
		state.Incidents["key"] = model.Incident{Change: model.Change{Key: "key", Kind: "port", Severity: "warning", Target: "192.0.2.1", Protocol: "tcp", Port: 443, Old: "closed", New: "open"}, ScanID: scan.ID, OpenedAt: finished, LastSeenAt: finished}
		return []model.Event{{Type: "changes", Job: job.Job.Name, JobID: job.ID, ScanID: scan.ID, CreatedAt: finished}}, nil
	}); err != nil {
		t.Fatal(err)
	}
}

// A permanently deleted job gives up its name at once: another job can be
// created with it or renamed to it while the history is still being erased,
// and no list or export names the deleted job. The erasure, interrupted by a
// restart, removes the rows of the deleted job only.
func TestDeletedJobGivesUpItsNameAtOnce(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	database := freshTestDatabasePath(t)
	s, err := Open(database)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	tenant := defaultTenant(s)
	create := func(name string) JobRecord {
		t.Helper()
		job, err := tenant.CreateJob(ctx, testJob(name))
		if err != nil {
			t.Fatalf("create %q: %v", name, err)
		}
		return job
	}
	remove := func(job JobRecord) {
		t.Helper()
		if err := tenant.SetJobArchived(ctx, job.ID, true); err != nil {
			t.Fatal(err)
		}
		if err := tenant.DeleteJobWithAudit(ctx, job.ID, AuditEntry{Action: "job.deleted", Detail: job.ID}); err != nil {
			t.Fatal(err)
		}
	}
	base := time.Now().UTC().Add(-time.Hour)
	addresses := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}
	first := create("reused")
	seedPurgeJob(t, s, first, base, addresses...)
	remove(first)
	// The same name can be deleted twice before the background work runs.
	second := create("reused")
	seedPurgeJob(t, s, second, base.Add(time.Minute), addresses...)
	remove(second)
	kept := create("reused")
	seedPurgeJob(t, s, kept, base.Add(-time.Minute), addresses...)

	renamedAway := create("renamed to")
	remove(renamedAway)
	other := create("other")
	definition := other.Job
	definition.Name = "renamed to"
	if _, _, err := tenant.UpdateJob(ctx, other.ID, other.Revision, definition, true, false, true); err != nil {
		t.Fatalf("rename a job to the name of a deleted one: %v", err)
	}

	checkLists := func(tenant *TenantStore) {
		t.Helper()
		export, err := tenant.ExportBaselines(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		var exported []string
		for _, entry := range export.Jobs {
			exported = append(exported, entry.Name+" "+entry.JobID)
		}
		if want := []string{"renamed to " + other.ID, "reused " + kept.ID}; !slices.Equal(exported, want) {
			t.Fatalf("exported jobs = %q, want %q", exported, want)
		}
		if byName, err := tenant.ExportBaselines(ctx, "reused"); err != nil || len(byName.Jobs) != 1 || byName.Jobs[0].JobID != kept.ID || byName.Jobs[0].BaselineScanID != "scan-of-"+kept.ID {
			t.Fatalf("export of the reused name = %+v, %v; want the new job", byName.Jobs, err)
		}
		for _, deleted := range []JobRecord{first, second, renamedAway} {
			if _, err := tenant.ExportBaselines(ctx, deleted.ID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("export of a deleted job by ID = %v, want ErrNotFound", err)
			}
			if page, err := tenant.ListJobIncidentsPage(ctx, deleted.ID, 10, 0); err != nil || page.Total != 0 || len(page.Items) != 0 {
				t.Fatalf("incidents of a deleted job = %+v, %v", page, err)
			}
		}
		incidents, err := tenant.ListIncidentsPage(ctx, 10, 0)
		if err != nil || incidents.Total != 1 || len(incidents.Items) != 1 || incidents.Items[0].JobID != kept.ID || incidents.Items[0].Job != "reused" {
			t.Fatalf("incidents = %+v, %v; want the new job's only", incidents, err)
		}
	}
	checkLists(tenant)
	want := jobRowCounts(t, s, kept.ID)
	if want["scan_hosts"] != len(addresses) || want["events"] == 0 || want["runtime_incidents"] != 1 {
		t.Fatalf("rows of the new job = %v", want)
	}

	stop := errors.New("stop in the scans of the first job")
	if _, err := s.System().purgeDeletedJobHistories(ctx, jobHistoryPurgeOptions{afterBatch: func(_ context.Context, _, _, phase string) error {
		if phase == jobPurgePhaseScanHosts {
			return stop
		}
		return nil
	}}); !errors.Is(err, stop) {
		t.Fatalf("interrupted purge = %v, want the stop", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err = Open(database); err != nil {
		t.Fatal(err)
	}
	tenant = defaultTenant(s)
	checkLists(tenant)
	if _, err := s.System().PurgeDeletedJobHistories(ctx); err != nil {
		t.Fatal(err)
	}
	checkLists(tenant)
	// The new job is now the only one that has seen the addresses, so the
	// projection shows its rows.
	want["latest_scan_hosts"] = len(addresses)
	for table, count := range jobRowCounts(t, s, kept.ID) {
		if count != want[table] {
			t.Errorf("%s has %d rows of the new job after the purge, want %d", table, count, want[table])
		}
	}
	for _, deleted := range []JobRecord{first, second, renamedAway} {
		for table, count := range jobRowCounts(t, s, deleted.ID) {
			if count != 0 {
				t.Errorf("%s has %d rows of a deleted job after the purge", table, count)
			}
		}
	}
}

// A deletion that an earlier release started kept the job's name until its
// history was erased. The next purge pass frees the name before it erases
// anything.
func TestPendingPurgeOfAnEarlierReleaseFreesTheName(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := openTestStore(t)
	insertSecondTenant(t, s)
	tenant := defaultTenant(s)
	job, err := tenant.CreateJob(ctx, testJob("held"))
	if err != nil {
		t.Fatal(err)
	}
	finished, err := tenant.CreateJob(ctx, testJob("bystander"))
	if err != nil {
		t.Fatal(err)
	}
	insertSecondTenantJob(t, s, job.ID, "same-name-elsewhere")
	if err := tenant.SetJobArchived(ctx, job.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := tenant.DeleteJob(ctx, job.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`UPDATE jobs SET name='held' WHERE id=?`, job.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tenant.CreateJob(ctx, testJob("held")); err == nil {
		t.Fatal("the fixture does not hold the name")
	}
	stop := errors.New("stop after the first batch")
	if _, err := s.System().purgeDeletedJobHistories(ctx, jobHistoryPurgeOptions{afterBatch: func(context.Context, string, string, string) error { return stop }}); !errors.Is(err, stop) {
		t.Fatalf("interrupted purge = %v, want the stop", err)
	}
	if _, err := tenant.CreateJob(ctx, testJob("held")); err != nil {
		t.Fatalf("create a job with the name of a pending deletion: %v", err)
	}
	for id, want := range map[string]string{finished.ID: "bystander", "same-name-elsewhere": "held"} {
		var name string
		if err := s.DB.QueryRow(`SELECT name FROM jobs WHERE id=?`, id).Scan(&name); err != nil || name != want {
			t.Errorf("job %s is named %q, %v; want %q", id, name, err, want)
		}
	}
	if _, err := s.System().PurgeDeletedJobHistories(ctx); err != nil {
		t.Fatal(err)
	}
	if left := countRows(t, s.DB, `SELECT COUNT(*) FROM jobs WHERE id=?`, job.ID); left != 0 {
		t.Fatal("the deleted job's row is still there")
	}
}
