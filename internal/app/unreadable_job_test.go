package app

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/crypt0rr/edgewatch/internal/config"
	"github.com/crypt0rr/edgewatch/internal/store"
	"github.com/crypt0rr/edgewatch/internal/store/storetest"
)

// One stored job definition that cannot be read, whatever the state of its
// job, does not keep the daemon from starting, and the other jobs of its unit
// are scheduled, watched and counted.
func TestDaemonRunsNextToAnUnreadableJob(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name              string
		enabled, archived int
	}{
		{name: "enabled", enabled: 1},
		{name: "paused"},
		{name: "archived", archived: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			db, err := store.Open(storetest.FreshPath(t))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			healthy, err := defaultTenant(db).CreateJob(ctx, lifecycleJob("healthy"))
			if err != nil {
				t.Fatal(err)
			}
			damaged, err := defaultTenant(db).CreateJob(ctx, lifecycleJob("damaged"))
			if err != nil {
				t.Fatal(err)
			}
			const definition = `{"name":42}`
			if _, err := db.DB.ExecContext(ctx, `UPDATE jobs SET enabled=?,archived=?,definition_json=? WHERE id=?`, test.enabled, test.archived, definition, damaged.ID); err != nil {
				t.Fatal(err)
			}
			overdue := time.Now().UTC().Add(-3 * time.Hour).Format(time.RFC3339Nano)
			for _, statement := range []string{`UPDATE jobs SET created_at=?`, `UPDATE job_silence_state SET eligible_at=?`} {
				if _, err := db.DB.ExecContext(ctx, statement, overdue); err != nil {
					t.Fatal(err)
				}
			}

			var logs syncBuffer
			cfg := &config.Config{Version: 1, Database: db.Path, Retention: config.Duration(24 * time.Hour), Scheduler: config.Scheduler{MaxConcurrent: 1}, Web: config.Web{Listen: "127.0.0.1:8080"}}
			a, err := New(cfg, db, "missing-nmap", slog.New(slog.NewTextHandler(&logs, nil)))
			if err != nil {
				t.Fatalf("start next to an unreadable job: %v", err)
			}
			a.Scanner = schedulerFake{}
			if output := logs.String(); !strings.Contains(output, "stored definitions of some jobs cannot be read") || !strings.Contains(output, damaged.ID) || strings.Contains(output, healthy.ID) || strings.Contains(output, definition) {
				t.Fatalf("the start does not name the unreadable job: %s", output)
			}

			now := time.Now().UTC()
			if count, err := a.CountOverdueJobs(ctx, now); err != nil || count != 1 {
				t.Fatalf("overdue jobs = %d, %v; want the healthy one", count, err)
			}
			if metrics := a.DeploymentMetrics(ctx, now); !metrics.JobsOverdueKnown || metrics.JobsOverdue != 1 {
				t.Fatalf("overdue jobs in the metrics = %d, known=%t", metrics.JobsOverdue, metrics.JobsOverdueKnown)
			}
			if demand, err := a.ScanSlotDemand(ctx, defaultTenant(db)); err != nil || demand.EnabledJobs != 1 {
				t.Fatalf("scan slot demand = %+v, %v; want one enabled job", demand, err)
			}

			daemonCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			a.ReleaseChecker = nil
			a.heartbeatInterval = 50 * time.Millisecond
			done := make(chan error, 1)
			go func() { done <- a.Daemon(daemonCtx) }()
			waitFor(t, "the schedule of the healthy job", func() bool {
				a.scheduleMu.Lock()
				defer a.scheduleMu.Unlock()
				_, scheduled := a.entries[healthy.ID]
				return scheduled
			})
			waitFor(t, "the alert for the healthy job", func() bool {
				page, err := defaultTenant(db).ListJobEventsPage(ctx, healthy.ID, 10, 0)
				if err != nil {
					t.Fatal(err)
				}
				return page.Total == 1 && page.Items[0].Type == "job-silent"
			})
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(60 * time.Second):
				t.Fatal("the daemon did not stop")
			}

			var stored string
			var revision int64
			if err := db.DB.QueryRowContext(ctx, `SELECT definition_json,revision FROM jobs WHERE id=?`, damaged.ID).Scan(&stored, &revision); err != nil {
				t.Fatal(err)
			}
			if stored != definition || revision != damaged.Revision {
				t.Fatalf("the unreadable job changed to %q, revision %d", stored, revision)
			}
		})
	}
}

// The checks at startup only log when they cannot read the database.
func TestStartupReportsAFailedCheckForUnreadableJobs(t *testing.T) {
	t.Parallel()
	_, db := newLifecycleTestApp(t, nil, io.Discard)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var logs syncBuffer
	reportUnreadableJobs(ctx, db, slog.New(slog.NewTextHandler(&logs, nil)))
	if !strings.Contains(logs.String(), "the check for unreadable jobs failed") {
		t.Fatalf("logs = %s", logs.String())
	}
}
